import { canonicalJson, sha256Hex } from "../custody/canonical.js";
import { CaseStore, fail } from "./store.js";
import type { Reference, ReviewRow, Run, Snapshot, searchInput, viewInput } from "./model.js";
import type { z } from "zod";

type Fields = Record<string, unknown>;
const object = (x: unknown): x is Fields => !!x && typeof x === "object" && !Array.isArray(x);
export function* walk(rows: unknown[], parent: number[] = []): Generator<{ rowPath: number[]; fields: Fields }> {
  if (!Array.isArray(rows) || parent.length > 256) fail("case_integrity", "Invalid result tree.");
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    if (!object(row)) fail("case_integrity", "Retained output contains an invalid row.");
    const { __children, ...fields } = row;
    const rowPath = [...parent, i];
    yield { rowPath, fields };
    if (__children !== undefined) {
      if (!Array.isArray(__children)) fail("case_integrity", "Retained children must be an array.");
      yield* walk(__children, rowPath);
    }
  }
}
export function countRows(rows: unknown[]) {
  let count = 0;
  for (const _row of walk(rows))
    if (++count > 1_000_000) throw new Error("backend_output_too_large: result exceeds one million nodes");
  return count;
}
export const key = (ref: Reference) => ref.runId + "/" + ref.rowPath.join(".");
export function retained(store: CaseStore, run: Run) {
  if (run.status !== "succeeded" || !run.outputHash)
    return fail("case_citation_invalid", "This run has no completed output.");
  try {
    const val = JSON.parse(store.read(run.outputHash).toString("utf8"));
    if (Array.isArray(val)) return val;
  } catch {
    return fail("case_integrity", "Cannot verify retained rows.");
  }
  return fail("case_integrity", "Unexpected retained result.");
}
export function referenceHashes(store: CaseStore, s: Snapshot, references: Reference[]) {
  const wanted = new Map<string, Set<string>>(),
    hashes = new Map<string, string>();
  for (const ref of references) {
    if (!wanted.has(ref.runId)) wanted.set(ref.runId, new Set());
    wanted.get(ref.runId)!.add(key(ref));
  }
  for (const [runId, positions] of wanted) {
    const run = s.runs.get(runId);
    if (!run || run.status !== "succeeded")
      fail("case_citation_invalid", "A citation requires a completed run in this case.");
    for (const row of walk(retained(store, run))) {
      const k = key({ runId, rowPath: row.rowPath });
      if (positions.has(k)) hashes.set(k, sha256Hex(canonicalJson(row.fields)));
    }
  }
  return references.map((ref) => hashes.get(key(ref)) ?? fail("case_citation_invalid", "A cited row is missing."));
}
export function verifyReferences(store: CaseStore, s: Snapshot) {
  const refs = s.tags.map((t) => t.reference),
    expected = s.tags.map((t) => t.rowHash);
  for (const f of s.findings) {
    refs.push(...f.references);
    expected.push(...f.rowHashes);
  }
  const hashes = referenceHashes(store, s, refs);
  if (hashes.some((h, i) => h !== expected[i])) fail("case_integrity", "Cited rows have changed.");
}
type Query = z.infer<typeof searchInput>;
export const fold = (s: string) => s.normalize("NFC").toLowerCase();
export function* reviewRows(store: CaseStore, s: Snapshot, q: Partial<Query>): Generator<ReviewRow> {
  if (q.evidenceId && !s.evidence.has(q.evidenceId)) fail("evidence_unknown", "Unknown evidence in this case.");
  if (q.runId && !s.runs.has(q.runId)) fail("run_not_found", "Unknown run in this case.");
  const labels = new Map<string, Set<string>>();
  for (const t of s.tags) {
    const pos = key(t.reference);
    if (!labels.has(pos)) labels.set(pos, new Set());
    labels.get(pos)!.add(t.label);
  }
  const literal = q.query ? fold(q.query) : undefined;
  for (const r of s.runs.values()) {
    const { operation, evidenceId, runId } = r,
      ev = s.evidence.get(evidenceId)!;
    const target = r.target ?? ev.target;
    if (
      (q.runId && q.runId !== runId) ||
      (q.operation && q.operation !== operation) ||
      (q.evidenceId && q.evidenceId !== evidenceId) ||
      (q.target && q.target !== target)
    )
      continue;
    if (r.status !== "succeeded") {
      if (q.runId) fail("run_unavailable", "This run did not produce a completed output.");
      continue;
    }
    for (const { rowPath, fields } of walk(retained(store, r))) {
      const f = q.filter;
      if (f && (!Object.hasOwn(fields, f.column) || fields[f.column] !== f.equals)) continue;
      const tags = labels.get(key({ runId, rowPath }));
      if (q.label && !tags?.has(q.label)) continue;
      const source = canonicalJson(fields);
      if (literal && !fold(source).includes(literal)) continue;
      yield {
        runId,
        evidenceId,
        operation,
        target,
        rowPath,
        fields,
        rowHash: sha256Hex(source),
        labels: tags ? [...tags] : [],
      };
    }
  }
}
const PAGE = 48 * 1024;
type Options = { offset?: number; limit?: number; fragmentOffset?: number; expectedTip?: string };
export function pinned<Q extends Options>(s: Snapshot, q: Q) {
  if (q.expectedTip && q.expectedTip !== s.tipHash)
    fail("case_snapshot_changed", "The case changed after the previous page. Start a new query.");
  return { ...q, expectedTip: s.tipHash };
}
/** Bound by encoded UTF-8 length too. Long rows can be reassembled without rerunning the engine. */
export function page<T>(items: Iterable<T>, q: Options) {
  const { offset = 0, limit = 100, fragmentOffset = 0 } = q;
  let total = 0,
    bytes = 2,
    full = false,
    fragment: string | undefined,
    continuation = 0,
    consumed = 0;
  const list: T[] = [];
  for (const item of items) {
    if (total++ < offset || full) continue;
    const json = JSON.stringify(item),
      width = Buffer.byteLength(json) + 1;
    if (width + bytes > PAGE) {
      full = true;
      if (list.length) continue;
      if (fragmentOffset >= json.length || /[\uDC00-\uDFFF]/.test(json[fragmentOffset]))
        fail("result_cursor_invalid", "Invalid fragment offset.");
      let end = Math.min(fragmentOffset + 6000, json.length);
      if (end < json.length && /[\uDC00-\uDFFF]/.test(json[end])) end--;
      fragment = json.slice(fragmentOffset, end);
      if (end === json.length) consumed = 1;
      else continuation = end;
    } else {
      list.push(item);
      consumed++;
      bytes += width;
      full = list.length >= limit;
    }
  }
  if (fragmentOffset && fragment === undefined) fail("result_cursor_invalid", "Unexpected fragment offset.");
  const next =
    offset + consumed < total
      ? { ...q, offset: offset + consumed, fragmentOffset: continuation || undefined }
      : undefined;
  return {
    total,
    offset,
    items: list,
    truncated: !!next,
    ...(fragment !== undefined && { rowFragment: fragment, fragmentOffset }),
    ...(next && { next }),
  };
}
export function view(store: CaseStore, s: Snapshot, q: z.infer<typeof viewInput> | Query) {
  const result = page(reviewRows(store, s, q), pinned(s, q));
  const run = q.runId ? s.runs.get(q.runId) : undefined;
  const notes: string[] | undefined =
    run?.status === "succeeded" ? JSON.parse(store.read(run.manifestHash!).toString("utf8")).notes : undefined;
  return {
    ...result,
    ...(notes?.length ? { notes } : {}),
    tipHash: s.tipHash,
    excludedRuns: [...s.runs.values()].filter((r) => r.status !== "succeeded").length,
  };
}

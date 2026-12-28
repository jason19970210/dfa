import { lstatSync, readdirSync } from "node:fs";
import { dirname, sep } from "node:path";
import type { z } from "zod";
import { DfaError, toDfaError } from "../contracts/errors.js";
import { canonicalJson, sha256Hex } from "../custody/canonical.js";
import { VerifiedEvidence } from "../evidence/VerifiedEvidence.js";
import { engineMetadata, operationFor, operations } from "../operations.js";
import { CaseStore, fail } from "./store.js";
import { countRows, referenceHashes, retained, verifyReferences, view } from "./rows.js";
import * as model from "./model.js";

export function showCase(s: model.Snapshot) {
  const { caseId, header, records, tipHash, registrationFailures } = s;
  return {
    caseId,
    ...header,
    records,
    tipHash,
    registrationFailures,
    evidence: [...s.evidence.values()],
    runs: [...s.runs.values()],
    findings: s.findings,
    tags: s.tags,
  };
}
export async function register(q: z.infer<typeof model.registration>, signal: AbortSignal) {
  const store = new CaseStore(q.caseId);
  return store.write(async () => {
    let evidence: model.Evidence;
    try {
      const { path, sha256, check } = await new VerifiedEvidence().prepare(q.path, {
        expectedSha256: q.expectedSha256,
        signal,
      });
      if (path.startsWith(dirname(store.dir) + sep))
        fail("case_path_invalid", "Do not register internal case objects as original evidence.");
      const st = lstatSync(path, { bigint: true });
      check();
      if (signal.aborted) throw new Error("backend_aborted: registration cancelled");
      evidence = {
        evidenceId: model.id("e"),
        kind: q.kind,
        target: q.target,
        sha256,
        path,
        size: Number(st.size),
        hashStatus: q.expectedSha256 ? "matched" : "established",
        acquired: q.acquired,
        registeredAt: new Date().toISOString(),
        observed: {
          device: String(st.dev),
          inode: String(st.ino),
          modifiedNs: String(st.mtimeNs),
          changedNs: String(st.ctimeNs),
        },
      };
    } catch (err) {
      store.append({ type: "registration_failed", errorCode: toDfaError(err).code });
      throw err;
    }
    const r = store.append({ type: "registered", evidence });
    return { caseId: q.caseId, ...evidence, tipHash: r.hash };
  });
}

export interface Output {
  engine: Record<string, unknown>;
  argv: string[];
  stdout?: Buffer | string;
  rows: Record<string, unknown>[];
  notes?: string[];
  file?: { bytes: Buffer; locator: string; displayName: string; deleted: boolean };
}
interface Context {
  store: CaseStore;
  state: model.Snapshot;
  evidence: model.Evidence;
  guard: VerifiedEvidence;
  path: string;
  signal: AbortSignal;
}
interface Invocation {
  caseId: string;
  evidenceId: string;
  operation: string;
}
function evidenceSource(store: CaseStore, evidence: model.Evidence) {
  // A derived item can only address its own content hash under this case.
  const path = evidence.parent ? store.path(evidence.sha256) : evidence.path;
  const guard = new VerifiedEvidence(evidence.parent ? store.objects : undefined);
  return { path, guard };
}

export async function execute(
  q: Invocation,
  version: string,
  signal: AbortSignal,
  worker: (ctx: Context) => Promise<Output>,
) {
  const store = new CaseStore(q.caseId);
  return store.write(async (state) => {
    const evidence = state.evidence.get(q.evidenceId);
    if (!evidence) fail("evidence_unknown", "Register evidence in this case first.");
    const runId = model.id("r");
    const start: model.Started = {
      runId,
      target: operations.get(q.operation)?.target ?? evidence.target,
      status: "running",
      startedAt: new Date().toISOString(),
      operation: q.operation,
      evidenceId: q.evidenceId,
    };
    store.append({ type: "started", run: start });
    let end: model.Completion;
    try {
      if (evidence.compromised)
        fail("evidence_compromised", "Changed evidence is unavailable. Register a new verified copy.");
      const { guard, path } = evidenceSource(store, evidence);
      const verified = await guard.prepare(path, { expectedSha256: evidence.sha256, signal });
      let output: Output;
      // A parser failure can itself be a symptom of a source changing.
      try {
        output = await worker({ store, state, evidence, guard, path: verified.path, signal });
      } finally {
        verified.check();
      }
      if (signal.aborted) throw new Error("backend_aborted: run cancelled before retention");
      const rows = countRows(output.rows);
      const outputHash = store.put(canonicalJson(output.rows));
      const stdoutHash = output.stdout === undefined ? undefined : store.put(output.stdout);
      let derived: model.Evidence | undefined;
      if (output.file) {
        const { bytes, locator, displayName, deleted } = output.file;
        const sha256 = store.put(bytes);
        derived = {
          evidenceId: model.id("e"),
          kind: "artifact_file",
          size: bytes.length,
          sha256,
          path: store.path(sha256),
          hashStatus: "derived",
          registeredAt: new Date().toISOString(),
          parent: { runId, evidenceId: evidence.evidenceId, locator, displayName, deleted },
        };
      }
      const endedAt = new Date().toISOString();
      const manifest = {
        schema: 1,
        caseId: q.caseId,
        runId,
        startedAt: start.startedAt,
        endedAt,
        invocation: q,
        evidenceSha256: evidence.sha256,
        outputHash,
        stdoutHash,
        rows,
        derivedSha256: derived?.sha256,
        engine: output.engine,
        argv: output.argv,
        notes: output.notes ?? [],
        dfa: version,
        node: process.version,
        host: process.platform,
        arch: process.arch,
      };
      const manifestHash = store.put(canonicalJson(manifest));
      verified.check();
      if (signal.aborted) throw new Error("backend_aborted: run cancelled before commit");
      end = { runId, status: "succeeded", endedAt, outputHash, stdoutHash, manifestHash, derived, rows };
    } catch (error) {
      const cause = toDfaError(error);
      const compromised = ["evidence_changed", "evidence_hash_mismatch"].includes(cause.code);
      const err = signal.aborted && !compromised ? new DfaError("backend_aborted", "backend", "Run cancelled.") : cause;
      if (compromised) store.append({ type: "compromised", evidenceId: evidence.evidenceId });
      store.append({
        type: "finished",
        run: {
          runId,
          status: err.code === "backend_aborted" ? "cancelled" : "failed",
          endedAt: new Date().toISOString(),
          errorCode: err.code,
        },
      });
      throw err;
    }
    // A failed append must never turn into a second, contradictory terminal event.
    store.append({ type: "finished", run: end });
    const after = store.snapshot();
    const first = view(store, after, { caseId: q.caseId, runId, limit: 50 });
    return {
      ...first,
      caseId: q.caseId,
      evidenceId: q.evidenceId,
      operation: q.operation,
      runId,
      status: end.status,
      rowsTotal: end.rows,
      outputHash: end.outputHash,
      manifestHash: end.manifestHash,
      derived: end.derived,
    };
  });
}
export function analyzeCase(q: z.infer<typeof model.runInput>, version: string, signal: AbortSignal) {
  return execute(q, version, signal, async ({ evidence, path, guard }) => {
    const opts = { signal, expectedSha256: evidence.sha256, domain: q.domain, pid: q.pid };
    const op = operationFor(q.operation, evidence.kind, evidence.target, opts);
    const engine = await engineMetadata(op, signal);
    const analysis = await op.run(guard, path, opts);
    if (!analysis.execution) throw new Error("backend_malformed_output: missing invocation information");
    return {
      ...analysis.execution,
      rows: analysis.rows,
      engine,
      notes:
        analysis.source.kind === "memory" ? (analysis.source.warnings ?? analysis.source.bannerSummary?.warnings) : [],
    };
  });
}
export async function addTag(q: z.infer<typeof model.tagInput>) {
  const { caseId, ...data } = q;
  const store = new CaseStore(caseId);
  return store.write((s) => {
    const [rowHash] = referenceHashes(store, s, [q.reference]);
    const tag = { ...data, rowHash, tagId: model.id("t") };
    const entry = store.append({ type: "tagged", tag });
    return { caseId, ...tag, tipHash: entry.hash };
  });
}
export async function addFinding(q: z.infer<typeof model.findingInput>) {
  const { caseId, ...data } = q;
  const store = new CaseStore(caseId);
  return store.write((s) => {
    const finding = { ...data, rowHashes: referenceHashes(store, s, q.references), findingId: model.id("f") };
    const entry = store.append({ type: "finding", finding });
    return { caseId, ...finding, tipHash: entry.hash };
  });
}
export function checkObjects(store: CaseStore, s: model.Snapshot) {
  const seen = new Set<string>();
  for (const r of s.runs.values()) {
    if (r.status !== "succeeded") continue;
    const meta = JSON.parse(store.read(r.manifestHash!).toString("utf8"));
    if (
      meta.schema !== 1 ||
      meta.invocation?.caseId !== s.caseId ||
      meta.startedAt !== r.startedAt ||
      meta.endedAt !== r.endedAt ||
      !Array.isArray(meta.argv) ||
      !meta.argv.every((item: unknown) => typeof item === "string") ||
      !meta.engine ||
      typeof meta.engine !== "object" ||
      meta.caseId !== s.caseId ||
      meta.runId !== r.runId ||
      meta.invocation.evidenceId !== r.evidenceId ||
      meta.evidenceSha256 !== s.evidence.get(r.evidenceId)?.sha256 ||
      meta.invocation.operation !== r.operation ||
      meta.outputHash !== r.outputHash ||
      meta.stdoutHash !== r.stdoutHash ||
      meta.derivedSha256 !== r.derived?.sha256 ||
      meta.rows !== r.rows ||
      countRows(retained(store, r)) !== r.rows
    )
      fail("case_integrity", "Run metadata or result count differs from the case journal.");
    seen.add(r.manifestHash!);
    seen.add(r.outputHash!);
    for (const extra of [r.stdoutHash, r.derived?.sha256]) {
      if (extra && !seen.has(extra)) {
        store.read(extra);
        seen.add(extra);
      }
    }
  }
  verifyReferences(store, s);
  const orphans = readdirSync(store.objects).filter((f) => !seen.has(f));
  return { objects: seen.size, unreferencedObjects: orphans.slice(0, 50), unreferencedCount: orphans.length };
}
async function verifySources(store: CaseStore, s: model.Snapshot, signal: AbortSignal) {
  const pending = new Map<string, () => void>();
  const errors: { evidenceId: string; code: string }[] = [];
  for (const ev of s.evidence.values()) {
    try {
      const { guard, path } = evidenceSource(store, ev);
      const { check } = await guard.prepare(path, { expectedSha256: ev.sha256, signal });
      pending.set(ev.evidenceId, check);
    } catch (error) {
      if (signal.aborted) throw error;
      errors.push({ evidenceId: ev.evidenceId, code: toDfaError(error).code });
    }
  }
  // A source checked early may have changed while a later source was hashed.
  for (const [evidenceId, check] of pending) {
    try {
      check();
    } catch (error) {
      errors.push({ evidenceId, code: toDfaError(error).code });
    }
  }
  return {
    checked: s.evidence.size,
    matched: s.evidence.size - errors.length,
    failed: errors.length,
    failures: errors.slice(0, 100),
    truncated: errors.length > 100,
  };
}

export async function verifyCase(q: z.infer<typeof model.verifyInput>, signal: AbortSignal) {
  const checks = {
    journal: false,
    runs: false,
    objectsAndCitations: false,
    sources: q.rehashSources ? "pending" : "unchecked",
  };
  try {
    const store = new CaseStore(q.caseId),
      s = store.snapshot(q.expectedTip);
    checks.journal = true;
    checks.runs = ![...s.runs.values()].some((r) => r.status === "running");
    const objects = checkObjects(store, s);
    checks.objectsAndCitations = true;
    const sourceCheck = q.rehashSources ? await verifySources(store, s, signal) : undefined;
    if (sourceCheck) checks.sources = sourceCheck.failed ? "failed" : "matched";
    if (store.snapshot().tipHash !== s.tipHash) {
      return {
        caseId: q.caseId,
        ok: false,
        checks,
        errorCode: "case_snapshot_changed",
        tipHash: s.tipHash,
        sourceCheck,
      };
    }
    const compromised = [...s.evidence.values()].filter((e) => e.compromised).map((e) => e.evidenceId);
    return {
      caseId: q.caseId,
      ok: checks.runs && !compromised.length && !sourceCheck?.failed,
      sourceCheck,
      errorCode: sourceCheck?.failures[0]?.code,
      checks,
      compromised,
      tipHash: s.tipHash,
      records: s.records,
      runs: s.runs.size,
      evidence: s.evidence.size,
      ...objects,
    };
  } catch (error) {
    if (signal.aborted) throw error;
    if (checks.objectsAndCitations && q.rehashSources) checks.sources = "failed";
    return { caseId: q.caseId, ok: false, checks, errorCode: toDfaError(error).code };
  }
}

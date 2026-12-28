import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import type { z } from "zod";
import { sha256Hex } from "../custody/canonical.js";
import { CaseStore, fail } from "./store.js";
import { checkObjects } from "./service.js";
import { key, reviewRows } from "./rows.js";
import { byTime, rowTimes, type TimeEntry } from "./timeline.js";
import type { exportInput, ReviewRow } from "./model.js";

const EXPORT_LIMIT = 24 * 1024 * 1024;
function tooLarge(): never {
  return fail(
    "case_export_too_large",
    "Export exceeds 24 MiB or 25,000 rows. Select a smaller set with a review label.",
  );
}
export function exportReview(q: z.infer<typeof exportInput>, version: string) {
  const store = new CaseStore(q.caseId);
  const s = store.snapshot(q.expectedTip);
  if ([...s.runs.values()].some((r) => r.status === "running"))
    fail("case_locked", "A run is active or requires interruption review before export.");
  const { objects, unreferencedCount } = checkObjects(store, s);
  const verification = { objects, unreferencedCount };
  const compromisedSources = [...s.evidence.values()].filter((e) => e.compromised).length;
  const rows: ReviewRow[] = [];
  const events: TimeEntry[] = [];
  let size = 0;
  for (const row of reviewRows(store, s, { label: q.label })) {
    const selected = q.label ? { ...row, labels: [q.label] } : row;
    const times = [...rowTimes(selected)];
    size += Buffer.byteLength(JSON.stringify(selected)) + Buffer.byteLength(JSON.stringify(times));
    if (rows.length >= 25000 || size > EXPORT_LIMIT) tooLarge();
    events.push(...times);
    rows.push(selected);
  }
  if (q.label && !rows.length) fail("case_empty_scope", "The review label did not select any rows.");
  events.sort(byTime);
  const included = new Set(rows.map(key));
  const runIds = new Set(rows.map((r) => r.runId));
  const evidenceIds = new Set(rows.map((r) => r.evidenceId));
  const runs = [...s.runs.values()]
    .filter((r) => !q.label || runIds.has(r.runId))
    .map((r) => {
      if (r.status !== "succeeded") return r;
      const { engine, notes, invocation } = JSON.parse(store.read(r.manifestHash!).toString("utf8"));
      // Keep the analysis scope, never the host arguments, in portable metadata.
      const parameters = Object.fromEntries(
        [
          "domain",
          "pid",
          "filesystem",
          "startSector",
          "sectorSize",
          "directoryId",
          "listingRunId",
          "fileId",
          "maxBytes",
        ]
          .filter((k) => Object.hasOwn(invocation, k))
          .map((k) => [k, invocation[k]]),
      );
      return { ...r, engine, notes, parameters, derived: r.derived?.evidenceId };
    });
  const evidence = [...s.evidence.values()]
    .filter((e) => !q.label || evidenceIds.has(e.evidenceId))
    .map((e) => ({
      evidenceId: e.evidenceId,
      kind: e.kind,
      target: e.target,
      name: e.parent?.displayName ?? basename(e.path),
      size: e.size,
      sha256: e.sha256,
      hashStatus: e.hashStatus,
      registeredAt: e.registeredAt,
      parent: e.parent,
      compromised: !!e.compromised,
      acquired: q.label ? undefined : e.acquired,
    }));
  const packet = {
    format: "dfa-review-v1",
    version,
    generatedAt: new Date().toISOString(),
    caseId: s.caseId,
    title: s.header.title,
    examiner: s.header.examiner,
    createdAt: s.header.createdAt,
    notes: q.label ? undefined : s.header.notes,
    scope: q.label ?? null,
    tipHash: s.tipHash,
    records: s.records,
    verification,
    registrationFailures: s.registrationFailures,
    compromisedSources,
    sourceVerification: "not_rehashed_at_export",
    failedRuns: [...s.runs.values()].filter((r) => r.status !== "succeeded").length,
    evidence,
    runs,
    rows,
    events,
    tags: s.tags.filter((t) => !q.label || t.label === q.label),
    findings: s.findings.filter((f) => f.references.every((ref) => included.has(key(ref)))),
    limits: [
      "DFA checked the journal links, referenced objects and row citations at export. Preserve the journal tip and this file’s digest separately.",
      "Export did not rehash external source files. Check their acquisition digests independently.",
      ...(compromisedSources
        ? ["The case includes evidence marked as changed. Review all affected results before use."]
        : []),
      "The examiner must check the origin of the evidence, clock offsets and the substance of each finding.",
      "A negative result is limited to the successful operations and input supplied. Desktop memory support depends on matching symbols.",
      "Timeline order uses reported times. Entries without supported offsets are shown separately. File timestamps and event times may reflect different clocks.",
      ...(q.label
        ? [
            "This selection omits unlabelled rows and findings with any reference outside the selection. Whole-run counts describe the original runs.",
          ]
        : []),
    ],
  };
  const json = JSON.stringify(packet);
  if (Buffer.byteLength(json) > EXPORT_LIMIT) tooLarge();
  const content = q.format === "html" ? render(json) : q.format === "csv" ? csv(rows) : json + "\n";
  if (Buffer.byteLength(content) > 32 * 1024 * 1024) tooLarge();
  if (store.snapshot().tipHash !== s.tipHash)
    fail("case_locked", "The case changed during export. Retry with a new checkpoint.");
  const output = store.exportFile(randomBytes(12).toString("hex") + "." + q.format, content);
  return {
    output,
    sha256: sha256Hex(content),
    caseId: q.caseId,
    records: s.records,
    tipHash: s.tipHash,
    rows: rows.length,
    events: events.length,
    scope: q.label ?? null,
    format: q.format,
    compromisedSources,
    failedRuns: packet.failedRuns,
    sourceVerification: packet.sourceVerification,
  };
}
function cell(value: string) {
  const protectedValue =
    /^[\s\u0000-\u001f]*[=+\-@＝＋－＠]/u.test(value) || /^[\t\r\n]/.test(value) ? "'" + value : value;
  return '"' + protectedValue.replaceAll('"', '""') + '"';
}
function csv(rows: ReviewRow[]) {
  return (
    [
      ["Run ID", "Evidence ID", "Operation", "Target", "Row path", "Row SHA-256", "Labels", "Fields JSON"],
      ...rows.map((r) => [
        r.runId,
        r.evidenceId,
        r.operation,
        r.target ?? "",
        r.rowPath.join("."),
        r.rowHash,
        r.labels.join(" | "),
        JSON.stringify(r.fields),
      ]),
    ]
      .map((r) => r.map(cell).join(","))
      .join("\r\n") + "\r\n"
  );
}
function render(json: string) {
  const template = readFileSync(new URL("../../viewer/review.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../../viewer/review.js", import.meta.url), "utf8").replaceAll("\r\n", "\n");
  const css = readFileSync(new URL("../../viewer/review.css", import.meta.url), "utf8");
  const hash = createHash("sha256").update(js).digest("base64");
  const data = json.replace(/[<>&\u2028\u2029]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  const values: Record<string, string> = { js, css, hash, data };
  return template.replace(/@@(js|css|hash|data)@@/g, (_, name) => values[name]);
}

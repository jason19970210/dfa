/** Produce a blind worksheet, deterministic fixtures and a separately measured DFA answer key. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const pinned = {
  "Atlas-desktop.ips": "107ca1cb81fa3fe83d7e6fcc1820191df11b20588ff4fe0541e21fc644b327c8",
  "Atlas-mobile.ips": "9b4826e285686bc8bc58b10f3fb702346c13523a49c6a750679bf09bc5b0b550",
  "application.xml": "8df0ad92820e650fe99a9058097c21511726df8365ecba8ad0c654802ede1b47",
  "catalog.ndjson": "59b303376d72bde827df56fd4412db4550ee78764c4cd8ba2498807e8fdc9dcc",
  "packages.txt": "ae32142c459dd4fa1e68e63362477ba65d87b0bd355a7e86284359bb7ff0a9f7",
  "load.ndjson": "7f7f68d14a53ccdadd63978baa9a8d5beef04d0cb89340d4de8e2f97f3ee5341",
};
const base = resolve(process.env.DFA_HOME || ".dfa");
mkdirSync(base, { recursive: true, mode: 0o700 });
const directory = mkdtempSync(join(base, "benchmark-"));
const inputs = join(directory, "inputs");
mkdirSync(inputs, { mode: 0o700 });
const save = (name, bytes, mode = 0o600) => writeFileSync(join(directory, name), bytes, { mode, flag: "wx" });
const json = (data) => JSON.stringify(data, null, 2) + "\n";
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const cli = fileURLToPath(new URL("../dist/main.js", import.meta.url));
const demo = fileURLToPath(new URL("../examples/demo.mjs", import.meta.url));
const invoke = (args, home) =>
  JSON.parse(
    execFileSync(process.execPath, args, {
      env: { ...process.env, DFA_HOME: home },
      timeout: 120000,
      encoding: "utf8",
    }),
  );
const elapsedMs = {};
async function timed(name, action) {
  const start = performance.now();
  const value = await action();
  (elapsedMs[name] ??= []).push(Number((performance.now() - start).toFixed(2)));
  return value;
}

// The five-platform inputs have known answers from the training scenario.
// The separate load workload must never alter the Atlas timeline.
const atlas = await timed("training", () => invoke([demo], directory));
const snapshot = invoke(
  [
    cli,
    "case",
    "export",
    JSON.stringify({
      caseId: atlas.caseId,
      expectedTip: atlas.tipHash,
      format: "json",
    }),
  ],
  atlas.home,
);
const packet = JSON.parse(readFileSync(snapshot.output, "utf8"));
const count = 30000;
const load = Array.from({ length: count }, (_, i) =>
  JSON.stringify({
    __REALTIME_TIMESTAMP: String(1735787045123456 + i * 1000000),
    _PID: String(1 + (i % 100)),
    MESSAGE: "Synthetic event " + i,
  }),
).join("\n");
for (const [name, expected] of Object.entries(pinned)) {
  const bytes = name === "load.ndjson" ? load : readFileSync(join(atlas.home, "exports-in", name));
  assert.equal(sha(bytes), expected, "Fixture differs from version 1: " + name);
  save(join("inputs", name), bytes, 0o400);
}
save("inputs.json", json(pinned));
save("INSTRUCTIONS.md", readFileSync(new URL("worksheet.md", import.meta.url)));

const checks = [];
function check(id, question, expected, observed) {
  checks.push({ id, question, expected, observed, pass: isDeepStrictEqual(expected, observed) });
}
const rows = (target) => packet.rows.filter((r) => r.target === target).map((r) => r.fields);
const [ios] = rows("ios"),
  [mac] = rows("macos");
const common = (field) => (ios[field] === mac[field] ? ios[field] : null);
check("A01", "What PID appears in the mobile crash report?", 304, ios.pid);
check("A02", "What PID appears in the desktop crash report?", 708, mac.pid);
check("A03", "Which bundle identifier do both crash reports share?", "org.example.atlas", common("bundleId"));
check("A04", "Which exception signal do both crash reports share?", "SIGABRT", common("signal"));
check(
  "A05",
  "What Windows event ID belongs to record 37?",
  "1017",
  rows("windows").find((e) => e.recordId === "37")?.eventId,
);
check(
  "A06",
  "How many Android package update times have no known offset?",
  4,
  packet.events.filter((e) => e.target === "android" && e.field === "lastUpdateTime" && !e.utc).length,
);
check(
  "A07",
  "What PID logged the retry of job 42 in catalog.ndjson?",
  "408",
  rows("linux").find((e) => e.message === "Index job 42 retried")?.pid,
);
check(
  "A08",
  "How many timestamps in Atlas have a known UTC instant? Count both times per crash.",
  54,
  packet.events.filter((e) => e.utc).length,
);
check(
  "A09",
  "What is the earliest Atlas UTC instant, preserving fractional seconds?",
  "2025-04-19T09:40:00.000374000Z",
  packet.events[0]?.utc,
);
check(
  "A10",
  "How many Windows events have provider Atlas Desktop?",
  6,
  rows("windows").filter((e) => e.provider === "Atlas Desktop").length,
);

const client = new Client({ name: "dfa-workload", version: "1" });
async function call(name, args, error) {
  const response = await client.callTool({ name, arguments: args }, undefined, { timeout: 90000 });
  if (error) {
    assert(response.isError);
    assert.equal(response.structuredContent?.error?.code, error);
    return error;
  }
  assert(!response.isError, JSON.stringify(response.content).slice(0, 300));
  assert.equal(response._meta?.provenance?.untrusted_content, true);
  return response.structuredContent;
}
let exportLimit, retainedBytes;
try {
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [cli, "serve"],
      env: { DFA_HOME: directory, DFA_EVIDENCE_DIR: inputs, DFA_PYTHON_BIN: process.env.DFA_PYTHON_BIN || "python3" },
    }),
  );
  const { caseId } = await call("dfa_case_create", { title: "Load exercise", examiner: "DFA Lab" });
  const { evidenceId } = await timed("register", () =>
    call("dfa_evidence_register", {
      caseId,
      path: join(inputs, "load.ndjson"),
      expectedSha256: pinned["load.ndjson"],
      target: "linux",
      kind: "artifact_file",
    }),
  );
  const { runId, rowsTotal } = await timed("analyze", () =>
    call("dfa_case_analyze", { caseId, evidenceId, operation: "dfa_linux_journal" }),
  );
  check("L01", "How many log records are in load.ndjson?", 30000, rowsTotal);
  const filter = { column: "message", equals: "Synthetic event 29717" };
  for (let pass = 0; pass < 3; pass++) {
    const search = await timed("search", () => call("dfa_case_search", { caseId, filter }));
    const timeline = await timed("timeline", () => call("dfa_timeline", { caseId, limit: 100 }));
    const page = await timed("latePage", () => call("dfa_result_view", { caseId, runId, offset: count - 1 }));
    assert.equal(search.total, 1);
    assert.equal(timeline.total, count);
    assert.equal(timeline.unresolved, 0);
    assert.equal(page.total, count);
    if (!pass) {
      check("L02", "Which one-based input line contains Synthetic event 29717?", 29718, search.items[0].fields.line);
      check("L03", "What is the final message in input order?", "Synthetic event 29999", page.items[0].fields.message);
    } else {
      assert.equal(search.items[0].fields.line, 29718);
      assert.equal(page.items[0].fields.message, "Synthetic event 29999");
    }
  }
  const hit = await call("dfa_timeline", { caseId, filter });
  check(
    "L04",
    "What is the UTC instant of Synthetic event 29717?",
    "2025-01-02T11:19:22.123456000Z",
    hit.items[0]?.utc,
  );
  const interval = await call("dfa_timeline", {
    caseId,
    from: "2025-01-02T03:04:15.123456Z",
    to: "2025-01-02T03:04:25.123456Z",
  });
  check(
    "L05",
    "Count records from 2025-01-02 03:04:15.123456 inclusive to 03:04:25.123456 exclusive UTC.",
    10,
    interval.total,
  );
  const pid = await call("dfa_case_search", { caseId, filter: { column: "pid", equals: "18" } });
  check("L06", "How many records have PID 18?", 300, pid.total);
  exportLimit = await call("dfa_case_export", { caseId, format: "html" }, "case_export_too_large");
  await call("dfa_case_tag", { caseId, label: "Selection", reference: { runId, rowPath: [count - 1] } });
  const verified = await timed("verify", () => call("dfa_case_verify", { caseId, rehashSources: true }));
  assert(verified.ok);
  const scoped = await timed("scopedExport", () =>
    call("dfa_case_export", {
      caseId,
      expectedTip: verified.tipHash,
      label: "Selection",
      format: "json",
    }),
  );
  const bytes = readFileSync(scoped.output);
  assert.equal(sha(bytes), scoped.sha256);
  assert.equal(scoped.rows, 1);
  assert.equal(JSON.parse(bytes).rows[0].fields.message, "Synthetic event 29999");
  const objects = join(directory, "cases", caseId, "objects");
  retainedBytes = readdirSync(objects).reduce((sum, name) => sum + statSync(join(objects, name)).size, 0);
} finally {
  await client.close();
}

for (const [name, hash] of Object.entries(pinned)) assert.equal(sha(readFileSync(join(inputs, name))), hash);
const worksheet = [
  [
    "Task",
    "Question",
    "Product",
    "Version",
    "Run",
    "Result",
    "Observed answer",
    "Elapsed seconds",
    "Reference",
    "Notes",
  ],
  ...checks.map(({ id, question }) => [id, question, "", "", "", "", "", "", "", ""]),
];
save(
  "worksheet.csv",
  worksheet.map((row) => row.map((v) => '"' + v.replaceAll('"', '""') + '"').join(",")).join("\r\n") + "\r\n",
);
save(
  "dfa-result.json",
  json({
    schema: "dfa-benchmark-v1",
    inputsSha256: sha(json(pinned)),
    generatedAt: new Date().toISOString(),
    runtime: { dfa: packet.version, node: process.version, platform: process.platform, arch: process.arch },
    checks,
    elapsedMs,
    exportLimit,
    retainedBytes,
  }),
);
const failed = checks.filter((c) => !c.pass).map((c) => c.id);
console.log(json({ directory, passed: checks.length - failed.length, failed }));
if (failed.length) process.exitCode = 1;

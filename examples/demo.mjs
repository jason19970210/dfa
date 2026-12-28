/** An offline training exercise. Every input is generated below. */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const base = resolve(process.env.DFA_HOME || ".dfa");
mkdirSync(base, { recursive: true, mode: 0o700 });
const home = mkdtempSync(join(base, "training-"));
const inputs = join(home, "exports-in");
mkdirSync(inputs, { mode: 0o700 });
const cli = fileURLToPath(new URL("../dist/main.js", import.meta.url));
const makeClient = async () => {
  const client = new Client({ name: "dfa-offline-demo", version: "1" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [cli, "serve"],
      env: {
        DFA_HOME: home,
        DFA_EVIDENCE_DIR: inputs,
        DFA_PYTHON_BIN: process.env.DFA_PYTHON_BIN || "python3",
      },
    }),
  );
  return client;
};
let client = await makeClient();
const call = async (name, args) => {
  const response = await client.callTool({ name, arguments: args });
  assert(!response.isError, JSON.stringify(response.content));
  assert.equal(response._meta.provenance.untrusted_content, true);
  return response.structuredContent;
};
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const start = Date.parse("2025-04-19T09:40:00.000Z");
const stamp = (seconds) => new Date(start + seconds * 1000).toISOString();
const bundle = "org.example.atlas";
const ips = (os, process, pid, seconds) =>
  [
    { os_version: os, bug_type: "309", timestamp: stamp(seconds), bundleID: bundle },
    { procName: process, pid, captureTime: stamp(seconds + 1), exception: { type: "EXC_CRASH", signal: "SIGABRT" } },
  ]
    .map((x) => JSON.stringify(x))
    .join("\n");
const packages = ["atlas", "notes", "reader", "viewer"]
  .map((app, i) =>
    [
      "  Package [org.example." + app + "] (demo):",
      "    userId=" + (10022 + i),
      "    versionName=2.4." + i,
      "    lastUpdateTime=2025-04-19 09:4" + i + ":10",
    ].join("\n"),
  )
  .join("\n");
const journal = Array.from({ length: 32 }, (_, i) => {
  const messages = ["Index job queued", "Catalog opened", "Import batch completed", "Catalog closed"];
  const seconds = i * 41 + Math.floor(i / 5) * 35;
  return JSON.stringify({
    __REALTIME_TIMESTAMP: String((start + seconds * 1000) * 1000 + 374),
    _PID: "408",
    _HOSTNAME: "archive-01",
    _SYSTEMD_UNIT: "catalog.service",
    _COMM: "catalog",
    MESSAGE:
      i === 0
        ? "Catalog service started"
        : i === 6
          ? "Index job 42 retried"
          : i === 31
            ? "Batch summary saved"
            : messages[i % 4],
    PRIORITY: i === 6 ? "4" : "6",
  });
}).join("\n");
const events = Array.from({ length: 18 }, (_, i) => {
  const provider = ["Atlas Desktop", "Catalog Sync", "Print Service"][i % 3];
  return `<Event><System><Provider Name="${provider}"/><EventID>${1000 + i}</EventID><TimeCreated SystemTime="${stamp(11 + i * 79)}"/><Channel>Application</Channel><Computer>LAB-01</Computer><EventRecordID>${i + 20}</EventRecordID></System></Event>`;
}).join("");
try {
  const { caseId } = await call("dfa_case_create", {
    title: "Atlas · Training case",
    examiner: "DFA Lab",
    notes: "Synthetic training records. This exercise contains no acquired device data.",
  });
  const analyze = async (target, name, operation, bytes, rows) => {
    const path = join(inputs, name);
    writeFileSync(path, bytes, { flag: "wx", mode: 0o400 });
    const { evidenceId } = await call("dfa_evidence_register", {
      caseId,
      path,
      kind: "artifact_file",
      target,
      expectedSha256: hash(bytes),
      acquired: { by: "DFA Lab", tool: "Synthetic fixture generator", source: "Training export" },
    });
    const result = await call("dfa_case_analyze", { caseId, evidenceId, operation });
    assert.equal(result.rowsTotal, rows);
    assert.equal(hash(readFileSync(path)), hash(bytes));
    return result.runId;
  };
  const ios = await analyze(
    "ios",
    "Atlas-mobile.ips",
    "dfa_ios_crash",
    ips("iPhone OS 17.5", "Atlas Mobile", 304, 29),
    1,
  );
  const android = await analyze("android", "packages.txt", "dfa_android_packages", "Packages:\n" + packages, 4);
  const mac = await analyze(
    "macos",
    "Atlas-desktop.ips",
    "dfa_macos_crash",
    ips("macOS 14.5", "Atlas Desktop", 708, 63),
    1,
  );
  const windows = await analyze(
    "windows",
    "application.xml",
    "dfa_windows_events",
    "<Events>" + events + "</Events>",
    18,
  );
  const linux = await analyze("linux", "catalog.ndjson", "dfa_linux_journal", journal, 32);
  const ref = (runId, row = 0) => ({ runId, rowPath: [row] });
  const tag = (reference, label, note) => call("dfa_case_tag", { caseId, reference, label, note });
  await tag(ref(ios), "Crash review", "Compare the bundle identifier with the desktop report.");
  await tag(ref(mac), "Crash review", "Review the exception and capture time.");
  await tag(ref(android), "Clock review", "The export omits the UTC offset.");
  await tag(ref(windows), "Sequence", "First recorded event in the application export.");
  await tag(ref(linux, 6), "Sequence", "The catalog job recorded a retry.");
  const comparison = await call("dfa_case_correlate", {
    caseId,
    left: { runId: ios, column: "bundleId" },
    right: { runId: mac, column: "bundleId" },
  });
  assert.equal(comparison.items[0].value, bundle);
  const finding = (text, limitation, references) =>
    call("dfa_case_finding", { caseId, kind: "observation", text, limitation, references });
  await finding(
    "Both crash reports record the bundle identifier org.example.atlas and signal SIGABRT.",
    "The shared identifier and signal do not establish a common cause.",
    [ref(ios), ref(mac)],
  );
  await finding(
    "The package record for org.example.atlas contains a local update time.",
    "No UTC offset was recorded. This update cannot be ordered against the crash reports.",
    [ref(android)],
  );
  await client.close();
  client = await makeClient();
  const timeline = await call("dfa_timeline", { caseId });
  assert.equal(timeline.total, 58);
  assert.equal(timeline.unresolved, 4);
  const check = await call("dfa_case_verify", { caseId, rehashSources: true, expectedTip: timeline.tipHash });
  assert(check.ok);
  const save = (format, label) => call("dfa_case_export", { caseId, format, label, expectedTip: check.tipHash });
  const report = await save("html");
  const scoped = await save("json", "Crash review");
  const packet = JSON.parse(readFileSync(scoped.output));
  assert.equal(packet.findings.length, 1);
  assert.equal(scoped.rows, 2);
  assert.equal(report.rows, 56);
  assert.equal(hash(readFileSync(report.output)), report.sha256);
  console.log(
    JSON.stringify(
      {
        home,
        caseId,
        evidence: check.evidence,
        runs: check.runs,
        rows: report.rows,
        events: report.events,
        unresolved: timeline.unresolved,
        tipHash: check.tipHash,
        review: report.output,
        sha256: report.sha256,
        selection: scoped.output,
      },
      null,
      2,
    ),
  );
} finally {
  await client.close();
}

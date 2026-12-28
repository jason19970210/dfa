import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
  symlinkSync,
  copyFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterAll, afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { createServer } from "../server/index.js";
import { tempDir } from "../testing/tempDir.js";
import { ARTIFACT_TOOLS, type ArtifactOperation } from "./catalog.js";

let root: string;
let home: string;
let client: Client;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "dfa-inputs-"));
  execFileSync(process.env.DFA_PYTHON_BIN ?? "python3", ["-I", "-B", resolve("src/testing/make_artifacts.py"), root]);
});
afterAll(() => rmSync(root, { recursive: true, force: true }));
beforeEach(async () => {
  home = tempDir("dfa-offline-");
  vi.stubEnv("DFA_HOME", home);
  vi.stubEnv("DFA_EVIDENCE_DIR", root);
  vi.stubEnv("DFA_VOL_BIN", join(home, "missing"));
  vi.stubEnv("DFA_CUSTODY_LOG", undefined);
  vi.stubEnv("DFA_REPORT_DIR", undefined);
  const [a, b] = InMemoryTransport.createLinkedPair();
  await createServer().connect(b);
  client = new Client({ name: "artifacts", version: "1" });
  await client.connect(a);
});
afterEach(async () => {
  await client.close();
  vi.unstubAllEnvs();
});
async function call(name: string, args: Record<string, unknown> = {}) {
  return CallToolResultSchema.parse(await client.callTool({ name, arguments: args }));
}
const samples: Record<ArtifactOperation, [string, Record<string, unknown>]> = {
  ios_browser_history: [
    "History.db",
    { browserFamily: "safari", visitId: "12", visitedAt: "2025-01-02T03:04:05.125000Z" },
  ],
  android_browser_history: [
    "History",
    { browserFamily: "chromium", host: "example.org", visitedAt: "2025-01-02T03:04:05.123456Z" },
  ],
  macos_browser_history: ["History.db", { browserFamily: "safari", url: "https://example.org:8443/index" }],
  windows_browser_history: [
    "History",
    { browserFamily: "chromium", url: "https://example.org:8443/index", locationRedacted: true },
  ],
  linux_browser_history: [
    "places.sqlite",
    { browserFamily: "firefox", visitId: "12", visitedAt: "2025-01-02T03:04:05.123456Z" },
  ],
  ios_backup_info: ["Info.plist", { productType: "iPhone14,3", productVersion: "17.5" }],
  ios_backup_apps: ["Info.plist", { bundleId: "org.example.reader" }],
  ios_backup_files: ["Manifest.db", { domain: "HomeDomain", relativePath: "Library/item-0" }],
  ios_crash: ["ios.ips", { process: "Reader", pid: 104, exceptionType: "EXC_CRASH" }],
  macos_crash: ["macos.ips", { process: "Reader", signal: "SIGABRT" }],
  macos_launchd: ["launch.plist", { label: "org.example.job", program: "/bin/example", runAtLoad: true }],
  macos_system_info: ["SystemVersion.plist", { productVersion: "14.5", buildVersion: "23F79" }],
  android_bugreport_info: ["bugreport.zip", { model: "Demo device", release: "14", securityPatch: "2025-02-05" }],
  android_packages: ["bugreport.txt", { packageName: "org.example.app", versionName: "7.3.1", versionCode: "731" }],
  android_crashes: ["bugreport.zip", { process: "org.example.app", pid: 4242, thread: "main" }],
  windows_events: ["events.xml", { provider: "Example", eventId: "4624", recordId: "18446744073709551595" }],
  linux_os_release: ["os-release", { id: "example", versionId: "13" }],
  linux_journal: ["journal.json", { unit: "demo.service", message: "started", realtimeUs: "1735787045000000" }],
};

it.each(Object.keys(samples) as ArtifactOperation[])(
  "analyzes %s with custody, privacy controls and no Volatility",
  async (key) => {
    const [file, expected] = samples[key];
    const path = join(root, file);
    const before = readFileSync(path);
    const hash = createHash("sha256").update(before).digest("hex");
    const res = await call("dfa_" + key, { path, expectedSha256: hash });
    expect(res.isError, JSON.stringify(res.content).slice(0, 500)).toBeFalsy();
    expect(res.structuredContent).toMatchObject({
      target: ARTIFACT_TOOLS[key].target,
      kind: "artifact",
      parser: key,
      evidenceSha256: hash,
      custodySeq: 1,
      provenance: { untrusted_content: true },
    });
    expect((res.structuredContent!.rows as unknown[])[0]).toMatchObject(expected);
    expect(JSON.stringify(res)).not.toContain("sensitive");
    if (key === "android_packages") expect(res.structuredContent?.rowsTotal).toBe(2);
    expect(readFileSync(path)).toEqual(before);
    const verify = await call("dfa_custody_verify", { expectedTip: res.structuredContent?.custodyHash });
    expect(verify.structuredContent).toMatchObject({ ok: true, records: 1 });
    const log = JSON.parse(readFileSync(join(home, "custody.jsonl"), "utf8"));
    expect(log).toMatchObject({
      tool: "artifact." + key,
      evidenceHash: hash,
      detail: { target: ARTIFACT_TOOLS[key].target },
    });
    expect(log.detail).not.toHaveProperty("rows");
  },
);

it("reports an available reader even if Volatility is missing", async () => {
  expect((await call("dfa_doctor")).structuredContent).toMatchObject({
    volatility3: { ok: false },
    artifactReader: { ok: true, format: "dfa-artifacts-v1" },
  });
});

it("distinguishes backup dates and encrypted metadata from content", async () => {
  const meta = await call("dfa_ios_backup_info", { path: join(root, "Manifest.plist") });
  expect(meta.structuredContent?.rows).toMatchObject([
    { encrypted: true, source: "Manifest.plist", productType: "iPhone14,3" },
  ]);
  expect(JSON.stringify(meta)).not.toContain("sensitive");
  const status = await call("dfa_ios_backup_info", { path: join(root, "Status.plist") });
  expect(status.structuredContent?.rows).toMatchObject([{ snapshotState: "finished", fullBackup: true }]);
});

it("pages one read-only backup snapshot and applies an exact domain filter", async () => {
  const path = join(root, "Manifest.db");
  const entries = readdirSync(root).sort();
  const first = await call("dfa_ios_backup_files", { path, domain: "HomeDomain" });
  expect(first.structuredContent).toMatchObject({
    domain: "HomeDomain",
    rowsTotal: 201,
    rowsShown: 200,
    next: { custodySeq: 1, offset: 200 },
  });
  const last = await call("dfa_result_page", first.structuredContent!.next as Record<string, unknown>);
  expect(last.structuredContent).toMatchObject({
    rows: [{ relativePath: "Library/item-200" }],
    target: "ios",
    domain: "HomeDomain",
    custodySeq: 1,
  });
  const none = await call("dfa_ios_backup_files", { path, domain: "Home%" });
  expect(none.structuredContent?.rowsTotal).toBe(0);
  expect(readdirSync(root).sort()).toEqual(entries);
  const report = await call("dfa_report_generate", {
    caseId: "filtered",
    examiner: "test",
    output: "filtered.html",
    findings: [],
  });
  const html = readFileSync(report.structuredContent!.report as string, "utf8");
  expect(html).toContain("domain filter=&quot;HomeDomain&quot;");
  expect(html).toContain("domain filter=&quot;Home%&quot;");
});

it.each([
  ["dfa_ios_browser_history", "History"],
  ["dfa_android_browser_history", "History.db"],
  ["dfa_windows_browser_history", "view.sqlite"],
  ["dfa_macos_browser_history", "mixed.sqlite"],
  ["dfa_linux_browser_history", "invalid.sqlite"],
  ["dfa_ios_backup_files", "Info.plist"],
  ["dfa_ios_backup_apps", "SystemVersion.plist"],
  ["dfa_ios_crash", "macos.ips"],
  ["dfa_macos_crash", "ios.ips"],
  ["dfa_macos_launchd", "Info.plist"],
  ["dfa_android_bugreport_info", "unsafe.zip"],
  ["dfa_android_crashes", "os-release"],
  ["dfa_android_packages", "events.xml"],
  ["dfa_windows_events", "os-release"],
  ["dfa_linux_journal", "os-release"],
])("rejects %s with invalid input %s and records no success", async (name, file) => {
  const r = await call(name, { path: join(root, file) });
  expect(r.isError).toBe(true);
  expect(r.structuredContent).toMatchObject({ error: { code: "artifact_invalid" } });
  expect(existsSync(join(home, "custody.jsonl"))).toBe(false);
});

it("refuses SQLite sidecar ambiguity and never writes to it", async () => {
  const path = join(root, "WAL test #1.db");
  copyFileSync(join(root, "Manifest.db"), path);
  writeFileSync(path + "-wal", "original");
  expect((await call("dfa_ios_backup_files", { path })).structuredContent).toMatchObject({
    error: { code: "artifact_invalid" },
  });
  expect(readFileSync(path + "-wal", "utf8")).toBe("original");
});

it("enforces containment and expected hashes before parsing", async () => {
  const path = join(root, "Info.plist");
  const mock = join(home, "other.plist");
  copyFileSync(path, mock);
  const alias = join(root, "outside.plist");
  symlinkSync(mock, alias);
  const denied = await call("dfa_ios_backup_info", { path: alias });
  expect(denied.structuredContent).toMatchObject({ error: { code: "evidence_outside_root" } });
  const mismatch = await call("dfa_ios_backup_info", { path, expectedSha256: "f".repeat(64) });
  expect(mismatch.structuredContent).toMatchObject({ error: { code: "evidence_hash_mismatch" } });
  expect(existsSync(join(home, "custody.jsonl"))).toBe(false);
});

it("discards a partial journal if a later record fails", async () => {
  const path = join(root, "partial.json");
  writeFileSync(path, readFileSync(join(root, "journal.json"), "utf8") + "{");
  const res = await call("dfa_linux_journal", { path });
  expect(res.structuredContent).toMatchObject({ error: { code: "artifact_invalid" } });
  expect(existsSync(join(home, "custody.jsonl"))).toBe(false);
});

it("rejects DTDs in event exports", async () => {
  const path = join(root, "unsupported.xml");
  writeFileSync(path, "<!DOCTYPE Event><Event><System><EventID>1</EventID></System></Event>");
  expect((await call("dfa_windows_events", { path })).structuredContent).toMatchObject({
    error: { code: "artifact_invalid" },
  });
});

it("reports the correct files, targets and limitations for mixed evidence", async () => {
  for (const name of [
    "ios_backup_info",
    "android_packages",
    "macos_launchd",
    "windows_events",
    "linux_journal",
  ] as const) {
    const result = await call("dfa_" + name, { path: join(root, samples[name][0]) });
    expect(result.isError).toBeFalsy();
  }
  const report = await call("dfa_report_generate", {
    caseId: "mixed",
    examiner: "Tester",
    output: "mixed.html",
    findings: [{ id: "F1", observation: "Inventory", limitation: "Synthetic", evidence: [1, 2, 3, 4, 5] }],
  });
  expect(report.structuredContent).toMatchObject({ chainOk: true, custodyRecords: 5 });
  const html = readFileSync(join(home, "reports", "mixed.html"), "utf8");
  for (const file of ["Info.plist", "bugreport.txt", "launch.plist", "events.xml", "journal.json"])
    expect(html).toContain(file);
  for (const label of ["iOS", "Android", "macOS", "Windows", "Linux"]) expect(html).toContain(label);
  expect(html).not.toContain("Source image");
  expect(html).not.toContain("sensitive");
});

it("pairs interleaved Android crash records only with consistent writer PIDs", async () => {
  const path = join(root, "multi-process.log");
  writeFileSync(
    path,
    [
      "03-01 11:22:10.321  4242  4242 E AndroidRuntime: FATAL EXCEPTION: main",
      "03-01 11:22:10.322  1001  1002 E AndroidRuntime: FATAL EXCEPTION: worker",
      "03-01 11:22:10.323  3000  3000 E AndroidRuntime: Process: unrelated, PID: 1001",
      "03-01 11:22:10.324  1001  1002 E AndroidRuntime: Process: org.example.second, PID: 1001",
      "03-01 11:22:10.325  4242  4242 E AndroidRuntime: Process: org.example.first, PID: 4242",
      "E/AndroidRuntime( 501): FATAL EXCEPTION: background",
      "E/AndroidRuntime( 502): Process: unrelated, PID: 502",
      "--------- beginning of crash",
      "E/AndroidRuntime( 501): Process: stale, PID: 501",
    ].join("\n"),
  );
  const res = await call("dfa_android_crashes", { path });
  expect(res.structuredContent?.rows).toEqual([
    {
      line: 1,
      writerPid: 4242,
      thread: "main",
      logTime: "03-01 11:22:10.321",
      process: "org.example.first",
      pid: 4242,
      processLine: 5,
    },
    {
      line: 2,
      writerPid: 1001,
      thread: "worker",
      logTime: "03-01 11:22:10.322",
      process: "org.example.second",
      pid: 1001,
      processLine: 4,
    },
    { line: 6, writerPid: 501, thread: "background" },
  ]);
});

it("keeps per-user Android package dates separate from package-level records", async () => {
  const path = join(root, "packages.txt");
  writeFileSync(
    path,
    [
      "Packages:",
      "  Package [org.example.reader] (001):",
      "    versionName=5",
      "    User 0: installed=true",
      "      firstInstallTime=2024-11-22 13:44:22",
      "    User 10: installed=true",
      "      firstInstallTime=2025-11-22 13:44:22",
      "Hidden system packages:",
      "  Package [org.example.hidden] (002):",
      "    versionName=4",
    ].join("\n"),
  );
  const res = await call("dfa_android_packages", { path });
  expect(res.structuredContent?.rows).toEqual([{ packageName: "org.example.reader", line: 2, versionName: "5" }]);
});

it("streams multi-chunk XML without leaking event payloads or accepting partial exports", async () => {
  const path = join(root, "large.xml");
  const event = (id: number) =>
    `<Event><System><EventID>${id}</EventID></System><EventData><Data>${"sensitive".repeat(8192)}</Data></EventData></Event>`;
  writeFileSync(path, `<Events>${event(1)}${event(2)}</Events>`);
  const valid = await call("dfa_windows_events", { path });
  expect(valid.structuredContent?.rows).toEqual([{ eventId: "1" }, { eventId: "2" }]);
  writeFileSync(path, `<Events>${event(1)}<Event><System/></Event></Events>`);
  expect((await call("dfa_windows_events", { path })).structuredContent).toMatchObject({
    error: { code: "artifact_invalid" },
  });
  expect((await call("dfa_custody_verify")).structuredContent).toMatchObject({ ok: true, records: 1 });
});

it("checks the documented input limit before hashing files", async () => {
  const path = join(root, "oversized-release");
  writeFileSync(path, "ID=example\n" + "x".repeat(1024 * 1024));
  const res = await call("dfa_linux_os_release", { path, expectedSha256: "0".repeat(64) });
  expect(res.structuredContent).toMatchObject({ error: { code: "evidence_too_large" } });
  expect(existsSync(join(home, "custody.jsonl"))).toBe(false);
});

it("omits binary journal messages and preserves exact microsecond timestamps", async () => {
  const path = join(root, "non-text.json");
  writeFileSync(path, '{"__REALTIME_TIMESTAMP":9007199254740993,"MESSAGE":[0,1,2]}\n');
  const res = await call("dfa_linux_journal", { path });
  expect(res.structuredContent?.rows).toEqual([{ realtimeUs: "9007199254740993", line: 1, messageOmitted: true }]);
});

it("rejects malformed Apple plists without reflecting sensitive contents", async () => {
  const path = join(root, "malformed.plist");
  writeFileSync(
    path,
    '<?xml version="1.0"?><plist version="1.0"><dict><key>Product Type</key><string>sensitive</dict>',
  );
  const res = await call("dfa_ios_backup_info", { path });
  expect(res.structuredContent).toMatchObject({ error: { code: "artifact_invalid" } });
  expect(JSON.stringify(res)).not.toContain("sensitive");
});

it("rejects unsupported filters and untrusted SQL fragments remain literal domain names", async () => {
  const path = join(root, "Manifest.db");
  const invalid = await call("dfa_ios_backup_files", { path, sql: "SELECT 1" });
  expect(invalid.isError).toBe(true);
  const valid = await call("dfa_ios_backup_files", { path, domain: "HomeDomain' OR 'a' = 'a" });
  expect(valid.structuredContent).toMatchObject({ rowsTotal: 0, custodySeq: 1 });
});
it("retains duplicate visits, integer precision, missing URLs and the clock basis without copying credentials, queries or titles", async () => {
  const path = join(root, "History");
  const result = await call("dfa_windows_browser_history", { path });
  expect(result.structuredContent).toMatchObject({
    rowsTotal: 5,
    rows: [
      {
        visitId: "1",
        rawVisitTime: "13380260645123456",
        timeBasis: "microseconds since 1601-01-01 UTC",
        visitedAt: "2025-01-02T03:04:05.123456Z",
      },
      { visitId: "2", visitedAt: "2025-01-02T03:04:05.123457Z" },
      { visitId: "3", locationStatus: "missing", timeStatus: "unavailable" },
      { visitId: "4", locationStatus: "omitted" },
      { visitId: "9007199254740993" },
    ],
  });
  expect(JSON.stringify(result)).not.toContain("sensitive");
  expect(JSON.stringify(result)).not.toContain("name:");
  expect(JSON.stringify(result)).not.toContain("?q");
  expect((result.structuredContent!.rows as any[])[2]).not.toHaveProperty("visitedAt");
});

it("refuses browser sidecars and never replays a WAL into the original database", async () => {
  const path = join(root, "browser copy.db");
  copyFileSync(join(root, "places.sqlite"), path);
  writeFileSync(path + "-wal", "synthetic");
  const res = await call("dfa_linux_browser_history", { path });
  expect(res.structuredContent).toMatchObject({ error: { code: "artifact_invalid" } });
  expect(readFileSync(path + "-wal", "utf8")).toBe("synthetic");
});

it("joins visits from different browser schemas with raw timestamp attribution in the timeline", async () => {
  const { caseId } = (await call("dfa_case_create", { title: "History", examiner: "Lab" })).structuredContent!;
  async function run(target: string, name: string) {
    const { evidenceId } = (
      await call("dfa_evidence_register", { caseId, path: join(root, name), kind: "artifact_file", target })
    ).structuredContent!;
    return (await call("dfa_case_analyze", { caseId, evidenceId, operation: "dfa_" + target + "_browser_history" }))
      .structuredContent!.runId;
  }
  const left = await run("android", "History");
  const right = await run("linux", "places.sqlite");
  const result = await call("dfa_case_correlate", {
    caseId,
    left: { runId: left, column: "host" },
    right: { runId: right, column: "host" },
  });
  expect(result.structuredContent).toMatchObject({
    total: 1,
    items: [{ value: "example.org", leftTotal: 3, rightTotal: 1 }],
  });
  const timeline = await call("dfa_timeline", { caseId, limit: 1 });
  expect(timeline.structuredContent).toMatchObject({
    total: 5,
    rowsWithoutTimestamp: 1,
    items: [
      {
        meaning: "Browser visit",
        original: "13380260645123456",
        basis: "microseconds since 1601-01-01 UTC",
        utc: "2025-01-02T03:04:05.123456000Z",
      },
    ],
  });
});

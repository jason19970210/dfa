import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  readFileSync,
  statSync,
  writeFileSync,
  readdirSync,
  symlinkSync,
  appendFileSync,
} from "node:fs";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { beforeEach, afterEach, expect, it, vi } from "vitest";
import { createServer } from "../server/index.js";
import { tempDir } from "../testing/tempDir.js";
import { makeFakeVol } from "../testing/fakeVol.js";

let home: string, root: string, path: string, client: Client;
async function connect() {
  const [a, b] = InMemoryTransport.createLinkedPair();
  await createServer().connect(b);
  client = new Client({ name: "case-review", version: "1" });
  await client.connect(a);
}
async function call(name: string, args: Record<string, unknown> = {}, code?: string) {
  const r = CallToolResultSchema.parse(await client.callTool({ name, arguments: args }));
  if (code) {
    expect(r.isError, name).toBe(true);
    expect(r.structuredContent, name).toMatchObject({ error: { code } });
  } else {
    expect(r.isError, JSON.stringify(r.content).slice(0, 400)).toBeFalsy();
    expect(r._meta?.provenance).toMatchObject({ untrusted_content: true });
  }
  return r.structuredContent as Record<string, any>;
}
const digest = (file: string) => createHash("sha256").update(readFileSync(file)).digest("hex");
const create = async () =>
  (await call("dfa_case_create", { title: "Test investigation", examiner: "Examiner" })).caseId as string;
const input = () => ({ path, kind: "artifact_file", target: "linux" });
const sample = async () => {
  const caseId = await create();
  const { evidenceId } = await call("dfa_evidence_register", { caseId, ...input(), expectedSha256: digest(path) });
  const args = { caseId, evidenceId, operation: "dfa_linux_journal" };
  const { runId } = await call("dfa_case_analyze", args);
  return { ...args, runId };
};
beforeEach(async () => {
  home = tempDir("dfa-cases-");
  root = tempDir("dfa-evidence-");
  vi.stubEnv("DFA_HOME", home);
  vi.stubEnv("DFA_EVIDENCE_DIR", root);
  vi.stubEnv("DFA_REPORT_DIR", undefined);
  vi.stubEnv("DFA_CUSTODY_LOG", undefined);
  vi.stubEnv("DFA_VOL_BIN", join(root, "absent"));
  path = join(root, "journal.ndjson");
  writeFileSync(
    path,
    [
      { __REALTIME_TIMESTAMP: "1735787045123456", _PID: "12", MESSAGE: "Review item <script>throw 'unsafe'</script>" },
      { __REALTIME_TIMESTAMP: "1735787045123455", _PID: "42", MESSAGE: "Second record" },
    ]
      .map((x) => JSON.stringify(x))
      .join("\n"),
  );
  await connect();
});
afterEach(async () => {
  await client.close();
  vi.unstubAllEnvs();
});

it("registers cases independently, records expected hashes and reopens verified results", async () => {
  const { caseId, runId, evidenceId } = await sample();
  const before = await call("dfa_case_verify", { caseId });
  expect(before).toMatchObject({ ok: true, runs: 1, evidence: 1 });
  expect((await call("dfa_case_list")).cases[0]).toMatchObject({ caseId });
  const dir = join(home, "cases", caseId);
  expect(statSync(dir).mode & 0o777).toBe(0o700);
  expect(statSync(join(dir, "journal.jsonl")).mode & 0o777).toBe(0o600);
  expect(existsSync(join(home, "custody.jsonl"))).toBe(false);
  await client.close();
  vi.stubEnv("DFA_PYTHON_BIN", "/absent");
  await connect();
  const other = await create();
  await call("dfa_result_view", { caseId: other, runId }, "run_not_found");
  const result = await call("dfa_result_view", { caseId, runId, limit: 1 });
  expect(result).toMatchObject({ total: 2, items: [{ rowPath: [0], evidenceId, fields: { pid: "12" } }] });
  const last = await call("dfa_result_view", result.next);
  expect(last).toMatchObject({ items: [{ rowPath: [1], fields: { pid: "42" } }] });
  expect((await call("dfa_case_verify", { caseId, expectedTip: before.tipHash })).ok).toBe(true);
  const c = await call("dfa_case_show", { caseId });
  expect(c.evidence[0]).toMatchObject({ sha256: digest(path), hashStatus: "matched" });
  expect(c.runs[0]).toMatchObject({ runId, status: "succeeded", rows: 2 });
});

it("refuses a mismatched digest, unsupported operation or type, and rehashed evidence changes", async () => {
  const caseId = await create();
  await call("dfa_evidence_register", { caseId, ...input(), expectedSha256: "0".repeat(64) }, "evidence_hash_mismatch");
  expect((await call("dfa_case_show", { caseId })).evidence).toHaveLength(0);
  const { evidenceId } = await call("dfa_evidence_register", { caseId, ...input() });
  const args = { caseId, evidenceId, operation: "dfa_linux_journal" };
  await call("dfa_case_analyze", { ...args, operation: "dfa_volatility_linux_pslist" }, "evidence_kind_mismatch");
  await call("dfa_case_analyze", { ...args, operation: "dfa_windows_events" }, "target_mismatch");
  await call("dfa_case_analyze", { ...args, pid: 12 }, "unsupported_filter");
  writeFileSync(path, "changed");
  await call("dfa_case_analyze", args, "evidence_hash_mismatch");
  await call("dfa_case_analyze", args, "evidence_compromised");
  const c = await call("dfa_case_show", { caseId });
  expect(c.evidence[0].compromised).toBe(true);
  expect(c.runs.every((r: any) => r.status === "failed")).toBe(true);
  expect(await call("dfa_case_verify", { caseId })).toMatchObject({
    ok: false,
    checks: { journal: true },
    compromised: [evidenceId],
  });
});

it("keeps unsuccessful runs and prevents citations to missing rows and failed runs", async () => {
  const { caseId, runId } = await sample();
  const { evidenceId } = await call("dfa_evidence_register", { caseId, path, kind: "artifact_file", target: "ios" });
  await call("dfa_case_analyze", { caseId, evidenceId, operation: "dfa_ios_backup_info" }, "artifact_invalid");
  const failed = (await call("dfa_case_show", { caseId })).runs.at(-1);
  expect(failed).toMatchObject({ status: "failed", errorCode: "artifact_invalid" });
  const common = { caseId, kind: "observation", text: "Example", limitation: "One export only" };
  for (const ref of [
    { runId, rowPath: [99] },
    { runId: failed.runId, rowPath: [0] },
  ]) {
    await call("dfa_case_finding", { ...common, references: [ref] }, "case_citation_invalid");
  }
  await call("dfa_case_finding", { ...common, references: [{ runId, rowPath: [1] }] });
  expect((await call("dfa_case_show", { caseId })).findings).toHaveLength(1);
});

it("retains nested row paths, full-width addresses, filters and integrity after an engine exits", async () => {
  const vol = makeFakeVol();
  const image = join(root, "raw.img");
  copyFileSync(vol.image, image);
  vol.setOutput('[{"PID":7,"__children":[{"PID":9,"Address":18446744073709551615}]}]');
  await client.close();
  vi.stubEnv("DFA_VOL_BIN", vol.bin);
  await connect();
  const caseId = await create();
  const { evidenceId } = await call("dfa_evidence_register", {
    caseId,
    path: image,
    kind: "memory_image",
    target: "windows",
  });
  const { runId } = await call("dfa_case_analyze", { caseId, evidenceId, operation: "dfa_volatility_pstree" });
  const results = await call("dfa_result_view", { caseId, runId, filter: { column: "PID", equals: 9 } });
  expect(results).toMatchObject({
    total: 1,
    items: [{ rowPath: [0, 0], fields: { PID: 9, Address: "18446744073709551615" } }],
  });
  expect((await call("dfa_result_view", { caseId, runId })).total).toBe(2);
  const { runs } = await call("dfa_case_show", { caseId });
  const blob = join(home, "cases", caseId, "objects", runs[0].outputHash);
  expect(statSync(blob).mode & 0o777).toBe(0o600);
  appendFileSync(blob, "!");
  await call("dfa_result_view", { caseId, runId }, "case_integrity");
  expect((await call("dfa_case_verify", { caseId })).ok).toBe(false);
  await call("dfa_case_export", { caseId, format: "html" }, "case_integrity");
});

it("prevents new writes to torn journals and refuses symlinked case roots", async () => {
  const { caseId } = await sample();
  const file = join(home, "cases", caseId, "journal.jsonl");
  appendFileSync(file, '{"seq":');
  const before = digest(file);
  expect((await call("dfa_case_verify", { caseId })).ok).toBe(false);
  await call("dfa_evidence_register", { caseId, ...input() }, "custody_corrupt");
  expect(digest(file)).toBe(before);
  await client.close();
  const newHome = tempDir("dfa-symlinked-");
  symlinkSync(root, join(newHome, "cases"));
  vi.stubEnv("DFA_HOME", newHome);
  await connect();
  const entries = readdirSync(root);
  await call("dfa_case_create", { title: "a", examiner: "b" }, "case_path_invalid");
  expect(readdirSync(root)).toEqual(entries);
});

it("mixes export timestamps without host timezone assumptions, preserves sub-millisecond ordering, and joins exact values", async () => {
  const { caseId, runId } = await sample();
  const file = join(root, "events.xml");
  writeFileSync(
    file,
    '<Events><Event><System><Provider Name="Example"/><EventID>42</EventID><TimeCreated SystemTime="2025-01-02T11:04:05.1234555+08:00"/></System></Event></Events>',
  );
  const { evidenceId } = await call("dfa_evidence_register", {
    caseId,
    path: file,
    kind: "artifact_file",
    target: "windows",
  });
  const win = await call("dfa_case_analyze", { caseId, evidenceId, operation: "dfa_windows_events" });
  const first = await call("dfa_timeline", { caseId, limit: 2 });
  expect(first.total).toBe(3);
  expect(first.items).toMatchObject([
    { runId, rowPath: [1], utc: "2025-01-02T03:04:05.123455000Z", precision: "microsecond" },
    { runId: win.runId, utc: "2025-01-02T03:04:05.123455500Z", original: "2025-01-02T11:04:05.1234555+08:00" },
  ]);
  expect((await call("dfa_timeline", first.next)).items).toMatchObject([
    { runId, rowPath: [0], utc: "2025-01-02T03:04:05.123456000Z" },
  ]);
  const window = await call("dfa_timeline", {
    caseId,
    from: "2025-01-02T03:04:05.1234555Z",
    to: "2025-01-02T03:04:05.123456Z",
  });
  expect(window.total).toBe(1);
  const joined = await call("dfa_case_correlate", {
    caseId,
    left: { runId, column: "pid" },
    right: { runId: win.runId, column: "eventId" },
  });
  expect(joined.items).toMatchObject([
    { value: "42", left: [{ runId, rowPath: [1] }], right: [{ runId: win.runId, rowPath: [0] }] },
  ]);
  expect((await call("dfa_case_search", { caseId, query: "SECOND RECORD" })).total).toBe(1);
  await call("dfa_case_tag", { caseId, reference: { runId, rowPath: [1] }, label: "Lead", note: "Check clock drift" });
  expect((await call("dfa_case_search", { caseId, label: "Lead" })).items).toMatchObject([
    { runId, rowPath: [1], labels: ["Lead"] },
  ]);
  expect((await call("dfa_case_search", { caseId, filter: { column: "pid", equals: 42 } })).total).toBe(0);
});

it("leaves wall times without a zone unresolved and never places them in UTC intervals", async () => {
  const caseId = await create();
  const file = join(root, "package.txt");
  writeFileSync(file, "Packages:\n  Package [org.test] (a):\n    lastUpdateTime=2025-01-01 10:02:03\n");
  const { evidenceId } = await call("dfa_evidence_register", {
    caseId,
    path: file,
    kind: "artifact_file",
    target: "android",
  });
  await call("dfa_case_analyze", { caseId, evidenceId, operation: "dfa_android_packages" });
  const events = await call("dfa_timeline", { caseId });
  expect(events.unresolved).toBe(1);
  expect(events.items[0].original).toBe("2025-01-01 10:02:03");
  expect(events.items[0]).not.toHaveProperty("utc");
  const range = await call("dfa_timeline", { caseId, from: "2024-01-01T00:00:00Z" });
  expect(range).toMatchObject({ total: 0, unresolved: 1 });
});

it("reassembles a retained row with multibyte content across restarts", async () => {
  const caseId = await create();
  const message = "📅 報告".repeat(9000);
  writeFileSync(path, JSON.stringify({ __REALTIME_TIMESTAMP: "1", MESSAGE: message }));
  const { evidenceId } = await call("dfa_evidence_register", { caseId, ...input() });
  let res = await call("dfa_case_analyze", { caseId, evidenceId, operation: "dfa_linux_journal" });
  let payload = "";
  expect(res.rowFragment).toBeTruthy();
  await client.close();
  vi.stubEnv("DFA_PYTHON_BIN", "/absent");
  await connect();
  while (true) {
    payload += res.rowFragment;
    if (!res.next) break;
    expect(res.next.fragmentOffset).toBeGreaterThan(0);
    res = await call("dfa_result_view", res.next);
  }
  expect(JSON.parse(payload).fields.message).toBe(message);
});

it("exports scoped portable reviews with verified citations, insulated data and CSV formula protection", async () => {
  const { caseId, runId } = await sample();
  const ref = { runId, rowPath: [0] };
  await call("dfa_case_tag", { caseId, reference: ref, label: "Important", note: "Time checked" });
  await call("dfa_case_finding", {
    caseId,
    kind: "hypothesis",
    text: "=UNTRUSTED </script>",
    limitation: "No independent clock",
    references: [ref],
  });
  const exportReview = (format: string) => call("dfa_case_export", { caseId, format, label: "Important" });
  const first = await exportReview("html");
  const html = readFileSync(first.output, "utf8");
  expect(html).toContain("Content-Security-Policy");
  expect(html).toContain("default-src 'none'");
  expect(html).not.toContain("<script>throw 'unsafe'");
  expect(html).not.toContain("=UNTRUSTED </script>");
  expect(html).not.toContain("Second record");
  expect(html).not.toContain(root);
  expect(html).toContain(runId);
  expect(digest(first.output)).toBe(first.sha256);
  expect(statSync(first.output).mode & 0o777).toBe(0o600);
  const second = await exportReview("html");
  expect(first.output).not.toBe(second.output);
  const data = JSON.parse(readFileSync((await exportReview("json")).output, "utf8"));
  expect(data.rows).toHaveLength(1);
  expect(data.findings).toHaveLength(1);
  expect(data.tags[0].note).toBe("Time checked");
  const csv = readFileSync((await exportReview("csv")).output, "utf8");
  expect(csv).toContain(runId);
  expect(csv).not.toContain(',"=UNTRUSTED');
  expect(csv).not.toContain("Second record");
});

it("rejects internal objects from another case even when the root is unrestricted", async () => {
  const { caseId } = await sample();
  const other = await create();
  const { runs } = await call("dfa_case_show", { caseId });
  vi.stubEnv("DFA_EVIDENCE_DIR", undefined);
  const file = join(home, "cases", caseId, "objects", runs[0].outputHash);
  await call("dfa_evidence_register", { caseId: other, path: file, kind: "artifact_file" }, "case_path_invalid");
  expect((await call("dfa_case_show", { caseId: other })).registrationFailures).toBe(1);
});

it("blocks concurrent writers and reclaims only a matching case and journal lock from a dead local PID", async () => {
  const { hostname } = await import("node:os");
  const { CaseStore } = await import("./store.js");
  const { caseId, evidenceId } = await sample();
  const store = new CaseStore(caseId);
  const lock = join(store.dir, "writer.lock");
  const journalLock = join(store.dir, "journal.jsonl.lock");
  const args = { caseId, ...input() };
  await store.write(async () => {
    await call("dfa_evidence_register", args, "case_locked");
    store.append({
      type: "started",
      run: {
        runId: "r_" + "8".repeat(24),
        evidenceId,
        operation: "dfa_linux_journal",
        startedAt: new Date().toISOString(),
        status: "running",
      },
    });
  });
  expect((await call("dfa_case_verify", { caseId })).ok).toBe(false);
  const pid = 2_000_000_000;
  writeFileSync(lock, JSON.stringify({ pid, host: "different-host" }));
  await call("dfa_evidence_register", args, "case_locked");
  writeFileSync(lock, JSON.stringify({ pid, host: hostname() }));
  writeFileSync(journalLock, String(pid));
  await call("dfa_evidence_register", args);
  expect(existsSync(lock)).toBe(false);
  expect(existsSync(journalLock)).toBe(false);
  const after = await call("dfa_case_show", { caseId });
  expect(after.runs.at(-1)).toMatchObject({ status: "interrupted", errorCode: "interrupted" });
  expect((await call("dfa_case_verify", { caseId })).ok).toBe(true);
});

it("detects valid-prefix rollback within a process and checks externally saved tips", async () => {
  const { caseId, runId } = await sample();
  const journal = join(home, "cases", caseId, "journal.jsonl");
  const prefix = readFileSync(journal);
  const tagged = await call("dfa_case_tag", { caseId, label: "Investigate", reference: { runId, rowPath: [0] } });
  writeFileSync(journal, prefix);
  expect((await call("dfa_case_verify", { caseId, expectedTip: tagged.tipHash })).ok).toBe(false);
  expect((await call("dfa_case_verify", { caseId })).ok).toBe(false);
  await call("dfa_evidence_register", { caseId, ...input() }, "custody_corrupt");
});

it("compares registered digests against an explicit set and preserves each occurrence", async () => {
  const { caseId, evidenceId } = await sample();
  const copy = join(root, "independent-copy");
  copyFileSync(path, copy);
  const { evidenceId: other } = await call("dfa_evidence_register", { caseId, ...input(), path: copy });
  const unique = join(root, "unique");
  writeFileSync(unique, "another source");
  await call("dfa_evidence_register", { caseId, ...input(), path: unique });
  const wanted = digest(path);
  const groups = await call("dfa_case_hash_lookup", { caseId });
  expect(groups).toMatchObject({
    total: 1,
    duplicateGroups: 1,
    items: [{ sha256: wanted, occurrences: 2, sources: [{ evidenceId }, { evidenceId: other }] }],
  });
  const result = await call("dfa_case_hash_lookup", {
    caseId,
    hashes: [wanted.toUpperCase(), wanted, "0".repeat(64), digest(unique)],
    limit: 1,
  });
  expect(result).toMatchObject({ total: 2, requested: 3, unmatched: 1, items: [{ sha256: wanted, occurrences: 2 }] });
  expect((await call("dfa_case_hash_lookup", result.next)).items).toMatchObject([
    { sha256: digest(unique), occurrences: 1 },
  ]);
  expect(JSON.stringify(result.items)).not.toContain(root);
  const isolated = await call("dfa_case_hash_lookup", { caseId: await create(), hashes: [wanted] });
  expect(isolated).toMatchObject({ total: 0, unmatched: 1 });
});

it("pins each continuation to the original case snapshot to prevent cross-page drift", async () => {
  const { caseId, runId } = await sample();
  const requests = [
    ["dfa_case_search", { caseId, limit: 1 }],
    ["dfa_result_view", { caseId, runId, limit: 1 }],
    ["dfa_timeline", { caseId, limit: 1 }],
  ] as const;
  const cursors = await Promise.all(
    requests.map(async ([name, q]) => {
      const page = await call(name, q);
      expect(page.next.expectedTip).toBe(page.tipHash);
      return [name, page.next] as const;
    }),
  );
  await call("dfa_case_tag", { caseId, label: "Follow up", reference: { runId, rowPath: [0] } });
  for (const [name, q] of cursors) await call(name, q, "case_snapshot_changed");
  expect((await call("dfa_case_search", { caseId })).total).toBe(2);
});

it("marks aborted runs without leaving a published output or an active writer", async () => {
  const { caseId, evidenceId } = await sample();
  const { execute } = await import("./service.js");
  const ctrl = new AbortController();
  const query = { caseId, evidenceId, operation: "dfa_linux_journal" };
  await expect(
    execute(query, "test", ctrl.signal, async () => {
      ctrl.abort();
      return { engine: {}, argv: [], stdout: "not retained", rows: [{ message: "ignored" }] };
    }),
  ).rejects.toMatchObject({ code: "backend_aborted" });
  const shown = await call("dfa_case_show", { caseId });
  const last = shown.runs.at(-1);
  expect(last).toMatchObject({ status: "cancelled", errorCode: "backend_aborted" });
  expect(last).not.toHaveProperty("outputHash");
  expect((await call("dfa_case_verify", { caseId })).unreferencedCount).toBe(0);
  await call("dfa_case_analyze", query);
});

it("identifies a source changed between registration and a failed engine return", async () => {
  const { caseId, evidenceId } = await sample();
  const { execute } = await import("./service.js");
  const query = { caseId, evidenceId, operation: "dfa_linux_journal" };
  await expect(
    execute(query, "test", new AbortController().signal, async () => {
      writeFileSync(path, "new bytes");
      throw new Error("backend_failed: parser failed");
    }),
  ).rejects.toMatchObject({ code: "evidence_changed" });
  const shown = await call("dfa_case_show", { caseId });
  expect(shown.evidence[0].compromised).toBe(true);
  expect(shown.runs.at(-1)).toMatchObject({ status: "failed", errorCode: "evidence_changed" });
});

it("carries a missing IPv6 warning from the analysis into reopened pages and the review", async () => {
  const vol = makeFakeVol();
  const image = join(root, "linux.img");
  copyFileSync(vol.image, image);
  const row = { Family: "AF_INET6", "Source Addr": "::1", "Destination Addr": null };
  vol.setOutput(JSON.stringify([row]));
  vi.stubEnv("DFA_VOL_BIN", vol.bin);
  const caseId = await create();
  const { evidenceId } = await call("dfa_evidence_register", {
    caseId,
    path: image,
    kind: "memory_image",
    target: "linux",
  });
  const { runId, notes } = await call("dfa_case_analyze", {
    caseId,
    evidenceId,
    operation: "dfa_volatility_linux_sockstat",
  });
  expect(notes).toEqual([expect.stringMatching(/1 .*IPv6.*Linux host/)]);
  await client.close();
  await connect();
  expect(await call("dfa_result_view", { caseId, runId })).toMatchObject({ notes, items: [{ fields: row }] });
  const { output } = await call("dfa_case_export", { caseId, format: "json" });
  const packet = JSON.parse(readFileSync(output, "utf8"));
  expect(packet.runs[0].notes).toEqual(notes);
  expect(packet.rows[0].fields).toEqual(row);
  expect((await call("dfa_case_verify", { caseId, rehashSources: true })).ok).toBe(true);
}, 15000);

it("retains the exact analysis filter in review metadata without disclosing the host command line", async () => {
  const vol = makeFakeVol();
  const image = join(root, "memory.img");
  copyFileSync(vol.image, image);
  vol.setOutput('[{"PID":42,"__children":[]}]');
  vi.stubEnv("DFA_VOL_BIN", vol.bin);
  const caseId = await create();
  const { evidenceId } = await call("dfa_evidence_register", {
    caseId,
    path: image,
    kind: "memory_image",
    target: "windows",
  });
  const { runId } = await call("dfa_case_analyze", {
    caseId,
    evidenceId,
    operation: "dfa_volatility_dlllist",
    pid: 42,
  });
  const review = await call("dfa_case_export", { caseId, format: "json" });
  const data = JSON.parse(readFileSync(review.output, "utf8"));
  expect(data.runs[0]).toMatchObject({ runId, parameters: { pid: 42 }, engine: { method: "windows.dlllist" } });
  expect(JSON.stringify(data)).not.toContain(vol.bin);
  expect(JSON.stringify(data)).not.toContain(root);
});

it("shows redacted scope and failures without including hidden notes, other labels or partial findings", async () => {
  const { caseId, runId } = await sample();
  const ref1 = { runId, rowPath: [0] },
    ref2 = { runId, rowPath: [1] };
  await call("dfa_case_tag", { caseId, label: "+SUM(1,2)", reference: ref1 });
  await call("dfa_case_tag", { caseId, label: "hidden-label", reference: ref1, note: "confidential tag" });
  await call("dfa_case_finding", {
    caseId,
    references: [ref1, ref2],
    text: "confidential observation",
    kind: "interpretation",
    limitation: "uses two rows",
  });
  const select = (format: string) => call("dfa_case_export", { caseId, format, label: "+SUM(1,2)" });
  const csv = readFileSync((await select("csv")).output, "utf8");
  expect(csv).toContain('"\'+SUM(1,2)"');
  for (const format of ["html", "json", "csv"]) {
    const text = readFileSync((await select(format)).output, "utf8");
    expect(text).not.toContain("hidden-label");
    expect(text).not.toContain("confidential");
    expect(text).not.toContain("Second record");
  }
});

it("discloses integrity warnings for compromised sources in a labelled selection", async () => {
  const { caseId, runId, evidenceId } = await sample();
  await call("dfa_case_tag", { caseId, label: "share", reference: { runId, rowPath: [0] } });
  const other = await call("dfa_evidence_register", { caseId, ...input() });
  writeFileSync(path, "changed");
  await call(
    "dfa_case_analyze",
    { caseId, evidenceId: other.evidenceId, operation: "dfa_linux_journal" },
    "evidence_hash_mismatch",
  );
  const file = await call("dfa_case_export", { caseId, format: "json", label: "share" });
  const data = JSON.parse(readFileSync(file.output, "utf8"));
  expect(data.evidence.map((x: any) => x.evidenceId)).toEqual([evidenceId]);
  expect(data.compromisedSources).toBe(1);
  expect(data.failedRuns).toBe(1);
  expect(data.sourceVerification).toBe("not_rehashed_at_export");
});
it("reports each failing original by ID and finishes checking the other sources", async () => {
  const { caseId, evidenceId } = await sample();
  const second = join(root, "second.json");
  const third = join(root, "third.json");
  copyFileSync(path, second);
  copyFileSync(path, third);
  const { evidenceId: modified } = await call("dfa_evidence_register", { caseId, ...input(), path: second });
  const { evidenceId: valid } = await call("dfa_evidence_register", { caseId, ...input(), path: third });
  const before = await call("dfa_case_verify", { caseId });
  const { unlinkSync } = await import("node:fs");
  unlinkSync(path);
  writeFileSync(second, "changed");
  const verification = await call("dfa_case_verify", { caseId, expectedTip: before.tipHash, rehashSources: true });
  expect(verification).toMatchObject({
    ok: false,
    tipHash: before.tipHash,
    checks: { journal: true, runs: true, objectsAndCitations: true, sources: "failed" },
    sourceCheck: {
      checked: 3,
      matched: 1,
      failed: 2,
      failures: [
        { evidenceId, code: "evidence_not_found" },
        { evidenceId: modified, code: "evidence_hash_mismatch" },
      ],
    },
  });
  expect(JSON.stringify(verification)).not.toContain(root);
  expect(JSON.stringify(verification.sourceCheck.failures)).not.toContain(valid);
  expect((await call("dfa_case_verify", { caseId })).tipHash).toBe(before.tipHash);
});

it("invalidates a rehash result if the case changes during verification", async () => {
  const { caseId, runId } = await sample();
  const { VerifiedEvidence } = await import("../evidence/VerifiedEvidence.js");
  const { verifyCase, addTag } = await import("./service.js");
  const original = VerifiedEvidence.prototype.prepare;
  const replacement = vi.spyOn(VerifiedEvidence.prototype, "prepare").mockImplementationOnce(async function (
    this: InstanceType<typeof VerifiedEvidence>,
    ...args
  ) {
    const result = await original.call(this, ...args);
    await addTag({ caseId, reference: { runId, rowPath: [0] }, label: "During verification" });
    return result;
  });
  try {
    const verification = await verifyCase({ caseId, rehashSources: true }, new AbortController().signal);
    expect(verification).toMatchObject({ ok: false, errorCode: "case_snapshot_changed" });
  } finally {
    replacement.mockRestore();
  }
});

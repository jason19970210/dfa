import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tempDir } from "../testing/tempDir.js";
import { makeFakeVol } from "../testing/fakeVol.js";
import { VOLATILITY_PLUGINS } from "../volatility3/plugins.js";
import { createServer } from "./index.js";

async function connect() {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await createServer().connect(serverTransport);
  const client = new Client({ name: "targets-test", version: "1" });
  await client.connect(clientTransport);
  onTestFinished(() => client.close());
  return client;
}

describe("forensic targets", () => {
  beforeEach(() => {
    vi.stubEnv("DFA_HOME", tempDir("dfa-targets-"));
    vi.stubEnv("DFA_CUSTODY_LOG", undefined);
    vi.stubEnv("DFA_EVIDENCE_DIR", undefined);
    vi.stubEnv("DFA_REPORT_DIR", undefined);
  });
  afterEach(() => vi.unstubAllEnvs());

  it("discovers five evidence targets with no installed backend and no log writes", async () => {
    vi.stubEnv("DFA_VOL_BIN", "/missing/vol");
    vi.stubEnv("DFA_PYTHON_BIN", "/missing/python");
    const client = await connect();
    const { tools } = await client.listTools();
    const res = CallToolResultSchema.parse(await client.callTool({ name: "dfa_targets", arguments: {} }));
    expect(res.isError).toBeFalsy();
    const targets = res.structuredContent?.targets as {
      id: string;
      start: string;
      memoryStart?: string;
      memoryTools: string[];
      artifactTools: { name: string }[];
    }[];
    expect(targets.map((t) => t.id).sort()).toEqual(["android", "ios", "linux", "macos", "windows"]);
    const { caseTools, diskTools } = res.structuredContent as { caseTools: string[]; diskTools: string[] };
    expect(caseTools).toContain("dfa_case_create");
    expect(diskTools).toContain("dfa_disk_partitions");
    const listed = [
      ...caseTools,
      ...diskTools,
      ...targets.flatMap((t) => [...t.memoryTools, ...t.artifactTools.map((a) => a.name)]),
    ];
    const analysis = tools.filter(
      (tool) =>
        !["dfa_doctor", "dfa_targets", "dfa_result_page", "dfa_report_generate", "dfa_custody_verify"].includes(
          tool.name,
        ),
    );
    expect(listed.sort()).toEqual(analysis.map((t) => t.name).sort());
    for (const t of targets) {
      expect(t.artifactTools.map((a) => a.name)).toContain(t.start);
      if (t.id === "ios" || t.id === "android") expect(t.memoryTools).toEqual([]);
      else expect(t.memoryTools).toContain(t.memoryStart);
    }
    expect(existsSync(join(process.env.DFA_HOME!, "custody.jsonl"))).toBe(false);
  });

  it("limits the catalog to one requested target", async () => {
    const r = await (await connect()).callTool({ name: "dfa_targets", arguments: { target: "ios" } });
    expect(r.structuredContent).toMatchObject({ targets: [{ id: "ios", label: "iOS", memoryTools: [] }] });
    expect(r.structuredContent).not.toHaveProperty("requirements.memory");
  });

  it.each(["ios", "android"])("only requires the artifact reader for %s", async (target) => {
    const vol = makeFakeVol();
    vi.stubEnv("DFA_VOL_BIN", vol.bin);
    const r = await (await connect()).callTool({ name: "dfa_doctor", arguments: { target } });
    expect(r.structuredContent).toMatchObject({ ok: true, target, artifactReader: { ok: true } });
    expect(r.structuredContent).not.toHaveProperty("volatility3");
    expect(existsSync(join(vol.dir, "argv.json"))).toBe(false);
  });

  it("keeps memory tools functional when the artifact backend is missing", async () => {
    const vol = makeFakeVol();
    vi.stubEnv("DFA_VOL_BIN", vol.bin);
    vi.stubEnv("DFA_PYTHON_BIN", join(vol.dir, "absent"));
    const client = await connect();
    const r = await client.callTool({ name: "dfa_doctor", arguments: { target: "windows" } });
    expect(r.structuredContent).toMatchObject({ ok: false, volatility3: { ok: true }, artifactReader: { ok: false } });
    const info = await client.callTool({ name: "dfa_volatility_info", arguments: { image: vol.image } });
    expect(info.structuredContent).toMatchObject({ target: "windows", custodySeq: 1 });
  });

  it("identifies missing plugins only for the requested platform", async () => {
    const vol = makeFakeVol(Object.values(VOLATILITY_PLUGINS).filter((name) => name !== "mac.pslist"));
    vi.stubEnv("DFA_VOL_BIN", vol.bin);
    const client = await connect();
    const mac = await client.callTool({ name: "dfa_doctor", arguments: { target: "macos" } });
    expect(mac.structuredContent).toMatchObject({
      ok: false,
      volatility3: { ok: false, plugins: { missing: ["mac.pslist"] } },
    });
    const linux = await client.callTool({ name: "dfa_doctor", arguments: { target: "linux" } });
    expect(linux.structuredContent).toMatchObject({ ok: true, volatility3: { ok: true, plugins: { missing: [] } } });
    expect(vol.lastArgv()).toEqual(["--offline", "--help"]);
  });

  it("keeps mixed and unexpected banners visible across result pages and in reports", async () => {
    const vol = makeFakeVol();
    vi.stubEnv("DFA_VOL_BIN", vol.bin);
    const client = await connect();
    const rows = [
      ...Array.from({ length: 200 }, (_, Offset) => ({ Offset, Banner: "Linux version 6.8.0" })),
      { Offset: 200, Banner: "ntoskrnl.pdb|123456789ABC|1" },
    ];
    vol.setOutput(JSON.stringify(rows));
    const res = CallToolResultSchema.parse(
      await client.callTool({ name: "dfa_volatility_macos_info", arguments: { image: vol.image } }),
    );
    const summary = {
      counts: { linux: 200, darwin: 0, windowsPdb: 1, other: 0 },
      expected: "darwin",
      warnings: [expect.stringMatching(/No Darwin/), expect.stringMatching(/Multiple OS/)],
    };
    expect(res.structuredContent).toMatchObject({ target: "macos", rowsTotal: 201, bannerSummary: summary });
    const last = await client.callTool({
      name: "dfa_result_page",
      arguments: res.structuredContent!.next as Record<string, unknown>,
    });
    expect(last.structuredContent).toMatchObject({ bannerSummary: summary, rows: [rows[200]] });
    const report = CallToolResultSchema.parse(
      await client.callTool({
        name: "dfa_report_generate",
        arguments: { caseId: "mixed", examiner: "test", output: "mixed.html", findings: [] },
      }),
    );
    const html = readFileSync(report.structuredContent!.report as string, "utf8");
    expect(html).toContain("No Darwin");
    expect(html).toContain("Multiple OS");
  });

  it("uses mac.* engine arguments and applies only supported PID filters", async () => {
    const vol = makeFakeVol();
    vi.stubEnv("DFA_VOL_BIN", vol.bin);
    const client = await connect();
    const args = { image: vol.image, pid: 42 };
    const result = await client.callTool({ name: "dfa_volatility_macos_pslist", arguments: args });
    expect(result.structuredContent).toMatchObject({ target: "macos", plugin: "mac.pslist", pid: 42, custodySeq: 1 });
    expect(vol.lastArgv().slice(-3)).toEqual(["mac.pslist", "--pid", "42"]);
    expect(vol.lastArgv()).toContain("--offline");
    const bad = await client.callTool({ name: "dfa_volatility_macos_pstree", arguments: args });
    expect(bad.isError).toBe(true);
  });
});

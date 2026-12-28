import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runCommand } from "../process/runCommand.js";
import { VOLATILITY_PLUGINS } from "./Volatility3Client.js";

const bin = process.env.DFA_VOL_BIN;
describe.skipIf(!bin)("real Volatility 3", () => {
  let home: string;
  beforeAll(() => {
    home = mkdtempSync(join(tmpdir(), "dfa-stdio-"));
  });
  afterAll(() => rmSync(home, { recursive: true, force: true }));

  it("lists the complete allow-list in vol --help", async () => {
    const { stdout } = await runCommand(bin!, ["--offline", "--help"], {
      timeoutMs: 60_000,
      env: { ...process.env, XDG_CACHE_HOME: home },
    });
    const available = stdout.split("\n").map((line) => line.trim().split(/\s+/, 1)[0]);
    const missing = Object.values(VOLATILITY_PLUGINS).filter(
      (plugin) => !available.some((name) => name === plugin || name.startsWith(plugin + ".")),
    );
    expect(missing).toEqual([]);
  }, 65_000);

  it.each([
    [
      "linux",
      "Linux version 6.8.0-31-generic (test@dfa) (gcc test) #31-Ubuntu SMP PREEMPT_DYNAMIC Thu Apr 18 14:19:15 UTC 2024",
    ],
    ["macos", "Darwin Kernel Version 23.5.0: Wed May 01 12:00:00 PDT 2024; root:xnu-10063.121.3~5/RELEASE_X86_64"],
  ])(
    "recovers a synthetic %s banner over stdio, verifies custody and writes a report",
    async (target, banner) => {
      const caseHome = join(home, target);
      const bytes = Buffer.concat([Buffer.alloc(65536), Buffer.from(banner + "\n"), Buffer.alloc(65536)]);
      const hash = createHash("sha256").update(bytes).digest("hex");
      const image = join(home, target + " test image.mem");
      writeFileSync(image, bytes);
      const client = new Client({ name: "dfa-smoke", version: "1" });
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: ["--import", "tsx", resolve("src/main.ts"), "serve"],
        env: {
          DFA_VOL_BIN: bin!,
          DFA_PYTHON_BIN: process.env.DFA_PYTHON_BIN ?? "python3",
          DFA_HOME: caseHome,
          DFA_EVIDENCE_DIR: home,
        },
      });
      try {
        await client.connect(transport);
        const call = async (name: string, args: Record<string, unknown>) => {
          const result = CallToolResultSchema.parse(await client.callTool({ name, arguments: args }));
          expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
          const block = result.content[0];
          if (block.type !== "text") throw new Error("Missing JSON text");
          expect(JSON.parse(block.text)).toEqual(result.structuredContent);
          return result.structuredContent as Record<string, unknown>;
        };
        expect(await call("dfa_doctor", {})).toMatchObject({ ok: true });
        const info = await call(`dfa_volatility_${target}_info`, { image, expectedSha256: hash });
        expect(info).toMatchObject({
          target,
          imageSha256: hash,
          custodySeq: 1,
          rows: [{ Banner: banner, Offset: 65536 }],
          bannerSummary: { counts: { [target === "macos" ? "darwin" : "linux"]: 1 }, warnings: [] },
          provenance: { untrusted_content: true },
        });
        expect(await call("dfa_custody_verify", { expectedTip: info.custodyHash })).toMatchObject({
          ok: true,
          records: 1,
        });
        const report = await call("dfa_report_generate", {
          output: "test.html",
          caseId: "synthetic",
          examiner: "DFA test",
          findings: [{ id: "F1", observation: banner, evidence: [1], limitation: "Synthetic input only." }],
        });
        expect(readFileSync(report.report as string, "utf8")).toContain(banner);
        expect(readFileSync(image)).toEqual(bytes);
      } finally {
        await client.close();
      }
    },
    90_000,
  );
});

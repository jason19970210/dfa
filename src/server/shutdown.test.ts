import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { tempDir } from "../testing/tempDir.js";

/** The MCP client and child engine are separate processes. A signal sent only
 * to the server cannot reach the detached engine without shutdown handling. */
it.each(["stdin", "SIGTERM", "SIGINT"] as const)(
  "cancels an active case run on %s shutdown",
  async (mode) => {
    const home = tempDir("dfa-stop-");
    const root = tempDir("dfa-stop-disk-");
    const path = join(root, "image.dd");
    writeFileSync(path, "placeholder");
    const ready = join(home, "ready"),
      stopped = join(home, "stopped");
    writeFileSync(
      join(home, "fls"),
      `#!${process.execPath}
const fs=require("node:fs");
if(process.argv.includes("-V"))console.log("The Sleuth Kit ver 4.15.0");
else {
  process.on("SIGTERM",()=>{fs.writeFileSync(${JSON.stringify(stopped)},"terminated");process.exit(0)});
  fs.writeFileSync(${JSON.stringify(ready)},"ready");
  setTimeout(()=>process.exit(2),4000);
}
`,
      { mode: 0o700 },
    );
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ["--import", "tsx", "src/main.ts", "serve"],
      env: { DFA_HOME: home, DFA_EVIDENCE_DIR: root, DFA_TSK_BIN_DIR: home },
    });
    const client = new Client({ name: "dfa-disconnect", version: "1" });
    await client.connect(transport);
    try {
      const created = await client.callTool({
        name: "dfa_case_create",
        arguments: { title: "Synthetic", examiner: "Lab" },
      });
      const caseId = String(CallToolResultSchema.parse(created).structuredContent!.caseId);
      const registered = await client.callTool({
        name: "dfa_evidence_register",
        arguments: { caseId, path, kind: "disk_image" },
      });
      const evidenceId = CallToolResultSchema.parse(registered).structuredContent!.evidenceId;
      const run = client
        .callTool({ name: "dfa_disk_list_directory", arguments: { caseId, evidenceId, filesystem: "fat" } })
        .catch(() => null);
      await vi.waitFor(() => expect(existsSync(ready)).toBe(true), { timeout: 8000 });
      if (mode === "stdin") await client.close();
      else process.kill(transport.pid!, mode);
      await run;
      const dir = join(home, "cases", caseId);
      await vi.waitFor(
        () => {
          expect(existsSync(stopped)).toBe(true);
          expect(existsSync(join(dir, "writer.lock"))).toBe(false);
        },
        { timeout: 2500 },
      );
      const events = readFileSync(join(dir, "journal.jsonl"), "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line).detail.event);
      const terminal = events.filter((event) => event.type === "finished");
      expect(terminal).toHaveLength(1);
      expect(terminal[0].run).toMatchObject({ status: "cancelled", errorCode: "backend_aborted" });
      expect(terminal[0].run).not.toHaveProperty("outputHash");
    } finally {
      await client.close();
    }
  },
  20000,
);

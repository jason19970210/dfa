import { spawnSync } from "node:child_process";
import { expect, it } from "vitest";
import { tempDir } from "../testing/tempDir.js";

it("runs case commands across CLI invocations with stdin JSON, strict validation and a failing exit for invalid checks", () => {
  const home = tempDir("dfa-cli-case-");
  function cli(action: string, input: object, code = 0) {
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/main.ts", "case", action, "-"], {
      env: { ...process.env, DFA_HOME: home },
      input: JSON.stringify(input),
      encoding: "utf8",
    });
    expect(result.status, result.stderr).toBe(code);
    return JSON.parse(result.stdout);
  }
  const { caseId } = cli("create", { title: "Reproducible", examiner: "Demo" });
  expect(cli("list", {}).cases[0].caseId).toBe(caseId);
  expect(cli("verify", { caseId })).toMatchObject({ ok: true });
  expect(cli("verify", { caseId, expectedTip: "f".repeat(64) }, 1)).toMatchObject({ ok: false });
  expect(cli("show", { caseId, other: 1 }, 1)).toHaveProperty("error");
  expect(cli("analyze", { caseId, evidenceId: "e_" + "1".repeat(24), operation: "bogus" }, 1)).toMatchObject({
    error: { code: "evidence_unknown" },
  });
}, 30000);

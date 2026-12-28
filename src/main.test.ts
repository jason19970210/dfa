import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));
const version = (JSON.parse(readFileSync(`${root}package.json`, "utf8")) as { version: string }).version;

function cli(...args: string[]): string {
  return execFileSync(process.execPath, ["--import", "tsx", "src/main.ts", ...args], {
    cwd: root,
    encoding: "utf8",
    stdio: "pipe",
  });
}

describe("dfa-agents CLI", () => {
  it("prints the version", () => {
    expect(cli("--version")).toBe(`${version}\n`);
    expect(cli("-v")).toBe(`${version}\n`);
  });

  it("prints usage", () => {
    for (const flag of ["--help", "-h"]) {
      const out = cli(flag);
      for (const word of ["serve", "targets", "doctor", "report", "--version"]) expect(out).toContain(word);
    }
  });

  it("discovers all five platforms and filters by case-insensitive ID", () => {
    const catalog = JSON.parse(cli("targets"));
    expect(catalog.targets).toHaveLength(5);
    const ios = JSON.parse(cli("targets", "iOS"));
    expect(ios.targets).toMatchObject([{ id: "ios", start: "dfa_ios_backup_info", memoryTools: [] }]);
    expect(ios.requirements).not.toHaveProperty("memory");
  });

  it("checks an Android analysis host independently of Volatility", () => {
    const status = JSON.parse(cli("doctor", "Android"));
    expect(status).toMatchObject({ ok: true, target: "android", artifactReader: { ok: true } });
    expect(status).not.toHaveProperty("volatility3");
  });

  it.each([["bogus"], ["targets", "other"], ["doctor", "unknown"], ["targets", "ios", "macos"]])(
    "rejects invalid %s usage with exit 2",
    (...args) => {
      let status: number | null = 0;
      try {
        cli(...args);
      } catch (err) {
        status = (err as { status: number | null }).status;
      }
      expect(status).toBe(2);
    },
  );
});

describe("report CLI", () => {
  it("rejects invalid citations and never overwrites evidence", async () => {
    const { mkdtempSync, writeFileSync, existsSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "dfa-cli-"));
    try {
      const log = join(dir, "custody.jsonl");
      const path = join(dir, "report.html");
      const cmd = ["report", "--custody", log, "--out", path];
      const findings = [{ id: "F", observation: "test", evidence: [1], limitation: "test" }];
      expect(() => cli(...cmd, "--findings", JSON.stringify(findings))).toThrow(/report_citation_invalid/);
      expect(existsSync(path)).toBe(false);
      writeFileSync(path, "original");
      expect(() => cli(...cmd)).toThrow(/report_exists/);
      expect(readFileSync(path, "utf8")).toBe("original");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 15000);
});

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

test("builds an isolated, reproducible examiner worksheet with measured DFA results", (t) => {
  const base = mkdtempSync(join(tmpdir(), "dfa-benchmark-"));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const script = fileURLToPath(new URL("benchmark.mjs", import.meta.url));
  const run = () =>
    JSON.parse(
      execFileSync(process.execPath, [script], {
        env: { ...process.env, DFA_HOME: base, DFA_EVIDENCE_DIR: "/unused" },
        timeout: 120000,
        encoding: "utf8",
      }),
    );
  const a = run(),
    b = run();
  assert.notEqual(a.directory, b.directory);
  const read = (dir, name) => readFileSync(join(dir.directory, name), "utf8");
  for (const name of ["inputs.json", "worksheet.csv", "INSTRUCTIONS.md"]) {
    assert.equal(read(a, name), read(b, name));
    assert.equal(statSync(join(a.directory, name)).mode & 0o077, 0);
  }
  assert.equal(readdirSync(join(a.directory, "inputs")).length, 6);
  const files = JSON.parse(read(a, "inputs.json"));
  assert.equal(Object.keys(files).length, 6);
  for (const [name, sha] of Object.entries(files)) {
    const file = join(a.directory, "inputs", name);
    assert.equal(createHash("sha256").update(readFileSync(file)).digest("hex"), sha);
    assert.equal(statSync(file).mode & 0o277, 0);
  }
  const worksheet = read(a, "worksheet.csv");
  assert(!read(a, "INSTRUCTIONS.md").includes("org.example.atlas"));
  assert(!worksheet.includes("org.example.atlas"));
  assert(!worksheet.includes("SIGABRT"));
  const text = read(a, "dfa-result.json");
  assert(!text.includes(base));
  const result = JSON.parse(text);
  assert.equal(result.schema, "dfa-benchmark-v1");
  assert.equal(result.inputsSha256, createHash("sha256").update(read(a, "inputs.json")).digest("hex"));
  assert.equal(result.checks.length, 16);
  assert.equal(worksheet.trim().split("\r\n").length, result.checks.length + 1);
  for (const check of result.checks) {
    assert.equal(check.pass, true);
    assert.deepEqual(check.observed, check.expected);
    assert(worksheet.includes('"' + check.id + '"'));
  }
  assert.equal(result.checks.find((c) => c.id === "L01").observed, 30000);
  assert.equal(result.checks.find((c) => c.id === "A06").observed, 4);
  assert.equal(result.checks.find((c) => c.id === "A08").observed, 54);
  for (const name of ["search", "timeline", "latePage"]) {
    assert.equal(result.elapsedMs[name].length, 3);
    assert(result.elapsedMs[name].every((ms) => ms > 0));
  }
  assert(result.retainedBytes > 0);
  assert.equal(result.exportLimit, "case_export_too_large");
  assert.deepEqual(result.checks, JSON.parse(read(b, "dfa-result.json")).checks);
});

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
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
  const reviewer = fileURLToPath(new URL("review.py", import.meta.url));
  const review = (dir, ...files) => {
    const r = spawnSync(process.env.DFA_PYTHON_BIN || "python3", ["-I", "-S", "-B", "-O", reviewer, dir, ...files], {
      encoding: "utf8",
      timeout: 15000,
    });
    assert.ifError(r.error);
    assert(!r.stdout.includes("private value") && !r.stderr.includes("private value"));
    return r;
  };
  const summary = (dir, ...files) => {
    const r = review(dir, ...files);
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  const reject = (dir, ...files) => {
    const r = review(dir, ...files);
    assert.equal(r.status, 1);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /Review failed/);
  };
  for (const { directory } of [a, b]) {
    const report = summary(directory);
    assert.equal(report.schema, "dfa-worksheet-review-v1");
    assert.equal(report.dfa.correct, 16);
    assert.equal(report.inputsSha256, result.inputsSha256);
    assert.equal(report.comparison, null);
  }
  const rows = (round) =>
    result.checks.map(({ id, question, observed }) => [
      id,
      question,
      "Example Tool",
      "1.2",
      String(round),
      "answered",
      String(observed),
      "0.25",
      "private value, record " + id,
      '[native] See "details"\r\ncontinued',
    ]);
  let serial = 0;
  const save = (data) => {
    const path = join(base, "run-" + ++serial + ".csv");
    const lines = data.map((row) => row.map((v) => '"' + v.replaceAll('"', '""') + '"').join(","));
    writeFileSync(path, "\uFEFF" + [worksheet.split("\r\n")[0], ...lines].join("\r\n"), { flag: "wx", mode: 0o600 });
    return path;
  };
  const mixed = rows(1);
  mixed[0][6] = "0304";
  mixed[1][6] = "private value";
  mixed[2].splice(5, 5, "unsupported", "", "", "", "");
  mixed[3].splice(5, 5, "failed", "", "", "", "");
  mixed[4].splice(5, 5, "", "", "", "", "");
  mixed[5][8] = "";
  mixed[6][9] = "";
  mixed[7][9] = "[assisted] private value";
  mixed[8][6] = "2025-04-19T17:40:00.000374+08:00";
  mixed[13][6] = "2025-01-02T11:19:22.123456001Z";
  const first = save(mixed.reverse()),
    second = save(rows(2));
  const answer = summary(a.directory, second, first).comparison;
  assert.equal(answer.product, "Example Tool");
  assert.deepEqual(answer.differences, ["A02", "A03", "A04", "A05", "L04"]);
  assert.deepEqual(answer.runs[0].totals, {
    correct: 11,
    wrong: 2,
    unsupported: 1,
    failed: 1,
    notRun: 1,
    missing: 1,
    native: 11,
    assisted: 1,
    unknown: 1,
  });
  assert.deepEqual(answer.runs[0].matched, { native: 9, assisted: 1, unknown: 1 });
  assert.deepEqual(answer.runs[0].missingReferences, ["A06"]);
  assert.equal(answer.runs[1].totals.correct, 16);
  assert.equal(answer.runs[0].sha256, createHash("sha256").update(readFileSync(first)).digest("hex"));
  assert.equal(answer.runs[0].untrusted_content, true);
  for (const time of ["2025-04-19T09:40:00.000374", "2025-04-19T09:40:00.000374-00:00", "2025-04-18T33:40:00Z"]) {
    const test = rows(1);
    test[8][6] = time;
    assert.deepEqual(summary(a.directory, save(test), second).comparison.differences, ["A09"]);
  }
  const sameWrong = [rows(1), rows(2)];
  sameWrong[0][0][6] = "9999";
  sameWrong[1][0][6] = "9999";
  sameWrong[0][1][6] = "13";
  sameWrong[1][1][6] = "14";
  const disagreement = summary(a.directory, ...sameWrong.map(save)).comparison;
  assert.deepEqual(disagreement.differences, ["A02"]);
  assert.equal(disagreement.runs[1].totals.wrong, 2);
  reject(a.directory, first);
  reject(a.directory, second, second);
  for (const [index, value] of [
    [0, "A02"],
    [1, "changed"],
    [2, "mixed"],
    [3, "mixed"],
    [4, "2"],
    [5, "unsupported"],
    [6, ""],
    [7, "-1"],
  ]) {
    const invalid = rows(1);
    invalid[0][index] = value;
    reject(a.directory, save(invalid), second);
  }
  reject(a.directory, save(rows(1).slice(1)), second);
  reject(a.directory, save(rows(1).map((row) => row.map((v, j) => (j === 3 ? "1.3" : v)))), second);
  const link = join(base, "linked.csv");
  symlinkSync(first, link);
  reject(a.directory, link, second);
  const oversized = join(base, "large.csv");
  writeFileSync(oversized, Buffer.alloc(1024 * 1024 + 1));
  reject(a.directory, oversized, second);
  // Changing the expected and observed values together must not fool the independent reader.
  const altered = mkdtempSync(join(base, "altered-"));
  for (const item of ["inputs", "inputs.json", "worksheet.csv"]) {
    cpSync(join(a.directory, item), join(altered, item), { recursive: true });
  }
  const dishonest = structuredClone(result);
  dishonest.checks[0].observed = dishonest.checks[0].expected = 0;
  writeFileSync(join(altered, "dfa-result.json"), JSON.stringify(dishonest));
  reject(altered);
  // Reject inconsistent readings of the same result file.
  writeFileSync(join(altered, "dfa-result.json"), text.replace("{", '{"schema":"private value",'));
  reject(altered);
  const changed = mkdtempSync(join(base, "changed-"));
  for (const name of ["inputs", "worksheet.csv", "dfa-result.json"]) {
    cpSync(join(a.directory, name), join(changed, name), { recursive: true });
  }
  writeFileSync(join(changed, "inputs.json"), JSON.stringify({ ...files, "load.ndjson": "0".repeat(64) }));
  reject(changed);
});

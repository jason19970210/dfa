/** Offline comparison against an independent Volatility invocation on pinned public test data. */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFileSync, realpathSync, mkdtempSync, rmSync, lstatSync, readdirSync } from "node:fs";
import { join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import assert from "node:assert/strict";
import { MEMORY_TOOLS } from "../dist/volatility3/plugins.js";

if (!process.argv[2]) throw new Error("Pass the directory verified by validation/prepare.py");
const root = realpathSync(process.argv[2]);
const symbols = join(root, "symbols");
const vol = process.env.DFA_VOL_BIN || "vol";
const sources = Object.values(JSON.parse(readFileSync(new URL("./sources.json", import.meta.url), "utf8")));
const files = { linux: "linux-sample-1.bin", windows: "win-10_19041-2025_03.dmp" };
const client = new Client({ name: "dfa-public-validation", version: "1" });
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const referencePath = new URL("./expected.json", import.meta.url);
const expected = JSON.parse(readFileSync(referencePath, "utf8"));
const selected = process.argv.slice(3);
const available = Object.entries(MEMORY_TOOLS).filter(([, op]) => Object.hasOwn(files, op.target));
assert.deepEqual(
  available.map(([key]) => "dfa_volatility_" + key).sort(),
  Object.keys(expected.tools).sort(),
  "Update the expected tool inventory",
);
for (const plugin of selected)
  assert(
    available.some(([, op]) => op.plugin === plugin),
    "Unknown plugin: " + plugin,
  );
const pinned = Object.values(sources).flatMap((info) => Object.values(info.members));
const lookup = (path) => pinned.find((i) => i.path === path);
function checkSymbols(dir) {
  assert(lstatSync(dir).isDirectory(), "Unexpected symbol directory type");
  const found = new Set();
  for (const item of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, item.name);
    if (item.isDirectory()) for (const child of checkSymbols(path)) found.add(child);
    else {
      assert(item.isFile(), "Unexpected symbol file type");
      const rel = path.slice(root.length + 1);
      const spec = lookup(rel);
      assert(spec && lstatSync(path).size === spec.bytes, "Use only pinned test symbols");
      assert.equal(sha(readFileSync(path)), spec.sha256, "Symbol file hash mismatch");
      found.add(rel);
    }
  }
  return found;
}
const found = checkSymbols(symbols);
const cases = mkdtempSync(join(tmpdir(), "dfa-compare-"));
const counts = { passed: 0, failed: 0 };
function canonical(row, method) {
  assert(row && typeof row === "object" && !Array.isArray(row));
  const result = Object.create(null);
  for (const field of Object.keys(row).sort()) {
    const v = row[field];
    if (field === "__children") {
      assert(Array.isArray(v));
      result[field] = v.map((child) => canonical(child, method)).sort();
    } else if (method === "windows.info" && field === "Value" && row.Variable === "Symbols") {
      const file = realpathSync(fileURLToPath(v));
      assert(file.startsWith(symbols + sep));
      result[field] = sha(readFileSync(file));
    } else result[field] = v;
  }
  return JSON.stringify(result);
}
const signature = (rows, method) => sha(JSON.stringify(rows.map((r) => canonical(r, method)).sort()));
function exact(_key, value, context) {
  return typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value) ? context.source : value;
}
async function call(name, args) {
  const res = await client.callTool({ name, arguments: args }, undefined, { timeout: 900000 });
  if (res.isError) throw new Error(res.structuredContent?.error?.code ?? "MCP call failed");
  return res.structuredContent;
}
async function check(caseId, evidenceId, image, name, op) {
  const start = Date.now();
  const result = await call("dfa_case_analyze", { caseId, evidenceId, operation: name });
  const folder = join(cases, "cases", caseId, "objects");
  const stored = readFileSync(join(folder, result.outputHash));
  assert.equal(sha(stored), result.outputHash);
  const rows = JSON.parse(stored);
  const manifestBytes = readFileSync(join(folder, result.manifestHash));
  assert.equal(sha(manifestBytes), result.manifestHash);
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.engine.version, expected.engine, "Wrong Volatility version");
  const raw = readFileSync(join(folder, manifest.stdoutHash));
  assert.equal(sha(raw), manifest.stdoutHash);
  const { stdout } = await promisify(execFile)(
    vol,
    [
      "-q",
      "--offline",
      "--cache-path",
      join(cases, "cache", "volatility3"),
      "-s",
      symbols,
      "-f",
      image,
      "-r",
      "json",
      op.plugin,
    ],
    { maxBuffer: 64 * 1024 * 1024, timeout: 600000, env: { ...process.env, XDG_CACHE_HOME: join(cases, "cache") } },
  );
  const native = JSON.parse(stdout, exact);
  assert(Array.isArray(native));
  const digest = signature(native, op.plugin);
  assert.equal(signature(JSON.parse(raw, exact), op.plugin), digest, "Retained engine output differs");
  assert.equal(signature(rows, op.plugin), digest, "Canonical output differs from Volatility");
  if (op.plugin.endsWith("pstree"))
    assert(
      native.some((r) => r.__children?.length > 0),
      "Tree lost its child rows",
    );
  if (op.plugin.endsWith(".pslist")) {
    const sample = expected.tools[name].contains;
    assert(
      rows.some((row) => Object.entries(sample).every(([key, value]) => row[key] === value)),
      "Expected process missing",
    );
    let page = result,
      seen = 0;
    while (true) {
      assert(!page.rowFragment);
      for (const { fields, rowPath } of page.items) {
        const { __children, ...reference } = rows[seen];
        assert.deepEqual(fields, reference);
        assert.deepEqual(rowPath, [seen++]);
      }
      if (!page.next) break;
      page = await call("dfa_result_view", page.next);
    }
    assert.equal(seen, rows.length);
  }
  const baseline = expected.tools[name];
  // The host determines a single expected digest. Never try the other
  // host's baseline or omit fields when a comparison fails.
  const reference = baseline.byHost ? baseline.byHost[process.platform] : baseline;
  assert(reference?.digest, "No reviewed baseline for this host");
  assert.equal(digest, reference.digest, "Differs from reviewed baseline");
  assert.equal(result.rowsTotal, baseline.rows, "Count differs from reviewed baseline");
  let commonDigest = digest;
  if (op.plugin === "linux.sockstat") {
    const v6 = rows.filter((row) => row.Family === "AF_INET6");
    assert.equal(v6.length, 72, "Unexpected IPv6 family count");
    const missing = v6.filter((row) => row["Source Addr"] == null || row["Destination Addr"] == null).length;
    assert.equal(missing, reference.missingIPv6, "IPv6 address coverage changed");
    assert.equal(!!result.notes?.some((note) => note.includes("IPv6")), missing > 0, "Check the IPv6 warning");
    // Only after the entire native and retained outputs passed their host
    // checks, compare a separate copy at the coverage available on both.
    const common = rows.map((row) =>
      row.Family === "AF_INET6" ? { ...row, "Source Addr": null, "Destination Addr": null } : row,
    );
    commonDigest = signature(common, op.plugin);
    assert.equal(commonDigest, baseline.digest, "Unexpected cross-host socket difference");
  }
  return {
    digest,
    commonDigest,
    rows: result.rowsTotal,
    rawDigest: manifest.stdoutHash,
    raw: sha(stdout) === manifest.stdoutHash,
    seconds: Math.round((Date.now() - start) / 10) / 100,
  };
}
try {
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [fileURLToPath(new URL("../dist/main.js", import.meta.url)), "serve"],
      env: {
        DFA_HOME: cases,
        DFA_VOL_BIN: vol,
        DFA_EVIDENCE_DIR: root,
        DFA_SYMBOL_DIRS: symbols,
        DFA_PYTHON_BIN: process.env.DFA_PYTHON_BIN || "python3",
      },
    }),
  );
  const { caseId } = await call("dfa_case_create", { title: "Public validation", examiner: "Test harness" });
  for (const [platform, file] of Object.entries(files)) {
    const image = join(root, file);
    const ops = Object.entries(MEMORY_TOOLS).filter(
      ([, op]) => op.target === platform && (!selected.length || selected.includes(op.plugin)),
    );
    if (!ops.length) continue;
    for (const src of sources.filter((s) => s.dataset === platform)) {
      for (const member of Object.values(src.members)) {
        if (member.path.startsWith("symbols/")) assert(found.has(member.path), "A pinned symbol file is missing.");
      }
    }
    assert(lstatSync(image).isFile() && lstatSync(image).size === lookup(file).bytes, "Wrong image type or size");
    const { evidenceId } = await call("dfa_evidence_register", {
      caseId,
      kind: "memory_image",
      target: platform,
      path: image,
      expectedSha256: lookup(file).sha256,
    });
    for (const [key, op] of ops) {
      const name = "dfa_volatility_" + key;
      try {
        const first = await check(caseId, evidenceId, image, name, op);
        const second = await check(caseId, evidenceId, image, name, op);
        assert.equal(first.digest, second.digest, "Second run differed");
        console.log(
          JSON.stringify({
            name,
            host: process.platform,
            pass: true,
            path: "MCP stdio + retained rows",
            rows: first.rows,
            digest: first.digest,
            ...(op.plugin === "linux.sockstat" && { commonDigest: first.commonDigest }),
            seconds: first.seconds,
            repeat: second.seconds,
            rawMatchesNative: first.raw && second.raw,
            rawRepeat: first.rawDigest === second.rawDigest,
          }),
        );
        counts.passed++;
      } catch (error) {
        console.log(
          JSON.stringify({
            name,
            pass: false,
            error: error.code || "comparison_failed",
            reason:
              error.code === "ERR_ASSERTION"
                ? error.message.split("\n")[0].slice(0, 150)
                : "Check engine availability, configuration and timeouts.",
          }),
        );
        counts.failed++;
      }
    }
  }
  assert(counts.passed + counts.failed > 0, "No plugin selected");
  const checkResult = await call("dfa_case_verify", { caseId, rehashSources: true });
  assert(checkResult.ok, "Case verification failed");
  console.log(JSON.stringify(counts));
  if (counts.failed) process.exitCode = 1;
} finally {
  await client.close();
  rmSync(cases, { recursive: true, force: true });
}

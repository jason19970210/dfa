import { readFileSync, statSync, writeFileSync } from "node:fs";
import { tempDir } from "../testing/tempDir.js";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CustodyLog, canonicalJson, sha256Hex } from "./CustodyLog.js";

function freshLog(): CustodyLog {
  const dir = tempDir("dfa-custody-");
  return new CustodyLog(join(dir, "custody.jsonl"));
}

describe("CustodyLog", () => {
  it("appends chained records and verifies", () => {
    const log = freshLog();
    const r1 = log.append({ tool: "volatility3.pslist", args: { image: "a.img" }, output: [{ pid: 4 }] });
    const r2 = log.append({ tool: "volatility3.malfind", args: { image: "a.img" }, output: [] });
    expect(r2.seq).toBe(2);
    expect(r2.prevHash).toBe(r1.hash);
    expect(log.verify()).toEqual({ ok: true });
    expect(log.readAll()).toHaveLength(2);
  });

  it("creates the log readable by its owner only", () => {
    const log = freshLog();
    log.append({ tool: "volatility3.pslist", args: { image: "a.img" }, output: [] });
    expect(statSync(log.path).mode & 0o777).toBe(0o600);
  });

  it("detects tampering", () => {
    const log = freshLog();
    log.append({ tool: "volatility3.pslist", args: { image: "a.img" }, output: [{ pid: 4 }] });
    log.append({ tool: "volatility3.malfind", args: { image: "a.img" }, output: [] });
    // Tamper with the first record's output on disk.
    const lines = readFileSync(log.path, "utf8").trim().split("\n");
    const rec = JSON.parse(lines[0]);
    rec.note = "forged";
    lines[0] = JSON.stringify(rec);
    writeFileSync(log.path, lines.join("\n") + "\n");
    const res = log.verify();
    expect(res.ok).toBe(false);
    expect(res.brokenAt).toBe(1);
  });

  it("canonicalJson is deterministic regardless of key order", () => {
    const a = canonicalJson({ b: 2, a: 1, nested: { z: 3, y: 4 }, list: [{ q: 1, p: 2 }] });
    const b = canonicalJson({ a: 1, b: 2, nested: { y: 4, z: 3 }, list: [{ p: 2, q: 1 }] });
    expect(a).toBe(b);
    // ...and therefore so are hashes of semantically identical inputs.
    expect(sha256Hex(a)).toBe(sha256Hex(b));
  });
});

describe("canonicalJson hostile keys", () => {
  it("keeps own __proto__ keys", () => {
    expect(canonicalJson(JSON.parse('{"__proto__":{"a":1},"b":2}'))).toBe('{"__proto__":{"a":1},"b":2}');
  });

  it("hashes different __proto__ values differently", () => {
    const a = sha256Hex(canonicalJson(JSON.parse('{"__proto__":1}')));
    const b = sha256Hex(canonicalJson(JSON.parse('{"__proto__":2}')));
    expect(a).not.toBe(b);
  });

  it("leaves ordinary output unchanged", () => {
    expect(canonicalJson({ b: 1, a: [{ d: 1, c: 2 }] })).toBe('{"a":[{"c":2,"d":1}],"b":1}');
  });
});

describe("custody integrity boundary", () => {
  const entry = { tool: "volatility3.pslist", args: {}, output: [] };

  it.each(["{", "null", "", "[]", '{"seq":999}'])(
    "reports bad JSONL at the physical position and refuses appends (%s)",
    (line) => {
      const log = freshLog();
      log.append(entry);
      const contents = readFileSync(log.path, "utf8") + line + "\n";
      writeFileSync(log.path, contents);
      expect(log.verify()).toMatchObject({ ok: false, brokenAt: 2 });
      expect(() => log.append(entry)).toThrow(/^custody_corrupt/);
      expect(readFileSync(log.path, "utf8")).toBe(contents);
    },
  );

  it("rejects a rehashed record with a non-sequential number", () => {
    const log = freshLog();
    const { hash, ...body } = log.append(entry);
    body.seq = 99;
    const record = { ...body, hash: sha256Hex(body.prevHash + canonicalJson(body)) };
    writeFileSync(log.path, canonicalJson(record) + "\n");
    expect(log.verify()).toMatchObject({ ok: false, brokenAt: 1, reason: "sequence mismatch" });
    expect(() => log.append(entry)).toThrow(/^custody_corrupt/);
  });

  it("does not concatenate records after a missing final newline", () => {
    const log = freshLog();
    log.append(entry);
    writeFileSync(log.path, readFileSync(log.path, "utf8").trimEnd());
    expect(() => log.append(entry)).toThrow(/^custody_corrupt/);
  });

  it("checks the expected tip even on a cleanly truncated log", () => {
    const log = freshLog();
    const first = log.append(entry);
    const contents = readFileSync(log.path, "utf8");
    const second = log.append(entry);
    expect(log.verify(second.hash)).toEqual({ ok: true });
    writeFileSync(log.path, contents);
    expect(log.verify(second.hash)).toMatchObject({ ok: false, reason: "tip hash mismatch" });
    expect(new CustodyLog(log.path).verify(first.hash)).toEqual({ ok: true });
  });

  it("fails closed if another writer owns the lock", () => {
    const log = freshLog();
    writeFileSync(log.path + ".lock", "another writer");
    expect(() => log.append(entry)).toThrow(/^custody_busy/);
    expect(readFileSync(log.path + ".lock", "utf8")).toBe("another writer");
    expect(log.readAll()).toEqual([]);
  });
});

describe("custody file isolation", () => {
  it("does not append to a symlink or hardlink", async () => {
    const { linkSync, symlinkSync } = await import("node:fs");
    for (const link of [linkSync, symlinkSync]) {
      const log = freshLog();
      const victim = log.path + ".image";
      writeFileSync(victim, "");
      link(victim, log.path);
      expect(() => log.append({ tool: "x", args: {}, output: [] })).toThrow();
      expect(readFileSync(victim, "utf8")).toBe("");
    }
  });
});

it("does not verify a missing or empty log as an intact history", () => {
  const log = freshLog();
  expect(log.verify()).toMatchObject({ ok: false, reason: "no custody records" });
  writeFileSync(log.path, "");
  expect(log.verify()).toMatchObject({ ok: false, reason: "no custody records" });
  expect(log.append({ tool: "test", args: {}, output: [] }).seq).toBe(1);
  expect(log.verify()).toEqual({ ok: true });
});

it("refuses a clean rollback between successful writes in the same session", () => {
  const log = freshLog();
  const entry = { tool: "test", args: {}, output: [] };
  log.append(entry);
  const first = readFileSync(log.path, "utf8");
  log.append(entry);
  writeFileSync(log.path, first);
  expect(log.verify()).toMatchObject({ ok: false, reason: "custody history changed" });
  expect(() => log.append(entry)).toThrow(/^custody_corrupt/);
  expect(readFileSync(log.path, "utf8")).toBe(first);
});

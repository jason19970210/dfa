import { mkdirSync, writeFileSync, renameSync, utimesSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { tempDir } from "../testing/tempDir.js";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeFakeVol, type FakeVol } from "../testing/fakeVol.js";
import { Volatility3Client } from "./Volatility3Client.js";

describe("Volatility3Client", () => {
  let vol: FakeVol;
  let home: string;
  const saved = { ...process.env };

  beforeEach(() => {
    vol = makeFakeVol();
    home = tempDir("dfa-home-");
    process.env.DFA_HOME = home;
    delete process.env.DFA_EVIDENCE_DIR;
    delete process.env.DFA_SYMBOL_DIRS;
  });

  afterEach(() => {
    process.env = { ...saved };
  });

  it("passes --offline and pinned cache and symbol dirs before the plugin", async () => {
    const symA = join(home, "symA");
    const symB = join(home, "symB");
    mkdirSync(symA);
    mkdirSync(symB);
    process.env.DFA_SYMBOL_DIRS = [symA, symB].join(":");
    await new Volatility3Client(vol.bin).run("linux_pslist", vol.image);
    // vol 2.28.2 takes one semicolon-separated -s value; a repeated -s keeps only the last.
    expect(vol.lastArgv()).toEqual([
      "-q",
      "--offline",
      "--cache-path",
      join(home, "cache", "volatility3"),
      "-s",
      `${symA};${symB}`,
      "-f",
      vol.image,
      "-r",
      "json",
      "linux.pslist",
    ]);
  });

  it("keeps vol's import-time cache under DFA_HOME", async () => {
    const client = new Volatility3Client(vol.bin);
    await client.run("pslist", vol.image);
    expect(vol.lastEnv().XDG_CACHE_HOME).toBe(join(home, "cache"));
    await client.checkAvailable();
    expect(vol.lastEnv().XDG_CACHE_HOME).toBe(join(home, "cache"));
  });

  it("records the exact argv in the result", async () => {
    const res = await new Volatility3Client(vol.bin).run("malfind", vol.image, { pid: 4 });
    expect(res.volArgs).toEqual(vol.lastArgv());
  });

  it("malformed output is an error", async () => {
    const client = new Volatility3Client(vol.bin);
    vol.setOutput("");
    await expect(client.run("pslist", vol.image)).rejects.toThrow(/^backend_malformed_output/);
    vol.setOutput("{}");
    await expect(client.run("pslist", vol.image)).rejects.toThrow(/^backend_malformed_output/);
    vol.setOutput("not json");
    await expect(client.run("pslist", vol.image)).rejects.toThrow(/^backend_malformed_output/);
  });

  it("an empty array is zero rows", async () => {
    vol.setOutput("[]");
    const res = await new Volatility3Client(vol.bin).run("pslist", vol.image);
    expect(res.rows).toEqual([]);
  });

  it("legacy columns format still parses", async () => {
    vol.setOutput(JSON.stringify({ columns: [{ name: "PID" }, { name: "COMM" }], rows: [[1, "init"]] }));
    const res = await new Volatility3Client(vol.bin).run("pslist", vol.image);
    expect(res.rows).toEqual([{ PID: 1, COMM: "init" }]);
    expect(res.columns).toEqual(["PID", "COMM"]);
  });

  it("checkAvailable reports the version line", async () => {
    const res = await new Volatility3Client(vol.bin).checkAvailable();
    expect(res.ok).toBe(true);
    expect(res.version).toContain("Volatility 3 Framework");
  });

  it.each([
    "[null]",
    "[7]",
    "[[]]",
    '[{"__children":[null]}]',
    '{"columns":[{}],"rows":[]}',
    '{"columns":[{"name":"x"}],"rows":[[]]}',
    '{"columns":[{"name":"x"},{"name":"x"}],"rows":[[1,2]]}',
  ])("rejects malformed rows: %s", async (raw) => {
    vol.setOutput(raw);
    await expect(new Volatility3Client(vol.bin).run("pslist", vol.image)).rejects.toThrow(/^backend_malformed_output/);
  });

  it("preserves 64-bit addresses and hostile column names", async () => {
    vol.setOutput('{"columns":[{"name":"__proto__"},{"name":"PID"}],"rows":[[18446744073709551595,42]]}');
    const { rows } = await new Volatility3Client(vol.bin).run("pslist", vol.image);
    expect(Object.hasOwn(rows[0], "__proto__")).toBe(true);
    expect(rows[0]["__proto__"]).toBe("18446744073709551595");
    expect(rows[0].PID).toBe(42);
  });

  it("invalidates cached hashes after same-size replacement with preserved mtime", async () => {
    const client = new Volatility3Client(vol.bin);
    writeFileSync(vol.image, "aaaa");
    utimesSync(vol.image, 1000, 1000);
    const first = await client.imageSha256(vol.image);
    const replacement = join(vol.dir, "replacement");
    writeFileSync(replacement, "bbbb");
    utimesSync(replacement, 1000, 1000);
    renameSync(replacement, vol.image);
    const second = await client.imageSha256(vol.image);
    expect(second).not.toBe(first);
    expect(second).toBe(createHash("sha256").update("bbbb").digest("hex"));
  });

  it("rejects an image changed while the backend ran", async () => {
    writeFileSync(
      vol.bin,
      `#!${process.execPath}\nrequire("node:fs").appendFileSync(${JSON.stringify(vol.image)}, "x");process.stdout.write("[]");`,
    );
    await expect(new Volatility3Client(vol.bin).run("pslist", vol.image)).rejects.toThrow(/^evidence_changed/);
  });

  it("stops before launching vol for a wrong acquisition hash", async () => {
    await expect(
      new Volatility3Client(vol.bin).run("pslist", vol.image, {
        expectedSha256: "0".repeat(64),
      }),
    ).rejects.toThrow(/^evidence_hash_mismatch/);
    expect(existsSync(join(vol.dir, "argv.json"))).toBe(false);
  });
});

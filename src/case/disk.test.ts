import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { join } from "node:path";
import { chmodSync, copyFileSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tempDir } from "../testing/tempDir.js";
import { sha256Hex } from "../custody/canonical.js";
import { createServer } from "../server/index.js";

const publicSamples = process.env.DFA_VALIDATION_DIR;
const realEngine = process.env.DFA_TSK_BIN_DIR;
let home: string, root: string, client: Client, caseId: string;
const call = async (name: string, args: Record<string, unknown> = {}, error?: string) => {
  const res = CallToolResultSchema.parse(await client.callTool({ name, arguments: args }));
  if (error) {
    expect(res.isError).toBe(true);
    expect(res.structuredContent).toMatchObject({ error: { code: error } });
  } else expect(res.isError, JSON.stringify(res.content).slice(0, 400)).toBeFalsy();
  return res.structuredContent as Record<string, any>;
};
beforeEach(async () => {
  home = tempDir("dfa-disk-case-");
  root = tempDir("dfa-disks-");
  vi.stubEnv("DFA_HOME", home);
  vi.stubEnv("DFA_EVIDENCE_DIR", root);
  vi.stubEnv("DFA_TSK_BIN_DIR", join(home, "absent"));
  // The disk availability check must not start the host's memory engine.
  vi.stubEnv("DFA_VOL_BIN", join(home, "absent-vol"));
  const [a, b] = InMemoryTransport.createLinkedPair();
  await createServer().connect(b);
  client = new Client({ name: "disk-test", version: "1" });
  await client.connect(a);
  ({ caseId } = await call("dfa_case_create", { title: "Read-only disk", examiner: "Test" }));
});
afterEach(async () => {
  await client.close();
  vi.unstubAllEnvs();
});
const register = async (path: string) =>
  (await call("dfa_evidence_register", { caseId, path, kind: "disk_image" })).evidenceId;

it("isolates the optional disk engine", async () => {
  const path = join(root, "disk.img");
  writeFileSync(path, "stand-in");
  const evidenceId = await register(path);
  await call("dfa_disk_list_directory", { caseId, evidenceId, filesystem: "fat" }, "engine_unavailable");
  expect(await call("dfa_doctor")).toMatchObject({
    sleuthKit: { ok: false },
    volatility3: { ok: false },
    artifactReader: { ok: true },
  });
  expect((await call("dfa_case_show", { caseId })).runs[0]).toMatchObject({
    status: "failed",
    errorCode: "engine_unavailable",
  });
});

it("rejects adjacent segment names before the engine can read an unregistered source", async () => {
  const outside = join(tempDir("dfa-unregistered-"), "other.img");
  writeFileSync(outside, "unregistered");
  for (const [first, second] of [
    ["a.001", "a.002"],
    ["b_000", "b_001"],
    ["c.00", "c.01"],
    ["d_01", "d_02"],
    ["e.AAA", "e.AAB"],
    ["f_aa", "f_ab"],
    ["xaaa", "xaab"],
    ["xaa", "xab"],
    ["g.bin", "g(2).bin"],
    ["h.dmg", "h.002.dmgpart"],
  ]) {
    const path = join(root, first);
    writeFileSync(path, "first segment", { mode: 0o400 });
    const evidenceId = await register(path);
    symlinkSync(outside, join(root, second));
    await call("dfa_disk_partitions", { caseId, evidenceId }, "disk_split_unsupported");
  }
  const { runs } = await call("dfa_case_show", { caseId });
  expect(runs).toHaveLength(10);
  for (const r of runs) expect(r).toMatchObject({ status: "failed", errorCode: "disk_split_unsupported" });
  expect(readdirSync(join(home, "cases", caseId, "objects"))).toEqual([]);
  expect(readFileSync(outside, "utf8")).toBe("unregistered");
}, 15000);

it("stores binary bytes only on full extraction and never uses returned names as paths", async () => {
  const path = join(root, "single.bin");
  writeFileSync(path, "stand-in");
  const evidenceId = await register(path);
  const bins = tempDir("dfa-fake-disk-");
  for (const name of ["fls", "icat", "mmls"]) {
    writeFileSync(
      join(bins, name),
      `#!${process.execPath}
const args=process.argv.slice(2);
if(args.includes("-V")) console.log("The Sleuth Kit ver 4.15.0")
else if(!args.some(arg => arg.endsWith(".raw") && require("node:fs").readFileSync(arg,"utf8")==="stand-in")){
  process.exitCode=2;
}else if("${name}"==="fls"){
 const stamp="2024-01-01 00:00:00 (UTC)";
 for (const [inode,size] of [[42,4],[43,6],[44,104857600]]) {
   console.log(["r/r * "+inode+":","../../hostile.sh",stamp,stamp,stamp,stamp,size,0,0].join("\\t"));
 }
}else process.stdout.write(Buffer.from([0,255,1,0]));
`,
      { mode: 0o755 },
    );
  }
  vi.stubEnv("DFA_TSK_BIN_DIR", bins);
  const list = await call("dfa_disk_list_directory", { caseId, evidenceId, filesystem: "fat" });
  expect(list.items[0].fields).toMatchObject({ fileId: "42", deleted: true, name: "../../hostile.sh", size: 4 });
  const args = { caseId, evidenceId, listingRunId: list.runId };
  const { derived } = await call("dfa_disk_extract_file", { ...args, fileId: "42" });
  expect(derived.parent).toMatchObject({ evidenceId, deleted: true, displayName: "../../hostile.sh" });
  expect(derived.path).toBe(join(home, "cases", caseId, "objects", derived.sha256));
  expect(readFileSync(derived.path)).toEqual(Buffer.from([0, 255, 1, 0]));
  await call("dfa_disk_extract_file", { ...args, fileId: "43" }, "disk_incomplete");
  await call("dfa_disk_extract_file", { ...args, fileId: "44" }, "evidence_too_large");
  await call("dfa_disk_extract_file", { ...args, fileId: "45" }, "disk_entry_unknown");
  writeFileSync(join(root, "single(2).bin"), "unregistered");
  await call("dfa_disk_extract_file", { ...args, fileId: "42" }, "disk_split_unsupported");
  expect((await call("dfa_case_show", { caseId })).evidence).toHaveLength(2);
  expect((await call("dfa_case_verify", { caseId, rehashSources: true })).ok).toBe(true);
  expect(readdirSync(join(home, "cases", caseId)).sort()).toEqual(["journal.jsonl", "objects"]);
}, 15000);

it.skipIf(!publicSamples || !realEngine)(
  "reads DFTT 6 and 7 and verifies deleted files including an alternate stream",
  async () => {
    vi.stubEnv("DFA_TSK_BIN_DIR", realEngine);
    const equalBytes = "799f8870dbb8b31511e1cd8102a43c94bd8ba76b987d338d4ba05ee32269490f";
    const ntfs = [
      ["31-128-3", equalBytes],
      ["32-128-6", "46ec753170adcc8fdbc4cf2d10ae042d5dbcf484c09146f0ba29ab621f246f0d"],
      ["37-128-1", "edf171b5da0fba963e0954c31aa691b4fde032b8fd1dea2dec9923bb1bbf567f"],
    ];
    for (const [fs, file, hash] of [
      ["fat", "6-undel-fat.dd", "e6f1f3bc53d426ae6f81b2d7b75598bc95f7447853e38b8f9ca1d1b65f7b3512"],
      ["ntfs", "7-undel-ntfs.dd", "4138cc42148e3381e3c66eb50090f4a30416ae8c20247c2b9bad27cf8c764d88"],
    ]) {
      const path = join(root, file);
      copyFileSync(join(publicSamples!, file), path);
      chmodSync(path, 0o400);
      expect(sha256Hex(readFileSync(path))).toBe(hash);
      const original = readdirSync(root);
      const evidenceId = await register(path);
      const list = await call("dfa_disk_list_directory", { caseId, evidenceId, filesystem: fs });
      for (const [fileId, sha256] of fs === "fat" ? [["6", equalBytes]] : ntfs) {
        const entry = list.items.find((r: any) => r.fields.fileId === fileId);
        expect(entry.fields.deleted).toBe(true);
        const extract = await call("dfa_disk_extract_file", { caseId, evidenceId, listingRunId: list.runId, fileId });
        expect(extract.derived.sha256).toBe(sha256);
        expect(sha256Hex(readFileSync(extract.derived.path))).toBe(sha256);
      }
      expect(readdirSync(root)).toEqual(original);
      expect(sha256Hex(readFileSync(path))).toBe(hash);
    }
    expect((await call("dfa_case_verify", { caseId, rehashSources: true })).ok).toBe(true);
  },
  30000,
);

it.skipIf(!publicSamples || !realEngine)(
  "refuses a split DFTT image when only its first 4096 bytes were registered",
  async () => {
    vi.stubEnv("DFA_TSK_BIN_DIR", realEngine);
    const bytes = readFileSync(join(publicSamples!, "6-undel-fat.dd"));
    expect(sha256Hex(bytes)).toBe("e6f1f3bc53d426ae6f81b2d7b75598bc95f7447853e38b8f9ca1d1b65f7b3512");
    const path = join(root, "exercise.001");
    writeFileSync(path, bytes.subarray(0, 4096), { mode: 0o400 });
    writeFileSync(join(root, "exercise.002"), bytes.subarray(4096), { mode: 0o400 });
    const evidenceId = await register(path);
    await call("dfa_disk_list_directory", { caseId, evidenceId, filesystem: "fat" }, "disk_split_unsupported");
    const state = await call("dfa_case_show", { caseId });
    expect(state.runs).toMatchObject([{ status: "failed", errorCode: "disk_split_unsupported" }]);
    expect(state.evidence).toMatchObject([{ size: 4096, sha256: sha256Hex(bytes.subarray(0, 4096)) }]);
    expect(readdirSync(join(home, "cases", caseId, "objects"))).toEqual([]);
    expect(readdirSync(root).sort()).toEqual(["exercise.001", "exercise.002"]);
  },
  30000,
);

it.skipIf(!publicSamples || !realEngine)(
  "reads a partition table and uses a nonzero verified start sector for listing and extraction",
  async () => {
    vi.stubEnv("DFA_TSK_BIN_DIR", realEngine);
    const fat = readFileSync(join(publicSamples!, "6-undel-fat.dd"));
    expect(sha256Hex(fat)).toBe("e6f1f3bc53d426ae6f81b2d7b75598bc95f7447853e38b8f9ca1d1b65f7b3512");
    const path = join(root, "mbr.img");
    const mbr = Buffer.alloc(2048 * 512);
    mbr[450] = 0x06;
    mbr.writeUInt32LE(2048, 454);
    mbr.writeUInt32LE(fat.length / 512, 458);
    mbr[510] = 0x55;
    mbr[511] = 0xaa;
    writeFileSync(path, Buffer.concat([mbr, fat]), { mode: 0o400 });
    const evidenceId = await register(path);
    const parts = await call("dfa_disk_partitions", { caseId, evidenceId });
    expect(parts.items.map((r: any) => r.fields.category)).toEqual(["metadata", "unallocated", "partition"]);
    const { startSector, sectorSize } = parts.items[2].fields;
    expect(startSector).toBe(2048);
    expect(sectorSize).toBe(512);
    const args = { caseId, evidenceId, filesystem: "fat", sectorSize };
    await call("dfa_disk_list_directory", { ...args, startSector: 999999 }, "disk_offset_invalid");
    const list = await call("dfa_disk_list_directory", { ...args, startSector });
    const result = await call("dfa_disk_extract_file", { caseId, evidenceId, listingRunId: list.runId, fileId: "6" });
    expect(result.derived.sha256).toBe("799f8870dbb8b31511e1cd8102a43c94bd8ba76b987d338d4ba05ee32269490f");
    expect(result.items[0].fields.startSector).toBe(startSector);
  },
  30000,
);
const makeExt = process.env.DFA_MKE2FS_BIN;
it.skipIf(!makeExt || !realEngine)(
  "follows a nested synthetic ext4 file into the log reader and preserves both source locators",
  async () => {
    const { execFileSync } = await import("node:child_process");
    const { mkdirSync } = await import("node:fs");
    vi.stubEnv("DFA_TSK_BIN_DIR", realEngine);
    const content = tempDir("dfa-fs-input-");
    const folder = join(content, "logs");
    mkdirSync(folder);
    const data = Buffer.from('{"__REALTIME_TIMESTAMP":"1735787045123456","MESSAGE":"Catalog verified"}\n');
    writeFileSync(join(folder, "events.ndjson"), data);
    const image = join(root, "synthetic-ext4.img");
    // The builder only receives a new empty test file. No mount or device access.
    writeFileSync(image, Buffer.alloc(16 * 1024 * 1024), { flag: "wx", mode: 0o600 });
    execFileSync(makeExt!, ["-q", "-t", "ext4", "-d", content, image], { timeout: 15000, stdio: "pipe" });
    chmodSync(image, 0o400);
    const before = sha256Hex(readFileSync(image));
    const evidenceId = await register(image);
    const request = { caseId, evidenceId, filesystem: "ext" };
    const dirs = await call("dfa_disk_list_directory", request);
    const logs = dirs.items.find((i: any) => i.fields.name === "logs").fields;
    expect(logs.type).toBe("directory");
    const files = await call("dfa_disk_list_directory", { ...request, directoryId: logs.fileId });
    const file = files.items.find((i: any) => i.fields.name === "events.ndjson").fields;
    expect(file.timeBasis).toBe("UTC");
    const { derived } = await call("dfa_disk_extract_file", {
      caseId,
      evidenceId,
      listingRunId: files.runId,
      fileId: file.fileId,
    });
    expect(derived.sha256).toBe(sha256Hex(data));
    const log = await call("dfa_case_analyze", {
      caseId,
      evidenceId: derived.evidenceId,
      operation: "dfa_linux_journal",
    });
    expect(log.items[0].fields.message).toBe("Catalog verified");
    expect(sha256Hex(readFileSync(image))).toBe(before);
    const same = join(root, "independent-export.json");
    writeFileSync(same, data);
    await call("dfa_evidence_register", { caseId, path: same, kind: "artifact_file", target: "linux" });
    const hashes = await call("dfa_case_hash_lookup", { caseId });
    expect(hashes.items[0]).toMatchObject({
      occurrences: 2,
      sources: [{ parent: { evidenceId, displayName: "events.ndjson" } }, { hashStatus: "established" }],
    });
    const result = await call("dfa_timeline", { caseId, target: "linux" });
    expect(result.items).toMatchObject([{ runId: log.runId, original: "1735787045123456" }]);
    expect((await call("dfa_case_verify", { caseId, rehashSources: true })).ok).toBe(true);
  },
  30000,
);

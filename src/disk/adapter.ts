import { randomUUID } from "node:crypto";
import { lstatSync, symlinkSync, unlinkSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { z } from "zod";
import { DfaError } from "../contracts/errors.js";
import { runBinary, runCommand } from "../process/runCommand.js";
import { sha256Hex } from "../custody/canonical.js";

const tools = ["fls", "icat", "mmls"] as const;
type Tool = (typeof tools)[number];
const CAP = 64 * 1024 * 1024;
export const geometry = z.strictObject({
  sectorSize: z.union([z.literal(512), z.literal(1024), z.literal(2048), z.literal(4096)]).default(512),
});
export const address = z
  .string()
  .regex(/^\d{1,19}(?:-\d{1,10}){0,2}$/)
  .describe("Verbatim filesystem ID from a verified directory listing.");
export const filesystem = geometry.extend({
  filesystem: z.enum(["fat", "ntfs", "ext"]),
  startSector: z.number().int().nonnegative().default(0),
});
export const directory = filesystem.extend({ directoryId: address.optional() });
// TSK 4.15 can auto-discover adjacent files even with "-i raw" and one
// argument. Reject known split sets and isolate the path handed to TSK so
// that a later sibling or a new naming convention cannot add unverified bytes.
function rejectSplit(path: string) {
  let next: string;
  if (/[._]00?[01]$/.test(path)) next = path.slice(0, -1) + (path.endsWith("0") ? "1" : "2");
  else if (/[._x]aaa?$/i.test(path)) next = path.slice(0, -1) + (path.endsWith("A") ? "B" : "b");
  else if (/\.bin$/i.test(path)) next = path.slice(0, -4) + "(2).bin";
  else if (/\.dmg$/i.test(path)) next = path.slice(0, -3) + "002.dmgpart";
  else return;
  if (lstatSync(next, { throwIfNoEntry: false }))
    throw new DfaError(
      "disk_split_unsupported",
      "evidence",
      "A possible second segment exists. Supply a separately verified single raw image.",
    );
}

export async function singleImage<T>(path: string, caseDir: string, read: (image: string) => Promise<T>): Promise<T> {
  rejectSplit(path);
  const alias = join(caseDir, "input-" + randomUUID() + ".raw");
  symlinkSync(path, alias);
  try {
    const output = await read(alias);
    rejectSplit(path);
    return output;
  } finally {
    unlinkSync(alias);
  }
}

function bin(tool: Tool) {
  const folder = process.env.DFA_TSK_BIN_DIR;
  if (folder && !isAbsolute(folder))
    throw new DfaError("engine_unavailable", "config", "DFA_TSK_BIN_DIR must be an absolute directory.");
  return folder ? join(folder, tool) : tool;
}
function environment() {
  return { ...process.env, TZ: "UTC0", LC_ALL: "C" };
}
async function probe(tool: Tool, signal?: AbortSignal) {
  try {
    const { stdout, stderr } = await runCommand(bin(tool), ["-V"], {
      signal,
      env: environment(),
      maxStdoutBytes: 4096,
      timeoutMs: 10000,
    });
    const v = /The Sleuth Kit ver ([0-9]+[.][0-9]+[.0-9]*)/.exec(stdout + " " + stderr);
    if (v) return v[1];
  } catch (err) {
    if (signal?.aborted) throw err;
  }
  throw new DfaError(
    "engine_unavailable",
    "backend",
    "The Sleuth Kit executable " + tool + " is unavailable.",
    false,
    "Install sleuthkit separately and check DFA_TSK_BIN_DIR.",
  );
}
export async function diskStatus(signal?: AbortSignal) {
  try {
    const versions = await Promise.all(tools.map((t) => probe(t, signal)));
    return { ok: true, versions: Object.fromEntries(tools.map((t, i) => [t, versions[i]])) };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : "The Sleuth Kit is unavailable." };
  }
}
async function command(tool: Tool, args: string[], signal: AbortSignal, limit = CAP) {
  const version = await probe(tool, signal);
  const { stdout, stderr } = await runBinary(bin(tool), args, {
    signal,
    env: environment(),
    timeoutMs: 120000,
    maxStdoutBytes: limit,
    maxStderrBytes: 4096,
    memoryLimitBytes: 1024 * 1024 * 1024,
  });
  if (stderr.trim())
    throw new DfaError(
      "disk_incomplete",
      "backend",
      "Disk engine returned diagnostics. No partial output was registered.",
    );
  return {
    engine: { name: "The Sleuth Kit", method: tool, version, timezone: "UTC0" },
    stdout,
    argv: [bin(tool), ...args],
  };
}
function malformed(): never {
  throw new DfaError(
    "backend_malformed_output",
    "backend",
    "Unrecognized Sleuth Kit output. Inspect the image format, sector offset and engine version.",
  );
}
function lines(bytes: Buffer) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes).split(/\r?\n/).filter(Boolean);
  } catch {
    return malformed();
  }
}
function number(value: string) {
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) malformed();
  return Number(value);
}
function flags(q: z.infer<typeof filesystem>) {
  return ["-i", "raw", "-f", q.filesystem, "-o", String(q.startSector), "-b", String(q.sectorSize)];
}
export async function partitions(path: string, q: z.infer<typeof geometry>, signal: AbortSignal) {
  const result = await command("mmls", ["-i", "raw", "-b", String(q.sectorSize), path], signal);
  const raw = lines(result.stdout);
  const units = raw.find((line) => /^Units are in /.test(line));
  if (!units?.startsWith(`Units are in ${q.sectorSize}-byte sectors`)) malformed();
  const header = raw.findIndex((line) => /Slot\s+Start\s+End\s+Length\s+Description/.test(line));
  if (header < 0 || raw.length === header + 1) malformed();
  const rows = raw.slice(header + 1).map((line) => {
    const match = /^\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$/.exec(line);
    if (!match) malformed();
    const [, index, slot, start, end, length, description] = match;
    if (number(end) - number(start) + 1 !== number(length)) malformed();
    return {
      index: number(index),
      slot,
      startSector: number(start),
      endSector: number(end),
      sectorCount: number(length),
      sectorSize: q.sectorSize,
      description,
      category: slot === "Meta" ? "metadata" : /^-+$/.test(slot) ? "unallocated" : "partition",
    };
  });
  return { ...result, rows };
}

function timestamp(value: string, local: boolean) {
  const parsed = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) \((?:UTC|GMT|UTC0)\)$/.exec(value);
  if (!parsed) malformed();
  if (parsed[1] === "0000-00-00") return undefined;
  return parsed[1] + "T" + parsed[2] + (local ? "" : "Z");
}
export async function listDirectory(path: string, q: z.infer<typeof directory>, signal: AbortSignal) {
  const result = await command("fls", [...flags(q), "-l", path, ...(q.directoryId ? [q.directoryId] : [])], signal);
  const local = q.filesystem === "fat";
  const rows = lines(result.stdout).map((line) => {
    const cells = line.split("\t");
    if (cells.length !== 9) malformed();
    const [head, name, modified, accessed, changed, created, size] = cells;
    const match = /^([A-Za-z?-])\/([A-Za-z?-])\s+(\*\s+)?([0-9-]+)(\(realloc\))?:$/.exec(head);
    if (!match || !address.safeParse(match[4]).success) malformed();
    const [, entryType, inodeType, deleted, fileId, reallocated] = match;
    const type = inodeType === "d" ? "directory" : inodeType === "r" ? "file" : "other";
    return {
      fileId,
      name,
      type,
      entryType,
      inodeType,
      deleted: !!deleted,
      reallocated: !!reallocated,
      size: number(size),
      filesystem: q.filesystem,
      startSector: q.startSector,
      sectorSize: q.sectorSize,
      modifiedAt: timestamp(modified, local),
      accessedAt: timestamp(accessed, local),
      changedAt: timestamp(changed, local),
      createdAt: timestamp(created, local),
      timeBasis: local ? "local time, zone unknown" : "UTC",
    };
  });
  return {
    ...result,
    rows,
    notes: [
      "Deletion flags describe entries. File recovery may be partial or impossible.",
      ...(local ? ["FAT wall times have no recorded UTC offset."] : []),
    ],
  };
}
export async function extract(
  path: string,
  entry: Record<string, unknown>,
  listingRunId: string,
  limit: number,
  signal: AbortSignal,
) {
  const location = filesystem.parse({
    filesystem: entry.filesystem,
    sectorSize: entry.sectorSize,
    startSector: entry.startSector,
  });
  const fileId = address.parse(entry.fileId);
  if (entry.type !== "file" || entry.reallocated || typeof entry.name !== "string" || typeof entry.size !== "number")
    throw new DfaError(
      "disk_entry_unknown",
      "input",
      "Select one regular file or stream without a reallocated identifier.",
    );
  if (entry.size > limit || entry.size > CAP)
    throw new DfaError("evidence_too_large", "evidence", "The file exceeds the extraction limit.");
  const result = await command(
    "icat",
    [...flags(location), ...(entry.deleted ? ["-r"] : []), path, fileId],
    signal,
    limit,
  );
  if (result.stdout.length !== entry.size)
    throw new DfaError("disk_incomplete", "evidence", "Extracted byte count differs from the listing.");
  const deleted = entry.deleted === true;
  const note = deleted
    ? "Deleted entry. A matching length cannot establish completeness or original content."
    : "File bytes as returned by icat.";
  return {
    ...result,
    rows: [
      {
        fileId,
        name: entry.name,
        size: entry.size,
        deleted,
        sha256: sha256Hex(result.stdout),
        listingRunId,
        ...location,
        limitation: note,
      },
    ],
    file: {
      bytes: result.stdout,
      displayName: entry.name,
      locator: listingRunId + "/" + location.startSector + "/" + fileId,
      deleted,
    },
    notes: [note],
  };
}

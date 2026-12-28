import { canonicalJson, sha256Hex, CanonicalRows } from "./canonical.js";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
export { canonicalJson, sha256Hex } from "./canonical.js";

/**
 * Chain-of-custody audit log.
 *
 * Each successful analysis appends one JSONL record containing hashes of its
 * inputs and outputs, chained to the previous record's hash:
 *
 *   record.hash = sha256(prevHash || canonical(record-without-hash))
 *
 * A separately saved tip is needed to detect truncation or a rewritten chain.
 * This is the custody backbone every DFA provider writes through.
 */
export interface CustodyRecord {
  seq: number;
  ts: string;
  /** e.g. "volatility3.pslist" */
  tool: string;
  /** Hash of the canonical tool arguments (image path, plugin, flags). */
  argsHash: string;
  /** Hash of the evidence input (e.g. image SHA-256), when known. */
  evidenceHash?: string;
  /** Hash of the canonical tool output. */
  outputHash: string;
  /**
   * Human-readable detail (e.g. {image, plugin}), ALSO covered by the
   * record hash. Includes potentially sensitive local paths and arguments.
   */
  detail?: unknown;
  prevHash: string;
  hash: string;
  note?: string;
}

const GENESIS = "dfa-custody-genesis-v1";

export type Verification =
  | { ok: true; brokenAt?: never; reason?: never }
  | { ok: false; brokenAt?: number; reason: string };

export interface CustodySnapshot {
  /** Only the verified prefix can be used as report data. */
  records: CustodyRecord[];
  verification: Verification;
  tipHash?: string;
}

const digest = /^[a-f0-9]{64}$/;

function inspect(text: string, expectedTip?: string): CustodySnapshot {
  const records: CustodyRecord[] = [];
  let prev = GENESIS;
  const broken = (reason: string): CustodySnapshot => ({
    records,
    verification: { ok: false, brokenAt: records.length + 1, reason },
  });
  const lines = text.split("\n");
  const tail = lines.pop();
  for (const line of lines) {
    let record: CustodyRecord;
    try {
      record = JSON.parse(line);
    } catch {
      return broken("invalid JSON");
    }
    if (!record || typeof record !== "object" || Array.isArray(record)) return broken("invalid record");
    if (record.seq !== records.length + 1) return broken("sequence mismatch");
    if (record.prevHash !== prev) return broken("prevHash mismatch");
    const { hash, ...body } = record;
    if (
      typeof record.tool !== "string" ||
      !record.tool ||
      typeof record.ts !== "string" ||
      !Number.isFinite(Date.parse(record.ts)) ||
      [record.argsHash, record.outputHash, hash].some((v) => typeof v !== "string" || !digest.test(v)) ||
      (record.evidenceHash !== undefined &&
        (typeof record.evidenceHash !== "string" || !digest.test(record.evidenceHash))) ||
      (record.note !== undefined && typeof record.note !== "string")
    ) {
      return broken("invalid record fields");
    }
    try {
      if (sha256Hex(prev + canonicalJson(body)) !== hash) return broken("record hash mismatch");
    } catch {
      return broken("invalid record content");
    }
    records.push(record);
    prev = hash;
  }
  if (tail) return broken("incomplete JSONL line");
  const tipHash = records.at(-1)?.hash;
  const verification: Verification =
    expectedTip !== undefined && expectedTip !== tipHash ? { ok: false, reason: "tip hash mismatch" } : { ok: true };
  return { records, verification, tipHash };
}

function checkLog(fd: number): void {
  const st = fstatSync(fd);
  if (!st.isFile() || st.nlink !== 1) throw new Error("custody_corrupt: expected a regular log file with one link");
}

export function assertIntact(snapshot: CustodySnapshot): void {
  const v = snapshot.verification;
  if (!v.ok) throw new Error(`custody_corrupt: ${v.reason} at record ${v.brokenAt ?? "tip"}`);
}

export class CustodyLog {
  private checkpoint?: { seq: number; hash: string };

  constructor(readonly path: string) {}

  /** Keep the last verified prefix pinned for the lifetime of this instance. */
  private validate(text: string, expectedTip?: string): CustodySnapshot {
    const snapshot = inspect(text, expectedTip);
    if (!snapshot.verification.ok) return snapshot;
    const prior = this.checkpoint;
    if (prior && snapshot.records[prior.seq - 1]?.hash !== prior.hash) {
      return { records: [], verification: { ok: false, reason: "custody history changed" } };
    }
    if (snapshot.tipHash) this.checkpoint = { seq: snapshot.records.length, hash: snapshot.tipHash };
    return snapshot;
  }

  snapshot(expectedTip?: string): CustodySnapshot {
    let fd: number;
    try {
      fd = openSync(this.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return this.validate("", expectedTip);
      throw new Error("custody_corrupt: cannot open custody log", { cause: err });
    }
    try {
      checkLog(fd);
      return this.validate(readFileSync(fd, "utf8"), expectedTip);
    } finally {
      closeSync(fd);
    }
  }

  append(entry: {
    tool: string;
    args: unknown;
    evidenceHash?: string;
    output: unknown;
    detail?: unknown;
    note?: string;
  }): CustodyRecord {
    if (!entry.tool || (entry.evidenceHash !== undefined && !digest.test(entry.evidenceHash))) {
      throw new Error("Invalid custody entry");
    }
    const argsHash = sha256Hex(canonicalJson(entry.args));
    const outputHash =
      entry.output instanceof CanonicalRows ? entry.output.hash : sha256Hex(canonicalJson(entry.output));
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    // Serialize cooperating writers across processes. Never remove another
    // process's lock, including a stale one left behind by a crashed writer.
    const lock = this.path + ".lock";
    let lockFd: number;
    try {
      lockFd = openSync(lock, "wx", 0o600);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") throw new Error("custody_busy: writer lock exists");
      throw err;
    }
    try {
      writeFileSync(lockFd, String(process.pid));
      const fd = openSync(
        this.path,
        constants.O_CREAT | constants.O_RDWR | constants.O_APPEND | constants.O_NOFOLLOW | constants.O_NONBLOCK,
        0o600,
      );
      try {
        checkLog(fd);
        const snapshot = this.validate(readFileSync(fd, "utf8"));
        assertIntact(snapshot);
        const prevHash = snapshot.tipHash ?? GENESIS;
        const body = {
          seq: snapshot.records.length + 1,
          ts: new Date().toISOString(),
          tool: entry.tool,
          argsHash,
          evidenceHash: entry.evidenceHash,
          outputHash,
          detail: entry.detail,
          prevHash,
          note: entry.note,
        };
        const record = { ...body, hash: sha256Hex(prevHash + canonicalJson(body)) };
        writeFileSync(fd, canonicalJson(record) + "\n");
        fsyncSync(fd);
        this.checkpoint = { seq: record.seq, hash: record.hash };
        return record;
      } finally {
        closeSync(fd);
      }
    } finally {
      closeSync(lockFd);
      unlinkSync(lock);
    }
  }

  readAll(): CustodyRecord[] {
    const snapshot = this.snapshot();
    assertIntact(snapshot);
    return snapshot.records;
  }

  /** A new log can accept its first append but has no history to verify. */
  verificationSummary(expectedTip?: string) {
    const { verification, records, tipHash } = this.snapshot(expectedTip);
    const status: Verification =
      verification.ok && !records.length ? { ok: false, reason: "no custody records" } : verification;
    return { ...status, records: records.length, tipHash };
  }

  verify(expectedTip?: string): Verification {
    const { records, tipHash, ...result } = this.verificationSummary(expectedTip);
    return result;
  }
}

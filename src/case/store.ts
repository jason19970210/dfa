import {
  constants,
  closeSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { hostname } from "node:os";
import { join, resolve } from "node:path";
import { z } from "zod";
import { dfaHome } from "../config.js";
import { DfaError } from "../contracts/errors.js";
import { canonicalJson, CustodyLog, sha256Hex, assertIntact } from "../custody/CustodyLog.js";
import { MAX_RESULT_BYTES } from "../custody/canonical.js";
import * as m from "./model.js";

export function fail(code: string, message: string): never {
  throw new DfaError(
    code,
    code === "case_locked"
      ? "internal"
      : code === "case_integrity" || code === "evidence_compromised"
        ? "evidence"
        : "input",
    message,
    code === "case_locked",
  );
}
function integrity(reason: string): never {
  return fail("case_integrity", reason);
}
function errcode(err: unknown) {
  return (err as NodeJS.ErrnoException)?.code;
}
function directory(path: string, create = false): string {
  try {
    if (create) mkdirSync(path, { recursive: true, mode: 0o700 });
    const info = lstatSync(path);
    if (!info.isDirectory() || info.isSymbolicLink())
      fail("case_path_invalid", "Case directories must be local directories without symlinks.");
    return realpathSync.native(path);
  } catch (e) {
    if (e instanceof DfaError) throw e;
    if (!create && errcode(e) === "ENOENT") fail("case_not_found", "No such case directory.");
    return fail("case_path_invalid", "Cannot access the case directory.");
  }
}
function syncFolder(folder: string) {
  const fd = openSync(folder, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}
function exclusiveFile(path: string, data: Uint8Array | string) {
  const fd = openSync(path, "wx", 0o600);
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}
function readSingle(path: string, max = MAX_RESULT_BYTES): Buffer {
  const fd = openSync(path, constants.O_NOFOLLOW | constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || st.size > max) integrity("Unexpected case file type, link count or size.");
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}
const saved = z.strictObject({ schema: z.literal(1), caseId: m.caseId, event: m.event });
function apply(state: m.Snapshot, e: m.Event, seq: number) {
  const { runs, evidence } = state;
  switch (e.type) {
    case "created": {
      if (seq !== 1) integrity("Duplicate case header.");
      break;
    }
    case "registered": {
      if (e.evidence.parent || e.evidence.hashStatus === "derived" || evidence.has(e.evidence.evidenceId))
        integrity("Invalid original evidence.");
      evidence.set(e.evidence.evidenceId, e.evidence);
      break;
    }
    case "registration_failed":
      state.registrationFailures++;
      break;
    case "compromised": {
      const source = evidence.get(e.evidenceId);
      if (!source) integrity("Unregistered evidence.");
      source.compromised = true;
      break;
    }
    case "started":
      if (!evidence.has(e.run.evidenceId) || runs.has(e.run.runId)) integrity("Invalid run start.");
      runs.set(e.run.runId, e.run);
      break;
    case "finished": {
      const start = runs.get(e.run.runId),
        end = e.run;
      if (!start || start.status !== "running") integrity("Unpaired terminal event.");
      if (end.status === "succeeded") {
        if (!end.outputHash || !end.manifestHash || end.rows === undefined || end.errorCode)
          integrity("Incomplete successful run.");
        if (end.derived) {
          const d = end.derived;
          if (
            d.kind !== "artifact_file" ||
            d.hashStatus !== "derived" ||
            d.parent?.runId !== start.runId ||
            d.parent.evidenceId !== start.evidenceId ||
            evidence.has(d.evidenceId)
          )
            integrity("Invalid derived evidence.");
          evidence.set(d.evidenceId, d);
        }
      } else if (!end.errorCode || end.outputHash || end.derived || end.stdoutHash)
        integrity("Invalid unsuccessful run.");
      runs.set(end.runId, { ...start, ...end });
      break;
    }
    case "tagged":
      if (runs.get(e.tag.reference.runId)?.status !== "succeeded") integrity("Invalid tag reference.");
      state.tags.push(e.tag);
      break;
    case "finding":
      if (
        e.finding.references.length !== e.finding.rowHashes.length ||
        e.finding.references.some((ref) => runs.get(ref.runId)?.status !== "succeeded")
      )
        integrity("Invalid finding reference.");
      state.findings.push(e.finding);
      break;
    case "recovered":
      break;
  }
}

// Preserve the last observed prefix across requests in this process. A saved
// tip from an independent location is still necessary after restart or eviction.
const journals = new Map<string, CustodyLog>();
function caseJournal(path: string) {
  const log = journals.get(path) ?? new CustodyLog(path);
  journals.delete(path);
  journals.set(path, log);
  if (journals.size > 512) journals.delete(journals.keys().next().value!);
  return log;
}

/** Case files are immutable blobs. Only journal events expose them as usable. */
export class CaseStore {
  readonly journal: CustodyLog;
  readonly objects: string;
  readonly dir: string;
  constructor(
    readonly caseId: string,
    create = false,
  ) {
    m.caseId.parse(caseId);
    const base = directory(join(directory(resolve(dfaHome()), create), "cases"), create);
    const path = join(base, caseId);
    if (create) {
      mkdirSync(path, { mode: 0o700 });
      syncFolder(base);
    }
    this.dir = directory(path);
    this.objects = directory(join(this.dir, "objects"), create);
    this.journal = caseJournal(join(this.dir, "journal.jsonl"));
  }
  static create(data: z.infer<typeof m.header>) {
    const store = new CaseStore(m.id("c"), true);
    store.append({ type: "created", ...data, createdAt: new Date().toISOString() });
    return { caseId: store.caseId, ...data };
  }
  static list(offset = 0, limit = 50) {
    let ids: string[] = [];
    try {
      const base = directory(join(directory(resolve(dfaHome())), "cases"));
      ids = readdirSync(base)
        .filter((s) => m.caseId.safeParse(s).success)
        .sort();
    } catch (err) {
      if (!(err instanceof DfaError && err.code === "case_not_found")) throw err;
    }
    const cases = ids.slice(offset, offset + limit).map((caseId) => {
      try {
        const s = new CaseStore(caseId).snapshot();
        return { caseId, ...s.header, evidence: s.evidence.size, runs: s.runs.size };
      } catch {
        return { caseId, unavailable: true };
      }
    });
    return { cases, total: ids.length, offset };
  }

  append(event: m.Event) {
    const detail = saved.parse({ schema: 1, caseId: this.caseId, event });
    const entry = this.journal.append({ tool: "case." + event.type, args: detail, detail, output: detail.event });
    syncFolder(this.dir);
    return entry;
  }
  snapshot(expectedTip?: string): m.Snapshot {
    const checked = this.journal.snapshot(expectedTip);
    assertIntact(checked);
    if (!checked.tipHash) integrity("Missing case journal.");
    const first = saved.safeParse(checked.records[0]?.detail);
    if (!first.success || first.data.event.type !== "created") integrity("Case header is missing.");
    const { type, ...header } = first.data.event;
    const state: m.Snapshot = {
      caseId: this.caseId,
      header,
      evidence: new Map(),
      runs: new Map(),
      tags: [],
      findings: [],
      records: checked.records.length,
      tipHash: checked.tipHash,
      registrationFailures: 0,
    };
    for (const r of checked.records) {
      const parsed = saved.safeParse(r.detail);
      if (
        !parsed.success ||
        parsed.data.caseId !== this.caseId ||
        r.tool !== "case." + parsed.data.event.type ||
        r.argsHash !== sha256Hex(canonicalJson(parsed.data)) ||
        r.outputHash !== sha256Hex(canonicalJson(parsed.data.event))
      )
        integrity("Invalid case journal event.");
      apply(state, parsed.data.event, r.seq);
    }
    return state;
  }

  path(hash: string) {
    if (!m.hash.safeParse(hash).success || directory(this.objects) !== this.objects)
      integrity("Invalid case object path.");
    return join(this.objects, hash);
  }
  read(hash: string) {
    let data: Buffer;
    try {
      data = readSingle(this.path(hash));
    } catch {
      return integrity("A retained case object is missing or unsafe.");
    }
    if (sha256Hex(data) !== hash) integrity("A retained object does not match its digest.");
    return data;
  }
  exportFile(name: string, data: string) {
    if (!/^[0-9a-f]{24}\.(html|json|csv)$/.test(name)) fail("report_name_invalid", "Invalid review file name.");
    const base = directory(join(this.dir, "exports"), true);
    const path = join(base, name);
    exclusiveFile(path, data);
    syncFolder(base);
    return path;
  }
  put(data: string | Buffer) {
    const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : data;
    if (bytes.length > MAX_RESULT_BYTES)
      throw new Error("backend_output_too_large: retained object exceeds its byte limit");
    const hash = sha256Hex(bytes);
    try {
      exclusiveFile(this.path(hash), bytes);
      syncFolder(this.objects);
    } catch (e) {
      if (errcode(e) !== "EEXIST") throw e;
      this.read(hash);
    }
    return hash;
  }

  /** One mutation lease spans hashing, the engine, persistence and the terminal event. */
  async write<T>(fn: (snapshot: m.Snapshot) => T | Promise<T>): Promise<T> {
    const lock = join(this.dir, "writer.lock");
    const holder = JSON.stringify({ pid: process.pid, host: hostname() });
    let recovered: number | undefined;
    try {
      exclusiveFile(lock, holder);
    } catch (err) {
      if (errcode(err) !== "EEXIST") throw err;
      // Only a dead PID on this host can be reclaimed. Limit reclamation to one contender.
      const guard = join(this.dir, "recovery.lock");
      try {
        exclusiveFile(guard, holder);
      } catch {
        return fail("case_locked", "Another case writer is active.");
      }
      try {
        let prior;
        try {
          prior = JSON.parse(readSingle(lock, 2048).toString());
        } catch {
          return fail("case_locked", "Inspect the existing writer lock.");
        }
        if (prior?.host !== hostname() || !Number.isSafeInteger(prior.pid) || prior.pid <= 0)
          return fail("case_locked", "Unknown case lock owner.");
        try {
          process.kill(prior.pid, 0);
        } catch (error) {
          if (errcode(error) === "ESRCH") recovered = prior.pid;
        }
        if (!recovered) return fail("case_locked", `Case writer PID ${prior.pid} is active.`);
        // Only recover the nested append lock when its owner agrees with
        // the verified dead writer. An unrelated lock needs investigation.
        const inner = this.journal.path + ".lock";
        try {
          if (readSingle(inner, 32).toString() !== String(recovered))
            fail("case_locked", "The journal lock has a different owner.");
          unlinkSync(inner);
        } catch (e) {
          if (errcode(e) !== "ENOENT") fail("case_locked", "Inspect the case journal lock.");
        }
        unlinkSync(lock);
        try {
          exclusiveFile(lock, holder);
        } catch {
          return fail("case_locked", "Another case writer acquired the case.");
        }
      } finally {
        unlinkSync(guard);
      }
    }
    try {
      const first = this.snapshot();
      if (recovered) this.append({ type: "recovered", pid: recovered });
      let changed = Boolean(recovered);
      for (const run of first.runs.values()) {
        if (run.status === "running") {
          this.append({
            type: "finished",
            run: {
              runId: run.runId,
              status: "interrupted",
              endedAt: new Date().toISOString(),
              errorCode: "interrupted",
            },
          });
          changed = true;
        }
      }
      return await fn(changed ? this.snapshot() : first);
    } finally {
      unlinkSync(lock);
    }
  }
}

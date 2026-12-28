import { z } from "zod";
import { type ReviewRow, type Snapshot, type timelineInput, searchInput, runId, textField } from "./model.js";
import { CaseStore, fail } from "./store.js";
import { page, pinned, reviewRows } from "./rows.js";

const meanings: Record<string, string> = {
  realtimeUs: "Journal realtime",
  timeCreated: "Event creation",
  dateUtc: "Backup metadata date",
  captureTime: "Crash capture",
  timestamp: "Report timestamp",
  dumpstateTime: "Diagnostic collection",
  logTime: "Log entry",
  firstInstallTime: "Package installation",
  lastUpdateTime: "Package update",
  "CREATION TIME": "Process creation",
  CreateTime: "Creation",
  ExitTime: "Process exit",
  Created: "Creation",
  CommandTime: "Shell command",
  "Start Time": "Start",
  modifiedAt: "File modification",
  createdAt: "File creation",
  changedAt: "Metadata change",
  accessedAt: "File access",
  visitedAt: "Browser visit",
};
const places: Record<number, string> = {
  0: "second",
  3: "millisecond",
  6: "microsecond",
  7: "100 ns",
  9: "nanosecond",
};
interface Time {
  utc?: string;
  precision: string;
  basis: string;
}
const unresolved = (basis: string, precision = "unknown"): Time => ({ precision, basis });
function yearBound(value: number) {
  const d = new Date(value);
  return !Number.isNaN(d.valueOf()) && d.getUTCFullYear() >= 1 && d.getUTCFullYear() <= 9999;
}
function asUtc(ms: number, fraction: string) {
  return new Date(ms).toISOString().slice(0, 19) + "." + fraction.padEnd(9, "0") + "Z";
}
/** Only offset-bearing instants and documented epochs enter UTC order. */
export function normalizeTime(value: string, micros = false): Time {
  if (micros) {
    if (!/^\d{1,20}$/.test(value)) return unresolved("Invalid microsecond timestamp");
    const t = BigInt(value),
      ms = Number(t / 1000000n) * 1000;
    if (!yearBound(ms)) return unresolved("Timestamp outside the supported range");
    return {
      utc: asUtc(ms, (t % 1000000n).toString().padStart(6, "0")),
      precision: "microsecond",
      basis: "Unix microseconds",
    };
  }
  const match = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?\s*(Z|[+-]\d\d:?\d\d)?$/.exec(value);
  if (!match) return unresolved("Incomplete or unsupported timestamp");
  const [, date, clock, part = "", zone] = match;
  const precision = places[part.length] ?? part.length + " fractional digits";
  if (!zone || /^-00:?00$/.test(zone)) return unresolved("Source UTC offset unknown", precision);
  const local = date + "T" + clock;
  const localMs = Date.parse(local + "Z");
  if (!yearBound(localMs) || new Date(localMs).toISOString().slice(0, 19) !== local)
    return unresolved("Invalid calendar time", precision);
  const offset = zone.replace(/([+-]\d\d)(\d\d)$/, "$1:$2");
  const ms = Date.parse(local + offset);
  if (!yearBound(ms)) return unresolved("Invalid time offset", precision);
  return { utc: asUtc(ms, part), precision, basis: offset };
}

export function* rowTimes(row: ReviewRow) {
  for (const [field, meaning] of Object.entries(meanings)) {
    const original = row.fields[field];
    if (typeof original !== "string" && typeof original !== "number") continue;
    if (!String(original).trim() || original === "N/A" || original === "-") continue;
    const time = normalizeTime(String(original), field === "realtimeUs");
    const isVisit =
      field === "visitedAt" &&
      row.operation.endsWith("_browser_history") &&
      typeof row.fields.rawVisitTime === "string" &&
      typeof row.fields.timeBasis === "string";
    if (isVisit) {
      time.basis = String(row.fields.timeBasis);
      if (row.fields.browserFamily === "safari") time.precision = "rounded to microsecond";
    }
    yield {
      runId: row.runId,
      evidenceId: row.evidenceId,
      rowPath: row.rowPath,
      rowHash: row.rowHash,
      target: row.target,
      operation: row.operation,
      labels: row.labels,
      field,
      meaning,
      original: isVisit ? String(row.fields.rawVisitTime) : original,
      ...time,
    };
  }
}
export type TimeEntry = ReturnType<typeof rowTimes> extends Generator<infer T> ? T : never;
export function byTime(a: TimeEntry, b: TimeEntry) {
  const x = a.utc ?? "~",
    y = b.utc ?? "~";
  return x === y ? 0 : x < y ? -1 : 1;
}
export function timeline(store: CaseStore, state: Snapshot, q: z.infer<typeof timelineInput>) {
  const cursor = pinned(state, q);
  const from = q.from && normalizeTime(q.from).utc,
    to = q.to && normalizeTime(q.to).utc;
  if ((q.from && !from) || (q.to && !to) || (from && to && from >= to))
    fail("time_interval_invalid", "Use explicit offsets and an increasing half-open interval.");
  const events: TimeEntry[] = [];
  let unplaced = 0,
    withoutTime = 0;
  for (const row of reviewRows(store, state, q)) {
    let seen = false;
    for (const event of rowTimes(row)) {
      seen = true;
      if (!event.utc) {
        unplaced++;
        if (from || to) continue;
      } else if ((from && event.utc < from) || (to && event.utc >= to)) continue;
      if (events.length >= 100000)
        throw new Error("backend_output_too_large: narrow the timeline to at most 100000 events");
      events.push(event);
    }
    if (!seen) withoutTime++;
  }
  events.sort(byTime);
  return {
    ...page(events, cursor),
    unresolved: unplaced,
    rowsWithoutTimestamp: withoutTime,
    tipHash: state.tipHash,
    interpretation: "UTC where supported. Rows without a known offset are excluded from date ranges.",
  };
}

const side = z.strictObject({ runId, column: textField(128) });
export const joinInput = searchInput
  .pick({ caseId: true, expectedTip: true, offset: true, limit: true, fragmentOffset: true })
  .extend({ left: side, right: side });
export function correlate(store: CaseStore, state: Snapshot, q: z.infer<typeof joinInput>) {
  const cursor = pinned(state, q);
  type Scalar = string | number | boolean;
  type Hit = Pick<ReviewRow, "runId" | "rowPath" | "evidenceId" | "rowHash">;
  type Group = { value: Scalar; left: Hit[]; right: Hit[]; leftTotal: number; rightTotal: number };
  const values = new Map<Scalar, Group>();
  let count = 0;
  if (q.left.runId === q.right.runId) fail("correlation_invalid", "Select two distinct completed runs.");
  for (const side of ["left", "right"] as const) {
    const { runId, column } = q[side];
    for (const row of reviewRows(store, state, { runId })) {
      if (!Object.hasOwn(row.fields, column)) continue;
      const value = row.fields[column];
      if ((typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") || value === "")
        continue;
      if (++count > 200000 || (typeof value === "string" && value.length > 4096))
        throw new Error("backend_output_too_large: choose shorter fields or smaller result sets for correlation");
      if (side === "right" && !values.has(value)) continue;
      if (!values.has(value)) values.set(value, { value, left: [], right: [], leftTotal: 0, rightTotal: 0 });
      const group = values.get(value)!;
      if (side === "left") group.leftTotal++;
      else group.rightTotal++;
      if (group[side].length < 20)
        group[side].push({ runId, rowPath: row.rowPath, evidenceId: row.evidenceId, rowHash: row.rowHash });
    }
  }
  return {
    ...page(
      [...values.values()].filter((g) => g.rightTotal),
      cursor,
    ),
    tipHash: state.tipHash,
    interpretation:
      "Equal scalar values only. Equality does not establish identity or causation. Up to 20 source references per side are shown.",
  };
}

import { CanonicalRows, MAX_RESULT_BYTES } from "../custody/canonical.js";
import { assertIntact, type CustodyLog, type CustodyRecord } from "../custody/CustodyLog.js";
import type { Analysis, Source } from "../contracts/analysis.js";

const MAX_ROWS = 200;
const PAGE_BYTES = 32 * 1024;
const MAX_RESULTS = 8;

interface StoredResult {
  metadata: Source & { columns: string[] };
  record: CustodyRecord;
  output: CanonicalRows;
  columnsTruncated: boolean;
}

/** Bounded session-only cache for path-based calls. Case calls use a separate object store. */
export class SessionResults {
  private readonly results = new Map<number, StoredResult>();
  private bytes = 0;

  constructor(private readonly custody: CustodyLog) {}

  save(result: Analysis, tool: string, offset: number) {
    const { source, expectedSha256, parameters, columns, rows } = result;
    const output = new CanonicalRows(rows);
    const detail = { ...source, ...parameters, expectedSha256 };
    const notes = [`rows=${rows.length}`];
    if (source.kind === "memory" && source.pid !== undefined) notes.push(`PID filter=${source.pid}`);
    if (source.kind === "memory" && source.warnings) notes.push(...source.warnings);
    if (source.kind === "memory" && source.bannerSummary) notes.push(...source.bannerSummary.warnings);
    if (source.kind === "artifact" && source.domain !== undefined)
      notes.push(`domain filter=${JSON.stringify(source.domain)}`);
    if (expectedSha256) notes.push("expected SHA-256 matched");
    const record = this.custody.append({
      tool,
      args: detail,
      evidenceHash: source.evidenceSha256,
      output,
      detail,
      note: notes.join(", "),
    });
    const columnsTruncated = Buffer.byteLength(JSON.stringify(columns)) > 4096;
    const stored = {
      metadata: { ...source, columns: columnsTruncated ? [] : columns },
      columnsTruncated,
      record,
      output,
    };
    while (this.results.size >= MAX_RESULTS || this.bytes + output.bytes > MAX_RESULT_BYTES) {
      this.evict(this.results.values().next().value!);
    }
    this.results.set(record.seq, stored);
    this.bytes += output.bytes;
    return page(stored, offset, 0);
  }

  private evict(entry: StoredResult) {
    this.results.delete(entry.record.seq);
    this.bytes -= entry.output.bytes;
  }

  read(seq: number, offset: number, fragmentOffset: number) {
    const stored = this.results.get(seq);
    if (!stored) throw new Error("result_unavailable: result evicted or from another session");
    const snapshot = this.custody.snapshot();
    assertIntact(snapshot);
    if (snapshot.records[seq - 1]?.hash !== stored.record.hash) {
      throw new Error("custody_corrupt: cached result does not match the active log");
    }
    return page(stored, offset, fragmentOffset);
  }
}

function page(stored: StoredResult, offset: number, fragmentOffset: number) {
  const { record, metadata, output, columnsTruncated } = stored;
  const { values } = output;
  const rows: unknown[] = [];
  const custodySeq = record.seq;
  let bytes = 0;
  let cursor = offset;
  let rowFragment: string | undefined;
  let nextFragment = 0;
  if (
    fragmentOffset &&
    (cursor >= values.length ||
      fragmentOffset >= values[cursor].length ||
      (values[cursor].length <= PAGE_BYTES && Buffer.byteLength(values[cursor]) <= PAGE_BYTES) ||
      /[\uDC00-\uDFFF]/.test(values[cursor][fragmentOffset]))
  ) {
    throw new Error("result_cursor_invalid: use the next cursor returned by DFA");
  }
  while (cursor < values.length && rows.length < MAX_ROWS) {
    const json = values[cursor];
    // Very large rows are fetched in many fragments. The UTF-16 length
    // already gives a lower bound on UTF-8 bytes, avoiding a full rescan.
    const size = json.length > PAGE_BYTES ? json.length : Buffer.byteLength(json);
    if (size + bytes > PAGE_BYTES) {
      if (rows.length) break;
      // Preserve the entire JSON of a single large row (e.g. a pstree root)
      // without splitting a UTF-16 surrogate pair between fragments.
      let end = Math.min(fragmentOffset + 8192, json.length);
      if (end < json.length && /[\uDC00-\uDFFF]/.test(json[end])) end--;
      rowFragment = json.slice(fragmentOffset, end);
      if (end === json.length) cursor++;
      else nextFragment = end;
      break;
    }
    rows.push(JSON.parse(json));
    bytes += size;
    cursor++;
  }
  const truncated = cursor < values.length;
  return {
    ...metadata,
    columnsTruncated,
    rowsTotal: values.length,
    offset,
    rowsShown: rows.length,
    rows,
    truncated,
    custodySeq,
    custodyHash: record.hash,
    outputHash: record.outputHash,
    ...(rowFragment !== undefined && { rowFragment, fragmentOffset }),
    ...(truncated && { next: { custodySeq, offset: cursor, ...(nextFragment && { fragmentOffset: nextFragment }) } }),
    ...(rowFragment !== undefined
      ? {
          limitation:
            "Partial row. Concatenate rowFragment strings for this offset before parsing JSON. Pass next to dfa_result_page when present.",
        }
      : truncated
        ? { limitation: "Partial result. Pass next to dfa_result_page for the same analysis." }
        : {}),
  };
}

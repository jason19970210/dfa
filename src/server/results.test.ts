import { tempDir } from "../testing/tempDir.js";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CustodyLog, canonicalJson, sha256Hex } from "../custody/CustodyLog.js";
import { CanonicalRows } from "../custody/canonical.js";
import { SessionResults } from "./results.js";

function session() {
  return new SessionResults(new CustodyLog(join(tempDir("dfa-session-"), "log")));
}

describe("session result cache", () => {
  const result = {
    source: {
      kind: "memory" as const,
      target: "windows" as const,
      evidenceSha256: "e".repeat(64),
      image: "/evidence",
      imageSha256: "e".repeat(64),
      plugin: "windows.pslist",
    },
    parameters: { volArgs: [] },
    columns: ["PID"],
    rows: [{ PID: 1 }],
  };

  it("preserves the original custody canonical hash for every page size", () => {
    for (const rows of [[], result.rows, [JSON.parse('{"__proto__":42}'), { nested: [{ b: 2, a: "甲" }] }]]) {
      const encoded = new CanonicalRows(rows);
      expect(encoded.hash).toBe(sha256Hex(canonicalJson(rows)));
      expect(encoded.bytes).toBe(Buffer.byteLength(canonicalJson(rows)));
    }
  });

  it("evicts the oldest result and isolates server sessions", () => {
    const cache = session();
    for (let i = 0; i < 9; i++) cache.save(result, "pslist", 0);
    expect(() => cache.read(1, 0, 0)).toThrow(/^result_unavailable/);
    expect(() => session().read(9, 0, 0)).toThrow(/^result_unavailable/);
    expect(cache.read(2, 0, 0)).toMatchObject({ rows: result.rows, custodySeq: 2 });
  });

  it("does not skip rows when the byte limit is reached", () => {
    const cache = session();
    const rows = Array.from({ length: 8 }, (_, PID) => ({ PID, notes: "a".repeat(10000) }));
    const first = cache.save({ ...result, rows }, "pslist", 0);
    expect(first.rows).toEqual(rows.slice(0, 3));
    expect(first.next).toEqual({ custodySeq: 1, offset: 3 });
    expect(cache.read(1, 3, 0).rows).toEqual(rows.slice(3, 6));
    expect(() => cache.read(1, 1, 2)).toThrow(/^result_cursor_invalid/);
  });
});

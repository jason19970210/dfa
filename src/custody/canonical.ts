import { createHash } from "node:crypto";

export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    // Null prototype: assigning an own "__proto__" key to a plain {} would
    // set the prototype instead and silently drop the key from the hash.
    const out = Object.create(null) as Record<string, unknown>;
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      out[k] = sortKeys((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export const MAX_RESULT_BYTES = 64 * 1024 * 1024;

/** Hash exactly the canonical array, retaining its individual row encodings for paging. */
export class CanonicalRows {
  readonly values: readonly string[];
  readonly hash: string;
  readonly bytes: number;

  constructor(rows: Record<string, unknown>[]) {
    const hash = createHash("sha256").update("[");
    const values: string[] = [];
    let bytes = 2;
    for (const row of rows) {
      const json = canonicalJson(row);
      bytes += Buffer.byteLength(json) + Number(values.length > 0);
      if (bytes > MAX_RESULT_BYTES || values.length >= 1_000_000) {
        throw new Error("backend_output_too_large: normalized result exceeds 64 MiB or one million rows");
      }
      if (values.length) hash.update(",");
      hash.update(json);
      values.push(json);
    }
    this.hash = hash.update("]").digest("hex");
    this.values = values;
    this.bytes = bytes;
  }
}

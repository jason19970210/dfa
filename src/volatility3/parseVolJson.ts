type Row = Record<string, unknown>;

function malformed(detail: string): Error {
  return new Error(`backend_malformed_output: vol JSON renderer output ${detail}`);
}

function isObject(value: unknown): value is Row {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function checkRows(rows: unknown[], depth = 0): asserts rows is Row[] {
  if (depth > 256) throw malformed("exceeds tree depth limit");
  for (const row of rows) {
    if (!isObject(row)) throw malformed("contains a non-object row");
    if (row.__children !== undefined) {
      if (!Array.isArray(row.__children)) throw malformed("has invalid children");
      checkRows(row.__children, depth + 1);
    }
  }
}

// Addresses in vol's JSON are often 64-bit integers. Never hash or display
// the rounded value. On older runtimes without reviver source, fail closed.
function preserveNumbers(_key: string, value: unknown, context?: { source?: string }): unknown {
  if (typeof value !== "number") return value;
  if (!Number.isFinite(value)) throw malformed("contains a non-finite number");
  if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
    if (!context?.source) throw malformed("needs Node 22+ for 64-bit integers");
    return context.source;
  }
  return value;
}

export function parseVolJson(stdout: string): { rows: Row[]; columns: string[] } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout, preserveNumbers);
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof RangeError)
      throw malformed("is invalid JSON or too deeply nested");
    throw error;
  }
  if (Array.isArray(parsed)) {
    checkRows(parsed);
    const columns = new Set<string>();
    for (const row of parsed) for (const key of Object.keys(row)) columns.add(key);
    return { rows: parsed, columns: [...columns] };
  }
  if (!isObject(parsed) || !Array.isArray(parsed.columns) || !Array.isArray(parsed.rows)) {
    throw malformed("has neither a row array nor columns/rows");
  }
  const columns = parsed.columns.map((col: unknown) => {
    if (!isObject(col) || typeof col.name !== "string" || !col.name) throw malformed("has invalid columns");
    return col.name;
  });
  if (new Set(columns).size !== columns.length) throw malformed("has duplicate columns");
  const rows = parsed.rows.map((row: unknown) => {
    if (!Array.isArray(row) || row.length !== columns.length) throw malformed("has invalid row width");
    return Object.fromEntries(columns.map((name, i) => [name, row[i]]));
  });
  checkRows(rows);
  return { rows, columns };
}

import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { toDfaError } from "./errors.js";

/** Where untrusted bytes came from: the image, the on-disk custody log, or backend output. */
export type UntrustedSource = "input" | "evidence" | "custody" | "backend";

function provenance(source: UntrustedSource | false) {
  return { provenance: { untrusted_content: source !== false, source: source || "dfa" } };
}

/** Success result. `source` names where untrusted bytes in the payload came from; false = dfa's own data. */
export function okResult(data: Record<string, unknown>, source: UntrustedSource | false): CallToolResult {
  const payload = { ...data, ...provenance(source) };
  return {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    structuredContent: payload,
    _meta: provenance(source),
  };
}

/** Failure as a tool result (not a protocol error) so the agent can correct course. */
export function errorResult(err: unknown, source?: UntrustedSource | false): CallToolResult {
  const e = toDfaError(err);
  const error = {
    code: e.code,
    category: e.category,
    message: e.message.slice(0, 4096),
    retryable: e.retryable,
    remediation: e.remediation,
  };
  const origin = source ?? (e.category === "backend" ? "backend" : e.code === "custody_corrupt" ? "custody" : "input");
  return { ...okResult({ error }, origin), isError: true };
}

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { createServer, DFA_VERSION } from "../server/index.js";
import { commands } from "./catalog.js";

const usage = [
  "Usage: dfa-agents case <action> [<JSON object> | -]",
  "Use - to read one JSON object from stdin. Prefer stdin for sensitive input.",
  ...Object.entries(commands).map(([action, tool]) => "  " + action.padEnd(14) + tool),
].join("\n");

async function readInput() {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    if (length > 1024 * 1024) throw new Error("Case input exceeds 1 MiB.");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Use the server's validation, provenance and error handling for the CLI too. */
export async function caseCommand(args: string[]) {
  const [action, source = "{}"] = args;
  if (action === "--help" || action === "-h") {
    console.log(usage);
    return;
  }
  if (!Object.hasOwn(commands, action) || args.length > 2) {
    console.error(usage);
    process.exitCode = 2;
    return;
  }
  const text = source === "-" ? await readInput() : source;
  let input: Record<string, unknown>;
  try {
    input = JSON.parse(text);
    if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error();
  } catch {
    console.error("Expected one JSON object.");
    process.exitCode = 2;
    return;
  }
  const [a, b] = InMemoryTransport.createLinkedPair();
  const server = createServer();
  const client = new Client({ name: "dfa-cli", version: DFA_VERSION });
  const abort = new AbortController();
  const cancel = () => abort.abort();
  process.once("SIGINT", cancel);
  process.once("SIGTERM", cancel);
  try {
    await server.connect(b);
    await client.connect(a);
    const result = CallToolResultSchema.parse(
      await client.callTool({ name: commands[action as keyof typeof commands], arguments: input }, undefined, {
        timeout: 900000,
        signal: abort.signal,
      }),
    );
    const output = result.structuredContent ?? {
      error: { code: "invalid_input", message: "Check the action and its argument schema." },
    };
    console.log(JSON.stringify(output, null, 2));
    if (result.isError || output.ok === false) process.exitCode = 1;
  } finally {
    process.off("SIGINT", cancel);
    process.off("SIGTERM", cancel);
    await client.close();
    await server.close();
  }
}

import { fileURLToPath } from "node:url";
import { z } from "zod";
import type { Analysis } from "../contracts/analysis.js";
import { DfaError } from "../contracts/errors.js";
import { MAX_RESULT_BYTES } from "../custody/canonical.js";
import { VerifiedEvidence, type EvidenceOptions } from "../evidence/VerifiedEvidence.js";
import { runCommand } from "../process/runCommand.js";
import { ARTIFACT_TOOLS, fileLimitMiB, type ArtifactOperation } from "./catalog.js";

const reader = fileURLToPath(new URL("../../engines/read.py", import.meta.url));
const flags = ["-I", "-S", "-B", reader];
const MiB = 1024 * 1024;
const format = "dfa-artifacts-v1";

const health = z.object({
  format: z.literal(format),
  python: z.string(),
  sqlite: z.string(),
  operations: z.array(z.string()),
});

export class ArtifactClient {
  readonly bin = process.env.DFA_PYTHON_BIN ?? "python3";
  constructor(private readonly evidence = new VerifiedEvidence()) {}

  async checkAvailable(signal?: AbortSignal) {
    try {
      const { stdout } = await runCommand(this.bin, [...flags, "--check"], {
        signal,
        timeoutMs: 10_000,
        maxStdoutBytes: 16384,
      });
      const { operations, ...version } = health.parse(JSON.parse(stdout));
      const registered = Object.keys(ARTIFACT_TOOLS);
      if (operations.length !== registered.length || registered.some((key) => !operations.includes(key))) {
        throw new Error("Bundled artifact reader and MCP catalog differ");
      }
      return { ok: true, ...version };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message.slice(0, 500) : "Artifact reader unavailable" };
    }
  }

  async run(
    key: ArtifactOperation,
    input: string,
    options: EvidenceOptions & { domain?: string } = {},
  ): Promise<Analysis> {
    if (!Object.hasOwn(ARTIFACT_TOOLS, key)) throw new Error("Unknown artifact reader");
    const { domain, signal, expectedSha256 } = options;
    if (domain !== undefined && key !== "ios_backup_files") throw new Error("Unsupported domain filter");
    const { path, sha256, check } = await this.evidence.prepare(input, options, fileLimitMiB(key) * MiB);
    const args = [...flags, key, path, ...(domain === undefined ? [] : [domain])];
    let stdout: string;
    try {
      ({ stdout } = await runCommand(this.bin, args, {
        signal,
        timeoutMs: 120_000,
        maxStdoutBytes: MAX_RESULT_BYTES,
        maxStderrBytes: 2048,
        memoryLimitBytes: 1024 * MiB,
      }));
    } catch (error) {
      const message = error instanceof Error ? error.message : "";
      const match = /\nSTDERR: DFA_INVALID: ([^\n]+)/.exec(message);
      if (match)
        throw new DfaError("artifact_invalid", "evidence", match[1], false, "Verify the input format in dfa_targets.");
      if (message.startsWith("backend_failed:")) {
        throw new DfaError(
          "artifact_backend_failed",
          "backend",
          "The offline artifact reader failed.",
          false,
          "Check dfa_doctor and DFA_PYTHON_BIN. Python 3.11+ with sqlite3 is required.",
        );
      }
      throw error;
    }
    check();
    let data;
    try {
      data = JSON.parse(stdout);
    } catch {
      throw new Error("backend_malformed_output: artifact reader returned invalid JSON");
    }
    if (
      data?.format !== format ||
      !Array.isArray(data.rows) ||
      !data.rows.every((r: unknown) => r !== null && typeof r === "object" && !Array.isArray(r))
    ) {
      throw new Error("backend_malformed_output: invalid artifact row envelope");
    }
    const columns = new Set<string>();
    for (const row of data.rows) for (const column of Object.keys(row)) columns.add(column);
    return {
      source: {
        kind: "artifact",
        target: ARTIFACT_TOOLS[key].target,
        parser: key,
        path,
        evidenceSha256: sha256,
        ...(domain !== undefined && { domain }),
      },
      parameters: { readerVersion: format },
      execution: { stdout, argv: [this.bin, ...args] },
      expectedSha256: expectedSha256?.toLowerCase(),
      rows: data.rows,
      columns: [...columns],
    };
  }
}

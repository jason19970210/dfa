import { mkdirSync } from "node:fs";
import { MAX_RESULT_BYTES } from "../custody/canonical.js";
import { parseVolJson } from "./parseVolJson.js";
import { symbolDirs, volCacheDir, volEnv } from "../config.js";
import { VerifiedEvidence, type EvidenceOptions } from "../evidence/VerifiedEvidence.js";
import { runCommand } from "../process/runCommand.js";
import type { Target } from "../targets.js";
import { MEMORY_TOOLS, VOLATILITY_PLUGINS, type VolatilityPluginKey } from "./plugins.js";
export { VOLATILITY_PLUGINS, type VolatilityPluginKey } from "./plugins.js";

export interface VolatilityRunOptions extends EvidenceOptions {
  pid?: number;
  /** Per-run timeout in ms. Defaults to 10 minutes (malfind can be slow). */
  timeoutMs?: number;
}

export interface VolatilityResult {
  stdout: string;
  plugin: string;
  /** Realpath of the image actually analyzed. */
  image: string;
  imageSha256: string;
  /** Supplied comparison digest, when checked. */
  expectedSha256?: string;
  /** Exact vol argv, for custody. */
  volArgs: string[];
  /** Parsed rows from the JSON renderer. */
  rows: Record<string, unknown>[];
  columns: string[];
  /** Raw stderr for diagnostics (truncated). */
  stderr: string;
}

export class Volatility3Client {
  readonly volBin: string;

  constructor(
    volBin?: string,
    private readonly evidence = new VerifiedEvidence(),
  ) {
    this.volBin = volBin ?? process.env.DFA_VOL_BIN ?? "vol";
  }

  async checkAvailable(
    signal?: AbortSignal,
    target?: Target,
  ): Promise<{
    ok: boolean;
    version?: string;
    error?: string;
    plugins?: { required: number; missing: string[] };
  }> {
    try {
      const { stdout } = await runCommand(this.volBin, ["--offline", "--help"], {
        timeoutMs: 30_000,
        maxStdoutBytes: 4 * 1024 * 1024,
        env: volEnv(),
        signal,
      });
      const lines = stdout.split("\n");
      const version = lines[0].trim().slice(0, 120);
      if (!/^Volatility 3 Framework /i.test(version))
        return { ok: false, version, error: "Unrecognized Volatility executable." };
      // Match whole plugin IDs, allowing the class suffix printed by vol.
      // The Linux and macOS banner tools use the same underlying plugin.
      const expected = new Set(
        Object.values(MEMORY_TOOLS)
          .filter((op) => !target || op.target === target)
          .map((op) => op.plugin),
      );
      const advertised = lines.map((line) => line.trim().split(/\s+/, 1)[0]);
      const missing = [...expected].filter(
        (plugin) => !advertised.some((name) => name === plugin || name.startsWith(plugin + ".")),
      );
      return {
        ok: missing.length === 0,
        version,
        plugins: { required: expected.size, missing },
        ...(missing.length && { error: "Some configured plugins are missing from the Volatility help listing." }),
      };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  async imageSha256(input: string, signal?: AbortSignal): Promise<string> {
    return (await this.evidence.prepare(input, { signal })).sha256;
  }

  async run(
    pluginKey: VolatilityPluginKey,
    requestedPath: string,
    options: VolatilityRunOptions = {},
  ): Promise<VolatilityResult> {
    if (!Object.hasOwn(VOLATILITY_PLUGINS, pluginKey)) throw new Error("Unknown plugin");
    const plugin = VOLATILITY_PLUGINS[pluginKey];
    const { pid, expectedSha256, signal } = options;
    if (pid !== undefined && (!MEMORY_TOOLS[pluginKey].pid || !Number.isSafeInteger(pid) || pid <= 0))
      throw new Error("Invalid or unsupported PID filter");
    const { path: imagePath, sha256: imageSha256, check } = await this.evidence.prepare(requestedPath, options);
    mkdirSync(volCacheDir(), { recursive: true, mode: 0o700 });
    // Vol-level flags (offline, cache, symbols, -f, -r) must precede the
    // plugin name; the validated PID filter follows it.
    // --offline: no symbol downloads, so no network and no writes into the
    // vol install; Windows symbols must be provisioned via DFA_SYMBOL_DIRS.
    const args = [
      // -q: no progress lines, so a failure's stderr is the actual error.
      "-q",
      "--offline",
      "--cache-path",
      volCacheDir(),
      // One semicolon-separated value: vol 2.28.2 keeps only the last of repeated -s flags.
      ...(symbolDirs().length > 0 ? ["-s", symbolDirs().join(";")] : []),
      "-f",
      imagePath,
      "-r",
      "json",
      plugin,
      ...(pid === undefined ? [] : ["--pid", String(pid)]),
    ];
    const { stdout, stderr } = await runCommand(this.volBin, args, {
      timeoutMs: options.timeoutMs ?? 10 * 60 * 1000,
      signal,
      maxStdoutBytes: MAX_RESULT_BYTES,
      memoryLimitBytes: 4 * 1024 * 1024 * 1024,
      env: volEnv(),
    });
    check();
    const parsed = parseVolJson(stdout);
    return {
      stdout,
      plugin,
      image: imagePath,
      imageSha256,
      expectedSha256: expectedSha256?.toLowerCase(),
      volArgs: args,
      rows: parsed.rows,
      columns: parsed.columns,
      stderr: stderr.slice(0, 2000),
    };
  }
}

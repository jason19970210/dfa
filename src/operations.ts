import { ArtifactClient } from "./artifacts/ArtifactClient.js";
import { ARTIFACT_TOOLS, type ArtifactOperation } from "./artifacts/catalog.js";
import type { Analysis } from "./contracts/analysis.js";
import { DfaError } from "./contracts/errors.js";
import { VerifiedEvidence, type EvidenceOptions } from "./evidence/VerifiedEvidence.js";
import type { Target } from "./targets.js";
import { Volatility3Client } from "./volatility3/Volatility3Client.js";
import { MEMORY_TOOLS, type VolatilityPluginKey } from "./volatility3/plugins.js";
import { summarizeBanners } from "./volatility3/banners.js";

export type OperationOptions = EvidenceOptions & { domain?: string; pid?: number };
export interface Operation {
  name: string;
  id: string;
  kind: "artifact_file" | "memory_image";
  target: Target;
  description: string;
  method: string;
  input: string;
  filter?: "domain" | "pid";
  run: (source: VerifiedEvidence, path: string, input: OperationOptions) => Promise<Analysis>;
}
export async function memoryAnalysis(
  vol: Volatility3Client,
  key: VolatilityPluginKey,
  path: string,
  options: OperationOptions,
): Promise<Analysis> {
  const { image, imageSha256, plugin, expectedSha256, volArgs, rows, columns, stdout } = await vol.run(
    key,
    path,
    options,
  );
  const target = MEMORY_TOOLS[key].target;
  // Volatility 2.28.2 compares the image's numeric protocol family against
  // the analysis host's constants. Keep missing values intact on every host.
  const missingIPv6 =
    plugin === "linux.sockstat"
      ? rows.reduce(
          (count, row) =>
            count +
            Number(row.Family === "AF_INET6" && (row["Source Addr"] == null || row["Destination Addr"] == null)),
          0,
        )
      : 0;
  return {
    source: {
      kind: "memory",
      target,
      ...(missingIPv6 > 0 && {
        warnings: [
          `${missingIPv6} ${missingIPv6 === 1 ? "socket row lacks" : "socket rows lack"} an IPv6 address. Cross-check linux.sockstat on a Linux host before drawing conclusions.`,
        ],
      }),
      ...(plugin === "banners" && target !== "windows" && { bannerSummary: summarizeBanners(rows, target) }),
      image,
      imageSha256,
      plugin,
      evidenceSha256: imageSha256,
      ...(options.pid !== undefined && { pid: options.pid }),
    },
    parameters: { volArgs },
    execution: { stdout, argv: [vol.volBin, ...volArgs] },
    expectedSha256,
    rows,
    columns,
  };
}
const memory = (Object.keys(MEMORY_TOOLS) as VolatilityPluginKey[]).map((key): Operation => {
  const op = MEMORY_TOOLS[key];
  return {
    name: "dfa_volatility_" + key,
    id: "volatility3." + key,
    kind: "memory_image",
    target: op.target,
    description: op.description,
    method: op.plugin,
    input: "a local memory image",
    filter: op.pid ? "pid" : undefined,
    run: (source, path, input) => memoryAnalysis(new Volatility3Client(undefined, source), key, path, input),
  };
});
const artifacts = (Object.keys(ARTIFACT_TOOLS) as ArtifactOperation[]).map((key): Operation => {
  const op = ARTIFACT_TOOLS[key];
  return {
    name: "dfa_" + key,
    id: "artifact." + key,
    kind: "artifact_file",
    target: op.target,
    description: op.description,
    method: key,
    input: op.input,
    filter: key === "ios_backup_files" ? "domain" : undefined,
    run: (source, path, input) => new ArtifactClient(source).run(key, path, input),
  };
});
export const operations = new Map([...memory, ...artifacts].map((op) => [op.name, op]));
export function operationFor(name: string, kind: string, target: string | undefined, opts: OperationOptions) {
  const op = operations.get(name);
  if (!op) throw new DfaError("operation_unknown", "input", "Choose a registered analysis name from dfa_targets.");
  if (op.kind !== kind)
    throw new DfaError(
      "evidence_kind_mismatch",
      "input",
      "This operation does not accept the registered evidence kind.",
    );
  if (target && op.target !== target)
    throw new DfaError("target_mismatch", "input", "The selected operation and declared platform differ.");
  if ((opts.pid !== undefined && op.filter !== "pid") || (opts.domain !== undefined && op.filter !== "domain"))
    throw new DfaError("unsupported_filter", "input", "The operation does not accept this filter.");
  return op;
}

export async function engineMetadata(op: Operation, signal: AbortSignal) {
  if (op.kind === "memory_image") {
    const vol = new Volatility3Client();
    const probe = await vol.checkAvailable(signal, op.target);
    if (!probe.version || probe.plugins?.missing.includes(op.method))
      throw new DfaError(
        "engine_unavailable",
        "backend",
        "Check dfa_doctor for the selected target and locally installed Volatility plugins.",
      );
    return { name: "Volatility 3", version: probe.version, method: op.method };
  }
  const probe = await new ArtifactClient().checkAvailable(signal);
  if (!("format" in probe))
    throw new DfaError(
      "engine_unavailable",
      "backend",
      "Check the artifact reader with dfa_doctor. Python 3.11+ with sqlite3 is required.",
    );
  return {
    name: "DFA artifact reader",
    version: probe.format,
    python: probe.python,
    sqlite: probe.sqlite,
    method: op.method,
  };
}

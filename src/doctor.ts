import { diskStatus } from "./disk/adapter.js";
import type { ArtifactClient } from "./artifacts/ArtifactClient.js";
import type { Volatility3Client } from "./volatility3/Volatility3Client.js";
import { hasMemoryTools, type Target } from "./targets.js";

/** A phone-only case has no dependency on Volatility or its symbol cache. */
export async function checkEngines(
  vol: Volatility3Client,
  artifacts: ArtifactClient,
  target?: Target,
  signal?: AbortSignal,
) {
  const [volatility3, artifactReader, sleuthKit] = await Promise.all([
    hasMemoryTools(target) ? vol.checkAvailable(signal, target) : undefined,
    artifacts.checkAvailable(signal),
    !target ? diskStatus(signal) : undefined,
  ]);
  return {
    ...(target && { target }),
    ...(volatility3 && { volatility3 }),
    artifactReader,
    ...(sleuthKit && { sleuthKit }),
    ok: artifactReader.ok && (volatility3?.ok ?? true),
  };
}

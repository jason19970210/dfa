import { createHash } from "node:crypto";
import { createReadStream, existsSync, realpathSync, statSync } from "node:fs";
import { sep } from "node:path";
import { custodyPath, volCacheDir } from "../config.js";
import { ensureUnchanged, fileIdentity, resolveEvidencePath } from "./paths.js";

export interface EvidenceOptions {
  expectedSha256?: string;
  signal?: AbortSignal;
}

/** Both engines must verify the same canonical file before and after processing. */
export class VerifiedEvidence {
  private readonly hashes = new Map<string, { identity: string; sha256: string }>();
  constructor(private readonly root?: string) {}

  async prepare(input: string, { signal, expectedSha256 }: EvidenceOptions = {}, maxBytes?: number) {
    const path = resolveEvidencePath(input, this.root);
    const log = custodyPath();
    const cache = volCacheDir();
    if (
      (existsSync(log) && realpathSync.native(log) === path) ||
      (existsSync(cache) && path.startsWith(realpathSync.native(cache) + sep))
    ) {
      throw new Error("evidence_path_invalid: keep evidence separate from the custody log and engine cache");
    }
    const identity = fileIdentity(path);
    if (maxBytes !== undefined && statSync(path).size > maxBytes) {
      throw new Error(`evidence_too_large: input exceeds the selected reader's limit of ${maxBytes} bytes`);
    }
    if (signal?.aborted) throw new Error("backend_aborted: cancelled before hashing");
    const cached = this.hashes.get(path);
    let sha256: string;
    if (cached?.identity === identity) {
      sha256 = cached.sha256;
    } else {
      const hash = createHash("sha256");
      try {
        for await (const chunk of createReadStream(path, { signal, highWaterMark: 1024 * 1024 })) hash.update(chunk);
      } catch (error) {
        if (signal?.aborted) throw new Error("backend_aborted: cancelled while hashing");
        throw error;
      }
      sha256 = hash.digest("hex");
    }
    const check = () => ensureUnchanged(path, identity);
    check();
    if (this.hashes.size >= 128) this.hashes.clear();
    this.hashes.set(path, { identity, sha256 });
    if (expectedSha256 !== undefined && sha256 !== expectedSha256.toLowerCase()) {
      throw new Error("evidence_hash_mismatch: file differs from the expected SHA-256");
    }
    return { path, sha256, check };
  }
}

import type { z } from "zod";
import type { hashInput, Snapshot, Evidence } from "./model.js";
import { page, pinned } from "./rows.js";

/** Keep separate acquisitions and extraction locators even for byte-identical items. */
export function hashLookup(state: Snapshot, q: z.infer<typeof hashInput>) {
  const cursor = pinned(state, q);
  const wanted = q.hashes ? new Set(q.hashes.map((h) => h.toLowerCase())) : undefined;
  type Origin = Pick<Evidence, "evidenceId" | "kind" | "target" | "hashStatus" | "compromised" | "parent" | "size">;
  const groups = new Map<string, Origin[]>();
  for (const e of state.evidence.values()) {
    const { evidenceId, kind, target, hashStatus, compromised, parent, size, sha256 } = e;
    if (wanted && !wanted.has(sha256)) continue;
    if (!groups.has(sha256)) groups.set(sha256, []);
    groups.get(sha256)!.push({ evidenceId, kind, target, hashStatus, compromised, parent, size });
  }
  const duplicates = [...groups.values()].filter((hits) => hits.length > 1).length;
  function* hits() {
    for (const [sha256, sources] of groups) {
      if (wanted || sources.length > 1) yield { sha256, occurrences: sources.length, sources };
    }
  }
  return {
    ...page(hits(), cursor),
    tipHash: state.tipHash,
    duplicateGroups: duplicates,
    requested: wanted?.size,
    unmatched: wanted ? wanted.size - groups.size : undefined,
    comparison: "Registration SHA-256 values only. Rehash sources with dfa_case_verify before relying on matches.",
  };
}

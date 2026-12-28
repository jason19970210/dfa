import type { Target } from "../targets.js";
import type { summarizeBanners } from "../volatility3/banners.js";

/** Only source metadata and validated arguments are persisted in custody. */
export type Source = { target: Target; evidenceSha256: string } & (
  | {
      kind: "memory";
      image: string;
      imageSha256: string;
      plugin: string;
      pid?: number;
      warnings?: string[];
      bannerSummary?: ReturnType<typeof summarizeBanners>;
    }
  | { kind: "artifact"; path: string; parser: string; domain?: string }
);

export interface Analysis {
  execution?: { stdout: string; argv: string[] };
  source: Source;
  expectedSha256?: string;
  parameters: { volArgs: string[] } | { readerVersion: string };
  rows: Record<string, unknown>[];
  columns: string[];
}

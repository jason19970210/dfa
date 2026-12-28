export type ErrorCategory = "input" | "evidence" | "backend" | "config" | "internal";

export class DfaError extends Error {
  constructor(
    readonly code: string,
    readonly category: ErrorCategory,
    message: string,
    readonly retryable = false,
    readonly remediation?: string,
  ) {
    super(message);
    this.name = "DfaError";
  }
}

const KNOWN: Record<string, { category: ErrorCategory; retryable: boolean; remediation?: string }> = {
  analysis_busy: { category: "backend", retryable: true },
  result_cursor_invalid: { category: "input", retryable: false },
  result_unavailable: {
    category: "input",
    retryable: false,
    remediation: "Run a new analysis using the original file hash.",
  },
  evidence_too_large: { category: "evidence", retryable: false },
  evidence_path_invalid: { category: "input", retryable: false },
  evidence_changed: {
    category: "evidence",
    retryable: false,
    remediation: "Stop and verify the file against the acquisition hash.",
  },
  evidence_hash_mismatch: {
    category: "evidence",
    retryable: false,
    remediation: "Stop and investigate the acquisition hash mismatch.",
  },
  evidence_not_found: {
    category: "evidence",
    retryable: false,
    remediation: "Pass the absolute path of an existing evidence file.",
  },
  evidence_not_regular_file: {
    category: "evidence",
    retryable: false,
    remediation: "Pass a regular file, not a directory or device.",
  },
  evidence_outside_root: {
    category: "evidence",
    retryable: false,
    remediation: "Ask the examiner to verify the allowed evidence directory.",
  },
  backend_timeout: {
    category: "backend",
    retryable: true,
    remediation: "Narrow the analysis with a supported filter or use a smaller verified export.",
  },
  backend_aborted: { category: "backend", retryable: true },
  backend_output_too_large: {
    category: "backend",
    retryable: false,
    remediation: "Use a supported PID or domain filter, or a smaller verified export.",
  },
  backend_failed: {
    category: "backend",
    retryable: false,
    remediation: "Check the profile with the info tool and that symbols are provisioned (DFA_SYMBOL_DIRS).",
  },
  backend_malformed_output: {
    category: "backend",
    retryable: false,
    remediation: "Treat as no result; do not report zero findings.",
  },
  custody_busy: {
    category: "internal",
    retryable: true,
    remediation: "Check for another writer or a stale lock after a crash.",
  },
  report_citation_invalid: {
    category: "input",
    retryable: false,
    remediation: "Cite successful analyses in the active custody log.",
  },
  custody_corrupt: {
    category: "internal",
    retryable: false,
    remediation: "Preserve the log and investigate before relying on prior results.",
  },
  report_name_invalid: {
    category: "input",
    retryable: false,
    remediation: "Use a new .html filename under DFA_REPORT_DIR.",
  },
  report_dir_unsafe: {
    category: "config",
    retryable: false,
    remediation: "Point DFA_REPORT_DIR (or DFA_HOME/reports) at a real directory, not a symlink.",
  },
  report_exists: {
    category: "input",
    retryable: false,
    remediation: "Choose a new report name; dfa never overwrites files.",
  },
};

/** Map any thrown value to a DfaError; Errors whose message starts with "<code>: " keep that code. */
export function toDfaError(err: unknown): DfaError {
  if (err instanceof DfaError) return err;
  const message = err instanceof Error ? err.message : String(err);
  const m = /^([a-z_]+): ([\s\S]*)$/.exec(message);
  const known = m && Object.hasOwn(KNOWN, m[1]) ? KNOWN[m[1]] : undefined;
  if (m && known) return new DfaError(m[1], known.category, m[2], known.retryable, known.remediation);
  return new DfaError("internal_error", "internal", message);
}

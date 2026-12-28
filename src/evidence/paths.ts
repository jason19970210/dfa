import { lstatSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, sep } from "node:path";

/** Validate the same canonical path that is passed to the engine. */
export function resolveEvidencePath(
  input: string,
  evidenceDir: string | undefined = process.env.DFA_EVIDENCE_DIR,
): string {
  if (!isAbsolute(input)) throw new Error("evidence_path_invalid: expected an absolute path");
  let real: string;
  try {
    real = realpathSync.native(input);
  } catch {
    throw new Error("evidence_not_found: cannot resolve evidence file");
  }
  if (evidenceDir) {
    const root = realpathSync.native(evidenceDir);
    if (!statSync(root).isDirectory()) throw new Error("evidence_path_invalid: DFA_EVIDENCE_DIR must be a directory");
    const rel = relative(root, real);
    if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) {
      throw new Error("evidence_outside_root: file resolves outside DFA_EVIDENCE_DIR");
    }
  }
  if (!lstatSync(real).isFile()) throw new Error("evidence_not_regular_file: expected a regular file");
  return real;
}

/** Include identity and metadata changes even when a writer restores mtime. */
export function fileIdentity(path: string): string {
  const st = lstatSync(path, { bigint: true });
  if (!st.isFile()) throw new Error("evidence_changed: file is no longer a regular file");
  return [st.dev, st.ino, st.size, st.ctimeNs, st.mtimeNs].join(":");
}

export function ensureUnchanged(path: string, identity: string): void {
  try {
    if (fileIdentity(path) === identity && realpathSync.native(path) === path) return;
  } catch {
    // Removal, substitution and loss of access all invalidate this run.
  }
  throw new Error("evidence_changed: file changed during analysis");
}

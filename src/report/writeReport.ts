import { closeSync, constants, lstatSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { reportDir } from "../config.js";

const SAFE_NAME = /^[\p{L}\p{N}._-]+\.html$/u;

/** Map an agent-supplied report name to a path inside the dfa report directory. */
export function reportPathForName(output: string): string {
  const dir = resolve(reportDir());
  const name = isAbsolute(output) && resolve(dirname(output)) === dir ? basename(output) : output;
  if (!SAFE_NAME.test(name) || name.includes("..")) {
    throw new Error(
      `report_name_invalid: report name must be a plain file name ending in .html: ${JSON.stringify(name)}`,
    );
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  // The configured parent directories must be controlled by the examiner.
  const st = lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`report_dir_unsafe: report directory is a symlink or not a directory: ${dir}`);
  }
  return join(dir, name);
}

/**
 * Create a new report file; never overwrite and never follow a symlink.
 * O_EXCL fails on any existing path (file, hardlink or symlink), which keeps
 * reports from ever replacing evidence or the custody log.
 */
export function writeReportExclusive(path: string, html: string, logPath?: string): void {
  if (logPath && [resolve(logPath), resolve(logPath + ".lock")].includes(resolve(path))) {
    throw new Error("report_name_invalid: path reserved for custody");
  }
  let fd: number;
  try {
    fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST" || code === "ELOOP") {
      throw new Error(`report_exists: refusing to overwrite existing path: ${path}`);
    }
    throw err;
  }
  try {
    writeFileSync(fd, html);
  } finally {
    closeSync(fd);
  }
}

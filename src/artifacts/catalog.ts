import type { Target } from "../targets.js";

function browser<T extends Target>(target: T, formats: string) {
  return {
    target,
    input: "Standalone SQLite snapshot of " + formats,
    description:
      "Read recorded browser visits with UTC conversion. Web locations omit credentials, query strings and fragments. Synced visits do not prove local activity.",
  };
}

export const ARTIFACT_TOOLS = {
  ios_browser_history: browser("ios", "Safari History.db"),
  android_browser_history: browser("android", "Chromium History"),
  macos_browser_history: browser("macos", "Safari History.db, Chromium History or Firefox places.sqlite"),
  windows_browser_history: browser("windows", "Chromium History or Firefox places.sqlite"),
  linux_browser_history: browser("linux", "Chromium History or Firefox places.sqlite"),
  ios_backup_info: {
    target: "ios",
    input: "Info.plist, Manifest.plist or Status.plist from a local iOS backup",
    description:
      "Read backup version, device model, OS build or snapshot state. Only Manifest.plist can report backup encryption here.",
  },
  ios_backup_apps: {
    target: "ios",
    input: "iOS backup Info.plist",
    description: "List bundle identifiers recorded in Installed Applications or Applications. The list may omit apps.",
  },
  ios_backup_files: {
    target: "ios",
    input: "Standalone plaintext iOS backup Manifest.db",
    description:
      "List Files metadata and optionally restrict to an exact backup domain. Entries do not establish file availability.",
  },
  ios_crash: {
    target: "ios",
    input: "iOS JSON crash report (.ips, bug_type 309)",
    description: "Summarize a process crash and its exception. A crash alone cannot establish compromise.",
  },
  android_bugreport_info: {
    target: "android",
    input: "Android bugreport ZIP, dumpstate text or exported getprop output",
    description: "Identify the reported build, model, Android release, SDK and patch date when available.",
  },
  android_packages: {
    target: "android",
    input: "Android bugreport ZIP or text, or dumpsys package text",
    description:
      "Enumerate package names and recorded versions, installation times and paths in the active Packages section.",
  },
  android_crashes: {
    target: "android",
    input: "Android bugreport ZIP or text, or exported logcat text",
    description:
      "Locate AndroidRuntime fatal exceptions with the reported process and PID when available. Limited to retained Java crash log entries.",
  },
  macos_system_info: {
    target: "macos",
    input: "macOS SystemVersion.plist",
    description: "Read the product version, name and build recorded in the property list.",
  },
  macos_launchd: {
    target: "macos",
    input: "One LaunchAgent or LaunchDaemon plist",
    description:
      "Review the declared label, program, arguments and startup conditions. Configuration alone cannot prove execution.",
  },
  macos_crash: {
    target: "macos",
    input: "macOS JSON crash report (.ips, bug_type 309)",
    description: "Summarize a process crash and its exception. A crash alone cannot establish compromise.",
  },
  windows_events: {
    target: "windows",
    input: "Windows Event Viewer XML export (Event or Events)",
    description: "Read event IDs, timestamps, providers, channels and host metadata. Event payloads are excluded.",
  },
  linux_os_release: {
    target: "linux",
    input: "Linux os-release text",
    description: "Identify the distribution and release from static fields without executing the file.",
  },
  linux_journal: {
    target: "linux",
    input: "Exported journalctl -o json lines",
    description:
      "Read journal timestamps, services, process metadata, priority and text messages. The export may be filtered.",
  },
} as const satisfies Record<string, { target: Target; input: string; description: string }>;

export type ArtifactOperation = keyof typeof ARTIFACT_TOOLS;

/** Per-file caps are enforced before hashing and included in the target catalog. */
export function fileLimitMiB(key: ArtifactOperation): number {
  if (key === "ios_backup_files" || key.endsWith("_browser_history")) return 2048;
  if (key.startsWith("android_")) return 256;
  if (key === "linux_journal" || key === "windows_events") return 128;
  if (key === "linux_os_release") return 1;
  return 32;
}

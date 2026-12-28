import { caseTools, diskTools } from "./case/catalog.js";
import { MEMORY_TOOLS } from "./volatility3/plugins.js";
import { ARTIFACT_TOOLS, fileLimitMiB, type ArtifactOperation } from "./artifacts/catalog.js";

export const TARGET_IDS = ["ios", "android", "macos", "windows", "linux"] as const;
export type Target = (typeof TARGET_IDS)[number];

export const platforms = {
  ios: {
    label: "iOS",
    start: "dfa_ios_backup_info",
    limits:
      "Local backup metadata, plaintext file inventory, Safari history and exported crash reports. No device connection, unlocking or raw RAM parser.",
  },
  android: {
    label: "Android",
    start: "dfa_android_bugreport_info",
    limits:
      "Exported diagnostics or standalone Chromium history. Coverage varies by vendor, OS build, included services and collection time. No ADB connection or raw RAM parser.",
  },
  macos: {
    label: "macOS",
    start: "dfa_macos_system_info",
    limits:
      "Plists and crash reports are portable. Beyond Darwin banner scanning, memory plugins need a compatible Intel image and matching local kernel symbols. Apple Silicon memory analysis is unverified.",
  },
  windows: {
    label: "Windows",
    start: "dfa_windows_events",
    limits:
      "Memory analysis requires compatible images and local symbols. The event reader accepts exported XML, not raw EVTX.",
  },
  linux: {
    label: "Linux",
    start: "dfa_linux_os_release",
    limits:
      "Kernel analysis beyond banners requires matching symbols. Check linux.sockstat IPv6 addresses on a Linux host. Journals require journalctl JSON lines.",
  },
} satisfies Record<Target, { label: string; start: string; limits: string }>;

export function hasMemoryTools(target?: Target): boolean {
  return Object.values(MEMORY_TOOLS).some((op) => !target || op.target === target);
}

/** Enumerate registered analysis operations without inspecting evidence or launching an engine. */
export function targetCatalog(target?: Target) {
  const targets = TARGET_IDS.filter((id) => !target || target === id).map((id) => {
    const memoryTools = Object.entries(MEMORY_TOOLS)
      .filter(([, op]) => op.target === id)
      .map(([key]) => `dfa_volatility_${key}`);
    return {
      id,
      ...platforms[id],
      memoryTools,
      memoryStart: memoryTools.find((name) => name.endsWith("_info")),
      artifactTools: Object.entries(ARTIFACT_TOOLS)
        .filter(([, op]) => op.target === id)
        .map(([key, op]) => ({
          name: `dfa_${key}`,
          input: op.input,
          purpose: op.description,
          maxFileMiB: fileLimitMiB(key as ArtifactOperation),
        })),
    };
  });
  return {
    targets,
    caseTools,
    diskTools,
    requirements: {
      disk: "Optional Sleuth Kit tools for acquired raw disk images. Register the image in a case.",
      ...(hasMemoryTools(target) ? { memory: "Volatility 3, image argument. Start with memoryStart." } : {}),
      artifacts: "Python 3.11+ with sqlite3, path argument. Each call analyzes one acquired file.",
    },
    scope:
      "Offline evidence targets. The target identifies the selected tool family. Verify the OS from the evidence. Use dfa_doctor to check the host.",
  };
}

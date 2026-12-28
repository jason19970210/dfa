import type { Target } from "../targets.js";

function memory(
  target: Extract<Target, "windows" | "linux" | "macos">,
  plugin: string,
  description: string,
  pid = false,
) {
  return { target, plugin, description, pid };
}

/** One allow-list drives the CLI mapping, input schemas and target catalog. */
export const MEMORY_TOOLS = {
  info: memory(
    "windows",
    "windows.info",
    "OS / image metadata (Volatility 3 windows.info). Run first to confirm the profile.",
  ),
  pslist: memory(
    "windows",
    "windows.pslist",
    "List processes in a Windows memory image (Volatility 3 windows.pslist).",
  ),
  pstree: memory("windows", "windows.pstree", "Process tree of a Windows memory image (Volatility 3 windows.pstree)."),
  psscan: memory(
    "windows",
    "windows.psscan",
    "Pool-scan for processes, including hidden/unlinked ones (Volatility 3 windows.psscan).",
  ),
  malfind: memory(
    "windows",
    "windows.malfind",
    "Find injected code / suspicious memory regions (Volatility 3 windows.malfind).",
    true,
  ),
  netscan: memory(
    "windows",
    "windows.netscan",
    "Network connections and sockets from the memory image (Volatility 3 windows.netscan).",
  ),
  cmdline: memory("windows", "windows.cmdline", "Process command lines (Volatility 3 windows.cmdline)."),
  dlllist: memory("windows", "windows.dlllist", "Loaded DLLs per process (Volatility 3 windows.dlllist).", true),
  filescan: memory("windows", "windows.filescan", "Scan for file objects in memory (Volatility 3 windows.filescan)."),
  linux_info: memory(
    "linux",
    "banners",
    "Scan for Linux kernel banners. Review bannerSummary and check the OS and symbols before Linux analysis.",
  ),
  linux_pslist: memory("linux", "linux.pslist", "List processes in a Linux memory image (Volatility 3 linux.pslist)."),
  linux_pstree: memory("linux", "linux.pstree", "Process tree of a Linux memory image (Volatility 3 linux.pstree)."),
  linux_psscan: memory(
    "linux",
    "linux.psscan",
    "Scan for Linux processes, including hidden/unlinked ones (Volatility 3 linux.psscan).",
  ),
  linux_malfind: memory(
    "linux",
    "linux.malfind",
    "Find injected code / suspicious memory regions in a Linux image (Volatility 3 linux.malfind).",
    true,
  ),
  linux_sockstat: memory(
    "linux",
    "linux.sockstat",
    "List Linux sockets (Volatility 3 linux.sockstat). IPv6 addresses may be missing on macOS. Cross-check on a Linux host.",
  ),
  linux_sockscan: memory(
    "linux",
    "linux.sockscan",
    "Scan memory for network sockets, including unlinked/hidden ones (Volatility 3 linux.sockscan). Pair with sockstat for C2 hunting.",
  ),
  linux_psaux: memory(
    "linux",
    "linux.psaux",
    "Process list with full command lines from a Linux image (Volatility 3 linux.psaux) — the Linux counterpart of windows.cmdline.",
  ),
  linux_bash: memory("linux", "linux.bash", "Recovered bash command history from memory (Volatility 3 linux.bash)."),
  linux_envars: memory(
    "linux",
    "linux.envars",
    "Process environment variables from a Linux image (Volatility 3 linux.envars).",
    true,
  ),
  linux_lsmod: memory(
    "linux",
    "linux.lsmod",
    "Loaded kernel modules (Volatility 3 linux.lsmod). Compare against check_modules for hidden rootkit modules.",
  ),
  linux_lsof: memory("linux", "linux.lsof", "Open files per process from a Linux image (Volatility 3 linux.lsof)."),
  linux_mountinfo: memory(
    "linux",
    "linux.mountinfo",
    "Mount points and filesystems (Volatility 3 linux.mountinfo). Look for suspicious mounts / hidden data.",
  ),
  linux_check_afinfo: memory(
    "linux",
    "linux.check_afinfo",
    "Verify network protocol function pointers for hooks (Volatility 3 linux.check_afinfo). Rootkit check.",
  ),
  linux_check_syscall: memory(
    "linux",
    "linux.check_syscall",
    "Verify the system call table for hooks (Volatility 3 linux.check_syscall). Rootkit check.",
  ),
  linux_check_modules: memory(
    "linux",
    "linux.check_modules",
    "Compare module list against sysfs to find hidden kernel modules (Volatility 3 linux.check_modules). Rootkit check.",
  ),
  linux_tty_check: memory(
    "linux",
    "linux.tty_check",
    "Check tty devices for hooks (keylogger check, Volatility 3 linux.tty_check).",
  ),
  macos_info: memory(
    "macos",
    "banners",
    "Scan for Darwin kernel banners. Review bannerSummary and check the OS and symbols before macOS analysis.",
  ),
  macos_pslist: memory("macos", "mac.pslist", "List processes in macOS memory.", true),
  macos_pstree: memory("macos", "mac.pstree", "Show macOS parent and child processes."),
  macos_psaux: memory("macos", "mac.psaux", "Inspect command line arguments in macOS memory.", true),
  macos_netstat: memory("macos", "mac.netstat", "List network connections by macOS process.", true),
  macos_ifconfig: memory("macos", "mac.ifconfig", "List network interfaces in macOS memory."),
  macos_lsof: memory("macos", "mac.lsof", "List open files by macOS process.", true),
  macos_list_files: memory("macos", "mac.list_files", "List file objects in the macOS kernel file cache."),
  macos_lsmod: memory("macos", "mac.lsmod", "List loaded macOS kernel modules."),
  macos_mount: memory("macos", "mac.mount", "List mounted filesystems in macOS memory."),
  macos_dmesg: memory("macos", "mac.dmesg", "Read the macOS kernel log buffer."),
  macos_bash: memory("macos", "mac.bash", "Recover Bash history that remains in macOS memory.", true),
  macos_proc_maps: memory("macos", "mac.proc_maps", "List macOS process memory regions without dumping them.", true),
  macos_malfind: memory("macos", "mac.malfind", "Identify suspicious executable regions in macOS processes.", true),
  macos_kevents: memory("macos", "mac.kevents", "List kernel events registered by macOS processes.", true),
  macos_check_syscall: memory("macos", "mac.check_syscall", "Review macOS system call table entries."),
  macos_check_sysctl: memory("macos", "mac.check_sysctl", "Review macOS sysctl handlers."),
  macos_check_trap_table: memory("macos", "mac.check_trap_table", "Review the macOS Mach trap table."),
  macos_kauth_listeners: memory("macos", "mac.kauth_listeners", "List macOS kernel authorization listeners."),
  macos_kauth_scopes: memory("macos", "mac.kauth_scopes", "List macOS kernel authorization scopes."),
  macos_socket_filters: memory("macos", "mac.socket_filters", "List macOS kernel socket filters."),
  macos_timers: memory("macos", "mac.timers", "Review macOS kernel timers."),
  macos_trustedbsd: memory("macos", "mac.trustedbsd", "List macOS TrustedBSD policy hooks."),
  macos_vfsevents: memory("macos", "mac.vfsevents", "List macOS filesystem event filters."),
} as const;
export type VolatilityPluginKey = keyof typeof MEMORY_TOOLS;

export const VOLATILITY_PLUGINS = Object.fromEntries(
  Object.entries(MEMORY_TOOLS).map(([key, op]) => [key, op.plugin]),
) as Record<VolatilityPluginKey, string>;

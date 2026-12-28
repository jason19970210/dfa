# Memory forensics with DFA (Volatility 3)

## Plugin map — Windows

| Question | Tool | Plugin |
|---|---|---|
| What is this image? | `dfa_volatility_info` | `windows.info` |
| Which processes ran? | `dfa_volatility_pslist` | `windows.pslist` |
| Who spawned whom? | `dfa_volatility_pstree` | `windows.pstree` |
| Any hidden processes? | `dfa_volatility_psscan` | `windows.psscan` |
| Injected code? | `dfa_volatility_malfind` | `windows.malfind` |
| Network activity? | `dfa_volatility_netscan` | `windows.netscan` |
| How was it launched? | `dfa_volatility_cmdline` | `windows.cmdline` |
| What did it load? | `dfa_volatility_dlllist` | `windows.dlllist` |
| File traces? | `dfa_volatility_filescan` | `windows.filescan` |

## Plugin map — Linux

| Question | Tool | Plugin |
|---|---|---|
| What is this image? | `dfa_volatility_linux_info` | `banners` (kernel banner scan) |
| Which processes ran? | `dfa_volatility_linux_pslist` | `linux.pslist` |
| Who spawned whom? | `dfa_volatility_linux_pstree` | `linux.pstree` |
| Any hidden processes? | `dfa_volatility_linux_psscan` | `linux.psscan` |
| Injected code? | `dfa_volatility_linux_malfind` | `linux.malfind` |
| Network activity? | `dfa_volatility_linux_sockstat` / `linux_sockscan` | `linux.sockstat` / `linux.sockscan` |
| How was it launched? | `dfa_volatility_linux_psaux` | `linux.psaux` |
| What did the attacker type? | `dfa_volatility_linux_bash` | `linux.bash` |
| Environment secrets? | `dfa_volatility_linux_envars` | `linux.envars` |
| Kernel modules loaded? | `dfa_volatility_linux_lsmod` | `linux.lsmod` |
| Open files per process? | `dfa_volatility_linux_lsof` | `linux.lsof` |
| Mounts look odd? | `dfa_volatility_linux_mountinfo` | `linux.mountinfo` |
| Network stack hooked? | `dfa_volatility_linux_check_afinfo` | `linux.check_afinfo` |
| Syscalls hooked? | `dfa_volatility_linux_check_syscall` | `linux.check_syscall` |
| Hidden kernel modules? | `dfa_volatility_linux_check_modules` | `linux.check_modules` |
| TTY hooked (keylogger)? | `dfa_volatility_linux_tty_check` | `linux.tty_check` |

Check the kernel banner and matching symbols before interpreting kernel
structures. Deleted executables, anonymous memory and empty histories need
corroboration. Compare unusual results against a known baseline.
If `linux.sockstat` reports missing IPv6 addresses, check the returned
warnings or case notes and repeat on a Linux host. Volatility 3 v2.28.2
omitted these addresses on macOS in the public Linux exercise.

## Plugin map — macOS

Start with `dfa_volatility_macos_info` for the Darwin kernel banner. This
shares Volatility's `banners` plugin with Linux. Check the returned strings
and offsets. A selected target or an embedded string alone cannot identify
the running OS. For the remaining `dfa_volatility_macos_*` tools use a
compatible Intel image and matching local kernel symbols. Apple Silicon
memory parsing is unverified.

| Question | macOS tools |
|---|---|
| Processes and ancestry | `macos_pslist`, `macos_pstree`, `macos_psaux` |
| Network and open files | `macos_netstat`, `macos_ifconfig`, `macos_lsof`, `macos_list_files`, `macos_mount` |
| Regions and shell history | `macos_proc_maps`, `macos_malfind`, `macos_bash` |
| Kernel state | `macos_lsmod`, `macos_dmesg`, `macos_kevents`, `macos_timers` |
| Kernel callbacks and tables | `macos_check_syscall`, `macos_check_sysctl`, `macos_check_trap_table`, `macos_kauth_listeners`, `macos_kauth_scopes`, `macos_socket_filters`, `macos_trustedbsd`, `macos_vfsevents` |

Prefix the short names with `dfa_volatility_`. Use a PID filter only
where the registered tool schema exposes it. Review the
[Volatility symbol table requirements](https://volatility3.readthedocs.io/en/latest/symbol-tables.html)
before making claims about missing data.

## Reading Windows malfind output

`windows.malfind` flags memory regions that are both writable and executable,
or committed as `MEM_PRIVATE` with executable protection — classic signs of
process injection, hollowing, or reflective loading. For each hit, record:

- PID and process name, start/end VPN, protection flags
- Disassembly preview (first bytes) — look for MZ headers, shellcode prologues
- Whether the region maps to a file-backed section (legitimate JIT) or is
  anonymous (suspicious)

A hit is a *lead*, not a verdict. Corroborate with `netscan` (does the process
talk out?) and `dlllist`/`cmdline` before calling it malicious.

## Windows psscan vs pslist

`pslist` walks the kernel's active process list — rootkits unlink entries from
it (DKOM). `psscan` carves `_EPROCESS` structures from pool memory directly.
A discrepancy can also reflect exited processes or stale memory. Compare
creation and exit times and corroborate before inferring concealment.

## Known limitations to cite

- Memory reflects acquisition time and can include stale data. Corroborate
  activity before or after acquisition with independently timed records.
- `netscan` misses short-lived connections that closed before acquisition.
- Encrypted C2 payloads are visible as connections, not content.
- Verify image compatibility and symbols before interpreting structured results.
- Inline pages hold up to 200 top-level rows and 32 KiB of row JSON.
  Use `dfa_result_page` with `next` to review the same run. Report gaps
  when pages are unavailable or a row is incomplete.

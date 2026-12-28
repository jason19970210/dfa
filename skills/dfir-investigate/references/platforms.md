# Supported offline files

Use an absolute `path` to one acquired regular file. Verify each file's own
SHA-256. A record identifies the selected tool family, so corroborate the
platform, device and capture period independently. Keep original exports
and any derivation notes. Timestamps can use different clocks and timezones.

## iOS

- `dfa_ios_backup_info` reads one binary or XML property list at a time.
  Info.plist can identify the model and OS. Manifest.plist can report
  `IsEncrypted`. Status.plist can report snapshot state. Record which
  document supplied each observation.
- `dfa_ios_backup_apps` lists identifiers in the
  [backup Info.plist](https://github.com/libimobiledevice/libimobiledevice/blob/master/tools/idevicebackup2.c).
  Backup selection, removals and collection timing affect coverage.
- `dfa_ios_backup_files` reads the [Files index](https://github.com/ekuester/List-ManifestDB-From-iOSBackup/blob/master/README.md)
  in a standalone plaintext Manifest.db up to 2 GiB. Optionally filter by
  exact `domain`, such as `HomeDomain`. The tool returns metadata only.
  Preserve any associated SQLite sidecars. If present, obtain a consistent
  standalone export, retain its provenance and hash it separately. The
  [immutable SQLite reader](https://sqlite.org/uri.html) rejects sidecars.
- `dfa_ios_crash` reads [JSON crash reports](https://developer.apple.com/documentation/xcode/interpreting-the-json-format-of-a-crash-report)
  with a type 309 metadata line and JSON body. Compare process, bundle,
  exception, OS and time. A crash by itself cannot establish compromise.

## Android

Use an [Android bugreport](https://developer.android.com/studio/debug/bug-report)
ZIP or main text file. ZIP files are read in place. DFA selects the
[main_entry.txt](https://android.googlesource.com/platform/frameworks/native/%2Bshow/2a5a1a92df/cmds/dumpstate/bugreport-format.md)
target or a unique top-level bugreport*.txt. The archive and its selected
uncompressed text are each limited to 256 MiB. Only stored and deflated,
unencrypted entries are supported. Line numbers refer to the selected text.

- `dfa_android_bugreport_info` also accepts exported getprop output.
  Compare the fingerprint, Android version, model and reported patch level.
- `dfa_android_packages` also accepts dumpsys package text. It reads active
  `Packages:` sections. Package metadata alone cannot prove app use, and
  multiple users can have different installation histories.
- `dfa_android_crashes` also accepts logcat text. It looks for AndroidRuntime
  fatal exceptions. Retention, vendor formatting and native crashes limit
  coverage. Preserve line numbers for comparison with the original.

## macOS

- `dfa_macos_system_info` reads SystemVersion.plist for product and build.
- `dfa_macos_launchd` reads one [launchd job](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)
  plist. Corroborate declarations with evidence of loading or execution.
- `dfa_macos_crash` uses the same type 309 crash format as iOS and checks
  the reported OS family. All Apple plist and crash inputs are limited
  to 32 MiB each. Their analysis does not depend on a macOS host.

## Windows

`dfa_windows_events` reads a single Event or an Events collection in XML
up to 128 MiB. It projects [System metadata](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-systempropertiestype-complextype)
including provider, channel, event ID, record ID, host and time when present.
Raw EVTX and event payload analysis are outside this reader. Preserve export
filters and channel history before drawing conclusions about missing events.

## Linux

- `dfa_linux_os_release` reads common [os-release](https://www.freedesktop.org/software/systemd/man/latest/os-release.html)
  assignments up to 1 MiB without sourcing the file.
- `dfa_linux_journal` reads UTF-8 JSON lines exported by `journalctl -o json`
  up to 128 MiB. Retain [journal field](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)
  units. The realtime timestamp is in microseconds. Compare boot IDs and
  services. A missing or non-text message is flagged as omitted. Binary
  journal files require an independent export.

Text lines in Android and Linux readers are limited to 2 MiB. All operations
also have output and time limits. An invalid or incomplete analysis returns
an error and creates no successful custody record.
## Standalone browser visits

Use a consistent copy of the main SQLite database without a WAL, SHM or
rollback journal. Each reader accepts up to 2 GiB per file. A schema match
identifies a database family. It cannot establish a device, product brand,
user or collection history.

| Tools | Accepted family and files |
|---|---|
| `dfa_ios_browser_history` | Safari History.db |
| `dfa_android_browser_history` | Chromium History |
| `dfa_macos_browser_history` | Safari History.db, Chromium History, Firefox places.sqlite |
| `dfa_windows_browser_history`, `dfa_linux_browser_history` | Chromium History, Firefox places.sqlite |

- [Chromium visits](https://chromium.googlesource.com/chromium/src/+/HEAD/components/history/core/browser/visit_database.cc)
  use [microseconds from 1601 UTC](https://chromium.googlesource.com/chromium/src/+/HEAD/base/time/time.h).
  The null time value zero is left unresolved.
- [Firefox visits](https://searchfox.org/mozilla-central/source/toolkit/components/places/nsPlacesTables.h)
  use [microseconds from 1970 UTC](https://searchfox.org/firefox-main/source/nsprpub/pr/include/prtime.h).
- [Safari visits](https://www.macforensics.app/en/artifacts/safari-history)
  use seconds from 2001 UTC. DFA retains the numeric value as text and
  rounds the converted timestamp to microseconds.

The readers retain visit IDs, referenced location IDs and times.
HTTP and HTTPS locations include the host, optional port and path.
Credentials, query parameters, URL fragments and titles are omitted.
Non-web and missing locations remain represented by their status.
Assume retained fields may contain personal information. No reader opens
a recorded URL or reconstructs deleted database rows.

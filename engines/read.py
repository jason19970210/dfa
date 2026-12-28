"""DFA offline file readers. Each subprocess receives exactly one verified file."""

import json
import plistlib
import sqlite3
import struct
import sys
import zlib
from pathlib import Path
from xml.etree.ElementTree import ParseError
from xml.parsers.expat import ExpatError
from zipfile import BadZipFile

# -I -S keeps the working directory, user site and PYTHONPATH out of imports.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import android
import apple
import desktop
from common import Invalid
from history import history

FORMAT = "dfa-artifacts-v1"
OPERATIONS = {
    "ios_browser_history": lambda path: history(path, ("safari",)),
    "android_browser_history": lambda path: history(path, ("chromium",)),
    "macos_browser_history": lambda path: history(path, ("safari", "chromium", "firefox")),
    "windows_browser_history": lambda path: history(path, ("chromium", "firefox")),
    "linux_browser_history": lambda path: history(path, ("chromium", "firefox")),
    "ios_backup_info": apple.backup_info,
    "ios_backup_apps": apple.backup_apps,
    "ios_backup_files": apple.backup_files,
    "ios_crash": lambda path: apple.crash(path, "ios"),
    "macos_system_info": apple.system_info,
    "macos_launchd": apple.launchd,
    "macos_crash": lambda path: apple.crash(path, "macos"),
    "android_bugreport_info": android.info,
    "android_packages": android.packages,
    "android_crashes": android.crashes,
    "windows_events": desktop.events,
    "linux_os_release": desktop.os_release,
    "linux_journal": desktop.journal,
}


def main(args):
    if sys.version_info < (3, 11):  # noqa: UP036 - external interpreters may predate 3.11
        sys.exit("Python 3.11+ required")
    if args == ["--check"]:
        print(
            json.dumps(
                {
                    "format": FORMAT,
                    "python": sys.version.split()[0],
                    "sqlite": sqlite3.sqlite_version,
                    "operations": list(OPERATIONS),
                }
            )
        )
        return
    key, path, *filters = args
    if key not in OPERATIONS or (filters and (key != "ios_backup_files" or len(filters) != 1)):
        sys.exit("Unknown artifact operation")
    # Stream one row at a time. The parent discards the whole stream on
    # non-zero exit, malformed output, timeout, cancellation or size overflow.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write('{"format":"' + FORMAT + '","rows":[')
    for index, row in enumerate(OPERATIONS[key](Path(path), *filters)):
        if index >= 1_000_000:
            raise Invalid("Too many records for one analysis.")
        if index:
            sys.stdout.write(",")
        sys.stdout.write(json.dumps(row, ensure_ascii=False, allow_nan=False, separators=(",", ":")))
    sys.stdout.write("]}")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Invalid as exc:
        sys.exit(f"DFA_INVALID: {exc}")
    except (
        ValueError,
        OverflowError,
        RecursionError,
        EOFError,
        OSError,
        sqlite3.Error,
        ExpatError,
        struct.error,
        zlib.error,
        plistlib.InvalidFileException,
        ParseError,
        BadZipFile,
    ):
        sys.exit("DFA_INVALID: Malformed, unreadable or unsupported evidence format.")

"""Read a single exported Android diagnostic report without extracting ZIP entries."""

import re
from collections import deque
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from common import MIB, lines, require

MAX_TEXT = 256 * MIB


def checked_entry(info, limit):
    require(
        info.compress_type in (ZIP_STORED, ZIP_DEFLATED) and not info.flag_bits & 1 and 0 < info.file_size <= limit,
        "Unsupported, encrypted or oversized bugreport entry.",
    )
    return info


def report_lines(path):
    with path.open("rb") as source:
        signature = source.read(4)
        source.seek(0)
        if not signature.startswith(b"PK"):
            yield from lines(source, MAX_TEXT)
            return
        with ZipFile(source) as archive:
            names = archive.namelist()
            require(len(names) <= 20000 and names.count("main_entry.txt") <= 1, "Ambiguous or oversized archive.")
            if "main_entry.txt" in names:
                marker = checked_entry(archive.getinfo("main_entry.txt"), 1024)
                main = archive.read(marker).decode("utf-8").strip()
            else:
                matches = [
                    name for name in names if name.startswith("bugreport") and name.endswith(".txt") and "/" not in name
                ]
                require(len(matches) == 1, "Expected exactly one main bugreport text entry.")
                main = matches[0]
            require(
                names.count(main) == 1
                and main.endswith(".txt")
                and main != "main_entry.txt"
                and not any(part in main for part in ("/", "\\", "..", "\x00")),
                "Expected a unique top-level bugreport text entry.",
            )
            with archive.open(checked_entry(archive.getinfo(main), MAX_TEXT)) as report:
                yield from lines(report, MAX_TEXT)


def info(path):
    fields = {
        "ro.product.model": "model",
        "ro.product.manufacturer": "manufacturer",
        "ro.build.fingerprint": "fingerprint",
        "ro.build.version.release": "release",
        "ro.build.version.sdk": "sdk",
        "ro.build.version.security_patch": "securityPatch",
        "ro.build.id": "buildId",
        "ro.product.cpu.abi": "abi",
    }
    row = {}
    for line in report_lines(path):
        if line.startswith("Build fingerprint:"):
            row.setdefault("fingerprint", line.partition(":")[2].strip().strip("'"))
        elif line.startswith("== dumpstate:"):
            row.setdefault("dumpstateTime", line.partition(":")[2].strip())
        elif (match := re.fullmatch(r"\[([^\]]+)\]: \[(.*)\]", line)) and (key := fields.get(match[1])):
            row.setdefault(key, match[2])
    require(any(row.get(field) for field in fields.values()), "No supported Android build properties found.")
    yield row


def packages(path):
    fields = {
        "userId": "uid",
        "appId": "appId",
        "versionCode": "versionCode",
        "versionName": "versionName",
        "firstInstallTime": "firstInstallTime",
        "lastUpdateTime": "lastUpdateTime",
        "installerPackageName": "installer",
        "codePath": "codePath",
    }
    current = None
    heading = None
    found = False
    for number, line in enumerate(report_lines(path), 1):
        text = line.strip()
        indent = len(line) - len(line.lstrip())
        if heading is None:
            if text == "Packages:":
                heading = indent
            continue
        if not text:
            continue
        if indent <= heading:
            if current:
                yield current
                current = None
            heading = None
            continue
        if match := re.match(r"Package \[([^\]]+)\]", text):
            if current:
                yield current
            current = {"packageName": match[1], "line": number}
            record_indent = indent
            property_indent = None
            found = True
        elif current and indent > record_indent:
            # Later per-user sections can contain their own installation dates.
            if property_indent is None:
                property_indent = indent
            if indent != property_indent:
                continue
            key, sep, value = text.partition("=")
            if sep and key in fields:
                value = value.partition(" ")[0] if key in ("versionCode", "userId", "appId") else value
                current.setdefault(fields[key], value)
    if current:
        yield current
    require(found, "No supported Android Packages section found.")


def crashes(path):
    # Recognize both threadtime and brief logcat output. Keep a bounded
    # window for interleaved writers and return crashes in file order.
    tag = re.compile(r"\bAndroidRuntime(?:\(\s*(\d{1,9})\))?\s*:\s*(.*)$")
    threadtime = re.compile(r"\b(\d{1,9})\s+\d{1,9}\s+[A-Z]\s*$")
    timestamp = re.compile(r"^((?:\d{4}-)?\d\d-\d\d \d\d:\d\d:\d\d\.\d+)")
    process_line = re.compile(r"Process: (.+), PID: (\d{1,9})")
    saw_log = False
    pending = deque()
    for number, line in enumerate(report_lines(path), 1):
        if line.startswith(("--------- beginning of ", "------ SYSTEM LOG (", "------ CRASH LOG (")):
            saw_log = True
            while pending:
                yield pending.popleft()
        while pending and number - pending[0]["line"] > 16:
            yield pending.popleft()
        match = tag.search(line)
        if not match:
            continue
        saw_log = True
        message = match[2]
        writer = None
        if match[1]:
            writer = int(match[1])
        elif prefix := threadtime.search(line[max(0, match.start() - 64) : match.start()]):
            writer = int(prefix[1])
        if message.startswith("FATAL EXCEPTION:"):
            row = {"line": number, "thread": message.partition(":")[2].strip()}
            if writer is not None:
                row["writerPid"] = writer
            if time := timestamp.match(line):
                row["logTime"] = time[1]
            pending.append(row)
        elif pending and (process := process_line.fullmatch(message)):
            pid = int(process[2])
            if writer is not None and writer != pid:
                continue
            for row in reversed(pending):
                if row.get("writerPid") != writer:
                    continue
                # Without a writer ID, only adjacent unprefixed lines can be paired.
                if "process" not in row and (writer is not None or number == row["line"] + 1):
                    row.update(process=process[1], pid=pid, processLine=number)
                break
    yield from pending
    require(saw_log, "No supported Android log section found.")

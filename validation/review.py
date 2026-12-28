"""Independently check a DFA benchmark directory and optionally score two CSV runs."""

import csv
import hashlib
import io
import json
import os
import re
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.etree import ElementTree as ET

# Pin the exercise, including the questions. No filenames or XML from a
# submitted worksheet are used to open inputs or select a parser.
MANIFEST = "0e2a4654b713276576dfc4fe08dab7307c4aaf27bfcec4ce0fafacf0e529ccf6"
WORKSHEET = "65aaad242c165a76cd9dad12e369826a310a54551ec4ea9b839a881ac38d34a8"
MIB = 1024 * 1024
METHODS = ("native", "assisted", "unknown")


class ReviewError(ValueError):
    """A diagnostic assembled only from fixed messages and pinned task IDs."""


def check(ok, message):
    if not ok:
        raise ReviewError(message)


def unique_object(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "Ambiguous JSON object")
    return obj


def invalid_constant(_):
    raise ReviewError("Invalid JSON number")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path, expected=None, limit=MIB):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "Invalid file type or size")
        data = f.read(limit + 1)
    check(len(data) == info.st_size, "Input length changed during review")
    if expected:
        check(digest(data) == expected, "Exercise file does not match version 1")
    return data


def instant(micros):
    return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(micros))


def utc_text(value):
    # All times in these synthetic inputs have at most six fractional digits.
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f000Z")


def answers(directory):
    manifest = json.loads(read(directory / "inputs.json", MANIFEST))
    files = {
        name: read(directory / "inputs" / name, sha, 3 * MIB).decode("utf-8")
        for name, sha in manifest.items()
    }

    def records(name):
        return [json.loads(line) for line in files[name].splitlines()]

    phone, desktop = records("Atlas-mobile.ips"), records("Atlas-desktop.ips")
    check(phone[0]["bundleID"] == desktop[0]["bundleID"], "No common application")
    check(phone[1]["exception"]["signal"] == desktop[1]["exception"]["signal"], "No common signal")
    windows = ET.fromstring(files["application.xml"]).findall("Event/System")
    packages = re.findall(r"lastUpdateTime=([^\r\n]+)", files["packages.txt"])
    journal = records("catalog.ndjson")
    times = [datetime.fromisoformat(r.find("TimeCreated").get("SystemTime")) for r in windows]
    for report in (phone, desktop):
        times.extend(datetime.fromisoformat(s) for s in (report[0]["timestamp"], report[1]["captureTime"]))
    times.extend(instant(r["__REALTIME_TIMESTAMP"]) for r in journal)
    apps = [datetime.fromisoformat(s) for s in packages]
    times.extend(t for t in apps if t.utcoffset() is not None)
    check(all(t.utcoffset() is not None for t in times), "Unresolved time in UTC sequence")

    load = records("load.ndjson")
    hits = [(i, r) for i, r in enumerate(load, 1) if r["MESSAGE"] == "Synthetic event 29717"]
    check(len(hits) == 1, "Expected a unique event")
    line, event = hits[0]
    start = datetime.fromisoformat("2025-01-02T03:04:15.123456+00:00")
    end = start + timedelta(seconds=10)
    return {
        "A01": phone[1]["pid"],
        "A02": desktop[1]["pid"],
        "A03": phone[0]["bundleID"],
        "A04": phone[1]["exception"]["signal"],
        "A05": next(r.findtext("EventID") for r in windows if r.findtext("EventRecordID") == "37"),
        "A06": sum(t.utcoffset() is None for t in apps),
        "A07": next(r["_PID"] for r in journal if r["MESSAGE"] == "Index job 42 retried"),
        "A08": len(times),
        "A09": utc_text(min(times)),
        "A10": sum(w.find("Provider").get("Name") == "Atlas Desktop" for w in windows),
        "L01": len(load),
        "L02": line,
        "L03": load[-1]["MESSAGE"],
        "L04": utc_text(instant(event["__REALTIME_TIMESTAMP"])),
        "L05": sum(start <= instant(r["__REALTIME_TIMESTAMP"]) < end for r in load),
        "L06": sum(r["_PID"] == "18" for r in load),
    }


def normalized(task, value):
    """Retain all nine fractional digits even though datetime only supports six."""
    if task in ("A09", "L04"):
        m = re.fullmatch(
            r"([0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2})"
            r"(?:\.([0-9]{1,9}))?([Zz]|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])",
            value,
        )
        if m and m[3] not in ("-00:00", "-0000"):
            try:
                whole = datetime.fromisoformat(m[1] + m[3].upper()).astimezone(UTC)
                return whole, (m[2] or "").ljust(9, "0")
            except (ValueError, OverflowError):
                pass
    elif task not in ("A03", "A04", "L03") and re.fullmatch(r"[0-9]+", value):
        return value.lstrip("0") or "0"
    return value


def score(path, header, questions, expected):
    raw = read(path)
    text = raw.decode("utf-8-sig")
    check(
        not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]", text),
        "Unexpected control character",
    )
    csv.field_size_limit(16384)
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    check(next(reader, None) == header, "Incorrect worksheet header")
    metadata = [set(), set(), set()]
    totals = dict.fromkeys(("correct", "wrong", "unsupported", "failed", "notRun", "missing", *METHODS), 0)
    matched = dict.fromkeys(METHODS, 0)
    results, values, missing = {}, {}, []
    for row in reader:
        if not row:
            continue
        check(len(row) == len(header), "Invalid column count")
        task, question, product, version, number, result, value, elapsed, ref, notes = row
        check(
            task in questions and task not in results and question == questions[task],
            "Unexpected or duplicate task",
        )
        for group, label in zip(metadata, (product, version, number), strict=True):
            if label.strip():
                check(len(label) <= 100 and label.isprintable(), "Invalid worksheet metadata")
                group.add(label.strip())
        seconds = elapsed.strip()
        check(
            not seconds or (re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", seconds) and float(seconds) <= 2**53 - 1),
            "Invalid elapsed time",
        )
        state = result.strip().lower() or "not run"
        check(state in ("answered", "not run", "failed", "unsupported"), "Invalid result")
        check((state == "answered") == bool(value.strip()), "Result and observed answer disagree")
        status = "notRun" if state == "not run" else state
        method = None
        answer = normalized(task, value) if state == "answered" else None
        if state == "answered":
            status = "correct" if answer == normalized(task, str(expected[task])) else "wrong"
            marker = re.match(r"^\[(native|assisted)\](?:\s|$)", notes.strip().lower())
            method = marker[1] if marker else "unknown"
            totals[method] += 1
            matched[method] += int(status == "correct")
            if not ref.strip():
                missing.append(task)
                totals["missing"] += 1
        totals[status] += 1
        results[task] = {"status": status, "method": method}
        # Compare answers even if both runs were incorrect. Do not echo them.
        values[task] = (state, answer)
    check(results.keys() == expected.keys(), "Missing tasks")
    check(all(len(group) == 1 for group in metadata), "Missing or inconsistent product, version or run")
    product, version, number = (next(iter(group)) for group in metadata)
    check(number in ("1", "2"), "Expected run 1 or 2")
    return {
        "untrusted_content": True,
        "product": product,
        "version": version,
        "run": int(number),
        "sha256": digest(raw),
        "totals": totals,
        "matched": matched,
        "missingReferences": sorted(missing),
        "tasks": {task: results[task] for task in questions},
    }, values


def review(directory, submissions):
    check(len(submissions) in (0, 2), "Supply both completed worksheets or neither")
    header, *blank = csv.reader(io.StringIO(read(directory / "worksheet.csv", WORKSHEET).decode()))
    questions = {row[0]: row[1] for row in blank}
    expected = answers(directory)
    raw = read(directory / "dfa-result.json")
    dfa = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    check(
        dfa["schema"] == "dfa-benchmark-v1" and dfa["inputsSha256"] == MANIFEST, "Unexpected result manifest"
    )
    check(len(dfa["checks"]) == len(expected) == len(questions), "Unexpected task count")
    for item, task in zip(dfa["checks"], questions, strict=True):
        check(item["id"] == task and item["question"] == questions[task], "Unexpected task")
        answer = expected[task]
        for key in ("observed", "expected"):
            check(
                type(item[key]) is type(answer) and item[key] == answer,
                "Independent check disagrees on " + task,
            )
        check(item["pass"] is True, "Unsuccessful DFA check")
    comparison = None
    if submissions:
        (a, left), (b, right) = [score(path, header, questions, expected) for path in submissions]
        check(a["product"] == b["product"] and a["version"] == b["version"], "Product or version mismatch")
        check(a["run"] != b["run"], "Duplicate run")
        comparison = {
            "product": a["product"],
            "version": a["version"],
            "runs": sorted([a, b], key=lambda r: r["run"]),
            "differences": [task for task in questions if left[task] != right[task]],
        }
    return {
        "schema": "dfa-worksheet-review-v1",
        "untrusted_content": True,
        "inputsSha256": MANIFEST,
        "dfa": {"correct": len(expected), "sha256": digest(raw)},
        "comparison": comparison,
        "limitations": "Synthetic exports only. Assistance is self-reported. Review the original references and timings separately.",
    }


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        print("python3 -I -S -B validation/review.py DIRECTORY [RUN1.csv RUN2.csv]")
        sys.exit(0)
    if len(sys.argv) < 2:
        sys.exit("Usage: python3 -I -S -B validation/review.py DIRECTORY [RUN1.csv RUN2.csv]")
    try:
        print(json.dumps(review(Path(sys.argv[1]), sys.argv[2:]), indent=2))
    except ReviewError as err:
        sys.exit(f"Review failed. {err}.")
    except (OSError, ValueError, TypeError, KeyError, csv.Error, RecursionError):
        # A file or value can itself contain private, untrusted examiner text.
        sys.exit("Review failed. Check the version 1 inputs, DFA results and worksheet fields.")

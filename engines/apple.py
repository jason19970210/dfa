"""Read selected metadata from acquired Apple plists, backup indexes and crash reports."""

import json
import plistlib
from datetime import datetime

from common import require, selected, small_file
from snapshots import snapshot, table


def plist(path):
    data = small_file(path)
    if not data.startswith(b"bplist00"):
        require(b"<!ENTITY" not in data, "XML entities are unsupported.")
    obj = plistlib.loads(data)
    require(isinstance(obj, dict), "Expected a property list dictionary.")
    return obj


def backup_info(path):
    data = plist(path)
    if "IsEncrypted" in data:
        require(isinstance(data["IsEncrypted"], bool), "Invalid backup encryption flag.")
        row = selected(data, {"IsEncrypted": "encrypted", "Version": "manifestVersion"})
        row.update(
            selected(
                data.get("Lockdown", {}),
                {
                    "ProductType": "productType",
                    "ProductVersion": "productVersion",
                    "BuildVersion": "buildVersion",
                },
            )
        )
        row["source"] = "Manifest.plist"
        date = data.get("Date")
    elif "SnapshotState" in data:
        row = selected(
            data,
            {
                "SnapshotState": "snapshotState",
                "IsFullBackup": "fullBackup",
                "BackupState": "backupState",
                "Version": "statusVersion",
            },
        )
        row["source"] = "Status.plist"
        date = data.get("Date")
    else:
        row = selected(
            data,
            {
                "Product Type": "productType",
                "Product Version": "productVersion",
                "Build Version": "buildVersion",
                "iTunes Version": "itunesVersion",
            },
        )
        require(row.get("productType") or row.get("productVersion"), "Expected iOS backup metadata.")
        row["source"] = "Info.plist"
        date = data.get("Last Backup Date")
    if isinstance(date, datetime):
        row["dateUtc"] = date.isoformat() + "Z"
    yield row


def backup_apps(path):
    data = plist(path)
    if "Installed Applications" in data:
        source = "Installed Applications"
        identifiers = data[source]
        require(isinstance(identifiers, list), "Expected a list of installed applications.")
    else:
        source = "Applications"
        require(isinstance(data.get(source), dict), "No application inventory in this plist.")
        identifiers = list(data[source])
    for identifier in identifiers:
        require(isinstance(identifier, str) and identifier.strip(), "Invalid application identifier.")
        yield {"bundleId": identifier, "source": source}


def backup_files(path, domain=None):
    with snapshot(path) as db:
        require(table(db, "Files"), "Expected an ordinary Files table.")
        query = "SELECT fileID, domain, relativePath, flags FROM Files"
        params = ()
        if domain is not None:
            query += " WHERE domain COLLATE BINARY = ?"
            params = (domain,)
        for file_id, file_domain, relative, flags in db.execute(query + " ORDER BY rowid", params):
            require(
                isinstance(file_id, str)
                and isinstance(file_domain, str)
                and isinstance(relative, str)
                and isinstance(flags, int)
                and 0 <= flags < 2**53,
                "Invalid backup file record.",
            )
            yield {"fileId": file_id, "domain": file_domain, "relativePath": relative, "flags": flags}


def system_info(path):
    row = selected(
        plist(path),
        {
            "ProductName": "productName",
            "ProductVersion": "productVersion",
            "ProductBuildVersion": "buildVersion",
            "ProductVersionExtra": "versionExtra",
        },
    )
    require(
        row.get("productName") in ("Mac OS X", "macOS", "Mac OS X Server") and row.get("productVersion"),
        "Expected a macOS SystemVersion.plist.",
    )
    yield row


def launchd(path):
    data = plist(path)
    args = data.get("ProgramArguments", [])
    require(isinstance(args, list) and all(isinstance(arg, str) for arg in args), "Invalid ProgramArguments.")
    program = data.get("Program") or data.get("BundleProgram") or (args[0] if args else None)
    require(
        isinstance(data.get("Label"), str) and data["Label"] and isinstance(program, str) and program,
        "Expected a launchd job with Label and executable.",
    )
    row = selected(
        data,
        {
            "Label": "label",
            "RunAtLoad": "runAtLoad",
            "Disabled": "disabled",
            "StartInterval": "startInterval",
            "UserName": "userName",
        },
    )
    keep = data.get("KeepAlive")
    if keep is not None:
        require(isinstance(keep, (dict, bool)), "Invalid launchd KeepAlive.")
        row["keepAlive"] = keep if isinstance(keep, bool) else sorted(keep.keys())
    row.update(
        program=program,
        arguments=args,
        triggers=[
            key
            for key in ("StartCalendarInterval", "WatchPaths", "QueueDirectories", "Sockets", "MachServices")
            if key in data
        ],
    )
    yield row


def crash(path, platform):
    header, _, payload = small_file(path).decode("utf-8-sig").partition("\n")
    meta = json.loads(header)
    data = json.loads(payload)
    require(
        isinstance(meta, dict) and str(meta.get("bug_type")) == "309" and isinstance(data, dict),
        "Expected a JSON IPS crash report of type 309.",
    )
    os_version = meta.get("os_version", "")
    prefixes = ("macOS ", "Mac OS X ") if platform == "macos" else ("iPhone OS ", "iOS ", "iPadOS ")
    require(
        isinstance(os_version, str) and os_version.startswith(prefixes),
        "Crash report platform does not match.",
    )
    row = selected(meta, {"os_version": "osVersion", "bundleID": "bundleId", "timestamp": "timestamp"})
    row.update(
        selected(
            data,
            {
                "procName": "process",
                "pid": "pid",
                "parentProc": "parentProcess",
                "parentPid": "parentPid",
                "captureTime": "captureTime",
                "cpuType": "cpuType",
            },
        )
    )
    require(row.get("process"), "Missing crashed process.")
    row.update(selected(data.get("exception", {}), {"type": "exceptionType", "signal": "signal"}))
    yield row

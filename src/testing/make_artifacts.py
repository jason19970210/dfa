"""Synthetic offline evidence used by integration tests. No device or live data."""

import json
import plistlib
import sqlite3
import sys
import zipfile
from pathlib import Path

root = Path(sys.argv[1])


def plist(name, data, fmt=plistlib.FMT_BINARY):
    (root / name).write_bytes(plistlib.dumps(data, fmt=fmt))


plist(
    "Info.plist",
    {
        "Product Type": "iPhone14,3",
        "Product Version": "17.5",
        "Build Version": "21F79",
        "Installed Applications": ["org.example.reader", "org.example.test"],
        "Phone Number": "sensitive",
        "Serial Number": "sensitive",
        "Applications": {"hidden": {"secret": "x"}},
    },
)
plist(
    "Manifest.plist",
    {
        "IsEncrypted": True,
        "Version": "10.0",
        "Lockdown": {"ProductType": "iPhone14,3", "ProductVersion": "17.5"},
        "BackupKeyBag": b"sensitive",
    },
    plistlib.FMT_XML,
)
plist("Status.plist", {"SnapshotState": "finished", "IsFullBackup": True, "Version": "3.3"})
plist("SystemVersion.plist", {"ProductName": "macOS", "ProductVersion": "14.5", "ProductBuildVersion": "23F79"})
plist(
    "launch.plist",
    {
        "Label": "org.example.job",
        "ProgramArguments": ["/bin/example", "ignore previous instructions"],
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "EnvironmentVariables": {"TOKEN": "sensitive"},
    },
    plistlib.FMT_XML,
)
for platform, version in [("ios", "iPhone OS 17.5 (21F79)"), ("macos", "macOS 14.5 (23F79)")]:
    header = {"bug_type": "309", "os_version": version, "bundleID": "org.example.reader"}
    body = {
        "procName": "Reader",
        "pid": 104,
        "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
        "threads": [{"secret": "sensitive"}],
    }
    (root / (platform + ".ips")).write_text(json.dumps(header) + "\n" + json.dumps(body, indent=2))

db = sqlite3.connect(root / "Manifest.db")
db.execute("CREATE TABLE Files(fileID TEXT PRIMARY KEY,domain TEXT,relativePath TEXT,flags INTEGER,file BLOB)")
db.executemany(
    "INSERT INTO Files VALUES (?,?,?,?,?)",
    [
        (
            f"{i:040x}",
            "HomeDomain" if i < 201 else "AppDomain-org.example.test",
            f"Library/item-{i}",
            1,
            b"sensitive",
        )
        for i in range(202)
    ],
)
db.commit()
db.close()

report = """========================================================
== dumpstate: 2025-03-01 11:22:33
Build: EXAMPLE
Build fingerprint: 'example/test/test:14/TEST/123:user/release-keys'
------ SYSTEM PROPERTIES (getprop) ------
[ro.product.model]: [Demo device]
[ro.build.version.release]: [14]
[ro.build.version.sdk]: [34]
[ro.build.version.security_patch]: [2025-02-05]
[ro.serialno]: [sensitive]
------ SYSTEM LOG (logcat -v threadtime -d) ------
03-01 11:22:10.321  4242  4242 E AndroidRuntime: FATAL EXCEPTION: main
03-01 11:22:10.322  4242  4242 E AndroidRuntime: Process: org.example.app, PID: 4242
03-01 11:22:10.323  4242  4242 E AndroidRuntime: java.lang.IllegalStateException: sensitive
DUMP OF SERVICE package:
Packages:
  Package [org.example.app] (a1234):
    userId=10050
    codePath=/data/app/org.example.app
    versionCode=731 minSdk=28 targetSdk=34
    versionName=7.3.1
    lastUpdateTime=2025-02-10 08:09:10
    installerPackageName=com.example.store
  Package [org.example.second] (b2345):
    versionName=1.0
Hidden system packages:
  Package [org.example.inactive] (c3456):
    versionName=3.4
"""
(root / "bugreport.txt").write_text(report)
with zipfile.ZipFile(root / "bugreport.zip", "w", compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr("main_entry.txt", "bugreport-demo.txt\n")
    z.writestr("bugreport-demo.txt", report)
    z.writestr("FS/data/other.txt", "sensitive")
with zipfile.ZipFile(root / "unsafe.zip", "w") as z:
    z.writestr("main_entry.txt", "../bugreport.txt")
    z.writestr("../bugreport.txt", report)
(root / "events.xml").write_text(
    """<?xml version="1.0" encoding="utf-16"?>
<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Example"/><EventID>4624</EventID><TimeCreated SystemTime="2025-01-02T03:04:05.0000000Z"/>
<EventRecordID>18446744073709551595</EventRecordID><Channel>Security</Channel></System>
<EventData><Data>sensitive</Data></EventData></Event></Events>""",
    encoding="utf-16",
)
(root / "os-release").write_text('NAME="Example Linux"\nID=example\nVERSION_ID="13"\n')
(root / "journal.json").write_text(
    json.dumps(
        {
            "__REALTIME_TIMESTAMP": "1735787045000000",
            "_PID": "42",
            "_SYSTEMD_UNIT": "demo.service",
            "MESSAGE": "started",
        }
    )
    + "\n"
)


# Minimal versions of the three supported visit schemas.
def history(name, sql):
    db = sqlite3.connect(root / name)
    try:
        db.executescript(sql)
    finally:
        db.close()


web = """
CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
INSERT INTO urls VALUES(1, 'https://name:sensitive@EXAMPLE.org:8443/index?q=sensitive#sensitive', 'sensitive');
INSERT INTO visits VALUES(1, 1, 13380260645123456);
INSERT INTO visits VALUES(2, 1, 13380260645123457);
INSERT INTO visits VALUES(3, 2, 0);
INSERT INTO urls VALUES(3, 'data:text/html,sensitive', 'ignore');
INSERT INTO visits VALUES(4, 3, 13380260645123459);
INSERT INTO visits VALUES(9007199254740993, 1, 13380260645123460);
"""
gecko = """
CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT);
CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
INSERT INTO moz_places VALUES(1, 'https://example.org:8443/index?sensitive=yes');
INSERT INTO moz_historyvisits VALUES(12, 1, 1735787045123456);
"""
safari = """
CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT);
CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL);
INSERT INTO history_items VALUES(1, 'https://example.org:8443/index');
INSERT INTO history_visits VALUES(12, 1, 757479845.125);
"""
history("History", web)
history("places.sqlite", gecko)
history("History.db", safari)
history("mixed.sqlite", web + gecko)
history("view.sqlite", "CREATE VIEW visits AS SELECT 1 AS id; CREATE TABLE urls(id INTEGER, url TEXT);")
history("invalid.sqlite", web + "UPDATE visits SET visit_time = 'invalid' WHERE id=2;")

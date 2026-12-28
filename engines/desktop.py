"""Read exported Windows XML and Linux host metadata and journal records."""

import json
import shlex
from xml.etree import ElementTree

from common import MIB, lines, require, selected

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
EVENT_FIELDS = {
    "EventID": "eventId",
    "EventRecordID": "recordId",
    "Computer": "computer",
    "Channel": "channel",
    "Level": "level",
    "Task": "task",
}


class EventStream:
    """Project System metadata as events close. Never build a payload tree."""

    def __init__(self):
        self.depth = 0
        self.event_depth = 1
        self.rows = []
        self.field = None
        self.in_system = False

    def doctype(self, name, pubid, system):
        raise ValueError("Unexpected document type")

    def start(self, tag, attrs):
        self.depth += 1
        require(self.depth <= 128, "Event XML exceeds the nesting limit.")
        if self.depth == 1 and tag in ("Events", NS + "Events"):
            self.event_depth = 2
            return
        level = self.depth - self.event_depth
        if level == 0:
            require(tag in ("Event", NS + "Event"), "Expected Windows event XML.")
            self.ns = NS if tag.startswith("{") else ""
            self.row = {}
            self.seen_system = False
        elif level == 1 and tag == self.ns + "System":
            require(not self.seen_system, "Duplicate Windows event System metadata.")
            self.seen_system = self.in_system = True
        elif level == 2 and self.in_system and tag.startswith(self.ns):
            name = tag[len(self.ns) :]
            if name in EVENT_FIELDS:
                self.field = EVENT_FIELDS[name]
                require(self.field not in self.row, "Duplicate Windows event field.")
                self.text = []
                self.length = 0
            elif name == "Provider" and "Name" in attrs:
                self.row["provider"] = attrs["Name"]
            elif name == "TimeCreated" and "SystemTime" in attrs:
                self.row["timeCreated"] = attrs["SystemTime"]
        elif self.field:
            raise ValueError("Unexpected element inside a Windows event field")

    def data(self, value):
        if self.field:
            self.length += len(value)
            require(self.length <= MIB, "Windows event field exceeds the reader limit.")
            self.text.append(value)

    def end(self, tag):
        level = self.depth - self.event_depth
        if level == 2 and self.field:
            self.row[self.field] = "".join(self.text).strip()
            self.field = None
        elif level == 1:
            self.in_system = False
        elif level == 0:
            event_id = self.row.get("eventId", "")
            require(event_id.isascii() and event_id.isdigit(), "Missing or invalid Windows EventID.")
            self.rows.append(self.row)
        self.depth -= 1


def events(path):
    stream = EventStream()
    parser = ElementTree.XMLParser(target=stream)
    found = False
    with path.open("rb") as source:
        while chunk := source.read(64 * 1024):
            parser.feed(chunk)
            if stream.rows:
                found = True
                yield from stream.rows
                stream.rows.clear()
        parser.close()
    yield from stream.rows
    require(found or stream.rows, "No Windows event records found.")


def os_release(path):
    fields = {
        "ID": "id",
        "NAME": "name",
        "VERSION_ID": "versionId",
        "PRETTY_NAME": "prettyName",
        "VERSION_CODENAME": "codename",
        "ID_LIKE": "idLike",
        "BUILD_ID": "buildId",
    }
    row = {}
    with path.open("rb") as source:
        for line in lines(source, MIB):
            key, sep, raw = line.strip().partition("=")
            if key not in fields:
                continue
            parts = shlex.split(raw, comments=True)
            require(sep and len(parts) <= 1, "Invalid os-release assignment.")
            row[fields[key]] = parts[0] if parts else ""
    require(row.get("id") or row.get("name"), "No recognizable os-release metadata.")
    yield row


def journal(path):
    found = False
    with path.open("rb") as source:
        for number, line in enumerate(lines(source, 128 * MIB), 1):
            if not line.strip():
                continue
            data = json.loads(line)
            row = selected(
                data,
                {
                    "__REALTIME_TIMESTAMP": "realtimeUs",
                    "_SYSTEMD_UNIT": "unit",
                    "_PID": "pid",
                    "_COMM": "process",
                    "PRIORITY": "priority",
                    "SYSLOG_IDENTIFIER": "identifier",
                    "_BOOT_ID": "bootId",
                    "_HOSTNAME": "host",
                },
            )
            require(
                str(row.get("realtimeUs", "")).isdigit(),
                "Expected journalctl JSON with __REALTIME_TIMESTAMP.",
            )
            row["line"] = number
            if isinstance(data.get("MESSAGE"), str):
                row["message"] = data["MESSAGE"]
            else:
                row["messageOmitted"] = True
            found = True
            yield row
    require(found, "Empty journal export.")

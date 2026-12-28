"""Project recorded visits from a supported standalone web history database."""

from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from common import require
from snapshots import snapshot, table

# Keep the SQL fixed. LEFT JOIN preserves visits with an absent URL record.
SCHEMAS = {
    "chromium": (
        ("visits", "urls"),
        "SELECT v.id, v.url, v.visit_time, u.url FROM visits v LEFT JOIN urls u ON u.id=v.url ORDER BY v.id",
        1601,
    ),
    "firefox": (
        ("moz_historyvisits", "moz_places"),
        (
            "SELECT v.id, v.place_id, v.visit_date, p.url FROM moz_historyvisits v "
            "LEFT JOIN moz_places p ON p.id=v.place_id ORDER BY v.id"
        ),
        1970,
    ),
    "safari": (
        ("history_visits", "history_items"),
        (
            "SELECT v.id, v.history_item, v.visit_time, i.url FROM history_visits v "
            "LEFT JOIN history_items i ON i.id=v.history_item ORDER BY v.id"
        ),
        2001,
    ),
}


def location(value):
    # Never follow links. Avoid copying embedded credentials, searches or
    # fragments. Hostnames and paths may still identify people and documents.
    if value is None:
        return {"locationStatus": "missing"}
    require(isinstance(value, str), "Expected a text URL.")
    omitted = {"locationStatus": "omitted", "locationRedacted": True}
    if any(ord(c) < 32 or c == "\\" for c in value):
        return omitted
    try:
        parts = urlsplit(value)
        host = parts.hostname
        if parts.scheme not in ("https", "http") or not host or any(c.isspace() for c in host):
            return omitted
        webhost = f"[{host}]" if ":" in host else host
        if parts.port is not None:
            webhost += f":{parts.port}"
    except ValueError:
        return omitted
    return {
        "host": host,
        "url": f"{parts.scheme}://{webhost}{parts.path}",
        "locationStatus": "web",
        "locationRedacted": parts.username is not None or "?" in value or "#" in value,
    }


def visit_time(value, year):
    seconds = year == 2001
    basis = ("seconds" if seconds else "microseconds") + f" since {year}-01-01 UTC"
    result = {"timeBasis": basis, "timeStatus": "unavailable"}
    if value is None:
        return result
    require(isinstance(value, int) or (seconds and isinstance(value, float)), "Invalid numeric visit time.")
    result["rawVisitTime"] = str(value)
    if year == 1601 and value == 0:
        return result
    try:
        delta = timedelta(seconds=value) if seconds else timedelta(microseconds=value)
        time = datetime(year, 1, 1, tzinfo=UTC) + delta
    except (OverflowError, ValueError):
        result["timeStatus"] = "out_of_range"
        return result
    result.update(visitedAt=time.isoformat(timespec="microseconds").replace("+00:00", "Z"), timeStatus="normalized")
    return result


def history(path, supported):
    with snapshot(path) as db:
        matches = [family for family, (tables, _, _) in SCHEMAS.items() if all(table(db, t) for t in tables)]
        require(len(matches) == 1 and matches[0] in supported, "Ambiguous or unsupported browser history schema.")
        family = matches[0]
        _, query, epoch = SCHEMAS[family]
        previous = None
        for visit_id, item_id, raw, url in db.execute(query):
            require(isinstance(visit_id, int) and isinstance(item_id, int), "Invalid visit identifier.")
            require(previous is None or visit_id > previous, "Ambiguous visit identifier or URL reference.")
            previous = visit_id
            yield {
                "browserFamily": family,
                "visitId": str(visit_id),
                "urlId": str(item_id),
                **location(url),
                **visit_time(raw, epoch),
            }

"""Limits and validation shared by the offline readers."""

MIB = 1024 * 1024


class Invalid(Exception):
    """A fixed message safe to return without echoing evidence contents."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def small_file(path):
    with path.open("rb") as source:
        data = source.read(32 * MIB + 1)
    require(0 < len(data) <= 32 * MIB, "Expected a non-empty file up to 32 MiB.")
    return data


def lines(stream, limit):
    total = 0
    while raw := stream.readline(2 * MIB + 1):
        total += len(raw)
        require(total <= limit and len(raw) <= 2 * MIB, "Text size or line length exceeds the reader limit.")
        yield raw.decode("utf-8-sig").rstrip("\r\n")


def selected(data, mapping):
    """Project explicitly allowed scalar fields only."""
    require(isinstance(data, dict), "Expected a property dictionary.")
    result = {}
    for field, key in mapping.items():
        value = data.get(field)
        if value is None:
            continue
        require(isinstance(value, (str, int, bool)), "Unexpected metadata field type.")
        result[key] = str(value) if isinstance(value, int) and abs(value) >= 2**53 else value
    return result

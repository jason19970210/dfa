"""Open one standalone SQLite data file in a private, immutable connection."""

import os
import sqlite3
from contextlib import closing, contextmanager

from common import MIB, require


@contextmanager
def snapshot(path):
    def standalone():
        for suffix in ("-wal", "-shm", "-journal"):
            require(
                not os.path.lexists(str(path) + suffix),
                "Use a standalone, consistent copy without SQLite sidecars.",
            )

    standalone()
    with path.open("rb") as source:
        require(source.read(16) == b"SQLite format 3\x00", "Expected a plaintext SQLite database.")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 8 * MIB)
        db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        yield db
    standalone()


def table(db, name):
    row = db.execute("SELECT sql FROM sqlite_schema WHERE type='table' AND name=?", (name,)).fetchone()
    return bool(row and isinstance(row[0], str) and row[0].upper().startswith("CREATE TABLE"))

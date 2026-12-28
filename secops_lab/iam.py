"""Load the original IAM-UEBA v1 CSV into a local SQLite database."""

from contextlib import closing
import csv
from datetime import datetime
import hashlib
import io
import os
from pathlib import Path
import sqlite3


# Published file checksum and row count at https://zenodo.org/records/22871318
EVENTS_MD5 = "c06ba9fedb7442c2d7bf755c0f0b501a"
EVENT_COUNT = 2_184_272
COLUMNS = (
    "event_id", "timestamp", "event_source", "actor", "session", "action",
    "action_target", "action_data", "os_family", "os_variant", "os_version",
    "browser_family", "browser_version", "is_mobile", "geo_ip", "geo_country", "geo_city",
)


def _rows(reader):
    for row in reader:
        if len(row) != len(COLUMNS):
            raise ValueError(f"Expected {len(COLUMNS)} fields on CSV line {reader.line_num}")
        # Fixed-width local timestamps can be ordered without assuming a time zone.
        stamp = row[1]
        if len(stamp) != 19 or datetime.fromisoformat(stamp).isoformat() != stamp:
            raise ValueError(f"Invalid timestamp on CSV line {reader.line_num}")
        yield row


def load_events(source: Path, database: Path) -> int:
    """Replace only iam_events, committing once the whole verified file is loaded."""
    if source.resolve() == database.resolve():
        raise ValueError("The CSV and database must be different files")
    with source.open("rb") as raw:
        before = os.fstat(raw.fileno())
        digest = hashlib.md5(usedforsecurity=False)
        for block in iter(lambda: raw.read(1024 * 1024), b""):
            digest.update(block)
        if digest.hexdigest() != EVENTS_MD5:
            raise ValueError(f"IAM-UEBA v1 checksum mismatch. Expected MD5 {EVENTS_MD5}")

        raw.seek(0)
        with io.TextIOWrapper(raw, encoding="utf-8", newline="") as stream:
            reader = csv.reader(stream, strict=True)
            if tuple(next(reader, ())) != COLUMNS:
                raise ValueError("Unexpected IAM-UEBA v1 CSV header")

            database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with closing(sqlite3.connect(database)) as db, db:
                # Start before DDL so failed reloads leave the previous table intact.
                db.execute("BEGIN")
                db.execute("DROP TABLE IF EXISTS iam_events")
                fields = ", ".join(f"{name} TEXT NOT NULL" for name in COLUMNS[1:])
                db.execute(f"CREATE TABLE iam_events (event_id INTEGER PRIMARY KEY, {fields})")
                # CSV empty strings stay empty, including targets distinct from 'unknown'.
                placeholders = ", ".join("?" for _ in COLUMNS)
                result = db.executemany(f"INSERT INTO iam_events VALUES ({placeholders})", _rows(reader))
                if result.rowcount != EVENT_COUNT:
                    raise ValueError(f"Expected {EVENT_COUNT} events, got {result.rowcount}")
                after = os.fstat(raw.fileno())
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    raise ValueError("The CSV changed during import")
                db.execute(
                    "CREATE INDEX iam_logins ON iam_events(actor, timestamp) WHERE action = 'log_in'"
                )
                return result.rowcount

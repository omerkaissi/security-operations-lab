from contextlib import closing
import csv
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from secops_lab import iam


def event(event_id, action="log_in", stamp="2022-01-01T12:00:00", actor="<user:1>", **fields):
    return dict(event_id=event_id, timestamp=stamp, actor=actor, action=action,
                event_source="login_portal", **fields)


class LoaderTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.source = Path(directory.name) / "events.csv"
        self.database = Path(directory.name) / "private" / "iam.sqlite3"

    def write_csv(self, rows, columns=iam.COLUMNS):
        with self.source.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=columns)
            writer.writeheader()
            writer.writerows(rows)

    def import_fixture(self, count):
        # Substitute a synthetic file's manifest only in tests. The CLI always checks v1.
        digest = hashlib.md5(self.source.read_bytes(), usedforsecurity=False).hexdigest()
        with patch.multiple(iam, EVENTS_MD5=digest, EVENT_COUNT=count):
            return iam.load_events(self.source, self.database)

    def test_ids_times_targets_and_all_original_fields_survive_reload(self):
        rows = [
            event(71, session="<session:1>", os_version="10.0", is_mobile="false"),
            event(12, "request_password_reset", action_target="unknown"),
            event(53, "assign_group", "2022-01-02T00:00:00",
                  action_target="<user:2>", action_data="<group:4>"),
        ]
        self.write_csv(rows)
        for _ in range(2):
            self.assertEqual(self.import_fixture(len(rows)), 3)
        with closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row
            actual = {row["event_id"]: dict(row) for row in db.execute("SELECT * FROM iam_events")}
        self.assertEqual(actual, {
            row["event_id"]: {key: row.get(key, "") for key in iam.COLUMNS} for row in rows
        })

    def test_checksum_checked_before_opening_database(self):
        self.write_csv([event(1)])
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            iam.load_events(self.source, self.database)
        self.assertFalse(self.database.exists())
        with self.assertRaisesRegex(ValueError, "different files"):
            iam.load_events(self.source, self.source)

    def test_header_and_row_width(self):
        self.write_csv([event(1)], iam.COLUMNS[::-1])
        with self.assertRaisesRegex(ValueError, "header"):
            self.import_fixture(1)
        self.write_csv([])
        with self.source.open("a", encoding="utf-8") as stream:
            stream.write("42,incomplete\n")
        with self.assertRaisesRegex(ValueError, "line 2"):
            self.import_fixture(1)

    def test_failed_reload_keeps_previous_events(self):
        self.write_csv([event(81)])
        self.import_fixture(1)
        for rows, error in (
            ([event(5), event(5)], sqlite3.IntegrityError),
            ([event(6), event(7, stamp="2022-02-30T12:00:00")], ValueError),
            ([event(8)], ValueError),
        ):
            with self.subTest(rows=rows):
                self.write_csv(rows)
                with self.assertRaises(error):
                    self.import_fixture(2)
                with closing(sqlite3.connect(self.database)) as db:
                    self.assertEqual(db.execute("SELECT event_id FROM iam_events").fetchall(), [(81,)])

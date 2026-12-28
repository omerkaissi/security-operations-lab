from contextlib import closing, redirect_stderr, redirect_stdout
import csv
import hashlib
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from scripts import profile_iam
from secops_lab import iam


def event(event_id, action="log_in", stamp="2022-01-01T12:00:00", actor="<user:1>",
          event_source="login_portal", **fields):
    return dict(event_id=event_id, timestamp=stamp, actor=actor, action=action,
                event_source=event_source, **fields)


class IAMFixture(unittest.TestCase):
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

    def manifest(self, count):
        # Substitute a synthetic file's manifest only in tests. The CLI always checks v1.
        digest = hashlib.md5(self.source.read_bytes(), usedforsecurity=False).hexdigest()
        return patch.multiple(iam, EVENTS_MD5=digest, EVENT_COUNT=count)

    def import_fixture(self, count):
        with self.manifest(count):
            return iam.load_events(self.source, self.database)


class LoaderTests(IAMFixture):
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


class ProfileTests(IAMFixture):
    def test_pairs_are_strictly_later_same_account_and_inclusive_at_each_boundary(self):
        warning = "exceed_failed_password_limit"
        rows = [
            event(1, warning, "2022-01-01T23:50:00"),
            event(2, warning, "2022-01-01T23:51:00"),
            event(3, stamp="2022-01-01T23:50:00"),  # same second as the first warning
            event(4, stamp="2022-01-02T00:05:00"),
            event(5, stamp="2022-01-02T00:05:01"),
            event(6, stamp="2022-01-02T00:20:00"),
            event(7, stamp="2022-01-02T00:20:01"),
            event(8, stamp="2022-01-02T00:21:01"),
            event(9, stamp="2022-01-02T00:00:00", actor="<user:2>"),
            event(10, "log_out", "2022-01-02T00:00:00"),
        ]
        self.write_csv(reversed(rows))
        self.import_fixture(len(rows))
        with closing(sqlite3.connect(self.database)) as db:
            # Warning 1 matches sign-in 4 at 15 minutes. Warning 2 matches 4 and 5.
            self.assertEqual(profile_iam.count_pairs(db, 15), (3, 2, 2))
            self.assertEqual(profile_iam.count_pairs(db, 30), (7, 2, 4))
            report = profile_iam.render_report(db)
        self.assertIn("| Within 15 minutes | 3 | 2 | 2 |", report)
        self.assertIn("| Within 30 minutes | 7 | 2 | 4 |", report)
        self.assertIn("4 pairs and 2 distinct sign-ins", report)
        self.assertIn("0 of 10 events (0.00%)", report)

    def test_report_counts_nonempty_sessions_and_grants_without_removals(self):
        actions = ["assign_role", "assign_role", "assign_group", "assign_app", "unassign_role"]
        rows = [event(i, name, event_source="admin_console", action_target="<user:3>")
                for i, name in enumerate(actions, 1)]
        rows.extend([
            event(6, session="<session:1>"),
            event(7, "flag_session_mismatch", session="<session:1>"),
            event(8, "request_password_reset", action_target="unknown"),
        ])
        self.write_csv(rows)
        output = self.source.parent / "docs" / "data-report.md"
        args = [str(self.source), "--database", str(self.database), "--output", str(output)]
        with self.manifest(len(rows)), redirect_stdout(io.StringIO()):
            profile_iam.main(args)
            first = output.read_bytes()
            profile_iam.main(args)
            self.assertEqual(first, output.read_bytes())
        report = first.decode()
        for fragment in ("2 of 8 events (25.00%)", "| `admin_console` | 5 | 0 |", "| `login_portal` | 3 | 2 |",
                         "| `assign_role` | 2 | 0 |", "| `flag_session_mismatch` | 1 | 1 |",
                         "| Within 30 minutes | 0 | 0 | 0 |", "blank target (2)", "`unknown` (1)",
                         "remaining 5 events", "2 role grants"):
            self.assertIn(fragment, report)
        self.assertNotIn("<user:", report)
        self.assertNotIn("<session:", report)
        self.assertNotIn(str(self.source), report)

    def test_default_paths_keep_both_downloads_unchanged(self):
        root = self.source.parent
        self.source = root / "data" / "raw" / "events.csv"
        self.source.parent.mkdir(parents=True)
        descriptor = self.source.with_name("README.md")
        descriptor.write_text("Synthetic test descriptor", encoding="utf-8")
        self.write_csv([event(1, "exceed_failed_password_limit"),
                        event(2, stamp="2022-01-01T12:05:00", session="<session:1>")])
        original = self.source.read_bytes()
        with patch.object(profile_iam, "ROOT", root), self.manifest(2), redirect_stdout(io.StringIO()):
            profile_iam.main([])
        self.assertEqual(self.source.read_bytes(), original)
        self.assertEqual(descriptor.read_text(encoding="utf-8"), "Synthetic test descriptor")
        self.assertTrue(self.database.is_file())
        report = (root / "docs/data-report.md").read_text(encoding="utf-8")
        self.assertIn("| Within 15 minutes | 1 | 1 | 1 |", report)
        self.assertIn("Matching by session would miss every pair.", report)

    def test_invalid_input_and_overlapping_paths_leave_source_and_report_untouched(self):
        self.write_csv([event(1)])
        before = self.source.read_bytes()
        output = self.source.with_suffix(".md")
        output.write_text("previous report", encoding="utf-8")
        for target in (self.source, self.database, output):
            with self.subTest(target=target), redirect_stderr(io.StringIO()) as error:
                with self.assertRaises(SystemExit) as result:
                    profile_iam.main([str(self.source), "--database", str(self.database),
                                      "--output", str(target)])
                self.assertEqual(result.exception.code, 2)
                self.assertIn("checksum mismatch" if target == output else "different files", error.getvalue())
        self.assertEqual(before, self.source.read_bytes())
        self.assertEqual(output.read_text(encoding="utf-8"), "previous report")
        self.assertFalse(self.database.exists())

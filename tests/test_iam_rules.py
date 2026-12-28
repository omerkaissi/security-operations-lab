from datetime import datetime, timedelta
import sqlite3
import unittest
from unittest.mock import patch

from scripts import report_iam_rules as report
from secops_lab import iam_rules as rules


BASE = datetime(2023, 1, 2)
FIRST = "<user:1>"
SECOND = "<user:2>"


def warning(event_id, seconds, actor=FIRST):
    return rules.AuthEvent(event_id, BASE + timedelta(seconds=seconds), actor, rules.WARNING)


def login(event_id, seconds, actor=FIRST):
    return rules.AuthEvent(event_id, BASE + timedelta(seconds=seconds), actor, rules.SIGN_IN)


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("""
            CREATE TABLE iam_events (
                event_id INTEGER PRIMARY KEY, timestamp TEXT, actor TEXT, action TEXT,
                event_source TEXT DEFAULT 'login_portal', session TEXT DEFAULT '',
                action_target TEXT DEFAULT '', action_data TEXT DEFAULT ''
            )
        """)
        self.period = rules.Period(BASE, BASE + timedelta(seconds=5000))

    def insert_auth(self, *events):
        self.db.executemany(
            "INSERT INTO iam_events (event_id, timestamp, actor, action) VALUES (?, ?, ?, ?)",
            [(e.event_id, e.timestamp.isoformat(), e.actor, e.action) for e in events],
        )

    def test_reference_and_python_select_the_expected_pairs(self):
        self.insert_auth(
            # A warning already followed by a sign-in before the cutoff is spent.
            warning(1, -200), login(2, -100), login(3, 0),
            # This account crosses the cutoff without an intervening sign-in.
            warning(4, -60, SECOND), login(5, 0, SECOND),
            # Two warnings, then tied logins. Use only the latest warning once.
            warning(6, 10), warning(7, 20), login(9, 920), login(8, 920), login(10, 921),
            warning(11, 1000), login(12, 2800),
            warning(13, 3000), login(14, 4801),
            warning(15, 4900), login(16, 5000),
        )
        for minutes, expected in ((15, [(5, 4), (8, 7)]), (30, [(5, 4), (8, 7), (12, 11)])):
            with self.subTest(minutes=minutes):
                review = rules.review_period(self.db, self.period, minutes)
                actual = sorted((m.sign_in.event_id, m.warning.event_id) for m in review.matches)
                self.assertEqual(actual, expected)
                self.assertEqual(report.reference_pairs(self.db, self.period, minutes), expected)
                self.assertEqual({s.event_id for s in review.sign_ins}, {3, 5, 8, 9, 10, 12, 14})

    def test_equal_totals_with_different_ids_fail_the_check(self):
        self.insert_auth(warning(1, 0), login(2, 10), login(3, 20))
        for wrong in ([(3, 1)], [(2, 99)]):
            with self.subTest(wrong=wrong), patch.object(report, "reference_pairs", return_value=wrong):
                with self.assertRaisesRegex(ValueError, "disagree"):
                    report.checked_windows(self.db, self.period)

    def test_views_keep_source_ids_and_report_only_in_period_by_channel(self):
        # Repeated flags can refer to one session. Revocations are never grants.
        rows = [
            (-1, "assign_app", "admin_console", ""),
            (0, "flag_session_mismatch", "login_portal", "<session:1>"),
            (1, "flag_session_mismatch", "login_portal", "<session:1>"),
            (2, "assign_role", "admin_console", ""),
            (3, "assign_group", "provisioning_api", ""),
            (4, "assign_app", "provisioning_api", ""),
            (5, "unassign_app", "provisioning_api", ""),
            (6, "unassign_role", "admin_console", ""),
            (7, "unassign_group", "provisioning_api", ""),
            (8, "notify_password_expiring", "system_jobs", ""),
            (5000, "flag_session_mismatch", "admin_console", "<session:2>"),
        ]
        self.db.executemany("""
            INSERT INTO iam_events (event_id, timestamp, actor, action, event_source, session)
            VALUES (?, ?, ?, ?, ?, ?)
        """, [(i, (BASE + timedelta(seconds=t)).isoformat(), FIRST, action, source, session)
              for i, (t, action, source, session) in enumerate(rows)])
        report.install_views(self.db)
        report.install_views(self.db)
        self.assertEqual(self.db.execute(
            "SELECT event_id FROM iam_session_mismatches ORDER BY event_id"
        ).fetchall(), [(1,), (2,), (10,)])
        self.assertEqual(self.db.execute(
            "SELECT event_id FROM iam_access_grants ORDER BY event_id"
        ).fetchall(), [(0,), (3,), (4,), (5,)])
        text = report.activity_sections(self.db, self.period)
        self.assertIn("2 mismatch flags across 1 distinct session", text)
        self.assertIn("| `login_portal` | 2 |", text)
        self.assertIn("| `admin_console` | 1 | 0 | 0 |", text)
        self.assertIn("| `provisioning_api` | 0 | 1 | 1 |", text)
        self.assertIn("| `system_jobs` | 0 | 0 | 0 |", text)
        self.assertIn("2 of 3 grants", text)
        self.assertNotIn("<session:", text)
        self.assertNotIn("<user:", text)

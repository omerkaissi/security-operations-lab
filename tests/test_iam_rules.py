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

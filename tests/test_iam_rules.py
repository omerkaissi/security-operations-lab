from contextlib import redirect_stderr
from datetime import datetime, timedelta
import io
from pathlib import Path
import sqlite3
import tempfile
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


class SignInTests(unittest.TestCase):
    def test_exact_and_adjacent_seconds_in_both_windows(self):
        for minutes in (15, 30):
            limit = minutes * 60
            for seconds in (-1, 0, 1, limit - 1, limit, limit + 1):
                with self.subTest(minutes=minutes, delay=seconds):
                    review = rules.match_sign_ins([login(2, seconds), warning(1, 0)], minutes)
                    self.assertEqual(len(review.matches), int(0 < seconds <= limit))
                    if review.matches:
                        self.assertEqual(review.matches[0].delay_seconds, seconds)

    def test_latest_warning_is_used_once_per_account(self):
        events = [
            warning(1, 0), warning(2, 610), login(3, 1000), login(4, 1001),
            warning(5, 1200), login(6, 1210, SECOND), login(7, 1220),
        ]
        result = rules.match_sign_ins(reversed(events), 15)
        self.assertEqual(result, rules.match_sign_ins(events, 15))
        self.assertEqual([(m.warning.event_id, m.sign_in.event_id, m.delay_seconds)
                          for m in result.matches], [(2, 3, 390), (5, 7, 20)])
        self.assertFalse(result.ambiguous_event_ids)
        self.assertEqual(len(result.sign_ins), 4)

    def test_simultaneous_sign_in_cannot_consume_a_new_warning(self):
        pair = [warning(2, 0), login(3, 0)]
        result = rules.match_sign_ins(pair)
        self.assertFalse(result.matches)
        self.assertEqual(result.ambiguous_event_ids, {2, 3})
        result = rules.match_sign_ins([warning(1, -1), *pair, login(4, 1)])
        self.assertEqual([(m.warning.event_id, m.sign_in.event_id, m.ambiguous)
                          for m in result.matches], [(1, 3, True), (2, 4, True)])

    def test_equal_time_candidates_are_ambiguous_and_order_independent(self):
        events = [warning(22, 10), warning(12, 10), login(9, 12), login(3, 12)]
        result = rules.match_sign_ins(events)
        self.assertEqual(result, rules.match_sign_ins(reversed(events)))
        self.assertEqual(result.ambiguous_event_ids, {22, 12, 9, 3})
        self.assertEqual(result.matches, (rules.SignInMatch(warning(12, 10), login(3, 12), 2, True),))
        self.assertEqual(len(result.sign_ins), 2)

    def test_duplicate_ids_are_idempotent_and_conflicting_ids_fail(self):
        pair = [warning(1, 0), login(2, 1)]
        result = rules.match_sign_ins(pair * 2)
        self.assertEqual(result, rules.match_sign_ins(pair))
        self.assertFalse(result.matches[0].ambiguous)
        for conflict in (login(2, 3), warning(2, 1), login(2, 1, SECOND)):
            with self.subTest(conflict=conflict), self.assertRaisesRegex(ValueError, "Conflicting"):
                rules.match_sign_ins([*pair, conflict])

    def test_other_actions_and_non_account_actors_do_not_make_pairs(self):
        for actor in ("system", "", "unknown", "<user:1x>"):
            result = rules.match_sign_ins([warning(1, 0, actor), login(2, 1, actor)])
            self.assertFalse(result.matches)
            self.assertFalse(result.sign_ins)
        unrelated = rules.AuthEvent(3, BASE, FIRST, "log_out")
        self.assertFalse(rules.match_sign_ins([unrelated, login(4, 1)]).matches)

    def test_nonpositive_and_fractional_windows_fail(self):
        for minutes in (0, -1, 0.5, True):
            with self.subTest(minutes=minutes), self.assertRaises(ValueError):
                rules.match_sign_ins([], minutes)


class ReportTests(unittest.TestCase):
    def test_bad_checksum_leaves_both_existing_outputs_untouched(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "data/raw/events.csv"
            database = root / "private/iam.sqlite3"
            markdown = root / "docs/iam-rules.md"
            for item in (source, database, markdown):
                item.parent.mkdir(parents=True)
            source.write_bytes(b"invalid release")
            database.write_bytes(b"previous database")
            markdown.write_bytes(b"previous report")
            with patch.object(report, "ROOT", root), redirect_stderr(io.StringIO()) as error:
                with self.assertRaises(SystemExit) as result:
                    report.main([])
            self.assertEqual(result.exception.code, 2)
            self.assertIn("checksum mismatch", error.getvalue())
            self.assertEqual(database.read_bytes(), b"previous database")
            self.assertEqual(markdown.read_bytes(), b"previous report")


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

    def test_split_uses_elapsed_time_of_all_actions_and_includes_last_second(self):
        # The first event is unrelated. A row-count or login-only split would differ.
        self.db.execute("INSERT INTO iam_events (event_id, timestamp, actor, action) VALUES (0, ?, ?, ?)",
                        (BASE.isoformat(), "system", "notify_password_expiring"))
        self.insert_auth(
            warning(1, 700), login(2, 799), login(3, 800),
            warning(4, 710, SECOND), login(5, 800, SECOND),
            warning(6, 900), login(7, 1000),
        )
        early, late = rules.split_periods(self.db)
        self.assertEqual(early.stop, BASE + timedelta(seconds=800))
        self.assertEqual(early.stop, late.start)
        first, _ = report.checked_windows(self.db, early)
        last, _ = report.checked_windows(self.db, late)
        self.assertEqual([s.event_id for s in first.sign_ins], [2])
        self.assertEqual({s.event_id for s in last.sign_ins}, {3, 5, 7})
        self.assertEqual({m.sign_in.event_id for m in last.matches}, {5, 7})

    def test_fractional_cutoff_is_not_rounded_down(self):
        self.insert_auth(login(1, 0), login(2, 8), warning(3, 8, SECOND),
                         login(4, 9, SECOND), login(5, 11))
        early, late = rules.split_periods(self.db)
        self.assertEqual(early.stop, BASE + timedelta(seconds=8, microseconds=800000))
        first, _ = report.checked_windows(self.db, early)
        last, _ = report.checked_windows(self.db, late)
        self.assertEqual({s.event_id for s in first.sign_ins}, {1, 2})
        self.assertEqual({s.event_id for s in last.sign_ins}, {4, 5})
        self.assertEqual([m.sign_in.event_id for m in last.matches], [4])

    def test_empty_or_zero_length_log_has_no_split(self):
        with self.assertRaisesRegex(ValueError, "distinct timestamps"):
            rules.split_periods(self.db)
        self.insert_auth(warning(1, 0), login(2, 0))
        with self.assertRaisesRegex(ValueError, "distinct timestamps"):
            rules.split_periods(self.db)
        with self.assertRaisesRegex(ValueError, "precede"):
            rules.review_period(self.db, rules.Period(BASE, BASE), 15)

    def test_report_uses_only_late_successes_and_distinct_accounts(self):
        self.insert_auth(
            warning(1, 0), login(2, 30), warning(3, 7900), login(4, 8000),
            warning(5, 8100), login(6, 9001), login(7, 9999, SECOND), login(8, 10000),
        )
        report.install_views(self.db)
        text = report.render_report(self.db)
        self.assertIn("| Within 15 minutes | 1 | 1 | 250.00 | 0 |", text)
        self.assertIn("| Within 30 minutes | 2 | 1 | 500.00 | 0 |", text)
        self.assertIn("| Over 15 through 30 minutes | 1 | 1 | 250.00 | 0 |", text)
        self.assertNotIn("<user:", text)
        self.assertIn("| n/a |", report.count_row("No successes", [], 0))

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

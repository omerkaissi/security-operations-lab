from datetime import datetime, timedelta
from itertools import product
import sqlite3
import unittest

from scripts import report_priority_rules as report
from secops_lab import iam_priority as priority
from secops_lab import iam_queue, iam_rules


NOW = datetime(2024, 3, 1, 12)
DAY = 86_400
ACCOUNT = "<user:1>"
OTHER = "<user:2>"
RESET = "complete_password_reset"
MISMATCH = "flag_session_mismatch"


def score(event_id=1, when=NOW, *, warnings=0, reset=False, mismatch=False,
          client=True, address=True, history=1):
    known = {
        "warnings_30m": warnings,
        "reset_ids_24h": [10] if reset else [],
        "mismatch_ids_24h": [11] if mismatch else [],
        "sign_ins_30d": history,
        "previous_sign_in": {"same_client": client, "same_address": address} if history else None,
    }
    return priority.SignIn.from_known(event_id, when, known)


class RuleTests(unittest.TestCase):
    def test_both_rules_and_warning_threshold(self):
        for facts, current, second in [
            ({}, "Low", "Low"),
            ({"history": 0}, "Medium", "Low"),
            ({"client": None}, "Medium", "Low"),
            ({"warnings": 1}, "Medium", "Medium"),
            ({"warnings": 2}, "Medium", "Medium"),
            ({"warnings": 1, "history": 0}, "Medium", "Medium"),
            ({"warnings": 2, "history": 0}, "Medium", "High"),
            ({"warnings": 3, "client": None}, "Medium", "Medium"),
            ({"mismatch": True}, "High", "High"),
            ({"mismatch": True, "history": 0}, "High", "High"),
        ]:
            with self.subTest(facts=facts):
                case = score(**facts)
                self.assertEqual((case.current, case.second), (current, second))

        for risk in ({"reset": True}, {"client": False}, {"address": False}):
            for n, expected in enumerate([("Medium", "Medium"), ("High", "Medium"),
                                          ("High", "High"), ("High", "High")]):
                with self.subTest(warnings=n, risk=risk):
                    case = score(warnings=n, **risk)
                    self.assertEqual((case.current, case.second), expected)

    def test_reasons_explain_only_changed_levels(self):
        reasons = {}
        for n, reset, mismatch, changed, recent in product(range(4), *([[False, True]] * 4)):
            case = score(warnings=n, reset=reset, mismatch=mismatch,
                         client=not changed, history=int(recent))
            reason = case.change_reason()
            self.assertEqual(reason is None, case.current == case.second)
            if reason:
                pair = (case.current, case.second)
                self.assertEqual(reasons.setdefault(reason, pair), pair)
        self.assertEqual(set(reasons.values()), {
            ("Medium", "Low"), ("High", "Medium"), ("Medium", "High"),
        })

    def test_rank_by_level_then_all_five_signals_then_time_and_id(self):
        cases = [
            score(9, mismatch=True),
            score(8, warnings=4, history=0),
            score(7, warnings=3, reset=True, client=False),
            score(6, warnings=3, reset=True, history=0),
            score(5, warnings=3, reset=True),
            score(4, warnings=3, address=False),
            score(3, warnings=3, history=0),
            score(2, warnings=20),
            score(1, warnings=1),
            score(13, NOW - timedelta(hours=1)),
            score(11), score(12),
        ]
        self.assertEqual(priority.ranked(reversed(cases), "second"), cases)
        current = priority.ranked(reversed(cases), "current")
        self.assertEqual([s.event_id for s in current], [9, 7, 6, 5, 4, 2, 8, 3, 1, 13, 11, 12])
        self.assertEqual([iam_queue.ORDER[s.current] for s in current],
                         sorted(iam_queue.ORDER[s.current] for s in cases))

    def test_fifteen_daily_slots_cannot_be_borrowed_from_other_dates(self):
        period = iam_rules.Period(NOW, NOW + timedelta(days=3, hours=12))
        cases = [score(i, NOW + timedelta(days=d), mismatch=True)
                 for d, n in enumerate([16, 15, 0, 14]) for i in range(100*d, 100*d+n)]
        cases += [score(400, warnings=1), score(401, warnings=1, reset=True)]
        days = list(priority.daily_workload(cases, period))
        self.assertEqual(len(days), 4)  # First date is partial, final midnight is exclusive.
        self.assertEqual([counts["current"]["overflow"] for _, counts in days], [2, 0, 0, 0])
        self.assertEqual([counts["second"]["overflow"] for _, counts in days], [1, 0, 0, 0])
        self.assertEqual(days[0][1]["second"]["Medium"], 2)
        self.assertEqual(days[2][1]["second"]["High"], 0)
        with self.assertRaises(ValueError):
            list(priority.daily_workload([score(500, period.stop)], period))


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("""
            CREATE TABLE iam_events (
                event_id INTEGER PRIMARY KEY, timestamp TEXT, actor TEXT, action TEXT,
                action_target TEXT, os_family TEXT, browser_family TEXT, geo_ip TEXT
            )
        """)
        self.period = iam_rules.Period(NOW, NOW + timedelta(seconds=10))

    def add(self, event_id, offset, action=iam_rules.SIGN_IN, *, actor=ACCOUNT, target="",
            os="test", browser="test", ip="net"):
        stamp = (NOW + timedelta(seconds=offset)).isoformat()
        self.db.execute("INSERT INTO iam_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (event_id, stamp, actor, action, target, os, browser, ip))

    def scores(self):
        return {s.event_id: s for s in report.score_period(self.db, self.period)}

    def test_exact_lookbacks_one_second_outside_and_carry_in(self):
        self.add(100, 0)
        for signal, action, seconds in [
            ("warnings", iam_rules.WARNING, 1800), ("mismatch", MISMATCH, DAY),
            ("reset", RESET, DAY), ("no_recent", iam_rules.SIGN_IN, 30 * DAY),
        ]:
            for ago in (seconds + 1, seconds, seconds - 1, 1, 0, -1):
                with self.subTest(signal=signal, ago=ago):
                    self.db.execute("DELETE FROM iam_events WHERE event_id = 1")
                    self.add(1, -ago, action, target=ACCOUNT if action == RESET else "")
                    case = self.scores()[100]
                    inside = 0 < ago <= seconds
                    self.assertEqual(getattr(case, signal), not inside if signal == "no_recent" else inside)

    def test_actor_and_target_are_distinct_and_only_completed_resets_count(self):
        self.add(1, -10, RESET, actor=OTHER, target=ACCOUNT)
        self.add(2, -9, RESET, actor=OTHER, target="unknown")
        self.add(3, -8, "request_password_reset", actor=OTHER, target=OTHER)
        self.add(4, -7, MISMATCH, actor=OTHER)
        self.add(5, -6, iam_rules.WARNING)
        self.add(6, 0)
        self.add(7, 0, actor=OTHER)
        self.add(8, 0, actor="system")
        self.add(9, 10)
        results = self.scores()
        self.assertEqual(set(results), {6, 7})
        self.assertEqual(results[6], score(6, warnings=1, reset=True, history=0))
        self.assertEqual(results[7], score(7, mismatch=True, history=0))

    def test_latest_sign_in_only_and_unknown_is_not_a_change(self):
        self.add(1, -10, ip="old")
        self.add(2, -9)
        self.add(3, -5, iam_rules.WARNING)
        self.add(4, -3, iam_rules.WARNING)
        self.add(5, 0)
        for field in ("os_family", "browser_family", "geo_ip"):
            with self.subTest(field=field):
                self.assertEqual(self.scores()[5].second, "Medium")
                self.db.execute(f"UPDATE iam_events SET {field} = 'new' WHERE event_id = 5")
                self.assertEqual(self.scores()[5].second, "High")
                self.db.execute(f"UPDATE iam_events SET {field} = '' WHERE event_id = 5")
                self.assertEqual(self.scores()[5].second, "Medium")
                self.db.execute(f"UPDATE iam_events SET {field} = ? WHERE event_id = 5",
                                ("net" if field == "geo_ip" else "test",))

    def test_tied_previous_sign_ins_are_recent_but_not_comparable(self):
        self.add(1, -2, browser="old")
        self.add(2, -2, ip="old")
        self.add(3, 0)
        case = self.scores()[3]
        self.assertFalse(case.changed or case.no_recent)
        self.assertEqual((case.current, case.second), ("Medium", "Low"))

    def test_same_second_and_later_events_cannot_change_scores(self):
        self.add(10, 0)
        original = self.scores()[10]
        self.add(1, 0, MISMATCH)
        self.add(2, 0, RESET, target=ACCOUNT)
        self.add(3, 0, iam_rules.WARNING)
        self.add(4, 0, ip="different")
        self.add(5, 1, iam_rules.WARNING)
        self.add(6, 2, ip="different")
        revised = self.scores()
        self.assertEqual(revised[10], original)
        self.assertEqual(revised[4], score(4, history=0))
        self.assertEqual(revised[6].warnings, 2)
        self.assertTrue(revised[6].reset and revised[6].mismatch)
        self.assertFalse(revised[6].no_recent or revised[6].changed)

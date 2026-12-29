import csv
from datetime import datetime, timedelta
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import report_priority_rules as report
from secops_lab import iam_priority, iam_rules


START = datetime(2024, 3, 1, 12)
PERIOD = iam_rules.Period(START, START + timedelta(days=2))


class PriorityReportTests(unittest.TestCase):
    def setUp(self):
        self.scores = [
            iam_priority.SignIn(100 + i, START, "Medium", False, 2 if i < 4 else 0,
                                False, False, True)
            for i in range(1, 16)
        ]
        self.table = "\n".join(
            f"| {name} | [{s.event_id}](source) | unused |"
            for s, name in zip(self.scores, ["[R01](r01.md)", "[R02](r02.md)"]
                               + [f"R{i:02}" for i in range(3, 16)])
        )

    def test_join_uses_only_ids_and_requires_every_review_once(self):
        cases = report.reviewed_cases(reversed(self.scores), self.table)
        self.assertEqual(cases["Medium", "High"], ["R01", "R02", "R03"])
        self.assertEqual(cases["Medium", "Low"], [f"R{i:02}" for i in range(4, 16)])
        changed_text = self.table.replace("unused", "changed decision | different follow-up")
        self.assertEqual(cases, report.reviewed_cases(self.scores, changed_text))
        for bad in ("", self.table.replace("R02", "R03"), self.table.replace("101", "102"),
                    self.table.replace("101", "999")):
            with self.assertRaises(ValueError):
                report.reviewed_cases(self.scores, bad)

    def test_same_count_but_wrong_event_id_fails(self):
        events = [iam_rules.AuthEvent(i, START, "<user:1>", iam_rules.SIGN_IN)
                  for i in range(100, 115)]
        review = iam_rules.SignInReview(events, (), frozenset())
        with patch.object(iam_rules, "review_period", return_value=review), \
                patch.object(report, "score_period", return_value=self.scores):
            with self.assertRaisesRegex(ValueError, "Sign-in IDs"):
                report.checked_sign_ins(None, PERIOD)

    def test_daily_totals_include_quiet_dates_and_reconcile_with_page(self):
        days = list(iam_priority.daily_workload(self.scores, PERIOD))
        header, first, quiet, last = csv.reader(io.StringIO(report.daily_csv(days)))
        self.assertEqual(len(header), 9)
        self.assertEqual(first, ["2024-03-01", "0", "15", "0", "0", "3", "0", "12", "0"])
        self.assertEqual(quiet, ["2024-03-02"] + ["0"] * 8)
        self.assertEqual(last, ["2024-03-03"] + ["0"] * 8)
        cases = report.reviewed_cases(self.scores, self.table)
        page = report.render_report(self.scores, days, cases)
        self.assertIn("15 changed priority", page)
        self.assertIn("3 (1.00) | 0 (0.00) | 12 (4.00)", page)
        self.assertLess(page.index("Medium → Low"), page.index("Medium → High"))
        self.assertIn("| Medium | High | R01, R02, R03 |", page)
        self.assertNotIn("unused", page)

    def test_bad_checksum_stops_before_creating_outputs(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(report, "ROOT", Path(tmp)):
            source = Path(tmp) / "wrong.csv"
            source.write_text("invalid", encoding="utf-8")
            with patch("sys.stderr", new_callable=io.StringIO) as err, self.assertRaises(SystemExit):
                report.main([str(source)])
            self.assertIn("checksum mismatch", err.getvalue())
            self.assertEqual(list(Path(tmp).iterdir()), [source])

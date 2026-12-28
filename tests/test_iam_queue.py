from contextlib import redirect_stderr, redirect_stdout
import csv
import io
from pathlib import Path
import tempfile
import unittest

from secops_lab import demo, iam_queue


class PracticeQueueTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.csv = Path(folder.name) / "runs/queue.csv"
        self.history = {
            "warnings_30m": 0, "reset_ids_24h": [], "mismatch_ids_24h": [],
            "sign_ins_30d": 2, "previous_sign_in": {"same_client": True, "same_address": True},
        }

    def test_priority_uses_history_and_preserves_unknowns(self):
        def priority(**facts):
            return iam_queue.assessment(self.history | facts)[1]

        self.assertEqual(priority(), "Low")
        self.assertEqual(priority(previous_sign_in=None), "Medium")
        self.assertEqual(priority(previous_sign_in={"same_client": None, "same_address": True}),
                         "Medium")
        self.assertEqual(priority(warnings_30m=2), "Medium")
        self.assertEqual(priority(reset_ids_24h=[9]), "Medium")
        self.assertEqual(priority(warnings_30m=1, reset_ids_24h=[9]), "High")
        self.assertEqual(priority(mismatch_ids_24h=[8]), "High")
        for field in ("same_client", "same_address"):
            changed = self.history["previous_sign_in"] | {field: False}
            self.assertEqual(priority(previous_sign_in=changed), "Medium")
            self.assertEqual(priority(warnings_30m=1, previous_sign_in=changed), "High")

    def test_later_activity_cannot_change_observations_or_order(self):
        cases = [
            {"case": "P04", "known": self.history},
            {"case": "P03", "known": self.history | {"warnings_30m": 1}},
            {"case": "P02", "known": self.history | {"mismatch_ids_24h": [1]}},
            {"case": "P01", "known": self.history},
        ]
        result = iam_queue.rows(cases)
        self.assertEqual([row[0] for row in result], ["P02", "P03", "P01", "P04"])
        cases[0]["later"] = [{"activity": "Account locked", "first_source_event_id": 789}]
        self.assertEqual(iam_queue.rows(reversed(cases)), result)

    def test_screen_and_csv_share_the_same_four_columns_and_order(self):
        output = io.StringIO()
        with redirect_stdout(output):
            demo.main(["--queue"])
        lines = output.getvalue().splitlines()
        self.assertTrue(all(len(line) <= 80 for line in lines))
        rows = [[cell.strip() for cell in line.split("|")] for line in lines]
        rows[0] = [name.lower() for name in rows[0]]
        self.assertEqual(rows[0], ["case", "observation", "priority", "next check"])
        self.assertEqual(len(rows), 7)
        self.assertEqual({row[0] for row in rows[1:]}, {f"P{i:02}" for i in range(1, 7)})
        self.assertTrue(all(len(row) == 4 and all(row) for row in rows))
        with redirect_stdout(io.StringIO()):
            demo.main(["--queue-csv", str(self.csv)])
            demo.main(["--queue-csv", str(self.csv)])
        with self.csv.open(encoding="utf-8", newline="") as stream:
            self.assertEqual(list(csv.reader(stream)), rows)

    def test_queue_is_separate_from_private_review_and_single_case_mode(self):
        for mode in (["--review"], ["--case", "P01"]):
            for flag in (["--queue"], ["--queue-csv", str(self.csv)]):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                    demo.main(mode + flag)
                self.assertEqual(caught.exception.code, 2)
                self.assertFalse(self.csv.exists())

    def test_export_leaves_existing_files_alone(self):
        self.csv.parent.mkdir()
        self.csv.write_bytes(b"existing content")
        with self.assertRaisesRegex(ValueError, "already exists"):
            iam_queue.export_csv([], self.csv)
        self.assertEqual(self.csv.read_bytes(), b"existing content")
        with self.assertRaisesRegex(ValueError, ".csv"):
            iam_queue.export_csv([], self.csv.with_suffix(".json"))

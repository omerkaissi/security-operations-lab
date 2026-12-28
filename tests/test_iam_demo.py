from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from secops_lab import demo


class DemoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(demo, "ROOT", self.root))
        self.note = self.root / "private/iam-decisions/R01.json"
        self.case = {
            "case": "R01", "source_event_id": 101,
            "known": {
                "sign_ins_30d": 0, "previous_sign_in": None,
                "warnings_30m": 1, "reset_ids_24h": [31], "mismatch_ids_24h": [42],
                "latest_warning": {"source_event_id": 93, "seconds_ago": 777,
                                   "same_client": False, "same_address": None},
            },
            "later": [{"activity": "Account locked", "count": 1, "first_after_seconds": 7200,
                       "first_source_event_id": 4567}],
        }
        self.review = self.root / "private/iam-review.json"
        for file, name in ((self.review, "R01"), (self.root / "data/iam-sample.json", "P01")):
            file.parent.mkdir()
            file.write_text(json.dumps({"cases": [dict(self.case, case=name)]}), encoding="utf-8")

    def run_demo(self, args, answers, error=False):
        output = io.StringIO()
        responses = iter(answers)

        def respond(prompt):
            output.write(prompt)
            answer = next(responses, EOFError())
            if isinstance(answer, BaseException):
                raise answer
            return answer

        with patch("builtins.input", respond), redirect_stdout(output), redirect_stderr(output):
            if error:
                with self.assertRaises(SystemExit) as caught:
                    demo.main(args)
                self.assertEqual(caught.exception.code, 2)
            else:
                demo.main(args)
        return output.getvalue()

    def assert_hidden(self, text):
        for hint in ("Next 7 days", "Account locked", "#4567", "after 2h"):
            self.assertNotIn(hint, text)

    def test_choose_case_and_require_a_valid_decision(self):
        output = self.run_demo([], ["P22", "1", " ", "4", "verify", "q"])
        before, after = output.split("You chose verify.")
        self.assert_hidden(before)
        for fact in ("#101", "#93", "12m 57s earlier", "#31", "#42", "address unavailable"):
            self.assertIn(fact, before)
        self.assertIn("Choose a listed case", before)
        self.assertIn("Choose 1, 2 or 3", before)
        self.assertIn("Account locked (x1)  |  First after 2h  |  Event #4567", after)
        self.assertFalse(self.note.parent.exists())

    def test_cancel_or_incomplete_input_never_reveals_later_events(self):
        for args, answers in ((["--case", "P01"], ["invalid"]),
                              (["--case", "P01"], [KeyboardInterrupt()]),
                              (["--review"], ["r01", "q"]),
                              (["--review"], ["01", "test decision", " ", "quit"]),
                              (["--review"], ["R01", "test decision"])):
            with self.subTest(args=args, answers=answers):
                self.assert_hidden(self.run_demo(args, answers))
                self.assertFalse(self.note.exists())

    def test_blind_review_keeps_original_words_and_can_resume(self):
        words = ["  test decision  ", "test reason, including ‘quotes’ and ü  "]
        output = self.run_demo(["--review", "--case", "r01"], words)
        before, after = output.split("Saved your review")
        self.assert_hidden(before)
        self.assertIn("What would you do?", before)
        self.assertIn("Why?", before)
        self.assertNotRegex(before.lower(), "12m 57s|15 minutes|comparison|priority|escalate")
        self.assertIn("#4567", after)
        original = self.note.read_bytes()
        self.assertEqual(json.loads(original), {
            "case": "R01", "source_event_id": 101, "decision": words[0], "reasoning": words[1],
        })
        reopened = self.run_demo(["--review"], ["R01", "q"])
        self.assertIn("R01*", reopened)
        self.assertIn(words[1], reopened)
        self.assertNotIn("What would you do?", reopened)
        self.assertIn("#4567", reopened)
        self.assertEqual(self.note.read_bytes(), original)

    def test_stale_incomplete_or_damaged_notes_are_never_overwritten(self):
        self.note.parent.mkdir()
        for old in ('{"case":"R01","source_event_id":100,"decision":"x","reasoning":"y"}',
                    '{"case":"R01","source_event_id":101,"decision":"x"}', '{'):
            self.note.write_text(old, encoding="utf-8")
            self.assert_hidden(self.run_demo(["--review", "--case", "1"], [], error=True))
            self.assertEqual(self.note.read_text(encoding="utf-8"), old)

    def test_unwritable_review_stops_before_follow_up(self):
        self.note.parent.touch()
        output = self.run_demo(["--review", "--case", "1"], ["x", "y"], error=True)
        self.assert_hidden(output)
        self.assertNotIn("Saved your review", output)

    def test_reject_unexpected_id_and_explain_missing_private_sample(self):
        self.case["case"] = "../R01"
        self.review.write_text(json.dumps({"cases": [self.case]}), encoding="utf-8")
        self.assertIn("Invalid", self.run_demo(["--review"], [], error=True))
        self.review.unlink()
        self.assertIn("build_iam_sample.py", self.run_demo(["--review"], [], error=True))
        self.assertIn("Choose one of P01", self.run_demo(["--case", "R01"], [], error=True))

    def test_real_module_works_with_published_cases_only(self):
        result = subprocess.run([sys.executable, "-m", "secops_lab.demo"],
                                cwd=Path(__file__).resolve().parents[1],
                                input="P04\n2\nP01\nclose\nq\n", text=True,
                                capture_output=True, check=True)
        self.assertEqual(result.stderr, "")
        self.assertIn("6 practice cases", result.stdout)
        self.assertEqual(result.stdout.count("Next 7 days"), 2)
        self.assertIn("First after", result.stdout)
        self.assertIn("No further activity", result.stdout)
        self.assertIn("no incident labels", result.stdout)

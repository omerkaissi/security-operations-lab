from collections import Counter
from datetime import datetime, timedelta
import json
from pathlib import Path
import sqlite3
import unittest

from scripts import build_iam_sample as builder
from secops_lab.iam_rules import AuthEvent, SIGN_IN, WARNING


BASE = datetime(2023, 1, 1)
DAY = 86_400


class SampleTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("""
            CREATE TABLE iam_events (
                event_id INTEGER PRIMARY KEY, timestamp TEXT, actor TEXT, action TEXT,
                action_target TEXT, os_family TEXT, browser_family TEXT, geo_ip TEXT
            )
        """)

    def add(self, event_id, seconds, actor, action, target="", browser="Example", address="addr"):
        stamp = BASE + timedelta(seconds=seconds)
        self.db.execute("INSERT INTO iam_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (event_id, stamp.isoformat(), actor, action, target, "Test", browser, address))
        return AuthEvent(event_id, stamp, actor, action)

    def test_balanced_disjoint_repeatable_and_unlabelled(self):
        self.add(1, 0, "system", "notify_password_expiring")
        self.add(2, 100 * DAY, "system", "notify_password_expiring")
        anchors = {}
        for i in range(21):
            actor = f"<user:{i}>"
            if i < 14:
                self.add(100 + i, 85 * DAY - (900 if i < 7 else 901), actor, WARNING)
            self.add(200 + i, 85 * DAY, actor, SIGN_IN)
            anchors[200 + i] = i
        # Neither a tie nor a sign-in without seven days of coverage is eligible.
        self.add(300, 85 * DAY, "<user:51>", SIGN_IN)
        self.add(301, 85 * DAY, "<user:51>", SIGN_IN)
        self.add(302, 93 * DAY + 1, "<user:52>", SIGN_IN)
        first = builder.build_samples(self.db)
        self.assertEqual(first, builder.build_samples(self.db))
        used = set()
        for packet, expected in zip(first, (2, 5)):
            groups = []
            for case in packet["cases"]:
                self.assertEqual(set(case), {"case", "source_event_id", "known", "later"})
                actor = anchors[case["source_event_id"]]
                self.assertNotIn(actor, used)
                used.add(actor)
                groups.append(actor // 7)
            self.assertEqual(Counter(groups), {0: expected, 1: expected, 2: expected})
            self.assertNotEqual(groups, sorted(groups))

    def test_history_boundaries_target_resolution_and_no_lookahead(self):
        actor, other = "<user:1>", "<user:2>"
        self.add(1, -30 * DAY, actor, SIGN_IN, browser="")
        self.add(2, -30 * DAY - 1, actor, SIGN_IN)
        self.add(3, -1800, actor, WARNING, address="different")
        self.add(4, -1801, actor, WARNING)
        self.add(5, -DAY, other, "complete_password_reset", actor)
        self.add(6, -1, actor, "complete_password_reset", "unknown")
        anchor = self.add(7, 0, actor, SIGN_IN)
        self.add(8, 0, actor, "flag_session_mismatch")

        def summarize():
            history = builder.account_history(self.db, [actor])
            return builder.summarize(anchor, history[actor])

        earlier = summarize()
        self.assertFalse(earlier["later"])
        known = earlier["known"]
        self.assertEqual(known["sign_ins_30d"], 1)
        self.assertIsNone(known["previous_sign_in"]["same_client"])
        self.assertEqual(known["warnings_30m"], 1)
        self.assertFalse(known["latest_warning"]["same_address"])
        self.assertEqual(known["reset_ids_24h"], [5])
        self.assertEqual(known["mismatch_ids_24h"], [])
        self.add(9, 1, actor, "close_session", other)
        self.add(10, 2, actor, SIGN_IN)
        self.add(11, 7 * DAY, actor, SIGN_IN)
        self.add(12, 7 * DAY + 1, actor, SIGN_IN)
        self.add(13, 3, other, "lock_user", actor)
        after = summarize()
        self.assertEqual(after["known"], known)
        self.assertEqual([(e["first_source_event_id"], e["count"]) for e in after["later"]],
                         [(10, 2), (13, 1)])

    def test_published_sample_is_attributed_and_contains_only_derived_facts(self):
        raw = (Path(__file__).resolve().parents[1] / "data/iam-sample.json").read_text(encoding="utf-8")
        packet = json.loads(raw)
        self.assertEqual(packet["seed"], builder.SEED)
        self.assertEqual(packet["source"], builder.SOURCE)
        self.assertIn("22871318", packet["source"]["url"])
        self.assertEqual(packet["source"]["license"], "CC BY 4.0")
        self.assertNotRegex(raw, r'<\w+:\d+>|\d{4}-\d\d-\d\dT|"(actor|session|geo_ip|action|group|label)"')
        self.assertEqual([item["case"] for item in packet["cases"]], [f"P{i:02}" for i in range(1, 7)])
        self.assertEqual(len({item["source_event_id"] for item in packet["cases"]}), 6)
        for case in packet["cases"]:
            self.assertTrue(all(0 < row["first_after_seconds"] <= 7 * DAY for row in case["later"]))

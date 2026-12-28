import copy
from datetime import datetime
import json
from pathlib import Path
import re
import unittest

from secops_lab.core import detect, load_events, load_policy
from secops_lab.evaluate import evaluate
from secops_lab.rules import export_alerts, role_alerts
from test_checkpoint02 import event, ingest

ROOT = Path(__file__).resolve().parents[1]
SIMULATION = ROOT / "docs/simulation"


class ProfileTests(unittest.TestCase):
    def test_four_failures_change_only_versioned_signin_profile(self):
        events, counts=ingest([event(f'f{i}', i) for i in range(4)]+[event('s', 5, 'success')])
        self.assertEqual(counts['rejected_lines'], 0)
        base=load_policy(ROOT/'config/policy.json')
        revised=load_policy(ROOT/'config/policy_signin_v11.json')
        self.assertEqual(detect(events,base['sign_in']), [])
        alert=detect(events,revised['sign_in'])[0]
        self.assertEqual(alert['rule_version'],'1.1')
        self.assertEqual(alert['evidence_event_ids'],['f0','f1','f2','f3','s'])
        self.assertEqual(revised['role_change'],base['role_change'])
        self.assertEqual(revised['export'],base['export'])
        self.assertEqual(revised['sign_in']['failure_window_seconds'],base['sign_in']['failure_window_seconds'])
        self.assertEqual(revised['sign_in']['success_delay_seconds'],base['sign_in']['success_delay_seconds'])

    def test_development_authored_conformance(self):
        events, counts=load_events(ROOT/'data/events/strengthening_development_v1.jsonl')
        self.assertFalse(counts['errors'])
        for profile, policy_path in (('baseline','config/policy.json'),('revised','config/policy_signin_v11.json')):
            with self.subTest(profile=profile):
                policy=load_policy(ROOT/policy_path)
                alerts=detect(events,policy['sign_in'])+role_alerts(events,policy['role_change'])+export_alerts(events,policy['export'])
                result={'status':'complete','input_event_ids':[e['event_id'] for e in events],'alerts':alerts}
                labels=json.loads((ROOT/f'data/labels/strengthening_development_{profile}_v1.json').read_text())
                report=evaluate(result,labels)['candidate_conformance']
                self.assertEqual(report['missing'],[])
                self.assertEqual(report['extra'],[])


def verify_followup(document, events):
    """Check the four fictional records against the original events and case notes."""
    if document.get("synthetic") is not True or document.get("artifact_version") != "1.0":
        raise ValueError("Invalid follow-up metadata")
    items = document.get("records")
    if not isinstance(items, list):
        raise ValueError("Missing follow-up records")

    expected = {
        "FU029_USER": {
            "actor_id": "actor_029", "event_ids": [f"evt_{i:03}" for i in range(7, 13)],
            "type": "fictional_user_confirmation", "confirmation": "owner_recognizes",
        },
        "FU017_USER": {
            "actor_id": "actor_017", "event_ids": ["evt_006"],
            "type": "fictional_user_confirmation", "confirmation": "owner_denies",
        },
        "FU029_MFA": {
            "actor_id": "actor_029", "event_ids": ["evt_012"],
            "session_id": events["evt_012"]["session_id"],
            "mfa_result": "success", "device_assessment": "known",
        },
        "FU017_CHANGE": {
            "actor_id": "actor_017", "event_ids": ["role_002"],
            "target_user_id": events["role_002"]["target_user_id"],
            "new_role": events["role_002"]["new_role"], "authorization_result": "not_authorized",
        },
    }
    records = {item["evidence_id"]: item for item in items}
    if len(items) != len(records) or records.keys() != expected.keys():
        raise ValueError("Invalid or duplicate follow-up IDs")
    for key, fields in expected.items():
        item = records[key]
        actor = fields["actor_id"]
        if item.get("case_id") != f"investigation:{actor}" or any(
            item.get(field) != value for field, value in fields.items()
        ):
            raise ValueError(f"Invalid assertion in {key}")
        recorded = datetime.fromisoformat(item["recorded_at"].replace("Z", "+00:00"))
        for event_id in item["event_ids"]:
            if event_id not in events or events[event_id]["actor_id"] != actor:
                raise ValueError(f"Invalid event in {key}")
            if recorded < datetime.fromisoformat(events[event_id]["timestamp"].replace("Z", "+00:00")):
                raise ValueError(f"Follow-up precedes event in {key}")
        case = SIMULATION / "investigations" / f"{actor}.md"
        if key not in case.read_text(encoding="utf-8"):
            raise ValueError(f"{key} missing from {case.name}")
    return sorted(records)


class FollowupTests(unittest.TestCase):
    def setUp(self):
        self.followup=json.loads((ROOT/'data/investigations/followup_evidence_v1.json').read_text())
        events,_=load_events(ROOT/'data/events/checkpoint03.jsonl')
        self.events={e['event_id']:e for e in events}

    def test_valid_fictional_followup(self):
        self.assertEqual(len(verify_followup(self.followup,self.events)),4)

    def test_simulation_links_and_recorded_evidence(self):
        report = json.loads((ROOT / "reports/strengthening/investigation_evidence_check.json").read_text())
        baseline = json.loads((ROOT / "reports/checkpoint03_alerts.json").read_text())
        alerts = {alert["alert_id"]: alert for alert in baseline["alerts"]}
        self.assertEqual({ROOT / case["document"] for case in report["cases"]},
                         set((SIMULATION / "investigations").glob("*.md")))
        for case in report["cases"]:
            text = (ROOT / case["document"]).read_text(encoding="utf-8")
            for event_id in case["event_ids"]:
                self.assertIn(event_id, self.events)
                self.assertIn(event_id, text)
            for alert_id in case["alert_ids"]:
                self.assertIn(alert_id, text)
                self.assertIn(alert_id, alerts)
                self.assertTrue(set(alerts[alert_id]["evidence_event_ids"]) <= set(case["event_ids"]))
        for page in SIMULATION.rglob("*.md"):
            for target in re.findall(r"\]\(([^)]+)\)", page.read_text(encoding="utf-8")):
                if "://" not in target:
                    self.assertTrue((page.parent / target.split("#")[0]).exists(), f"{page}: {target}")

    def test_invalid_references_and_assertions_are_rejected(self):
        for evidence_id, field, value in [('FU029_MFA','session_id','wrong'),('FU017_CHANGE','authorization_result','approved'),
                                          ('FU029_USER','event_ids',['missing_event']),('FU017_USER','confirmation','owner_recognizes'),
                                          ('FU017_CHANGE','recorded_at','2026-01-01T00:00:00Z')]:
            with self.subTest(id=evidence_id,field=field):
                changed=copy.deepcopy(self.followup)
                next(x for x in changed['records'] if x['evidence_id']==evidence_id)[field]=value
                with self.assertRaises(ValueError): verify_followup(changed,self.events)


if __name__=='__main__': unittest.main()

"""Compare sign-in review priorities on the reporting period of IAM-UEBA v1."""

from collections import deque
from datetime import datetime, timedelta
from itertools import groupby
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from scripts import build_iam_sample as sample
from secops_lab import iam_priority, iam_rules


def score_period(db, period):
    """Give the sample builder only earlier events and the sign-in itself."""
    if period.start >= period.stop:
        raise ValueError("The start must precede the stop")
    history_limit = timedelta(days=30)
    cursor = db.cursor()
    cursor.row_factory = sqlite3.Row
    # A completed reset affects its target. The other three actions are self-events.
    events = cursor.execute("""
        SELECT event_id, timestamp, action, os_family, browser_family, geo_ip,
               CASE WHEN action = 'complete_password_reset'
                    THEN action_target ELSE actor END AS account
        FROM iam_events
        WHERE timestamp >= ? AND timestamp < ?
          AND action IN (?, ?, 'complete_password_reset', 'flag_session_mismatch')
        ORDER BY account, timestamp, event_id
    """, ((period.start - history_limit).isoformat(), period.stop.isoformat(),
          iam_rules.SIGN_IN, iam_rules.WARNING))

    for account, rows in groupby(events, key=lambda row: row["account"]):
        if not iam_rules.ACCOUNT.fullmatch(account):
            continue
        prior = deque()
        for stamp, group in groupby(rows, key=lambda row: row["timestamp"]):
            now = datetime.fromisoformat(stamp)
            batch = list(group)
            while prior and prior[0][0] < now - history_limit:
                prior.popleft()
            if now >= period.start:
                for row in batch:
                    if row["action"] == iam_rules.SIGN_IN:
                        event = iam_rules.AuthEvent(row["event_id"], now, account, row["action"])
                        known = sample.summarize(event, [*prior, (now, row)])["known"]
                        yield iam_priority.SignIn.from_known(event.event_id, now, known)
            # A source ID cannot establish the order of events in the same second.
            prior.extend((now, row) for row in batch)

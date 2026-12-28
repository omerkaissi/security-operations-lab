"""Build the offline practice sample and a separate local set for blind review."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from contextlib import closing
import csv
from datetime import datetime, timedelta
import json
from pathlib import Path
import random
import sqlite3
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from secops_lab import iam, iam_rules


SEED = 20261228
FOLLOW_UP = timedelta(days=7)
SOURCE = {
    "title": "IAM-UEBA Dataset v1 (2026)",
    "authors": "Vicente Jesús Mayor Gallego, Rafael María Estepa Alonso, "
               "Antonio José Estepa Alonso and Jesús E. Diaz-Verdejo",
    "url": "https://doi.org/10.5281/zenodo.22871318",
    "license": "CC BY 4.0",
    "license_url": "https://creativecommons.org/licenses/by/4.0/",
    "changes": "Selected sign-ins, calculated relative times and comparisons, and grouped "
               "activity. IDs refer to the original events. No incident labels are available.",
    "notice": "Do not try to identify people, accounts, addresses or organizations.",
}
ACTIVITY = {
    "log_in": "Successful sign-in",
    "log_out": "Sign-out",
    "close_session": "Session closed",
    "flag_session_mismatch": "Session mismatch flagged",
    "exceed_session_limit": "Session limit reached",
    "exceed_failed_password_limit": "Password limit reached",
    "complete_password_reset": "Password reset completed",
    "lock_user": "Account locked",
}


def select_sign_ins(db):
    """Select on history alone, before inspecting any later activity."""
    _, period = iam_rules.split_periods(db)
    review = iam_rules.review_period(db, period, 30)
    matches = {m.sign_in.event_id: m for m in review.matches}
    warnings = defaultdict(list)
    for actor, stamp in db.execute(
        "SELECT actor, timestamp FROM iam_events WHERE action = ? ORDER BY timestamp",
        (iam_rules.WARNING,),
    ):
        warnings[actor].append(datetime.fromisoformat(stamp))

    pools = ([], [], [])
    for event in review.sign_ins:
        if event.event_id in review.ambiguous_event_ids or event.timestamp + FOLLOW_UP >= period.stop:
            continue
        match = matches.get(event.event_id)
        if match:
            if not match.ambiguous:
                pools[0 if match.delay_seconds <= 900 else 1].append(event)
        else:
            # Even a warning used by a previous login disqualifies a comparison.
            stamps = warnings[event.actor]
            start = event.timestamp - timedelta(minutes=30)
            if bisect_left(stamps, start) == bisect_left(stamps, event.timestamp):
                pools[2].append(event)

    rng = random.Random(SEED)
    used = set()
    for pool in pools:
        pool.sort(key=lambda e: e.event_id)
        rng.shuffle(pool)

    def draw(size):
        chosen = []
        for pool in sorted(pools, key=len):
            count = 0
            for event in pool:
                if event.actor in used:
                    continue
                used.add(event.actor)
                chosen.append(event)
                count += 1
                if count == size:
                    break
        rng.shuffle(chosen)
        return chosen

    review_cases = draw(5)
    practice_cases = draw(2)
    return practice_cases, review_cases


def account_history(db, accounts):
    """Resolve self-events and actions on a target without joining unknown targets."""
    history = defaultdict(list)
    marks = ",".join("?" for _ in accounts)
    cursor = db.cursor()
    cursor.row_factory = sqlite3.Row
    rows = cursor.execute(f"""
        SELECT event_id, timestamp, actor, action, action_target,
               os_family, browser_family, geo_ip
        FROM iam_events
        WHERE actor IN ({marks}) OR action_target IN ({marks})
        ORDER BY timestamp, event_id
    """, (*accounts, *accounts))
    for row in rows:
        action, target = row["action"], row["action_target"]
        if action not in ACTIVITY:
            continue
        if action in ("complete_password_reset", "lock_user") or (action == "close_session" and target):
            account = target
        else:
            account = row["actor"]
        if account in accounts:
            history[account].append((datetime.fromisoformat(row["timestamp"]), row))
    return history


def client_comparison(row, anchor):
    def same(*fields):
        if any(not row[key] or not anchor[key] for key in fields):
            return None
        return all(row[key] == anchor[key] for key in fields)

    return {"same_client": same("os_family", "browser_family"), "same_address": same("geo_ip")}


def comparison(previous, anchor, now):
    if not previous:
        return None
    stamp, row = previous[-1]
    if len(previous) > 1 and previous[-2][0] == stamp:
        return None  # No reliable most recent event within a tied second.
    return {
        "source_event_id": row["event_id"],
        "seconds_ago": int((now - stamp).total_seconds()),
        **client_comparison(row, anchor),
    }


def summarize(event, history):
    """Keep only derived facts, relative timing and evidence references."""
    now = event.timestamp
    anchor = next(row for stamp, row in history if row["event_id"] == event.event_id)
    prior = [(t, row) for t, row in history if now - timedelta(days=30) <= t < now]
    logins = [(t, r) for t, r in prior if r["action"] == iam_rules.SIGN_IN]
    warnings = [(t, r) for t, r in prior if r["action"] == iam_rules.WARNING
                and t >= now - timedelta(minutes=30)]
    recent = [r for t, r in prior if t >= now - timedelta(days=1)]
    known = {
        "sign_ins_30d": len(logins),
        "previous_sign_in": comparison(logins, anchor, now),
        "warnings_30m": len(warnings),
        "latest_warning": comparison(warnings, anchor, now),
        "reset_ids_24h": [r["event_id"] for r in recent if r["action"] == "complete_password_reset"],
        "mismatch_ids_24h": [r["event_id"] for r in recent if r["action"] == "flag_session_mismatch"],
    }
    later = {}
    for stamp, row in history:
        if now < stamp <= now + FOLLOW_UP:
            label = ACTIVITY[row["action"]]
            if label not in later:
                later[label] = {
                    "activity": label, "count": 0,
                    "first_after_seconds": int((stamp - now).total_seconds()),
                    "first_source_event_id": row["event_id"],
                }
                if row["action"] == iam_rules.SIGN_IN:
                    later[label].update(client_comparison(row, anchor))
            later[label]["count"] += 1
    return {"source_event_id": event.event_id, "known": known, "later": list(later.values())}


def build_samples(db):
    practice, review = select_sign_ins(db)
    accounts = {event.actor for event in practice + review}
    if not practice or not review:
        raise ValueError("Too few eligible accounts for separate practice and review cases")
    history = account_history(db, sorted(accounts))

    def packet(events, prefix):
        cases = [
            {"case": f"{prefix}{i:02d}", **summarize(event, history[event.actor])}
            for i, event in enumerate(events, 1)
        ]
        return {"source": SOURCE, "seed": SEED, "cases": cases}

    return packet(practice, "P"), packet(review, "R")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path, nargs="?", default=ROOT / "data/raw/events.csv")
    parser.add_argument("--check", action="store_true", help="Compare both samples without writing")
    args = parser.parse_args(argv)
    sample = ROOT / "data/iam-sample.json"
    reviews = ROOT / "private/iam-review.json"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "sample.sqlite3"
            iam.load_events(args.csv_file, database)
            with closing(sqlite3.connect(database)) as db:
                packets = build_samples(db)
        for path, packet in zip((sample, reviews), packets):
            contents = (json.dumps(packet, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            if args.check:
                if path.read_bytes() != contents:
                    raise ValueError(f"{path.name} differs from the fixed sample")
            else:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
                    draft = Path(tmp) / path.name
                    draft.write_bytes(contents)
                    draft.replace(path)
            print(f"{'Verified' if args.check else 'Wrote'} {len(packet['cases'])} cases in {path.name}")
    except (OSError, ValueError, csv.Error, sqlite3.Error) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

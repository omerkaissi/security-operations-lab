"""Compare sign-in review priorities on the reporting period of IAM-UEBA v1."""

import argparse
from collections import Counter, defaultdict, deque
from contextlib import closing
import csv
from datetime import datetime, timedelta
import io
from itertools import groupby
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from scripts import build_iam_sample as sample
from secops_lab import iam, iam_priority, iam_rules


RULES = ("current", "second")
LEVELS = ("High", "Medium", "Low")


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


def checked_sign_ins(db, period):
    """Check the full population against the existing reporting-period query."""
    expected = {e.event_id for e in iam_rules.review_period(db, period, 30).sign_ins}
    scores = list(score_period(db, period))
    if len(scores) != len(expected) or {s.event_id for s in scores} != expected:
        raise ValueError("Sign-in IDs differ from the reporting population")
    return scores


def reviewed_cases(scores, table):
    """Join published IDs after scoring. No decision or outcome is needed."""
    links = re.findall(r"^\| \[?(R\d\d)(?:\]\([^)]+\))? \| \[(\d+)\]\(", table, re.M)
    if (sorted(name for name, _ in links) != [f"R{i:02}" for i in range(1, 16)]
            or len({int(event_id) for _, event_id in links}) != 15):
        raise ValueError("Expected R01 through R15 with distinct source event IDs")
    by_id = {s.event_id: s for s in scores}
    groups = defaultdict(list)
    for case, event_id in sorted(links):
        if int(event_id) not in by_id:
            raise ValueError(f"{case} is missing from the reporting period")
        sign_in = by_id[int(event_id)]
        groups[sign_in.current, sign_in.second].append(case)
    return groups


def daily_csv(days):
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    fields = (*LEVELS, "overflow")
    writer.writerow(["Date", *(f"{r.title()} {k}" for r in RULES for k in (*LEVELS, "High over limit"))])
    for day, counts in days:
        writer.writerow([day, *(counts[r][key] for r in RULES for key in fields)])
    return output.getvalue()


def render_report(scores, days, cases):
    capacity = iam_priority.DAILY_CAPACITY
    peak_date, busiest = max(days, key=lambda item: item[1]["current"]["High"])
    totals = {}
    rows = []
    for rule in RULES:
        daily = [counts[rule] for _, counts in days]
        sums = sum(daily, Counter())
        totals[rule] = sums
        levels = " | ".join(f"{sums[k]:,} ({sums[k] / len(days):.2f})" for k in LEVELS)
        peak = max(row["High"] for row in daily)
        over = sum(row["overflow"] > 0 for row in daily)
        rows.append(f"| {rule.title()} | {levels} | {peak} | {sums['overflow']:,} | {over} |")

    current, second = totals["current"], totals["second"]
    current_combined = current["High"] + current["Medium"]
    second_combined = second["High"] + second["Medium"]
    reduction = (current_combined - second_combined) / current_combined if current_combined else 0
    quiet_sign_ins = sum(s.current == "Medium" and s.second == "Low" and s.no_recent for s in scores)
    changes = Counter((s.current, s.second, s.change_reason()) for s in scores if s.current != s.second)
    reasons = "\n".join(
        f"| {old} → {new} | {why} | {count:,} |"
        for (old, new, why), count in changes.most_common()
    )
    placements = "\n".join(
        f"| {old} | {new} | {', '.join(cases[old, new])} |"
        for old in LEVELS for new in LEVELS if (old, new) in cases
    )
    summary = "\n".join(rows)
    return f"""# {reduction:.0%} fewer sign-ins at High or Medium priority

With the second rule, High and Medium together fell from **{current_combined / len(days):.1f} to {second_combined / len(days):.1f} sign-ins a day**. The total number of High sign-ins rose from **{current['High']:,} to {second['High']:,}**.

I scored all [{len(scores):,} successful sign-ins in the reporting period](iam-rules.md#time-split) using only what was known at sign-in.

| Rule | High | Medium | Low | Peak High/day | High over limit | Days over limit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
{summary}

Parentheses show daily averages across [all {len(days)} recorded dates](../reports/priority-by-day.csv), including the partial first and last days.

I assumed {capacity} review slots a day, with no carryover. The current rule peaked on {peak_date:%B} {peak_date.day} with **{busiest['current']['High']} High sign-ins**. The second rule marked **{busiest['second']['High']}** High that day.

## How I set priority

I put mismatches first because something changed *during* a logged-in session. It could be as harmless as switching from Wi-Fi to cellular. Password warnings only show trouble getting in.

Both rules make a session mismatch in the past 24 hours High. I counted password-limit warnings over 30 minutes and completed resets over 24 hours for the same account. I compared browser family, OS family and network address with the last sign-in in 30 days. Missing or tied history can't establish a change. I excluded same-second events.

- The [current rule](../secops_lab/iam_queue.py) also gives High to at least one warning with a reset or setup change. Low requires a matching setup and no signals. The rest get Medium.
- The [second rule](../secops_lab/iam_priority.py) also gives High to two or more warnings plus a reset, setup change or no sign-in in 30 days. Any remaining warning, reset or setup change gets Medium. The rest get Low.

Within each level I sorted by mismatch, warning count, reset, setup change and no recent sign-in, highest first. Earlier sign-ins and then lower event IDs broke ties.

## Why {changes.total():,} changed priority

| Change | Reason | Sign-ins |
| --- | --- | ---: |
{reasons}

## My [15 reviewed cases](cases/README.md)

| Current | Second | Cases |
| --- | --- | --- |
{placements}

## Limits

If the last sign-in was more than 30 days ago, neither rule detects a change in browser, OS or network address.

The second rule moved **{quiet_sign_ins:,} sign-ins** from Medium to Low because their only signal was a lack of sign-ins in the previous 30 days. Someone using a stolen password on a quiet account could go unnoticed if they didn't trigger a warning.

I wrote the second rule after seeing the seven-day follow-ups for these 15 cases. I [fixed the rule before running the comparison](https://github.com/omerkaissi/security-operations-lab/commit/3c36b89d803b19669c1c131c5fce345a63387e95). The [log](data-report.md#source) has no incident labels. I can measure workload, but I can't tell which rule is more accurate.

---

With [IAM-UEBA v1](https://zenodo.org/records/22871318) in `data/raw/`, run `python3 scripts/report_priority_rules.py --check` to verify this page and the daily counts.
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=ROOT / "data/raw/events.csv")
    parser.add_argument("--check", action="store_true", help="Verify both reports without writing them")
    args = parser.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "iam.sqlite3"
            iam.load_events(args.csv_file, database)
            with closing(sqlite3.connect(database)) as db:
                _, period = iam_rules.split_periods(db)
                scores = checked_sign_ins(db, period)
        if len(scores) != 21_496:
            raise ValueError("Expected 21,496 successful sign-ins for IAM-UEBA v1")
        days = list(iam_priority.daily_workload(scores, period))
        cases = reviewed_cases(scores, (ROOT / "docs/cases/README.md").read_text(encoding="utf-8"))
        reports = {
            ROOT / "docs/priority-rules.md": render_report(scores, days, cases),
            ROOT / "reports/priority-by-day.csv": daily_csv(days),
        }
        for path, content in reports.items():
            if args.check:
                if path.read_bytes() != content.encode("utf-8"):
                    raise ValueError(f"Rebuilt results differ from {path.name}")
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8", newline="")
    except (OSError, ValueError, csv.Error, sqlite3.Error) as error:
        parser.error(str(error))
    print("Verified" if args.check else "Wrote", f"both reports for {len(scores):,} sign-ins over {len(days)} dates.")


if __name__ == "__main__":
    main()

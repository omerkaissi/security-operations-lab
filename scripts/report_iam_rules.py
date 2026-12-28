"""Rebuild the IAM-UEBA review counts from the verified local release."""

import argparse
from contextlib import closing
import csv
from datetime import timedelta
from pathlib import Path
import sqlite3
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SQL_DIR = ROOT / "sql"
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from secops_lab import iam, iam_rules


def reference_pairs(db, period, minutes):
    query = (SQL_DIR / "iam_signins.sql").read_text(encoding="utf-8")
    return db.execute(query, {
        "start": period.start.isoformat(),
        "stop": period.stop.isoformat(),
        "minutes": minutes,
    }).fetchall()


def checked_windows(db, period):
    short = iam_rules.review_period(db, period, 15)
    long = iam_rules.review_period(db, period, 30)
    if short.sign_ins != long.sign_ins or not set(short.matches) <= set(long.matches):
        raise ValueError("The two windows disagree on sign-ins or shared matches")
    for minutes, review in ((15, short), (30, long)):
        pairs = sorted((m.sign_in.event_id, m.warning.event_id) for m in review.matches)
        if pairs != reference_pairs(db, period, minutes):
            raise ValueError(f"Python and SQL disagree on the {minutes}-minute event IDs")
    return short, long


def count_row(label, matches, total):
    accounts = {match.sign_in.actor for match in matches}
    ambiguous = sum(match.ambiguous for match in matches)
    rate = f"{1_000 * len(matches) / total:.2f}" if total else "n/a"
    return f"| {label} | {len(matches):,} | {len(accounts):,} | {rate} | {ambiguous:,} |"


def install_views(db):
    db.executescript((SQL_DIR / "iam_views.sql").read_text(encoding="utf-8"))


def activity_sections(db, period):
    bounds = (period.start.isoformat(), period.stop.isoformat())
    channels = [row[0] for row in db.execute("""
        SELECT DISTINCT event_source FROM iam_events
        WHERE timestamp >= ? AND timestamp < ? ORDER BY event_source
    """, bounds)]
    flags, sessions, accounts = db.execute("""
        SELECT count(*), count(DISTINCT nullif(session, '')), count(DISTINCT actor)
        FROM iam_session_mismatches WHERE timestamp >= ? AND timestamp < ?
    """, bounds).fetchone()
    mismatches = dict(db.execute("""
        SELECT event_source, count(*) FROM iam_session_mismatches
        WHERE timestamp >= ? AND timestamp < ? GROUP BY event_source
    """, bounds))
    grants = {(channel, action): n for channel, action, n in db.execute("""
        SELECT event_source, action, count(*) FROM iam_access_grants
        WHERE timestamp >= ? AND timestamp < ? GROUP BY event_source, action
    """, bounds)}

    flag_rows = []
    grant_rows = []
    for channel in channels:
        flag_rows.append(f"| `{channel}` | {mismatches.get(channel, 0):,} |")
        roles = grants.get((channel, "assign_role"), 0)
        groups = grants.get((channel, "assign_group"), 0)
        apps = grants.get((channel, "assign_app"), 0)
        grant_rows.append(f"| `{channel}` | {roles:,} | {groups:,} | {apps:,} |")

    flag_table = "\n".join(flag_rows)
    grant_table = "\n".join(grant_rows)
    provisioned = sum(n for (channel, _), n in grants.items() if channel == "provisioning_api")
    return f"""## Session mismatches

In the same reporting period, the service recorded {flags:,} mismatch flags across {sessions:,} distinct session IDs and {accounts:,} accounts. A flag means the client's details changed during a session. It doesn't explain why.

| Channel | Mismatch flags |
| --- | ---: |
{flag_table}

## Access grants by channel

The provisioning integration accounted for {provisioned:,} of {sum(grants.values()):,} grants in this period. Each assignment counts once. I excluded removals, so these totals can't show who still has access.

| Channel | Role grants | Group additions | App grants |
| --- | ---: | ---: | ---: |
{grant_table}"""


def render_report(db):
    development, reporting = iam_rules.split_periods(db)
    checked_windows(db, development)
    short, long = checked_windows(db, reporting)
    extra = [match for match in long.matches if match.delay_seconds > 15 * 60]
    total = len(long.sign_ins)
    last = reporting.stop - timedelta(seconds=1)
    cutoff = reporting.start.isoformat(sep=" ", timespec="milliseconds")

    return f"""# Which sign-ins followed a password warning?

Of {total:,} successful sign-ins in the last 20% of the recorded time, {len(short.matches):,} followed a password warning within 15 minutes. Allowing 30 minutes brought the count to {len(long.matches):,}. That's {len(extra):,} additional sign-ins to review.

The [IAM-UEBA log](data-report.md#source) has no incident labels. These counts measure review workload. They can't tell us whether a sign-in was unauthorized.

## How the window changes the count

| Time after warning | Flagged sign-ins | Accounts | Cases per 1,000 successful sign-ins | Ambiguous cases |
| --- | ---: | ---: | ---: | ---: |
{count_row("Within 15 minutes", short.matches, total)}
{count_row("Within 30 minutes", long.matches, total)}
{count_row("Over 15 through 30 minutes", extra, total)}

The 30-minute row includes the 15-minute cases. The last row isolates the additional sign-ins. I counted each account once per row, so an account can appear in both the shorter window and the additional cases. All rates use the same {total:,} successful sign-ins.

## What qualifies

The service records a warning (`exceed_failed_password_limit`) when an account exceeds its limit for failed password attempts. I matched each warning to the next strictly later successful sign-in (`log_in`) by the same account. Several warnings can point to one sign-in. I counted it once and measured from the latest warning. Both time limits include the exact endpoint.

The [initial data report](data-report.md) counted every possible pair in the full log. Here a sign-in uses up the earlier warnings, so a second sign-in needs a new warning.

Events for the same account can share a timestamp. A sign-in in the same second as a warning cannot follow that warning. When matching events tie, I keep the lowest event ID as a consistent reference and mark the case ambiguous. The ID doesn't establish which came first. The totals include ambiguous cases.

## Time split

I used the first 80% of elapsed time to check the rule. The reporting period starts at {cutoff} and ends at {last}. I used the recorded clock because the log gives no time zone. The [initial profile](data-report.md) already covered the full time span.

The sign-in time determines which period gets the case. A warning just before the cutoff can still count if no earlier sign-in has used it.

{activity_sections(db, reporting)}

## Reproduce the counts

Save the [IAM-UEBA v1 files](https://zenodo.org/records/22871318) in `data/raw/`. From the project root with Python 3.12 or later, run the following commands.

```sh
python3 scripts/report_iam_rules.py
python3 -m unittest discover -s tests
```

The [report script](../scripts/report_iam_rules.py) verifies the CSV and rebuilds the local SQLite table. It compares the [Python rule](../secops_lab/iam_rules.py) with an independent [SQL query](../sql/iam_signins.sql) for both windows in both periods. A difference in any sign-in or warning ID stops the report.

The [SQLite views](../sql/iam_views.sql) `iam_session_mismatches` and `iam_access_grants` retain the full history in `private/iam.sqlite3`. The tables above use the reporting period only. See the [source and license](data-report.md#source) for attribution and the restriction on identifying people behind the tokens.
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=ROOT / "data/raw/events.csv",
                        help="Original CSV (default: data/raw/events.csv)")
    args = parser.parse_args(argv)
    database = ROOT / "private/iam.sqlite3"
    output = ROOT / "docs/iam-rules.md"
    try:
        if args.csv_file.resolve() == output.resolve():
            raise ValueError("The report cannot replace the source file")
        iam.load_events(args.csv_file, database)
        with closing(sqlite3.connect(database)) as db:
            install_views(db)
            report = render_report(db)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            draft = Path(tmp) / output.name
            draft.write_text(report, encoding="utf-8")
            draft.replace(output)
    except (OSError, ValueError, csv.Error, sqlite3.Error) as error:
        parser.error(str(error))
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()

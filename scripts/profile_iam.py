"""Verify IAM-UEBA v1, load it locally and write the aggregate data report."""

import argparse
from contextlib import closing
import csv
from pathlib import Path
import sqlite3
import sys
import tempfile
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from secops_lab import iam


class PairCounts(NamedTuple):
    pairs: int
    warnings: int
    sign_ins: int


def count_pairs(db, minutes):
    """Count all qualifying event pairs and each side's distinct event IDs."""
    row = db.execute(
        """
        SELECT count(*), count(DISTINCT warning.event_id), count(DISTINCT success.event_id)
          FROM iam_events AS warning
          JOIN iam_events AS success ON success.actor = warning.actor
           AND success.action = 'log_in'
           AND success.timestamp > warning.timestamp
           AND success.timestamp <= strftime('%Y-%m-%dT%H:%M:%S', warning.timestamp, ?)
         WHERE warning.action = 'exceed_failed_password_limit'
           AND warning.actor GLOB '<user:[0-9]*>'
        """,
        (f"+{minutes} minutes",),
    ).fetchone()
    return PairCounts(*row)


def count_table(heading, rows):
    lines = [f"| {heading} | Events | With a session ID |", "| --- | ---: | ---: |"]
    for name, count, with_session in sorted(rows, key=lambda row: (-row[1], row[0])):
        lines.append(f"| `{name}` | {count:,} | {with_session:,} |")
    return "\n".join(lines)


def render_report(db):
    total, start, end, sessions, blank, unknown = db.execute(
        """
        SELECT count(*), min(timestamp), max(timestamp), sum(session <> ''),
               sum(action_target = ''), sum(action_target = 'unknown')
          FROM iam_events
        """
    ).fetchone()
    if total == 0:
        raise ValueError("No events to profile")
    actions = db.execute(
        "SELECT action, count(*), sum(session <> '') FROM iam_events GROUP BY action"
    ).fetchall()
    channels = db.execute(
        "SELECT event_source, count(*), sum(session <> '') FROM iam_events GROUP BY event_source"
    ).fetchall()
    counts = {name: count for name, count, _ in actions}
    tagged = {name: number for name, _, number in actions}
    warnings = counts.get("exceed_failed_password_limit", 0)
    match_note = "I matched events by the account identifier in `actor`."
    if warnings and not tagged["exceed_failed_password_limit"]:
        match_note += (
            f" None of the {warnings:,} password warnings has a session ID."
            " Matching by session would miss every pair."
        )
    short = count_pairs(db, 15)
    long = count_pairs(db, 30)

    return f"""# Sign-ins after password warnings in IAM-UEBA v1

I counted {short.pairs:,} pairs of password warnings and later successful sign-ins within 15 minutes. A 30-minute window gave {long.pairs:,} pairs. The extra 15 minutes added {long.pairs - short.pairs:,} pairs and {long.sign_ins - short.sign_ins:,} distinct sign-ins.

The [source log](#source) covers {total:,} anonymized events from {start[:10]} through {end[:10]}. It has no incident labels. The counts show how much activity there is to review. They can't tell us which sign-ins were unauthorized.

## What counts as a pair

The log records a warning (`exceed_failed_password_limit`) when an account exceeds the password attempt limit. It doesn't list individual failed attempts. I paired each warning with every successful sign-in (`log_in`) by that account after the warning, up to and including the time limit. I excluded sign-ins in the same second as the warning.

{match_note}

| Window | Event pairs | Distinct warnings | Distinct sign-ins |
| --- | ---: | ---: | ---: |
| Within 15 minutes | {short.pairs:,} | {short.warnings:,} | {short.sign_ins:,} |
| Within 30 minutes | {long.pairs:,} | {long.warnings:,} | {long.sign_ins:,} |

One warning followed by two sign-ins can form two pairs. The 30-minute row includes the 15-minute pairs. I used the recorded times as given. The file supplies no time zone.

## Sessions and access grants

{sessions:,} of {total:,} events ({sessions / total:.2%}) have a session ID. The service flagged a change in session context {counts.get('flag_session_mismatch', 0):,} times. A flag alone doesn't explain what changed.

I counted {counts.get('assign_role', 0):,} role grants, {counts.get('assign_group', 0):,} group additions and {counts.get('assign_app', 0):,} application grants. These counts exclude removals. They don't show who still has access.

## Events by channel

{count_table("Channel", channels)}

## Events by action

{count_table("Action", actions)}

## Reproduce the counts

Save the original `events.csv` and `README.md` from [Zenodo](https://zenodo.org/records/22871318) in `data/raw/`. From the project root with Python 3.12 or later, run the following command.

```sh
python3 scripts/profile_iam.py
```

The [script](../scripts/profile_iam.py) checks the CSV against the published MD5 checksum `{iam.EVENTS_MD5}`, rebuilds the `iam_events` table in `private/iam.sqlite3` and writes this report. It uses only the Python standard library. Git ignores the downloads and the database.

The [loader](../secops_lab/iam.py) preserves event IDs, timestamps and all three target states. A blank target ({blank:,}) means the action concerned the actor or had no subject. The value `unknown` ({unknown:,}) means a subject existed but couldn't be recovered. The remaining {total - blank - unknown:,} events specify a target account.

## Source

Vicente Jesús Mayor Gallego, Rafael María Estepa Alonso, Antonio José Estepa Alonso and Jesús E. Diaz-Verdejo, [IAM-UEBA Dataset, v1](https://doi.org/10.5281/zenodo.22871318), Zenodo (2026), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). I grouped the events and calculated time differences for this report. Do not try to identify the people, accounts, addresses or organizations behind the tokens.
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=ROOT / "data/raw/events.csv",
                        help="Original CSV (default: data/raw/events.csv)")
    parser.add_argument("--database", type=Path, default=ROOT / "private/iam.sqlite3",
                        help="SQLite file in which to replace iam_events (default: private/iam.sqlite3)")
    parser.add_argument("--output", type=Path, default=ROOT / "docs/data-report.md",
                        help="Markdown report to write (default: docs/data-report.md)")
    args = parser.parse_args(argv)
    try:
        if len({p.resolve() for p in (args.csv_file, args.database, args.output)}) != 3:
            raise ValueError("The CSV, database and report must be different files")
        count = iam.load_events(args.csv_file, args.database)
        with closing(sqlite3.connect(args.database)) as db:
            report = render_report(db)

        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
            draft = Path(tmp) / "data-report.md"
            draft.write_text(report, encoding="utf-8")
            draft.replace(args.output)
    except (OSError, ValueError, csv.Error, sqlite3.Error) as error:
        parser.error(str(error))
    print(f"Verified and loaded {count:,} events. Wrote {args.output}")


if __name__ == "__main__":
    main()

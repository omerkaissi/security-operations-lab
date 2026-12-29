# Changelog

## 2026-12-28  Ranking sign-in warnings

The [README](README.md#how-this-was-built) explains which signals I ranked first and last in the [second priority rule](docs/priority-rules.md#how-i-set-priority) and where I had help writing and testing the code.

## 2026-12-28  PostgreSQL sign-in analysis

I ran the 30-minute rule in PostgreSQL and got the same 790 sign-in IDs as Python. The [database guide](docs/postgres.md) covers the import, three queries and timing results. A partial index reduced median query time from 252.7 ms to 141.2 ms across seven runs per condition.

## 2026-12-28  Sign-in priority and daily workload

I [compared two priority rules](docs/priority-rules.md) across 21,496 sign-ins. High and Medium combined fell 68%, from 66.7 to 21.5 sign-ins a day, while the total marked High rose from 598 to 766.

## 2026-12-28  How I chose the review method

The README explains why I compared the 15- and 30-minute windows and how I kept follow-ups out of the initial decisions.

## 2026-12-28  How I reviewed the sign-ins

The case notes explain how I reviewed ten sign-ins after a warning and five without one. The simulation guide explains why the 16 fictional scenarios are still useful.

## 2026-12-28  Sign-in reviews and simulation exercises

The [README](README.md) now opens with a sign-in review and shows how to try the offline demo. The [simulation guide](docs/simulation/README.md) collects the fictional investigations, phishing walkthrough, hands-on exercise and commands for the labeled test set.

## 2026-12-28  Fifteen sign-in reviews

The [case table](docs/cases/README.md) pairs each decision with what the log showed over the next seven days. [R01](docs/cases/r01.md) and [R02](docs/cases/r02.md) include the original reasoning, and R02 also has a separate note written after the follow-up.

## 2026-12-28  Offline sign-in review

Run `python3 -m secops_lab.demo` to choose one of six sign-ins and decide what to do before seeing the next seven days. The [demo guide](docs/iam-demo.md) explains how to export the four-column queue and review 15 separate cases locally.

## 2026-12-28  Comparing sign-in windows

The [sign-in report](docs/iam-rules.md) counts each successful sign-in once and checks the event IDs with SQL. In the final 20% of the recorded time, extending the window from 15 to 30 minutes added 44 sign-ins across 43 accounts.

## 2026-12-28  Password warnings and sign-ins

The [data report](docs/data-report.md) compares sign-ins within 15 and 30 minutes of a password warning across 2,184,272 anonymized events. With the original IAM-UEBA v1 CSV in `data/raw/`, `python3 scripts/profile_iam.py` verifies the file and rebuilds the report locally.

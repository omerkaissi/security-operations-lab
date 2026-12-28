# Changelog

## 2026-12-28  Comparing sign-in windows

The [sign-in report](docs/iam-rules.md) counts each successful sign-in once and checks the event IDs with SQL. In the final 20% of the recorded time, extending the window from 15 to 30 minutes added 44 sign-ins across 43 accounts.

## 2026-12-28  Password warnings and sign-ins

The [data report](docs/data-report.md) compares sign-ins within 15 and 30 minutes of a password warning across 2,184,272 anonymized events. With the original IAM-UEBA v1 CSV in `data/raw/`, `python3 scripts/profile_iam.py` verifies the file and rebuilds the report locally.

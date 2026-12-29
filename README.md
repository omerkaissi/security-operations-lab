# Security Operations Lab

[![Tests](https://github.com/omerkaissi/security-operations-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/omerkaissi/security-operations-lab/actions/workflows/ci.yml)

A user signs in right after a password warning. What would you check before escalating?

In [case R02](docs/cases/r02.md), the browser type, operating system family and network address matched the latest warning. With three warnings and no prior sign-in in 30 days, I'd ask the owner to confirm it.

This offline lab uses anonymized logs from a real cloud identity service. You decide using only what was known at sign-in.

## Try a case

Run this from the project folder with Python 3.12 or later. The [sample](data/iam-sample.json) is included.

```sh
python3 -m secops_lab.demo
```

Open `P04`. You'll see two warnings in 30 minutes and a completed password reset in the past day. Choose close, verify or escalate to reveal the next seven days. Enter `q` to quit.

Run `python3 -m secops_lab.demo --queue` to compare all six practice cases. The [demo guide](docs/iam-demo.md) explains the suggested review order and CSV export.

## What I found

The service records a warning when an account exceeds its limit for failed password attempts. I matched each warning to the account's next successful sign-in. I counted each sign-in once, measuring from the latest warning.

| What I checked | What I observed |
| --- | --- |
| [Full log, 2021 to 2024](docs/data-report.md) | 2,184,272 events. None of the 18,542 password warnings had a session ID. |
| [Last 20% of the recorded time](docs/iam-rules.md) | Of 21,496 successful sign-ins, 746 followed a warning within 15 minutes and 790 within 30 minutes. |
| [PostgreSQL analysis](docs/postgres.md) | PostgreSQL and Python flagged the same 790 sign-in IDs. With an index, median query time fell 44.1%, from 252.7 ms to 141.2 ms over seven runs per condition. |
| [Two sign-in priority rules](docs/priority-rules.md) | With the second rule, High and Medium combined fell from 66.7 to 21.5 sign-ins a day, a 68% drop. The total marked High rose from 598 to 766. |
| [Practice cases](docs/iam-demo.md#how-i-picked-the-cases) | Four sign-ins followed warnings within 30 minutes. Two had no warning in that window. |
| [My 15 separate reviews](docs/cases/README.md) | I chose to verify 14 and monitor one before seeing the follow-ups. |

These counts measure review workload. Extending the window to 30 minutes added 44 sign-ins across 43 accounts. The log has no incident labels, so it can't tell us which sign-ins were unauthorized or whether my decisions were correct.

To run the [three SQL queries](sql/postgres/) on the full log, follow the [PostgreSQL setup guide](docs/postgres.md#run-it-locally). The practice cases above work without a database.

## Labeled test set

The original [16 simulated scenarios](docs/scenario_matrix.md) use fictional sign-ins, role changes and data exports to test the rules against known answers. [Run the simulations](docs/simulation/README.md), try the [hands-on exercise](docs/simulation/hands_on_exercise.md) or read the [phishing walkthrough](docs/simulation/phishing_response_playbook.md).

```sh
python3 -m unittest discover -s tests
```

## Data source

Vicente Jesús Mayor Gallego, Rafael María Estepa Alonso, Antonio José Estepa Alonso and Jesús E. Diaz-Verdejo, [IAM-UEBA Dataset, v1](https://doi.org/10.5281/zenodo.22871318), Zenodo (2026), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

I grouped events, calculated time differences and summarized selected sign-ins. Do not try to re-identify people, accounts, addresses or organizations, including by linking these records to other data.

## How this was built

The first version ran on 33 events I made up. The rules worked, but I had written both the questions and the answers, so it didn't prove much.

I replaced that with a public log of 2.2 million real, anonymized events from a cloud identity service. The log records when an account hits its failed password limit, so I looked at who got in right after. Then I worked through 15 sign-ins one at a time, ten that followed a warning and five that didn't, and decided what I'd do before seeing what happened next.

I chose the 15- and 30-minute windows to see how much work a longer window would add. My rule for the review was to record a decision and a reason before seeing the next seven days.

Start with [R02](docs/cases/r02.md). I chose to verify it, and the follow-up showed the account hitting the limit three more times, starting 33 seconds after the sign-in.

I also ranked the warning signs behind the second priority rule, starting with a session mismatch and ending with a quiet account. Claude Code helped me write and test the loader, detection rules and SQL.

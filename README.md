# Security Operations Lab

A user signs in right after a password warning. What would you check before escalating?

In [case R02](docs/cases/r02.md), the browser type, operating system family and network address matched the latest warning. I chose to verify the sign-in because there were three warnings and no previous sign-ins in 30 days.

This offline lab uses anonymized logs from a real cloud identity service. You see only what was known at sign-in until you make a decision.

## Try a case

From the project folder, use Python 3.12 or later. The [sample](data/iam-sample.json) is included. No extra packages or downloads are needed.

```sh
python3 -m secops_lab.demo
```

Open `P04`. You'll see two warnings in 30 minutes and a completed password reset in the past day. Choose close, verify or escalate to reveal the next seven days. Enter `q` to quit.

Run `python3 -m secops_lab.demo --queue` to compare all six practice cases. The [demo guide](docs/iam-demo.md) explains the suggested review order and CSV export.

## What I found

The service records a warning when an account exceeds its limit for failed password attempts. I matched each warning to the account's next successful sign-in. When several warnings led to the same sign-in, I counted it once and measured from the last warning.

| What I checked | What I observed |
| --- | --- |
| [Full log, 2021 to 2024](docs/data-report.md) | 2,184,272 events. None of the 18,542 password warnings had a session ID. |
| [Last 20% of the recorded time](docs/iam-rules.md) | Of 21,496 successful sign-ins, 746 followed a warning within 15 minutes and 790 within 30 minutes. |
| [Practice cases](docs/iam-demo.md#how-i-picked-the-cases) | Four sign-ins followed warnings within 30 minutes. Two had no warning in that window. |
| [My 15 separate reviews](docs/cases/README.md) | I chose to verify 14 and monitor one before seeing the follow-ups. |

Extending the window from 15 to 30 minutes added 44 sign-ins across 43 accounts. That measures review workload. The log has no incident labels, so it can't tell us which sign-ins were unauthorized or whether my decisions were correct.

## Labeled test set

The original [16 simulated scenarios](docs/scenario_matrix.md) use fictional sign-ins, role changes and data exports to test the rules against known answers. [Run the simulations](docs/simulation/README.md), try the [hands-on exercise](docs/simulation/hands_on_exercise.md) or read the [phishing walkthrough](docs/simulation/phishing_response_playbook.md).

```sh
python3 -m unittest discover -s tests
```

## How this was built
<!-- Omer writes this in his own words before merging -->

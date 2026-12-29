# 68% fewer sign-ins at High or Medium priority

With the second rule, High and Medium together fell from **66.7 to 21.5 sign-ins a day**. The total number of High sign-ins rose from **598 to 766**.

I scored all [21,496 successful sign-ins in the reporting period](iam-rules.md#time-split) using only what was known at sign-in.

| Rule | High | Medium | Low | Peak High/day | High over limit | Days over limit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Current | 598 (2.60) | 14,741 (64.09) | 6,157 (26.77) | 16 | 1 | 1 |
| Second | 766 (3.33) | 4,176 (18.16) | 16,554 (71.97) | 13 | 0 | 0 |

Parentheses show daily averages across [all 230 recorded dates](../reports/priority-by-day.csv), including the partial first and last days.

I assumed 15 review slots a day, with no carryover. The current rule peaked on July 18 with **16 High sign-ins**. The second rule marked **13** High that day.

## How I set priority

I put mismatches first because something changed *during* a logged-in session. It could be as harmless as switching from Wi-Fi to cellular. Password warnings only show trouble getting in.

Both rules make a session mismatch in the past 24 hours High. I counted password-limit warnings over 30 minutes and completed resets over 24 hours for the same account. I compared browser family, OS family and network address with the last sign-in in 30 days. Missing or tied history can't establish a change. I excluded same-second events.

- The [current rule](../secops_lab/iam_queue.py) also gives High to at least one warning with a reset or setup change. Low requires a matching setup and no signals. The rest get Medium.
- The [second rule](../secops_lab/iam_priority.py) also gives High to two or more warnings plus a reset, setup change or no sign-in in 30 days. Any remaining warning, reset or setup change gets Medium. The rest get Low.

Within each level I sorted by mismatch, warning count, reset, setup change and no recent sign-in, highest first. Earlier sign-ins and then lower event IDs broke ties.

## Why 10,695 changed priority

| Change | Reason | Sign-ins |
| --- | --- | ---: |
| Medium → Low | No sign-in in 30 days and no other signal | 10,396 |
| Medium → High | At least two warnings and no sign-in in 30 days | 233 |
| High → Medium | One warning with a setup change only | 47 |
| High → Medium | One warning with a reset only | 14 |
| High → Medium | One warning with both a reset and a setup change | 4 |
| Medium → Low | Unclear previous setup and no other signal | 1 |

## My [15 reviewed cases](cases/README.md)

| Current | Second | Cases |
| --- | --- | --- |
| Medium | High | R02, R06, R13 |
| Medium | Medium | R01, R03, R05, R09, R10, R11, R12, R15 |
| Medium | Low | R07, R08, R14 |
| Low | Low | R04 |

## Limits

If the last sign-in was more than 30 days ago, neither rule detects a change in browser, OS or network address.

The second rule moved **10,396 sign-ins** from Medium to Low because their only signal was a lack of sign-ins in the previous 30 days. Someone using a stolen password on a quiet account could go unnoticed if they didn't trigger a warning.

I wrote the second rule after seeing the seven-day follow-ups for these 15 cases. I [fixed the rule before running the comparison](https://github.com/omerkaissi/security-operations-lab/commit/3c36b89d803b19669c1c131c5fce345a63387e95). The [log](data-report.md#source) has no incident labels. I can measure workload, but I can't tell which rule is more accurate.

---

With [IAM-UEBA v1](https://zenodo.org/records/22871318) in `data/raw/`, run `python3 scripts/report_priority_rules.py --check` to verify this page and the daily counts.

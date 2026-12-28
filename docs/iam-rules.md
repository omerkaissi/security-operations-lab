# Which sign-ins followed a password warning?

Of 21,496 successful sign-ins in the last 20% of the recorded time, 746 followed a password warning within 15 minutes. Allowing 30 minutes brought the count to 790. That's 44 additional sign-ins to review.

The [IAM-UEBA log](data-report.md#source) has no incident labels. These counts measure review workload. They can't tell us whether a sign-in was unauthorized.

## How the window changes the count

| Time after warning | Flagged sign-ins | Accounts | Cases per 1,000 successful sign-ins | Ambiguous cases |
| --- | ---: | ---: | ---: | ---: |
| Within 15 minutes | 746 | 707 | 34.70 | 1 |
| Within 30 minutes | 790 | 744 | 36.75 | 1 |
| Over 15 through 30 minutes | 44 | 43 | 2.05 | 0 |

The 30-minute row includes the 15-minute cases. The last row isolates the additional sign-ins. I counted each account once per row, so an account can appear in both the shorter window and the additional cases. All rates use the same 21,496 successful sign-ins.

## What qualifies

The service records a warning (`exceed_failed_password_limit`) when an account exceeds its limit for failed password attempts. I matched each warning to the next strictly later successful sign-in (`log_in`) by the same account. Several warnings can point to one sign-in. I counted it once and measured from the latest warning. Both time limits include the exact endpoint.

The [initial data report](data-report.md) counted every possible pair in the full log. Here a sign-in uses up the earlier warnings, so a second sign-in needs a new warning.

Events for the same account can share a timestamp. A sign-in in the same second as a warning cannot follow that warning. When matching events tie, I keep the lowest event ID as a consistent reference and mark the case ambiguous. The ID doesn't establish which came first. The totals include ambiguous cases.

## Time split

I used the first 80% of elapsed time to check the rule. The reporting period starts at 2024-03-10 16:55:02.400 and ends at 2024-10-25 06:34:18. I used the recorded clock because the log gives no time zone. The [initial profile](data-report.md) already covered the full time span.

The sign-in time determines which period gets the case. A warning just before the cutoff can still count if no earlier sign-in has used it.

## Session mismatches

In the same reporting period, the service recorded 675 mismatch flags across 621 distinct session IDs and 397 accounts. A flag means the client's details changed during a session. It doesn't explain why.

| Channel | Mismatch flags |
| --- | ---: |
| `admin_console` | 5 |
| `login_portal` | 544 |
| `provisioning_api` | 12 |
| `service_api` | 114 |
| `system_jobs` | 0 |

## Access grants by channel

The provisioning integration accounted for 54,909 of 54,926 grants in this period. Each assignment counts once. I excluded removals, so these totals can't show who still has access.

| Channel | Role grants | Group additions | App grants |
| --- | ---: | ---: | ---: |
| `admin_console` | 4 | 0 | 0 |
| `login_portal` | 0 | 0 | 0 |
| `provisioning_api` | 36,606 | 18,303 | 0 |
| `service_api` | 8 | 5 | 0 |
| `system_jobs` | 0 | 0 | 0 |

## Reproduce the counts

Save the [IAM-UEBA v1 files](https://zenodo.org/records/22871318) in `data/raw/`. From the project root with Python 3.12 or later, run the following commands.

```sh
python3 scripts/report_iam_rules.py
python3 -m unittest discover -s tests
```

The [report script](../scripts/report_iam_rules.py) verifies the CSV and rebuilds the local SQLite table. It compares the [Python rule](../secops_lab/iam_rules.py) with an independent [SQL query](../sql/iam_signins.sql) for both windows in both periods. A difference in any sign-in or warning ID stops the report.

The [SQLite views](../sql/iam_views.sql) `iam_session_mismatches` and `iam_access_grants` retain the full history in `private/iam.sqlite3`. The tables above use the reporting period only. See the [source and license](data-report.md#source) for attribution and the restriction on identifying people behind the tokens.

# Sign-ins after password warnings in IAM-UEBA v1

I counted 3,055 pairs of password warnings and later successful sign-ins within 15 minutes. A 30-minute window gave 3,538 pairs. The extra 15 minutes added 483 pairs and 180 distinct sign-ins.

The [source log](#source) covers 2,184,272 anonymized events from 2021-09-08 through 2024-10-25. It has no incident labels. The counts show how much activity there is to review. They can't tell us which sign-ins were unauthorized.

## What counts as a pair

The log records a warning (`exceed_failed_password_limit`) when an account exceeds the password attempt limit. It doesn't list individual failed attempts. I paired each warning with every successful sign-in (`log_in`) by that account after the warning, up to and including the time limit. I excluded sign-ins in the same second as the warning.

I matched events by the account identifier in `actor`. None of the 18,542 password warnings has a session ID. Matching by session would miss every pair.

| Window | Event pairs | Distinct warnings | Distinct sign-ins |
| --- | ---: | ---: | ---: |
| Within 15 minutes | 3,055 | 2,593 | 2,259 |
| Within 30 minutes | 3,538 | 2,950 | 2,439 |

One warning followed by two sign-ins can form two pairs. The 30-minute row includes the 15-minute pairs. I used the recorded times as given. The file supplies no time zone.

## Sessions and access grants

648,041 of 2,184,272 events (29.67%) have a session ID. The service flagged a change in session context 2,215 times. A flag alone doesn't explain what changed.

I counted 218,632 role grants, 109,285 group additions and 4 application grants. These counts exclude removals. They don't show who still has access.

## Events by channel

| Channel | Events | With a session ID |
| --- | ---: | ---: |
| `system_jobs` | 1,468,953 | 0 |
| `provisioning_api` | 546,290 | 546,290 |
| `login_portal` | 152,971 | 85,693 |
| `service_api` | 15,000 | 15,000 |
| `admin_console` | 1,058 | 1,058 |

## Events by action

| Action | Events | With a session ID |
| --- | ---: | ---: |
| `notify_password_expiring` | 1,466,172 | 0 |
| `assign_role` | 218,632 | 218,632 |
| `complete_password_reset` | 109,993 | 109,993 |
| `assign_group` | 109,285 | 109,285 |
| `create_user` | 109,281 | 109,281 |
| `log_in` | 74,482 | 74,482 |
| `request_password_reset` | 49,794 | 1,058 |
| `exceed_failed_password_limit` | 18,542 | 0 |
| `delete_user` | 13,298 | 13,298 |
| `log_out` | 6,531 | 6,531 |
| `close_session` | 2,232 | 2,232 |
| `flag_session_mismatch` | 2,215 | 2,215 |
| `remove_ip_from_blacklist` | 1,599 | 1 |
| `enable_user` | 1,179 | 12 |
| `update_user` | 748 | 748 |
| `exceed_session_limit` | 128 | 128 |
| `update_settings` | 36 | 36 |
| `unassign_role` | 34 | 34 |
| `lock_user` | 25 | 9 |
| `request_country_access` | 10 | 10 |
| `delete_app` | 9 | 9 |
| `update_app` | 9 | 9 |
| `update_site` | 7 | 7 |
| `unassign_group` | 6 | 6 |
| `create_role` | 5 | 5 |
| `update_policy` | 5 | 5 |
| `assign_app` | 4 | 4 |
| `unassign_app` | 4 | 4 |
| `resolve_country_access` | 2 | 2 |
| `configure_otp` | 1 | 1 |
| `create_access_key` | 1 | 1 |
| `delete_role` | 1 | 1 |
| `disable_app` | 1 | 1 |
| `force_otp_reconfigure` | 1 | 1 |

## Reproduce the counts

Save the original `events.csv` and `README.md` from [Zenodo](https://zenodo.org/records/22871318) in `data/raw/`. From the project root with Python 3.12 or later, run the following command.

```sh
python3 scripts/profile_iam.py
```

The [script](../scripts/profile_iam.py) checks the CSV against the published MD5 checksum `c06ba9fedb7442c2d7bf755c0f0b501a`, rebuilds the `iam_events` table in `private/iam.sqlite3` and writes this report. It uses only the Python standard library. Git ignores the downloads and the database.

The [loader](../secops_lab/iam.py) preserves event IDs, timestamps and all three target states. A blank target (105,787) means the action concerned the actor or had no subject. The value `unknown` (49,803) means a subject existed but couldn't be recovered. The remaining 2,028,682 events specify a target account.

## Source

Vicente Jesús Mayor Gallego, Rafael María Estepa Alonso, Antonio José Estepa Alonso and Jesús E. Diaz-Verdejo, [IAM-UEBA Dataset, v1](https://doi.org/10.5281/zenodo.22871318), Zenodo (2026), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). I grouped the events and calculated time differences for this report. Do not try to identify the people, accounts, addresses or organizations behind the tokens.

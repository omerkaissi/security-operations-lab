# Fifteen sign-in reviews

I reviewed all 15 cases and made each decision before seeing what happened next. I chose to verify 14 and monitor one. The log has no incident labels, so none of these can be marked right or wrong.

| Case ID | Source event ID | What was known at sign-in | My decision | Next seven days |
| --- | --- | --- | --- | --- |
| [R01](r01.md) | [2135671](https://zenodo.org/records/22871318/files/events.csv#line=1979020,1979021:~:text=2135671%2C) | 2 warnings, 1 prior sign-in | verify | No further tracked activity |
| [R02](r02.md) | [2149719](https://zenodo.org/records/22871318/files/events.csv#line=1992585,1992586:~:text=2149719%2C) | 3 warnings, no prior sign-ins | verify | 3 more warnings, first after 33s |
| R03 | [2323491](https://zenodo.org/records/22871318/files/events.csv#line=2161654,2161655:~:text=2323491%2C) | 1 warning, no prior sign-ins | verify | 2 sign-ins, first after 30m 4s |
| R04 | [2291501](https://zenodo.org/records/22871318/files/events.csv#line=2130041,2130042:~:text=2291501%2C) | No warnings, 1 prior sign-in | no immediate action; monitor | No further tracked activity |
| R05 | [2131554](https://zenodo.org/records/22871318/files/events.csv#line=1975031,1975032:~:text=2131554%2C) | 1 warning, no prior sign-ins | verify | 1 sign-out after 35s |
| R06 | [2223675](https://zenodo.org/records/22871318/files/events.csv#line=2064114,2064115:~:text=2223675%2C) | 2 warnings, no prior sign-ins | verify | No further tracked activity |
| R07 | [2236694](https://zenodo.org/records/22871318/files/events.csv#line=2076772,2076773:~:text=2236694%2C) | No warnings, no prior sign-ins | verify | No further tracked activity |
| R08 | [2199601](https://zenodo.org/records/22871318/files/events.csv#line=2040839,2040840:~:text=2199601%2C) | No warnings, no prior sign-ins | verify | No further tracked activity |
| R09 | [2216790](https://zenodo.org/records/22871318/files/events.csv#line=2057442,2057443:~:text=2216790%2C) | 1 warning, no prior sign-ins | verify | No further tracked activity |
| R10 | [2202991](https://zenodo.org/records/22871318/files/events.csv#line=2044116,2044117:~:text=2202991%2C) | 1 warning, no prior sign-ins | verify | 1 sign-in after 4m 35s |
| R11 | [2091345](https://zenodo.org/records/22871318/files/events.csv#line=1936279,1936280:~:text=2091345%2C) | 1 warning, no prior sign-ins | verify | No further tracked activity |
| R12 | [2293675](https://zenodo.org/records/22871318/files/events.csv#line=2132181,2132182:~:text=2293675%2C) | 1 completed reset, no warnings or prior sign-ins | verify | 3 sign-ins, first after 2h 12m 56s |
| R13 | [2054276](https://zenodo.org/records/22871318/files/events.csv#line=1900509,1900510:~:text=2054276%2C) | 2 warnings, no prior sign-ins | verify | 1 sign-in after 5m 54s |
| R14 | [2088070](https://zenodo.org/records/22871318/files/events.csv#line=1933106,1933107:~:text=2088070%2C) | No warnings, no prior sign-ins | verify | No further tracked activity |
| R15 | [2088145](https://zenodo.org/records/22871318/files/events.csv#line=1933179,1933180:~:text=2088145%2C) | 3 warnings, 2 prior sign-ins | verify | No further tracked activity |

Each warning means the account reached the limit for failed password attempts.
The table counts warnings in the previous 30 minutes and sign-ins in the previous
30 days. In the 24 hours before sign-in, only R12 had a completed password reset.
No case had a session mismatch flag in those 24 hours.

For each case, the browser and operating system families and the network address
matched the latest warning and prior sign-in wherever those records existed.
The [demo guide](../iam-demo.md) lists the activities tracked during follow-up.

Source event IDs link to the 228 MB [IAM-UEBA v1 log](../data-report.md#source).
If the file opens at the top, search its first column for the ID.

## How this was built

A script picked the 15 sign-ins at random, five from each of three groups, so I didn't choose easy ones. For each case I saw only what was known at that moment: recent sign-ins, password warnings, resets and whether the browser, operating system and network address matched. I entered a decision and a reason, and only then did the tool show the next seven days.

I chose to verify 14 of 15, which is cautious. A real team couldn't contact that many people, so with a full queue I'd need a stricter cutoff.

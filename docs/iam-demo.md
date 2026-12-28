# What would you check after a sign-in?

Pick a sign-in and decide what to do before seeing what happened next.
For example, open P04 from the project folder with Python 3.12 or later.

```sh
python3 -m secops_lab.demo --case P04
```

Choose close, verify or escalate. The demo then shows seven days of activity
for that account. Run `python3 -m secops_lab.demo` without a case to choose
among six examples. Enter `q` to quit. Practice runs work offline and save
nothing.

Each comparison is with the sign-in under review. A browser and operating
system match means both families agree. An address match means the same
anonymous network token appeared twice. Neither identifies a device or person.
The numbers after `#` are event IDs in the source file.

The follow-up counts sign-ins, sign-outs, session closures, mismatch flags,
session limits, password warnings, completed resets and account locks. It
gives the time and ID of the first event of each kind. The log has no incident
labels, so even a quiet week can't tell us whether the sign-in was authorized.

## Practice queue

```sh
python3 -m secops_lab.demo --queue
python3 -m secops_lab.demo --queue-csv reports/runs/iam-queue.csv
```

The screen and CSV have the same four columns. Use the case ID with
`--case` to open that sign-in. The observation, priority and next check use
only what was known at the time. A next check may need the original log.

I give high priority to a session mismatch in the last day. I also put a
warning in the last 30 minutes high on the list if there was a reset in the
last day or the browser, operating system or address changed since the last
sign-in. With none of those signals and a matching sign-in in the last
30 days, priority is low. The rest get medium priority. This only sets the
review order.

## Review a separate set

With the original [IAM-UEBA v1 files](data-report.md#reproduce-the-counts)
in `data/raw/`, run the builder once. It verifies the CSV checksum and uses
a temporary database.

```sh
python3 scripts/build_iam_sample.py
python3 -m secops_lab.demo --review
```

Choose an R case. The menu hides the groups, and the case omits the exact
warning delay. Write a decision and a reason in your own words, one line
each. The demo saves both in `private/iam-decisions/` before showing the
follow-up. Reopen a starred case to read it. Git ignores these notes and
the local case file, `private/iam-review.json`. Rebuilding leaves notes alone.

## How I picked the cases

I used seed `20261228` and the [sign-in rule](iam-rules.md#what-qualifies)
in the final fifth of the recorded time. I picked five local cases and two
practice cases from each of three groups. The first two cover sign-ins
within 15 minutes of a warning and over 15 through 30 minutes. The third
had no warning in the preceding 30 minutes. These groups have equal sizes
for practice. Their proportions don't represent the full log.

I used each account once, skipped ambiguous matches and left seven full days
for follow-up. Events in the same second as the sign-in appear on neither
side of it. Run `python3 scripts/build_iam_sample.py --check` to compare both
sets with a fresh build without writing either file.

## Source

Vicente Jesús Mayor Gallego, Rafael María Estepa Alonso, Antonio José Estepa
Alonso and Jesús E. Diaz-Verdejo, [IAM-UEBA Dataset, v1](https://doi.org/10.5281/zenodo.22871318),
Zenodo (2026), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
I turned selected events into counts, relative times and comparisons with
source IDs. Do not try to identify the people, accounts, addresses or
organizations behind the tokens.

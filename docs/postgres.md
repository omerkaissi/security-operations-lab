# Sign-ins after password warnings in PostgreSQL

I ran the [30-minute rule](iam-rules.md#what-qualifies) on 2,184,272 events. PostgreSQL and Python returned the same **790 sign-in IDs**. An index on account and time cut the median query time from **252.7 ms to 141.2 ms** in a local benchmark.

## How the data fits together

The [Python loader](../scripts/load_postgres.py) verifies the checksum and 17-column header of the [IAM-UEBA v1 CSV](data-report.md#source). It streams the rows into a temporary table with PostgreSQL `COPY` and checks the row count before running the [import SQL](../sql/postgres/load.sql). The whole import runs in one transaction.

```mermaid
flowchart LR
    CSV["events.csv"] -->|COPY| S["staging_events"]
    S -->|distinct actors| A["accounts"]
    S -->|event details| E["events"]
    A -->|account_id| E
    B["import_batches"] -->|batch_id| E
```

The [schema](../sql/postgres/schema.sql) ties each event to one actor and one dataset release through foreign keys.

| Table | Rows after import | What one row represents |
| --- | ---: | --- |
| `accounts` | 27,893 | One distinct actor. The `is_system` flag distinguishes automated activity from user activity. |
| `import_batches` | 1 | One release, identified by its unique `source_version`. |
| `events` | 2,184,272 | One event, keyed by the original `event_id`. |
| `staging_events` | 0 | One incoming CSV record. PostgreSQL clears this table at commit. |

The loader keeps the original clock without assuming a time zone. It preserves blank targets separately from the literal `unknown`. A blank mobile flag becomes `NULL` because the device type is missing. On repeat imports, `ON CONFLICT DO NOTHING` skips existing actors, releases and event IDs. Loading the same file twice leaves all four counts unchanged.

## What the queries measure

| Query | Scope and result |
| --- | --- |
| [Q1 · Password warnings](../sql/postgres/q1_warnings.sql) | Ranks the ten accounts with the most warnings across the full log. The highest count was 32. |
| [Q2 · Sign-ins after warnings](../sql/postgres/q2_signins.sql) | Finds 790 qualifying sign-ins out of 21,496 in the final 20% of elapsed time. |
| [Q3 · Daily activity](../sql/postgres/q3_daily.sql) | Counts those sign-ins over 230 calendar days, including 44 days with zero matches. Each average uses the current day and up to six preceding days. |

Q2 pairs each warning with the next strictly later sign-in on the same account, up to and including 30 minutes. If several warnings lead to one sign-in, the latest warning determines the delay. The query reads 30 minutes before the cutoff so it can match sign-ins at the start of the reporting period.

Two queries can return 790 rows and still flag different events. The [integration tests](../tests/test_postgres.py) compare the full set of sign-in IDs with the [Python rule](../secops_lab/iam_rules.py). The log has no incident labels, so these checks can't establish whether a sign-in was unauthorized.

## What changed with the index

Only 93,024 events (4.26%) were sign-ins or password warnings. The [partial index](../sql/postgres/indexes.sql) stores those events in account and timestamp order and includes the action and event ID. It occupied 5.7 MiB locally.

| Q2 execution time on PostgreSQL 17.12 | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| Median of seven runs per condition | 252.681 ms | 141.177 ms | 44.1% |
| Separate single comparison | 293.993 ms | 139.265 ms | 52.6% |

In the single comparison, PostgreSQL switched from scanning the events table for authentication activity to a bitmap index scan followed by a bitmap heap scan. It still scanned the full log to find the start and end of the reporting period. Both plans returned 790 rows.

<details>
<summary>Seven-run measurements and method</summary>

The benchmark used one local Docker database. After loading the data and updating table statistics, the query ran once to warm the cache and then seven times under `EXPLAIN ANALYZE`. The same sequence ran after creating the index. Each timing is PostgreSQL's execution time in milliseconds. Loading the CSV and building the index are outside the timed query.

| Condition | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Before | 258.335 | 257.071 | 228.398 | 255.101 | 252.681 | 249.686 | 252.115 |
| After | 145.585 | 125.742 | 182.255 | 136.653 | 141.177 | 144.463 | 138.655 |

In this session, the indexed plan showed an index-only scan for authentication activity. All baseline runs came first. Cache state, system load and the plan PostgreSQL chooses can change the timings.

</details>

## Run it locally

Use Python 3.12 or later and Docker with Compose. Download `events.csv` from [Zenodo](https://zenodo.org/records/22871318) and save it in `data/raw/`. Run these commands from the repository root in a macOS or Linux shell.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-postgres.txt
python scripts/load_postgres.py --start
python scripts/load_postgres.py --indexes
```

The [Compose service](../docker-compose.yml) listens on `127.0.0.1:55432`. The loader creates a local password in `private/postgres.env` on first startup. Running the loader with `--indexes` imports the data, creates the index and prints the three result counts (10, 790 and 230).

In the same shell, inspect the daily report, run the tests and capture a fresh pair of execution plans.

```sh
docker compose exec -T postgres psql -U iam -d iam < sql/postgres/q3_daily.sql
python -m unittest discover -s tests
python scripts/explain_postgres.py
```

The PostgreSQL tests skip when the service is unavailable. The tests and [plan comparison](../scripts/explain_postgres.py) each create and remove a separate database. The script saves one pair of plans as `before.json` and `after.json` under `reports/runs/postgres/q2-*/`. Check `Execution Time` in each file. Git ignores the plans, credentials and raw data.

Run `docker compose stop postgres` to stop the service and keep the database volume.

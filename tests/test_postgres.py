"""PostgreSQL integration checks for the original IAM-UEBA v1 release."""

import asyncio
from collections import Counter
from contextlib import closing
import csv
from datetime import timedelta
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest

from scripts import load_postgres as pg
from secops_lab import iam, iam_rules


async def check_connection():
    async with pg.connection():
        pass


async def catalog(db, table, *fields):
    """Read metadata through the driver's table export API."""
    buffer = io.BytesIO()
    await db.copy_from_table(table, schema_name="pg_catalog", columns=fields,
                             output=buffer, format="csv")
    return list(csv.reader(io.StringIO(buffer.getvalue().decode("utf-8"))))


async def schema_info(db):
    namespace = next(oid for oid, name in await catalog(db, "pg_namespace", "oid", "nspname")
                     if name == "public")
    tables = {name: oid for oid, name, ns in await catalog(
        db, "pg_class", "oid", "relname", "relnamespace") if ns == namespace}
    types = dict(await catalog(db, "pg_type", "oid", "typname"))
    fields = {name: (number, types.get(kind)) for rel, name, number, kind in await catalog(
        db, "pg_attribute", "attrelid", "attname", "attnum", "atttypid")
        if rel == tables["events"]}
    keys = await catalog(db, "pg_constraint", "conrelid", "confrelid", "contype", "conkey")
    primary = {rel for rel, _, kind, _ in keys if kind == "p"}
    references = {(target, tuple(cols.strip("{}").split(","))) for rel, target, kind, cols in keys
                  if rel == tables["events"] and kind == "f"}
    return tables, fields, primary, references


async def event_indexes(db, events):
    rows = await catalog(db, "pg_index", "indrelid", "indexrelid", "indkey",
                         "indnkeyatts", "indisvalid")
    return {oid: tuple(keys.split()[:int(size)]) for rel, oid, keys, size, valid in rows
            if rel == events and valid == "t"}


async def load_counts(database):
    async def discard(chunk):
        pass

    async with pg.connection(database) as db:
        await pg.load(db)
        counts = {}
        for name in ("staging_events", "accounts", "import_batches", "events"):
            columns = ("event_id",) if name in ("staging_events", "events") else None
            tag = await db.copy_from_table(name, columns=columns, output=discard)
            counts[name] = int(tag.split()[-1])
        return counts


def reference_results():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "reference.sqlite3"
        iam.load_events(pg.SOURCE, path)
        with closing(sqlite3.connect(path)) as db:
            _, period = iam_rules.split_periods(db)
            review = iam_rules.review_period(db, period, 30)
    warnings = Counter()
    targets = Counter()
    with pg.SOURCE.open(encoding="utf-8", newline="") as stream:
        rows = csv.reader(stream)
        header = next(rows)
        actor, action, target = map(header.index, ("actor", "action", "action_target"))
        for row in rows:
            if row[action] == iam_rules.WARNING:
                warnings[row[actor]] += 1
            if row[target] in ("", "unknown"):
                targets[row[target]] += 1
    return period, review.matches, warnings, targets


class PostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import asyncpg
        except ImportError:
            raise unittest.SkipTest("PostgreSQL checks need requirements-postgres.txt") from None
        if not pg.PASSWORD_FILE.is_file():
            raise unittest.SkipTest("Local PostgreSQL is not configured. Run scripts/load_postgres.py --start.")
        try:
            asyncio.run(check_connection())
        except (ConnectionError, TimeoutError, asyncpg.CannotConnectNowError,
                asyncpg.ConnectionDoesNotExistError):
            raise unittest.SkipTest(
                "PostgreSQL is not running on 127.0.0.1:55432. Run docker compose up -d --wait."
            ) from None

        cls.database = cls.enterClassContext(pg.scratch_database())
        cls.first = asyncio.run(load_counts(cls.database))
        cls.second = asyncio.run(load_counts(cls.database))
        cls.period, cls.matches, cls.warnings, cls.targets = reference_results()

    def run_on_copy(self, operation, *args):
        async def call():
            async with pg.connection(self.database) as db:
                return await operation(db, *args)
        return asyncio.run(call())

    def test_loading_same_file_twice_preserves_all_counts(self):
        self.assertEqual(self.first["events"], iam.EVENT_COUNT)
        self.assertEqual(self.first["import_batches"], 1)
        self.assertGreater(self.first["accounts"], 0)
        self.assertEqual(self.first, self.second)

    def test_keys_and_timestamp(self):
        tables, fields, primary, references = self.run_on_copy(schema_info)
        for table in ("accounts", "import_batches", "events"):
            self.assertIn(tables[table], primary, table)
        for table in ("accounts", "import_batches"):
            self.assertIn(tables[table], {ref for ref, _ in references}, table)
        self.assertEqual(fields["timestamp"][1], "timestamp")

    def test_blank_and_unknown_targets(self):
        async def tally(db):
            with tempfile.TemporaryFile() as output:
                await db.copy_from_table("events", columns=("action_target",), output=output)
                output.seek(0)
                return Counter(row[:-1].decode() for row in output if row in (b"\n", b"unknown\n"))
        self.assertEqual(self.run_on_copy(tally), self.targets)

    def test_q1_top_ten_accounts(self):
        rows = self.run_on_copy(pg.report, "q1_warnings.sql")
        self.assertEqual(len(rows), 10)
        self.assertEqual(len({r["account_id"] for r in rows}), 10)
        counts = [r["warning_count"] for r in rows]
        self.assertEqual(counts, sorted(self.warnings.values(), reverse=True)[:10])
        self.assertEqual(counts, [self.warnings[r["account_id"]] for r in rows])

    def test_q2_exact_sign_in_ids(self):
        rows = self.run_on_copy(pg.report, "q2_signins.sql")
        expected = {m.sign_in.event_id for m in self.matches}
        self.assertEqual(len(expected), 790)
        self.assertEqual(len(rows), 790)
        actual = {row["sign_in_event_id"] for row in rows}
        self.assertEqual(len(actual), 790)
        self.assertEqual(len(expected ^ actual), 0, "Q2 event IDs differ from the Python reference")

    def test_q3_dates_counts_and_seven_day_averages(self):
        rows = self.run_on_copy(pg.report, "q3_daily.sql")
        start = self.period.start.date()
        end = (self.period.stop - timedelta(seconds=1)).date()
        by_day = Counter(m.sign_in.timestamp.date() for m in self.matches)
        self.assertEqual(len(rows), (end - start).days + 1)
        counts = []
        for i, row in enumerate(rows):
            day = start + timedelta(days=i)
            self.assertEqual(row["day"], day)
            self.assertEqual(row["sign_in_count"], by_day[day])
            counts.append(by_day[day])
            window = counts[-7:]
            self.assertAlmostEqual(float(row["avg_7d"]), sum(window) / len(window), delta=0.005001)

    def test_index_on_account_and_time(self):
        async def check(db):
            tables, fields, _, references = await schema_info(db)
            before = await event_indexes(db, tables["events"])
            transaction = db.transaction()
            await transaction.start()
            try:
                await db.execute(pg.read_sql("indexes.sql"))
                after = await event_indexes(db, tables["events"])
            finally:
                await transaction.rollback()
            for target, key in references:
                if target == tables["accounts"]:
                    prefix = (*key, fields["timestamp"][0])
                    if any(after[i][:len(prefix)] == prefix for i in after.keys() - before.keys()):
                        return True
            return False
        self.assertTrue(self.run_on_copy(check), "Expected a new account and time index on events")

"""Load the verified IAM-UEBA release and run the PostgreSQL reports."""

import argparse
import asyncio
from contextlib import asynccontextmanager, contextmanager
import csv
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from secops_lab import iam


SOURCE = ROOT / "data/raw/events.csv"
SQL_DIR = ROOT / "sql/postgres"
PASSWORD_FILE = ROOT / "private/postgres.env"
REPORTS = ("q1_warnings.sql", "q2_signins.sql", "q3_daily.sql")


def compose(*args):
    subprocess.run(["docker", "compose", *args], cwd=ROOT, check=True)


def start():
    PASSWORD_FILE.parent.mkdir(mode=0o700, exist_ok=True)
    try:
        fd = os.open(PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(f"POSTGRES_PASSWORD={secrets.token_hex(32)}\n")
    compose("up", "-d", "--wait", "postgres")


@asynccontextmanager
async def connection(database="iam"):
    import asyncpg

    key, _, password = PASSWORD_FILE.read_text(encoding="utf-8").strip().partition("=")
    if key != "POSTGRES_PASSWORD" or not password:
        raise ValueError("Invalid PostgreSQL credentials file")
    db = await asyncpg.connect(host="127.0.0.1", port=55432, database=database,
                               user="iam", password=password, timeout=5)
    try:
        yield db
    finally:
        await db.close()


@contextmanager
def scratch_database():
    """Never reuse the working database for tests or plan comparisons."""
    name = f"iam_check_{uuid.uuid4().hex}"
    compose("exec", "-T", "postgres", "createdb", "-U", "iam", name)
    try:
        yield name
    finally:
        compose("exec", "-T", "postgres", "dropdb", "-U", "iam", name)


def read_sql(filename):
    path = SQL_DIR / filename
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"Empty SQL file: {path.name}")
    return text


@contextmanager
def verified_csv(source):
    with source.open("rb") as stream:
        before = os.fstat(stream.fileno())
        digest = hashlib.md5(usedforsecurity=False)
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        if digest.hexdigest() != iam.EVENTS_MD5:
            raise ValueError("IAM-UEBA v1 checksum mismatch")
        stream.seek(0)
        if tuple(next(csv.reader([stream.readline().decode("utf-8")]))) != iam.COLUMNS:
            raise ValueError("Unexpected IAM-UEBA v1 CSV header")
        stream.seek(0)
        yield stream
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("The CSV changed during import")


async def load(db, source=SOURCE):
    schema = read_sql("schema.sql")
    transfer = read_sql("load.sql")
    async with db.transaction():
        with verified_csv(source) as stream:
            await db.execute(schema)
            status = await db.copy_to_table(
                "staging_events", source=stream, columns=iam.COLUMNS, header=True,
                format="csv", encoding="UTF8", force_not_null=iam.COLUMNS,
            )
            if status != f"COPY {iam.EVENT_COUNT}":
                raise ValueError(f"Expected {iam.EVENT_COUNT:,} staged events, got {status}")
        await db.execute(transfer)


async def report(db, filename):
    async with db.transaction(readonly=True):
        return await db.fetch(read_sql(filename))


async def run(args):
    async with connection() as db:
        await load(db, args.csv_file)
        print(f"Imported {iam.EVENT_COUNT:,} source records.")
        if args.indexes:
            async with db.transaction():
                await db.execute(read_sql("indexes.sql"))
        if not args.load_only:
            for filename in REPORTS:
                rows = await report(db, filename)
                print(f"{filename}: {len(rows):,} rows")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=SOURCE)
    parser.add_argument("--start", action="store_true", help="Start the local database and exit")
    parser.add_argument("--load-only", action="store_true", help="Skip the three reports")
    parser.add_argument("--indexes", action="store_true", help="Run indexes.sql after loading")
    args = parser.parse_args(argv)
    if args.start:
        start()
    else:
        asyncio.run(run(args))


if __name__ == "__main__":
    main()

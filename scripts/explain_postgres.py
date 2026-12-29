"""Save Q2 execution plans on the same import before and after indexing."""

import asyncio
import json
from pathlib import Path
import sys
import tempfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import load_postgres as pg


async def compare(db, query, indexes):
    async def plan():
        async with db.transaction(readonly=True):
            statement = await db.prepare(query)
            return await statement.explain(analyze=True)

    before = await plan()
    async with db.transaction():
        await db.execute(indexes)
    return before, await plan()


def save(plans, directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(dir=directory, prefix="q2-"))
    for label, plan in zip(("before", "after"), plans, strict=True):
        (run / f"{label}.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return run


async def main():
    query = pg.read_sql("q2_signins.sql")
    indexes = pg.read_sql("indexes.sql")
    with pg.scratch_database() as database:
        async with pg.connection(database) as db:
            await pg.load(db)
            pg.compose("exec", "-T", "postgres", "vacuumdb", "-U", "iam",
                       "--analyze-only", "--quiet", database)
            plans = await compare(db, query, indexes)

    run = save(plans, pg.ROOT / "reports/runs/postgres")
    print(f"Saved Q2 EXPLAIN ANALYZE plans in {run}")


if __name__ == "__main__":
    asyncio.run(main())

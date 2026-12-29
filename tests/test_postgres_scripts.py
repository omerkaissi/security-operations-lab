"""Offline checks for the PostgreSQL runner and plan capture."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, call, patch, sentinel

from scripts import explain_postgres as explain
from scripts import load_postgres as pg
from secops_lab import iam


class PostgresScriptTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = MagicMock()
        self.db.execute = AsyncMock()
        self.db.copy_to_table = AsyncMock()
        self.read = self.enterContext(patch.object(pg, "read_sql",
                                                  side_effect=[sentinel.schema, sentinel.transfer]))

    def source(self):
        path = self.root / "input.csv"
        rows = []
        for n, target in enumerate(("", "unknown"), 1):
            fields = {"event_id": str(n), "timestamp": "2024-01-01T00:00:00", "action_target": target}
            rows.append(",".join(fields.get(k, "") for k in iam.COLUMNS))
        data = ("\n".join([",".join(iam.COLUMNS), *rows]) + "\n").encode()
        path.write_bytes(data)
        self.enterContext(patch.object(iam, "EVENTS_MD5", hashlib.md5(data, usedforsecurity=False).hexdigest()))
        self.enterContext(patch.object(iam, "EVENT_COUNT", 2))
        return path

    async def test_stream_original_fields_and_run_files_in_order(self):
        source = self.source()

        async def copy(table, **options):
            self.assertEqual(self.db.execute.await_args_list, [call(sentinel.schema)])
            self.assertEqual(table, "staging_events")
            self.assertEqual(options["source"].read(), source.read_bytes())
            self.assertEqual(options["columns"], iam.COLUMNS)
            self.assertEqual(options["force_not_null"], iam.COLUMNS)
            self.assertTrue(options["header"])
            return "COPY 2"

        self.db.copy_to_table.side_effect = copy
        await pg.load(self.db, source)
        self.assertEqual(self.read.call_args_list, [call("schema.sql"), call("load.sql")])
        self.assertEqual(self.db.execute.await_args_list, [call(sentinel.schema), call(sentinel.transfer)])

    async def test_bad_checksum_stops_before_execution(self):
        source = self.source()
        source.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            await pg.load(self.db, source)
        self.db.execute.assert_not_awaited()
        self.db.copy_to_table.assert_not_awaited()

    async def test_partial_copy_stops_before_transfer(self):
        self.db.copy_to_table.return_value = "COPY 1"
        with self.assertRaisesRegex(ValueError, "staged events"):
            await pg.load(self.db, self.source())
        self.db.execute.assert_awaited_once_with(sentinel.schema)

    async def test_fresh_statement_for_each_analyzed_plan(self):
        self.db.prepare = AsyncMock()
        first, second = [{"Execution Time": 1.2}], [{"Execution Time": 0.8}]
        self.db.prepare.return_value.explain.side_effect = [first, second]
        plans = await explain.compare(self.db, sentinel.query, sentinel.indexes)
        relevant = [c for c in self.db.mock_calls if c[0].startswith(("prepare", "execute"))]
        self.assertEqual(relevant, [
            call.prepare(sentinel.query), call.prepare().explain(analyze=True),
            call.execute(sentinel.indexes),
            call.prepare(sentinel.query), call.prepare().explain(analyze=True),
        ])
        folder = explain.save(plans, self.root)
        self.assertEqual(json.loads((folder / "before.json").read_text()), first)
        self.assertEqual(json.loads((folder / "after.json").read_text()), second)
        self.assertNotEqual(explain.save(plans, self.root), folder)

    def test_cleanup_after_error_never_targets_the_working_database(self):
        with patch.object(pg, "compose") as compose:
            with self.assertRaises(RuntimeError):
                with pg.scratch_database() as name:
                    self.assertNotEqual(name, "iam")
                    raise RuntimeError
        self.assertEqual(compose.call_args_list, [
            call("exec", "-T", "postgres", "createdb", "-U", "iam", name),
            call("exec", "-T", "postgres", "dropdb", "-U", "iam", name),
        ])

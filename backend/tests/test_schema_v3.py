"""Schema 3: the grouping key column, its index, and the search index.

All of it is additive.  The search index is created only after a startup
probe proved that this SQLite can build it (a temporary contentless FTS5
table); when the probe fails nothing is created, search keeps substring
matching, and an index another build left behind is not touched.  No
trigger ties the index to the events table, so ingest and purge never
depend on it.
"""
import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import database, search
from app.database import init_db


def failing_probe():
    """A probe statement that fails the way a build without FTS5 does."""
    return mock.patch.object(
        search, "PROBE_SQL", "CREATE VIRTUAL TABLE temp.eh_search_probe USING no_such_module(x)"
    )


class SchemaCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "events.db")
        old_path = database.DB_PATH
        database.DB_PATH = self.path
        saved_state = dict(search.state)

        def restore():
            database.DB_PATH = old_path
            search.state.clear()
            search.state.update(saved_state)

        self.addCleanup(restore)

    def query(self, sql, params=()):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()


class FreshDatabaseTest(SchemaCase):
    def test_columns_index_and_search_table(self):
        asyncio.run(init_db())
        columns = {row[1] for row in self.query("PRAGMA table_info(events)")}
        self.assertIn("group_key", columns)
        indexed = [row[2] for row in self.query("PRAGMA index_info(idx_events_ts_group)")]
        self.assertEqual(indexed, ["ts_utc", "group_key", "benign_rule_id"])
        sql = self.query("SELECT sql FROM sqlite_master WHERE name = 'events_fts'")[0][0]
        for option in ("fts5(message", "content=''", "contentless_delete=1",
                       "unicode61 remove_diacritics 2", "detail=full"):
            self.assertIn(option, sql)
        self.assertEqual(self.query("PRAGMA user_version")[0][0], 3)
        self.assertEqual(database.SCHEMA_VERSION, 3)
        self.assertTrue(search.state["available"])

    def test_no_trigger_on_events(self):
        # The search index is kept by the application, never by a trigger on
        # events (a broken index must not reject ingest). Other tables may
        # carry triggers: the triage history's append-only guards do.
        asyncio.run(init_db())
        self.assertEqual(self.query(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'events'"), [])

    def test_startup_logs_the_sqlite_version(self):
        with self.assertLogs("app.search", level="INFO") as logs:
            asyncio.run(init_db())
        self.assertTrue(any(sqlite3.sqlite_version in line for line in logs.output))

    def test_init_runs_twice(self):
        asyncio.run(init_db())
        asyncio.run(init_db())
        self.assertTrue(search.state["available"])


class ProbeFailureTest(SchemaCase):
    def test_nothing_is_created_and_search_falls_back(self):
        with failing_probe(), self.assertLogs("app.search", level="WARNING") as logs:
            asyncio.run(init_db())
        self.assertEqual(self.query("SELECT name FROM sqlite_master WHERE name LIKE 'events_fts%'"), [])
        self.assertFalse(search.state["available"])
        self.assertIn("no_such_module", search.state["reason"])
        self.assertTrue(any(sqlite3.sqlite_version in line for line in logs.output))
        # The rest of the schema is in place.
        columns = {row[1] for row in self.query("PRAGMA table_info(events)")}
        self.assertIn("group_key", columns)

    def test_an_index_left_by_another_build_is_left_alone(self):
        asyncio.run(init_db())
        conn = sqlite3.connect(self.path)
        conn.execute("INSERT INTO events_fts (rowid, message) VALUES (1, 'left behind')")
        conn.commit()
        conn.close()
        with failing_probe(), self.assertLogs("app.search", level="WARNING"):
            asyncio.run(init_db())
        self.assertFalse(search.state["available"])
        rows = self.query("SELECT rowid FROM events_fts WHERE events_fts MATCH 'behind'")
        self.assertEqual(rows, [(1,)])


if __name__ == "__main__":
    unittest.main()

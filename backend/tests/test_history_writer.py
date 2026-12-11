"""The history writer: append-only tables, the transaction helper, the head.

Only ``history.transaction`` can append.  It holds the write lock from the
first read, assigns gapless ids, refuses values of the wrong type, reads the
rows back and verifies them before the commit, and logs the new head only
after the commit succeeded.  Three triggers per table refuse every statement
that would change a stored row, REPLACE INTO included.
"""
import asyncio
import re
import sqlite3
import unittest
from unittest import mock

from app import database, history
from app import history_verify as hv
from app.database import get_db, init_db
from tests.api_case import ApiCase
from tests.test_history_chain import FIXTURE, finding_row

HEAD_LINE = re.compile(r"history-head chain=([0-9a-f]{32}) table=(\w+) id=(\d+) hash=([0-9a-f]{96})")


def rule_row(rule_id=1, **over):
    row = {"rule_id": rule_id, "version": 1, "actor": "bearer", "actor_address": "192.0.2.1",
           "change": "created", "name": "r", "note": "n", "match_json": "{}", "scope": "all",
           "computer": None, "mode": "shadow", "shadow_until": None, "expires_at": None, "enabled": 1}
    row.update(over)
    return row


def history_row(n=1, **over):
    row = finding_row(n, **over)
    row.pop("at")
    return row


async def append(rows, table="finding_history"):
    db = await get_db()
    try:
        async with history.transaction(db) as tx:
            await tx.append(table, rows)
    finally:
        await db.close()


class _HistoryCase(ApiCase):
    def setUp(self):
        super().setUp()
        saved = dict(history._STATE)
        self.addCleanup(lambda: history._STATE.update(saved))
        history._STATE.update(write_failures=0, last_write_failure=None, last_write_failure_at=None)

    def chain_id(self):
        rows = self.rows("SELECT value FROM app_settings WHERE key = 'history_chain_id'")
        return rows[0]["value"] if rows else None

    def verify(self):
        conn = sqlite3.connect(self.path)
        try:
            return hv.verify_connection(conn)
        finally:
            conn.close()


class SchemaTest(_HistoryCase):
    def test_columns_are_typed_and_match_the_frozen_format(self):
        fixture = sqlite3.connect(":memory:")
        fixture.executescript(FIXTURE.read_text(encoding="ascii"))
        for table in hv.TABLES:
            with self.subTest(table):
                columns = [(r["name"], r["type"], r["notnull"], r["dflt_value"], r["pk"])
                           for r in self.rows(f"PRAGMA table_info({table})")]
                self.assertEqual([c[0] for c in columns],
                                 ["id", *hv.column_names(table), "hash_v", "prev_hash", "row_hash"])
                self.assertTrue(all(c[1] in ("TEXT", "INTEGER") for c in columns))
                self.assertTrue(all(c[3] is None for c in columns))  # no defaults
                for name, kind, nullable in hv.V1_COLUMNS[table]:
                    declared = next(c for c in columns if c[0] == name)
                    self.assertEqual(declared[1], "INTEGER" if kind is int else "TEXT")
                    self.assertEqual(bool(declared[2]), not nullable, name)
                self.assertEqual(self.rows(f"PRAGMA foreign_key_list({table})"), [])
                self.assertEqual(columns, [tuple(r) for r in fixture.execute(
                    f"SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info('{table}')")])
                triggers = {r["name"] for r in self.rows(
                    "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?", (table,))}
                self.assertEqual(triggers, {f"{table}_{s}" for s in hv.TRIGGER_SUFFIXES})

    def test_a_second_start_creates_nothing_new(self):
        before = self.rows("SELECT type, name, sql FROM sqlite_master ORDER BY name")
        chain = self.chain_id()
        asyncio.run(init_db())
        self.assertEqual(self.rows("SELECT type, name, sql FROM sqlite_master ORDER BY name"), before)
        self.assertEqual(self.chain_id(), chain)
        self.assertTrue(hv.valid_chain_id(chain))


class AppendOnlyTest(_HistoryCase):
    def test_no_statement_changes_a_stored_row(self):
        asyncio.run(append([history_row(1)]))
        asyncio.run(append([rule_row()], "benign_rule_versions"))
        statements = {
            "UPDATE": "UPDATE {t} SET actor = 'x' WHERE id = 1",
            "DELETE": "DELETE FROM {t} WHERE id = 1",
            "upsert": "INSERT INTO {t} ({cols}) SELECT {cols} FROM {t} WHERE id = 1 "
                      "ON CONFLICT(id) DO UPDATE SET actor = 'x'",
            "INSERT OR IGNORE": "INSERT OR IGNORE INTO {t} ({cols}) SELECT {cols} FROM {t} WHERE id = 1",
            "INSERT OR REPLACE": "INSERT OR REPLACE INTO {t} ({cols}) SELECT {cols} FROM {t} WHERE id = 1",
            "REPLACE": "REPLACE INTO {t} ({cols}) SELECT {cols} FROM {t} WHERE id = 1",
        }
        for table in hv.TABLES:
            cols = ", ".join(["id", *hv.column_names(table), "hash_v", "prev_hash", "row_hash"])
            before = self.rows(f"SELECT * FROM {table}")
            for label, sql in statements.items():
                with self.subTest(table=table, statement=label):
                    with self.assertRaises(sqlite3.DatabaseError) as raised:
                        self.execute(sql.format(t=table, cols=cols))
                    self.assertIn("append-only", str(raised.exception))
            self.assertEqual(self.rows(f"SELECT * FROM {table}"), before)

    def test_a_writer_that_bypasses_the_helper_cannot_reuse_an_id(self):
        asyncio.run(append([history_row(1)]))
        cols = ", ".join(["id", *hv.column_names("finding_history"), "hash_v", "prev_hash", "row_hash"])
        with self.assertRaises(sqlite3.DatabaseError):
            self.execute(f"INSERT INTO finding_history ({cols}) SELECT {cols} FROM finding_history WHERE id = 1")


class WriterTest(_HistoryCase):
    def test_rows_get_gapless_ids_one_time_and_verify(self):
        with self.assertLogs("app.history", "INFO") as logs:
            asyncio.run(append([history_row(1), history_row(2)]))
            asyncio.run(append([history_row(3)]))
        rows = self.rows("SELECT id, finding_id, at, hash_v FROM finding_history ORDER BY id")
        self.assertEqual([(r["id"], r["finding_id"], r["hash_v"]) for r in rows], [(1, 1, 1), (2, 2, 1), (3, 3, 1)])
        self.assertEqual(rows[0]["at"], rows[1]["at"])  # one value per transaction
        self.assertRegex(rows[0]["at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
        self.assertEqual(self.verify()["result"], "ok")
        lines = [HEAD_LINE.search(line).groups() for line in logs.output if HEAD_LINE.search(line)]
        head = self.rows("SELECT id, row_hash FROM finding_history ORDER BY id DESC LIMIT 1")[0]
        self.assertEqual(lines[-1], (self.chain_id(), "finding_history", "3", head["row_hash"]))
        self.assertEqual([line[1] for line in lines], ["finding_history", "finding_history"])

    def test_a_wrong_type_is_refused_before_anything_is_written(self):
        bad = [history_row(1, finding_id="1"), history_row(1, note=5), history_row(1, actor=None),
               history_row(1, finding_id=True)]
        for row in bad:
            with self.subTest(row=row):
                with self.assertLogs("app.history", "ERROR"):
                    with self.assertRaises(TypeError):
                        asyncio.run(append([history_row(9), row]))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM finding_history"), 0)
        self.assertEqual(history._STATE["write_failures"], len(bad))
        self.assertIn("finding_history", history._STATE["last_write_failure"])

    def test_rows_must_carry_exactly_the_format_columns(self):
        for row in ({**history_row(1), "at": "2026-01-01T00:00:00.000000Z"},
                    {k: v for k, v in history_row(1).items() if k != "note"},
                    {**history_row(1), "extra": "x"}):
            with self.assertLogs("app.history", "ERROR"), self.assertRaises(TypeError):
                asyncio.run(append([row]))
        with self.assertLogs("app.history", "ERROR"), self.assertRaises(history.HistoryError):
            asyncio.run(append([history_row(1)], "events"))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM finding_history"), 0)

    def test_a_change_that_fails_after_the_append_leaves_no_row(self):
        self.execute("INSERT INTO findings (title) VALUES ('f')")

        async def run():
            db = await get_db()
            try:
                async with history.transaction(db) as tx:
                    await tx.append("finding_history", [history_row(1)])
                    await db.execute("UPDATE findings SET event_id = 999 WHERE id = 1")  # FK fails
            finally:
                await db.close()

        with self.assertRaises(sqlite3.IntegrityError):
            asyncio.run(run())
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM finding_history"), 0)

    def test_a_failed_commit_publishes_no_head(self):
        async def run():
            db = await get_db()
            try:
                with mock.patch.object(db, "commit", side_effect=sqlite3.OperationalError("disk I/O error")):
                    async with history.transaction(db) as tx:
                        await tx.append("finding_history", [history_row(1)])
            finally:
                await db.close()

        with self.assertLogs("app.history", "DEBUG") as logs:
            history.logger.debug("start")
            with self.assertRaises(sqlite3.OperationalError):
                asyncio.run(run())
        self.assertFalse(any("history-head" in line for line in logs.output))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM finding_history"), 0)

    def test_the_helper_needs_a_connection_without_a_transaction(self):
        async def run():
            db = await get_db()
            try:
                await db.execute("BEGIN")
                async with history.transaction(db):
                    pass
            finally:
                await db.close()

        with self.assertRaises(history.HistoryError):
            asyncio.run(run())


class ConcurrencyTest(_HistoryCase):
    def test_two_connections_appending_at_once_never_fork(self):
        async def writer(n, pause):
            db = await get_db()
            try:
                async with history.transaction(db) as tx:
                    head = await (await db.execute("SELECT COUNT(*) FROM finding_history")).fetchone()
                    await asyncio.sleep(pause)  # any await between the read and the append
                    await tx.append("finding_history", [history_row(n, note=f"saw {head[0]} rows")])
            finally:
                await db.close()

        async def run():
            await asyncio.gather(*(writer(n, 0.02) for n in range(1, 5)))

        asyncio.run(run())
        rows = self.rows("SELECT id, note FROM finding_history ORDER BY id")
        self.assertEqual([r["id"] for r in rows], [1, 2, 3, 4])
        self.assertEqual(sorted(r["note"] for r in rows), [f"saw {n} rows" for n in range(4)])
        self.assertEqual(self.verify()["result"], "ok")


class HeadTest(_HistoryCase):
    def test_an_empty_table_publishes_id_zero_and_its_genesis(self):
        chain = self.chain_id()
        heads = asyncio.run(self.read_heads())
        self.assertEqual(heads["chain_id"], chain)
        for table in hv.TABLES:
            self.assertEqual(heads[table], {"head_id": 0, "head_hash": hv.genesis(table, chain)})
        with self.assertLogs("app.history", "INFO") as logs:
            asyncio.run(init_db())
        lines = {m.group(2): m.groups() for m in map(HEAD_LINE.search, logs.output) if m}
        for table in hv.TABLES:
            self.assertEqual(lines[table], (chain, table, "0", hv.genesis(table, chain)))

    def test_a_malformed_stored_head_is_never_published(self):
        asyncio.run(append([history_row(1)]))
        for suffix in hv.TRIGGER_SUFFIXES:
            self.execute(f"DROP TRIGGER finding_history_{suffix}")
        forged = "ab" * 48 + chr(10) + "history-head chain=" + "cd" * 16 + " table=finding_history id=9"
        self.execute("UPDATE finding_history SET row_hash = ? WHERE id = 1", (forged,))
        self.assertEqual(asyncio.run(self.read_heads())["finding_history"],
                         {"head_id": None, "head_hash": None, "malformed": True})
        with self.assertLogs("app.history", "INFO") as logs:
            asyncio.run(init_db())
        lines = [line for line in logs.output if "table=finding_history" in line]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith("table=finding_history id=malformed hash=malformed"))

    async def read_heads(self):
        db = await get_db()
        try:
            return await history.read_heads(db)
        finally:
            await db.close()


class ChainIdTest(_HistoryCase):
    def test_never_regenerated_once_history_exists(self):
        asyncio.run(append([history_row(1)]))
        self.execute("DELETE FROM app_settings WHERE key = 'history_chain_id'")
        with self.assertLogs("app.history", "ERROR"):
            asyncio.run(init_db())
        self.assertIsNone(self.chain_id())
        self.assertIn("missing", history._STATE["chain_problem"])
        # A table that already has rows keeps growing; an empty one cannot start.
        asyncio.run(append([history_row(2)]))
        with self.assertLogs("app.history", "ERROR"), self.assertRaises(history.HistoryError):
            asyncio.run(append([rule_row()], "benign_rule_versions"))
        breaks = self.verify()["tables"]["finding_history"]["breaks"]
        self.assertEqual(breaks, [{"id": 1, "reason": "genesis_mismatch"}])

    def test_a_malformed_id_is_replaced_only_while_no_history_exists(self):
        self.execute("UPDATE app_settings SET value = 'nope' WHERE key = 'history_chain_id'")
        with self.assertLogs("app.history", "WARNING"):
            asyncio.run(init_db())
        self.assertTrue(hv.valid_chain_id(self.chain_id()))

    def test_the_settings_api_cannot_remove_it(self):
        from app.config import settings
        names = ("info_retention_days", "important_retention_days")
        saved = {name: getattr(settings, name) for name in names}
        self.addCleanup(lambda: [setattr(settings, k, v) for k, v in saved.items()])
        chain = self.chain_id()
        for days in (None, 30):
            response = self.client.put("/api/v1/config", json={"retention": {"raw_days": days}})
            self.assertIn(response.status_code, (200, 400), response.text)
        self.assertEqual(self.chain_id(), chain)


if __name__ == "__main__":
    unittest.main()

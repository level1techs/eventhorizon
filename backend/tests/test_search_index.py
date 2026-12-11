"""The search index follows the events table in the background.

One indexer adds rows above a mark kept in app_settings, in id order, with
INSERT OR REPLACE, so a repeated chunk is harmless and rows written without
it (before the upgrade, by an older build after a rollback, while it was
down) are caught up.  Purge removes the index rows of the events it deleted,
after its own commit and best effort.  An indexer failure is logged and
shown in authenticated health; ingest and purge never depend on the index.
"""
import asyncio
import sqlite3
import unittest
from unittest import mock

from app import housekeeping, search
from tests.api_case import ApiCase, event


class IndexCase(ApiCase):
    def setUp(self):
        super().setUp()
        saved = dict(search.state)
        self.addCleanup(lambda: (search.state.clear(), search.state.update(saved)))

    def index(self, **kwargs):
        kwargs.setdefault("pause", 0)
        return asyncio.run(search.index_pending(**kwargs))

    def matches(self, word):
        return [row["rowid"] for row in self.rows(
            "SELECT rowid FROM events_fts WHERE events_fts MATCH ? ORDER BY rowid", (word,))]

    def mark(self):
        rows = self.rows("SELECT value FROM app_settings WHERE key = ?", (search.MARK_KEY,))
        return int(rows[0]["value"]) if rows else None


class IndexerTest(IndexCase):
    def test_catches_up_after_rows_written_without_it(self):
        ids = self.ingest([event(message=f"needle number {n}") for n in range(5)])["ids"]
        self.assertEqual(self.matches("needle"), [])
        self.assertEqual(self.index(chunk=2), 5)
        self.assertEqual(self.matches("needle"), ids)
        self.assertEqual(self.mark(), ids[-1])
        # Rows an older build writes after a rollback are caught up from the mark.
        later = self.insert_event(message="needle from an older build")
        self.assertEqual(self.index(), 1)
        self.assertEqual(self.matches("needle"), ids + [later])
        self.assertEqual(self.index(), 0)

    def test_a_repeated_chunk_is_harmless(self):
        ids = self.ingest([event(message="twice indexed")] * 3)["ids"]
        self.index()
        self.execute("UPDATE app_settings SET value = '0' WHERE key = ?", (search.MARK_KEY,))
        self.assertEqual(self.index(), 3)
        self.assertEqual(self.matches("twice"), ids)
        self.execute("INSERT INTO events_fts (events_fts) VALUES ('integrity-check')")

    def test_rows_without_a_message_advance_the_mark(self):
        ids = self.ingest([event(message=""), event(message="")])["ids"]
        self.assertEqual(self.index(), 2)
        self.assertEqual(self.mark(), ids[-1])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events_fts_docsize"), 0)

    @mock.patch.object(search, "INDEX_LAG_TOLERANCE", 0)
    def test_progress_is_the_mark_against_the_newest_id(self):
        ids = self.ingest([event(message=f"m{n}") for n in range(4)])["ids"]
        progress = asyncio.run(search.progress())
        self.assertEqual((progress["mark"], progress["max_id"], progress["indexed_pct"],
                          progress["complete"]), (0, ids[-1], 0.0, False))
        self.execute("INSERT INTO app_settings (key, value) VALUES (?, ?)",
                     (search.MARK_KEY, str(ids[1])))
        self.assertEqual(asyncio.run(search.progress())["indexed_pct"], 50.0)
        self.index()
        done = asyncio.run(search.progress())
        self.assertEqual((done["indexed_pct"], done["complete"]), (100.0, True))

    def test_nothing_happens_without_fts5(self):
        self.ingest([event(message="not indexed")])
        search.state["available"] = False
        self.assertEqual(self.index(), 0)
        self.assertIsNone(self.mark())


class PurgeTest(IndexCase):
    def old_event(self, message, **columns):
        return self.insert_event(message=message, created_at="2020-01-01 00:00:00",
                                 evidence_class="standard", **columns)

    def test_purge_removes_the_index_rows_of_deleted_events(self):
        purged = [self.old_event("retention target") for _ in range(3)]
        held = self.old_event("retention target held")
        self.execute("INSERT INTO findings (event_id, title, status) VALUES (?, 'open one', 'open')", (held,))
        kept = self.ingest([event(message="retention target recent")])["ids"]
        self.index()
        self.assertEqual(self.matches("retention"), purged + [held] + kept)
        counts = asyncio.run(housekeeping.purge_old(14, 90, pause=0))
        self.assertEqual(counts["info"], 3)
        self.assertEqual(self.matches("retention"), [held] + kept)

    def test_index_cleanup_failure_never_fails_the_purge(self):
        purged = self.old_event("doomed")
        self.index()
        with mock.patch.object(search, "_forget_sql", "DELETE FROM no_such_table WHERE rowid = ?"), \
                self.assertLogs("app.search", level="WARNING"):
            counts = asyncio.run(housekeeping.purge_old(14, 90, pause=0))
        self.assertEqual(counts["info"], 1)
        self.assertEqual(self.rows("SELECT id FROM events WHERE id = ?", (purged,)), [])
        # The stale index row stays; ids are never reused.
        self.assertEqual(self.matches("doomed"), [purged])

    def test_forgetting_twice_or_never_indexed_ids_is_harmless(self):
        async def forget(ids):
            db = await search.get_db()
            try:
                await search.forget(db, ids)
            finally:
                await db.close()

        asyncio.run(forget([123456, 7]))
        asyncio.run(forget([123456, 7]))
        self.execute("INSERT INTO events_fts (events_fts) VALUES ('integrity-check')")


class IndexerHealthTest(IndexCase):
    def test_a_failure_is_logged_shown_in_health_and_cleared_by_a_success(self):
        self.ingest([event(message="before the failure")])
        with mock.patch.object(search, "_insert_sql", "INSERT INTO no_such_table VALUES (?, ?)"), \
                self.assertLogs("app.search", level="WARNING") as logs:
            self.assertFalse(asyncio.run(search.run_indexer_once()))
        self.assertTrue(any("no_such_table" in line for line in logs.output))
        self.assertIn("no_such_table", search.state["indexer_error"])
        health = self.client.get("/api/v1/health").json()
        check = next(c for c in health["checks"] if c["name"] == "search_index")
        self.assertEqual(check["status"], "warn")
        self.assertIn("no_such_table", check["detail"])
        self.assertIn("no_such_table", health["search"]["indexer_error"])
        # Ingest does not depend on the index.
        self.assertEqual(self.ingest([event(message="while it fails")])["inserted"], 1)
        self.assertTrue(asyncio.run(search.run_indexer_once()))
        self.assertEqual(search.state["indexer_error"], "")
        check = next(c for c in self.client.get("/api/v1/health").json()["checks"]
                     if c["name"] == "search_index")
        self.assertEqual(check["status"], "ok")

    def test_a_live_index_trailing_by_a_few_rows_counts_as_current(self):
        self.ingest([event(message="just arrived")])
        progress = asyncio.run(search.progress())
        self.assertEqual((progress["indexed_pct"], progress["complete"]), (0.0, True))

    @mock.patch.object(search, "INDEX_LAG_TOLERANCE", 0)
    def test_health_reports_progress_and_the_sqlite_version(self):
        self.ingest([event(message="a"), event(message="b")])
        health = self.client.get("/api/v1/health").json()
        self.assertEqual(health["search"]["mode"], "index")
        self.assertEqual(health["search"]["sqlite_version"], sqlite3.sqlite_version)
        self.assertEqual(health["search"]["indexed_pct"], 0.0)
        check = next(c for c in health["checks"] if c["name"] == "search_index")
        self.assertIn("0% indexed", check["detail"])
        self.index()
        check = next(c for c in self.client.get("/api/v1/health").json()["checks"]
                     if c["name"] == "search_index")
        self.assertEqual(check["status"], "ok")
        self.assertIn("up to date", check["detail"])

    def test_health_says_when_search_falls_back(self):
        search.state.update(available=False, reason="this SQLite cannot build the index: no fts5")
        health = self.client.get("/api/v1/health").json()
        self.assertEqual(health["search"]["mode"], "substring")
        check = next(c for c in health["checks"] if c["name"] == "search_index")
        self.assertEqual(check["status"], "warn")
        self.assertIn("no fts5", check["detail"])

    def test_anonymous_health_says_nothing_about_search(self):
        from app.config import settings
        from tests.api_case import ADMIN_TOKEN
        settings.auth_mode, settings.admin_token = "bearer", ADMIN_TOKEN
        body = self.client.get("/api/v1/health").json()
        self.assertEqual(set(body), {"status"})


if __name__ == "__main__":
    unittest.main()

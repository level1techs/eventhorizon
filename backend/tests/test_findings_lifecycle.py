"""Tests for finding lifecycle management (status, bulk actions, purge).

Run in the application image:

    docker run --rm \
      -v "$PWD/backend:/app" \
      --entrypoint python3 \
      windows-event-collector-eventhorizon -m unittest discover -s /app/tests -v
"""
import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path

import aiosqlite
from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import settings
from app.database import apply_finding_migrations, init_db
from app.main import app


LEGACY_FINDINGS_SQL = """
CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER REFERENCES events(id),
    finding_type TEXT,
    severity TEXT DEFAULT 'info',
    title TEXT,
    description TEXT,
    evidence_ids TEXT,
    ai_analysis TEXT,
    model_used TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);
"""


class FindingMigrationTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        database.DB_PATH = self.path

    async def asyncTearDown(self):
        database.DB_PATH = None
        self.tmp.cleanup()

    async def _open(self):
        db = await aiosqlite.connect(self.path)
        db.row_factory = aiosqlite.Row
        return db

    async def test_legacy_database_is_backfilled_and_migration_is_idempotent(self):
        db = await self._open()
        await db.executescript(LEGACY_FINDINGS_SQL)
        await db.executescript(
            """
            INSERT INTO findings (title) VALUES ('legacy one');
            INSERT INTO findings (title) VALUES ('legacy two');
            """
        )
        await db.commit()

        await apply_finding_migrations(db)
        await apply_finding_migrations(db)

        cols = {row["name"] for row in await (await db.execute("PRAGMA table_info(findings)")).fetchall()}
        self.assertEqual(
            cols,
            {
                "id",
                "event_id",
                "finding_type",
                "severity",
                "title",
                "description",
                "evidence_ids",
                "ai_analysis",
                "model_used",
                "created_at",
                "status",
                "acknowledged_at",
                "acknowledged_note",
                "updated_at",
            },
        )
        statuses = await (await db.execute("SELECT status FROM findings ORDER BY id")).fetchall()
        self.assertEqual([row["status"] for row in statuses], ["open", "open"])
        indexes = {
            row["name"]
            for row in await (await db.execute("PRAGMA index_list(findings)")).fetchall()
        }
        self.assertIn("idx_findings_status", indexes)
        await db.close()

    async def test_init_db_twice_on_fresh_database(self):
        await init_db()
        await init_db()

        db = await self._open()
        cols = {row["name"] for row in await (await db.execute("PRAGMA table_info(findings)")).fetchall()}
        self.assertIn("status", cols)
        self.assertIn("acknowledged_at", cols)
        self.assertIn("acknowledged_note", cols)
        self.assertIn("updated_at", cols)
        await db.close()


class FindingApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        database.DB_PATH = self.path
        self._old_auth_mode = settings.auth_mode
        settings.auth_mode = "none"
        auth_module.settings.auth_mode = "none"

        asyncio.run(init_db())
        conn = sqlite3.connect(self.path)
        conn.executescript(
            """
            INSERT INTO events (source_computer, channel, event_id, timestamp)
            VALUES ('TEST-PC', 'Security', 4625, '2026-12-10 00:00:00');
            INSERT INTO events (source_computer, channel, event_id, timestamp)
            VALUES ('TEST-PC', 'Security', 4688, '2026-12-10 00:00:00');
            """
        )
        conn.commit()
        conn.close()

        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        settings.auth_mode = self._old_auth_mode
        auth_module.settings.auth_mode = self._old_auth_mode
        database.DB_PATH = None
        self.tmp.cleanup()

    def _insert_finding(self, title="test finding", status="open", created_at=None):
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO findings (event_id, finding_type, severity, title, status, created_at)
               VALUES (1, 'security', 'high', ?, ?, COALESCE(?, datetime('now')))""",
            (title, status, created_at),
        )
        finding_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return finding_id

    def _count(self, sql, params=()):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute(sql, params).fetchone()[0]
        finally:
            conn.close()

    # --- PATCH ---------------------------------------------------------

    def test_patch_transitions_and_note(self):
        finding_id = self._insert_finding()

        response = self.client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"status": "acknowledged", "note": "triaged by analyst"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "acknowledged")
        self.assertIsNotNone(body["acknowledged_at"])
        self.assertEqual(body["acknowledged_note"], "triaged by analyst")
        self.assertIsNotNone(body["updated_at"])

        response = self.client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"status": "resolved"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "resolved")
        self.assertEqual(body["acknowledged_note"], "triaged by analyst")
        self.assertIsNotNone(body["acknowledged_at"])

        response = self.client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"status": "open"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "open")
        self.assertIsNone(body["acknowledged_at"])
        self.assertIsNone(body["acknowledged_note"])

    def test_patch_rejects_invalid_status(self):
        finding_id = self._insert_finding()
        response = self.client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"status": "deleted-ish"},
        )
        self.assertEqual(response.status_code, 400, response.text)

    def test_patch_missing_finding_is_404(self):
        response = self.client.patch(
            "/api/v1/findings/99999",
            json={"status": "acknowledged"},
        )
        self.assertEqual(response.status_code, 404, response.text)

    # --- list ----------------------------------------------------------

    def test_list_returns_status_counts_and_filters(self):
        self._insert_finding("open one", "open")
        self._insert_finding("ack one", "acknowledged")
        self._insert_finding("resolved one", "resolved")
        self._insert_finding("fp one", "false_positive")

        response = self.client.get("/api/v1/findings")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(
            body["status_counts"],
            {"open": 1, "acknowledged": 1, "resolved": 1, "false_positive": 1},
        )
        self.assertEqual(len(body["items"]), 4)

        response = self.client.get("/api/v1/findings", params={"status": "resolved"})
        body = response.json()
        self.assertEqual(len(body["items"]), 1)
        self.assertEqual(body["items"][0]["status"], "resolved")
        # Counts remain global so the tabs stay useful while filtering.
        self.assertEqual(body["status_counts"]["open"], 1)

        response = self.client.get("/api/v1/findings", params={"status": "bogus"})
        self.assertEqual(response.status_code, 400, response.text)

    # --- bulk ----------------------------------------------------------

    def test_bulk_each_action_and_cap(self):
        ids = [self._insert_finding(f"bulk {i}") for i in range(4)]

        response = self.client.post(
            "/api/v1/findings/bulk",
            json={"ids": ids[:2], "action": "acknowledge", "note": "batch triage"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"updated": 2})
        self.assertEqual(
            self._count("SELECT COUNT(*) FROM findings WHERE status = 'acknowledged'"), 2
        )
        self.assertEqual(
            self._count(
                "SELECT COUNT(*) FROM findings WHERE acknowledged_note = 'batch triage'"
            ),
            2,
        )

        for action, expected in (
            ("resolve", "resolved"),
            ("false_positive", "false_positive"),
            ("reopen", "open"),
        ):
            response = self.client.post(
                "/api/v1/findings/bulk",
                json={"ids": ids[:2], "action": action},
            )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json(), {"updated": 2})
            self.assertEqual(
                self._count(
                    "SELECT COUNT(*) FROM findings WHERE id IN (?, ?) AND status = ?",
                    (*ids[:2], expected),
                ),
                2,
            )

        response = self.client.post(
            "/api/v1/findings/bulk",
            json={"ids": ids[2:], "action": "delete"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"deleted": 2})
        self.assertEqual(self._count("SELECT COUNT(*) FROM findings"), 2)
        # Delete never touches events.
        self.assertEqual(self._count("SELECT COUNT(*) FROM events"), 2)

        response = self.client.post(
            "/api/v1/findings/bulk",
            json={"ids": list(range(1, 1002)), "action": "acknowledge"},
        )
        self.assertEqual(response.status_code, 400, response.text)

        response = self.client.post(
            "/api/v1/findings/bulk",
            json={"ids": ids[:1], "action": "bogus"},
        )
        self.assertEqual(response.status_code, 400, response.text)

    # --- purge ---------------------------------------------------------

    def test_purge_dry_run_and_delete_only_matching(self):
        old_resolved = self._insert_finding(
            "old resolved", "resolved", "2020-01-01 00:00:00"
        )
        old_fp = self._insert_finding(
            "old false positive", "false_positive", "2020-01-01 00:00:00"
        )
        old_open = self._insert_finding("old open", "open", "2020-01-01 00:00:00")
        new_resolved = self._insert_finding("new resolved", "resolved")

        response = self.client.post(
            "/api/v1/findings/purge",
            json={
                "older_than_days": 30,
                "status": ["resolved", "false_positive"],
                "dry_run": True,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertTrue(body["dry_run"])
        self.assertEqual(body["deleted"], 0)
        self.assertEqual(body["matched"], 2)
        self.assertEqual(self._count("SELECT COUNT(*) FROM findings"), 4)

        response = self.client.post(
            "/api/v1/findings/purge",
            json={
                "older_than_days": 30,
                "status": ["resolved", "false_positive"],
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["deleted"], 2)
        remaining = self._count("SELECT COUNT(*) FROM findings")
        self.assertEqual(remaining, 2)
        self.assertEqual(
            self._count("SELECT COUNT(*) FROM findings WHERE id = ?", (old_open,)), 1
        )
        self.assertEqual(
            self._count("SELECT COUNT(*) FROM findings WHERE id = ?", (new_resolved,)), 1
        )
        self.assertEqual(
            self._count(
                "SELECT COUNT(*) FROM findings WHERE id IN (?, ?)",
                (old_resolved, old_fp),
            ),
            0,
        )
        # Purge never touches events.
        self.assertEqual(self._count("SELECT COUNT(*) FROM events"), 2)

        response = self.client.post(
            "/api/v1/findings/purge",
            json={"older_than_days": 0, "status": ["resolved"]},
        )
        self.assertEqual(response.status_code, 400, response.text)

        response = self.client.post(
            "/api/v1/findings/purge",
            json={"older_than_days": 30, "status": ["bogus"]},
        )
        self.assertEqual(response.status_code, 400, response.text)


if __name__ == "__main__":
    unittest.main()

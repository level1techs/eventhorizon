"""Housekeeping keeps evidence: no repetition collapse, purge isolated, bound values.

The hourly collapse used to keep one row per content-free signature and hour
and delete the rest, so thirty distinct failed logons became one row and an
open finding lost its anchor.  It is gone: the loop only purges by age, and
the old endpoint answers "disabled" without deleting anything.
"""
import asyncio
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database, housekeeping
from app.config import settings
from app.database import init_db
from app.housekeeping import purge_old
from app.main import app

# An hour before the run, so "recent" rows stay inside every retention window
# whenever the suite runs (a fixed date aged out of the 14-day tier).
HOUR = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
HOSTILE = (
    "x' OR 1=1 --\"",
    "x\" OR 1=1 --'",
    "PC-A' OR '1'='1",
    "x'); DELETE FROM events; --",
    "x\\' OR 1=1 --\"",
)
ODD_NAMES = ("O'Brien-PC", 'Q"uote-PC', "back\\slash-PC", "Zürich-PC")


class _DbCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._old_db_path = database.DB_PATH
        self._old_url = settings.database_url
        self._old_auth_mode = settings.auth_mode
        database.DB_PATH = self.path
        settings.database_url = f"sqlite+aiosqlite:///{self.path}"
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        asyncio.run(init_db())
        self.conn = sqlite3.connect(self.path)

    def tearDown(self):
        self.conn.close()
        database.DB_PATH = self._old_db_path
        settings.database_url = self._old_url
        settings.auth_mode = auth_module.settings.auth_mode = self._old_auth_mode
        self.tmp.cleanup()

    def _insert(self, host, level, count, channel="System", event_id=7036,
                message=None, created_at=HOUR):
        # Rows carry the evidence class ingest would give them.
        klass = "evidence" if channel == "Security" else "standard"
        ids = []
        for n in range(count):
            cur = self.conn.execute(
                "INSERT INTO events (source_computer, channel, event_id, provider_name, level,"
                " message, parsed_json, created_at, evidence_class)"
                " VALUES (?, ?, ?, 'SCM', ?, ?, '{}', ?, ?)",
                (host, channel, event_id, level,
                 message if message is not None else f"{channel} {event_id} #{n}", created_at,
                 klass),
            )
            ids.append(cur.lastrowid)
        self.conn.commit()
        return ids

    def _count(self, where="1=1", params=()):
        return self.conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]


class CollapseRemovedTest(_DbCase):
    def setUp(self):
        super().setUp()
        # Thirty distinct failed logons in one ingest hour, an open finding on
        # one of them, and identical routine service messages.
        self.logons = self._insert("PC1", "info", 30, channel="Security", event_id=4625)
        self.anchor = self.logons[16]
        self.conn.execute(
            "INSERT INTO findings (event_id, title, status, evidence_ids) VALUES (?, 'brute force', 'open', ?)",
            (self.anchor, "[%d, %d]" % (self.logons[3], self.logons[4])),
        )
        self._insert("PC1", "info", 5, message="The service entered the running state.")
        self.conn.commit()

    def test_housekeeping_pass_deletes_nothing_recent(self):
        before = self._count()
        result = asyncio.run(housekeeping.run_pass(info_days=14, important_days=90))
        self.assertNotIn("collapse", result)
        self.assertEqual(self._count(), before)
        self.assertEqual(self._count("event_id = 4625"), 30)
        anchor = self.conn.execute("SELECT event_id FROM findings").fetchone()[0]
        self.assertEqual(anchor, self.anchor)

    def test_collapse_endpoint_is_disabled_and_deletes_nothing(self):
        before = self._count()
        client = TestClient(app)
        try:
            for params in ({}, {"dry_run": "true"}, {"source_computer": "PC1"}):
                response = client.post("/api/v1/housekeeping/collapse", params=params)
                self.assertEqual(response.status_code, 200)
                body = response.json()
                self.assertEqual(body["status"], "disabled")
                self.assertEqual(body["repeats_deleted"], 0)
        finally:
            client.close()
        self.assertEqual(self._count(), before)

    def test_module_has_no_collapse(self):
        self.assertFalse(hasattr(housekeeping, "collapse_repeats"))

    def test_purge_failure_is_reported_and_does_not_raise(self):
        async def broken(**_kwargs):
            raise RuntimeError("disk on fire")

        with mock.patch.object(housekeeping, "purge_old", broken):
            result = asyncio.run(housekeeping.run_pass())
        self.assertIn("disk on fire", result["purge_error"])
        self.assertEqual(self._count("event_id = 4625"), 30)


class PurgeBoundValueTest(_DbCase):
    """source_computer reaches the purge as a bound value, never as SQL text."""

    OLD = "2020-01-01 00:00:00"

    def setUp(self):
        super().setUp()
        for host in ("PC-A", "PC-B", *ODD_NAMES):
            self._insert(host, "info", 3, created_at=self.OLD)
        self._insert("PC-A", "warning", 2, created_at=self.OLD)

    def test_scoped_purge_only_touches_that_host(self):
        result = asyncio.run(purge_old(14, 90, source_computer="PC-A"))
        self.assertEqual(result["info"], 3)
        self.assertEqual(self._count("source_computer = 'PC-A'"), 0)
        self.assertEqual(self._count("source_computer = 'PC-B'"), 3)

    def test_dry_run_counts_without_deleting(self):
        before = self._count()
        result = asyncio.run(purge_old(14, 90, source_computer="PC-A", dry_run=True))
        self.assertEqual((result["info"], result["important"]), (3, 2))
        self.assertEqual(self._count(), before)

    def test_hostile_source_computer_matches_nothing(self):
        before = self._count()
        for value in HOSTILE:
            with self.subTest(value=value):
                dry = asyncio.run(purge_old(14, 90, source_computer=value, dry_run=True))
                self.assertEqual((dry["info"], dry["important"]), (0, 0))
                asyncio.run(purge_old(14, 90, source_computer=value))
                self.assertEqual(self._count(), before)

    def test_names_with_quotes_backslashes_and_non_ascii_match(self):
        for host in ODD_NAMES:
            with self.subTest(host=host):
                result = asyncio.run(purge_old(14, 90, source_computer=host))
                self.assertEqual(result["info"], 3)
                self.assertEqual(self._count("source_computer = ?", (host,)), 0)


if __name__ == "__main__":
    unittest.main()

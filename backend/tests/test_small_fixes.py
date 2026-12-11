"""Small fixes: /analyze closes its connection, findings anchor on event_id, one URL parser.

* /analyze opened a database connection before parsing the body; a bad
  body, a non-numeric finding id or an empty event set left the connection
  (a worker thread and three file handles) open until the process exited.
* A finding's anchor_event was the lowest evidence id rather than its own
  event_id, and evidence that retention had deleted vanished silently.
* Housekeeping parsed WELC_DATABASE_URL differently from the app: a
  sqlite:/// URL failed in housekeeping (so retention never ran) and an
  unrecognized URL made the app fall back to data/events.db silently.
"""
import asyncio
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database, housekeeping
from app.config import settings
from app.database import init_db
from app.main import app
from app.routers import analysis as analysis_module


class _Case(unittest.TestCase):
    NAMES = ("auth_mode", "database_url", "llm_enabled", "llm_endpoint")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._saved = {n: getattr(settings, n) for n in self.NAMES}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = self.path
        settings.database_url = f"sqlite+aiosqlite:///{self.path}"
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        asyncio.run(init_db())
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()


class AnalyzeConnectionTest(_Case):
    def test_every_early_exit_closes_the_connection(self):
        settings.llm_enabled = True
        settings.llm_endpoint = "http://llm.test/v1"
        opened, closed = [], []
        real_get_db = analysis_module.get_db

        async def tracking_get_db():
            db = await real_get_db()
            opened.append(db)
            real_close = db.close

            async def close():
                closed.append(db)
                await real_close()

            db.close = close
            return db

        bodies = [
            ("not json", 400),
            (json.dumps({"finding_id": "abc"}), 404),
            (json.dumps({"event_ids": []}), 404),
            (json.dumps({"computer": "nobody"}), 404),
            (json.dumps({"event_id": 999}), 404),
        ]
        with mock.patch.object(analysis_module, "get_db", tracking_get_db):
            for body, status in bodies:
                with self.subTest(body=body):
                    response = self.client.post("/api/v1/analyze", content=body,
                                                headers={"content-type": "application/json"})
                    self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(len(opened), len(closed))


class FindingAnchorTest(_Case):
    def setUp(self):
        super().setUp()
        conn = sqlite3.connect(self.path)
        self.ids = [conn.execute(
            "INSERT INTO events (source_computer, level, message) VALUES (?, 'info', ?)",
            (host, f"event {n}")).lastrowid for n, host in enumerate(("PC-A", "PC-B", "PC-C"))]
        conn.execute("INSERT INTO findings (event_id, title, evidence_ids) VALUES (?, 'anchored', ?)",
                     (self.ids[2], json.dumps([self.ids[0], self.ids[1], self.ids[2], 99999])))
        conn.execute("INSERT INTO findings (event_id, title, evidence_ids) VALUES (NULL, 'purged', ?)",
                     (json.dumps([self.ids[1]]),))
        conn.commit()
        conn.close()

    def finding(self, title):
        items = self.client.get("/api/v1/findings").json()["items"]
        return next(f for f in items if f["title"] == title)

    def test_anchor_is_the_findings_own_event(self):
        finding = self.finding("anchored")
        self.assertEqual(finding["anchor_event"]["id"], self.ids[2])
        self.assertEqual(finding["computer"], "PC-C")
        self.assertEqual([e["id"] for e in finding["evidence"]], self.ids)

    def test_missing_evidence_is_reported(self):
        self.assertEqual(self.finding("anchored")["missing_evidence_ids"], ["99999"])

    def test_a_finding_without_an_anchor_has_none(self):
        finding = self.finding("purged")
        self.assertIsNone(finding["anchor_event"])
        self.assertEqual(finding["computer"], "PC-B")
        self.assertEqual(finding["missing_evidence_ids"], [])


class DatabaseUrlTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._old_db_path = database.DB_PATH
        self._old_url = settings.database_url

    def tearDown(self):
        database.DB_PATH = self._old_db_path
        settings.database_url = self._old_url
        self.tmp.cleanup()

    def test_one_parser(self):
        parse = database.db_path_from_url
        self.assertEqual(parse("sqlite+aiosqlite:///data/events.db"), "data/events.db")
        self.assertEqual(parse("sqlite+aiosqlite:////data/events.db"), "/data/events.db")
        self.assertEqual(parse("sqlite:////data/events.db"), "/data/events.db")
        for bad in ("postgres://db/events", "data/events.db", "sqlite+aiosqlite:///", ""):
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    parse(bad)

    def test_unknown_url_stops_instead_of_using_another_file(self):
        database.DB_PATH = None
        settings.database_url = "postgres://db/events"
        with self.assertRaises(ValueError):
            asyncio.run(database.get_db_path())

    def test_housekeeping_uses_the_apps_file(self):
        path = os.path.join(self.tmp.name, "plain.db")
        database.DB_PATH = None
        settings.database_url = f"sqlite:///{path}"
        asyncio.run(init_db())
        conn = sqlite3.connect(path)
        conn.execute("INSERT INTO events (source_computer, level, evidence_class, created_at) "
                     "VALUES ('PC1', 'info', 'standard', '2020-01-01 00:00:00')")
        conn.commit()
        conn.close()
        result = asyncio.run(housekeeping.purge_old(14, 90, pause=0))
        self.assertEqual(result["info"], 1)
        conn = sqlite3.connect(path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        conn.close()


if __name__ == "__main__":
    unittest.main()

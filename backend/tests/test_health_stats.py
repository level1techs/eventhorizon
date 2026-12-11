"""Truthful signals: health reports real failures, /stats is cheap, /config tells the UI.

Health used to answer 200 {"status": "error"} on a database failure (the
container healthcheck only fails on non-2xx), and the authenticated payload
carried fixed values (db_writable, volume_mounted, queue_depth = 0) that the
UI displayed as facts.
"""
import asyncio
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import auth, database
from app.config import settings
from app.database import init_db
from app.main import app
from app.routers import config as config_router

SAVED = (
    "auth_mode", "admin_token", "admin_user", "admin_password", "storage_dir",
    "ingest_token", "api_docs", "llm_enabled", "llm_endpoint", "llm_api_key",
)


class _AppTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in SAVED}
        self._db_path = database.DB_PATH
        settings.storage_dir = self.tmp.name
        settings.auth_mode = "auto"
        settings.admin_token = "admin-token-for-these-tests-0123456789"
        settings.admin_user = settings.admin_password = ""
        settings.ingest_token = ""
        settings.llm_enabled = False
        settings.llm_endpoint = ""
        self.db_file = str(Path(self.tmp.name) / "events.db")
        database.DB_PATH = self.db_file
        asyncio.run(init_db())
        config_router._STATS_CACHE.update(at=0.0, value=None)
        config_router._LLM_CACHE.update(key=None, at=0.0, value=None)
        self.admin = {"Authorization": f"Bearer {settings.admin_token}"}
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        database.DB_PATH = self._db_path
        for name, value in self._saved.items():
            setattr(settings, name, value)
        config_router._STATS_CACHE.update(at=0.0, value=None)
        config_router._LLM_CACHE.update(key=None, at=0.0, value=None)
        self.tmp.cleanup()

    def break_database(self):
        broken = Path(self.tmp.name) / "broken.db"
        broken.write_bytes(b"this is not a database file" * 100)
        database.DB_PATH = str(broken)

    def health(self, authenticated=False):
        return self.client.get("/api/v1/health", headers=self.admin if authenticated else {})


class AnonymousHealthTest(_AppTest):
    def test_ok(self):
        response = self.health()
        self.assertEqual((response.status_code, response.json()), (200, {"status": "ok"}))

    def test_a_locked_database_is_busy_not_down(self):
        lock = sqlite3.connect(self.db_file, isolation_level=None)
        self.addCleanup(lock.close)
        lock.execute("PRAGMA locking_mode=EXCLUSIVE")
        lock.execute("BEGIN EXCLUSIVE")
        lock.execute("CREATE TABLE lock_probe (x)")
        with mock.patch.object(config_router, "HEALTH_DB_TIMEOUT", 0.2):
            response = self.health()
        lock.execute("ROLLBACK")
        self.assertEqual((response.status_code, response.json()), (200, {"status": "busy"}))

    def test_a_broken_database_is_503(self):
        self.break_database()
        response = self.health()
        self.assertEqual((response.status_code, response.json()), (503, {"status": "error"}))


class AuthenticatedHealthTest(_AppTest):
    def test_fixed_values_are_gone_and_real_signals_are_present(self):
        response = self.health(authenticated=True)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        for key in ("db_writable", "volume_mounted", "queue_depth"):
            self.assertNotIn(key, body)
        for key in ("server_days_left", "ca_days_left", "server_not_after", "ca_not_after"):
            self.assertIn(key, body["tls"])
        self.assertEqual(body["ingest_auth"], {"token_set": False, "rejected": auth.ingest_rejections()["count"],
                                               "last_rejected_at": auth.ingest_rejections()["last_at"]})
        names = [check["name"] for check in body["checks"]]
        self.assertEqual(names[:2], ["database", "llm"])
        self.assertIn("ingest_auth", names)

    def test_tls_days_left_come_from_the_certificates(self):
        body = self.health(authenticated=True).json()
        if body["tls"]["mode"] == "off":
            self.skipTest("TLS is off in this environment")
        self.assertGreater(body["tls"]["server_days_left"], 0)
        self.assertGreater(body["tls"]["ca_days_left"], body["tls"]["server_days_left"])
        self.assertIn("days left", next(c for c in body["checks"] if c["name"] == "tls")["detail"])

    def test_rejected_ingest_tokens_show_up(self):
        settings.ingest_token = "ingest-token-for-these-tests"
        before = auth.ingest_rejections()["count"]
        wrong = {"Authorization": "Bearer wrong"}
        self.assertEqual(self.client.post("/api/v1/events/ingest", json=[], headers=wrong).status_code, 401)
        body = self.health(authenticated=True).json()
        self.assertEqual(body["ingest_auth"]["rejected"], before + 1)
        self.assertIsNotNone(body["ingest_auth"]["last_rejected_at"])
        check = next(c for c in body["checks"] if c["name"] == "ingest_auth")
        self.assertEqual(check["status"], "warn")

    def test_a_broken_database_is_503_with_the_reason(self):
        self.break_database()
        response = self.health(authenticated=True)
        self.assertEqual(response.status_code, 503)
        body = response.json()
        self.assertEqual(body["status"], "error")
        self.assertEqual(body["checks"][0]["status"], "err")

    def test_health_opens_no_request_connection_and_counts_nothing(self):
        with mock.patch.object(config_router, "get_db", side_effect=AssertionError("no COUNT(*) here")):
            self.assertEqual(self.health(authenticated=True).status_code, 200)

    def test_llm_reachability_is_probed_at_most_once_a_minute(self):
        settings.llm_enabled = True
        settings.llm_endpoint = "http://192.0.2.1:9/v1"
        probe = mock.AsyncMock(return_value=True)
        with mock.patch.object(config_router, "_probe_llm", probe):
            self.health(authenticated=True)
            body = self.health(authenticated=True).json()
            self.assertEqual(probe.await_count, 1)
            self.assertTrue(body["llm_reachable"])
            config_router._LLM_CACHE["at"] -= config_router.LLM_PROBE_TTL + 1
            self.health(authenticated=True)
            self.assertEqual(probe.await_count, 2)


class StatsTest(_AppTest):
    def stats(self):
        response = self.client.get("/api/v1/stats", headers=self.admin)
        self.assertEqual(response.status_code, 200)
        return response.json()

    def insert_event(self):
        with sqlite3.connect(self.db_file) as db:
            db.execute("INSERT INTO events (source_computer, channel, level) VALUES ('PC1', 'Security', 'info')")

    def test_stats_are_shared_for_30_seconds(self):
        self.assertEqual(self.stats()["total_events"], 0)
        self.insert_event()
        self.assertEqual(self.stats()["total_events"], 0)  # the cached result
        config_router._STATS_CACHE["at"] -= config_router.STATS_TTL + 1
        body = self.stats()
        self.assertEqual((body["total_events"], body["events_24h"], body["events_today"]), (1, 1, 1))

    def test_storage_is_the_database_size_on_disk(self):
        self.insert_event()
        body = self.stats()
        expected = sum(
            os.path.getsize(name)
            for name in (self.db_file, self.db_file + "-wal", self.db_file + "-shm")
            if os.path.exists(name)
        )
        self.assertEqual(body["storage_bytes"], expected)

    def test_the_last_24_hours_use_the_created_at_index(self):
        with sqlite3.connect(self.db_file) as db:
            plan = " ".join(row[-1] for row in db.execute("EXPLAIN QUERY PLAN " + config_router.EVENTS_24H_SQL))
        self.assertIn("idx_events_created_at", plan)


class ConfigFieldTest(_AppTest):
    def test_api_docs_enabled_follows_the_setting(self):
        self.assertIs(self.client.get("/api/v1/config", headers=self.admin).json()["api_docs_enabled"], False)
        settings.api_docs = True
        self.assertIs(self.client.get("/api/v1/config", headers=self.admin).json()["api_docs_enabled"], True)


if __name__ == "__main__":
    unittest.main()

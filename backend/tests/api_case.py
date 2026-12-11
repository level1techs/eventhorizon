"""Shared setup for tests that drive the collector through its public routes.

Each test gets a new SQLite database in a temporary directory, and every
setting it may change is restored afterwards.  Caches that would carry one
test's results into the next are cleared.  Requests go through FastAPI's
TestClient without the lifespan, so no background task, certificate work or
token resolution runs.
"""
import asyncio
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import database
from app.config import settings
from app.database import init_db
from app.main import app
from app.routers import config as config_router
from app.routers import events as events_module

SETTINGS = (
    "auth_mode", "admin_token", "admin_user", "admin_password", "ingest_token",
    "database_url", "storage_dir", "noise_filter_enabled", "db_busy_timeout",
)

ADMIN_TOKEN = "admin-token-for-api-tests-0123456789"
ADMIN_USER = "admin"
ADMIN_PASSWORD = "admin-password-for-api-tests"
INGEST_TOKEN = "ingest-token-for-api-tests-0123456789"


def basic_value(user, password):
    """The base64 credential of an HTTP Basic header."""
    return base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def basic(user, password):
    return {"Authorization": f"Basic {basic_value(user, password)}"}


def winlogbeat_doc(message, host="PC1", **winlog):
    """A Winlogbeat event document as the bulk API receives it."""
    fields = {"channel": "Security", "event_id": 4624, "record_id": 1}
    fields.update(winlog)
    return {"@timestamp": "2026-12-10T10:00:00Z", "host": {"name": host},
            "message": message, "winlog": fields}


def ndjson(docs, action='{"index": {}}'):
    """Action/document line pairs; a str document is sent verbatim."""
    lines = []
    for doc in docs:
        lines.append(action)
        lines.append(doc if isinstance(doc, str) else json.dumps(doc, ensure_ascii=False))
    return "\n".join(lines) + "\n"


def event(host="PC1", message="m", **extra):
    """A flat-schema event as HTTP forwarders send it."""
    base = {"source_computer": host, "channel": "Security", "event_id": 4624,
            "level": "info", "message": message}
    base.update(extra)
    return base


class ApiCase(unittest.TestCase):
    """A new database and open admin auth (WELC_AUTH_MODE=none) per test."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "events.db")

        saved = {name: getattr(settings, name) for name in SETTINGS}
        old_db_path = database.DB_PATH

        def restore():
            for name, value in saved.items():
                setattr(settings, name, value)
            database.DB_PATH = old_db_path

        self.addCleanup(restore)
        database.DB_PATH = self.path
        settings.database_url = f"sqlite+aiosqlite:///{self.path}"
        settings.storage_dir = self.tmp.name
        settings.auth_mode = "none"
        settings.admin_token = settings.admin_user = settings.admin_password = ""
        settings.ingest_token = ""
        settings.noise_filter_enabled = True
        asyncio.run(init_db())

        self.clear_caches()
        self.addCleanup(self.clear_caches)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    @staticmethod
    def clear_caches():
        config_router._STATS_CACHE.update(at=0.0, value=None)
        events_module._channels_cache.clear()

    # --- Requests -------------------------------------------------------------
    def ingest(self, events, headers=None):
        response = self.client.post("/api/v1/events/ingest", json=events, headers=headers or {})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def bulk(self, body, path="/api/v1/events/_bulk", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        return self.client.post(path, content=body, headers={
            "content-type": "application/x-ndjson", **(headers or {})})

    # --- Direct database access ---------------------------------------------
    def rows(self, sql, params=()):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in conn.execute(sql, params)]
        finally:
            conn.close()

    def scalar(self, sql, params=()):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute(sql, params).fetchone()[0]
        finally:
            conn.close()

    def execute(self, sql, params=()):
        """Run one write statement and commit; returns lastrowid."""
        conn = sqlite3.connect(self.path)
        try:
            row_id = conn.execute(sql, params).lastrowid
            conn.commit()
            return row_id
        finally:
            conn.close()

    def insert_event(self, host="PC1", **columns):
        columns = {"source_computer": host, "channel": "Security", "event_id": 4624,
                   "level": "info", "message": "m", **columns}
        names = ", ".join(columns)
        marks = ", ".join("?" * len(columns))
        return self.execute(f"INSERT INTO events ({names}) VALUES ({marks})", tuple(columns.values()))

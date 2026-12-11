"""One bad event never fails a batch; a busy, full or failing store answers 503.

Before, any per-event exception (a non-object array element, an integer
SQLite cannot store, a JSON-escaped lone surrogate) failed the whole batch
with a 500, and forwarders that retry in place stalled on it forever.  Bulk
ingest even reported a failed batch as indexed.  Now each event runs in its
own savepoint and is rejected alone, while storage failures abort the batch
with 503 and Retry-After so clients retry it.
"""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import settings
from app.database import init_db
from app.main import app
from app.routers import ingest as ingest_module
from app.routers import ingest_es as ingest_es_module

BACKSLASH = chr(92)
REPLACEMENT = chr(0xFFFD)


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._saved = {
            name: getattr(settings, name)
            for name in ("auth_mode", "ingest_token", "database_url", "db_busy_timeout")
            if hasattr(settings, name)
        }
        self._old_db_path = database.DB_PATH
        database.DB_PATH = self.path
        settings.database_url = f"sqlite+aiosqlite:///{self.path}"
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        settings.ingest_token = ""
        asyncio.run(init_db())
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def post_text(self, text, path="/api/v1/events/ingest", content_type="application/json"):
        if isinstance(text, str):
            text = text.encode("utf-8")
        return self.client.post(path, content=text, headers={"content-type": content_type})

    def rows(self, sql="SELECT id, event_id, process_id, message, parsed_json FROM events ORDER BY id"):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql).fetchall()]
        finally:
            conn.close()


def ev(message, **extra):
    payload = {"source_computer": "PC1", "channel": "Security", "event_id": 4625,
               "timestamp": "2026-12-10T10:00:00Z", "level": "info", "message": message}
    payload.update(extra)
    return payload


class PerEventRejectionTest(_Case):
    def test_non_object_elements_are_rejected_alone(self):
        response = self.client.post("/api/v1/events/ingest", json=[ev("a"), 5, "text", None, ev("b")])
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["inserted"], 2)
        self.assertEqual([r["index"] for r in body["rejected"]], [1, 2, 3])
        self.assertIn("not a JSON object", body["rejected"][0]["reason"])
        self.assertEqual([r["message"] for r in self.rows()], ["a", "b"])

    def test_out_of_range_integers_are_stored_as_null_and_flagged(self):
        big = 2 ** 70
        text = json.dumps({"events": [ev("big", event_id=big, process_id=-big)]})
        response = self.post_text(text)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["inserted"], 1)
        row = self.rows()[0]
        self.assertIsNone(row["event_id"])
        self.assertIsNone(row["process_id"])
        self.assertEqual(json.loads(row["parsed_json"])["out_of_range"], ["event_id", "process_id"])

    def test_infinite_numbers_are_flagged_not_fatal(self):
        text = '{"events": [{"source_computer": "PC1", "message": "inf", "event_id": Infinity}]}'
        response = self.post_text(text)
        self.assertEqual(response.status_code, 200, response.text)
        row = self.rows()[0]
        self.assertIsNone(row["event_id"])
        self.assertEqual(json.loads(row["parsed_json"])["out_of_range"], ["event_id"])

    def test_lone_surrogate_is_replaced_and_marked(self):
        escape = BACKSLASH + "ud800"
        text = '{"events": [{"source_computer": "PC1", "message": "bad ' + escape + ' name"}, ' \
               '{"source_computer": "PC1", "message": "fine"}]}'
        response = self.post_text(text)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["inserted"], 2)
        bad, fine = self.rows()
        self.assertEqual(bad["message"], "bad " + REPLACEMENT + " name")
        self.assertTrue(json.loads(bad["parsed_json"])["decode_replaced"])
        self.assertNotIn("decode_replaced", json.loads(fine["parsed_json"]))

    def test_invalid_utf8_is_replaced_and_marked(self):
        raw = b'[{"source_computer": "PC1", "message": "caf\xe9"}, {"source_computer": "PC1", "message": "ok"}]'
        response = self.post_text(raw)
        self.assertEqual(response.status_code, 200, response.text)
        bad, ok = self.rows()
        self.assertEqual(bad["message"], "caf" + REPLACEMENT)
        self.assertTrue(json.loads(bad["parsed_json"])["decode_replaced"])
        self.assertNotIn("decode_replaced", json.loads(ok["parsed_json"]))

    def test_unexpected_per_event_error_rejects_only_that_event(self):
        real = ingest_module.should_store

        def flaky(**kwargs):
            if kwargs.get("message") == "poison":
                raise RuntimeError("unexpected parser state")
            return real(**kwargs)

        with mock.patch.object(ingest_module, "should_store", flaky):
            response = self.client.post("/api/v1/events/ingest",
                                        json=[ev("one"), ev("poison"), ev("three")])
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["inserted"], 2)
        self.assertEqual(body["rejected"], [{"index": 1, "reason": "RuntimeError: unexpected parser state"}])
        self.assertEqual(len(body["ids"]), 2)
        self.assertEqual([r["message"] for r in self.rows()], ["one", "three"])

    def test_heartbeat_stays_a_200_that_stores_no_event(self):
        response = self.client.post("/api/v1/events/ingest",
                                    json={"heartbeat": True, "source_computer": "PC1"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM events")[0]["n"], 0)


class StorageUnavailableTest(_Case):
    def _lock(self):
        holder = sqlite3.connect(self.path, timeout=0.1)
        holder.execute("BEGIN IMMEDIATE")
        return holder

    def test_busy_database_answers_503_with_retry_after(self):
        settings.db_busy_timeout = 0.2
        holder = self._lock()
        try:
            response = self.client.post("/api/v1/events/ingest", json=[ev("a"), ev("b")])
        finally:
            holder.rollback()
            holder.close()
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.headers["retry-after"], "5")
        self.assertEqual(response.json()["code"], "storage_busy")
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM events")[0]["n"], 0)
        # Once the lock is gone the same batch goes through.
        retry = self.client.post("/api/v1/events/ingest", json=[ev("a"), ev("b")])
        self.assertEqual(retry.json()["inserted"], 2)

    def test_full_database_answers_503(self):
        real_get_db = ingest_module.get_db

        async def full_get_db():
            db = await real_get_db()
            pages = (await (await db.execute("PRAGMA page_count")).fetchone())[0]
            await db.execute(f"PRAGMA max_page_count = {pages}")
            return db

        with mock.patch.object(ingest_module, "get_db", full_get_db):
            response = self.client.post("/api/v1/events/ingest",
                                        json=[ev("x" * 5000, n=n) for n in range(50)])
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["code"], "storage_full")
        self.assertEqual(response.headers["retry-after"], "60")
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM events")[0]["n"], 0)

    def test_connections_bound_the_wal_and_the_busy_wait(self):
        async def pragmas():
            db = await database.get_db()
            try:
                limit = (await (await db.execute("PRAGMA journal_size_limit")).fetchone())[0]
                timeout = (await (await db.execute("PRAGMA busy_timeout")).fetchone())[0]
                return limit, timeout
            finally:
                await db.close()

        limit, timeout = asyncio.run(pragmas())
        self.assertEqual(limit, 64 * 1024 * 1024)
        self.assertEqual(timeout, int(settings.db_busy_timeout * 1000))

    def test_error_classification_uses_result_codes(self):
        def err(code):
            exc = sqlite3.OperationalError("whatever the message says")
            exc.sqlite_errorcode = code
            return exc

        self.assertEqual(database.storage_unavailable(err(sqlite3.SQLITE_BUSY)), ("storage_busy", 5))
        self.assertEqual(database.storage_unavailable(err(sqlite3.SQLITE_FULL)), ("storage_full", 60))
        # Extended I/O codes reduce to SQLITE_IOERR (266 is SQLITE_IOERR_READ).
        self.assertEqual(database.storage_unavailable(err(266)), ("storage_io_error", 30))
        self.assertIsNone(database.storage_unavailable(err(sqlite3.SQLITE_CONSTRAINT)))
        self.assertIsNone(database.storage_unavailable(sqlite3.OperationalError("database is locked")))
        self.assertIsNone(database.storage_unavailable(ValueError("x")))


class BulkTest(_Case):
    PATH = "/api/v1/events/_bulk"

    def ndjson(self, docs):
        lines = []
        for doc in docs:
            lines.append('{"index": {}}')
            lines.append(doc if isinstance(doc, str) else json.dumps(doc))
        return "\n".join(lines) + "\n"

    def doc(self, message, **winlog):
        base = {"channel": "Security", "event_id": 4624, "record_id": 1}
        base.update(winlog)
        return {"@timestamp": "2026-12-10T10:00:00Z", "host": {"name": "PC1"},
                "message": message, "winlog": base}

    def test_store_failure_is_a_503_not_indexed_items(self):
        settings.db_busy_timeout = 0.2
        holder = sqlite3.connect(self.path, timeout=0.1)
        holder.execute("BEGIN IMMEDIATE")
        try:
            response = self.post_text(self.ndjson([self.doc("a"), self.doc("b")]), self.PATH,
                                      "application/x-ndjson")
        finally:
            holder.rollback()
            holder.close()
        self.assertEqual(response.status_code, 503, response.text)
        self.assertNotIn("items", response.json())
        self.assertIn("retry-after", response.headers)

    def test_statuses_after_commit_and_bad_documents_rejected_alone(self):
        poison = self.doc("poison")
        real = ingest_es_module.evaluate_event

        def flaky(event, computer, rules):
            if event.get("message") == "poison":
                raise RuntimeError("unexpected mapper state")
            return real(event, computer, rules)

        docs = [self.doc("one"), poison, self.doc("big", event_id=2 ** 70)]
        with mock.patch.object(ingest_es_module, "evaluate_event", flaky):
            response = self.post_text(self.ndjson(docs), self.PATH, "application/x-ndjson")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        statuses = [item["index"]["status"] for item in body["items"]]
        self.assertEqual(statuses, [201, 400, 201])
        self.assertTrue(body["errors"])
        rows = self.rows()
        self.assertEqual([r["message"] for r in rows], ["one", "big"])
        self.assertIsNone(rows[1]["event_id"])
        self.assertEqual(json.loads(rows[1]["parsed_json"])["out_of_range"], ["event_id"])
        self.assertEqual(body["items"][0]["index"]["_id"], str(rows[0]["id"]))


if __name__ == "__main__":
    unittest.main()

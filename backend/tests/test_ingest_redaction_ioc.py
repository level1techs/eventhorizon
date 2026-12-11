"""The collector's secrets are redacted before storage; IOCs match before the drop rules.

Endpoints log the collector's tokens (a command line, a script block), and
those logs came back as events and were stored, matched and sent to the LLM
as-is.  The ingest token, the admin token and the admin password are now
replaced in the request text before parsing (in the decoded values when JSON
would escape them), the event is marked parsed_json.redacted, and prompts
are redacted again.  IOC matching ran only on stored events, after commit,
outside the event transaction and never on bulk ingest; it now runs on every
received event first, a hit forces storage as evidence, and the finding is
written in the event's own transaction.
"""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import aiosqlite
from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import settings
from app.database import init_db
from app.main import app

INGEST_TOKEN = "ingest-token-0123456789abcdef"
ADMIN_TOKEN = "admin-token-ABCDEFGHIJKLMNOPQRST"
PASSWORD = 'pa"ss\\word-12345'


class _Case(unittest.TestCase):
    NAMES = ("auth_mode", "ingest_token", "admin_token", "admin_password", "database_url",
             "llm_enabled", "llm_endpoint")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._saved = {n: getattr(settings, n) for n in self.NAMES}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = self.path
        settings.database_url = f"sqlite+aiosqlite:///{self.path}"
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        settings.ingest_token = ""
        settings.admin_token = ""
        settings.admin_password = ""
        asyncio.run(init_db())
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def headers(self):
        if settings.ingest_token:
            return {"authorization": "Bearer " + settings.ingest_token}
        return {}

    def post(self, events):
        response = self.client.post("/api/v1/events/ingest", json={"events": events},
                                    headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def rows(self, sql="SELECT * FROM events ORDER BY id"):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql)]
        finally:
            conn.close()

    def add_ioc(self, value):
        conn = sqlite3.connect(self.path)
        conn.execute("INSERT INTO iocs (value, type, severity, active) VALUES (?, 'domain', 'high', 1)",
                     (value,))
        conn.commit()
        conn.close()


class RedactionTest(_Case):
    def setUp(self):
        super().setUp()
        settings.ingest_token = INGEST_TOKEN
        settings.admin_token = ADMIN_TOKEN
        settings.admin_password = PASSWORD

    def test_secrets_are_replaced_everywhere_and_marked(self):
        nested = json.dumps({"CommandLine": f"curl -H 'Authorization: Bearer {ADMIN_TOKEN}'"})
        self.post([
            {"source_computer": "PC1", "channel": "Microsoft-Windows-PowerShell/Operational",
             "event_id": 4104, "message": f"$t = '{INGEST_TOKEN}'", "raw_json": nested,
             "event_data": {"ScriptBlockText": f"$p = '{PASSWORD}'"}},
            {"source_computer": "PC1", "channel": "Security", "event_id": 4624,
             "message": "nothing secret here"},
        ])
        secret_row, clean_row = self.rows()
        stored = json.dumps(secret_row)
        for secret in (INGEST_TOKEN, ADMIN_TOKEN, "word-12345"):
            self.assertNotIn(secret, stored)
        self.assertEqual(secret_row["message"], "$t = '[redacted]'")
        self.assertIn("[redacted]", secret_row["raw_json"])
        self.assertTrue(json.loads(secret_row["parsed_json"])["redacted"])
        self.assertNotIn("redacted", json.loads(clean_row["parsed_json"]))

    def test_short_and_empty_values_are_never_replaced(self):
        settings.admin_password = "short"
        settings.admin_token = ""
        self.post([{"source_computer": "PC1", "message": "a short word and some text"}])
        self.assertEqual(self.rows()[0]["message"], "a short word and some text")

    def test_a_replacement_that_would_break_json_falls_back_to_fields(self):
        settings.admin_password = "1234567890123,456"
        body = self.post([{"source_computer": "PC1", "message": "numbers",
                           "values": [1234567890123, 456]},
                          {"source_computer": "PC1", "message": "pw 1234567890123,456"}])
        self.assertEqual(body["inserted"], 2)
        self.assertEqual(self.rows()[1]["message"], "pw [redacted]")

    def test_bulk_documents_are_redacted(self):
        doc = {"@timestamp": "2026-12-10T10:00:00Z", "host": {"name": "PC1"},
               "message": f"token {INGEST_TOKEN}", "winlog": {"channel": "Security", "event_id": 4624}}
        body = "{\"index\": {}}\n" + json.dumps(doc) + "\n"
        response = self.client.post("/api/v1/events/_bulk", content=body, headers={
            "content-type": "application/x-ndjson", **self.headers()})
        self.assertEqual(response.status_code, 200, response.text)
        row = self.rows()[0]
        self.assertEqual(row["message"], "token [redacted]")
        self.assertNotIn(INGEST_TOKEN, row["raw_json"])
        self.assertTrue(json.loads(row["parsed_json"])["redacted"])

    def test_llm_prompts_are_redacted(self):
        from tests.test_analysis_event_ids import FakeAsyncClient
        from app.routers import analysis as analysis_module

        conn = sqlite3.connect(self.path)
        event_id = conn.execute(
            "INSERT INTO events (source_computer, channel, level, message) "
            "VALUES ('PC1', 'Security', 'warning', ?)", (f"legacy row with {ADMIN_TOKEN}",)
        ).lastrowid
        conn.commit()
        conn.close()
        settings.llm_enabled = True
        settings.llm_endpoint = "http://llm.test/v1"
        FakeAsyncClient.next_content = json.dumps({"summary": "ok", "findings": []})
        with mock.patch.object(analysis_module.httpx, "AsyncClient", FakeAsyncClient):
            response = self.client.post("/api/v1/analyze", json={"event_id": event_id})
        self.assertEqual(response.status_code, 200, response.text)
        prompt = json.dumps(FakeAsyncClient.last_request["body"])
        self.assertNotIn(ADMIN_TOKEN, prompt)
        self.assertIn("[redacted]", prompt)


class IocOrderingTest(_Case):
    def test_a_hit_is_stored_even_when_the_drop_rules_would_drop_it(self):
        self.add_ioc("evil.example")
        body = self.post([{"source_computer": "lin1", "source_type": "linux_journald",
                           "channel": "fstrim.service", "message": "contacting evil.example",
                           "fields": {"unit": "fstrim.service", "priority": "6"}}])
        self.assertEqual((body["inserted"], body["filtered"], body["ioc_findings"]), (1, 0, 1))
        row = self.rows()[0]
        self.assertEqual(row["evidence_class"], "evidence")
        finding = self.rows("SELECT event_id, finding_type FROM findings")[0]
        self.assertEqual((finding["event_id"], finding["finding_type"]), (row["id"], "ioc"))

    def test_a_hit_makes_a_routine_event_evidence(self):
        self.add_ioc("evil.example")
        self.post([{"source_computer": "PC1", "channel": "Application", "event_id": 1,
                    "message": "update check against cdn.evil.example"}])
        self.assertEqual(self.rows()[0]["evidence_class"], "evidence")

    def test_bulk_ingest_matches_iocs(self):
        self.add_ioc("evil.example")
        doc = {"@timestamp": "2026-12-10T10:00:00Z", "host": {"name": "PC1"},
               "message": "DNS query for c2.evil.example",
               "winlog": {"channel": "Microsoft-Windows-Sysmon/Operational", "event_id": 22}}
        body = "{\"index\": {}}\n" + json.dumps(doc) + "\n"
        response = self.client.post("/api/v1/events/_bulk", content=body,
                                    headers={"content-type": "application/x-ndjson"})
        self.assertEqual(response.status_code, 200, response.text)
        event_id = int(response.json()["items"][0]["index"]["_id"])
        findings = self.rows("SELECT event_id FROM findings WHERE finding_type = 'ioc'")
        self.assertEqual([f["event_id"] for f in findings], [event_id])

    def test_record_hits_leaves_the_commit_to_its_caller(self):
        from app.ioc import load_active_iocs, match_event, record_hits

        self.add_ioc("evil.example")
        conn = sqlite3.connect(self.path)
        event_id = conn.execute(
            "INSERT INTO events (source_computer, message) VALUES ('PC1', 'evil.example seen')"
        ).lastrowid
        conn.commit()
        conn.close()

        async def run():
            db = await aiosqlite.connect(self.path)
            db.row_factory = aiosqlite.Row
            try:
                hits = match_event({"id": event_id, "source_computer": "PC1",
                                    "message": "evil.example seen"}, await load_active_iocs(db))
                ids = await record_hits(db, hits, event_id, "PC1", None)
                self.assertEqual(len(ids), 1)
            finally:
                await db.close()  # without commit

        asyncio.run(run())
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM findings")[0]["n"], 0)


if __name__ == "__main__":
    unittest.main()

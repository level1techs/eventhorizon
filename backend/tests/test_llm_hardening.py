"""LLM hardening: the saved API key never travels to a caller-chosen URL,
upstream bodies are not echoed, saved endpoints are validated, and model output
is constrained before it becomes a finding."""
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
from app.routers import analysis as analysis_module
from app.routers import config as config_module

LLM_FIELDS = ("llm_enabled", "llm_endpoint", "llm_api_key", "llm_model", "llm_timeout", "llm_max_tokens")


class FakeResponse:
    def __init__(self, status_code, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def raise_for_status(self):
        pass

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON body")
        return self._payload


class RecordingClient:
    """Stand-in for httpx.AsyncClient that records every request it is asked to send."""

    requests: list = []
    status = 200
    text = ""
    completion = "pong"

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def post(self, url, json=None, headers=None):
        RecordingClient.requests.append(("POST", url, dict(headers or {})))
        if RecordingClient.status >= 400:
            return FakeResponse(RecordingClient.status, None, RecordingClient.text)
        return FakeResponse(200, {
            "choices": [{"message": {"content": RecordingClient.completion}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })

    async def get(self, url, headers=None):
        RecordingClient.requests.append(("GET", url, dict(headers or {})))
        return FakeResponse(200, {"data": [{"id": "model-a"}]})


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "events.db")
        self._old_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        self._saved = {name: getattr(settings, name) for name in LLM_FIELDS + ("auth_mode",)}
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        asyncio.run(init_db())
        RecordingClient.requests = []
        RecordingClient.status = 200
        RecordingClient.text = ""
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()


class LlmProbeTest(_Case):
    def setUp(self):
        super().setUp()
        saved = self.client.put("/api/v1/config", json={
            "llm": {"endpoint": "http://saved.example/v1", "api_key": "SAVED-KEY", "model": "m"},
        })
        self.assertEqual(saved.status_code, 200, saved.text)

    def probe(self, body=None):
        with mock.patch.object(config_module.httpx, "AsyncClient", RecordingClient):
            return self.client.post("/api/v1/llm/test", json=body or {})

    def auth_headers_sent_to(self, host):
        return [h.get("Authorization") for _, url, h in RecordingClient.requests if host in url]

    def test_saved_endpoint_gets_the_saved_key(self):
        self.assertTrue(self.probe().json()["ok"])
        self.assertEqual(set(self.auth_headers_sent_to("saved.example")), {"Bearer SAVED-KEY"})

    def test_saved_key_never_goes_to_a_caller_supplied_endpoint(self):
        self.probe({"endpoint": "http://attacker.example/v1"})
        sent = self.auth_headers_sent_to("attacker.example")
        self.assertTrue(sent)
        self.assertEqual(set(sent), {None})
        self.assertEqual(self.auth_headers_sent_to("saved.example"), [])

    def test_a_typed_key_goes_with_a_typed_endpoint(self):
        self.probe({"endpoint": "http://other.example/v1", "api_key": "TYPED"})
        self.assertEqual(set(self.auth_headers_sent_to("other.example")), {"Bearer TYPED"})

    def test_upstream_bodies_are_not_echoed(self):
        RecordingClient.status, RecordingClient.text = 500, "INTERNAL-SECRET-BODY"
        body = self.probe().json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["upstream_status"], 500)
        self.assertNotIn("INTERNAL-SECRET-BODY", json.dumps(body))

    def test_withheld_key_is_explained(self):
        RecordingClient.status = 401
        body = self.probe({"endpoint": "http://other.example/v1"}).json()
        self.assertIn("enter the key", body["detail"])


class LlmEndpointValidationTest(_Case):
    def test_only_http_urls_with_a_host_are_saved(self):
        for bad in ("ftp://x.example/v1", "javascript:alert(1)", "http://user:pw@x.example/v1",
                    "not a url", "http:///v1"):
            response = self.client.put("/api/v1/config", json={"llm": {"endpoint": bad}})
            self.assertEqual(response.status_code, 400, bad)
        for good in ("http://192.0.2.10:8080/v1", "https://llm.example.lan/v1", ""):
            response = self.client.put("/api/v1/config", json={"llm": {"endpoint": good}})
            self.assertEqual(response.status_code, 200, good)


class ModelOutputTest(_Case):
    def setUp(self):
        super().setUp()
        settings.llm_enabled = True
        settings.llm_endpoint = "http://llm.test/v1"
        settings.llm_api_key = ""
        settings.llm_model = "test-model"
        settings.llm_timeout = 5.0
        settings.llm_max_tokens = 1000

    def add_event(self, message):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.execute(
            """INSERT INTO events (source_computer, channel, event_id, provider_name, timestamp,
                                   level, message, source_type)
               VALUES ('HOST1', 'Security', 4625, 'fixture', '2026-12-10T19:37:30Z',
                       'warning', ?, 'windows')""",
            (message,),
        )
        conn.commit()
        conn.close()
        return cursor.lastrowid

    def test_findings_are_constrained_to_known_values_and_analyzed_events(self):
        analyzed = self.add_event("analyzed event")
        unrelated = self.add_event("an event that was not analyzed")
        RecordingClient.completion = json.dumps({"findings": [
            {"event_id": unrelated, "type": "security", "severity": "SUPER-CRITICAL",
             "title": "t" * 500, "description": "steered"},
            {"event_id": str(analyzed), "type": "weird", "severity": "Warn",
             "title": "anchored", "description": "d" * 5000},
            "not a finding object",
        ]})
        with mock.patch.object(analysis_module.httpx, "AsyncClient", RecordingClient):
            response = self.client.post("/api/v1/analyze", json={"mode": "explain", "event_id": analyzed})
        self.assertEqual(response.status_code, 200, response.text)

        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT event_id, finding_type, severity, title, description FROM findings ORDER BY id"
        ).fetchall()
        conn.close()
        self.assertEqual(len(rows), 2)
        steered, anchored = rows
        self.assertIsNone(steered[0])             # not one of the analyzed events
        self.assertEqual(steered[2], "info")      # unknown severity
        self.assertEqual(len(steered[3]), 200)    # title capped
        self.assertEqual(anchored[0], analyzed)   # numeric string accepted when analyzed
        self.assertEqual(anchored[1], "security")
        self.assertEqual(anchored[2], "warning")
        self.assertEqual(len(anchored[4]), 4000)  # description capped


if __name__ == "__main__":
    unittest.main()

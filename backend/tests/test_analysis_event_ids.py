"""Tests for the analyze endpoint's explicit event_ids form.

The Investigate tab's "Pull on this thread (LLM)" action sends the anchor plus
the related same-host events as ``{"mode": "pattern", "event_ids": [...]}``.
These tests pin that contract plus the ``/findings?event_id=`` lookup the
action uses to decide between a thread summary and a pattern analysis.

Run in the application image:

    docker run --rm -v "$PWD/backend:/app" --entrypoint python3 \
      windows-event-collector-eventhorizon -m unittest discover -s /app/tests -v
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
from app.routers import analysis as analysis_module

ANALYSIS_JSON = {
    "findings": [
        {
            "event_id": 1,
            "type": "pattern",
            "severity": "info",
            "title": "Cluster fixture",
            "description": "Fixture finding.",
        }
    ],
    "patterns": ["repeated fixture"],
    "overall_assessment": "Fixture assessment.",
}


class FakeResponse:
    status_code = 200
    text = ""

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


class FakeAsyncClient:
    """Minimal stand-in for httpx.AsyncClient around one completion."""

    last_request = None
    next_content = ""

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def post(self, url, json=None, headers=None):
        FakeAsyncClient.last_request = {"url": url, "body": json, "headers": headers}
        return FakeResponse(
            {
                "choices": [
                    {
                        "message": {"content": FakeAsyncClient.next_content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            }
        )


class _DbCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        database.DB_PATH = self.path
        self._old_auth_mode = settings.auth_mode
        settings.auth_mode = "none"
        auth_module.settings.auth_mode = "none"
        asyncio.run(init_db())
        self.client = TestClient(app)
        self._message_seq = 0

    def tearDown(self):
        self.client.close()
        settings.auth_mode = self._old_auth_mode
        auth_module.settings.auth_mode = self._old_auth_mode
        database.DB_PATH = None
        self.tmp.cleanup()

    def add_event(self, computer="HOST1", channel="kernel", event_code=1000):
        self._message_seq += 1
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO events
               (source_computer, channel, event_id, provider_name, timestamp,
                level, message, source_type)
               VALUES (?, ?, ?, 'fixture', '2026-12-10T19:37:30Z',
                       'warning', ?, 'linux_journald')""",
            (computer, channel, event_code, f"fixture event {self._message_seq}"),
        )
        new_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return new_id

    def add_finding(self, event_id, evidence_ids, title):
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO findings
               (event_id, finding_type, severity, title, description, evidence_ids)
               VALUES (?, 'pattern', 'info', ?, 'fixture', ?)""",
            (event_id, title, json.dumps(evidence_ids)),
        )
        new_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return new_id


class AnalyzeEventIdsTests(_DbCase):
    def setUp(self):
        super().setUp()
        self._llm_settings = {
            name: getattr(settings, name)
            for name in (
                "llm_enabled",
                "llm_endpoint",
                "llm_api_key",
                "llm_model",
                "llm_timeout",
                "llm_max_tokens",
            )
        }
        settings.llm_enabled = True
        settings.llm_endpoint = "http://llm.test/v1"
        settings.llm_api_key = ""
        settings.llm_model = "test-model"
        settings.llm_timeout = 5.0
        settings.llm_max_tokens = 1000
        FakeAsyncClient.last_request = None
        FakeAsyncClient.next_content = json.dumps(ANALYSIS_JSON)

    def tearDown(self):
        for name, value in self._llm_settings.items():
            setattr(settings, name, value)
        super().tearDown()

    def post_analysis(self, payload):
        with mock.patch.object(analysis_module.httpx, "AsyncClient", FakeAsyncClient):
            return self.client.post("/api/v1/analyze", json=payload)

    def test_pattern_accepts_event_ids(self):
        first = self.add_event()
        second = self.add_event()
        excluded = self.add_event()

        response = self.post_analysis(
            {"mode": "pattern", "event_ids": [first, second]}
        )

        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "pattern")
        self.assertEqual(body["context"]["events_total"], 2)

        prompt = FakeAsyncClient.last_request["body"]["messages"][1]["content"]
        self.assertIn(f"Event {first}:", prompt)
        self.assertIn(f"Event {second}:", prompt)
        self.assertNotIn(f"Event {excluded}:", prompt)
        self.assertIn("Analyze this event set", prompt)

        self.assertEqual(len(body["findings_created"]), 1)
        created = body["findings_created"][0]
        conn = sqlite3.connect(self.path)
        stored = conn.execute(
            "SELECT evidence_ids FROM findings WHERE id = ?", (created,)
        ).fetchone()[0]
        conn.close()
        self.assertEqual(json.loads(stored), [first, second])

    def test_explain_still_uses_single_event_id(self):
        first = self.add_event()
        self.add_event()

        response = self.post_analysis({"mode": "explain", "event_id": first})

        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "explain")
        self.assertEqual(body["context"]["events_total"], 1)
        prompt = FakeAsyncClient.last_request["body"]["messages"][1]["content"]
        self.assertIn(f"Event {first}:", prompt)

    def test_event_ids_with_no_valid_values_is_404(self):
        self.add_event()
        response = self.post_analysis(
            {"mode": "pattern", "event_ids": ["not-an-id", None, -3]}
        )
        self.assertEqual(response.status_code, 404)


class FindingsEventIdFilterTests(_DbCase):
    def test_event_id_matches_anchor_and_evidence_exactly(self):
        anchor_event = self.add_event()
        evidence_event = self.add_event()
        # 10/11 are deliberately near 1 so a LIKE-based filter would over-match.
        ten = self.add_event()
        eleven = self.add_event()

        anchor_finding = self.add_finding(anchor_event, [anchor_event], "anchor")
        ten_finding = self.add_finding(ten, [ten], "ten")
        mixed_finding = self.add_finding(eleven, [evidence_event, eleven], "mixed")

        def ids_for(event_id):
            response = self.client.get(
                "/api/v1/findings", params={"event_id": event_id}
            )
            self.assertEqual(response.status_code, 200, response.text)
            return {item["id"] for item in response.json()["items"]}

        self.assertEqual(ids_for(anchor_event), {anchor_finding})
        self.assertEqual(ids_for(evidence_event), {mixed_finding})
        self.assertEqual(ids_for(eleven), {mixed_finding})
        self.assertEqual(ids_for(ten), {ten_finding})

    def test_event_id_filter_scopes_status_counts(self):
        anchor_event = self.add_event()
        other_event = self.add_event()
        self.add_finding(anchor_event, [anchor_event], "anchor")
        self.add_finding(other_event, [other_event], "other")

        response = self.client.get(
            "/api/v1/findings", params={"event_id": anchor_event}
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(sum(body["status_counts"].values()), 1)

    def test_anchor_match_orders_before_newer_evidence_match(self):
        anchor_event = self.add_event()
        other_event = self.add_event()
        anchor_finding = self.add_finding(anchor_event, [anchor_event], "anchor")
        mixed_finding = self.add_finding(
            other_event, [other_event, anchor_event], "mixed"
        )
        # Make the evidence-only match newer: the anchor match must still win.
        conn = sqlite3.connect(self.path)
        conn.execute(
            "UPDATE findings SET created_at = '2030-01-01 00:00:00' WHERE id = ?",
            (mixed_finding,),
        )
        conn.commit()
        conn.close()

        response = self.client.get(
            "/api/v1/findings",
            params={"event_id": anchor_event, "limit": 1},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["items"][0]["id"], anchor_finding)


if __name__ == "__main__":
    unittest.main()

"""Interfaces the frontend and the bridge rely on.

* The live stream publishes after the commit, only when rows were stored,
  with count = rows stored, up to 50 ids and the first stored event's fields
  (it used to describe events[0] even when that event was dropped, and to
  publish count 0).  Notifications are coalesced per subscriber, and a
  subscriber dropped for not reading has its stream ended so it reconnects
  (it used to stay connected and deaf).
* The event list's host filter is exact and case-insensitive (it was a
  substring match), and the Event Log's `computer` spelling is an alias for
  it.  GET /events/channels lists channels.
* Severity comes from one normalizer that knows numeric levels; finding
  evidence rows carry it, and the findings list reports severity_counts
  under the status and type filters.
* A sender's record_id is kept as data.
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
from app.routers import events as events_module
from app.sse_manager import SSEManager, sse_manager


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._saved = {n: getattr(settings, n) for n in ("auth_mode", "ingest_token", "database_url")}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = self.path
        settings.database_url = f"sqlite+aiosqlite:///{self.path}"
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        settings.ingest_token = ""
        asyncio.run(init_db())
        events_module._channels_cache.clear()
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def ingest(self, events):
        response = self.client.post("/api/v1/events/ingest", json={"events": events})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def capture(self, events):
        published = []

        async def record(event_type, data):
            published.append((event_type, data))

        with mock.patch.object(sse_manager, "publish", record):
            body = self.ingest(events)
        return body, published


def ev(host="PC1", message="m", **extra):
    base = {"source_computer": host, "channel": "Security", "event_id": 4624,
            "level": "info", "message": message}
    base.update(extra)
    return base


HOUSEKEEPING = {"source_computer": "lin1", "source_type": "linux_journald", "channel": "fstrim.service",
                "message": "trimmed", "fields": {"unit": "fstrim.service", "priority": "6"}}


class StreamPublishTest(_Case):
    def test_describes_the_first_stored_event(self):
        body, published = self.capture([5, dict(HOUSEKEEPING), ev(host="HOST-B", message="stored")])
        self.assertEqual(body["inserted"], 1)
        self.assertEqual(len(published), 1)
        kind, data = published[0]
        self.assertEqual(kind, "new_event")
        self.assertEqual((data["source_computer"], data["message"], data["count"], data["ids"]),
                         ("HOST-B", "stored", 1, body["ids"]))
        self.assertEqual(data["id"], body["ids"][0])
        self.assertEqual(data["severity"], "info")

    def test_nothing_stored_publishes_nothing(self):
        body, published = self.capture([dict(HOUSEKEEPING)])
        self.assertEqual((body["inserted"], published), (0, []))

    def test_ids_are_capped_at_fifty(self):
        _body, published = self.capture([ev(message=f"m{n}") for n in range(60)])
        data = published[0][1]
        self.assertEqual((data["count"], len(data["ids"])), (60, 50))


class StreamManagerTest(unittest.TestCase):
    def test_notifications_coalesce_and_a_dropped_stream_ends(self):
        async def scenario():
            manager = SSEManager()
            stream = manager.event_stream()
            first = await stream.__anext__()
            self.assertIn('"ping"', first)
            for count in (2, 3, 4):
                await manager.publish("new_event", {"count": count, "ids": [count], "source_computer": "A"})
            frame = await asyncio.wait_for(stream.__anext__(), 1)
            data = json.loads(frame[len("data: "):])["data"]
            self.assertEqual((data["count"], data["ids"], data["source_computer"]), (9, [2, 3, 4], "A"))
            # A subscriber that stops reading is dropped and its stream ends.
            for n in range(300):
                await manager.publish("finding", {"id": n})
            frames = []
            async for frame in stream:
                frames.append(frame)
            return frames

        frames = asyncio.run(scenario())
        self.assertLessEqual(len(frames), 256)


class EventApiTest(_Case):
    def test_host_filter_is_exact_and_case_insensitive(self):
        self.ingest([ev(host="PC1", message="a"), ev(host="pc1", message="b"), ev(host="PC10", message="c")])
        items = self.client.get("/api/v1/events", params={"source_computer": "PC1"}).json()["items"]
        self.assertEqual(sorted(i["message"] for i in items), ["a", "b"])

    def test_computer_is_an_alias_for_the_host_filter(self):
        # The Event Log writes `computer` into its deep links and bookmarks;
        # the list must select what `source_computer` selects, not ignore it.
        self.ingest([ev(host="PC1", message="a"), ev(host="pc1", message="b"), ev(host="PC10", message="c")])
        aliased = self.client.get("/api/v1/events", params={"computer": "PC1"}).json()
        self.assertEqual(sorted(i["message"] for i in aliased["items"]), ["a", "b"])
        self.assertEqual(aliased["total"], 2)
        # Case-insensitive, like source_computer: senders disagree on case.
        lower = self.client.get("/api/v1/events", params={"computer": "pc1"}).json()
        self.assertEqual(sorted(i["message"] for i in lower["items"]), ["a", "b"])
        # A name no event carries selects nothing; it must not fall back to
        # the whole table.
        missing = self.client.get("/api/v1/events", params={"computer": "NOPE"}).json()
        self.assertEqual((missing["total"], missing["items"]), (0, []))
        # When both spellings are given, the canonical one wins.
        both = self.client.get(
            "/api/v1/events", params={"computer": "PC10", "source_computer": "PC1"}).json()
        self.assertEqual(sorted(i["message"] for i in both["items"]), ["a", "b"])

    def test_channels_route(self):
        self.ingest([ev(channel="Security"), ev(channel="Security"), ev(channel="System")])
        response = self.client.get("/api/v1/events/channels")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {
            "channels": [{"name": "Security", "count": 2}, {"name": "System", "count": 1}],
            "truncated": False,
            "families": [],
        })
        # Cached for a short while.
        self.ingest([ev(channel="Application")])
        self.assertEqual(len(self.client.get("/api/v1/events/channels").json()["channels"]), 2)
        scoped = self.client.get("/api/v1/events/channels", params={"source_computer": "pc1"}).json()
        self.assertEqual(len(scoped["channels"]), 3)

    def test_channels_are_capped(self):
        # Names without numbers or ids, so none of them fold into a family.
        names = [f"unit-{chr(103 + n // 20)}{chr(103 + n % 20)}.scope" for n in range(205)]
        self.ingest([ev(channel=name) for name in names])
        body = self.client.get("/api/v1/events/channels").json()
        self.assertEqual((len(body["channels"]), body["truncated"], body["families"]), (200, True, []))

    def test_numeric_levels_have_a_severity(self):
        self.ingest([ev(level="2", message="two"), ev(level="err", message="err"),
                     ev(level="5", message="five")])
        items = {i["message"]: i["severity"] for i in self.client.get("/api/v1/events").json()["items"]}
        self.assertEqual(items, {"two": "error", "err": "error", "five": "verbose"})

    def test_record_id_is_kept_as_data(self):
        body = self.ingest([ev(record_id=4711)])
        detail = self.client.get(f"/api/v1/events/{body['ids'][0]}").json()
        self.assertEqual(json.loads(detail["parsed_json"])["record_id"], 4711)


class FindingApiTest(_Case):
    def setUp(self):
        super().setUp()
        conn = sqlite3.connect(self.path)
        ids = [conn.execute("INSERT INTO events (source_computer, level, message) VALUES ('PC1', ?, 'e')",
                            (level,)).lastrowid for level in ("2", "Error", "warning")]
        rows = [("open", "high", "security"), ("open", "high", "security"), ("open", "low", "security"),
                ("resolved", "high", "security"), ("open", "high", "ioc")]
        for status, severity, kind in rows:
            conn.execute("INSERT INTO findings (event_id, title, status, severity, finding_type, evidence_ids)"
                         " VALUES (?, 't', ?, ?, ?, ?)", (ids[0], status, severity, kind, json.dumps(ids)))
        conn.commit()
        conn.close()

    def test_evidence_rows_carry_severity(self):
        finding = self.client.get("/api/v1/findings").json()["items"][0]
        self.assertEqual(sorted(e["severity"] for e in finding["evidence"]), ["error", "error", "warning"])

    def test_severity_counts_ignore_the_severity_filter(self):
        body = self.client.get("/api/v1/findings", params={
            "status": "open", "type": "security", "severity": "high"}).json()
        self.assertEqual(body["total"], 2)
        self.assertEqual(body["severity_counts"], {"high": 2, "low": 1})


if __name__ == "__main__":
    unittest.main()

"""Event time is normalized to ts_utc; evidence class is recorded; old rows are backfilled.

Senders write event times in many shapes, and the list filters and per-host
views compared that raw text, so events fell outside the analyst's window and
timelines misordered.  Ingest now stores ts_utc in one fixed-width UTC
format, filters parse their bounds with the same parser, and a startup
backfill gives older rows (including rows an older build wrote after a
rollback) the same columns.  The first start that changes the schema backs
the database up and stamps PRAGMA user_version.
"""
import asyncio
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import settings
from app.database import init_db
from app.main import app

UTC = timezone.utc


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class EventTimeParserTest(unittest.TestCase):
    def setUp(self):
        from app import eventtime
        self.et = eventtime

    def test_shapes(self):
        cases = {
            "2026-12-10T09:30:00Z": ("2026-12-10T09:30:00.000000Z", False),
            "2026-12-10T09:30:00.1234567Z": ("2026-12-10T09:30:00.123456Z", False),
            "2026-12-10T09:30:00.123Z": ("2026-12-10T09:30:00.123000Z", False),
            "2026-12-10T10:30:00+01:00": ("2026-12-10T09:30:00.000000Z", False),
            "2026-12-10T04:30:00-0500": ("2026-12-10T09:30:00.000000Z", False),
            "2026-12-10 10:30:00 +0100": ("2026-12-10T09:30:00.000000Z", False),
            "2026-12-10T09:30:00.123456789+00:00": ("2026-12-10T09:30:00.123456Z", False),
            "2026-12-10 09:30:00": ("2026-12-10T09:30:00.000000Z", True),
            "2026-12-10T09:30": ("2026-12-10T09:30:00.000000Z", True),
            "/Date(1796895000000)/": ("2026-12-10T09:30:00.000000Z", False),
            1796895000: ("2026-12-10T09:30:00.000000Z", False),
            "1796895000000": ("2026-12-10T09:30:00.000000Z", False),
        }
        for value, (expected, assumed) in cases.items():
            with self.subTest(value=value):
                moment, assumed_utc = self.et.parse_event_time(value)
                self.assertEqual(self.et.format_utc(moment), expected)
                self.assertEqual(assumed_utc, assumed)
                self.assertEqual(len(self.et.format_utc(moment)), 27)

    def test_calendar_edges_are_unparseable_not_fatal(self):
        # Shifting these to UTC leaves the representable range; that must
        # read as "no usable time", never raise, and a query bound answers 400.
        from fastapi import HTTPException
        from app.event_filters import time_bound
        for value in ("0001-01-01T00:30:00+01:00", "9999-12-31T23:30:00-01:00"):
            with self.subTest(value=value):
                self.assertEqual(self.et.parse_event_time(value), (None, False))
                with self.assertRaises(HTTPException) as caught:
                    time_bound("from", value)
                self.assertEqual(caught.exception.status_code, 400)
        moment, _ = self.et.parse_event_time("0001-01-01T00:30:00Z")
        self.assertEqual(self.et.format_utc(moment), "0001-01-01T00:30:00.000000Z")
        edge = datetime(9999, 12, 31, 23, 59, tzinfo=UTC)
        self.assertEqual(self.et.event_time("2026-12-10T00:00:00Z", edge)[0],
                         "2026-12-10T00:00:00.000000Z")

    def test_unparseable(self):
        for value in ("", None, "yesterday", "2026-13-40T00:00:00Z", "12/10/2026 10:30:00", True, "7"):
            with self.subTest(value=value):
                self.assertEqual(self.et.parse_event_time(value), (None, False))

    def test_flags(self):
        received = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
        ts, flags = self.et.event_time("garbage", received)
        self.assertEqual((ts, flags), ("2026-12-10T12:00:00.000000Z", {"ts_source": "ingest"}))
        self.assertEqual(self.et.event_time("2026-12-10T12:10:00Z", received)[1]["ts_skew"], "future")
        self.assertNotIn("ts_skew", self.et.event_time("2026-12-10T12:04:00Z", received)[1])
        self.assertEqual(self.et.event_time("2026-12-08T12:00:00Z", received)[1]["ts_skew"], "past")
        self.assertTrue(self.et.event_time("2026-12-10 11:00:00", received)[1]["ts_assumed_utc"])

    def test_bounds_and_text_order(self):
        from fastapi import HTTPException
        from app.event_filters import time_bound
        values = ["2026-12-10T09:30:00.5Z", "2026-12-10T09:30:00Z", "2026-12-10T09:30:00.123456Z",
                  "2026-12-10 09:29:59"]
        normalized = sorted(time_bound("from", v) for v in values)
        self.assertEqual(normalized, [
            "2026-12-10T09:29:59.000000Z", "2026-12-10T09:30:00.000000Z",
            "2026-12-10T09:30:00.123456Z", "2026-12-10T09:30:00.500000Z",
        ])
        with self.assertRaises(HTTPException) as caught:
            time_bound("from", "not a time")
        self.assertEqual(caught.exception.status_code, 400)


class _ApiCase(unittest.TestCase):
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

    def row(self, event_id, columns="ts_utc, evidence_class, parsed_json, timestamp"):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            return dict(conn.execute(f"SELECT {columns} FROM events WHERE id = ?", (event_id,)).fetchone())
        finally:
            conn.close()


def ev(timestamp, message="m", **extra):
    base = {"source_computer": "PC1", "channel": "Security", "event_id": 4624,
            "level": "info", "message": message, "timestamp": timestamp}
    base.update(extra)
    return base


class IngestEventTimeTest(_ApiCase):
    def test_ts_utc_is_normalized_and_original_kept(self):
        body = self.ingest([ev("2026-12-10T10:30:00+01:00")])
        row = self.row(body["ids"][0])
        self.assertEqual(row["ts_utc"], "2026-12-10T09:30:00.000000Z")
        self.assertEqual(row["timestamp"], "2026-12-10T10:30:00+01:00")
        parsed = json.loads(row["parsed_json"])
        self.assertEqual(parsed["ts_source"], "event")

    def test_unparseable_time_falls_back_to_ingest_time(self):
        before = iso(datetime.now(UTC) - timedelta(seconds=5))
        body = self.ingest([ev("not a time"), ev("")])
        for event_id in body["ids"]:
            row = self.row(event_id)
            self.assertGreaterEqual(row["ts_utc"], before)
            self.assertEqual(len(row["ts_utc"]), 27)
            self.assertEqual(json.loads(row["parsed_json"])["ts_source"], "ingest")

    def test_calendar_edge_times_fall_back_to_ingest_time(self):
        body = self.ingest([ev("0001-01-01T00:30:00+01:00"), ev("9999-12-31T23:30:00-01:00")])
        self.assertEqual((body["inserted"], body["rejected"]), (2, []))
        for event_id in body["ids"]:
            row = self.row(event_id)
            self.assertEqual(json.loads(row["parsed_json"])["ts_source"], "ingest")
            self.assertEqual(len(row["ts_utc"]), 27)

    def test_zone_less_and_future_times_are_flagged(self):
        future = iso(datetime.now(UTC) + timedelta(hours=3))
        body = self.ingest([ev("2026-12-10 09:00:00"), ev(future)])
        assumed = json.loads(self.row(body["ids"][0])["parsed_json"])
        self.assertTrue(assumed["ts_assumed_utc"])
        skewed = json.loads(self.row(body["ids"][1])["parsed_json"])
        self.assertEqual(skewed["ts_skew"], "future")

    def test_evidence_class(self):
        cases = [
            (ev("2026-12-10T09:00:00Z"), "evidence"),
            (ev("2026-12-10T09:00:00Z", channel="System", event_id=7036), "standard"),
            (ev("2026-12-10T09:00:00Z", channel="System", event_id=7045), "evidence"),
            (ev("2026-12-10T09:00:00Z", channel="Application", event_id=1,
                message="powershell -enc AAAA"), "evidence"),
            (ev("2026-12-10T09:00:00Z", channel="mirror0", source_type="net_sensor"), "standard"),
            ({"source_computer": "lin1", "source_type": "linux_journald", "channel": "ssh.service",
              "message": "Accepted publickey for root", "fields": {"unit": "ssh.service",
              "syslog_identifier": "sshd", "priority": "6"}}, "evidence"),
            ({"source_computer": "lin1", "source_type": "linux_journald", "channel": "cron.service",
              "message": "session opened", "fields": {"unit": "cron.service",
              "syslog_identifier": "CRON", "priority": "6"}}, "standard"),
        ]
        body = self.ingest([event for event, _ in cases])
        for event_id, (event, expected) in zip(body["ids"], cases):
            with self.subTest(channel=event.get("channel")):
                self.assertEqual(self.row(event_id)["evidence_class"], expected)

    def test_bulk_ingest_sets_ts_utc_and_class(self):
        doc = {"@timestamp": "2026-12-10T09:30:00.1234567Z", "host": {"name": "PC1"},
               "message": "logon", "winlog": {"channel": "Security", "event_id": 4624}}
        body = "\n".join(['{"index": {}}', json.dumps(doc)]) + "\n"
        response = self.client.post("/api/v1/events/_bulk", content=body,
                                    headers={"content-type": "application/x-ndjson"})
        item = response.json()["items"][0]["index"]
        row = self.row(int(item["_id"]))
        self.assertEqual(row["ts_utc"], "2026-12-10T09:30:00.123456Z")
        self.assertEqual(row["evidence_class"], "evidence")


class EventListTimeFilterTest(_ApiCase):
    def test_window_matches_every_sender_format(self):
        inside = [
            "2026-12-10T09:30:00.1234567Z",
            "2026-12-10T10:30:00+01:00",
            "2026-12-10 09:45:00",
            "2026-12-10 10:30:00 +0100",
        ]
        outside = ["2026-12-10T10:30:00Z", "2026-12-10T08:59:59.999Z"]
        self.ingest([ev(t, message=f"in {n}") for n, t in enumerate(inside)]
                    + [ev(t, message=f"out {n}") for n, t in enumerate(outside)])
        response = self.client.get("/api/v1/events", params={
            "from": "2026-12-10T09:00:00.000Z", "to": "2026-12-10T10:00:00.000Z", "limit": 50,
        })
        self.assertEqual(response.status_code, 200, response.text)
        messages = sorted(item["message"] for item in response.json()["items"])
        self.assertEqual(messages, ["in 0", "in 1", "in 2", "in 3"])
        self.assertTrue(all(len(item["ts_utc"]) == 27 for item in response.json()["items"]))

    def test_bad_bound_is_a_400(self):
        response = self.client.get("/api/v1/events", params={"from": "last tuesday"})
        self.assertEqual(response.status_code, 400)

    def test_sort_by_event_time_uses_normalized_time(self):
        self.ingest([ev("2026-12-10T10:30:00+01:00", message="09:30Z"),
                     ev("2026-12-10T09:45:00Z", message="09:45Z"),
                     ev("2026-12-10 09:00:00", message="09:00Z")])
        response = self.client.get("/api/v1/events", params={"sort_by": "timestamp", "sort_order": "asc"})
        self.assertEqual([i["message"] for i in response.json()["items"]], ["09:00Z", "09:30Z", "09:45Z"])


class ComputerViewTest(_ApiCase):
    def test_last_24h_series_excludes_older_rows_and_list_is_ingest_order(self):
        now = datetime.now(UTC)
        old = (now - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        forged = (now + timedelta(days=300)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.ingest([ev(old, message="old"), ev(forged, message="forged"), ev(recent, message="recent")])
        computer_id = self.client.get("/api/v1/computers").json()["items"][0]["id"]
        body = self.client.get(f"/api/v1/computers/{computer_id}/events").json()
        self.assertEqual([i["message"] for i in body["items"]], ["recent", "forged", "old"])
        series_total = sum(b["count"] for b in body["over_time"])
        self.assertEqual(series_total, 1)
        detail = self.client.get(f"/api/v1/computers/{computer_id}").json()
        self.assertEqual(len(detail["first_event_seen"]), 27)
        self.assertLess(detail["first_event_seen"], detail["last_event_seen"])


class BackfillTest(_ApiCase):
    def insert_legacy(self, timestamp, created_at, channel="Security", event_id=4625, message="legacy",
                      parsed_json="{}"):
        conn = sqlite3.connect(self.path)
        try:
            cur = conn.execute(
                "INSERT INTO events (source_computer, channel, event_id, timestamp, level, message,"
                " parsed_json, created_at) VALUES ('PC1', ?, ?, ?, 'info', ?, ?, ?)",
                (channel, event_id, timestamp, message, parsed_json, created_at),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    def test_backfill_converges_and_picks_up_rows_written_later(self):
        from app import eventtime, housekeeping
        good = self.insert_legacy("2026-12-10T09:30:00.1234567Z", "2026-12-10 09:30:05")
        bad = self.insert_legacy("", "2026-12-10 09:40:00", channel="System", event_id=7036)
        updated = asyncio.run(housekeeping.backfill_event_time(chunk=1, pause=0))
        self.assertEqual(updated, 2)
        self.assertTrue(eventtime.backfill_state["complete"])
        self.assertEqual(self.row(good)["ts_utc"], "2026-12-10T09:30:00.123456Z")
        self.assertEqual(self.row(good)["evidence_class"], "evidence")
        bad_row = self.row(bad)
        self.assertEqual(bad_row["ts_utc"], "2026-12-10T09:40:00.000000Z")
        self.assertEqual(bad_row["evidence_class"], "standard")
        self.assertEqual(json.loads(bad_row["parsed_json"])["ts_source"], "ingest")
        # A row an older build writes after a rollback is picked up next time.
        later = self.insert_legacy("2026-12-10T11:00:00Z", "2026-12-10 11:00:01")
        self.assertEqual(asyncio.run(housekeeping.backfill_event_time(pause=0)), 1)
        self.assertEqual(self.row(later)["ts_utc"], "2026-12-10T11:00:00.000000Z")
        self.assertEqual(asyncio.run(housekeeping.backfill_event_time(pause=0)), 0)

    def test_bad_row_does_not_stop_the_backfill(self):
        from app import housekeeping
        edge = self.insert_legacy("0001-01-01T00:30:00+01:00", "2026-12-10 09:00:00")
        normal = self.insert_legacy("2026-12-10T09:30:00Z", "2026-12-10 09:30:01")
        self.assertEqual(asyncio.run(housekeeping.backfill_event_time(chunk=1, pause=0)), 2)
        edge_row = self.row(edge)
        self.assertEqual(edge_row["ts_utc"], "2026-12-10T09:00:00.000000Z")
        self.assertEqual(json.loads(edge_row["parsed_json"])["ts_source"], "ingest")
        self.assertEqual(self.row(normal)["ts_utc"], "2026-12-10T09:30:00.000000Z")

    def test_unexpected_per_row_failure_falls_back_to_created_at(self):
        from unittest import mock
        from app import eventtime, housekeeping
        real = eventtime.event_time

        def flaky(value, received):
            if value == "explode":
                raise RuntimeError("parser bug")
            return real(value, received)

        bad = self.insert_legacy("explode", "2026-12-10 08:00:00")
        good = self.insert_legacy("2026-12-10T08:30:00Z", "2026-12-10 08:30:01")
        with mock.patch.object(eventtime, "event_time", flaky):
            self.assertEqual(asyncio.run(housekeeping.backfill_event_time(pause=0)), 2)
        bad_row = self.row(bad)
        self.assertEqual(bad_row["ts_utc"], "2026-12-10T08:00:00.000000Z")
        self.assertEqual(json.loads(bad_row["parsed_json"])["ts_source"], "ingest")
        self.assertEqual(bad_row["evidence_class"], "evidence")
        self.assertEqual(self.row(good)["ts_utc"], "2026-12-10T08:30:00.000000Z")

    def test_queries_fall_back_to_created_at_until_backfilled(self):
        from app import eventtime
        eventtime.backfill_state["complete"] = False
        self.insert_legacy("garbage", "2026-12-10 09:30:00")
        response = self.client.get("/api/v1/events", params={
            "from": "2026-12-10T09:00:00Z", "to": "2026-12-10T10:00:00Z"})
        self.assertEqual(response.json()["total"], 1)


class SchemaVersionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._old_db_path = database.DB_PATH
        database.DB_PATH = self.path

    def tearDown(self):
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def version(self, path=None):
        conn = sqlite3.connect(path or self.path)
        try:
            return conn.execute("PRAGMA user_version").fetchone()[0]
        finally:
            conn.close()

    def test_fresh_database_is_stamped_without_backup(self):
        asyncio.run(init_db())
        self.assertEqual(self.version(), database.SCHEMA_VERSION)
        self.assertFalse(os.path.exists(f"{self.path}.pre-{database.SCHEMA_VERSION}"))

    def test_existing_database_is_backed_up_once_then_stamped(self):
        conn = sqlite3.connect(self.path)
        conn.executescript(
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, source_computer TEXT NOT NULL,"
            " channel TEXT, event_id INTEGER, provider_name TEXT, timestamp TEXT, raw_json TEXT,"
            " parsed_json TEXT, level TEXT, keywords TEXT, computer_name TEXT, user_sid TEXT,"
            " process_id INTEGER, thread_id INTEGER, correlation_id TEXT, message TEXT,"
            " created_at TEXT DEFAULT (datetime('now')));"
            "INSERT INTO events (source_computer, message) VALUES ('PC1', 'before upgrade');"
        )
        conn.commit()
        conn.close()
        asyncio.run(init_db())
        backup = f"{self.path}.pre-{database.SCHEMA_VERSION}"
        self.assertTrue(os.path.exists(backup))
        conn = sqlite3.connect(backup)
        self.assertEqual(conn.execute("SELECT message FROM events").fetchall(), [("before upgrade",)])
        cols = {r[1] for r in conn.execute("PRAGMA table_info(events)")}
        conn.close()
        self.assertNotIn("ts_utc", cols)
        self.assertEqual(self.version(), database.SCHEMA_VERSION)
        cols = {r[1] for r in sqlite3.connect(self.path).execute("PRAGMA table_info(events)")}
        self.assertTrue({"ts_utc", "evidence_class"} <= cols)
        stamp = os.path.getmtime(backup)
        asyncio.run(init_db())
        self.assertEqual(os.path.getmtime(backup), stamp)

    def test_newer_version_is_logged_not_refused(self):
        asyncio.run(init_db())
        conn = sqlite3.connect(self.path)
        conn.execute(f"PRAGMA user_version = {database.SCHEMA_VERSION + 5}")
        conn.commit()
        conn.close()
        with self.assertLogs("app.database", level="WARNING"):
            asyncio.run(init_db())
        self.assertEqual(self.version(), database.SCHEMA_VERSION + 5)


if __name__ == "__main__":
    unittest.main()

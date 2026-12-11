"""Tests for /events/{id}/context related-event scoping.

The context endpoint used to OR a correlation-id match into a same-host
query.  For Linux/journald events the correlation id is always empty, so the
OR matched every empty-correlation event from every host -- exactly the
"related events from other machines" bug.  These tests pin the replacement
behaviour: same host always, correlation only when meaningful, robust time
window, labelled relations, and an opt-in separate cross-host bucket.

Run in the application image:

    docker run --rm -v "$PWD/backend:/app" --entrypoint python3 \
      windows-event-collector-eventhorizon -m unittest discover -s /app/tests -v
"""
import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import settings
from app.database import init_db
from app.main import app

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Security"
SEC_AUDIT = "Microsoft-Windows-Security-Auditing"


class EventContextTest(unittest.TestCase):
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

    # --- fixtures ----------------------------------------------------------

    def add_event(
        self,
        computer="ws01.example",
        channel="kernel",
        event_id=1000301,
        provider="kernel",
        timestamp="2026-12-10T19:37:30.753335Z",
        correlation="",
        created_at="2026-12-10 19:37:31",
        level="error",
        process_id=None,
        source_type="linux_journald",
    ):
        self._message_seq += 1
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO events
               (source_computer, channel, event_id, provider_name, timestamp,
                correlation_id, created_at, level, process_id, message,
                source_type)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                computer, channel, event_id, provider, timestamp,
                correlation, created_at, level, process_id,
                "fixture event %d" % self._message_seq, source_type,
            ),
        )
        new_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return new_id

    def context(self, event_id, **params):
        response = self.client.get(
            f"/api/v1/events/{event_id}/context", params=params
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    @staticmethod
    def ids(events):
        return [e["id"] for e in events]

    @staticmethod
    def computers(events):
        return {e["source_computer"] for e in events}

    # --- same-host scoping -------------------------------------------------

    def test_empty_correlation_never_crosses_machines(self):
        """The anchor has no correlation id: only ws01.example may be related."""
        anchor = self.add_event(computer="ws01.example", correlation="")
        local = self.add_event(
            computer="ws01.example", channel="user@1000.service", event_id=1000902,
            provider="systemd", timestamp="2026-12-10T19:38:00Z",
        )
        remote_linux = self.add_event(
            computer="ws02.example", channel="kernel", event_id=1000301,
            provider="kernel", timestamp="2026-12-10T19:38:00Z",
        )
        remote_windows = self.add_event(
            computer="WS-0042", channel=SYSMON, event_id=3,
            provider="Microsoft-Windows-Sysmon", timestamp="2026-12-10T19:39:00Z",
            correlation="",
        )

        body = self.context(anchor)

        self.assertEqual(self.computers(body["related_events"]), {"ws01.example"})
        self.assertEqual(self.ids(body["related_events"]), [local])
        self.assertNotIn(remote_linux, self.ids(body["related_events"]))
        self.assertNotIn(remote_windows, self.ids(body["related_events"]))
        self.assertEqual(body["total_related"], 1)

    def test_zero_guid_and_dash_correlation_do_not_widen(self):
        for correlation in (
            "00000000-0000-0000-0000-000000000000",
            "{00000000-0000-0000-0000-000000000000}",
            "-",
            "   ",
        ):
            with self.subTest(correlation=correlation):
                anchor = self.add_event(
                    computer="ws01.example", correlation=correlation,
                    timestamp="2026-12-10T20:00:00Z",
                )
                self.add_event(
                    computer="ws01.example", channel="local", event_id=1,
                    provider="local", timestamp="2026-12-10T20:01:00Z",
                )
                self.add_event(
                    computer="OTHER-PC", correlation=correlation,
                    timestamp="2026-12-10T20:01:00Z",
                )
                body = self.context(anchor)
                self.assertEqual(self.computers(body["related_events"]), {"ws01.example"})

    def test_correlation_match_is_included_labelled_and_ranked_first(self):
        corr = "{5426d1bf-76f1-0008-4574-0e55f176dd01}"
        anchor = self.add_event(
            computer="TEST-PC", channel=SECURITY, event_id=4624,
            provider=SEC_AUDIT, timestamp="2026-12-10T10:00:00.1234567Z",
            correlation=corr, source_type="windows",
        )
        # 20 minutes away but shares the activity id.
        correlated = self.add_event(
            computer="TEST-PC", channel=SECURITY, event_id=4672,
            provider=SEC_AUDIT, timestamp="2026-12-10T10:20:00Z",
            correlation=corr, source_type="windows",
        )
        # Same signature, 10 minutes away, no correlation.
        same_signature = self.add_event(
            computer="TEST-PC", channel=SECURITY, event_id=4624,
            provider=SEC_AUDIT, timestamp="2026-12-10T10:10:00Z",
            correlation="", source_type="windows",
        )
        # Nearest event, but neither correlation nor signature.
        nearest_host_only = self.add_event(
            computer="TEST-PC", channel=SECURITY, event_id=4688,
            provider=SEC_AUDIT, timestamp="2026-12-10T10:01:00Z",
            correlation="", source_type="windows",
        )
        # Same correlation id on another machine must not leak by default.
        other_host = self.add_event(
            computer="OTHER-PC", channel=SECURITY, event_id=4624,
            provider=SEC_AUDIT, timestamp="2026-12-10T10:05:00Z",
            correlation=corr, source_type="windows",
        )

        body = self.context(anchor)
        relations = {e["id"]: e["relation"] for e in body["related_events"]}

        self.assertEqual(relations[correlated], "same_correlation")
        self.assertEqual(relations[same_signature], "same_signature")
        self.assertEqual(relations[nearest_host_only], "same_host")
        self.assertNotIn(other_host, relations)
        # Correlation outranks same-signature, which outranks proximity.
        self.assertEqual(
            self.ids(body["related_events"]),
            [correlated, same_signature, nearest_host_only],
        )
        self.assertEqual(self.ids(body["same_correlation"]), [correlated])
        self.assertEqual(self.computers(body["related_events"]), {"TEST-PC"})

    def test_same_process_bucket_is_same_host(self):
        anchor = self.add_event(computer="ws01.example", process_id=4242)
        local = self.add_event(
            computer="ws01.example", process_id=4242,
            timestamp="2026-12-10T19:38:00Z",
        )
        self.add_event(
            computer="OTHER-PC", process_id=4242,
            timestamp="2026-12-10T19:38:00Z",
        )
        body = self.context(anchor)
        self.assertEqual(self.ids(body["same_process"]), [local])

    # --- time window -------------------------------------------------------

    def test_events_outside_window_are_excluded(self):
        anchor = self.add_event(timestamp="2026-12-10T10:00:00Z")
        inside = self.add_event(timestamp="2026-12-10T10:29:59Z")
        outside = self.add_event(timestamp="2026-12-10T10:30:01Z")

        body = self.context(anchor, window_minutes=30)
        self.assertEqual(self.ids(body["related_events"]), [inside])
        self.assertNotIn(outside, self.ids(body["related_events"]))

        wider = self.context(anchor, window_minutes=60)
        self.assertEqual(
            sorted(self.ids(wider["related_events"])), sorted([inside, outside])
        )

    def test_mixed_timestamp_formats_parse(self):
        anchor = self.add_event(timestamp="2026-12-10T19:37:30.753335Z")
        formats = [
            "2026-12-10T19:38:00Z",              # RFC3339 Z
            "2026-12-10T19:39:00.1234567Z",      # .NET 7-digit fraction
            "2026-12-10T19:40:00+00:00",         # explicit UTC offset
            "2026-12-10 19:41:00",               # space separated, no suffix
        ]
        expected = [
            self.add_event(timestamp=value) for value in formats
        ]

        body = self.context(anchor, window_minutes=10)
        self.assertEqual(sorted(self.ids(body["related_events"])), sorted(expected))

    def test_unparseable_timestamp_falls_back_to_created_at(self):
        anchor = self.add_event(
            timestamp="", created_at="2026-12-10 10:00:00",
        )
        inside = self.add_event(timestamp="2026-12-10T10:05:00Z")
        outside = self.add_event(timestamp="2026-12-10T10:40:00Z")
        self.add_event(computer="OTHER-PC", timestamp="2026-12-10T10:05:00Z")

        body = self.context(anchor, window_minutes=30)
        self.assertEqual(self.ids(body["related_events"]), [inside])
        self.assertNotIn(outside, self.ids(body["related_events"]))
        self.assertEqual(body["window"]["anchor_field"], "created_at")
        self.assertTrue(body["window"]["note"])
        self.assertTrue(body["window"]["from"])
        self.assertTrue(body["window"]["to"])

    def test_no_usable_anchor_returns_same_host_recent_without_500(self):
        anchor = self.add_event(timestamp="not-a-date", created_at="")
        recent = self.add_event(
            computer="ws01.example", channel="local", event_id=7, provider="local",
            timestamp="2026-12-10T10:05:00Z",
        )
        self.add_event(computer="OTHER-PC", timestamp="2026-12-10T10:05:00Z")

        body = self.context(anchor)
        self.assertEqual(self.computers(body["related_events"]), {"ws01.example"})
        self.assertIn(recent, self.ids(body["related_events"]))
        self.assertEqual(body["window"]["anchor_field"], "")
        self.assertEqual(body["window"]["from"], "")
        self.assertIn("without a time window", body["window"]["note"])
        self.assertEqual(body["related_events"][0]["relation"], "same_host")

    # --- cross-host bucket -------------------------------------------------

    def test_include_other_hosts_uses_separate_bucket(self):
        anchor = self.add_event(
            computer="ws01.example", channel="kernel", event_id=1000301,
            provider="kernel", timestamp="2026-12-10T10:00:00Z",
        )
        local = self.add_event(
            computer="ws01.example", channel="kernel", event_id=1000301,
            provider="kernel", timestamp="2026-12-10T10:01:00Z",
        )
        remote_same_signature = self.add_event(
            computer="OTHER-PC", channel="kernel", event_id=1000301,
            provider="kernel", timestamp="2026-12-10T10:05:00Z",
        )
        remote_other_signature = self.add_event(
            computer="OTHER-PC", channel="kernel", event_id=9999,
            provider="kernel", timestamp="2026-12-10T10:05:00Z",
        )

        default = self.context(anchor)
        self.assertNotIn("other_hosts", default)
        self.assertEqual(self.computers(default["related_events"]), {"ws01.example"})
        self.assertEqual(self.ids(default["related_events"]), [local])

        body = self.context(anchor, include_other_hosts="true")
        self.assertEqual(self.computers(body["related_events"]), {"ws01.example"})
        self.assertEqual(
            self.ids(body["other_hosts"]), [remote_same_signature]
        )
        self.assertNotIn(remote_other_signature, self.ids(body["other_hosts"]))
        self.assertEqual(body["other_hosts"][0]["relation"], "other_host")
        self.assertEqual(body["other_hosts_note"], "")

    # --- validation --------------------------------------------------------

    def test_window_minutes_is_validated(self):
        anchor = self.add_event(timestamp="2026-12-10T10:00:00Z")
        for bad in (0, -1, 1441):
            with self.subTest(window_minutes=bad):
                response = self.client.get(
                    f"/api/v1/events/{anchor}/context",
                    params={"window_minutes": bad},
                )
                self.assertEqual(response.status_code, 422, response.text)
        for good in (1, 1440):
            with self.subTest(window_minutes=good):
                self.assertEqual(
                    self.client.get(
                        f"/api/v1/events/{anchor}/context",
                        params={"window_minutes": good},
                    ).status_code,
                    200,
                )


if __name__ == "__main__":
    unittest.main()

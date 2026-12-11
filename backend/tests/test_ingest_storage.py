"""Ingest stores every event that passes the drop rules; nothing is deduplicated.

Ingest used to keep one informational event per content-free signature per
wall-clock minute: a batch of fifty different failed logons, process
creations or service installs was stored as one row, and a localized level
name made errors eligible too.  The signature was also registered before the
batch committed, so a failed batch suppressed its own retry.  The
suppression is gone: identical events are separate rows, and only the
explicit drop rules (WELC_NOISE_FILTER_ENABLED) keep an event out.
"""
import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database, noise_filter
from app.config import settings
from app.database import init_db
from app.main import app
from app.routers import ingest as ingest_module

SECURITY = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"


class _IngestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._saved = {
            name: getattr(settings, name)
            for name in ("auth_mode", "ingest_token", "database_url", "noise_filter_enabled")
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

    def post(self, events):
        return self.client.post("/api/v1/events/ingest", json={"events": events})

    def count(self):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()

    def assert_all_stored(self, events):
        response = self.post(events)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["inserted"], len(events), body)
        self.assertEqual(body["deduped"], 0)
        return body


def event(channel, event_id, message, level="Information", **extra):
    payload = {"source_computer": "PC1", "channel": channel, "event_id": event_id,
               "provider_name": "Provider", "timestamp": "2026-12-10T10:00:00Z",
               "level": level, "message": message}
    payload.update(extra)
    return payload


class EverythingIsStoredTest(_IngestCase):
    def test_distinct_failed_logons_are_all_stored(self):
        self.assert_all_stored([
            event(SECURITY, 4625, f"An account failed to log on. Source: 10.0.0.{n}")
            for n in range(50)
        ])

    def test_identical_events_are_separate_rows(self):
        for channel, event_id in ((SECURITY, 4624), (SYSMON, 1), (POWERSHELL, 4104),
                                  ("System", 7036), ("System", 7045), ("Application", 1000)):
            with self.subTest(channel=channel, event_id=event_id):
                self.assert_all_stored([event(channel, event_id, "same text")] * 5)

    def test_identical_linux_lines_are_separate_rows(self):
        line = {"source_computer": "lin1", "source_type": "linux_journald",
                "channel": "cron.service", "message": "pam_unix(cron:session): session closed",
                "fields": {"unit": "cron.service", "syslog_identifier": "CRON", "priority": "6"}}
        self.assert_all_stored([dict(line) for _ in range(6)])

    def test_resending_a_batch_stores_it_again(self):
        batch = [event("System", 7036, "The service entered the running state.")] * 3
        self.assert_all_stored(batch)
        self.assert_all_stored(batch)
        self.assertEqual(self.count(), 6)

    def test_failed_batch_retry_is_stored(self):
        routine = event("System", 7036, "The service entered the running state.")
        real_get_db = ingest_module.get_db

        async def failing_get_db():
            db = await real_get_db()

            async def broken_commit():
                raise sqlite3.OperationalError("simulated commit failure")

            db.commit = broken_commit
            return db

        with mock.patch.object(ingest_module, "get_db", failing_get_db):
            self.assertGreaterEqual(self.post([routine]).status_code, 500)
        self.assertEqual(self.count(), 0)
        self.assert_all_stored([routine])

    def test_no_deduplication_machinery_remains(self):
        self.assertFalse(hasattr(noise_filter, "repetition_tracker"))
        self.assertFalse(hasattr(noise_filter, "RepetitionTracker"))


class DropRulesTest(_IngestCase):
    HOUSEKEEPING = {"source_computer": "lin1", "source_type": "linux_journald",
                    "channel": "fstrim.service", "message": "fstrim: /: 1 GiB trimmed",
                    "fields": {"unit": "fstrim.service", "syslog_identifier": "fstrim",
                               "priority": "6"}}

    def test_drop_rules_still_apply(self):
        body = self.post([dict(self.HOUSEKEEPING)]).json()
        self.assertEqual((body["inserted"], body["filtered"]), (0, 1))

    def test_windows_events_are_never_dropped(self):
        # The old Windows rules fired only when the channel field held a bare
        # provider name, and would then drop Task Scheduler evidence.
        events = [
            {"source_computer": "PC1", "channel": "Microsoft-Windows-TaskScheduler",
             "event_id": 200, "level": "info", "message": "Task Scheduler launched action"},
            {"source_computer": "PC1", "channel": "Microsoft-Windows-DNS-Client",
             "event_id": 3020, "level": "info", "message": "DNS query completed"},
        ]
        body = self.post(events).json()
        self.assertEqual((body["inserted"], body["filtered"]), (2, 0))
        self.assertFalse(hasattr(noise_filter, "WINDOWS_DROP_RULES"))

    def test_noise_filter_switch_turns_the_drop_rules_off(self):
        settings.noise_filter_enabled = False
        body = self.post([dict(self.HOUSEKEEPING)]).json()
        self.assertEqual((body["inserted"], body["filtered"]), (1, 0))


if __name__ == "__main__":
    unittest.main()

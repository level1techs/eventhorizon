"""POST /api/v1/events/purge: targeted removal of stored noise.

The endpoint takes an event id, optionally narrowed by computer and an
event-time cutoff, refuses a filter that could match everything, defaults to a
dry run, holds open-finding evidence, and caps one call so it cannot lock the
writer for minutes.
"""
import unittest

from tests.api_case import ApiCase
from app.routers import events as events_module

PURGE = "/api/v1/events/purge"


def at(text):
    """A canonical event-time value for the fixtures."""
    return text


class EventPurgeTest(ApiCase):
    def test_an_empty_filter_is_refused(self):
        self.insert_event(event_id=5156)
        refused = [
            {},
            {"dry_run": False},
            {"source_computer": "PC-A"},
            {"before": "2026-01-01T00:00:00Z"},
            {"source_computer": "  ", "before": "2026-01-01T00:00:00Z"},
        ]
        for payload in refused:
            with self.subTest(payload=payload):
                self.assertEqual(self.client.post(PURGE, json=payload).status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 1)

    def test_event_id_zero_is_rejected_by_validation(self):
        self.assertEqual(self.client.post(PURGE, json={"event_id": 0}).status_code, 422)

    def test_an_invalid_before_is_refused(self):
        self.insert_event(event_id=5156)
        response = self.client.post(PURGE, json={"event_id": 5156, "before": "yesterday"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 1)

    def test_the_default_is_a_dry_run(self):
        self.insert_event(event_id=5156)
        body = self.client.post(PURGE, json={"event_id": 5156}).json()
        self.assertEqual(
            body,
            {"matched": 1, "deleted": 0, "dry_run": True, "held": 0, "truncated": False},
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 1)

    def test_event_id_alone_deletes_every_matching_host(self):
        self.insert_event("PC-A", event_id=5156)
        self.insert_event("PC-B", event_id=5156)
        kept = {self.insert_event("PC-A", event_id=4624)}
        body = self.client.post(PURGE, json={"event_id": 5156, "dry_run": False}).json()
        self.assertEqual((body["matched"], body["deleted"], body["truncated"]), (2, 2, False))
        self.assertEqual({row["id"] for row in self.rows("SELECT id FROM events")}, kept)

    def test_host_and_before_narrow_without_an_event_id(self):
        old = self.insert_event(
            "PC-A", event_id=5156, ts_utc=at("2025-12-31T00:00:00.000000Z")
        )
        self.insert_event(
            "PC-A", event_id=4624, ts_utc=at("2025-12-31T00:00:00.000000Z")
        )
        recent = self.insert_event(
            "PC-A", event_id=5156, ts_utc=at("2026-02-01T00:00:00.000000Z")
        )
        other = self.insert_event(
            "PC-B", event_id=5156, ts_utc=at("2025-12-31T00:00:00.000000Z")
        )
        body = self.client.post(
            PURGE,
            json={
                "source_computer": "pc-a",
                "before": "2026-01-01T00:00:00Z",
                "dry_run": False,
            },
        ).json()
        self.assertEqual((body["matched"], body["deleted"]), (2, 2))
        self.assertEqual(
            {row["id"] for row in self.rows("SELECT id FROM events")}, {recent, other}
        )
        self.assertNotIn(old, {row["id"] for row in self.rows("SELECT id FROM events")})

    def test_open_finding_evidence_is_held(self):
        held = self.insert_event("PC-A", event_id=5156)
        self.execute(
            "INSERT INTO findings (event_id, title, status) VALUES (?, 'open case', 'open')",
            (held,),
        )
        body = self.client.post(
            PURGE, json={"event_id": 5156, "dry_run": False}
        ).json()
        self.assertEqual(
            body,
            {"matched": 1, "deleted": 0, "dry_run": False, "held": 1, "truncated": False},
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 1)
        self.assertEqual(self.scalar("SELECT event_id FROM findings"), held)

    def test_a_resolved_findings_anchor_is_released_with_history(self):
        entry = self.insert_event("PC-A", event_id=5156)
        finding = self.execute(
            "INSERT INTO findings (event_id, title, status) VALUES (?, 'closed', 'resolved')",
            (entry,),
        )
        body = self.client.post(PURGE, json={"event_id": 5156, "dry_run": False}).json()
        self.assertEqual((body["matched"], body["deleted"], body["held"]), (1, 1, 0))
        self.assertEqual(self.scalar("SELECT event_id FROM findings WHERE id = ?", (finding,)), None)
        actions = [row["action"] for row in self.rows(
            "SELECT action FROM finding_history WHERE finding_id = ?", (finding,)
        )]
        self.assertIn("evidence_released", actions)

    def test_the_cap_truncates_and_a_second_call_finishes(self):
        saved = events_module.PURGE_EVENT_CAP
        events_module.PURGE_EVENT_CAP = 2
        self.addCleanup(setattr, events_module, "PURGE_EVENT_CAP", saved)
        for _ in range(3):
            self.insert_event("PC-A", event_id=5156)
        first = self.client.post(PURGE, json={"event_id": 5156, "dry_run": False}).json()
        self.assertEqual((first["matched"], first["deleted"], first["truncated"]), (3, 2, True))
        second = self.client.post(PURGE, json={"event_id": 5156, "dry_run": False}).json()
        self.assertEqual((second["matched"], second["deleted"], second["truncated"]), (1, 1, False))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 0)

    def test_a_dry_run_reports_when_the_cap_would_truncate(self):
        saved = events_module.PURGE_EVENT_CAP
        events_module.PURGE_EVENT_CAP = 1
        self.addCleanup(setattr, events_module, "PURGE_EVENT_CAP", saved)
        for _ in range(2):
            self.insert_event("PC-A", event_id=5156)
        body = self.client.post(PURGE, json={"event_id": 5156}).json()
        self.assertEqual(body["deleted"], 0)
        self.assertTrue(body["truncated"])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 2)


if __name__ == "__main__":
    unittest.main()

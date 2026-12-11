"""The purge endpoints: DELETE /housekeeping/purge and the legacy DELETE /events.

Both run the same chunked, hold-aware purge as the hourly housekeeping
pass.  The manual purge takes a short window for routine informational rows
and a long one for everything else (never shorter than the short one), can
be scoped to one computer and previewed with dry_run.  The legacy route
uses one window for both tiers.  Retention itself is tested in
test_retention.py; these tests drive the routes.
"""
import unittest
from datetime import datetime, timedelta, timezone

from tests.api_case import ApiCase

PURGE = "/api/v1/housekeeping/purge"
LEGACY = "/api/v1/events"


def days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


class _PurgeCase(ApiCase):
    def routine(self, days, host="PC-A"):
        return self.insert_event(host, channel="System", event_id=7036, level="info",
                                 evidence_class="standard", created_at=days_ago(days))

    def evidence(self, days, host="PC-A", level="info"):
        return self.insert_event(host, channel="Security", event_id=4625, level=level,
                                 evidence_class="evidence", created_at=days_ago(days))

    def ids(self):
        return {row["id"] for row in self.rows("SELECT id FROM events")}


class ManualPurgeTest(_PurgeCase):
    def test_without_windows_it_uses_the_configured_retention(self):
        from app.config import settings
        saved = (settings.info_retention_days, settings.important_retention_days)
        settings.info_retention_days, settings.important_retention_days = 30, 120
        try:
            kept = {self.routine(20), self.evidence(100)}
            self.routine(40)
            self.evidence(130)
            body = self.client.delete(PURGE).json()
            self.assertEqual((body["info"], body["important"]), (1, 1))
            self.assertEqual(self.ids(), kept)
        finally:
            settings.info_retention_days, settings.important_retention_days = saved

    def test_the_windows_are_validated(self):
        for params in ({"info_days": 0}, {"info_days": 367}, {"important_days": 0},
                       {"important_days": 3661}, {"info_days": "soon"}):
            with self.subTest(params=params):
                self.assertEqual(self.client.delete(PURGE, params=params).status_code, 422)

    def test_each_tier_has_its_own_window(self):
        old_routine = self.routine(10)
        kept = {self.routine(3), self.evidence(10), self.evidence(10, level="warning")}
        old_evidence = self.evidence(40)
        body = self.client.delete(PURGE, params={"info_days": 7, "important_days": 30}).json()
        self.assertEqual(body, {"status": "ok", "dry_run": False, "info": 1, "important": 1, "held_events": 0})
        self.assertEqual(self.ids(), kept)
        self.assertFalse({old_routine, old_evidence} & self.ids())

    def test_the_long_window_is_never_shorter_than_the_short_one(self):
        kept = {self.evidence(100), self.routine(100)}
        body = self.client.delete(PURGE, params={"info_days": 120, "important_days": 30}).json()
        self.assertEqual((body["info"], body["important"]), (0, 0))
        self.assertEqual(self.ids(), kept)

    def test_a_dry_run_reports_and_keeps_everything(self):
        self.routine(30)
        self.evidence(200)
        held = self.evidence(200)
        self.execute("INSERT INTO findings (event_id, title, status) VALUES (?, 'open case', 'open')", (held,))
        before = self.ids()
        body = self.client.delete(PURGE, params={"dry_run": "true"}).json()
        self.assertEqual(body, {"status": "ok", "dry_run": True, "info": 1, "important": 1, "held_events": 1})
        self.assertEqual(self.ids(), before)

    def test_a_scoped_purge_touches_one_computer(self):
        self.routine(30, host="PC-A")
        other = {self.routine(30, host="PC-B"), self.routine(30, host="pc-a")}
        body = self.client.delete(PURGE, params={"source_computer": "PC-A"}).json()
        self.assertEqual(body["info"], 1)
        self.assertEqual(self.ids(), other)  # exact host: not another host, not another case

    def test_resolved_findings_lose_only_the_anchor(self):
        gone = self.evidence(200)
        finding = self.execute("INSERT INTO findings (event_id, title, status) VALUES (?, 'closed', 'resolved')",
                               (gone,))
        self.client.delete(PURGE)
        self.assertEqual(self.ids(), set())
        detail = self.client.get(f"/api/v1/findings/{finding}").json()
        self.assertEqual((detail["event_id"], detail["anchor_event"], detail["missing_evidence_ids"]),
                         (None, None, []))


class LegacyPurgeTest(_PurgeCase):
    def test_one_window_for_both_tiers(self):
        self.routine(10)
        self.evidence(10)
        recent = {self.routine(2), self.evidence(2)}
        response = self.client.delete(LEGACY, params={"older_than_days": 5})
        self.assertEqual(response.json(), {"status": "ok", "deleted": 2, "held_events": 0})
        self.assertEqual(self.ids(), recent)

    def test_the_default_window_is_ninety_days(self):
        self.routine(91)
        kept = {self.routine(89)}
        self.assertEqual(self.client.delete(LEGACY).json()["deleted"], 1)
        self.assertEqual(self.ids(), kept)

    def test_the_window_is_bounded_like_configured_retention(self):
        # A window beyond the date range made the cutoff computation raise
        # OverflowError: an unhandled 500 instead of a validation error.
        kept = {self.routine(10)}
        for days in (0, 36501, 800000):
            with self.subTest(days=days):
                self.assertEqual(self.client.delete(LEGACY, params={"older_than_days": days}).status_code, 422)
        response = self.client.delete(LEGACY, params={"older_than_days": 36500})
        self.assertEqual((response.status_code, response.json()["deleted"]), (200, 0))
        self.assertEqual(self.ids(), kept)

    def test_a_scoped_purge_touches_one_computer(self):
        self.evidence(10, host="PC-A")
        other = {self.evidence(10, host="PC-B")}
        body = self.client.delete(LEGACY, params={"older_than_days": 5, "source_computer": "PC-A"}).json()
        self.assertEqual(body["deleted"], 1)
        self.assertEqual(self.ids(), other)


if __name__ == "__main__":
    unittest.main()

"""The dashboard's /stats: the shape the UI reads and what each number counts.

The 30-second sharing of one result and the storage size are tested in
test_health_stats.py.  These tests check the counts against a known
database: the last 24 hours by ingest time, computers seen in the last five
minutes, open findings (a missing status counts as open), the breakdowns,
the hourly timeline, and the frontend aliases.
"""
import unittest
from datetime import datetime, timedelta, timezone

from tests.api_case import ApiCase, event


def utc_ago(**delta):
    return (datetime.now(timezone.utc) - timedelta(**delta)).strftime("%Y-%m-%d %H:%M:%S")


class StatsTest(ApiCase):
    def stats(self):
        response = self.client.get("/api/v1/stats")
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_an_empty_collector(self):
        body = self.stats()
        for key in ("total_events", "events_today", "events_24h", "total_computers", "active_computers",
                    "computers", "computers_online", "total_findings", "findings_open",
                    "critical_findings", "findings_critical"):
            self.assertEqual(body[key], 0, key)
        self.assertEqual((body["by_channel"], body["by_severity"], body["timeline"]), ({}, {}, []))
        self.assertEqual((body["ingest_rate"], body["storage_used_pct"]), (0, 0))
        self.assertGreater(body["storage_bytes"], 0)  # the database file itself

    def test_counts_breakdowns_and_timeline(self):
        self.ingest([event(host="PC-A", channel="Security"), event(host="PC-A", channel="Security"),
                     event(host="PC-A", channel="System", level="error"),
                     event(host="PC-B", channel="Application", level="warning")])
        self.insert_event("Old-Box", channel="Security", created_at=utc_ago(days=3))
        self.execute("INSERT INTO computers (hostname, last_seen) VALUES ('Old-Box', ?)", (utc_ago(hours=1),))
        anchor = self.scalar("SELECT MIN(id) FROM events")
        for status, severity in (("open", "critical"), ("acknowledged", "critical"),
                                 ("resolved", "high"), (None, "low")):
            self.execute("INSERT INTO findings (event_id, title, status, severity) VALUES (?, 't', ?, ?)",
                         (anchor, status, severity))

        body = self.stats()
        self.assertEqual((body["total_events"], body["events_24h"], body["events_today"]), (5, 4, 4))
        self.assertEqual((body["total_computers"], body["active_computers"]), (3, 2))
        self.assertEqual((body["computers"], body["computers_online"]), (3, 2))
        self.assertEqual((body["total_findings"], body["findings_open"]), (4, 2))
        self.assertEqual((body["critical_findings"], body["findings_critical"]), (2, 2))
        self.assertEqual(body["by_channel"], {"Security": 3, "System": 1, "Application": 1})
        self.assertEqual(body["by_severity"], {"info": 3, "error": 1, "warning": 1})
        self.assertEqual(sum(bucket["count"] for bucket in body["timeline"]), 4)
        for bucket in body["timeline"]:
            self.assertRegex(bucket["bucket"], r"^\d{4}-\d\d-\d\dT\d\d:00:00Z$")
        self.assertEqual(body["ingest_rate"], round(4 / 86400.0, 3))
        self.assertEqual(body["storage_mb"], round(body["storage_bytes"] / (1024 * 1024), 2))


if __name__ == "__main__":
    unittest.main()

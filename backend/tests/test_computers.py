"""Computers: delete with its cascade, list, detail and per-computer events.

DELETE /api/v1/computers/{id} removes the computer, all of its events, the
findings anchored on those events and its IOC match history in one
transaction, and answers with real row counts.  Findings anchored elsewhere
survive and report the evidence they lost.  When anything else still
references the events, the delete is a 409 and nothing is removed.
"""
import json
import os
import sqlite3
import time
import unittest
from datetime import datetime, timedelta, timezone

from tests.api_case import ApiCase, event


def utc_ago(**delta):
    return (datetime.now(timezone.utc) - timedelta(**delta)).strftime("%Y-%m-%d %H:%M:%S")


class _ComputerCase(ApiCase):
    def computer_id(self, hostname):
        items = self.client.get("/api/v1/computers").json()["items"]
        return next(item["id"] for item in items if item["hostname"] == hostname)

    def hostnames(self):
        return sorted(item["hostname"] for item in self.client.get("/api/v1/computers").json()["items"])


class ComputerDeleteTest(_ComputerCase):
    def setUp(self):
        super().setUp()
        ioc = self.client.post("/api/v1/iocs", json={"value": "evil.example"}).json()["id"]
        a = self.ingest([event(host="PC-A", message="contacting evil.example"),
                         event(host="PC-A", message="a2"), event(host="PC-A", message="a3")])["ids"]
        b = self.ingest([event(host="PC-B", message="b1"), event(host="PC-B", message="b2")])["ids"]
        self.a_ids, self.b_ids = a, b
        # A match attributed to PC-A without an event link, as older rows have.
        self.execute("INSERT INTO ioc_matches (ioc_id, event_id, source_computer) VALUES (?, NULL, 'PC-A')",
                     (ioc,))
        manual = self.client.post("/api/v1/findings", json={"event_id": a[1], "title": "manual on A"})
        self.assertEqual(manual.status_code, 201, manual.text)
        # A finding anchored on PC-B that cites a PC-A event as evidence.
        self.execute(
            "INSERT INTO findings (event_id, title, evidence_ids) VALUES (?, 'cross-host', ?)",
            (b[0], json.dumps([b[0], a[2]])))
        rule = self.client.post("/api/v1/benign-rules", json={
            "name": "A baseline", "note": "reviewed", "scope": "computer", "computer": "PC-A",
            "match": {"channel": "Security", "event_id": 4624}})
        self.assertEqual(rule.status_code, 201, rule.text)

    def test_delete_removes_the_computer_its_events_findings_and_matches(self):
        response = self.client.delete(f"/api/v1/computers/{self.computer_id('PC-A')}")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"status": "ok", "deleted_computer": "PC-A", "deleted_events": 3,
                                           "deleted_findings": 2, "deleted_ioc_matches": 2})
        self.assertEqual(self.hostnames(), ["PC-B"])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events WHERE source_computer = 'PC-A'"), 0)
        self.assertEqual(sorted(r["id"] for r in self.rows("SELECT id FROM events")), self.b_ids)
        # The cross-host finding survives and says which evidence is gone.
        findings = self.client.get("/api/v1/findings").json()["items"]
        self.assertEqual([f["title"] for f in findings], ["cross-host"])
        self.assertEqual(findings[0]["missing_evidence_ids"], [str(self.a_ids[2])])
        self.assertEqual([e["id"] for e in findings[0]["evidence"]], [self.b_ids[0]])
        # Configuration stays: the indicator (without history) and the rule.
        self.assertEqual(self.client.get("/api/v1/iocs").json()["items"][0]["matches"], 0)
        self.assertEqual(self.client.get("/api/v1/iocs/matches").json()["items"], [])
        self.assertEqual(self.client.get("/api/v1/benign-rules").json()["total"], 1)

    def test_an_unknown_computer_is_404_and_nothing_is_deleted(self):
        response = self.client.delete("/api/v1/computers/999")
        self.assertEqual((response.status_code, response.json()["detail"]), (404, "Computer not found"))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 5)

    def test_a_blocked_delete_is_a_409_that_keeps_everything(self):
        # Something outside the cascade still references one of PC-A's events.
        self.execute("CREATE TABLE case_notes (id INTEGER PRIMARY KEY, event_id INTEGER REFERENCES events(id))")
        self.execute("INSERT INTO case_notes (event_id) VALUES (?)", (self.a_ids[0],))
        counts = {table: self.scalar(f"SELECT COUNT(*) FROM {table}")
                  for table in ("computers", "events", "findings", "ioc_matches")}
        response = self.client.delete(f"/api/v1/computers/{self.computer_id('PC-A')}")
        self.assertEqual(response.status_code, 409, response.text)
        self.assertIn("No data was deleted", response.json()["detail"])
        self.assertEqual({table: self.scalar(f"SELECT COUNT(*) FROM {table}") for table in counts}, counts)

    def test_the_computer_returns_with_its_next_event(self):
        old_id = self.computer_id("PC-A")
        self.client.delete(f"/api/v1/computers/{old_id}")
        self.ingest([event(host="PC-A", message="back")])
        items = {item["hostname"]: item for item in self.client.get("/api/v1/computers").json()["items"]}
        self.assertNotEqual(items["PC-A"]["id"], old_id)
        self.assertEqual(items["PC-A"]["event_count"], 1)


class LargeComputerDeleteTest(_ComputerCase):
    def test_hosts_with_thousands_of_events_are_deleted_in_chunks(self):
        self.execute("INSERT INTO computers (hostname, last_seen) VALUES ('BIG', datetime('now'))")
        conn = sqlite3.connect(self.path)
        conn.executemany("INSERT INTO events (source_computer, message) VALUES ('BIG', ?)",
                         [(f"e{n}",) for n in range(2500)])
        ids = [row[0] for row in conn.execute("SELECT id FROM events ORDER BY id")]
        conn.execute("INSERT INTO findings (event_id, title) VALUES (?, 'late anchor')", (ids[2300],))
        conn.execute("INSERT INTO iocs (id, value) VALUES (1, 'x.example')")
        # Linked by event only: reported under another source name.
        conn.execute("INSERT INTO ioc_matches (ioc_id, event_id, source_computer) VALUES (1, ?, 'relay')",
                     (ids[1800],))
        conn.commit()
        conn.close()
        response = self.client.delete(f"/api/v1/computers/{self.computer_id('BIG')}")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual((body["deleted_events"], body["deleted_findings"], body["deleted_ioc_matches"]),
                         (2500, 1, 1))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 0)


class ComputerListTest(_ComputerCase):
    def setUp(self):
        super().setUp()
        self.ingest([event(host="PC-Alpha", channel="Security"), event(host="PC-Alpha", channel="System",
                                                                      level="error")])
        self.execute("INSERT INTO computers (hostname, last_seen, os) VALUES ('Old-Box', ?, 'windows')",
                     (utc_ago(hours=1),))
        self.insert_event("Old-Box", created_at=utc_ago(days=3), timestamp="2026-01-01T00:00:00Z",
                          ts_utc="2026-01-01T00:00:00.000000Z")
        self.ingest({"heartbeat": True, "source_computer": "Quiet-Box"})

    def test_list_reports_counts_and_online_status(self):
        body = self.client.get("/api/v1/computers").json()
        self.assertEqual(body["total"], 3)
        items = {item["hostname"]: item for item in body["items"]}
        self.assertEqual((items["PC-Alpha"]["event_count"], items["PC-Alpha"]["status"],
                          items["PC-Alpha"]["is_online"]), (2, "online", True))
        self.assertEqual((items["Old-Box"]["event_count"], items["Old-Box"]["status"]), (1, "offline"))
        self.assertEqual((items["Quiet-Box"]["event_count"], items["Quiet-Box"]["status"]), (0, "online"))
        self.assertTrue(items["Old-Box"]["last_seen"].endswith("Z"))

    def test_search_matches_part_of_the_hostname_case_insensitively(self):
        for query, expected in (("alpha", ["PC-Alpha"]), ("BOX", ["Old-Box", "Quiet-Box"]), ("zzz", [])):
            with self.subTest(query=query):
                items = self.client.get("/api/v1/computers", params={"q": query}).json()["items"]
                self.assertEqual(sorted(item["hostname"] for item in items), expected)

    def test_detail_reports_breakdowns_and_enrollment(self):
        detail = self.client.get(f"/api/v1/computers/{self.computer_id('PC-Alpha')}").json()
        self.assertEqual((detail["event_count"], detail["events_24h"], detail["enrollment_status"]),
                         (2, 2, "enrolled"))
        self.assertEqual(detail["events_by_channel"], {"Security": 1, "System": 1})
        self.assertEqual(detail["events_by_level"], {"info": 1, "error": 1})
        old = self.client.get(f"/api/v1/computers/{self.computer_id('Old-Box')}").json()
        self.assertEqual((old["events_24h"], old["status"], old["first_event_seen"]),
                         (0, "offline", "2026-01-01T00:00:00.000000Z"))
        quiet = self.client.get(f"/api/v1/computers/{self.computer_id('Quiet-Box')}").json()
        self.assertEqual((quiet["enrollment_status"], quiet["clock_skew_seconds"]), ("pending", None))

    def test_unknown_computers_are_404(self):
        self.assertEqual(self.client.get("/api/v1/computers/999").status_code, 404)
        self.assertEqual(self.client.get("/api/v1/computers/999/events").status_code, 404)


class ClockSkewTest(_ComputerCase):
    """clock_skew_seconds: the PC clock minus the collector clock, robustly."""

    def setUp(self):
        super().setUp()
        if not hasattr(time, "tzset"):
            self.skipTest("needs time.tzset to pin the local time zone")
        old = os.environ.get("TZ")

        def restore():
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()

        self.addCleanup(restore)
        # The collector's local time zone must not matter: created_at is UTC.
        # Before, it was read as local time, so on any host not at UTC every
        # skew was off by the zone's offset, and offsets past an hour were
        # dropped as replays: no skew was ever reported.
        os.environ["TZ"] = "EST5"
        time.tzset()

    def stamped(self, host, seconds):
        moment = datetime.now(timezone.utc) + timedelta(seconds=seconds)
        return event(host=host, timestamp=moment.strftime("%Y-%m-%dT%H:%M:%SZ"))

    def skew(self, host):
        return self.client.get(f"/api/v1/computers/{self.computer_id(host)}").json()["clock_skew_seconds"]

    def test_skew_is_the_pc_clock_minus_the_collector_clock(self):
        self.ingest([self.stamped("FAST", 120) for _ in range(3)] + [self.stamped("SLOW", -300)])
        self.assertAlmostEqual(self.skew("FAST"), 120, delta=5)
        self.assertAlmostEqual(self.skew("SLOW"), -300, delta=5)

    def test_replayed_history_is_ignored(self):
        self.ingest([self.stamped("MIXED", -3 * 3600), self.stamped("MIXED", 60), self.stamped("MIXED", 60),
                     self.stamped("REPLAY", -3 * 3600)])
        self.assertAlmostEqual(self.skew("MIXED"), 60, delta=5)
        self.assertIsNone(self.skew("REPLAY"))


class ComputerEventsTest(_ComputerCase):
    def setUp(self):
        super().setUp()
        # Names without numbers: names that differ only in numbers would be
        # one channel family (app.channel_families).
        channels = [f"Channel-{chr(103 + n)}" for n in range(15)]
        events = []
        for n, channel in enumerate(channels):
            events += [event(host="PC1", channel=channel, message=f"{channel} #{k}") for k in range(15 - n)]
        self.ids = self.ingest(events)["ids"]
        # Housekeeping channels never make the chart.
        self.insert_event("PC1", channel="init.scope")
        self.insert_event("PC1", channel="snapd.refresh.service")
        self.cid = self.computer_id("PC1")

    def page(self, **params):
        response = self.client.get(f"/api/v1/computers/{self.cid}/events", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_pages_are_newest_first_with_severity(self):
        first = self.page(page=1, page_size=10)
        self.assertEqual((first["total"], first["page"], first["page_size"]), (len(self.ids) + 2, 1, 10))
        second = self.page(page=2, page_size=10)
        ids = [item["id"] for item in first["items"] + second["items"]]
        self.assertEqual(ids, sorted(ids, reverse=True))
        self.assertEqual(len(set(ids)), 20)
        self.assertEqual({item["severity"] for item in first["items"]}, {"info"})
        aliased = self.page(limit=10, offset=10)
        self.assertEqual([item["id"] for item in aliased["items"]], [item["id"] for item in second["items"]])
        self.assertEqual(aliased["events"], aliased["items"])

    def test_the_chart_keeps_twelve_channels_and_merges_the_rest(self):
        bars = self.page()["channel_bars"]
        self.assertEqual(len(bars), 13)
        self.assertEqual(bars[0], {"label": "Channel-g", "count": 15, "name_count": 1, "channel": "Channel-g"})
        # The three smallest channels (3 + 2 + 1 events) become one bar,
        # which links nowhere.
        self.assertEqual(bars[-1], {"label": "Other (3 channels)", "count": 6, "name_count": 3})
        labels = [bar["label"] for bar in bars]
        self.assertNotIn("init.scope", labels)
        self.assertNotIn("snapd.refresh.service", labels)

    def test_recent_activity_is_bucketed_by_hour(self):
        over_time = self.page()["over_time"]
        self.assertEqual(sum(bucket["count"] for bucket in over_time), len(self.ids) + 2)
        for bucket in over_time:
            self.assertRegex(bucket["bucket"], r"^\d{4}-\d\d-\d\dT\d\d:00:00Z$")

    def test_old_activity_falls_back_to_daily_buckets(self):
        self.execute("INSERT INTO computers (hostname, last_seen) VALUES ('Archive', ?)", (utc_ago(days=5),))
        for days in (5, 5, 4):
            self.insert_event("Archive", created_at=utc_ago(days=days), timestamp=None)
        body = self.client.get(f"/api/v1/computers/{self.computer_id('Archive')}/events").json()
        self.assertEqual([bucket["count"] for bucket in body["over_time"]], [2, 1])
        for bucket in body["over_time"]:
            self.assertRegex(bucket["bucket"], r"^\d{4}-\d\d-\d\d$")


if __name__ == "__main__":
    unittest.main()

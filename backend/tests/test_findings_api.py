"""The findings list and single-finding routes beyond the lifecycle tests.

GET /findings pages newest first (page/page_size, or the UI's limit/offset),
and reports status_counts (status filter ignored) and severity_counts
(severity filter ignored, missing severities counted as info).  event_id
finds findings that reference an event as anchor or as an exact evidence
entry, anchors first.  Evidence ids whose events are gone are listed in
missing_evidence_ids instead of vanishing.
"""
import json
import sqlite3
import unittest
from datetime import datetime, timedelta

from tests.api_case import ApiCase

FINDINGS = "/api/v1/findings"


class _FindingCase(ApiCase):
    def add(self, event_id=None, title="t", status="open", severity="high", kind="security",
            evidence=None, created_at=None):
        return self.execute(
            "INSERT INTO findings (event_id, title, status, severity, finding_type, evidence_ids, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, COALESCE(?, datetime('now')))",
            (event_id, title, status, severity, kind,
             evidence if isinstance(evidence, (str, type(None))) else json.dumps(evidence), created_at))

    def listing(self, **params):
        response = self.client.get(FINDINGS, params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()


class PagingTest(_FindingCase):
    def setUp(self):
        super().setUp()
        self.event = self.insert_event()
        start = datetime(2026, 12, 1, 8, 0, 0)
        conn = sqlite3.connect(self.path)
        conn.executemany(
            "INSERT INTO findings (event_id, title, severity, created_at) VALUES (?, ?, 'low', ?)",
            [(self.event, f"f{n}", (start + timedelta(minutes=n)).strftime("%Y-%m-%d %H:%M:%S"))
             for n in range(120)])
        conn.commit()
        conn.close()

    def test_pages_are_newest_first_and_cover_everything_once(self):
        pages = [self.listing(page=page, page_size=50) for page in (1, 2, 3)]
        self.assertEqual([len(p["items"]) for p in pages], [50, 50, 20])
        self.assertEqual({(p["total"], p["page_size"]) for p in pages}, {(120, 50)})
        titles = [item["title"] for page in pages for item in page["items"]]
        self.assertEqual(titles, [f"f{n}" for n in range(119, -1, -1)])
        self.assertEqual(self.listing(page=4, page_size=50)["items"], [])

    def test_limit_and_offset_are_page_aliases(self):
        aliased = self.listing(limit=7, offset=14)
        paged = self.listing(page=3, page_size=7)
        self.assertEqual((aliased["page"], aliased["page_size"]), (3, 7))
        self.assertEqual([i["id"] for i in aliased["items"]], [i["id"] for i in paged["items"]])
        self.assertEqual(aliased["findings"], aliased["items"])

    def test_findings_from_one_second_page_without_gaps_or_repeats(self):
        self.execute("UPDATE findings SET created_at = '2026-12-10 10:00:00'")
        seen = [item["id"] for page in (1, 2, 3) for item in self.listing(page=page, page_size=50)["items"]]
        self.assertEqual(sorted(seen), sorted(set(seen)))
        self.assertEqual(len(seen), 120)

    def test_page_bounds_are_validated(self):
        for params in ({"page": 0}, {"page_size": 0}, {"page_size": 201}, {"limit": 501}, {"offset": -1}):
            with self.subTest(params=params):
                self.assertEqual(self.client.get(FINDINGS, params=params).status_code, 422)


class CountsTest(_FindingCase):
    def setUp(self):
        super().setUp()
        self.e1 = self.insert_event()
        self.add(self.e1, status="open", severity="High")
        self.add(self.e1, status="open", severity="high")
        self.add(self.e1, status=None, severity=None)
        self.add(self.e1, status="acknowledged", severity="critical")
        self.add(self.e1, status="resolved", severity="low", kind="ioc")
        self.add(None, status="false_positive", severity="low")

    def test_status_counts_cover_every_state_and_ignore_the_status_filter(self):
        expected = {"open": 3, "acknowledged": 1, "resolved": 1, "false_positive": 1}
        self.assertEqual(self.listing()["status_counts"], expected)
        body = self.listing(status="acknowledged")
        self.assertEqual((body["total"], body["status_counts"]), (1, expected))
        # The type filter does scope them.
        self.assertEqual(self.listing(type="ioc")["status_counts"],
                         {"open": 0, "acknowledged": 0, "resolved": 1, "false_positive": 0})

    def test_severity_counts_fold_case_and_count_missing_as_info(self):
        self.assertEqual(self.listing()["severity_counts"], {"high": 2, "info": 1, "critical": 1, "low": 2})
        self.assertEqual(self.listing(severity="low")["severity_counts"],
                         {"high": 2, "info": 1, "critical": 1, "low": 2})
        self.assertEqual(self.listing(status="open")["severity_counts"], {"high": 2, "info": 1})
        self.assertEqual(self.listing(event_id=self.e1, status="all")["severity_counts"],
                         {"high": 2, "info": 1, "critical": 1, "low": 1})

    def test_status_lists_all_and_case(self):
        self.assertEqual(self.listing(status="acknowledged,resolved")["total"], 2)
        self.assertEqual(self.listing(status="OPEN")["total"], 3)  # a missing status is open
        self.assertEqual(self.listing(status="all")["total"], 6)
        self.assertEqual(self.listing(status="open, all")["total"], 3)
        response = self.client.get(FINDINGS, params={"status": "open,closed"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("'closed'", response.json()["detail"])


class EventFilterTest(_FindingCase):
    """Exact membership and anchor-first order: test_analysis_event_ids.py."""

    def test_unreadable_evidence_never_breaks_the_event_filter(self):
        event_id = self.insert_event()
        self.add(None, title="legacy text", evidence="not json [")
        listed = self.add(None, title="lists it", evidence=[event_id])
        self.assertEqual([f["id"] for f in self.listing(event_id=event_id)["items"]], [listed])
        self.assertEqual(self.client.get(FINDINGS, params={"event_id": 0}).status_code, 422)


class EvidenceTest(_FindingCase):
    def test_evidence_lists_found_events_and_missing_ids(self):
        present = self.insert_event(message="still here")
        finding = self.add(present, evidence=["abc", present, present, 999999])
        body = self.client.get(f"{FINDINGS}/{finding}").json()
        self.assertEqual(body["evidence_ids"], ["abc", str(present), str(present), "999999"])
        self.assertEqual([e["id"] for e in body["evidence"]], [present])
        self.assertEqual(body["missing_evidence_ids"], ["999999"])
        self.assertEqual((body["anchor_event"]["id"], body["computer"]), (present, "PC1"))

    def test_unreadable_evidence_falls_back_to_the_anchor(self):
        anchor = self.insert_event()
        for stored in ("not json [", json.dumps({"ids": [1]}), None, "[]"):
            with self.subTest(stored=stored):
                finding = self.add(anchor, evidence=stored)
                body = self.client.get(f"{FINDINGS}/{finding}").json()
                self.assertEqual((body["evidence_ids"], body["missing_evidence_ids"]), ([str(anchor)], []))
                self.assertEqual([e["id"] for e in body["evidence"]], [anchor])


class SingleFindingTest(_FindingCase):
    def test_get_create_and_delete(self):
        self.assertEqual(self.client.get(f"{FINDINGS}/999").status_code, 404)
        self.assertEqual(self.client.delete(f"{FINDINGS}/999").status_code, 404)
        missing = self.client.post(FINDINGS, json={"event_id": 999, "title": "nothing to anchor"})
        self.assertEqual((missing.status_code, missing.json()["detail"]), (404, "Event not found"))
        self.assertEqual(self.client.post(FINDINGS, json={"event_id": 1}).status_code, 422)

        event_id = self.insert_event()
        created = self.client.post(FINDINGS, json={"event_id": event_id, "title": "curated note"})
        self.assertEqual(created.status_code, 201, created.text)
        finding_id = created.json()["id"]
        body = self.client.get(f"{FINDINGS}/{finding_id}").json()
        self.assertEqual((body["title"], body["type"], body["severity"], body["status"], body["event_id"]),
                         ("curated note", "security", "info", "open", event_id))
        self.assertEqual(self.client.delete(f"{FINDINGS}/{finding_id}").json(),
                         {"status": "ok", "deleted": finding_id})
        self.assertEqual(self.client.get(f"{FINDINGS}/{finding_id}").status_code, 404)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 1)  # never the event

    def test_bulk_with_no_ids_does_nothing(self):
        self.add(self.insert_event())
        self.assertEqual(self.client.post(f"{FINDINGS}/bulk", json={"ids": [], "action": "resolve"}).json(),
                         {"updated": 0})
        self.assertEqual(self.client.post(f"{FINDINGS}/bulk", json={"ids": [], "action": "delete"}).json(),
                         {"deleted": 0})
        self.assertEqual(self.client.post(f"{FINDINGS}/bulk", json={"ids": [1], "action": "close"}).status_code,
                         400)
        self.assertEqual(self.scalar("SELECT status FROM findings"), "open")

    def test_purge_refuses_unclear_requests(self):
        self.add(self.insert_event(), status="resolved", created_at="2020-01-01 00:00:00")
        refused = {
            "zero days": {"older_than_days": 0},
            "no status": {"status": []},
            "blank status": {"status": ["  "]},
            "unknown status": {"status": ["resolved", "archived"]},
        }
        for label, payload in refused.items():
            with self.subTest(label):
                self.assertEqual(self.client.post(f"{FINDINGS}/purge", json=payload).status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM findings"), 1)
        # Status names are trimmed and case-insensitive.
        body = self.client.post(f"{FINDINGS}/purge", json={"status": [" Resolved "]}).json()
        self.assertEqual((body["deleted"], body["status"]), (1, ["resolved"]))


if __name__ == "__main__":
    unittest.main()

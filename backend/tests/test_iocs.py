"""Indicators of compromise: the admin API, matching, and the throttle.

Every received event, HTTP or bulk, is matched against the active indicators
before the drop rules.  A hit is stored as evidence and raises an "IOC hit"
finding, written in the event's own savepoint so a finding exists exactly
when its event does.  Each indicator raises at most one finding per source
computer per 15 minutes, tracked durably in ioc_matches, across both routes.
"""
import unittest

from tests.api_case import ApiCase, event, ndjson, winlogbeat_doc

IOCS = "/api/v1/iocs"


class _IocCase(ApiCase):
    def add(self, value, expected=201, **fields):
        response = self.client.post(IOCS, json={"value": value, **fields})
        self.assertEqual(response.status_code, expected, response.text)
        return response.json().get("id")

    def listed(self, **params):
        response = self.client.get(IOCS, params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def findings(self):
        return self.rows("SELECT * FROM findings WHERE finding_type = 'ioc' ORDER BY id")


class IocApiTest(_IocCase):
    def test_create_list_update_and_delete(self):
        domain = self.add("  evil.example  ", description="known C2", severity="critical")
        address = self.add("192.0.2.66", type="ipv4", active=False)
        body = self.listed()
        self.assertEqual(body["total"], 2)
        first = next(item for item in body["items"] if item["id"] == domain)
        self.assertEqual(
            {k: first[k] for k in ("value", "type", "description", "source", "severity", "active", "matches")},
            {"value": "evil.example", "type": "domain", "description": "known C2", "source": "manual",
             "severity": "critical", "active": 1, "matches": 0})
        self.assertEqual([item["id"] for item in self.listed(active=1)["items"]], [domain])
        self.assertEqual([item["id"] for item in self.listed(active=0)["items"]], [address])

        response = self.client.put(f"{IOCS}/{domain}", json={"severity": "low", "active": False,
                                                              "description": "retired", "unknown": "ignored"})
        self.assertEqual((response.status_code, response.json()), (200, {"status": "ok"}))
        updated = next(item for item in self.listed()["items"] if item["id"] == domain)
        self.assertEqual((updated["severity"], updated["active"], updated["description"]), ("low", 0, "retired"))
        self.assertEqual(self.client.put(f"{IOCS}/{domain}", json={}).status_code, 200)

        self.assertEqual(self.client.delete(f"{IOCS}/{domain}").json(), {"status": "ok"})
        self.assertEqual([item["id"] for item in self.listed()["items"]], [address])

    def test_unknown_indicators_are_404(self):
        self.assertEqual(self.client.put(f"{IOCS}/999", json={"severity": "low"}).status_code, 404)
        self.assertEqual(self.client.delete(f"{IOCS}/999").status_code, 404)

    def test_create_validates_value_type_and_duplicates(self):
        self.assertEqual(self.client.post(IOCS, json={"value": "   "}).json()["detail"], "value is required")
        self.assertEqual(self.client.post(IOCS, json={"type": "domain"}).status_code, 400)
        bad_type = self.client.post(IOCS, json={"value": "x.example", "type": "bogus"})
        self.assertEqual(bad_type.status_code, 400)
        self.assertIn("type must be one of", bad_type.json()["detail"])
        self.add("x.example")
        self.assertEqual(self.client.post(IOCS, json={"value": "x.example"}).status_code, 409)
        self.add("x.example", type="substring")  # same value, other type
        self.assertEqual(self.listed()["total"], 2)

    def test_value_and_type_cannot_change(self):
        """So the match history always names the indicator that matched."""
        first = self.add("a.example")
        second = self.add("b.example")
        refused = {
            "another value": {"value": "a.example"},
            "another type": {"type": "substring"},
            "unknown type": {"type": "bogus"},
            "null type": {"type": None},
            "blank value": {"value": "   "},
        }
        for label, payload in refused.items():
            with self.subTest(label):
                response = self.client.put(f"{IOCS}/{second}", json=payload)
                self.assertEqual(response.status_code, 400, response.text)
                self.assertIn("cannot be changed", response.json()["detail"])

        def stored():
            return {item["id"]: (item["value"], item["type"]) for item in self.listed()["items"]}

        self.assertEqual(stored(), {first: ("a.example", "domain"), second: ("b.example", "domain")})
        # The same value and type, as a client sending the whole object would.
        response = self.client.put(f"{IOCS}/{second}", json={"value": " b.example ", "type": "domain",
                                                               "severity": "low"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(next(i["severity"] for i in self.listed()["items"] if i["id"] == second), "low")

    def test_the_disclaimer_states_the_limits(self):
        body = self.client.get(f"{IOCS}/disclaimer").json()
        self.assertEqual((body["interval_seconds"], body["interval_human"]), (900, "15 minutes"))
        self.assertIn("NOT a substitute", body["disclaimer"])

    def test_match_history_lists_hits_newest_first(self):
        ioc = self.add("evil.example")
        self.ingest([event(host="PC-A", message="evil.example", timestamp="2026-12-10T09:00:00Z"),
                     event(host="PC-B", message="evil.example", timestamp="2026-12-10T09:05:00Z")])
        history = self.client.get(f"{IOCS}/matches").json()
        self.assertEqual(history["total"], 2)
        self.assertEqual([(m["source_computer"], m["observed_at"], m["value"], m["type"], m["ioc_id"])
                          for m in history["items"]],
                         [("PC-B", "2026-12-10T09:05:00Z", "evil.example", "domain", ioc),
                          ("PC-A", "2026-12-10T09:00:00Z", "evil.example", "domain", ioc)])
        self.assertEqual(len(self.client.get(f"{IOCS}/matches", params={"limit": 1}).json()["items"]), 1)
        for limit in (0, 501):
            self.assertEqual(self.client.get(f"{IOCS}/matches", params={"limit": limit}).status_code, 422)
        self.assertEqual(self.listed()["items"][0]["matches"], 2)

    def test_deleting_an_indicator_keeps_its_history_and_findings(self):
        ioc = self.add("evil.example")
        self.ingest([event(message="evil.example")])
        self.assertEqual(self.client.delete(f"{IOCS}/{ioc}").status_code, 200)
        matches = self.client.get(f"{IOCS}/matches").json()["items"]
        self.assertEqual([(m["ioc_id"], m["value"], m["ioc_deleted"]) for m in matches],
                         [(ioc, "evil.example", True)])
        findings = self.client.get("/api/v1/findings", params={"type": "ioc"}).json()
        self.assertEqual((findings["total"], findings["items"][0]["title"]), (1, "IOC hit: evil.example"))


class IocMatchingTest(_IocCase):
    def test_an_active_indicator_raises_a_finding_on_its_event(self):
        self.add("Evil.Example", severity="critical", description="Known C2 domain.")
        body = self.ingest([event(host="PC1", message="DNS query for cdn.EVIL.example",
                                  timestamp="2026-12-10T09:00:00Z", channel="Application", event_id=1)])
        self.assertEqual((body["inserted"], body["ioc_findings"]), (1, 1))
        finding = self.findings()[0]
        self.assertEqual((finding["event_id"], finding["severity"], finding["title"], finding["status"]),
                         (body["ids"][0], "critical", "IOC hit: Evil.Example", "open"))
        self.assertIn("observed on PC1. Known C2 domain.", finding["description"])
        self.assertIn("NOT a substitute", finding["description"])
        # A routine Application event became evidence because of the hit.
        self.assertEqual(self.scalar("SELECT evidence_class FROM events"), "evidence")
        self.assertEqual(self.scalar("SELECT observed_at FROM ioc_matches"), "2026-12-10T09:00:00Z")

    def test_indicators_match_in_every_searchable_field(self):
        self.add("needle.example")
        carriers = {
            "message": event(host="H1", message="needle.example"),
            "provider": event(host="H2", provider_name="needle.example"),
            "computer name": event(host="H3", computer_name="needle.example"),
            "raw_json": event(host="H4", raw_json='{"q": "needle.example"}'),
            "event_data": event(host="H5", event_data={"QueryName": "needle.example"}),
            "fields": event(host="H6", fields={"note": "NEEDLE.example"}),
            "any other key": event(host="H7", extra={"deep": ["needle.example"]}),
        }
        body = self.ingest(list(carriers.values()))
        self.assertEqual(body["ioc_findings"], len(carriers))
        hosts = sorted(row["source_computer"] for row in self.rows("SELECT source_computer FROM ioc_matches"))
        self.assertEqual(hosts, [f"H{n}" for n in range(1, 8)])

    def test_inactive_indicators_and_other_events_do_not_match(self):
        self.add("dormant.example", active=False)
        self.add("evil.example")
        body = self.ingest([event(message="dormant.example"), event(message="nothing to see")])
        self.assertEqual((body["inserted"], body["ioc_findings"]), (2, 0))
        self.assertEqual(self.findings(), [])

    def test_bulk_documents_match_anywhere_in_the_document(self):
        self.add("c2.example", severity="high")
        doc = winlogbeat_doc("Dns query", host="WS-9", event_id=22,
                             channel="Microsoft-Windows-Sysmon/Operational",
                             event_data={"QueryName": "beacon.c2.example"})
        response = self.bulk(ndjson([doc, winlogbeat_doc("clean", host="WS-9")]))
        self.assertEqual(response.status_code, 200, response.text)
        first_id = int(response.json()["items"][0]["index"]["_id"])
        self.assertEqual([(f["event_id"], f["severity"]) for f in self.findings()], [(first_id, "high")])


class IocTransactionTest(_IocCase):
    """A refused finding takes its event and match with it, and nothing else."""

    def setUp(self):
        super().setUp()
        self.add("poison.example")
        self.execute("CREATE TRIGGER refuse_finding BEFORE INSERT ON findings "
                     "WHEN NEW.title LIKE '%poison.example%' "
                     "BEGIN SELECT RAISE(ABORT, 'finding refused by test trigger'); END")

    def assert_only_clean_rows(self, expected_messages):
        self.assertEqual([r["message"] for r in self.rows("SELECT message FROM events ORDER BY id")],
                         expected_messages)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM ioc_matches"), 0)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM findings"), 0)

    def test_http_ingest(self):
        body = self.ingest([event(message="one"), event(message="to poison.example"), event(message="two")])
        self.assertEqual((body["inserted"], body["ioc_findings"]), (2, 0))
        self.assertEqual([r["index"] for r in body["rejected"]], [1])
        self.assertIn("finding refused by test trigger", body["rejected"][0]["reason"])
        self.assert_only_clean_rows(["one", "two"])

    def test_bulk_ingest(self):
        response = self.bulk(ndjson([winlogbeat_doc("one"), winlogbeat_doc("to poison.example"),
                                     winlogbeat_doc("two")]))
        self.assertEqual([item["index"]["status"] for item in response.json()["items"]], [201, 400, 201])
        self.assert_only_clean_rows(["one", "two"])


class IocThrottleTest(_IocCase):
    def setUp(self):
        super().setUp()
        self.ioc = self.add("evil.example")

    def age_matches(self, host, minutes):
        self.execute("UPDATE ioc_matches SET created_at = datetime('now', ?) WHERE source_computer = ?",
                     (f"-{minutes} minutes", host))

    def test_one_finding_per_indicator_and_computer_per_window(self):
        body = self.ingest([event(host="PC-A", message="evil.example 1"),
                            event(host="PC-A", message="evil.example 2"),
                            event(host="PC-B", message="evil.example 3")])
        self.assertEqual((body["inserted"], body["ioc_findings"]), (3, 2))
        # Throttled hits are still stored, as evidence.
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events WHERE evidence_class = 'evidence'"), 3)

        self.assertEqual(self.ingest([event(host="PC-A", message="evil.example 4")])["ioc_findings"], 0)
        # The window is shared with bulk ingest.
        self.assertEqual(self.bulk(ndjson([winlogbeat_doc("evil.example 5", host="PC-A")])).status_code, 200)
        self.assertEqual(len(self.findings()), 2)

        self.age_matches("PC-A", 14)
        self.assertEqual(self.ingest([event(host="PC-A", message="evil.example 6")])["ioc_findings"], 0)
        self.age_matches("PC-A", 16)
        self.assertEqual(self.ingest([event(host="PC-A", message="evil.example 7")])["ioc_findings"], 1)
        self.assertEqual([f["title"] for f in self.findings()], ["IOC hit: evil.example"] * 3)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM ioc_matches WHERE source_computer = 'PC-A'"), 2)

    def test_each_indicator_is_throttled_on_its_own(self):
        self.add("worse.example")
        message = "evil.example then worse.example"
        self.assertEqual(self.ingest([event(message=message)])["ioc_findings"], 2)
        self.assertEqual(self.ingest([event(message=message)])["ioc_findings"], 0)
        # A newly added indicator is not held back by the others' window.
        self.add("worst.example")
        self.assertEqual(self.ingest([event(message=message + " worst.example")])["ioc_findings"], 1)


class IocBoundaryTest(_IocCase):
    def test_ip_and_hash_indicators_match_whole_values_only(self):
        # app/ioc.py promises word-ish boundaries for hash and IP indicators
        # "so a hash doesn't match a longer string containing it".
        digest = "ab" * 32
        self.add("10.0.0.1", type="ipv4")
        self.add(digest, type="sha256")
        misses = [event(host="M1", message="connection to 10.0.0.15:443"),
                  event(host="M2", message="connection from 110.0.0.1"),
                  event(host="M3", message="Hashes=SHA256=" + digest + "cd")]
        self.assertEqual(self.ingest(misses)["ioc_findings"], 0)
        hits = [event(host="H1", message="connection to 10.0.0.1:443"),
                event(host="H2", message="Hashes=SHA1=00,SHA256=" + digest.upper() + ",IMPHASH=11")]
        self.assertEqual(self.ingest(hits)["ioc_findings"], 2)

    def test_domain_and_ipv6_indicators_match_whole_labels_and_groups(self):
        self.add("evil.example", type="domain")
        self.add("2001:db8::1", type="ipv6")
        misses = [event(host="M1", message="query notevil.example"),
                  event(host="M2", message="query my-evil.example"),
                  event(host="M3", message="query evil.examples.net"),
                  event(host="M4", message="peer 2001:db8::10"),
                  event(host="M5", message="peer 2001:db8::1:5")]
        self.assertEqual(self.ingest(misses)["ioc_findings"], 0)
        # A subdomain, a URL in any case, and a bracketed address all match.
        hits = [event(host="H1", message="query cdn.evil.example"),
                event(host="H2", message="GET https://EVIL.EXAMPLE/path"),
                event(host="H3", message="peer [2001:db8::1]:443")]
        self.assertEqual(self.ingest(hits)["ioc_findings"], 3)


if __name__ == "__main__":
    unittest.main()

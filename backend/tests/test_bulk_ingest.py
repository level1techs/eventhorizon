"""Bulk ingest for Winlogbeat: NDJSON parsing, document mapping, failures.

POST /api/v1/events/_bulk (and /_bulk) speaks just enough of the
Elasticsearch bulk protocol for Winlogbeat: one response item per action, in
request order, so the client can tell which documents to resend; each
Winlogbeat document is mapped onto the collector's event schema.  A failure
that is not one document's fault answers for the whole request (503 when the
store is unavailable, 500 otherwise) and never with per-item statuses, which
a client would read as stored.  GET and HEAD / answer Elastic clients with a
version body and browsers with the UI.
"""
import json
import unittest
from pathlib import Path
from unittest import mock

from app.config import settings
from app.routers import ingest_es as ingest_es_module
from tests.api_case import ADMIN_TOKEN, ApiCase, ndjson, winlogbeat_doc

BACKSLASH = chr(92)
REPLACEMENT = chr(0xFFFD)


def statuses(response):
    return [next(iter(item.values()))["status"] for item in response.json()["items"]]


class NdjsonTest(ApiCase):
    def test_each_action_gets_one_item_in_request_order(self):
        lines = [
            '{"index": {}}', json.dumps(winlogbeat_doc("first")),
            "",
            "not json at all",
            "[1, 2]",
            '{"refresh": {}}',
            '{"delete": {"_index": "winlogbeat", "_id": "1"}}',
            '{"create": {}}', json.dumps(winlogbeat_doc("created")),
            '{"index": {}}', '{"broken": ',
            '{"index": {}}', '"just a string"',
            '{"index": {}}',
        ]
        response = self.bulk("\n".join(lines) + "\n")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(statuses(response), [201, 400, 400, 400, 200, 201, 400, 400, 400])
        self.assertTrue(body["errors"])
        self.assertIsInstance(body["took"], int)
        reasons = [item["index"]["error"]["reason"] for item in body["items"]
                   if "index" in item and item["index"]["status"] == 400]
        self.assertTrue(reasons[0].startswith("invalid action line"))
        self.assertEqual(reasons[1:3], ["action line is not a JSON object", "unrecognised bulk action"])
        self.assertTrue(reasons[3].startswith("invalid document line"))
        self.assertEqual(reasons[4:], ["document is not a JSON object", "missing document line"])
        self.assertEqual(body["items"][4], {"delete": {"status": 200}})
        stored = self.rows("SELECT id, message FROM events ORDER BY id")
        self.assertEqual([row["message"] for row in stored], ["first", "created"])
        created = [item["index"] for item in body["items"] if item.get("index", {}).get("status") == 201]
        self.assertEqual([item["_id"] for item in created], [str(row["id"]) for row in stored])
        self.assertEqual({item["result"] for item in created}, {"created"})

    def test_a_clean_batch_reports_no_errors(self):
        response = self.bulk(ndjson([winlogbeat_doc("a"), winlogbeat_doc("b")]))
        self.assertEqual(statuses(response), [201, 201])
        self.assertFalse(response.json()["errors"])

    def test_a_document_may_hold_line_separator_characters(self):
        # A JSON string may carry U+2028, U+2029 and U+0085 verbatim; only
        # "\n" ends an NDJSON line.  Splitting at them cut the document in
        # two: two documents answered three items and the first was lost.
        for separator in (0x2028, 0x2029, 0x85):
            with self.subTest(separator=hex(separator)):
                message = "before" + chr(separator) + "after"
                response = self.bulk(ndjson([winlogbeat_doc(message), winlogbeat_doc("next")]))
                self.assertEqual(statuses(response), [201, 201])
                ids = [int(item["index"]["_id"]) for item in response.json()["items"]]
                stored = self.rows("SELECT message FROM events WHERE id IN (?, ?) ORDER BY id", ids)
                self.assertEqual([row["message"] for row in stored], [message, "next"])

    def test_crlf_line_ends_and_an_empty_body_are_accepted(self):
        body = ndjson([winlogbeat_doc("crlf")]).replace("\n", "\r\n")
        self.assertEqual(statuses(self.bulk(body)), [201])
        empty = self.bulk("")
        self.assertEqual((empty.status_code, empty.json()["items"], empty.json()["errors"]), (200, [], False))

    def test_invalid_utf8_and_lone_surrogates_are_replaced_and_flagged(self):
        surrogate = winlogbeat_doc("surrogate")
        text = ndjson([surrogate]).replace('"surrogate"', '"bad ' + BACKSLASH + 'ud800 name"')
        raw = (ndjson([winlogbeat_doc("PLACEHOLDER")]).encode("utf-8")
               .replace(b"PLACEHOLDER", b"caf" + bytes([0xE9])))
        clean = ndjson([winlogbeat_doc("clean")]).encode("utf-8")
        self.assertEqual(statuses(self.bulk(text)), [201])
        self.assertEqual(statuses(self.bulk(raw + clean)), [201, 201])
        rows = self.rows("SELECT message, parsed_json FROM events ORDER BY id")
        self.assertEqual([row["message"] for row in rows],
                         ["bad " + REPLACEMENT + " name", "caf" + REPLACEMENT, "clean"])
        flags = [json.loads(row["parsed_json"]).get("decode_replaced") for row in rows]
        self.assertEqual(flags, [True, True, None])


class MappingTest(ApiCase):
    def stored(self, doc):
        response = self.bulk(ndjson([doc]))
        self.assertEqual(statuses(response), [201], response.text)
        event_id = int(response.json()["items"][0]["index"]["_id"])
        return self.rows("SELECT * FROM events WHERE id = ?", (event_id,))[0]

    def test_winlogbeat_fields_map_onto_the_event_schema(self):
        doc = {
            "@timestamp": "2026-12-10T10:00:00.123Z",
            "host": {"name": "WS-01", "hostname": "ignored"},
            "message": "An account failed to log on.",
            "log": {"level": "Warning"},
            "winlog": {"channel": "Security", "event_id": 4625, "provider_name": "Microsoft-Windows-Security-Auditing",
                       "record_id": 991, "level": "Information",
                       "user": {"identifier": "S-1-5-18"},
                       "event_data": {"TargetUserName": "alice", "IpAddress": "192.0.2.7"}},
        }
        row = self.stored(doc)
        self.assertEqual(
            (row["source_computer"], row["computer_name"], row["channel"], row["event_id"], row["provider_name"],
             row["level"], row["message"], row["user_sid"], row["source_type"], row["os"], row["timestamp"]),
            ("WS-01", "WS-01", "Security", 4625, "Microsoft-Windows-Security-Auditing", "warning",
             "An account failed to log on.", "S-1-5-18", "windows", "windows", "2026-12-10T10:00:00.123Z"))
        self.assertEqual(row["ts_utc"], "2026-12-10T10:00:00.123000Z")
        self.assertEqual(row["evidence_class"], "evidence")
        self.assertEqual(json.loads(row["raw_json"]), doc)
        parsed = json.loads(row["parsed_json"])
        self.assertEqual(parsed["fields"], {"TargetUserName": "alice", "IpAddress": "192.0.2.7"})
        self.assertEqual(parsed["winlogbeat"], {"channel": "Security", "event_id": 4625, "record_id": 991,
                                                "provider_name": "Microsoft-Windows-Security-Auditing",
                                                "level": "Information"})
        computer = self.rows("SELECT hostname, forwarding_method, os FROM computers")
        self.assertEqual(computer, [{"hostname": "WS-01", "forwarding_method": "winlogbeat", "os": "windows"}])

    def test_missing_fields_fall_back_in_order(self):
        row = self.stored({"host": {"hostname": "from-hostname"},
                           "event": {"module": "sysmon", "code": "4688", "provider": "Prov",
                                     "created": "2026-12-10T09:00:00Z"},
                           "winlog": {"message": "from winlog"}})
        self.assertEqual((row["source_computer"], row["channel"], row["event_id"], row["provider_name"],
                          row["timestamp"], row["message"]),
                         ("from-hostname", "sysmon", 4688, "Prov", "2026-12-10T09:00:00Z", "from winlog"))
        row = self.stored({"agent": {"name": "from-agent"}, "winlog": {"time_created": "2026-12-10T08:00:00Z"}})
        self.assertEqual((row["source_computer"], row["channel"], row["event_id"], row["timestamp"], row["message"]),
                         ("from-agent", "ForwardedEvents", None, "2026-12-10T08:00:00Z", ""))
        row = self.stored({})
        self.assertEqual((row["source_computer"], row["level"]), ("unknown", "info"))

    def test_levels_map_to_the_canonical_words(self):
        expected = {
            "critical": "critical", "Fatal": "critical", "crit": "critical",
            "Error": "error", "err": "error", "warning": "warning", "WARN": "warning",
            "Information": "info", "informational": "info", "info": "info",
            "debug": "info", "trace": "info", "verbose": "info", "something else": "info",
        }
        for level, canonical in expected.items():
            with self.subTest(level=level):
                self.assertEqual(self.stored({"log": {"level": level}})["level"], canonical)
        # log.level wins over winlog.level, which wins over event.severity.
        self.assertEqual(self.stored({"winlog": {"level": "error"}, "event": {"severity": "warning"}})["level"], "error")
        self.assertEqual(self.stored({"event": {"severity": "critical"}})["level"], "critical")

    def test_event_codes_that_do_not_fit_are_flagged(self):
        row = self.stored({"event": {"code": 2 ** 64}})
        self.assertIsNone(row["event_id"])
        self.assertEqual(json.loads(row["parsed_json"])["out_of_range"], ["event_id"])

    def test_structured_values_are_kept_as_json_text(self):
        row = self.stored({"host": {"name": "PC1"}, "message": {"text": "structured", "n": 1}})
        self.assertEqual(json.loads(row["message"]), {"text": "structured", "n": 1})

    def test_benign_rule_hits_are_tagged_and_counted(self):
        rule = self.client.post("/api/v1/benign-rules", json={
            "name": "logon noise", "note": "reviewed", "scope": "all", "shadow_days": 0,
            "match": {"channel": "Security", "event_id": 4624}})
        self.assertEqual(rule.status_code, 201, rule.text)
        response = self.bulk(ndjson([winlogbeat_doc("one"), winlogbeat_doc("two"),
                                     winlogbeat_doc("other", event_id=4625)]))
        self.assertEqual(statuses(response), [201, 201, 201])
        tags = [row["benign_rule_id"] for row in self.rows("SELECT benign_rule_id FROM events ORDER BY id")]
        rule_id = rule.json()["id"]
        self.assertEqual(tags, [rule_id, rule_id, None])
        listed = self.client.get("/api/v1/benign-rules").json()["items"][0]
        self.assertEqual((listed["match_count"], listed["tagged_events"]), (2, 2))
        self.assertIsNotNone(listed["last_matched_at"])


class FailureTest(ApiCase):
    def test_a_failure_that_is_not_storage_is_a_500_without_items(self):
        self.execute("DROP TABLE iocs")  # the batch cannot load its indicators
        with self.assertLogs("app.routers.ingest_es", level="ERROR"):
            response = self.bulk(ndjson([winlogbeat_doc("a"), winlogbeat_doc("b")]))
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": {"type": "internal_error",
                                                     "reason": "bulk store failed; retry the request"},
                                           "status": 500})
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 0)

    def test_a_full_store_mid_batch_is_a_503_and_keeps_nothing(self):
        real_get_db = ingest_es_module.get_db

        async def full_get_db():
            db = await real_get_db()
            pages = (await (await db.execute("PRAGMA page_count")).fetchone())[0]
            await db.execute(f"PRAGMA max_page_count = {pages + 2}")
            return db

        docs = [winlogbeat_doc("x" * 4000, record_id=n) for n in range(40)]
        with mock.patch.object(ingest_es_module, "get_db", full_get_db):
            response = self.bulk(ndjson(docs))
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual((response.json()["code"], response.headers["retry-after"]), ("storage_full", "60"))
        self.assertNotIn("items", response.json())
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 0)

    def test_a_document_that_fails_alone_keeps_the_others(self):
        # A trigger refuses one document's row: that document gets a 400
        # item, its computer upsert is rolled back with it, the rest is kept.
        self.execute("CREATE TRIGGER refuse_poison BEFORE INSERT ON events WHEN NEW.message = 'poison' "
                     "BEGIN SELECT RAISE(ABORT, 'refused by test trigger'); END")
        response = self.bulk(ndjson([winlogbeat_doc("ok", host="A"), winlogbeat_doc("poison", host="B"),
                                     winlogbeat_doc("ok too", host="C")]))
        self.assertEqual(statuses(response), [201, 400, 201])
        error = response.json()["items"][1]["index"]["error"]
        self.assertEqual(error["type"], "mapper_parsing_exception")
        self.assertIn("refused by test trigger", error["reason"])
        self.assertEqual([r["hostname"] for r in self.rows("SELECT hostname FROM computers ORDER BY hostname")],
                         ["A", "C"])


class ElasticCompatTest(ApiCase):
    def setUp(self):
        super().setUp()
        # These root routes stay reachable while admin auth is on.
        settings.auth_mode, settings.admin_token = "auto", ADMIN_TOKEN

    def test_elastic_clients_get_a_version_body(self):
        for headers in ({"user-agent": "Winlogbeat/8.11.0 (windows; amd64)"},
                        {"user-agent": "go-elasticsearch/7.17.1"},
                        {"accept": "application/vnd.elasticsearch+json; compatible-with=7"}):
            with self.subTest(headers=headers):
                response = self.client.get("/", headers=headers)
                self.assertEqual(response.status_code, 200)
                body = response.json()
                self.assertEqual((body["version"]["number"], body["tagline"]), ("7.17.0", "You Know, for Search"))
                self.assertEqual(response.headers["cache-control"], "no-store")
        head = self.client.head("/", headers={"user-agent": "Winlogbeat/8.11.0"})
        self.assertEqual((head.status_code, head.content), (200, b""))

    def test_browsers_get_the_ui(self):
        index = Path(self.tmp.name) / "index.html"
        index.write_text("<!doctype html><title>shell</title>", encoding="utf-8")
        browser = {"user-agent": "Mozilla/5.0", "accept": "text/html"}
        with mock.patch.object(ingest_es_module, "_static_index_path", lambda: str(index)):
            response = self.client.get("/", headers=browser)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["content-type"].startswith("text/html"))
        self.assertEqual(response.headers["cache-control"], "no-cache")
        self.assertIn(b"<title>shell</title>", response.content)
        # Without a built UI, the service identity instead.
        with mock.patch.object(ingest_es_module, "_static_index_path", lambda: str(index) + ".missing"):
            body = self.client.get("/", headers=browser).json()
        self.assertEqual(body["service"], "Event Horizon - Event Log Collector")

    def test_capability_probes_get_a_basic_license(self):
        for path in ("/_license", "/_xpack"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["license"]["status"], "active")


if __name__ == "__main__":
    unittest.main()

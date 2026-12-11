"""Both ingest routes store the grouping key, and it is the key of the stored row.

The key is recomputed from the stored columns with the same function the
background pass uses; on every ingest path the two must be equal, or a row
keyed at ingest and one keyed later by the backfill could never group.
"""
import json
import unittest

from app import grouping
from app.config import settings
from tests.api_case import INGEST_TOKEN, ApiCase, bearer, ndjson, winlogbeat_doc
from tests.test_group_key import FIXTURE, linux_event, load_bridge

COLUMNS = ", ".join(("id", "group_key") + grouping.KEY_COLUMNS)


class IngestKeyCase(ApiCase):
    def stored(self, ids):
        placeholders = ",".join("?" * len(ids))
        return self.rows(f"SELECT {COLUMNS} FROM events WHERE id IN ({placeholders}) ORDER BY id", ids)

    def assert_keyed_as_stored(self, ids, eligible=True):
        self.assertTrue(ids)
        for row in self.stored(ids):
            with self.subTest(id=row["id"], channel=row["channel"]):
                self.assertIsNotNone(row["group_key"])
                self.assertEqual(row["group_key"], grouping.group_key(row))
                if eligible:
                    self.assertRegex(row["group_key"], "^[0-9a-f]{32}$")
                else:
                    self.assertEqual(row["group_key"], "")


class FlatIngestTest(IngestKeyCase):
    def test_bridge_events(self):
        bridge = load_bridge()
        with FIXTURE.open(encoding="utf-8") as handle:
            events = [bridge.transform_event(json.loads(line)) for line in handle if line.strip()]
        body = self.ingest(events)
        self.assertEqual(body["rejected"], [])
        # The last fixture event (EventForwarder 111) has no message and no
        # EventData: it is never grouped.
        self.assert_keyed_as_stored(body["ids"][:-1])
        self.assert_keyed_as_stored(body["ids"][-1:], eligible=False)

    def test_bridge_repeat_shares_the_key(self):
        bridge = load_bridge()
        with FIXTURE.open(encoding="utf-8") as handle:
            raw = json.loads(handle.readline())
        again = json.loads(json.dumps(raw))
        again["System"]["EventRecordID"] = 1
        again["System"]["TimeCreated"] = "2026-12-11T10:00:00.0000000Z"
        body = self.ingest([bridge.transform_event(raw), bridge.transform_event(again)])
        keys = {row["group_key"] for row in self.stored(body["ids"])}
        self.assertEqual(len(keys), 1)

    def test_linux_shipper_events(self):
        body = self.ingest({"events": [linux_event(), linux_event(exe="/usr/bin/other")]})
        self.assert_keyed_as_stored(body["ids"])

    def test_powershell_forwarder_and_laptop_shapes(self):
        forwarder = {"source_computer": "WS01", "channel": "System", "event_id": 7036,
                     "record_id": 10, "provider_name": "Service Control Manager",
                     "timestamp": "2026-12-11T08:00:00.0000000Z", "level": "info", "Level": 4,
                     "message": "The Windows Update service entered the running state."}
        laptop = dict(forwarder, computer_name="WS01", user_sid="S-1-5-18", process_id=4,
                      thread_id=8, correlation_id="", keywords="0x8080000000000000",
                      source_type="windows", event_data={"param1": "Windows Update"},
                      raw_json="<Event><System/></Event>")
        body = self.ingest([forwarder, laptop])
        self.assert_keyed_as_stored(body["ids"])

    def test_nxlog_and_fluent_bit_shapes(self):
        nxlog = {"Hostname": "WS01", "EventID": 4624, "SourceName": "Microsoft-Windows-Security-Auditing",
                 "Channel": "Security", "Message": "An account was successfully logged on.",
                 "EventTime": "2026-12-11 08:00:00", "RecordNumber": 5, "ProcessID": 640}
        fluent = {"Computer": "WS01", "EventID": 4625, "ProviderName": "Microsoft-Windows-Security-Auditing",
                  "Channel": "Security", "Message": "An account failed to log on.",
                  "TimeGenerated": "2026-12-11 08:00:00 +0000", "RecordNumber": 6, "Level": 0}
        body = self.ingest([nxlog, fluent])
        self.assert_keyed_as_stored(body["ids"])

    def test_events_without_content_or_changed_are_never_grouped(self):
        empty = {"source_computer": "WS01", "channel": "System", "event_id": 1, "message": ""}
        truncated = {"source_computer": "WS01", "channel": "System", "event_id": 1,
                     "message": "x" * 100, "truncated": True, "original_message_length": 90000}
        body = self.ingest([empty, truncated])
        self.assert_keyed_as_stored(body["ids"], eligible=False)

    def test_redacted_event_is_never_grouped(self):
        settings.ingest_token = INGEST_TOKEN
        event = {"source_computer": "WS01", "channel": "Microsoft-Windows-PowerShell/Operational",
                 "event_id": 4104, "message": f"curl -H 'Authorization: Bearer {INGEST_TOKEN}'"}
        body = self.ingest([event], headers=bearer(INGEST_TOKEN))
        self.assert_keyed_as_stored(body["ids"], eligible=False)

    def test_decode_replaced_event_is_never_grouped(self):
        text = '[{"source_computer": "WS01", "channel": "System", "message": "bad '
        content = text.encode("ascii") + bytes([0xFF]) + b' byte"}]'
        response = self.client.post("/api/v1/events/ingest", content=content,
                                    headers={"content-type": "application/json"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assert_keyed_as_stored(response.json()["ids"], eligible=False)


class BulkIngestTest(IngestKeyCase):
    def stored_ids(self, response):
        self.assertEqual(response.status_code, 200, response.text)
        return [int(item["index"]["_id"]) for item in response.json()["items"]]

    def test_winlogbeat_documents(self):
        docs = [
            winlogbeat_doc("A privileged service was called.", event_id=4673,
                           event_data={"Service": "-"}),
            winlogbeat_doc("The log was cleared.", channel="System", event_id=104,
                           user_data={"LogFileCleared": {"Channel": "Security"}}),
            winlogbeat_doc("no data at all"),
        ]
        ids = self.stored_ids(self.bulk(ndjson(docs)))
        self.assert_keyed_as_stored(ids)

    def test_repeat_with_other_record_id_shares_the_key(self):
        first = winlogbeat_doc("A privileged service was called.", record_id=1,
                               event_data={"Service": "-"})
        again = winlogbeat_doc("A privileged service was called.", record_id=2,
                               event_data={"Service": "-"})
        again["@timestamp"] = "2026-12-10T11:00:00Z"
        ids = self.stored_ids(self.bulk(ndjson([first, again])))
        self.assertEqual(len({row["group_key"] for row in self.stored(ids)}), 1)

    def test_empty_document_is_never_grouped(self):
        doc = {"@timestamp": "2026-12-10T10:00:00Z", "host": {"name": "PC1"},
               "winlog": {"channel": "Security", "event_id": 4624}}
        ids = self.stored_ids(self.bulk(ndjson([doc])))
        self.assert_keyed_as_stored(ids, eligible=False)


if __name__ == "__main__":
    unittest.main()

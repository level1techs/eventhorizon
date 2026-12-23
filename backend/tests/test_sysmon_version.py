"""Host OS and Sysmon version come from the WEF/bridge ingest path too.

The Winlogbeat route labels its computers os='windows' and the journald
shipper fills os_version / sysmon_version (its agent version) from the event
envelope.  Events forwarded through OpenWEC -> tcp-bridge -> /events/ingest
carry neither os nor structured EventData in the flat envelope: the bridge
puts the original OpenWEC event in raw_json and renders the message.  The
computer upsert derives os='windows' for Windows events and, from a Sysmon
service-state event (ID 4), the Sysmon version from EventData.Version.
"""
import json
import unittest

from app.config import settings
from tests.api_case import ApiCase, ndjson, winlogbeat_doc

HOST = "DESKTOP-M73KUNS"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
SYSMON_EVENT4_MESSAGE = (
    "Sysmon service state changed:\r\n"
    "UtcTime: 2026-12-13 02:35:38.812\r\n"
    "State: Started\r\n"
    "Version: 15.30.0.0\r\n"
    "SchemaVersion: 4.91"
)
SYSMON_EVENT16_MESSAGE = (
    "Sysmon config state changed:\r\n"
    "UtcTime: 2026-12-22 19:39:25.661\r\n"
    "Configuration: C:\\Program Files\\Sysmon\\sysmonconfig-standard.xml\r\n"
    "ConfigurationFileHash: SHA256=055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162"
)


def openwec_event(event_id, message, event_data, system_version=3):
    """An OpenWEC JSON event, the shape the bridge keeps in raw_json."""
    return {
        "System": {
            "Provider": {"Name": SYSMON_PROVIDER, "Guid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"},
            "EventID": event_id,
            "Version": system_version,
            "Level": 4,
            "Task": event_id,
            "Opcode": 0,
            "Keywords": "0x8000000000000000",
            "TimeCreated": "2026-12-13T02:35:38.8189447Z",
            "EventRecordID": 2202,
            "Correlation": {},
            "Execution": {"ProcessID": 4292, "ThreadID": 5712},
            "Channel": SYSMON_CHANNEL,
            "Computer": HOST,
            "UserID": "S-1-5-18",
        },
        "EventData": event_data,
        "RenderingInfo": {"Message": message, "Level": "Information"},
        "OpenWEC": {
            "IpAddress": "192.0.2.21",
            "TimeReceived": "2026-12-13T02:43:49.464886600+00:00",
            "Principal": HOST,
            "Subscription": {"Name": "eventhorizon-all"},
            "Node": "eventhorizon",
        },
    }


def wef_sysmon_event_4(message=SYSMON_EVENT4_MESSAGE, raw_json=True, **extra):
    """The flat event the bridge posts for Sysmon Event ID 4."""
    inner = openwec_event(
        4,
        message,
        {"State": "Started", "SchemaVersion": "4.91", "UtcTime": "2026-12-13 02:35:38.812",
         "Version": "15.30.0.0"},
    )
    flat = {
        "source_computer": HOST,
        "channel": SYSMON_CHANNEL,
        "event_id": 4,
        "provider_name": SYSMON_PROVIDER,
        "timestamp": "2026-12-13T02:35:38.8189447Z",
        "level": "info",
        "message": message,
        "computer_name": HOST,
        "user_sid": "",
        "process_id": 4292,
        "thread_id": 5712,
        "correlation_id": "",
        "keywords": "0x8000000000000000",
        "ip_address": "192.0.2.21",
        "record_id": 2202,
        "observer": HOST,
    }
    if raw_json is True:
        flat["raw_json"] = json.dumps(inner, ensure_ascii=False)
    elif isinstance(raw_json, str):
        flat["raw_json"] = raw_json
    flat.update(extra)
    return flat


def wef_sysmon_event_16():
    inner = openwec_event(
        16,
        SYSMON_EVENT16_MESSAGE,
        {"Configuration": "C:\\Program Files\\Sysmon\\sysmonconfig-standard.xml",
         "ConfigurationFileHash": "SHA256=055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162",
         "UtcTime": "2026-12-22 19:39:25.661"},
    )
    return {
        "source_computer": HOST,
        "channel": SYSMON_CHANNEL,
        "event_id": 16,
        "provider_name": SYSMON_PROVIDER,
        "timestamp": "2026-12-22T19:39:25.6617202Z",
        "level": "info",
        "message": SYSMON_EVENT16_MESSAGE,
        "computer_name": HOST,
        "user_sid": "",
        "process_id": 27256,
        "thread_id": 9516,
        "correlation_id": "",
        "keywords": "0x8000000000000000",
        "ip_address": "192.0.2.21",
        "record_id": 25338,
        "observer": HOST,
        "raw_json": json.dumps(inner, ensure_ascii=False),
    }


def wef_security_event():
    """A non-Sysmon WEF event as the bridge posts it (no os, no event_data)."""
    return {
        "source_computer": HOST,
        "channel": "Security",
        "event_id": 4624,
        "provider_name": "Microsoft-Windows-Security-Auditing",
        "timestamp": "2026-12-13T02:40:00.0000000Z",
        "level": "info",
        "message": "An account was successfully logged on.",
        "computer_name": HOST,
        "user_sid": "S-1-5-18",
        "process_id": 4,
        "thread_id": 8,
        "correlation_id": "",
        "keywords": "",
        "ip_address": "192.0.2.21",
        "record_id": 90,
        "observer": HOST,
    }


class SysmonVersionPopulationTest(ApiCase):
    def computer(self, host=HOST):
        items = self.client.get("/api/v1/computers").json()["items"]
        return next(item for item in items if item["hostname"] == host)

    def test_wef_sysmon_event_4_sets_os_and_sysmon_version(self):
        body = self.ingest([wef_sysmon_event_4()])
        self.assertEqual(body["inserted"], 1, body)
        computer = self.computer()
        self.assertEqual(computer["os"], "windows")
        self.assertEqual(computer["sysmon_version"], "15.30.0.0")
        # The forwarding method stays what this path has always recorded.
        self.assertEqual(computer["forwarding_method"], "http")
        # The event record is a Windows event too, as on the Winlogbeat path.
        row = self.rows("SELECT os FROM events")[0]
        self.assertEqual(row["os"], "windows")

    def test_wef_sysmon_event_4_without_raw_json_falls_back_to_the_message(self):
        flat = wef_sysmon_event_4(raw_json=None)
        flat.pop("raw_json", None)
        self.ingest([flat])
        self.assertEqual(self.computer()["sysmon_version"], "15.30.0.0")

    def test_malformed_raw_json_does_not_break_ingest_or_metadata(self):
        self.ingest([wef_sysmon_event_4(raw_json="{not json")])
        computer = self.computer()
        self.assertEqual(computer["os"], "windows")
        self.assertEqual(computer["sysmon_version"], "15.30.0.0")

    def test_structured_event_data_wins_over_the_message(self):
        flat = wef_sysmon_event_4(
            message="Sysmon service state changed:\r\nVersion: 15.30.0.0",
            raw_json=None,
            event_data={"Version": "15.40.1.0", "SchemaVersion": "4.92"},
        )
        flat.pop("raw_json", None)
        self.ingest([flat])
        self.assertEqual(self.computer()["sysmon_version"], "15.40.1.0")

    def test_non_sysmon_wef_event_sets_os_but_leaves_sysmon_version_empty(self):
        self.ingest([wef_security_event()])
        computer = self.computer()
        self.assertEqual(computer["os"], "windows")
        self.assertIsNone(computer["sysmon_version"])

    def test_sysmon_event_16_does_not_supply_a_sysmon_version(self):
        # Event 16 carries Configuration / ConfigurationFileHash only;
        # System.Version=3 is the event schema version, not Sysmon's version.
        body = self.ingest([wef_sysmon_event_16()])
        self.assertEqual(body["inserted"], 1, body)
        computer = self.computer()
        self.assertEqual(computer["os"], "windows")
        self.assertIsNone(computer["sysmon_version"])

    def test_non_sysmon_channel_event_4_does_not_set_a_version(self):
        flat = wef_security_event()
        flat.update(event_id=4, event_data={"Version": "15.30.0.0"},
                    message="Sysmon service state changed:\r\nVersion: 15.30.0.0")
        self.ingest([flat])
        self.assertIsNone(self.computer()["sysmon_version"])

    def test_existing_sysmon_version_survives_later_events_without_one(self):
        self.ingest([wef_sysmon_event_4()])
        later = wef_sysmon_event_4()
        later.update(event_id=13, message="Registry value set", raw_json=None)
        later.pop("raw_json", None)
        self.ingest([later, wef_security_event()])
        computer = self.computer()
        self.assertEqual(computer["os"], "windows")
        self.assertEqual(computer["sysmon_version"], "15.30.0.0")

    def test_an_existing_null_computer_is_filled_by_the_next_qualifying_event(self):
        self.execute(
            "INSERT INTO computers (hostname, last_seen, forwarding_method) "
            "VALUES (?, datetime('now'), 'http')", (HOST,))
        self.ingest([wef_security_event()])
        computer = self.computer()
        self.assertEqual(computer["os"], "windows")
        self.assertIsNone(computer["sysmon_version"])
        self.ingest([wef_sysmon_event_4()])
        self.assertEqual(self.computer()["sysmon_version"], "15.30.0.0")


class OtherPathsUnchangedTest(ApiCase):
    def computer(self, host):
        items = self.client.get("/api/v1/computers").json()["items"]
        return next(item for item in items if item["hostname"] == host)

    def test_journald_path_keeps_linux_and_the_shipper_version(self):
        settings.noise_filter_enabled = True
        body = self.ingest([{
            "source_computer": "lin-01",
            "source_type": "linux_journald",
            "os": "linux",
            "channel": "ssh.service",
            "message": "Failed password for root from 192.0.2.66 port 40000 ssh2",
            "level": "error",
            "fields": {
                "unit": "ssh.service",
                "syslog_identifier": "sshd",
                "priority": "3",
                "ip_address": "192.0.2.5",
                "os_version": "Debian 13",
                "agent_version": "shipper 3",
            },
        }])
        self.assertEqual(body["inserted"], 1, body)
        computer = self.computer("lin-01")
        self.assertEqual(computer["os"], "linux")
        self.assertEqual(computer["os_version"], "Debian 13")
        self.assertEqual(computer["sysmon_version"], "shipper 3")
        self.assertEqual(computer["forwarding_method"], "journald")

    def test_winlogbeat_path_keeps_windows_and_winlogbeat(self):
        response = self.bulk(ndjson([winlogbeat_doc("An account failed to log on.", host="WS-01")]))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["items"][0]["index"]["status"], 201)
        computer = self.computer("WS-01")
        self.assertEqual(computer["os"], "windows")
        self.assertEqual(computer["forwarding_method"], "winlogbeat")
        self.assertIsNone(computer["sysmon_version"])


if __name__ == "__main__":
    unittest.main()

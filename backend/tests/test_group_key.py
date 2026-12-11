"""The grouping key: identical events share it, anything that differs splits it.

The key is one pure function of what a row stores, so ingest and the
background pass compute the same value.  It covers the header (host,
channel, event id, provider, level, keywords, user SID, source type), the
message, and per ingest path an allowlisted data extract: EventData and
UserData inside the bridge's raw_json, winlog.event_data and
winlog.user_data on the bulk path, the Linux shipper's fields without boot,
address and version fields.  Other senders are keyed on header and message
until their shapes are verified.  A row with no content, or one that ingest
or a forwarder had to change, gets '' and is never grouped.
"""
import copy
import importlib.util
import json
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app import grouping
from app.routers import ingest_es

ROOT = Path(__file__).resolve().parents[2]
BRIDGE = ROOT / "openwec" / "bridge.py"
FIXTURE = ROOT / "openwec" / "tests" / "fixtures" / "openwec-0.3.0.ndjson"
RECEIVED = datetime(2026, 12, 11, 9, 0, tzinfo=timezone.utc)


def load_bridge():
    """openwec/bridge.py, loaded once: its transform_event is the bridge's shape."""
    name = "bridge_under_test"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, BRIDGE)
        module = importlib.util.module_from_spec(spec)
        # Registered before it runs: its dataclasses look themselves up there.
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def stored_flat(event, parsed=None, source_type="windows"):
    """The key columns ingest stores for a flat-schema event."""
    return {
        "source_computer": str(event.get("source_computer", "")),
        "channel": str(event.get("channel", "")),
        "event_id": event.get("event_id"),
        "provider_name": str(event.get("provider_name", "")),
        "level": str(event.get("level", "info")).lower(),
        "keywords": str(event.get("keywords", "")),
        "user_sid": str(event.get("user_sid", "")),
        "source_type": source_type,
        "message": str(event.get("message", "")),
        "raw_json": json.dumps(event, ensure_ascii=False),
        "parsed_json": json.dumps(parsed or {"source_type": source_type, "ts_source": "event"}),
    }


def stored_bulk(doc):
    """The key columns the bulk route stores for a Winlogbeat document."""
    mapped = ingest_es._map_document(doc, None, RECEIVED)
    return {
        "source_computer": mapped["source_computer"],
        "channel": mapped["channel"],
        "event_id": mapped["event_id"],
        "provider_name": mapped["provider_name"],
        "level": mapped["level"],
        "keywords": "",
        "user_sid": mapped["user_sid"],
        "source_type": mapped["source_type"],
        "message": mapped["message"],
        "raw_json": mapped["raw_json"],
        "parsed_json": mapped["parsed_json"],
    }


def openwec_event():
    with FIXTURE.open(encoding="utf-8") as handle:
        return json.loads(handle.readline())


def linux_event(**fields):
    base = {
        "unit": "ssh.service", "syslog_identifier": "sshd", "comm": "sshd",
        "exe": "/usr/sbin/sshd", "uid": "0", "gid": "0", "boot_id": "b1",
        "priority": "6", "ip_address": "192.0.2.5", "os_version": "Debian 13",
        "agent_version": "1.0", "source_type": "linux_journald",
    }
    base.update(fields)
    return {
        "source_computer": "lin1", "source_type": "linux_journald", "os": "linux",
        "channel": "ssh.service", "provider_name": "sshd", "event_id": 6,
        "timestamp": "2026-12-11T08:00:00Z", "level": "info",
        "message": "Server listening on 0.0.0.0 port 22.", "computer_name": "lin1",
        "ip_address": base["ip_address"], "os_version": base["os_version"],
        "agent_version": base["agent_version"], "process_id": 811, "thread_id": 0,
        "keywords": "", "correlation_id": "", "fields": base,
        "raw_json": json.dumps({"__CURSOR": "s=1;i=2", "__REALTIME_TIMESTAMP": "1"}),
    }


def stored_linux(event):
    return stored_flat(event, {"source_type": "linux_journald", "category": "service"},
                       source_type="linux_journald")


def winlogbeat(**winlog):
    fields = {
        "channel": "Security", "event_id": 4673, "record_id": 1,
        "provider_name": "Microsoft-Windows-Security-Auditing",
        "event_data": {"SubjectUserSid": "S-1-5-18", "Service": "-"},
        "process": {"pid": 4, "thread": {"id": 8}}, "activity_id": "{A}",
    }
    fields.update(winlog)
    return {
        "@timestamp": "2026-12-11T08:00:00Z", "host": {"name": "WS01"},
        "message": "A privileged service was called.", "winlog": fields,
        "event": {"created": "2026-12-11T08:00:01Z", "code": "4673"},
        "agent": {"ephemeral_id": "e-1", "name": "WS01"},
    }


def forwarder_event(**extra):
    """The PowerShell forwarder's shape: header fields and the message."""
    base = {"source_computer": "WS01", "channel": "System", "event_id": 7036,
            "record_id": 10, "provider_name": "Service Control Manager",
            "timestamp": "2026-12-11T08:00:00.0000000Z", "level": "info", "Level": 4,
            "message": "The Windows Update service entered the running state."}
    base.update(extra)
    return base


class KeyShapeTest(unittest.TestCase):
    def test_key_is_32_hex_characters(self):
        key = grouping.group_key(stored_flat(forwarder_event()))
        self.assertRegex(key, re.compile("^[0-9a-f]{32}$"))

    def test_header_case_does_not_split(self):
        lower = stored_flat(forwarder_event(source_computer="ws01", channel="system",
                                            provider_name="service control manager"))
        upper = stored_flat(forwarder_event(source_computer="WS01", channel="SYSTEM",
                                            provider_name="SERVICE CONTROL MANAGER"))
        upper["level"] = "INFO"
        self.assertEqual(grouping.group_key(lower), grouping.group_key(upper))

    def test_every_header_field_splits(self):
        base = stored_flat(forwarder_event())
        key = grouping.group_key(base)
        for column, value in (("source_computer", "WS02"), ("channel", "Application"),
                              ("event_id", 7040), ("provider_name", "Other"),
                              ("level", "warning"), ("keywords", "0x80"),
                              ("user_sid", "S-1-5-19"), ("source_type", "net_sensor")):
            with self.subTest(column=column):
                changed = dict(base, **{column: value})
                self.assertNotEqual(grouping.group_key(changed), key)


class BridgeKeyTest(unittest.TestCase):
    def setUp(self):
        self.bridge = load_bridge()
        self.raw = openwec_event()

    def key(self, raw):
        return grouping.group_key(stored_flat(self.bridge.transform_event(raw)))

    def test_same_content_other_record_id_and_times_share_a_key(self):
        again = copy.deepcopy(self.raw)
        again["System"]["EventRecordID"] = 999999
        again["System"]["TimeCreated"] = "2026-12-11T10:00:00.0000000Z"
        again["System"]["Execution"] = {"ProcessID": 640, "ThreadID": 7}
        again["OpenWEC"]["TimeReceived"] = "2026-12-11T10:00:01.000+00:00"
        again["OpenWEC"]["IpAddress"] = "192.0.2.99"
        self.assertEqual(self.key(again), self.key(self.raw))

    def test_event_data_user_data_keywords_and_user_split(self):
        base = self.key(self.raw)
        data = copy.deepcopy(self.raw)
        data["EventData"]["CommandLine"] = "whoami /priv"
        user_data = copy.deepcopy(self.raw)
        user_data["UserData"] = {"LogFileCleared": {"SubjectUserName": "bob"}}
        failure = copy.deepcopy(self.raw)
        failure["System"]["Keywords"] = "0x8010000000000000"
        sid = copy.deepcopy(self.raw)
        sid["System"]["Security"] = {"UserID": "S-1-5-21-1-2-3-1104"}
        message = copy.deepcopy(self.raw)
        message["RenderingInfo"]["Message"] = "A new process has been created. (other)"
        for name, variant in (("event data", data), ("user data", user_data),
                              ("keywords", failure), ("user sid", sid), ("message", message)):
            with self.subTest(change=name):
                self.assertNotEqual(self.key(variant), base)

    def test_rendered_message_missing_still_keys_on_event_data(self):
        raw = copy.deepcopy(self.raw)
        raw["RenderingInfo"].pop("Message")
        event = self.bridge.transform_event(raw)
        event["message"] = ""
        self.assertNotEqual(grouping.group_key(stored_flat(event)), "")


class BulkKeyTest(unittest.TestCase):
    def test_same_content_other_record_id_and_times_share_a_key(self):
        first = winlogbeat()
        again = winlogbeat(record_id=77, process={"pid": 999}, activity_id="{B}")
        again["@timestamp"] = "2026-12-11T09:30:00Z"
        again["event"]["created"] = "2026-12-11T09:30:02Z"
        again["agent"]["ephemeral_id"] = "e-2"
        self.assertEqual(grouping.group_key(stored_bulk(first)),
                         grouping.group_key(stored_bulk(again)))

    def test_event_data_user_data_and_message_split(self):
        base = grouping.group_key(stored_bulk(winlogbeat()))
        data = winlogbeat(event_data={"SubjectUserSid": "S-1-5-18", "Service": "x"})
        user_data = winlogbeat(user_data={"Param": "1"})
        message = winlogbeat()
        message["message"] = "Another message."
        for name, doc in (("event data", data), ("user data", user_data), ("message", message)):
            with self.subTest(change=name):
                self.assertNotEqual(grouping.group_key(stored_bulk(doc)), base)


class LinuxKeyTest(unittest.TestCase):
    def test_boot_address_version_pid_and_time_do_not_split(self):
        first = linux_event()
        again = linux_event(boot_id="b2", ip_address="192.0.2.6", os_version="Debian 13.1",
                            agent_version="1.1")
        again["timestamp"] = "2026-12-11T09:00:00Z"
        again["process_id"] = 9999
        again["raw_json"] = json.dumps({"__CURSOR": "s=1;i=3", "__REALTIME_TIMESTAMP": "2"})
        self.assertEqual(grouping.group_key(stored_linux(first)),
                         grouping.group_key(stored_linux(again)))

    def test_fields_and_message_split(self):
        base = grouping.group_key(stored_linux(linux_event()))
        message = linux_event()
        message["message"] = "Server listening on :: port 22."
        for name, event in (("exe", linux_event(exe="/usr/local/sbin/sshd")),
                            ("uid", linux_event(uid="1000")),
                            ("unit", linux_event(unit="sshd@1.service")),
                            ("message", message)):
            with self.subTest(change=name):
                self.assertNotEqual(grouping.group_key(stored_linux(event)), base)


class MessageOnlyKeyTest(unittest.TestCase):
    """PowerShell forwarder, nxlog, Fluent Bit and unknown senders."""

    def test_record_id_and_time_do_not_split_message_does(self):
        base = grouping.group_key(stored_flat(forwarder_event()))
        again = forwarder_event(record_id=11, timestamp="2026-12-11T08:05:00Z")
        self.assertEqual(grouping.group_key(stored_flat(again)), base)
        other = forwarder_event(message="The Windows Update service entered the stopped state.")
        self.assertNotEqual(grouping.group_key(stored_flat(other)), base)

    def test_unverified_shapes_are_keyed_on_header_and_message_only(self):
        first = forwarder_event(event_data={"param1": "Windows Update"})
        second = forwarder_event(event_data={"param1": "Something else"})
        self.assertEqual(grouping.group_key(stored_flat(first)),
                         grouping.group_key(stored_flat(second)))


class IneligibleTest(unittest.TestCase):
    def test_no_message_and_no_data_is_never_grouped(self):
        for message in ("", "   "):
            with self.subTest(message=message):
                self.assertEqual(grouping.group_key(stored_flat(forwarder_event(message=message))), "")
        empty_bulk = winlogbeat(event_data={})
        empty_bulk["message"] = ""
        self.assertEqual(grouping.group_key(stored_bulk(empty_bulk)), "")

    def test_changed_events_are_never_grouped(self):
        truncated = stored_flat(forwarder_event(truncated=True, original_message_length=90000))
        self.assertEqual(grouping.group_key(truncated), "")
        for flag in ("decode_replaced", "redacted"):
            with self.subTest(flag=flag):
                row = stored_flat(forwarder_event(), {"ts_source": "event", flag: True})
                self.assertEqual(grouping.group_key(row), "")
        replaced_bulk = stored_bulk(winlogbeat())
        parsed = json.loads(replaced_bulk["parsed_json"])
        parsed["decode_replaced"] = True
        replaced_bulk["parsed_json"] = json.dumps(parsed)
        self.assertEqual(grouping.group_key(replaced_bulk), "")

    def test_unreadable_payloads_and_nulls_never_raise(self):
        row = stored_flat(forwarder_event())
        broken = dict(row, raw_json="{not json", parsed_json="[1, 2")
        self.assertEqual(grouping.group_key(broken), grouping.group_key(row))
        legacy = {column: None for column in grouping.KEY_COLUMNS}
        self.assertEqual(grouping.group_key(legacy), "")
        legacy["message"] = "legacy row"
        self.assertRegex(grouping.group_key(legacy), "^[0-9a-f]{32}$")
        deep = dict(row, raw_json="[" * 100000)
        self.assertEqual(grouping.group_key(deep), grouping.group_key(row))


if __name__ == "__main__":
    unittest.main()

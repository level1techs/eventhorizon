"""Golden test: the bridge's transform against lines in OpenWEC 0.3.0's JSON format.

``fixtures/openwec-0.3.0.ndjson`` holds synthetic lines written for this
repository in the JSON format OpenWEC 0.3.0 emits (tag v0.3.0, commit
0724f73, the release docker-compose.yml pins by digest). The field layout
follows that format; every value is made up, and no upstream test data is
included.

In that format ``EventID``, ``Level`` and ``EventRecordID`` are plain numbers
and ``TimeCreated`` is a plain string.  A format drift would otherwise degrade
silently to event ID 0, channel "ForwardedEvents" and computer "unknown".
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bridge  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "openwec-0.3.0.ndjson"


def load_fixtures() -> dict[int, tuple[str, dict]]:
    lines = FIXTURES.read_text(encoding="utf-8").splitlines()
    events = {}
    for line in lines:
        raw = json.loads(line)
        events[raw["System"]["EventID"]] = (line, raw)
    return events


HOST = "ws01.lab.example"
PRINCIPAL = "WS01$@LAB.EXAMPLE"
ADDRESS = "192.0.2.21"


def _event(event_id, channel, provider, timestamp, level, pid, tid, keywords, record_id):
    return {
        "source_computer": HOST,
        "channel": channel,
        "event_id": event_id,
        "provider_name": provider,
        "timestamp": timestamp,
        "level": level,
        "computer_name": HOST,
        "user_sid": "",
        "process_id": pid,
        "thread_id": tid,
        "correlation_id": "",
        "keywords": keywords,
        "ip_address": ADDRESS,
        "record_id": record_id,
        "observer": PRINCIPAL,
    }


# Every field except message and raw_json, which are checked against the
# fixture itself below.
EXPECTED = {
    4688: _event(4688, "Security", "Microsoft-Windows-Security-Auditing", "2026-11-30T08:15:42.5512309Z",
                 "info", 4, 7812, "0x8020000000000000", 204117),
    1003: _event(1003, "Application", "Microsoft-Windows-Security-SPP", "2026-11-30T08:14:05.0071122Z",
                 "info", 0, 0, "0x80000000000000", 18833),
    5719: _event(5719, "System", "NETLOGON", "2026-11-30T08:12:30.9914410Z",
                 "error", 0, 0, "0x80000000000000", 31207),
    1100: _event(1100, "Security", "Microsoft-Windows-Eventlog", "2026-11-29T22:01:17.3302871Z",
                 "info", 1288, 1460, "0x4020000000000000", 203988),
}
# The forwarder's bookmark event: no channel, level, rendering or record id.
EXPECTED[111] = _event(111, "ForwardedEvents", "Microsoft-Windows-EventForwarder", "2026-11-30T08:20:00.125Z",
                       "info", None, None, "", None)
del EXPECTED[111]["record_id"]


class GoldenTransformTest(unittest.TestCase):
    def setUp(self):
        self.events = load_fixtures()

    def test_fixture_set_is_complete(self):
        self.assertEqual(sorted(self.events), sorted(EXPECTED))

    def test_each_line_maps_to_the_expected_flat_event(self):
        for event_id, expected in EXPECTED.items():
            with self.subTest(event_id=event_id):
                line, raw = self.events[event_id]
                flat = bridge.transform_event(json.loads(line))
                rest = {k: v for k, v in flat.items() if k not in ("message", "raw_json")}
                self.assertEqual(rest, expected)
                rendered = raw.get("RenderingInfo", {}).get("Message", "")
                self.assertEqual(flat["message"], rendered)
                # The original is kept whole for forensics.
                self.assertEqual(json.loads(flat["raw_json"]), raw)


class ClientIdentityTest(unittest.TestCase):
    """Releases after 0.3.0 add OpenWEC.Client and deprecate Principal."""

    def setUp(self):
        self.line, _ = load_fixtures()[4688]

    def transform(self, **openwec):
        raw = json.loads(self.line)
        for key, value in openwec.items():
            if value is None:
                raw["OpenWEC"].pop(key, None)
            else:
                raw["OpenWEC"][key] = value
        return bridge.transform_event(raw)

    def test_client_wins_over_principal(self):
        flat = self.transform(Client="desktop-1.example.lan")
        self.assertEqual(flat["observer"], "desktop-1.example.lan")

    def test_client_alone_is_enough(self):
        flat = self.transform(Client="desktop-1.example.lan", Principal=None)
        self.assertEqual(flat["observer"], "desktop-1.example.lan")

    def test_principal_is_the_fallback(self):
        flat = self.transform(Client="")
        self.assertEqual(flat["observer"], PRINCIPAL)

    def test_no_identity_leaves_the_observer_to_the_collector(self):
        flat = self.transform(Client=None, Principal=None)
        self.assertNotIn("observer", flat)

    def test_missing_computer_falls_back_to_the_client(self):
        raw = json.loads(self.line)
        raw["System"]["Computer"] = ""
        raw["OpenWEC"]["Client"] = "desktop-1.example.lan"
        self.assertEqual(bridge.transform_event(raw)["source_computer"], "desktop-1.example.lan")


if __name__ == "__main__":
    unittest.main()

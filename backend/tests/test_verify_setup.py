"""Setup verification: GET /api/v1/verify/setup checks the helper's steps.

For a Windows host the steps are verified from what the collector has seen:
Sysmon events, audit-policy events (process creation 4688, logon 4624,
account logon 4776/4768/4771/4769), script-block logging (4104), and a host
that is online with events.  Linux hosts, by computers.os or else their
latest event's source type, get the Linux helper's steps.
"""
import unittest
from datetime import datetime, timedelta, timezone

from tests.api_case import ApiCase, event

VERIFY = "/api/v1/verify/setup"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
WINDOWS_STEPS = ["sysmon", "audit", "powershell", "forwarder", "verify"]
LINUX_STEPS = ["journald", "snoopy", "sources", "shipper", "forwarder", "verify"]


def steps(body):
    return {step["key"]: step["status"] for step in body["steps"]}


def ssh_event(host, **extra):
    base = {"source_computer": host, "source_type": "linux_journald", "channel": "ssh.service",
            "message": "Accepted publickey for alice from 192.0.2.5 port 50000 ssh2",
            "fields": {"unit": "ssh.service", "syslog_identifier": "sshd", "priority": "6"}}
    base.update(extra)
    return base


class VerifySetupTest(ApiCase):
    def verify(self, **params):
        response = self.client.get(VERIFY, params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def add_offline(self, host, minutes=60, **columns):
        seen = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
        names = ", ".join(["hostname", "last_seen", *columns])
        marks = ", ".join("?" * (2 + len(columns)))
        self.execute(f"INSERT INTO computers ({names}) VALUES ({marks})", (host, seen, *columns.values()))

    def test_nothing_to_verify(self):
        self.assertEqual(self.verify(), {"computer": None, "found": False, "steps": []})
        self.assertEqual(self.verify(computer="nope"), {"computer": "nope", "found": False, "steps": []})

    def test_a_fully_set_up_windows_host_is_verified(self):
        self.ingest([event(host="WS-01", channel=SYSMON, event_id=1),
                     event(host="WS-01", event_id=4688), event(host="WS-01", event_id=4624),
                     event(host="WS-01", event_id=4776),
                     event(host="WS-01", channel="Microsoft-Windows-PowerShell/Operational", event_id=4104)])
        body = self.verify(computer="ws-01")
        self.assertEqual((body["computer"], body["found"], body["online"], body["total_events"]),
                         ("WS-01", True, True, 5))
        self.assertEqual([step["key"] for step in body["steps"]], WINDOWS_STEPS)
        self.assertEqual(set(steps(body).values()), {"verified"})
        details = {step["key"]: step["detail"] for step in body["steps"]}
        self.assertEqual(details["audit"], "Process creation: 1, Logon: 1, Account logon: 1")
        self.assertEqual(details["sysmon"], "1 Sysmon events collected")
        self.assertTrue(body["last_seen"].endswith("Z"))

    def test_partial_audit_and_missing_logging_are_reported(self):
        self.ingest([event(host="WS-02", event_id=4624)])
        self.assertEqual(steps(self.verify(computer="WS-02")),
                         {"sysmon": "pending", "audit": "partial", "powershell": "pending",
                          "forwarder": "verified", "verify": "verified"})

    def test_online_detection_does_not_depend_on_the_local_time_zone(self):
        import os
        import time
        saved = os.environ.get("TZ")
        os.environ["TZ"] = "America/New_York"
        time.tzset()
        try:
            # last_seen with an explicit UTC offset, one minute ago.
            aware = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
            self.execute("INSERT INTO computers (hostname, last_seen) VALUES (?, ?)", ("WS-TZ", aware))
            self.insert_event("WS-TZ", channel=SYSMON, event_id=1)
            self.assertTrue(self.verify(computer="WS-TZ")["online"])
            # SQLite's own format, UTC without a marker, reads as UTC too.
            self.add_offline("WS-TZ2", minutes=1)
            self.insert_event("WS-TZ2", channel=SYSMON, event_id=1)
            self.assertTrue(self.verify(computer="WS-TZ2")["online"])
        finally:
            if saved is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = saved
            time.tzset()

    def test_an_offline_host_is_not_verified(self):
        self.add_offline("WS-03")
        self.insert_event("WS-03", channel=SYSMON, event_id=1)
        body = self.verify(computer="WS-03")
        self.assertFalse(body["online"])
        self.assertEqual((steps(body)["sysmon"], steps(body)["forwarder"], steps(body)["verify"]),
                         ("verified", "pending", "pending"))
        # A host that has never sent anything is pending everywhere.
        self.add_offline("WS-04", minutes=120)
        self.assertEqual(set(steps(self.verify(computer="WS-04")).values()), {"pending"})

    def test_the_most_recently_seen_computer_is_the_default(self):
        self.add_offline("Older", minutes=30)
        self.ingest([event(host="Newest")])
        self.assertEqual(self.verify()["computer"], "Newest")

    def test_linux_hosts_get_the_linux_steps(self):
        self.ingest([ssh_event("lin-01")])
        body = self.verify(computer="lin-01")
        self.assertEqual([step["key"] for step in body["steps"]], LINUX_STEPS)
        self.assertEqual(set(steps(body).values()), {"verified"})

    def test_linux_is_known_from_the_os_column_or_the_latest_event(self):
        self.add_offline("lin-02", minutes=1, os="Ubuntu")
        self.insert_event("lin-02", channel="cron.service", source_type="linux_journald")
        body = self.verify(computer="lin-02")
        self.assertEqual([step["key"] for step in body["steps"]], LINUX_STEPS)
        # No ssh, kernel or auth channel yet: the sources step is pending.
        self.assertEqual(steps(body)["sources"], "pending")
        self.add_offline("lin-03", minutes=1)
        self.insert_event("lin-03", channel="exec", source_type="linux_snoopy")
        self.assertEqual([step["key"] for step in self.verify(computer="lin-03")["steps"]], LINUX_STEPS)
        self.add_offline("win-05", minutes=1, os="windows")
        self.insert_event("win-05", source_type="linux_journald")  # the column wins
        self.assertEqual([step["key"] for step in self.verify(computer="win-05")["steps"]], WINDOWS_STEPS)


if __name__ == "__main__":
    unittest.main()

"""Linux events get a category, an event type, a stable code and a severity.

Journald and snoopy entries have no event ids of their own, so ingest
classifies them from the unit, syslog identifier, process name and message:
a linux.* category, an event type, a stable code in the 1000000 range for
the event_id column, and a severity from the syslog priority that the
event's meaning can raise (a failed login is an error at any priority) or
lower (a snoopy exec is information).  The sender's own category or event
type wins, and an event_id is never read as a priority.

The drop rules are off here; test_ingest_storage.py covers them.
"""
import json
import unittest
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.linux_normalizer import EVENT_TYPE_CODES
from tests.api_case import ApiCase


class _LinuxCase(ApiCase):
    def setUp(self):
        super().setUp()
        settings.noise_filter_enabled = False

    def stored(self, message, unit="", syslog_id="", priority="6", **extra):
        fields = {"unit": unit, "syslog_identifier": syslog_id}
        if priority is not None:
            fields["priority"] = priority
        body = self.ingest([{"source_computer": "lin-01", "source_type": "linux_journald",
                             "channel": unit or syslog_id, "message": message, "fields": fields, **extra}])
        self.assertEqual(body["inserted"], 1, body)
        return self.rows("SELECT * FROM events WHERE id = ?", (body["ids"][0],))[0]


class ClassificationTest(_LinuxCase):
    CASES = [
        # (unit, syslog identifier, message) -> (category, event type)
        (("ssh.service", "sshd", "Accepted publickey for alice from 192.0.2.5 port 50000 ssh2"),
         ("linux.ssh", "ssh.auth_ok")),
        (("ssh.service", "sshd", "Failed password for root from 192.0.2.66 port 40000 ssh2"),
         ("linux.ssh", "ssh.auth_fail")),
        (("ssh.service", "sshd", "Invalid user oracle from 192.0.2.66 port 40001"), ("linux.ssh", "ssh.auth_fail")),
        (("ssh.service", "sshd", "pam_unix(sshd:session): session opened for user alice(uid=1000)"),
         ("linux.ssh", "ssh.session")),
        (("ssh.service", "sshd", "Connection closed by 192.0.2.66 port 40002 [preauth]"),
         ("linux.ssh", "ssh.connection")),
        (("", "sudo", "alice : 3 incorrect password attempts ; TTY=pts/0 ; USER=root ; COMMAND=/bin/sh"),
         ("linux.privilege", "sudo.fail")),
        (("", "sudo", "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"),
         ("linux.privilege", "sudo.exec")),
        (("", "su", "pam_unix(su:auth): authentication failure; logname=alice uid=1000"),
         ("linux.auth", "auth.fail")),
        (("", "login", "pam_unix(login:session): session opened for user alice"), ("linux.auth", "auth.logon")),
        (("systemd-logind.service", "systemd-logind", "Session 4 logged out. Waiting for processes to exit."),
         ("linux.auth", "auth.logoff")),
        (("", "kernel", "Out of memory: Killed process 4242 (java) total-vm:9000000kB"),
         ("linux.kernel", "kernel.oom")),
        (("", "kernel", "usb 1-1: new high-speed USB device number 5 using xhci_hcd"),
         ("linux.kernel", "kernel.hardware")),
        (("", "kernel", "EXT4-fs (sda1): mounted filesystem with ordered data mode"),
         ("linux.kernel", "kernel.message")),
        (("cron.service", "CRON", "(root) CMD (run-parts /etc/cron.hourly)"), ("linux.task", "task.cron")),
        (("anacron.service", "anacron", "Job `cron.daily' started"), ("linux.task", "task.anacron")),
        (("logrotate.timer", "systemd", "logrotate.timer: Deactivated successfully."), ("linux.task", "task.timer")),
        (("", "snoopy", "[login:alice ssh:(192.0.2.5 50000 192.0.2.1 22) uid:1000 sid:9] id -u"),
         ("linux.process", "process.exec")),
        (("", "dpkg", "status installed nginx:amd64 1.24.0-2"), ("linux.package", "package.install")),
        (("", "dpkg", "remove nginx:amd64 1.24.0-2 <none>"), ("linux.package", "package.remove")),
        (("apt-daily.service", "", "Daily apt download activities"), ("linux.package", "package.update")),
        (("systemd-udevd.service", "systemd-udevd", "Using default interface naming scheme"),
         ("linux.device", "udev.event")),
        (("nginx.service", "systemd", "nginx.service: Main process exited, code=exited, status=1/FAILURE"),
         ("linux.system", "service.fail")),
        (("nginx.service", "systemd", "Started nginx.service - A high performance web server."),
         ("linux.system", "service.start")),
        (("nginx.service", "systemd", "Stopped nginx.service - A high performance web server."),
         ("linux.system", "service.stop")),
        (("nginx.service", "systemd", "Reloading."), ("linux.system", "system.message")),
        (("", "chronyd", "System clock wrong by 2.5 seconds"), ("linux.system", "system.time")),
        (("session-3.scope", "alice", "hello from logger"), ("linux.system", "system.message")),
        (("", "myapp", "something happened"), ("linux.unknown", "unknown")),
    ]

    def test_categories_types_and_codes(self):
        for (unit, syslog_id, message), (category, event_type) in self.CASES:
            with self.subTest(message=message):
                row = self.stored(message, unit=unit, syslog_id=syslog_id)
                self.assertEqual((row["category"], row["event_type"], row["event_id"]),
                                 (category, event_type, EVENT_TYPE_CODES[event_type]))
                parsed = json.loads(row["parsed_json"])
                self.assertEqual((parsed["category"], parsed["event_type"], parsed["os"]),
                                 (category, event_type, "linux"))

    def test_ssh_disconnects_are_not_successful_logins(self):
        # "connect(ed|ion) from" matched inside "Disconnected from" and
        # "Received disconnect from", so the closing line of every failed
        # brute-force attempt was stored as a successful login.
        cases = {
            "Disconnected from user alice 192.0.2.5 port 50000": ("ssh.connection", "info"),
            "Received disconnect from 192.0.2.66 port 41000:11: Bye Bye [preauth]": ("ssh.connection", "info"),
            "Disconnected from invalid user admin 192.0.2.66 port 41000 [preauth]": ("ssh.auth_fail", "error"),
            "Accepted password for alice from 192.0.2.5 port 50001 ssh2": ("ssh.auth_ok", "info"),
        }
        for message, (event_type, level) in cases.items():
            with self.subTest(message=message):
                row = self.stored(message, unit="ssh.service", syslog_id="sshd")
                self.assertEqual((row["event_type"], row["level"]), (event_type, level))

    def test_the_senders_category_and_type_win(self):
        row = self.stored("Accepted publickey for alice", unit="ssh.service", syslog_id="sshd",
                          category="custom.category", event_type="custom.type")
        self.assertEqual((row["category"], row["event_type"]), ("custom.category", "custom.type"))


class SeverityTest(_LinuxCase):
    def test_the_syslog_priority_sets_the_level(self):
        expected = {"0": "critical", "1": "critical", "2": "critical", "3": "error", "4": "warning",
                    "5": "info", "6": "info", "7": "verbose", None: "info", "high": "info"}
        for priority, level in expected.items():
            with self.subTest(priority=priority):
                row = self.stored("something happened", syslog_id="myapp", priority=priority)
                self.assertEqual(row["level"], level)
                if priority is not None and priority.isdigit():
                    self.assertEqual(json.loads(row["parsed_json"])["priority"], priority)

    def test_meaning_raises_or_lowers_the_level(self):
        cases = [
            (("ssh.service", "sshd", "Failed password for root from 192.0.2.66 port 40000 ssh2", "6"), "error"),
            (("", "su", "pam_unix(su:auth): authentication failure", "6"), "error"),
            (("", "sudo", "alice : 3 incorrect password attempts ; USER=root", "5"), "error"),
            (("", "kernel", "Out of memory: Killed process 4242 (java)", "6"), "critical"),
            (("nginx.service", "systemd", "nginx.service: Failed with result 'exit-code'.", "6"), "error"),
            (("", "snoopy", "[login:alice uid:1000 sid:9] rm -rf /tmp/x", "3"), "info"),
        ]
        for (unit, syslog_id, message, priority), level in cases:
            with self.subTest(message=message):
                self.assertEqual(self.stored(message, unit=unit, syslog_id=syslog_id, priority=priority)["level"],
                                 level)

    def test_an_event_id_is_never_read_as_a_priority(self):
        # Older shippers put the priority into event_id; any other sender's
        # small event id (1 for an onboarding test) must not become critical.
        row = self.stored("onboarding test event", syslog_id="myapp", priority=None, event_id=1)
        self.assertEqual((row["level"], row["event_id"]), ("info", EVENT_TYPE_CODES["unknown"]))


class TimeTest(_LinuxCase):
    def test_an_entry_without_a_time_gets_the_ingest_time(self):
        row = self.stored("no time given", syslog_id="myapp")
        received = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        self.assertLess(abs(datetime.now(timezone.utc) - received), timedelta(seconds=30))
        self.assertTrue(row["timestamp"].endswith("Z"))



class SshConnectionTest(unittest.TestCase):
    def test_a_connection_before_authentication_is_not_a_login(self):
        from app.linux_normalizer import classify
        connection = 'Connection from 192.0.2.7 port 50122 on 192.0.2.1 port 22 rdomain ""'
        self.assertEqual(classify(unit="ssh.service", syslog_id="sshd", message=connection),
                         ("linux.ssh", "ssh.connection"))
        accepted = "Accepted publickey for alice from 192.0.2.7 port 50122 ssh2: ED25519 SHA256:abc"
        self.assertEqual(classify(unit="ssh.service", syslog_id="sshd", message=accepted),
                         ("linux.ssh", "ssh.auth_ok"))

if __name__ == "__main__":
    unittest.main()

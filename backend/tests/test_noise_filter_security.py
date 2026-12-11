"""The noise filter never drops a security event because of where it was logged.

sudo, su and the account tools run inside the user's login session, so
journald gives their entries the session's scope (``session-<n>.scope``) as
their unit.  The unit-based housekeeping rules used to drop every info-level
entry from such a scope before the "security categories are always kept"
rule was reached, so a successful ``sudo`` command, a switch to root with
``su`` and a password change were stored as nothing.  Routine chatter from
the same units is still dropped.
"""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import settings
from app.database import init_db
from app.linux_normalizer import normalize
from app.main import app
from app.noise_filter import should_store

HOST = "lx01.example"

SUDO_COMMAND = "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
SUDO_SESSION = "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"
SU_SWITCH = "(to root) alice on pts/0"
PASSWD_CHANGE = "pam_unix(passwd:chauthtok): password changed for alice"
USERADD = "new user: name=bob, UID=1001, GID=1001, home=/home/bob, shell=/bin/bash, from=/dev/pts/0"
USERMOD = "add 'bob' to group 'sudo'"
GPASSWD = "user bob added by alice to group sudo"


def decide(unit, ident, message, prio=6):
    """Run an entry through the normalizer and the filter, as ingest does."""
    nr = normalize(HOST, unit=unit, syslog_id=ident, comm=ident, message=message, prio=prio)
    return should_store(
        source_type="linux_journald",
        channel=unit or ident,
        provider=ident,
        event_id=nr["event_id"],
        level="warning" if prio <= 3 else "info",
        category=nr["category"],
        event_type=nr["event_type"],
        message=message,
    ), nr


class SecurityEventsInSessionScopesTest(unittest.TestCase):
    def assertKept(self, unit, ident, message):
        (keep, reason), nr = decide(unit, ident, message)
        self.assertTrue(keep, f"{ident} in {unit} was dropped ({reason}); category {nr['category']}")

    def assertDropped(self, unit, ident, message):
        (keep, reason), _ = decide(unit, ident, message)
        self.assertFalse(keep, f"{ident} in {unit} was kept ({reason})")

    def test_a_sudo_command_from_a_login_session_is_kept(self):
        self.assertKept("session-3.scope", "sudo", SUDO_COMMAND)
        self.assertKept("session-3.scope", "sudo", SUDO_SESSION)

    def test_su_to_root_from_a_login_session_is_kept(self):
        self.assertKept("session-3.scope", "su", SU_SWITCH)

    def test_password_and_account_changes_are_kept_and_classed_as_authentication(self):
        for ident, message in (("passwd", PASSWD_CHANGE), ("useradd", USERADD),
                               ("usermod", USERMOD), ("gpasswd", GPASSWD)):
            with self.subTest(ident=ident):
                self.assertKept("session-3.scope", ident, message)
                _, nr = decide("session-3.scope", ident, message)
                self.assertEqual(nr["category"], "linux.auth")
                self.assertEqual(nr["event_type"], "auth.account_change")

    def test_a_failed_password_change_is_an_authentication_failure(self):
        (keep, _), nr = decide("session-3.scope", "passwd",
                               "pam_unix(passwd:chauthtok): authentication failure; logname=alice uid=1000")
        self.assertTrue(keep)
        self.assertEqual(nr["event_type"], "auth.fail")
        self.assertEqual(nr["level"], "error")

    def test_security_events_in_other_housekeeping_units_are_kept(self):
        # A unit on the exact drop list does not hide a security category either.
        self.assertKept("init.scope", "sudo", SUDO_COMMAND)
        self.assertKept("user@1000.service", "su", SU_SWITCH)

    def test_routine_chatter_from_the_same_units_is_still_dropped(self):
        self.assertDropped("user@1000.service", "systemd", "Started gnome-keyring-daemon.service")
        self.assertDropped("session-3.scope", "systemd", "Started Session 3 of User alice.")
        self.assertDropped("init.scope", "systemd", "Reached target Multi-User System.")
        self.assertDropped("apt-daily.service", "apt.systemd.daily", "Starting daily apt activities")
        # An info-level logger line from a shell is still treated as session
        # chatter (LINUX-HELPER.md tells operators to probe at warning level).
        self.assertDropped("session-3.scope", "eventhorizon-test", "probe 2026-12-10T10:00:00")

    def test_the_shippers_own_command_lines_are_still_dropped(self):
        (keep, reason), _ = decide("session-3.scope", "snoopy",
                                   "[uid:0 sid:1 tty:(none) cwd:/ filename:/usr/bin/journalctl]: journalctl -o json -f")
        self.assertFalse(keep, reason)


class IngestStoresSessionSecurityEventsTest(unittest.TestCase):
    """The same rule end to end, through the ingest route the shipper posts to."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._saved = {name: getattr(settings, name)
                       for name in ("auth_mode", "ingest_token", "database_url", "noise_filter_enabled")}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = self.path
        settings.database_url = f"sqlite+aiosqlite:///{self.path}"
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        settings.ingest_token = ""
        settings.noise_filter_enabled = True
        asyncio.run(init_db())
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    @staticmethod
    def journald(unit, ident, message, prio=6):
        # The shape the generated Linux shipper posts (linux_helper.py).
        entry = {"_SYSTEMD_UNIT": unit, "SYSLOG_IDENTIFIER": ident, "_COMM": ident,
                 "PRIORITY": str(prio), "MESSAGE": message}
        return {
            "source_computer": HOST, "source_type": "linux_journald", "os": "linux",
            "channel": unit or ident, "provider_name": ident, "event_id": prio,
            "timestamp": "2026-12-10T10:00:00Z", "level": "warning" if prio <= 3 else "info",
            "message": message, "computer_name": HOST,
            "fields": {"unit": unit, "syslog_identifier": ident, "comm": ident,
                       "priority": str(prio), "source_type": "linux_journald"},
            "raw_json": json.dumps(entry),
        }

    def stored_messages(self):
        conn = sqlite3.connect(self.path)
        try:
            return [r[0] for r in conn.execute("SELECT message FROM events ORDER BY id")]
        finally:
            conn.close()

    def test_sudo_su_and_account_changes_are_stored_and_chatter_is_not(self):
        batch = [
            self.journald("session-3.scope", "sudo", SUDO_COMMAND),
            self.journald("session-3.scope", "su", SU_SWITCH),
            self.journald("session-3.scope", "passwd", PASSWD_CHANGE),
            self.journald("session-3.scope", "useradd", USERADD),
            self.journald("user@1000.service", "systemd", "Started gnome-keyring-daemon.service"),
        ]
        response = self.client.post("/api/v1/events/ingest", json=batch)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.stored_messages(), [SUDO_COMMAND, SU_SWITCH, PASSWD_CHANGE, USERADD])


if __name__ == "__main__":
    unittest.main()

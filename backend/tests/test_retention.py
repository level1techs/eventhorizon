"""Retention keeps evidence for the long tier, holds finding evidence, and purges in chunks.

At 5419a78 retention tiered by level alone: every Security audit, Sysmon
and PowerShell event (level Information) was deleted after 14 days, the
evidence of open findings with it, GUI retention was lost at restart, and
one transaction deleted the whole range under the write lock.  Now the
short tier holds only standard-class informational rows; evidence-class,
unclassified and every non-informational row get the long tier (never
shorter than the short one); open and acknowledged findings hold their
events; deletes run in short chunks found by a keyset scan; GUI retention
persists.  No row is kept for less time than at 5419a78 (matrix test).
"""
import asyncio
import json
import shutil
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database, housekeeping
from app.config import settings
from app.database import init_db
from app.main import app
from app.noise_filter import evidence_class

HEAD_INFO_LEVELS = {"info", "verbose", "information"}


def created(days_ago):
    moment = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return moment.strftime("%Y-%m-%d %H:%M:%S")


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        self._saved = {n: getattr(settings, n) for n in (
            "auth_mode", "database_url", "info_retention_days", "important_retention_days")}
        self._old_db_path = database.DB_PATH
        self.use(self.path)
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        asyncio.run(init_db())

    def use(self, path):
        database.DB_PATH = path
        settings.database_url = f"sqlite+aiosqlite:///{path}"

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def conn(self, path=None):
        conn = sqlite3.connect(path or self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def insert(self, conn, days_ago, level="info", channel="System", event_id=7036,
               source_type="windows", category="", klass="auto", message="m"):
        if klass == "auto":
            klass = evidence_class(source_type=source_type, channel=channel, event_id=event_id,
                                   category=category, message=message)
        return conn.execute(
            "INSERT INTO events (source_computer, channel, event_id, level, source_type, category,"
            " message, evidence_class, created_at) VALUES ('PC1', ?, ?, ?, ?, ?, ?, ?, ?)",
            (channel, event_id, level, source_type, category, message, klass, created(days_ago)),
        ).lastrowid

    def ids(self, path=None):
        conn = self.conn(path)
        try:
            return {row[0] for row in conn.execute("SELECT id FROM events")}
        finally:
            conn.close()

    def purge(self, info_days=14, important_days=90, **kw):
        return asyncio.run(housekeeping.purge_old(info_days, important_days, pause=0, **kw))


class NeverShorterThanBeforeTest(_Case):
    """Matrix: the set this build purges is a subset of what 5419a78 purged."""

    LEVELS = ("info", "information", "verbose", "Information", "warning", "error", "critical",
              "Fehler", "4", "2", "debug", "", None)
    AGES = (1, 13, 15, 30, 89, 91, 120, 400)
    WINDOWS = (("Security", 4625), ("System", 7036), ("System", 7045), ("Application", 1),
               ("Microsoft-Windows-Sysmon/Operational", 1),
               ("Microsoft-Windows-PowerShell/Operational", 4104),
               ("Microsoft-Windows-WMI-Activity/Operational", 5857), ("ForwardedEvents", 1), ("", 1))

    def build(self):
        conn = self.conn()
        rows = []
        for age in self.AGES:
            for level in self.LEVELS:
                for channel, event_id in self.WINDOWS:
                    for klass in ("auto", None):
                        rows.append(self.insert(conn, age, level, channel, event_id, klass=klass))
                for category in ("linux.ssh", "linux.task", "linux.process", ""):
                    rows.append(self.insert(conn, age, level, "cron.service", 1000401,
                                            source_type="linux_journald", category=category))
                rows.append(self.insert(conn, age, level, "mirror0", 1, source_type="net_sensor"))
        # Findings in every lifecycle state over old rows.
        for status, (anchor, evidence) in zip(
            ("open", "acknowledged", "resolved", "false_positive"),
            ((rows[-1], rows[-40:-30]), (rows[-2], rows[-60:-50]),
             (rows[-3], rows[-80:-70]), (rows[-4], rows[-100:-90])),
        ):
            conn.execute("INSERT INTO findings (event_id, title, status, evidence_ids) VALUES (?, 't', ?, ?)",
                         (anchor, status, json.dumps(list(evidence))))
        conn.commit()
        head = {}
        for row in conn.execute("SELECT id, level, created_at FROM events"):
            head[row["id"]] = (row["level"], row["created_at"])
        conn.close()
        return head

    def head_deletes(self, head, info_days, important_days):
        doomed = set()
        for event_id, (level, created_at) in head.items():
            # 5419a78: LOWER(COALESCE(level,'info')) IN ('info','verbose',
            # 'information') -> info window; anything else (including '')
            # -> important window.
            head_level = "info" if level is None else level.lower()
            days = info_days if head_level in HEAD_INFO_LEVELS else important_days
            if created_at < created(days):
                doomed.add(event_id)
        return doomed

    def test_matrix(self):
        head = self.build()
        template = self.path + ".template"
        shutil.copyfile(self.path, template)
        for info_days, important_days in ((14, 90), (30, 365), (120, 90), (1, 1), (14, 14)):
            with self.subTest(info=info_days, important=important_days):
                path = f"{self.path}.{info_days}-{important_days}"
                shutil.copyfile(template, path)
                self.use(path)
                before = self.ids(path)
                asyncio.run(housekeeping.purge_old(info_days, important_days, pause=0, chunk=97))
                deleted = before - self.ids(path)
                allowed = self.head_deletes(head, info_days, important_days)
                self.assertTrue(deleted <= allowed, sorted(deleted - allowed)[:10])
                self.assertTrue(deleted, "the purge deleted nothing; the matrix is not exercising it")


class TierAndHoldTest(_Case):
    def test_evidence_and_unclassified_rows_keep_the_long_tier(self):
        conn = self.conn()
        security = self.insert(conn, 30, channel="Security", event_id=4625)
        routine = self.insert(conn, 30)
        unclassified = self.insert(conn, 30, klass=None)
        localized = self.insert(conn, 30, level="Fehler")
        warning = self.insert(conn, 30, level="warning")
        old_security = self.insert(conn, 100, channel="Security", event_id=4625)
        conn.commit()
        conn.close()
        result = self.purge()
        self.assertEqual((result["info"], result["important"]), (1, 1))
        self.assertEqual(self.ids(), {security, unclassified, localized, warning})
        self.assertNotIn(routine, self.ids())
        self.assertNotIn(old_security, self.ids())

    def test_long_tier_is_never_shorter_than_the_short_tier(self):
        conn = self.conn()
        security = self.insert(conn, 100, channel="Security", event_id=4625)
        routine = self.insert(conn, 100)
        conn.commit()
        conn.close()
        self.purge(info_days=120, important_days=90)
        self.assertEqual(self.ids(), {security, routine})

    def test_open_and_acknowledged_findings_hold_their_events(self):
        conn = self.conn()
        ids = [self.insert(conn, 200, channel="Security", event_id=4625) for _ in range(8)]
        conn.execute("INSERT INTO findings (event_id, title, status, evidence_ids) VALUES (?, 'a', 'open', ?)",
                     (ids[0], json.dumps([ids[1], str(ids[2])])))
        conn.execute("INSERT INTO findings (event_id, title, status, evidence_ids) VALUES (?, 'b', 'acknowledged', ?)",
                     (ids[3], json.dumps([ids[4]])))
        conn.execute("INSERT INTO findings (event_id, title, status, evidence_ids) VALUES (?, 'c', 'resolved', ?)",
                     (ids[5], json.dumps([ids[6]])))
        conn.execute("INSERT INTO findings (event_id, title, status, evidence_ids) VALUES (NULL, 'd', 'open', 'not json [')")
        conn.commit()
        conn.close()
        result = self.purge()
        self.assertEqual(self.ids(), set(ids[:5]))
        self.assertEqual(result["held_events"], 5)
        conn = self.conn()
        anchors = dict(conn.execute("SELECT title, event_id FROM findings").fetchall())
        conn.close()
        self.assertEqual((anchors["a"], anchors["b"], anchors["c"]), (ids[0], ids[3], None))

    def test_a_long_run_of_held_rows_never_stalls_the_purge(self):
        conn = self.conn()
        held = [self.insert(conn, 200, channel="Security", event_id=4625) for _ in range(6000)]
        conn.execute("INSERT INTO findings (event_id, title, status, evidence_ids) VALUES (?, 'big', 'open', ?)",
                     (held[0], json.dumps(held)))
        last = self.insert(conn, 200, channel="Security", event_id=4625)
        conn.commit()
        conn.close()
        result = self.purge()
        self.assertNotIn(last, self.ids())
        self.assertEqual(result["held_events"], 6000)
        self.assertEqual(len(self.ids()), 6000)

    def test_dry_run_reports_without_deleting(self):
        conn = self.conn()
        self.insert(conn, 30)
        held = self.insert(conn, 100, channel="Security", event_id=4625)
        conn.execute("INSERT INTO findings (event_id, title, status) VALUES (?, 'x', 'open')", (held,))
        conn.commit()
        conn.close()
        before = self.ids()
        result = self.purge(dry_run=True)
        self.assertEqual((result["info"], result["important"], result["held_events"]), (1, 0, 1))
        self.assertEqual(self.ids(), before)


class EndpointTest(_Case):
    def setUp(self):
        super().setUp()
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        super().tearDown()

    def test_manual_purge_honours_holds(self):
        conn = self.conn()
        held = self.insert(conn, 200, channel="Security", event_id=4625)
        gone = self.insert(conn, 200, channel="Security", event_id=4625)
        conn.execute("INSERT INTO findings (event_id, title, status) VALUES (?, 'x', 'open')", (held,))
        conn.commit()
        conn.close()
        body = self.client.delete("/api/v1/housekeeping/purge").json()
        self.assertEqual((body["important"], body["held_events"]), (1, 1))
        self.assertEqual(self.ids(), {held})
        self.assertNotIn(gone, self.ids())

    def test_legacy_delete_delegates_with_holds_and_a_floor(self):
        conn = self.conn()
        held = self.insert(conn, 5, channel="Security", event_id=4625)
        resolved = self.insert(conn, 5, channel="Security", event_id=4625)
        recent = self.insert(conn, 0)
        conn.execute("INSERT INTO findings (event_id, title, status) VALUES (?, 'x', 'open')", (held,))
        conn.execute("INSERT INTO findings (event_id, title, status) VALUES (?, 'y', 'resolved')", (resolved,))
        conn.commit()
        conn.close()
        self.assertEqual(self.client.delete("/api/v1/events", params={"older_than_days": 0}).status_code, 422)
        response = self.client.delete("/api/v1/events", params={"older_than_days": 1})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"status": "ok", "deleted": 1, "held_events": 1})
        self.assertEqual(self.ids(), {held, recent})

    def test_gui_retention_persists_and_overrides_the_environment(self):
        from app.config import env_retention_defaults
        from app.routers.config import load_retention_overrides

        response = self.client.put("/api/v1/config", json={"retention": {"raw_days": 30, "important_days": 365}})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["retention"]["source"], "gui")
        # A restart starts from the environment values, then restores the GUI ones.
        settings.info_retention_days, settings.important_retention_days = 14, 90
        restored = asyncio.run(load_retention_overrides())
        self.assertEqual((restored["raw_days"], restored["important_days"]), (30, 365))
        self.assertEqual((settings.info_retention_days, settings.important_retention_days), (30, 365))
        config = self.client.get("/api/v1/config").json()["retention"]
        self.assertEqual((config["raw_days"], config["important_days"], config["source"]), (30, 365, "gui"))
        # An empty string clears the override.
        self.client.put("/api/v1/config", json={"retention": {"raw_days": "", "important_days": ""}})
        defaults = env_retention_defaults()
        config = self.client.get("/api/v1/config").json()["retention"]
        self.assertEqual((config["raw_days"], config["important_days"], config["source"]),
                         (defaults["raw_days"], defaults["important_days"], "env"))


if __name__ == "__main__":
    unittest.main()

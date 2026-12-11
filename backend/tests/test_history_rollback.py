"""Rollback probes: the previous build on a database this build touched.

Migrations are additive, and the previous build must still run on a
database this build migrated.  These probes run the previous build itself,
in a subprocess, against a database prepared here: it restarts (init_db
twice, with the history tables and their triggers in place), deletes a
finding, a rule and a computer that have history, ingests the value of a
soft-deleted indicator, and changes a rule and a finding.  This build then
starts again on the result.

They need a checkout of the previous build and are skipped without one:

    git worktree add <dir> <previous release> --detach
    WELC_PREVIOUS_BUILD=<dir>/backend python -m unittest tests.test_history_rollback
"""
import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import unittest

from app import history_verify as hv
from app.database import init_db
from tests.api_case import ApiCase, event

PREVIOUS = os.environ.get("WELC_PREVIOUS_BUILD", "")

PRELUDE = textwrap.dedent("""
    import asyncio, json
    from app.database import init_db
    asyncio.run(init_db())  # the previous build restarts on the touched database
    asyncio.run(init_db())
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    out = {}
""")


@unittest.skipUnless(PREVIOUS, "set WELC_PREVIOUS_BUILD to the previous build's backend directory")
class PreviousBuildTest(ApiCase):
    def run_previous(self, script):
        env = {**os.environ, "WELC_DATABASE_URL": f"sqlite+aiosqlite:///{self.path}",
               "WELC_STORAGE_DIR": self.tmp.name, "WELC_AUTH_MODE": "none", "WELC_ADMIN_TOKEN": "",
               "WELC_INGEST_TOKEN": "", "PYTHONDONTWRITEBYTECODE": "1"}
        code = PRELUDE + textwrap.dedent(script) + "\nprint(json.dumps(out))\n"
        proc = subprocess.run([sys.executable, "-c", code], cwd=PREVIOUS, env=env,
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def history_counts(self):
        return {table: self.scalar(f"SELECT COUNT(*) FROM {table}") for table in hv.TABLES}

    def triggers(self):
        return {r["name"] for r in self.rows("SELECT name FROM sqlite_master WHERE type = 'trigger'")}

    def assert_chain_ok(self):
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(hv.verify_connection(conn)["result"], "ok")
        finally:
            conn.close()

    def rule(self, **over):
        body = {"name": "Baseline", "note": "reviewed", "scope": "all",
                "match": {"channel": "Security", "event_id": 4624}, **over}
        response = self.client.post("/api/v1/benign-rules", json=body)
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    def test_the_previous_build_deletes_what_has_history_and_restarts(self):
        ids = self.ingest([event(host="PC-A", message="a"), event(host="PC-B", message="b")])["ids"]
        on_b = self.client.post("/api/v1/findings", json={"event_id": ids[1], "title": "on B"}).json()["id"]
        on_a = self.client.post("/api/v1/findings", json={"event_id": ids[0], "title": "on A"}).json()["id"]
        for finding in (on_a, on_b):
            self.client.patch(f"/api/v1/findings/{finding}", json={"status": "acknowledged", "note": "x"})
        rule = self.rule()
        self.client.patch(f"/api/v1/benign-rules/{rule}", json={"enabled": False})
        computer = next(c["id"] for c in self.client.get("/api/v1/computers").json()["items"]
                        if c["hostname"] == "PC-A")
        before, guards = self.history_counts(), self.triggers()
        self.assertEqual(len([name for name in guards if "history" in name or "versions" in name]), 6)

        out = self.run_previous(f"""
            out["finding"] = client.delete("/api/v1/findings/{on_b}").status_code
            out["rule"] = client.delete("/api/v1/benign-rules/{rule}").status_code
            out["computer"] = client.delete("/api/v1/computers/{computer}").status_code
        """)
        self.assertEqual(out, {"finding": 200, "rule": 200, "computer": 200})
        self.assertEqual((self.history_counts(), self.triggers()), (before, guards))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM findings"), 0)

        asyncio.run(init_db())  # this build again: the rule deletion is recorded
        changes = [(r["change"], r["actor"]) for r in self.rows(
            "SELECT change, actor FROM benign_rule_versions WHERE rule_id = ? ORDER BY id", (rule,))]
        self.assertEqual(changes, [("created", "none"), ("disabled", "none"), ("deleted", "unknown")])
        self.assert_chain_ok()

    def test_a_soft_deleted_indicator_does_not_match_under_the_previous_build(self):
        ioc = self.client.post("/api/v1/iocs", json={"value": "evil.example"}).json()["id"]
        self.assertEqual(self.client.delete(f"/api/v1/iocs/{ioc}").status_code, 200)
        out = self.run_previous("""
            body = client.post("/api/v1/events/ingest", json={
                "source_computer": "PC1", "channel": "Security", "event_id": 4624,
                "level": "info", "message": "contacting evil.example"}).json()
            out["ioc_findings"] = body["ioc_findings"]
            out["listed"] = [[i["value"], i["active"]] for i in client.get("/api/v1/iocs").json()["items"]]
        """)
        self.assertEqual(out["ioc_findings"], 0)
        self.assertEqual(out["listed"], [["evil.example", 0]])  # shown there as a disabled indicator
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM findings"), 0)

    def test_changes_made_by_the_previous_build_are_reconciled_on_roll_forward(self):
        rule = self.rule(shadow_days=0)
        finding = self.execute("INSERT INTO findings (title) VALUES ('f')")
        self.client.patch(f"/api/v1/findings/{finding}", json={"status": "acknowledged"})
        out = self.run_previous(f"""
            out["rule"] = client.patch("/api/v1/benign-rules/{rule}",
                                       json={{"match": {{"channel": "Security", "event_id": 4688}}}}).status_code
            out["finding"] = client.patch("/api/v1/findings/{finding}", json={{"status": "resolved"}}).status_code
            body = client.post("/api/v1/events/ingest", json={{
                "source_computer": "PC1", "channel": "Security", "event_id": 4688, "level": "info",
                "message": "m"}}).json()
            out["tagged"] = body["benign_tagged"]
            out["event"] = body["ids"][0]
        """)
        self.assertEqual((out["rule"], out["finding"], out["tagged"]), (200, 200, 1))
        stamp = self.rows("SELECT benign_rule_id, benign_rule_version, benign_mode FROM events WHERE id = ?",
                          (out["event"],))[0]
        self.assertEqual(stamp, {"benign_rule_id": rule, "benign_rule_version": None, "benign_mode": None})

        asyncio.run(init_db())
        versions = self.rows("SELECT version, change, actor, match_json FROM benign_rule_versions "
                             "WHERE rule_id = ? ORDER BY id", (rule,))
        self.assertEqual([(v["version"], v["change"], v["actor"]) for v in versions],
                         [(1, "created", "none"), (2, "reconciled", "unknown")])
        self.assertEqual(json.loads(versions[-1]["match_json"])["event_id"], 4688)
        # The next change here reads the status the previous build left; the
        # gap between "acknowledged" and "resolved" shows a change without a row.
        self.client.patch(f"/api/v1/findings/{finding}", json={"status": "open"})
        rows = self.rows("SELECT from_status, to_status FROM finding_history WHERE finding_id = ? ORDER BY id",
                         (finding,))
        self.assertEqual([(r["from_status"], r["to_status"]) for r in rows],
                         [("open", "acknowledged"), ("resolved", "open")])
        tag = self.client.get(f"/api/v1/events/{out['event']}").json()["benign"]
        self.assertEqual((tag["rule_version"], tag["mode_at_tag"], tag["effective_mode"]), (None, None, "active"))
        self.assert_chain_ok()


if __name__ == "__main__":
    unittest.main()

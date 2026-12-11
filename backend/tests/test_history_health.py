"""The published head, verify on demand, and the daily walk.

Authenticated health carries each history table's head, read from the
database on every request (id 0 and the genesis value while a table is
empty).  POST /history/verify walks both chains from genesis with the
offline command's own function, in a worker thread, one walk at a time,
and writes nothing.  The housekeeping loop logs the heads every pass and
runs a full verify once a day; its outcome, like a failed history write,
is shown in health's checks.
"""
import asyncio
import hashlib
import json
import re
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from app import database, history, housekeeping
from app import history_verify as hv
from app.config import settings
from tests.api_case import ADMIN_TOKEN, ApiCase, bearer

HEAD_LINE = re.compile(r"history-head chain=([0-9a-f]{32}) table=(\w+) id=(\d+) hash=([0-9a-f]{96})")


class _Case(ApiCase):
    def setUp(self):
        super().setUp()
        saved = dict(history._STATE)
        self.addCleanup(lambda: history._STATE.update(saved))
        history._STATE.update(last_verify=None, write_failures=0, chain_problem=None, startup_problem=None)
        settings.auth_mode, settings.admin_token = "bearer", ADMIN_TOKEN
        self.admin = bearer(ADMIN_TOKEN)

    def health(self, authenticated=True):
        response = self.client.get("/api/v1/health", headers=self.admin if authenticated else {})
        return response.json()

    def check(self):
        return next(c for c in self.health()["checks"] if c["name"] == "history")

    def change(self):
        finding = self.execute("INSERT INTO findings (title) VALUES ('f')")
        response = self.client.patch(f"/api/v1/findings/{finding}", json={"status": "resolved"},
                                     headers=self.admin)
        self.assertEqual(response.status_code, 200, response.text)
        return finding

    def verify(self, body=None, authenticated=True):
        return self.client.post("/api/v1/history/verify", json=body,
                                headers=self.admin if authenticated else {})

    def chain_id(self):
        return self.scalar("SELECT value FROM app_settings WHERE key = 'history_chain_id'")

    def edit_first_row(self):
        for suffix in hv.TRIGGER_SUFFIXES:
            self.execute(f"DROP TRIGGER finding_history_{suffix}")
        self.execute("UPDATE finding_history SET note = 'edited' WHERE id = 1")


class HealthHeadTest(_Case):
    def test_heads_are_read_from_the_database_and_start_at_genesis(self):
        chain = self.chain_id()
        heads = self.health()["history"]
        self.assertEqual(heads, {
            "chain_id": chain,
            "finding_history": {"head_id": 0, "head_hash": hv.genesis("finding_history", chain)},
            "benign_rule_versions": {"head_id": 0, "head_hash": hv.genesis("benign_rule_versions", chain)},
        })
        self.change()
        stored = self.rows("SELECT id, row_hash FROM finding_history")[0]
        self.assertEqual(self.health()["history"]["finding_history"],
                         {"head_id": stored["id"], "head_hash": stored["row_hash"]})

    def test_anonymous_health_stays_opaque(self):
        self.assertEqual(self.health(authenticated=False), {"status": "ok"})

    def test_heads_are_null_when_the_database_cannot_be_read(self):
        broken = Path(self.tmp.name) / "broken.db"
        broken.write_bytes(b"not a database" * 100)
        database.DB_PATH = str(broken)
        response = self.client.get("/api/v1/health", headers=self.admin)
        self.assertEqual(response.status_code, 503)
        self.assertIsNone(response.json()["history"])

    def test_the_check_reports_failed_writes_loudly(self):
        self.assertEqual(self.check(), {"name": "history", "status": "ok",
                                        "detail": "not verified since start; a full verify runs daily"})
        finding = self.execute("INSERT INTO findings (title) VALUES ('f')")
        original = history.finding_change_row

        def broken(*args):
            return {**original(*args), "note": 5}

        with mock.patch.object(history, "finding_change_row", broken), \
                self.assertLogs("app.history", "ERROR"), self.assertRaises(TypeError):
            self.client.patch(f"/api/v1/findings/{finding}", json={"status": "resolved"}, headers=self.admin)
        check = self.check()
        self.assertEqual(check["status"], "err")
        self.assertIn("1 history write(s) failed since start, so those changes were refused", check["detail"])


class VerifyEndpointTest(_Case):
    def test_a_clean_chain_verifies_with_its_recorded_head(self):
        self.change()
        head = self.health()["history"]["finding_history"]
        body = self.verify({"anchors": [{"table": "finding_history", "id": head["head_id"],
                                         "hash": head["head_hash"]}]}).json()
        self.assertEqual((body["result"], body["ok"], body["verified_from"]), ("ok", True, "genesis"))
        self.assertEqual([a["result"] for a in body["anchors"]], ["on_chain"])
        self.assertEqual(body["tables"]["finding_history"]["head"], head)
        self.assertEqual(body["claims"], hv.CLAIMS)
        self.assertEqual(self.verify().json()["result"], "ok")

    def test_a_broken_chain_names_the_row_and_writes_nothing(self):
        self.change()
        self.edit_first_row()
        path = Path(self.path)
        before = hashlib.sha384(path.read_bytes()).hexdigest()
        counts = [self.scalar(f"SELECT COUNT(*) FROM {t}") for t in hv.TABLES]
        body = self.verify().json()
        self.assertEqual(body["result"], "broken")
        self.assertEqual(body["tables"]["finding_history"]["breaks"], [{"id": 1, "reason": "row_hash_mismatch"}])
        self.assertEqual(hashlib.sha384(path.read_bytes()).hexdigest(), before)
        self.assertEqual([self.scalar(f"SELECT COUNT(*) FROM {t}") for t in hv.TABLES], counts)

    def test_anchors_are_validated_and_capped(self):
        good = {"table": "finding_history", "id": 0, "hash": "0" * 96}
        refused = {
            "too many": {"anchors": [good] * 101},
            "a bad hash": {"anchors": [{**good, "hash": "xyz"}]},
            "a bad table": {"anchors": [{**good, "table": "events"}]},
            "not a list": {"anchors": "finding_history:1:abc"},
            "not an object": [good],
        }
        for label, body in refused.items():
            with self.subTest(label):
                self.assertEqual(self.verify(body).status_code, 400)
        self.assertEqual(self.verify({"anchors": [good] * 100}).json()["result"], "anchor_not_on_chain")

    def test_only_signed_in_callers(self):
        self.assertEqual(self.verify(authenticated=False).status_code, 401)

    def test_one_walk_at_a_time_off_the_event_loop_shared_by_callers(self):
        calls, active, peak, threads = [], [0], [0], set()
        guard = threading.Lock()
        real = history.verify_live

        def slow(path, anchors):
            with guard:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            threads.add(threading.current_thread().name)
            time.sleep(0.05)
            calls.append(len(anchors))
            with guard:
                active[0] -= 1
            return real(path, anchors)

        anchor = hv.make_anchor("finding_history", 0, "0" * 96)

        async def run():
            same = [history.run_verify(self.path) for _ in range(3)]
            other = [history.run_verify(self.path, [anchor])]
            return await asyncio.gather(*same, *other)

        with mock.patch.object(history, "verify_live", slow):
            results = asyncio.run(run())
        self.assertEqual(sorted(calls), [0, 1])  # three identical callers shared one walk
        self.assertEqual(peak[0], 1)
        self.assertNotIn(threading.current_thread().name, threads)
        self.assertEqual([r["result"] for r in results], ["ok", "ok", "ok", "anchor_not_on_chain"])


class HousekeepingTest(_Case):
    def test_every_pass_publishes_the_heads_and_the_first_verifies(self):
        self.change()
        with self.assertLogs("app.history", "INFO") as logs:
            result = asyncio.run(housekeeping.run_pass(info_days=14, important_days=90))
        self.assertEqual(result["history"], {"heads_logged": True, "verify": "ok"})
        lines = {m.group(2): m.groups() for m in map(HEAD_LINE.search, logs.output) if m}
        self.assertEqual(set(lines), set(hv.TABLES))
        self.assertEqual(lines["finding_history"][2], "1")
        check = self.check()
        self.assertEqual(check["status"], "ok")
        self.assertIn("rows are consistent from genesis (1 rows", check["detail"])
        with self.assertLogs("app.history", "INFO") as logs:
            result = asyncio.run(housekeeping.run_pass(info_days=14, important_days=90))
        self.assertEqual(result["history"], {"heads_logged": True})  # verified less than a day ago
        self.assertEqual(len([line for line in logs.output if "history-head" in line]), 2)

    def test_a_break_found_by_the_daily_verify_is_loud(self):
        self.change()
        self.edit_first_row()
        with self.assertLogs("app.history", "ERROR") as logs:
            result = asyncio.run(housekeeping.run_pass(info_days=14, important_days=90))
        self.assertEqual(result["history"]["verify"], "broken")
        self.assertIn("does not verify at row 1 (row_hash_mismatch) of finding_history", "\n".join(logs.output))
        check = self.check()
        self.assertEqual(check["status"], "err")
        self.assertIn("the history does not verify at row 1 (row_hash_mismatch) of finding_history",
                      check["detail"])
        self.assertNotIn("tamper", json.dumps(self.health()).lower())


if __name__ == "__main__":
    unittest.main()

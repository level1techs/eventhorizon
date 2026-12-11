"""Finding history: every change to a finding leaves exactly one row.

Status and note changes (single and bulk), tombstones on every delete path
(single, bulk, purge, computer delete), retention releasing an anchor
event, and a thread summary replacing an analysis.  The old state is read
under the write lock, so the rows record the true sequence; a no-op writes
nothing; a failed history write fails the change.  Tombstones keep what a
finding was, never its description or analysis text.
"""
import asyncio
import json
import sqlite3
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from unittest import mock

import httpx

from app import history
from app import history_verify as hv
from app.config import settings
from app.housekeeping import purge_old
from app.main import app
from tests.api_case import ADMIN_TOKEN, ApiCase, basic, bearer, event
from tests.test_analysis_errors import ANALYSIS, LLM_SETTINGS, _ModelHandler, completion

SECRET_TEXT = ("secret description", "secret analysis")
TOMBSTONE_KEYS = {"title", "severity", "finding_type", "status", "event_id", "created_at",
                  "evidence_count", "evidence_ids"}


def days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


class _HistoryCase(ApiCase):
    def setUp(self):
        super().setUp()
        saved = dict(history._STATE)
        self.addCleanup(lambda: history._STATE.update(saved))
        history._STATE.update(write_failures=0, last_write_failure=None, last_write_failure_at=None)
        self.event_ids = self.ingest([event(message="a"), event(message="b"), event(message="c")])["ids"]

    def finding(self, title="f", status="open", **columns):
        values = {"event_id": self.event_ids[0], "finding_type": "security", "severity": "high",
                  "title": title, "status": status, "description": SECRET_TEXT[0],
                  "ai_analysis": json.dumps({"summary": SECRET_TEXT[1]}), **columns}
        names = ", ".join(values)
        return self.execute(f"INSERT INTO findings ({names}) VALUES ({', '.join('?' * len(values))})",
                            tuple(values.values()))

    def history(self, finding_id=None):
        if finding_id is None:
            return self.rows("SELECT * FROM finding_history ORDER BY id")
        return self.rows("SELECT * FROM finding_history WHERE finding_id = ? ORDER BY id", (finding_id,))

    def transitions(self, finding_id):
        return [(r["action"], r["from_status"], r["to_status"], r["note"]) for r in self.history(finding_id)]

    def patch(self, finding_id, status, note=None, headers=None):
        body = {"status": status} if note is None else {"status": status, "note": note}
        return self.client.patch(f"/api/v1/findings/{finding_id}", json=body, headers=headers or {})

    def bulk(self, ids, action, note=None):
        body = {"ids": ids, "action": action, **({"note": note} if note is not None else {})}
        response = self.client.post("/api/v1/findings/bulk", json=body)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def assert_chain_ok(self):
        conn = sqlite3.connect(self.path)
        try:
            report = hv.verify_connection(conn)
        finally:
            conn.close()
        self.assertEqual(report["result"], "ok", report["tables"])

    def assert_no_secret_text(self):
        text = json.dumps(self.history())
        for secret in SECRET_TEXT:
            self.assertNotIn(secret, text)


class StatusAndNoteTest(_HistoryCase):
    def test_each_transition_writes_one_row(self):
        f = self.finding()
        self.assertEqual(self.patch(f, "acknowledged", "first look").status_code, 200)
        self.assertEqual(self.patch(f, "resolved").status_code, 200)
        self.assertEqual(self.patch(f, "false_positive").status_code, 200)
        acknowledged_at = self.scalar("SELECT acknowledged_at FROM findings WHERE id = ?", (f,))
        body = self.patch(f, "open", "reopened: new logons").json()
        self.assertEqual((body["acknowledged_at"], body["acknowledged_note"]), (None, None))
        self.assertEqual(self.transitions(f), [
            ("status", "open", "acknowledged", "first look"),
            ("status", "acknowledged", "resolved", None),
            ("status", "resolved", "false_positive", None),
            ("status", "false_positive", "open", "reopened: new logons"),
        ])
        rows = self.history(f)
        self.assertEqual([r["detail_json"] for r in rows[:3]], [None, None, None])
        self.assertEqual(json.loads(rows[3]["detail_json"]),
                         {"previous_acknowledged_at": acknowledged_at, "previous_note": "first look"})
        self.assertEqual({(r["actor"], r["actor_address"]) for r in rows}, {("none", "testclient")})
        self.assert_chain_ok()

    def test_a_no_op_writes_nothing_and_changes_nothing(self):
        f = self.finding(status="acknowledged", acknowledged_note="kept", acknowledged_at="2026-12-01 10:00:00",
                         updated_at="2026-12-01 10:00:00")
        for note in (None, "kept"):
            with self.subTest(note=note):
                self.assertEqual(self.patch(f, "acknowledged", note).status_code, 200)
        self.assertEqual(self.history(f), [])
        self.assertEqual(self.scalar("SELECT updated_at FROM findings WHERE id = ?", (f,)), "2026-12-01 10:00:00")

    def test_a_same_status_note_change_writes_one_row(self):
        f = self.finding(status="acknowledged", acknowledged_note="first", acknowledged_at="2026-12-01 10:00:00")
        body = self.patch(f, "acknowledged", "second").json()
        self.assertEqual(body["acknowledged_note"], "second")
        self.assertEqual(self.transitions(f), [("note", "acknowledged", "acknowledged", "second")])
        self.assertEqual(json.loads(self.history(f)[0]["detail_json"]), {"previous_note": "first"})
        self.assertEqual(self.patch(f, "acknowledged", "second").status_code, 200)
        self.assertEqual(len(self.history(f)), 1)

    def test_unknown_findings_are_404_and_write_nothing(self):
        self.assertEqual(self.patch(999, "acknowledged", "x").status_code, 404)
        self.assertEqual(self.history(), [])

    def test_a_failed_history_write_fails_the_change(self):
        f = self.finding()
        original = history.finding_change_row

        def broken(finding, status, note, actor):
            row = original(finding, status, note, actor)
            return {**row, "finding_id": str(row["finding_id"])}

        with mock.patch.object(history, "finding_change_row", broken), \
                self.assertLogs("app.history", "ERROR"), self.assertRaises(TypeError):
            self.patch(f, "resolved")
        self.assertEqual(self.scalar("SELECT status FROM findings WHERE id = ?", (f,)), "open")
        self.assertEqual(self.history(), [])
        self.assertEqual(history._STATE["write_failures"], 1)


class NoteCapTest(_HistoryCase):
    def test_a_note_over_the_cap_is_refused(self):
        f = self.finding()
        response = self.patch(f, "acknowledged", "x" * 2001)
        self.assertEqual(response.status_code, 400)
        self.assertIn("2000", response.json()["detail"])
        response = self.client.post("/api/v1/findings/bulk",
                                    json={"ids": [f], "action": "resolve", "note": "y" * 2001})
        self.assertEqual(response.status_code, 400)
        self.assertEqual((self.scalar("SELECT status FROM findings WHERE id = ?", (f,)), self.history()),
                         ("open", []))
        self.assertEqual(self.patch(f, "acknowledged", "z" * 2000).status_code, 200)

    def test_a_note_with_a_lone_surrogate_is_refused(self):
        f = self.finding()
        body = '{"status": "acknowledged", "note": "bad ' + chr(92) + 'ud800 text"}'
        response = self.client.patch(f"/api/v1/findings/{f}", content=body,
                                     headers={"content-type": "application/json"})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(self.history(), [])


class BulkTest(_HistoryCase):
    def test_one_row_per_changed_finding(self):
        ids = [self.finding("a"), self.finding("b"), self.finding("c", status="resolved")]
        self.assertEqual(self.bulk(ids + [999], "resolve"), {"updated": 2})
        self.assertEqual([self.transitions(i) for i in ids],
                         [[("status", "open", "resolved", None)]] * 2 + [[]])
        self.assertEqual(self.bulk(ids, "resolve"), {"updated": 0})
        self.assertEqual(len(self.history()), 2)
        # The same status with a new note is a note change, for all three.
        self.assertEqual(self.bulk(ids, "resolve", "batch"), {"updated": 3})
        self.assertEqual([self.transitions(i)[-1] for i in ids],
                         [("note", "resolved", "resolved", "batch")] * 3)
        self.assertEqual(self.bulk(ids, "reopen", "again"), {"updated": 3})
        self.assertEqual([self.transitions(i)[-1] for i in ids], [("status", "resolved", "open", "again")] * 3)
        self.assertEqual(json.loads(self.history(ids[0])[-1]["detail_json"])["previous_note"], "batch")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM findings WHERE acknowledged_note IS NOT NULL"), 0)
        self.assert_chain_ok()

    def test_bulk_delete_leaves_one_tombstone_each(self):
        ids = [self.finding("a"), self.finding("b"), self.finding("c")]
        self.assertEqual(self.bulk(ids[:2] + [999], "delete"), {"deleted": 2})
        self.assertEqual([r["action"] for r in self.history()], ["deleted", "deleted"])
        self.assertEqual([r["finding_id"] for r in self.history()], ids[:2])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM findings"), 1)


class TombstoneTest(_HistoryCase):
    def test_a_deleted_finding_keeps_what_it_was_never_its_text(self):
        f = self.finding("Odd logon on PC1", status="acknowledged", evidence_ids=json.dumps(self.event_ids))
        self.assertEqual(self.client.delete(f"/api/v1/findings/{f}").status_code, 200)
        row = self.history(f)[0]
        self.assertEqual((row["action"], row["from_status"], row["to_status"]), ("deleted", "acknowledged", None))
        detail = json.loads(row["detail_json"])
        self.assertEqual(set(detail), TOMBSTONE_KEYS)
        self.assertEqual((detail["title"], detail["severity"], detail["finding_type"], detail["event_id"]),
                         ("Odd logon on PC1", "high", "security", self.event_ids[0]))
        self.assertEqual((detail["evidence_count"], detail["evidence_ids"]), (3, self.event_ids))
        self.assert_no_secret_text()
        self.assertEqual(self.client.delete(f"/api/v1/findings/{f}").status_code, 404)
        self.assertEqual(len(self.history()), 1)

    def test_at_most_fifty_evidence_ids_with_the_count(self):
        f = self.finding(evidence_ids=json.dumps(list(range(1, 121))))
        self.client.delete(f"/api/v1/findings/{f}")
        detail = json.loads(self.history(f)[0]["detail_json"])
        self.assertEqual((detail["evidence_count"], detail["evidence_ids"]), (120, list(range(1, 51))))

    def test_purge_writes_one_tombstone_per_finding_in_bounded_transactions(self):
        old = [self.finding(f"old {n}", status="resolved", created_at="2020-01-01 00:00:00") for n in range(5)]
        recent = self.finding("recent", status="resolved")
        with mock.patch.object(history, "CHUNK_ROWS", 2):
            response = self.client.post("/api/v1/findings/purge",
                                        json={"older_than_days": 30, "status": ["resolved"]})
        self.assertEqual(response.json()["deleted"], 5)
        rows = self.history()
        self.assertEqual([(r["finding_id"], r["action"]) for r in rows], [(i, "purged") for i in old])
        per_transaction = sorted({r["at"]: sum(1 for x in rows if x["at"] == r["at"]) for r in rows}.values())
        self.assertEqual(per_transaction, [1, 2, 2])
        self.assertEqual([r["id"] for r in self.rows("SELECT id FROM findings")], [recent])
        self.assert_no_secret_text()
        self.assert_chain_ok()

    def test_computer_delete_writes_tombstones_in_its_transaction(self):
        mine = self.finding("on PC1")
        other_host = self.ingest([event(host="PC2", message="x")])["ids"][0]
        theirs = self.finding("on PC2", event_id=other_host)
        computer = next(c["id"] for c in self.client.get("/api/v1/computers").json()["items"]
                        if c["hostname"] == "PC1")
        self.execute("CREATE TABLE case_notes (id INTEGER PRIMARY KEY, event_id INTEGER REFERENCES events(id))")
        self.execute("INSERT INTO case_notes (event_id) VALUES (?)", (self.event_ids[1],))
        self.assertEqual(self.client.delete(f"/api/v1/computers/{computer}").status_code, 409)
        self.assertEqual(self.history(), [])  # nothing deleted, nothing recorded
        self.execute("DELETE FROM case_notes")
        body = self.client.delete(f"/api/v1/computers/{computer}").json()
        self.assertEqual(body["deleted_findings"], 1)
        row = self.history()[0]
        self.assertEqual((row["finding_id"], row["action"]), (mine, "deleted_with_computer"))
        self.assertEqual(json.loads(row["detail_json"])["computer"], "PC1")
        self.assertEqual(self.history(theirs), [])
        self.assert_chain_ok()


class RetentionTest(_HistoryCase):
    def old_evidence(self):
        return self.insert_event(channel="Security", event_id=4625, evidence_class="evidence",
                                 created_at=days_ago(200))

    def test_releasing_an_anchor_writes_a_row(self):
        gone = self.old_evidence()
        f = self.finding(status="resolved", event_id=gone)
        asyncio.run(purge_old())
        self.assertIsNone(self.scalar("SELECT event_id FROM findings WHERE id = ?", (f,)))
        row = self.history(f)[0]
        self.assertEqual((row["action"], row["actor"], row["actor_address"], row["from_status"], row["to_status"]),
                         ("evidence_released", "system:retention", None, "resolved", "resolved"))
        self.assertEqual(json.loads(row["detail_json"]), {"event_id": gone})
        self.assert_chain_ok()

    def test_nothing_is_released_without_its_row(self):
        gone = self.old_evidence()
        f = self.finding(status="resolved", event_id=gone)
        original = history.evidence_released_row

        def bad_row(finding):
            return {**original(finding), "detail_json": 5}

        with mock.patch.object(history, "evidence_released_row", bad_row), \
                self.assertLogs("app.history", "ERROR"), self.assertRaises(TypeError):
            asyncio.run(purge_old())
        self.assertEqual(self.scalar("SELECT event_id FROM findings WHERE id = ?", (f,)), gone)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events WHERE id = ?", (gone,)), 1)
        self.assertEqual(history._STATE["write_failures"], 1)


def start_model_server(case):
    """A local model server speaking the chat completions shape, for ``case``.

    Answers are queued on ``server.answers``; settings are restored and the
    server stopped at the case's cleanup.
    """
    saved = {name: getattr(settings, name) for name in LLM_SETTINGS}
    case.addCleanup(lambda: [setattr(settings, k, v) for k, v in saved.items()])
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ModelHandler)
    server.daemon_threads = True
    server.answers, server.requests, server.release = [], [], threading.Event()
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    case.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join(5)))
    proxy_free = mock.patch.dict("os.environ", {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
    proxy_free.start()
    case.addCleanup(proxy_free.stop)
    settings.llm_enabled, settings.llm_api_key, settings.llm_model = True, "", "test-model"
    settings.llm_endpoint = f"http://127.0.0.1:{server.server_address[1]}/v1"
    settings.llm_timeout, settings.llm_max_tokens = 5.0, 1000
    return server


class AnalysisReplacedTest(_HistoryCase):
    def setUp(self):
        super().setUp()
        self.server = start_model_server(self)

    def test_the_model_is_recorded_not_the_text(self):
        f = self.finding(model_used="old-model")
        for _ in range(2):
            self.server.answers.append((200, completion(ANALYSIS)))
            response = self.client.post("/api/v1/analyze", json={"mode": "thread_summary", "finding_id": f})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["updated_finding_id"], f)
        rows = self.history(f)
        self.assertEqual([(r["action"], r["from_status"], r["to_status"]) for r in rows],
                         [("analysis_replaced", "open", "open")])  # the second run changed nothing
        self.assertEqual(json.loads(rows[0]["detail_json"]), {"model": "test-model", "previous_model": "old-model"})
        self.assertNotIn("Odd logon", json.dumps(self.history()))
        self.assert_no_secret_text()


class SequenceAndActorTest(_HistoryCase):
    def test_interleaved_changes_record_the_true_sequence(self):
        f = self.finding()
        real_append = history.Transaction.append

        async def slow_append(tx, table, rows):
            await asyncio.sleep(0.2)  # hold the write lock a while
            await real_append(tx, table, rows)

        async def run():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                first = asyncio.create_task(client.patch(f"/api/v1/findings/{f}", json={"status": "acknowledged"}))
                await asyncio.sleep(0.05)
                second = asyncio.create_task(client.patch(f"/api/v1/findings/{f}", json={"status": "resolved"}))
                return await first, await second

        with mock.patch.object(history.Transaction, "append", slow_append):
            first, second = asyncio.run(run())
        self.assertEqual((first.status_code, second.status_code), (200, 200))
        self.assertEqual(self.transitions(f), [("status", "open", "acknowledged", None),
                                               ("status", "acknowledged", "resolved", None)])
        self.assert_chain_ok()

    def test_the_actor_never_holds_header_text(self):
        f = self.finding()
        self.patch(f, "acknowledged", headers=basic("Mallory", "hunter2"))
        settings.auth_mode, settings.admin_token = "bearer", ADMIN_TOKEN
        self.patch(f, "resolved", headers=bearer(ADMIN_TOKEN))
        self.assertEqual(self.patch(f, "open", headers=bearer("Mallory")).status_code, 401)
        self.assertEqual([(r["actor"], r["actor_address"]) for r in self.history(f)],
                         [("none", "testclient"), ("bearer", "testclient")])
        text = json.dumps(self.history())
        for secret in ("Mallory", "hunter2", ADMIN_TOKEN):
            self.assertNotIn(secret, text)


class HistoryApiTest(_HistoryCase):
    def test_a_findings_history_outlives_it(self):
        f = self.finding()
        self.patch(f, "acknowledged", "looked")
        body = self.client.get(f"/api/v1/findings/{f}/history").json()
        self.assertEqual((body["finding_id"], body["total"]), (f, 1))
        item = body["items"][0]
        self.assertEqual((item["action"], item["note"], item["actor"], item["detail"]), ("status", "looked", "none", None))
        self.assertTrue(hv.valid_hash(item["row_hash"]))
        self.client.delete(f"/api/v1/findings/{f}")
        self.assertEqual(self.client.get(f"/api/v1/findings/{f}").status_code, 404)
        body = self.client.get(f"/api/v1/findings/{f}/history").json()
        self.assertEqual([i["action"] for i in body["items"]], ["status", "deleted"])
        self.assertEqual(body["items"][1]["detail"]["title"], "f")
        self.assertEqual(self.client.get("/api/v1/findings/999/history").status_code, 404)
        empty = self.finding()
        self.assertEqual(self.client.get(f"/api/v1/findings/{empty}/history").json()["items"], [])

    def test_deleted_lists_every_tombstone_newest_first(self):
        a, b = self.finding("a"), self.finding("b", status="resolved", created_at="2020-01-01 00:00:00")
        self.patch(a, "acknowledged")
        self.client.delete(f"/api/v1/findings/{a}")
        self.client.post("/api/v1/findings/purge", json={"older_than_days": 30, "status": ["resolved"]})
        c = self.finding("c")
        computer = next(x["id"] for x in self.client.get("/api/v1/computers").json()["items"])
        self.client.delete(f"/api/v1/computers/{computer}")
        items = self.client.get("/api/v1/findings/history", params={"action": "deleted"}).json()["items"]
        self.assertEqual([(i["finding_id"], i["action"]) for i in items],
                         [(c, "deleted_with_computer"), (b, "purged"), (a, "deleted")])
        statuses = self.client.get("/api/v1/findings/history", params={"action": "status"}).json()
        self.assertEqual([i["finding_id"] for i in statuses["items"]], [a])
        everything = self.client.get("/api/v1/findings/history", params={"limit": 2}).json()
        self.assertEqual((everything["total"], everything["limit"]), (2, 2))
        self.assertEqual(self.client.get("/api/v1/findings/history", params={"action": "bogus"}).status_code, 400)
        self.assertEqual(self.client.get("/api/v1/findings/history", params={"limit": 0}).status_code, 422)


if __name__ == "__main__":
    unittest.main()

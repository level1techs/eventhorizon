"""Benign rule versions and the tag stamp.

Every change to a rule appends a full snapshot with the kind of change;
the version number rises only on creation, a new match, and a reconciled
difference.  Rules that existed before the upgrade get a baseline after the
glob migration, and a change made by an older build (or directly in the
database) is reconciled at startup and before the next version.  Every tag
records the rule's version and its mode at tag time: the seven writers are
the two ingest routes, the two anchor tags at rule creation, and the three
writers of findings, which copy the stamp from their event.
"""
import asyncio
import json
import sqlite3
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from app import benign, database
from app import history_verify as hv
from app.database import init_db
from tests.api_case import ApiCase, event, ndjson, winlogbeat_doc
from tests.test_analysis_errors import completion
from tests.test_finding_history import start_model_server

RULES = "/api/v1/benign-rules"
SNAPSHOT = ("name", "note", "match_json", "scope", "computer", "mode", "shadow_until", "expires_at", "enabled")
LEGACY_RULES_SQL = (
    "CREATE TABLE benign_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,"
    " note TEXT, match_json TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'computer',"
    " computer TEXT, mode TEXT NOT NULL DEFAULT 'shadow', shadow_until TEXT, expires_at TEXT,"
    " enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT, created_by TEXT,"
    " match_count INTEGER NOT NULL DEFAULT 0, last_matched_at TEXT);"
)


class _RuleCase(ApiCase):
    def create(self, expected=201, **over):
        body = {"name": "Updater", "note": "reviewed", "scope": "computer", "computer": "PC1",
                "match": {"channel": "Security", "event_id": 4624}, **over}
        response = self.client.post(RULES, json=body)
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def patch(self, rule_id, **body):
        response = self.client.patch(f"{RULES}/{rule_id}", json=body)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def versions(self, rule_id):
        return self.rows("SELECT * FROM benign_rule_versions WHERE rule_id = ? ORDER BY id", (rule_id,))

    def changes(self, rule_id):
        return [(r["version"], r["change"], r["actor"]) for r in self.versions(rule_id)]

    def rule(self, rule_id):
        return self.rows("SELECT * FROM benign_rules WHERE id = ?", (rule_id,))[0]

    def stamp(self, table, row_id):
        row = self.rows(f"SELECT benign_rule_id, benign_rule_version, benign_mode FROM {table} WHERE id = ?",
                        (row_id,))[0]
        return row["benign_rule_id"], row["benign_rule_version"], row["benign_mode"]

    def assert_chain_ok(self):
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(hv.verify_connection(conn)["result"], "ok")
        finally:
            conn.close()


class VersionTest(_RuleCase):
    def test_creation_writes_version_one_with_a_full_snapshot(self):
        rule = self.create()
        stored = self.rule(rule["id"])
        self.assertEqual((stored["created_by"], stored["version"], rule["created_by"]), ("none", 1, "none"))
        (version,) = self.versions(rule["id"])
        self.assertEqual((version["version"], version["change"], version["actor"], version["actor_address"]),
                         (1, "created", "none", "testclient"))
        self.assertEqual({k: version[k] for k in SNAPSHOT}, {k: stored[k] for k in SNAPSHOT})

    def test_only_a_new_match_raises_the_version(self):
        rule_id = self.create()["id"]
        steps = [
            ({"enabled": False}, (1, "disabled")),
            ({"enabled": True}, (1, "enabled")),
            ({"note": "still reviewed"}, (1, "note")),
            ({"mode": "tag"}, (1, "promoted")),
            ({"mode": "shadow", "shadow_days": 7}, (1, "shadowed")),
            ({"expires_in_days": 90}, (1, "expiry")),
            ({"match": {"channel": "Security", "event_id": 4625}}, (2, "match")),
            ({"match": {"channel": "Security", "event_id": 4625}}, None),
            ({"enabled": True}, None),
            ({}, None),
            ({"match": {"channel": "Security", "event_id": 4688}, "enabled": False, "note": "n2"},
             (3, "match,disabled,note")),
        ]
        expected = [(1, "created")]
        for body, change in steps:
            with self.subTest(body=body):
                self.patch(rule_id, **body)
                if change:
                    expected.append(change)
                self.assertEqual([(v, c) for v, c, _ in self.changes(rule_id)], expected)
        self.assertEqual(self.rule(rule_id)["version"], 3)
        last = self.versions(rule_id)[-1]
        self.assertEqual((json.loads(last["match_json"])["event_id"], last["enabled"], last["note"]),
                         (4688, 0, "n2"))
        self.assert_chain_ok()

    def test_deleting_keeps_the_last_version_and_the_versions_answer(self):
        rule_id = self.create()["id"]
        self.patch(rule_id, match={"channel": "Security", "event_id": 4625})
        self.assertEqual(self.client.delete(f"{RULES}/{rule_id}").status_code, 200)
        self.assertEqual(self.changes(rule_id)[-1], (2, "deleted", "none"))
        body = self.client.get(f"{RULES}/{rule_id}/versions").json()
        self.assertEqual([(i["version"], i["change"]) for i in body["items"]],
                         [(1, "created"), (2, "match"), (2, "deleted")])
        self.assertEqual(body["items"][-1]["match"], {"channel": "Security", "event_id": 4625})
        self.assertTrue(hv.valid_hash(body["items"][-1]["row_hash"]))
        self.assertEqual(self.client.get(f"{RULES}/999/versions").status_code, 404)
        live = self.create()["id"]
        self.assertEqual(self.client.get(f"{RULES}/{live}/versions").json()["total"], 1)


class MigrationAndReconcileTest(_RuleCase):
    def test_existing_rules_get_a_baseline_after_the_glob_migration(self):
        legacy = str(Path(self.tmp.name) / "legacy.db")
        conn = sqlite3.connect(legacy)
        conn.executescript(LEGACY_RULES_SQL)
        conn.execute("INSERT INTO benign_rules (name, note, match_json, scope) VALUES ('old', 'n', ?, 'all')",
                     (json.dumps({"image_path": "C:" + chr(92) + "Tools" + chr(92) + "*" + chr(92) + "t.exe"}),))
        conn.commit()
        conn.close()
        database.DB_PATH = legacy
        with self.assertLogs("app.database", "WARNING"):
            asyncio.run(init_db())
        conn = sqlite3.connect(legacy)
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute("SELECT * FROM benign_rule_versions")]
        stored = dict(conn.execute("SELECT * FROM benign_rules").fetchone())
        conn.close()
        self.assertEqual([(r["rule_id"], r["version"], r["change"], r["actor"], r["actor_address"]) for r in rows],
                         [(1, 1, "baseline", "system:migration", None)])
        self.assertIn("**", json.loads(rows[0]["match_json"])["image_path"])
        self.assertEqual(rows[0]["match_json"], stored["match_json"])

    def test_two_starts_in_a_row_append_nothing(self):
        rule_id = self.create()["id"]
        self.patch(rule_id, enabled=False)
        self.execute("UPDATE benign_rules SET note = 'edited directly' WHERE id = ?", (rule_id,))
        asyncio.run(init_db())  # reconciles once
        before = {t: self.scalar(f"SELECT COUNT(*) FROM {t}") for t in hv.TABLES}
        asyncio.run(init_db())
        asyncio.run(init_db())
        self.assertEqual({t: self.scalar(f"SELECT COUNT(*) FROM {t}") for t in hv.TABLES}, before)

    def test_a_rule_changed_by_an_older_build_is_reconciled_at_startup(self):
        rule_id = self.create()["id"]
        # The older build's PATCH: a new match, no version, no history row.
        self.execute("UPDATE benign_rules SET match_json = ? WHERE id = ?",
                     (json.dumps({"channel": "Security", "event_id": 4688}), rule_id))
        asyncio.run(init_db())
        self.assertEqual(self.changes(rule_id), [(1, "created", "none"), (2, "reconciled", "unknown")])
        self.assertEqual(self.rule(rule_id)["version"], 2)
        self.assertEqual(json.loads(self.versions(rule_id)[-1]["match_json"])["event_id"], 4688)
        asyncio.run(init_db())
        self.assertEqual(len(self.versions(rule_id)), 2)

    def test_the_reconcile_runs_before_a_new_version(self):
        rule_id = self.create()["id"]
        self.execute("UPDATE benign_rules SET note = 'edited directly' WHERE id = ?", (rule_id,))
        self.patch(rule_id, enabled=False)
        self.assertEqual(self.changes(rule_id),
                         [(1, "created", "none"), (2, "reconciled", "unknown"), (2, "disabled", "none")])
        self.assert_chain_ok()

    def test_rules_an_older_build_created_or_deleted(self):
        doomed = self.create()["id"]
        self.execute("INSERT INTO benign_rules (name, note, match_json, scope) VALUES ('new', 'n', ?, 'all')",
                     (json.dumps({"channel": "System", "event_id": 7036}),))
        newcomer = self.scalar("SELECT MAX(id) FROM benign_rules")
        self.execute("DELETE FROM benign_rules WHERE id = ?", (doomed,))
        asyncio.run(init_db())
        self.assertEqual(self.changes(newcomer), [(1, "baseline", "system:migration")])
        self.assertEqual(self.changes(doomed), [(1, "created", "none"), (1, "deleted", "unknown")])
        self.assertEqual(self.versions(doomed)[-1]["name"], "Updater")


class StampTest(_RuleCase):
    def test_ingest_stamps_the_version_and_the_mode_at_tag_time(self):
        rule = self.create()  # in shadow for 7 days
        first = self.ingest([event(host="PC1")])["ids"][0]
        later = benign.utcnow() + timedelta(days=8)
        with mock.patch.object(benign, "utcnow", return_value=later):
            second = self.ingest([event(host="PC1")])["ids"][0]
            response = self.bulk(ndjson([winlogbeat_doc("bulk", host="PC1")]))
        self.assertEqual(response.status_code, 200, response.text)
        bulk = self.scalar("SELECT MAX(id) FROM events")
        self.assertEqual(self.stamp("events", first), (rule["id"], 1, "shadow"))
        self.assertEqual(self.stamp("events", second), (rule["id"], 1, "active"))
        self.assertEqual(self.stamp("events", bulk), (rule["id"], 1, "active"))
        for event_id, mode in ((first, "shadow"), (second, "active")):
            created = self.client.post("/api/v1/findings", json={"event_id": event_id, "title": "copy"})
            self.assertEqual(self.stamp("findings", created.json()["id"]), (rule["id"], 1, mode))
        ioc = self.client.post("/api/v1/findings", json={"event_id": first, "title": "i", "finding_type": "ioc"})
        self.assertEqual(self.stamp("findings", ioc.json()["id"]), (None, None, None))

    def test_a_new_match_stamps_the_new_version(self):
        rule_id = self.create(shadow_days=0)["id"]
        self.patch(rule_id, match={"channel": "Security", "event_id": 4625})
        tagged = self.ingest([event(host="PC1", event_id=4625)])["ids"][0]
        self.assertEqual(self.stamp("events", tagged), (rule_id, 2, "active"))

    def test_rule_creation_stamps_its_anchors_and_records_the_findings(self):
        anchor = self.ingest([event(host="PC1", event_id=1)])["ids"][0]
        plain = self.execute("INSERT INTO findings (event_id, title, finding_type, status) "
                             "VALUES (?, 'p', 'security', 'acknowledged')", (anchor,))
        ioc = self.execute("INSERT INTO findings (event_id, title, finding_type) VALUES (?, 'i', 'ioc')", (anchor,))
        rule = self.create(tag_event_id=anchor)
        self.assertEqual(rule["tagged"], {"event_ids": [anchor], "findings": 1})
        self.assertEqual(self.stamp("events", anchor), (rule["id"], 1, "shadow"))
        self.assertEqual(self.stamp("findings", plain), (rule["id"], 1, "shadow"))
        self.assertEqual(self.stamp("findings", ioc), (None, None, None))
        rows = self.rows("SELECT * FROM finding_history ORDER BY id")
        self.assertEqual([(r["finding_id"], r["action"], r["from_status"], r["to_status"]) for r in rows],
                         [(plain, "benign_tagged", "acknowledged", "acknowledged")])
        self.assertEqual(json.loads(rows[0]["detail_json"]),
                         {"rule_id": rule["id"], "rule_version": 1, "benign_mode": "shadow"})

        other = self.ingest([event(host="PC1", event_id=2)])["ids"][0]
        target = self.execute("INSERT INTO findings (event_id, title) VALUES (?, 't')", (other,))
        second = self.create(name="Second", tag_finding_id=target, shadow_days=0,
                             match={"channel": "Security", "event_id": 2})
        self.assertEqual(self.stamp("findings", target), (second["id"], 1, "active"))
        self.assertEqual(self.stamp("events", other), (second["id"], 1, "active"))
        self.assertEqual(len(self.rows("SELECT * FROM finding_history")), 2)
        self.assert_chain_ok()

    def test_llm_findings_copy_the_stamp(self):
        server = start_model_server(self)
        rule = self.create()
        tagged = self.ingest([event(host="PC1")])["ids"][0]
        server.answers.append((200, completion(json.dumps({"summary": "s", "findings": [
            {"title": "t", "severity": "low", "type": "security", "event_id": tagged}]}))))
        response = self.client.post("/api/v1/analyze", json={"event_id": tagged})
        self.assertEqual(response.status_code, 200, response.text)
        created = response.json()["findings_created"][0]
        self.assertEqual(self.stamp("findings", created), (rule["id"], 1, "shadow"))


class TagDisplayTest(_RuleCase):
    def test_tags_show_the_version_and_mode_at_tag_time(self):
        rule_id = self.create()["id"]
        tagged = self.ingest([event(host="PC1")])["ids"][0]
        finding = self.client.post("/api/v1/findings", json={"event_id": tagged, "title": "f"}).json()["id"]
        self.patch(rule_id, mode="tag")  # promoted: same version, now active
        tags = [
            self.client.get("/api/v1/events").json()["items"][0]["benign"],
            self.client.get(f"/api/v1/events/{tagged}").json()["benign"],
            self.client.get(f"/api/v1/events/{tagged}/context").json()["event"]["benign"],
            self.client.get(f"/api/v1/findings/{finding}").json()["benign"],
            self.client.get("/api/v1/findings").json()["items"][0]["benign"],
        ]
        for tag in tags:
            self.assertEqual((tag["rule_version"], tag["mode_at_tag"], tag["effective_mode"]),
                             (1, "shadow", "active"))

    def test_a_revoked_tag_keeps_its_name_and_match(self):
        rule_id = self.create()["id"]
        tagged = self.ingest([event(host="PC1")])["ids"][0]
        self.client.delete(f"{RULES}/{rule_id}")
        tag = self.client.get(f"/api/v1/events/{tagged}").json()["benign"]
        self.assertEqual(
            {k: tag[k] for k in ("rule_id", "name", "match", "effective_mode", "rule_version", "mode_at_tag")},
            {"rule_id": rule_id, "name": "Updater", "match": {"channel": "Security", "event_id": 4624},
             "effective_mode": "revoked", "rule_version": 1, "mode_at_tag": "shadow"})

    def test_a_tag_without_a_stamp_keeps_todays_display(self):
        rule_id = self.create()["id"]
        event_id = self.insert_event("PC1", benign_rule_id=rule_id)  # an older build's tag
        tag = self.client.get(f"/api/v1/events/{event_id}").json()["benign"]
        self.assertEqual((tag["rule_version"], tag["mode_at_tag"], tag["effective_mode"]), (None, None, "shadow"))
        self.execute("DELETE FROM benign_rules WHERE id = ?", (rule_id,))  # gone without a version
        self.execute("INSERT INTO events (source_computer, benign_rule_id) VALUES ('PC1', 999)")
        tag = self.client.get("/api/v1/events").json()["items"][0]["benign"]
        self.assertEqual((tag["name"], tag["match"], tag["effective_mode"]), (None, None, "revoked"))


if __name__ == "__main__":
    unittest.main()

"""The benign-rule API beyond the flows test_benign.py covers.

A rule's ``needs_review`` and ``review_reasons`` say why it deserves a second
look: a directory that is only wildcards, or a location ordinary users can
write to.  Create is all-or-nothing (a missing anchor creates nothing);
PATCH changes the note, mode, shadow period and match with the same rules as
create; preview and suggest validate their input.
"""
import unittest
from datetime import datetime, timedelta, timezone

from tests.api_case import ApiCase

RULES = "/api/v1/benign-rules"
BS = chr(92)
USER_WRITABLE = "image_path is in a location ordinary users can write to"


def win(*parts):
    return BS.join(parts)


def rule_payload(**overrides):
    payload = {"name": "baseline", "note": "reviewed by the admin", "scope": "all",
               "match": {"channel": "Security", "event_id": 4624}}
    payload.update(overrides)
    return payload


class _RuleCase(ApiCase):
    def create(self, expected=201, **overrides):
        response = self.client.post(RULES, json=rule_payload(**overrides))
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def patch(self, rule_id, payload, expected=200):
        response = self.client.patch(f"{RULES}/{rule_id}", json=payload)
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def days_until(self, iso):
        moment = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return (moment - datetime.now(timezone.utc)) / timedelta(days=1)


class NeedsReviewTest(_RuleCase):
    def test_user_writable_locations_are_accepted_but_flagged(self):
        cases = {
            win("C:", "Users", "*", "AppData", "Local", "Temp", "tool.exe"): [USER_WRITABLE],
            win("C:", "ProgramData", "Vendor", "agent.exe"): [USER_WRITABLE],
            "/tmp/build/payload": [USER_WRITABLE],
            "/home/*/bin/tool": [USER_WRITABLE],
            win("C:", "Program Files", "Vendor", "app.exe"): [],
            "/usr/lib/vendor/agent": [],
        }
        for path, reasons in cases.items():
            with self.subTest(path=path):
                rule = self.create(match={"image_path": path})
                self.assertEqual((rule["needs_review"], rule["review_reasons"]), (bool(reasons), reasons))
        listed = {item["match"]["image_path"]: item["review_reasons"]
                  for item in self.client.get(RULES).json()["items"]}
        self.assertEqual(listed, cases)

    def test_replacing_the_match_recomputes_the_flag(self):
        rule = self.create(match={"image_path": "/tmp/x/tool"})
        self.assertTrue(rule["needs_review"])
        updated = self.patch(rule["id"], {"match": {"image_path": "/opt/vendor/bin/tool"}})
        self.assertEqual((updated["needs_review"], updated["review_reasons"]), (False, []))


class CreateTest(_RuleCase):
    def test_name_and_note_are_required(self):
        self.assertEqual(self.create(400, name="  ")["detail"], "name is required")
        self.assertIn("note is required", self.create(400, note="")["detail"])

    def test_a_missing_anchor_is_404_and_creates_nothing(self):
        self.assertEqual(self.create(404, tag_event_id=999)["detail"], "Anchor event not found")
        self.assertEqual(self.create(404, tag_finding_id=999)["detail"], "Anchor finding not found")
        self.assertEqual(self.client.get(RULES).json()["total"], 0)

    def test_scope_and_lifetimes_are_validated(self):
        self.assertIn("computer is required", self.create(400, scope="computer")["detail"])
        self.assertIn("scope must be", self.create(400, scope="everywhere")["detail"])
        self.assertIn("expires_in_days", self.create(400, expires_in_days=45)["detail"])
        self.assertIn("shadow_days", self.create(400, shadow_days=3)["detail"])
        self.assertEqual(self.client.get(RULES).json()["total"], 0)


class PatchTest(_RuleCase):
    def setUp(self):
        super().setUp()
        self.rule = self.create()  # shadow for 7 days, expires in 30

    def test_unknown_rules_are_404(self):
        self.patch(999, {"enabled": False}, expected=404)
        self.assertEqual(self.client.delete(f"{RULES}/999").status_code, 404)

    def test_the_note_is_trimmed_and_cannot_be_blanked(self):
        self.assertEqual(self.patch(self.rule["id"], {"note": "  new reason  "})["note"], "new reason")
        self.assertEqual(self.patch(self.rule["id"], {"note": "   "}, expected=400)["detail"], "note cannot be empty")

    def test_mode_changes(self):
        rule_id = self.rule["id"]
        self.assertIn("mode must be", self.patch(rule_id, {"mode": "loud"}, expected=400)["detail"])
        tagged = self.patch(rule_id, {"mode": "tag"})
        self.assertEqual((tagged["mode"], tagged["shadow_until"], tagged["effective_mode"]), ("tag", None, "active"))
        shadowed = self.patch(rule_id, {"mode": "shadow", "shadow_days": 14})
        self.assertEqual((shadowed["mode"], shadowed["effective_mode"]), ("shadow", "shadow"))
        self.assertAlmostEqual(self.days_until(shadowed["shadow_until"]), 14, delta=0.01)
        self.assertEqual(self.patch(rule_id, {"mode": "shadow", "shadow_days": 0})["mode"], "tag")
        self.patch(rule_id, {"mode": "shadow", "shadow_days": 5}, expected=400)

    def test_shadow_days_alone_move_only_a_shadow_rule(self):
        rule_id = self.rule["id"]
        extended = self.patch(rule_id, {"shadow_days": 14})
        self.assertEqual(extended["mode"], "shadow")
        self.assertAlmostEqual(self.days_until(extended["shadow_until"]), 14, delta=0.01)
        promoted = self.patch(rule_id, {"shadow_days": 0})
        self.assertEqual((promoted["mode"], promoted["shadow_until"]), ("tag", None))
        # A tagging rule is not put back into shadow by shadow_days alone.
        self.assertEqual(self.patch(rule_id, {"shadow_days": 7})["mode"], "tag")

    def test_an_empty_patch_changes_nothing(self):
        before = self.client.get(RULES).json()["items"][0]
        for payload in ({}, {"enabled": None}, {"mode": None}):
            with self.subTest(payload=payload):
                after = self.patch(self.rule["id"], payload)
                self.assertEqual({k: after[k] for k in before}, before)

    def test_bad_values_are_400_and_change_nothing(self):
        rule_id = self.rule["id"]
        for payload in ({"expires_in_days": 45}, {"shadow_days": -1}, {"match": {"image_path": "bash"}}):
            with self.subTest(payload=payload):
                self.patch(rule_id, payload, expected=400)
        stored = self.client.get(RULES).json()["items"][0]
        self.assertEqual((stored["match"], stored["mode"]), (self.rule["match"], "shadow"))


class PreviewAndSuggestTest(_RuleCase):
    def test_preview_validates_the_lookback(self):
        base = {"match": {"channel": "Security", "event_id": 4624}, "scope": "all"}
        for lookback in (0, 91):
            with self.subTest(lookback=lookback):
                response = self.client.post(f"{RULES}/preview", json={**base, "lookback_days": lookback})
                self.assertEqual(response.status_code, 400)
                self.assertIn("between 1 and 90", response.json()["detail"])
        self.assertEqual(self.client.post(f"{RULES}/preview", json={**base, "lookback_days": 90}).status_code, 200)

    def test_preview_counts_only_the_scope_and_the_window(self):
        for host, days in (("PC1", 1), ("PC1", 2), ("PC1", 20), ("PC2", 1)):
            created = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
            self.insert_event(host, created_at=created, timestamp="2026-12-10 10:00:00")
        response = self.client.post(f"{RULES}/preview", json={
            "match": {"channel": "security", "event_id": 4624}, "scope": "computer", "computer": "pc1",
            "lookback_days": 7})
        body = response.json()
        self.assertEqual((body["matched"], body["scanned"], body["truncated"]), (2, 2, False))
        self.assertEqual({sample["source_computer"] for sample in body["samples"]}, {"PC1"})
        self.assertEqual(body["samples"][0]["timestamp"], "2026-12-10T10:00:00Z")

    def test_suggest_names_the_rule_that_tagged_the_event(self):
        self.assertEqual(self.client.get(f"{RULES}/suggest", params={"event_id": 999}).status_code, 404)
        event_id = self.insert_event("PC1")
        rule = self.create(name="logon baseline", tag_event_id=event_id)
        body = self.client.get(f"{RULES}/suggest", params={"event_id": event_id}).json()
        self.assertEqual((body["computer"], body["benign_rule_id"], body["benign_rule_name"]),
                         ("PC1", rule["id"], "logon baseline"))
        self.client.delete(f"{RULES}/{rule['id']}")
        body = self.client.get(f"{RULES}/suggest", params={"event_id": event_id}).json()
        # The historical tag stays; the revoked rule has no name any more.
        self.assertEqual((body["benign_rule_id"], body["benign_rule_name"]), (rule["id"], None))


if __name__ == "__main__":
    unittest.main()

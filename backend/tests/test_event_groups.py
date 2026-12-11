"""GET /events/groups: identical events once, with a count; display only.

Groups are computed at query time inside a mandatory event-time window (24 h
by default, 7 days at most, returned with the response), on
(group_key, benign_rule_id), newest member first.  Rows without a key (not
computed yet, or never grouped) come back as single rows and are never part
of a group.  There is no total: has_more, and an upper id bound that keeps
later pages stable.  Each group on the page says how many of its members a
finding or an IOC match references.  The members of a group are the event
list with the group's key, rule, window, filters and id bound, and they add
up to the group's count.
"""
import json
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

from app import grouping
from tests.api_case import ApiCase, event

UTC = timezone.utc


def ago(**delta):
    return (datetime.now(UTC) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ev(message="m", hours=1.0, **extra):
    return event(message=message, timestamp=ago(hours=hours), **extra)


class GroupsCase(ApiCase):
    def groups(self, expected_status=200, **params):
        response = self.client.get("/api/v1/events/groups", params=params)
        self.assertEqual(response.status_code, expected_status, response.text)
        return response.json()

    def members(self, group, body, **filters):
        params = {"group_key": group["group_key"],
                  "benign_rule_id": group["benign_rule_id"] or 0,
                  "from": body["window"]["from"], "max_id": body["max_id"], "limit": 500}
        if body["window"]["to"]:
            params["to"] = body["window"]["to"]
        params.update(filters)
        response = self.client.get("/api/v1/events", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def tag(self, ids, rule_name="baseline"):
        rule_id = self.execute(
            "INSERT INTO benign_rules (name, match_json, scope, mode) VALUES (?, ?, 'all', 'tag')",
            (rule_name, json.dumps({"channel": "Security", "event_id": 4624})),
        )
        marks = ",".join("?" * len(ids))
        self.execute(f"UPDATE events SET benign_rule_id = ? WHERE id IN ({marks})", (rule_id, *ids))
        return rule_id


class GroupingTest(GroupsCase):
    def test_identical_events_are_one_line_with_count_and_first_and_last_seen(self):
        ids = self.ingest([ev("logon", hours=3), ev("logon", hours=2), ev("other", hours=1.5),
                           ev("logon", hours=1)])["ids"]
        body = self.groups()
        self.assertEqual([g["count"] for g in body["groups"]], [3, 1])
        logon, other = body["groups"]
        self.assertTrue(logon["grouped"])
        self.assertEqual(logon["newest_id"], ids[3])
        self.assertEqual(logon["event"]["id"], ids[3])
        self.assertEqual(logon["event"]["message"], "logon")
        rows = {r["id"]: r for r in self.rows("SELECT id, ts_utc FROM events")}
        self.assertEqual(logon["first_seen"], rows[ids[0]]["ts_utc"])
        self.assertEqual(logon["last_seen"], rows[ids[3]]["ts_utc"])
        self.assertEqual(other["newest_id"], ids[2])
        self.assertFalse(body["has_more"])
        self.assertEqual(body["max_id"], ids[3])
        self.assertIsNone(body["search"])

    def test_unkeyed_rows_are_never_inside_a_group(self):
        keyed = self.ingest([ev("same"), ev("same")])["ids"]
        ts = self.rows("SELECT ts_utc FROM events WHERE id = ?", (keyed[0],))[0]["ts_utc"]
        # Not computed yet (NULL) and never grouped (''): identical content.
        pending = [self.insert_event(message="same", ts_utc=ts) for _ in range(3)]
        never = [self.insert_event(message="", ts_utc=ts, group_key="") for _ in range(2)]
        body = self.groups()
        singles = [g for g in body["groups"] if not g["grouped"]]
        self.assertEqual(sorted(g["newest_id"] for g in singles), sorted(pending + never))
        for group in singles:
            self.assertEqual(group["count"], 1)
            self.assertIsNone(group["group_key"])
        grouped = [g for g in body["groups"] if g["grouped"]]
        self.assertEqual([g["count"] for g in grouped], [2])
        self.assertEqual(sum(g["count"] for g in body["groups"]), 7)

    def test_a_benign_tag_splits_a_group_and_shows_on_the_line(self):
        ids = self.ingest([ev("noise"), ev("noise"), ev("noise")])["ids"]
        rule_id = self.tag(ids[:2])
        body = self.groups()
        by_rule = {g["benign_rule_id"]: g for g in body["groups"]}
        self.assertEqual(by_rule[rule_id]["count"], 2)
        self.assertEqual(by_rule[rule_id]["event"]["benign"]["rule_id"], rule_id)
        self.assertEqual(by_rule[None]["count"], 1)
        self.assertEqual(by_rule[rule_id]["group_key"], by_rule[None]["group_key"])

    def test_the_route_is_not_read_as_an_event_id(self):
        body = self.groups()
        self.assertEqual(body["groups"], [])
        self.assertEqual(body["max_id"], 0)


class CountsMatchTheListTest(GroupsCase):
    def setUp(self):
        super().setUp()
        events = []
        for n in range(30):
            events.append(ev(f"message {n % 4}", hours=0.5 + n % 5,
                             host=("PC1", "PC2")[n % 2],
                             channel=("Security", "System")[n % 3 == 0],
                             level=("info", "warning")[n % 4 == 0],
                             event_id=(4624, 7036)[n % 3 == 0]))
        self.ids = self.ingest(events)["ids"]
        self.tag(self.ids[:5])

    def test_grouped_counts_equal_the_list_over_the_same_filters_and_window(self):
        cases = [{}, {"channel": "Security"}, {"source_computer": "pc2"}, {"level": "warning"},
                 {"benign": "no"}, {"benign": "only"}, {"event_id": 7036},
                 {"channel": "System", "source_computer": "PC1"}]
        for filters in cases:
            with self.subTest(filters=filters):
                body = self.groups(**filters)
                listed = self.client.get("/api/v1/events", params={
                    "from": body["window"]["from"], "limit": 500, **filters}).json()
                self.assertEqual(sum(g["count"] for g in body["groups"]), listed["total"])
                member_ids = []
                for group in body["groups"]:
                    members = self.members(group, body, **filters)
                    self.assertEqual(members["total"], group["count"])
                    self.assertIn(group["newest_id"], [m["id"] for m in members["items"]])
                    member_ids += [m["id"] for m in members["items"]]
                self.assertEqual(sorted(member_ids), sorted(i["id"] for i in listed["items"]))


class WindowTest(GroupsCase):
    def test_default_window_is_the_last_24_hours_on_event_time(self):
        recent, old = self.ingest([ev("recent", hours=23), ev("old", hours=25)])["ids"]
        body = self.groups()
        self.assertEqual([g["newest_id"] for g in body["groups"]], [recent])
        window = body["window"]
        self.assertIsNone(window["to"])
        self.assertFalse(window["clamped"])
        start = datetime.fromisoformat(window["from"].replace("Z", "+00:00"))
        self.assertAlmostEqual((datetime.now(UTC) - start).total_seconds(), 86400, delta=60)
        self.assertEqual((window["default_hours"], window["max_hours"]), (24, 168))

    def test_a_longer_window_is_cut_to_seven_days_and_says_so(self):
        self.ingest([ev("six days", hours=24 * 6), ev("eight days", hours=24 * 8)])
        body = self.groups(**{"from": ago(days=10)})
        self.assertTrue(body["window"]["clamped"])
        self.assertEqual([g["event"]["message"] for g in body["groups"]], ["six days"])
        start = datetime.fromisoformat(body["window"]["from"].replace("Z", "+00:00"))
        self.assertAlmostEqual((datetime.now(UTC) - start).total_seconds(), 7 * 86400, delta=60)

    def test_an_explicit_window_is_kept_and_its_end_applies(self):
        self.ingest([ev("inside", hours=30), ev("after", hours=2), ev("before", hours=60)])
        start, end = ago(hours=48), ago(hours=12)
        body = self.groups(**{"from": start, "to": end})
        self.assertFalse(body["window"]["clamped"])
        self.assertEqual([g["event"]["message"] for g in body["groups"]], ["inside"])
        self.assertTrue(body["window"]["to"].startswith(end[:19]))
        clamped = self.groups(**{"from": ago(days=20), "to": ago(days=1)})
        self.assertTrue(clamped["window"]["clamped"])
        span = (datetime.fromisoformat(clamped["window"]["to"].replace("Z", "+00:00"))
                - datetime.fromisoformat(clamped["window"]["from"].replace("Z", "+00:00")))
        self.assertEqual(span, timedelta(days=7))

    def test_a_bound_that_is_not_a_time_is_a_400(self):
        self.groups(expected_status=400, **{"from": "last tuesday"})
        self.groups(expected_status=400, to="soon")


class PagingTest(GroupsCase):
    def test_has_more_and_an_id_bound_keep_pages_stable(self):
        ids = self.ingest([ev(f"distinct {n}", hours=5 - n * 0.5) for n in range(5)])["ids"]
        first = self.groups(limit=2)
        self.assertTrue(first["has_more"])
        self.assertEqual([g["newest_id"] for g in first["groups"]], [ids[4], ids[3]])
        # Events stored after the first page must not shift the later ones.
        self.ingest([ev("arrived later", hours=0.1), ev("arrived later 2", hours=0.1)])
        second = self.groups(limit=2, offset=2, max_id=first["max_id"])
        self.assertEqual([g["newest_id"] for g in second["groups"]], [ids[2], ids[1]])
        self.assertTrue(second["has_more"])
        third = self.groups(limit=2, offset=4, max_id=first["max_id"])
        self.assertEqual([g["newest_id"] for g in third["groups"]], [ids[0]])
        self.assertFalse(third["has_more"])
        self.assertEqual(third["max_id"], first["max_id"])


class FlaggedMembersTest(GroupsCase):
    def test_members_referenced_by_findings_or_ioc_matches_are_counted(self):
        ids = self.ingest([ev("noisy"), ev("noisy"), ev("noisy"), ev("noisy"), ev("quiet")])["ids"]
        self.execute("INSERT INTO findings (event_id, finding_type, severity, title, evidence_ids)"
                     " VALUES (?, 'security', 'high', 'anchor', ?)", (ids[0], json.dumps([ids[1]])))
        ioc = self.execute("INSERT INTO iocs (value, type) VALUES ('evil.example', 'domain')")
        self.execute("INSERT INTO ioc_matches (ioc_id, event_id, source_computer) VALUES (?, ?, 'PC1')",
                     (ioc, ids[2]))
        body = self.groups()
        by_message = {g["event"]["message"]: g for g in body["groups"]}
        noisy, quiet = by_message["noisy"], by_message["quiet"]
        self.assertEqual(noisy["count"], 4)
        self.assertEqual(noisy["flagged"], 3)
        self.assertEqual(sorted(noisy["flagged_ids"]), sorted(ids[:3]))
        self.assertEqual((quiet["flagged"], quiet["flagged_ids"]), (0, []))

    def test_a_flagged_single_row_is_counted(self):
        row = self.insert_event(message="pending", ts_utc=ago(hours=1))
        self.execute("INSERT INTO findings (event_id, title) VALUES (?, 'f')", (row,))
        body = self.groups()
        self.assertEqual((body["groups"][0]["flagged"], body["groups"][0]["flagged_ids"]), (1, [row]))


class QueryPlanTest(GroupsCase):
    def test_the_bare_aggregate_reads_a_covering_index(self):
        where, params = grouping.window_scope("2026-12-10T00:00:00.000000Z", None, 100)
        conn = sqlite3.connect(self.path)
        try:
            plan = [row[3] for row in conn.execute(
                "EXPLAIN QUERY PLAN " + grouping.groups_sql(where, indexed=True),
                (*params, 26, 0))]
        finally:
            conn.close()
        self.assertTrue(any("COVERING INDEX idx_events_ts_group" in step for step in plan), plan)
        self.assertFalse(any(step.startswith("SCAN") for step in plan), plan)

    def test_filters_never_trade_the_window_for_another_index(self):
        # Without statistics the planner would read every untagged row for
        # benign=no, or every id below the bound for a channel filter.
        where, params = grouping.window_scope("2026-12-10T00:00:00.000000Z", None, 100)
        conn = sqlite3.connect(self.path)
        try:
            for extra, extra_params in (("benign_rule_id IS NULL", ()),
                                        ("LOWER(channel) = LOWER(?)", ("Security",))):
                with self.subTest(filter=extra):
                    plan = [row[3] for row in conn.execute(
                        "EXPLAIN QUERY PLAN " + grouping.groups_sql(f"{where} AND {extra}"),
                        (*params, *extra_params, 26, 0))]
                    self.assertTrue(plan[0].startswith("SEARCH events USING")
                                    and "INDEX idx_events_ts_group (ts_utc>?)" in plan[0], plan)
        finally:
            conn.close()


class MembersListTest(GroupsCase):
    def test_benign_rule_id_zero_means_untagged(self):
        ids = self.ingest([ev("x"), ev("x")])["ids"]
        rule_id = self.tag(ids[:1])
        listed = self.client.get("/api/v1/events", params={"benign_rule_id": 0}).json()
        self.assertEqual([i["id"] for i in listed["items"]], [ids[1]])
        listed = self.client.get("/api/v1/events", params={"benign_rule_id": rule_id}).json()
        self.assertEqual([i["id"] for i in listed["items"]], [ids[0]])

    def test_id_bounds(self):
        ids = self.ingest([ev("a"), ev("b"), ev("c")])["ids"]
        listed = self.client.get("/api/v1/events", params={"min_id": ids[1], "max_id": ids[1]}).json()
        self.assertEqual([i["id"] for i in listed["items"]], [ids[1]])


if __name__ == "__main__":
    unittest.main()

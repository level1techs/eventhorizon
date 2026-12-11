"""Search in the event list and the grouped view.

With the index, `search`/`q` matches whole words, prefixes and phrases from
the index, newest first, paged in id order; the total stops at 10,000
("10,000+"), a statement time limit answers "too broad", other sort columns
are refused, and a result from an index that is still catching up says how
far it is.  `search_mode=contains` keeps today's substring match, over a
24-hour window.  Without FTS5 the list keeps today's substring search.  In
the grouped view a search groups only the newest capped hits.
"""
import asyncio
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from app import search
from app.database import init_db
from tests.api_case import ApiCase, event, ndjson, winlogbeat_doc
from tests.test_schema_v3 import failing_probe

UTC = timezone.utc
BS = chr(92)


def ago(**delta):
    return (datetime.now(UTC) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ev(message, hours=1.0, **extra):
    return event(message=message, timestamp=ago(hours=hours), **extra)


class SearchCase(ApiCase):
    def setUp(self):
        super().setUp()
        saved = dict(search.state)
        self.addCleanup(lambda: (search.state.clear(), search.state.update(saved)))

    def index(self):
        asyncio.run(search.index_pending(pause=0))

    def store(self, events):
        ids = self.ingest(events)["ids"]
        self.index()
        return ids

    def listing(self, expected_status=200, **params):
        response = self.client.get("/api/v1/events", params=params)
        self.assertEqual(response.status_code, expected_status, response.text)
        return response.json()

    def groups(self, expected_status=200, **params):
        response = self.client.get("/api/v1/events/groups", params=params)
        self.assertEqual(response.status_code, expected_status, response.text)
        return response.json()


class WordSearchTest(SearchCase):
    def test_words_prefixes_and_phrases_newest_first(self):
        ids = self.store([
            ev("Process Command Line: C:%sWindows%sSystem32%scmd.exe /c whoami /all" % (BS, BS, BS)),
            ev("powershell.exe -NoProfile -enc SQBFAFgA"),
            ev("Source Address: 192.168.1.10 Source Port: 54321"),
            ev("Source Address: 192.168.1.100 Source Port: 443"),
            ev("whoami /priv"),
        ])
        cases = {
            "whoami": [ids[4], ids[0]],
            "powersh*": [ids[1]],
            '"cmd.exe /c"': [ids[0]],
            "192.168.1.10": [ids[2]],
            "c:%swindows%ssystem32" % (BS, BS): [ids[0]],
            "whoami --": [ids[4], ids[0]],
        }
        for text, expected in cases.items():
            with self.subTest(search=text):
                body = self.listing(search=text)
                self.assertEqual([i["id"] for i in body["items"]], expected)
                self.assertEqual(body["total"], len(expected))
                self.assertEqual(body["search"]["mode"], "words")
        body = self.listing(search="whoami --")
        self.assertEqual(body["search"]["notes"], ["ignored '--': no letter or digit"])
        self.assertEqual(body["search"]["expression"], '"whoami"')

    def test_search_combines_with_filters_and_the_window(self):
        ids = self.store([ev("logon one", channel="Security", hours=30),
                          ev("logon two", channel="System", hours=2),
                          ev("logon three", channel="Security", hours=1)])
        body = self.listing(search="logon", channel="Security")
        self.assertEqual([i["id"] for i in body["items"]], [ids[2], ids[0]])
        body = self.listing(search="logon", **{"from": ago(hours=24)})
        self.assertEqual([i["id"] for i in body["items"]], [ids[2], ids[1]])

    def test_no_usable_term_runs_no_search(self):
        self.store([ev("anything")])
        body = self.listing(search="/ - --")
        self.assertEqual((body["items"], body["total"]), ([], 0))
        self.assertIsNone(body["search"]["expression"])
        self.assertIn("Nothing to search for", body["search"]["hint"])
        self.assertEqual(len(body["search"]["notes"]), 3)

    def test_paging_and_the_capped_count(self):
        ids = self.store([ev(f"needle {n}") for n in range(5)])
        with mock.patch.object(search, "COUNT_CAP", 3):
            body = self.listing(search="needle", limit=2)
            self.assertEqual((body["total"], body["search"]["total_capped"]), (3, True))
            self.assertTrue(body["has_more"])
            self.assertEqual([i["id"] for i in body["items"]], [ids[4], ids[3]])
            page3 = self.listing(search="needle", limit=2, offset=4)
            self.assertEqual([i["id"] for i in page3["items"]], [ids[0]])
        body = self.listing(search="needle", limit=10)
        self.assertEqual((body["total"], body["search"]["total_capped"]), (5, False))
        self.assertFalse(body["has_more"])

    def test_other_sort_columns_are_refused(self):
        ids = self.store([ev("sorted a"), ev("sorted b")])
        for column in ("event_id", "level", "timestamp", "source_computer", "channel"):
            with self.subTest(sort_by=column):
                body = self.listing(expected_status=400, search="sorted", sort_by=column)
                self.assertIn("newest first", body["detail"])
        body = self.listing(search="sorted", sort_by="created_at", sort_order="asc")
        self.assertEqual([i["id"] for i in body["items"]], ids)
        # Without a search every sort still works.
        self.listing(sort_by="event_id")

    def test_too_broad_a_search_hits_the_time_limit(self):
        self.store([ev(f"broad {n}") for n in range(20)])
        with mock.patch.object(search, "TIME_LIMIT_SECONDS", 0.0), \
                mock.patch.object(search, "PROGRESS_STEPS", 1):
            body = self.listing(expected_status=400, search="broad")
            self.assertIn("too broad", body["detail"].lower())
            for mode in ("words", "contains"):
                body = self.groups(expected_status=400, search="broad", search_mode=mode)
                self.assertIn("too broad", body["detail"].lower())
            # The list's contains mode is the substring path as before, bounded
            # by its 24-hour window instead.
            self.listing(search="broad", search_mode="contains")

    def test_a_builder_error_is_a_400_not_a_500(self):
        self.store([ev("x")])
        with mock.patch.object(search, "build_match", lambda text: ("AND", [])):
            body = self.listing(expected_status=400, search="x")
        self.assertIn("could not be run", body["detail"])

    def test_a_stale_index_row_is_harmless(self):
        ids = self.store([ev("ghost row"), ev("ghost row kept")])
        self.execute("DELETE FROM events WHERE id = ?", (ids[0],))
        body = self.listing(search="ghost")
        self.assertEqual([i["id"] for i in body["items"]], [ids[1]])
        self.assertEqual(body["total"], 1)

    @mock.patch.object(search, "INDEX_LAG_TOLERANCE", 0)
    def test_an_incomplete_index_says_how_far_it_is(self):
        self.store([ev("progress one"), ev("progress two"), ev("progress three")])
        body = self.listing(search="progress")
        self.assertEqual((body["search"]["indexed_pct"], body["search"]["index_complete"]), (100.0, True))
        self.ingest([ev("progress four")])
        body = self.listing(search="progress")
        self.assertEqual(body["total"], 3)
        self.assertEqual((body["search"]["indexed_pct"], body["search"]["index_complete"]), (75.0, False))

    def test_no_search_keeps_the_list_as_it_was(self):
        self.store([ev("plain")])
        body = self.listing()
        self.assertIsNone(body["search"])
        self.assertEqual(body["total"], 1)

    def test_an_invalid_mode_is_a_400(self):
        self.listing(expected_status=400, search="x", search_mode="regex")


class QueryPlanTest(SearchCase):
    def test_the_index_drives_the_page_and_the_count(self):
        # event_id has an index of its own; the join order must not change.
        where = "event_id = ? AND id <= ?"
        conn = sqlite3.connect(self.path)
        try:
            for sql, params in ((search.page_sql(where), ('"x"', 4624, 10, 25, 0)),
                                (search.count_sql(where), ('"x"', 4624, 10, 10001))):
                with self.subTest(sql=sql[:40]):
                    plan = [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params)]
                    scans = [step for step in plan if step.startswith(("SCAN", "SEARCH"))]
                    self.assertTrue(scans[0].startswith("SCAN f VIRTUAL TABLE"), plan)
                    self.assertIn("SEARCH e USING INTEGER PRIMARY KEY", scans[1])
                    self.assertFalse(any("TEMP B-TREE" in step for step in plan), plan)
        finally:
            conn.close()


class ContainsModeTest(SearchCase):
    def test_substrings_over_message_and_payload_in_the_last_24_hours(self):
        ids = self.store([ev("Invoke-Mimikatz -DumpCreds", hours=2),
                          ev("hash D7A8FBB307D7809469CA9ABCB0082E4F8D5651E46D3CDB762D02D0BF37C9E592",
                             hours=3),
                          ev("old Invoke-Mimikatz", hours=30)])
        self.assertEqual(self.listing(search="katz")["total"], 0)
        body = self.listing(search="katz", search_mode="contains")
        self.assertEqual([i["id"] for i in body["items"]], [ids[0]])
        self.assertEqual(body["search"]["mode"], "contains")
        window = body["search"]["window"]
        self.assertIsNone(window["to"])
        self.assertEqual(window["max_hours"], 24)
        body = self.listing(search="307d7809", search_mode="contains")
        self.assertEqual([i["id"] for i in body["items"]], [ids[1]])
        body = self.listing(search="katz", search_mode="contains", **{"from": ago(days=3)})
        self.assertTrue(body["search"]["window"]["clamped"])
        self.assertEqual([i["id"] for i in body["items"]], [ids[0]])

    def test_contains_matches_the_stored_payload_too(self):
        ids = self.ingest([ev("message without it", raw_json='{"CommandLine": "rundll32 evil.dll"}')])["ids"]
        body = self.listing(search="evil.dll", search_mode="contains")
        self.assertEqual([i["id"] for i in body["items"]], ids)


class FallbackWithoutFts5Test(SearchCase):
    def setUp(self):
        super().setUp()
        with failing_probe(), self.assertLogs("app.search", level="WARNING"):
            asyncio.run(init_db())
        self.assertFalse(search.state["available"])

    def test_search_answers_and_ingest_is_unaffected(self):
        body = self.ingest([ev("Invoke-Mimikatz on host"), ev("nothing here")])
        self.assertEqual(body["inserted"], 2)
        doc = winlogbeat_doc("Invoke-Mimikatz via winlogbeat")
        # Inside the grouped view's default 24-hour window whenever the suite runs.
        doc["@timestamp"] = ago(hours=1)
        response = self.bulk(ndjson([doc]))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["errors"])
        listed = self.listing(search="katz")
        self.assertEqual(listed["total"], 2)
        self.assertEqual(listed["search"]["mode"], "substring")
        self.assertEqual(len(self.groups(search="katz")["groups"]), 2)
        # The indexer has nothing to do, and purge still works.
        self.assertEqual(asyncio.run(search.index_pending(pause=0)), 0)
        purged = self.client.delete("/api/v1/events", params={"older_than_days": 1})
        self.assertEqual(purged.status_code, 200, purged.text)


class GroupedSearchTest(SearchCase):
    def test_a_search_groups_only_the_newest_capped_hits(self):
        ids = self.store([ev("burst repeat", hours=4), ev("burst repeat", hours=3),
                          ev("burst other", hours=2), ev("burst repeat", hours=1),
                          ev("unrelated", hours=1)])
        body = self.groups(search="burst")
        self.assertEqual(sorted(g["count"] for g in body["groups"]), [1, 3])
        self.assertFalse(body["search"]["total_capped"])
        with mock.patch.object(search, "COUNT_CAP", 2):
            capped = self.groups(search="burst")
        self.assertTrue(capped["search"]["total_capped"])
        self.assertEqual(capped["search"]["capped_min_id"], ids[2])
        self.assertEqual(sum(g["count"] for g in capped["groups"]), 2)
        repeat = next(g for g in capped["groups"] if g["event"]["message"] == "burst repeat")
        members = self.listing(search="burst", group_key=repeat["group_key"], benign_rule_id=0,
                               max_id=capped["max_id"], min_id=capped["search"]["capped_min_id"],
                               **{"from": capped["window"]["from"]})
        self.assertEqual(members["total"], repeat["count"])
        self.assertEqual([m["id"] for m in members["items"]], [ids[3]])

    def test_no_usable_term_gives_no_groups_and_a_hint(self):
        self.store([ev("x")])
        body = self.groups(search="--")
        self.assertEqual(body["groups"], [])
        self.assertIn("Nothing to search for", body["search"]["hint"])

    def test_a_groups_members_keep_its_window_in_contains_mode(self):
        # The grouped view never refetches by itself, so when a line is
        # expanded its window can reach back more than 24 hours from now.
        ids = self.store([ev("zzlate", hours=28), ev("zzlate", hours=27)])
        key = self.rows("SELECT group_key FROM events WHERE id = ?", (ids[0],))[0]["group_key"]
        body = self.listing(search="zzlate", search_mode="contains", group_key=key,
                            benign_rule_id=0, max_id=ids[-1], **{"from": ago(hours=30)})
        self.assertEqual(body["total"], 2)
        self.assertFalse(body["search"]["window"]["clamped"])
        # The grouped view's own limit still applies.
        body = self.listing(search="zzlate", search_mode="contains", group_key=key,
                            benign_rule_id=0, **{"from": ago(days=9)})
        self.assertTrue(body["search"]["window"]["clamped"])
        self.assertEqual(body["search"]["window"]["max_hours"], 168)

    def test_contains_in_the_grouped_view_is_limited_to_24_hours(self):
        self.store([ev("zzsubstringzz", hours=2), ev("zzsubstringzz", hours=30)])
        body = self.groups(search="substring", search_mode="contains", **{"from": ago(days=5)})
        self.assertEqual(body["window"]["max_hours"], 24)
        self.assertTrue(body["window"]["clamped"])
        self.assertEqual([g["count"] for g in body["groups"]], [1])


if __name__ == "__main__":
    unittest.main()

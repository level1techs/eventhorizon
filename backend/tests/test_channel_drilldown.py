"""Channel drill-down from a computer's page (design note PC-20).

The page's "Events by channel" chart folds channel names that differ only in
numbers or generated ids (session-2320.scope, session-2491.scope) into one
family bar, counted before the chart keeps its biggest bars. Every bar that
links somewhere carries the filter for exactly the events it counts, never
its label: GET /events with that filter lists as many events as the bar
shows. The event log's channel choices fold the same way.
"""
import asyncio
import sqlite3
import time
import unittest
from unittest import mock

from app import channel_families, search
from app.channel_families import _DISTINCT_NAMES, family_key, fold, members, shape
from app.routers import events as events_router
from app.database import get_db
from app.event_filters import filter_clauses
from app.routers import computers as computers_router
from tests.api_case import ApiCase, event
from tests.test_computers import _ComputerCase, utc_ago


def bar_filter(bar):
    """The event-list parameters a chart bar links to, or None (Other)."""
    if bar.get("channel_family"):
        return {"channel_family": bar["channel_family"]}
    if bar.get("channel"):
        return {"channel": bar["channel"]}
    return None


def recent(minutes=10):
    return utc_ago(minutes=minutes).replace(" ", "T") + "Z"


# Names without digits or hex ids, so each stands alone.
UNITS = [f"unit-{chr(103 + k)}.service" for k in range(13)]


class ChannelChartTest(_ComputerCase):
    def setUp(self):
        super().setUp()
        rows = []
        # 14 login sessions with 3 events each: none is big enough to be a
        # bar alone, together they are the biggest.
        for n in range(1, 15):
            rows += [("LNX", f"session-{n}.scope")] * 3
        rows += [("LNX", "user@1000.service")] * 5 + [("LNX", "getty@tty1.service")] * 2
        # 13 units, 40 down to 16 events, each bigger than one session.
        for k, unit in enumerate(UNITS):
            rows += [("LNX", unit)] * (40 - 2 * k)
        # Housekeeping never makes the chart; another host never counts.
        rows += [("LNX", "init.scope")] * 2
        rows += [("OTHER-HOST", "session-1.scope")] * 4 + [("OTHER-HOST", "session-99.scope")]
        for host, channel in rows:
            self.insert_event(host, channel=channel, created_at=utc_ago(minutes=5))
        self.cid = self.add_computer("LNX")

    def add_computer(self, hostname):
        self.execute("INSERT INTO computers (hostname, last_seen, os) VALUES (?, ?, 'linux')",
                     (hostname, utc_ago(minutes=5)))
        return self.computer_id(hostname)

    def bars(self, computer_id=None):
        response = self.client.get(f"/api/v1/computers/{computer_id or self.cid}/events")
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["channel_bars"]

    def listed(self, host="LNX", **params):
        response = self.client.get("/api/v1/events", params={"source_computer": host, "limit": 1, **params})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["total"]

    def test_a_family_is_one_bar_counted_before_the_cut(self):
        bars = self.bars()
        self.assertEqual(bars[0], {"label": "session-*.scope", "count": 42, "name_count": 14,
                                   "channel_family": "session-*.scope"})
        # The family and the 11 biggest units make the 12 bars; the rest,
        # the two smallest units and the two lone per-user units, are Other.
        self.assertEqual(len(bars), 13)
        self.assertEqual([b["label"] for b in bars[1:12]], UNITS[:11])
        self.assertEqual(bars[12], {"label": "Other (4 channels)", "count": 18 + 16 + 5 + 2, "name_count": 4})
        labels = {b["label"] for b in bars}
        self.assertFalse(any(label.startswith("session-1") for label in labels))
        self.assertNotIn("init.scope", labels)

    def test_every_linked_bar_lists_exactly_what_it_counts(self):
        for bar in self.bars():
            params = bar_filter(bar)
            if params is None:
                self.assertTrue(bar["label"].startswith("Other ("), bar)
                continue
            self.assertEqual(self.listed(**params), bar["count"], bar)

    def test_a_label_is_never_a_filter(self):
        # A shape is not a stored channel name: as a channel it matches
        # nothing, and no bar sends its label as one.
        self.assertEqual(self.listed(channel="session-*.scope"), 0)
        for bar in self.bars():
            if "channel_family" in bar:
                self.assertNotIn("channel", bar)

    def test_a_lone_numbered_name_stays_itself(self):
        for channel in ["user@1000.service"] * 3 + ["kernel"]:
            self.insert_event("SOLO", channel=channel, created_at=utc_ago(minutes=5))
        bars = self.bars(self.add_computer("SOLO"))
        self.assertEqual(bars[0], {"label": "user@1000.service", "count": 3, "name_count": 1,
                                   "channel": "user@1000.service"})
        self.assertEqual(self.listed("SOLO", channel="user@1000.service"), 3)

    def test_case_variants_of_one_channel_are_one_bar(self):
        # The event list matches a channel case-insensitively, so the chart
        # counts case variants together to agree with it.
        for channel in ["Kernel"] * 30 + ["kernel"] * 50:
            self.insert_event("LNX", channel=channel, created_at=utc_ago(minutes=5))
        kernel = [b for b in self.bars() if (b.get("channel") or "").lower() == "kernel"]
        self.assertEqual(kernel, [{"label": "kernel", "count": 80, "name_count": 1, "channel": "kernel"}])
        self.assertEqual(self.listed(channel="kernel"), 80)

    def test_rows_without_a_channel_are_in_no_bar(self):
        before = self.bars()
        self.insert_event("LNX", channel=None, created_at=utc_ago(minutes=5))
        self.insert_event("LNX", channel="", created_at=utc_ago(minutes=5))
        self.assertEqual(self.bars(), before)

    def test_housekeeping_inside_a_family_keeps_the_family_whole(self):
        # A family's filter selects every member, so a member the chart would
        # otherwise leave out still counts; only an all-housekeeping family
        # is left out.
        counts = {"session-1.scope": 3, "session-2.scope": 2, "init.scope": 5}
        with mock.patch.object(computers_router, "CHART_EXCLUDE_CHANNELS", {"session-1.scope", "init.scope"}):
            self.assertEqual(computers_router._chart_bars(counts), [
                {"label": "session-*.scope", "count": 5, "name_count": 2, "channel_family": "session-*.scope"}])
        with mock.patch.object(computers_router, "CHART_EXCLUDE_CHANNELS",
                               {"session-1.scope", "session-2.scope"}):
            self.assertEqual([b["label"] for b in computers_router._chart_bars(counts)], ["init.scope"])


class ChannelFamilyFilterTest(ApiCase):
    def setUp(self):
        super().setUp()
        events = [event(host="LNX", channel=channel, message=f"{channel} line", timestamp=recent())
                  for channel in ["session-3.scope", "session-3.scope", "session-7.scope", "kernel",
                                  "sshd.service"]]
        events.append(event(host="WIN", channel="Security", message="logon", timestamp=recent()))
        self.ingest(events)

    def get(self, path, **params):
        response = self.client.get(f"/api/v1{path}", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def channels(self, body):
        return sorted(item["channel"] for item in body["items"])

    def test_the_event_list_filters_on_the_family(self):
        sessions = ["session-3.scope", "session-3.scope", "session-7.scope"]
        self.assertEqual(self.channels(self.get("/events", channel_family="session-*.scope")), sessions)
        # A member's name, or the shape in other case, names the same family.
        self.assertEqual(self.channels(self.get("/events", channel_family="session-3.scope")), sessions)
        self.assertEqual(self.channels(self.get("/events", channel_family="SESSION-*.SCOPE")), sessions)
        # With a channel too, both apply.
        both = self.get("/events", channel_family="session-*.scope", channel="session-7.scope")
        self.assertEqual(self.channels(both), ["session-7.scope"])
        self.assertEqual(self.get("/events", channel_family="session-*.scope", channel="kernel")["total"], 0)
        # A family with no members selects nothing; an empty one is no filter.
        self.assertEqual(self.get("/events", channel_family="nothing-*.here")["total"], 0)
        self.assertEqual(self.get("/events", channel_family="")["total"], 6)

    def test_searches_keep_the_family_filter(self):
        asyncio.run(search.index_pending(pause=0))
        self.assertEqual(self.get("/events", q="line")["total"], 5)
        words = self.get("/events", channel_family="session-*.scope", q="line")
        self.assertEqual(self.channels(words), ["session-3.scope", "session-3.scope", "session-7.scope"])
        contains = self.get("/events", channel_family="session-*.scope", q="line", search_mode="contains")
        self.assertEqual(self.channels(contains), ["session-3.scope", "session-3.scope", "session-7.scope"])

    def test_the_grouped_view_and_its_member_lists_keep_the_family_filter(self):
        body = self.get("/events/groups", channel_family="session-*.scope")
        self.assertEqual(sorted((g["event"]["channel"], g["count"]) for g in body["groups"]),
                         [("session-3.scope", 2), ("session-7.scope", 1)])
        group = next(g for g in body["groups"] if g["count"] == 2)
        scope = {"group_key": group["group_key"], "benign_rule_id": group["benign_rule_id"] or 0,
                 "from": body["window"]["from"], "max_id": body["max_id"]}
        # A member stored after the groups were counted, under a new name of
        # the family, is above the id bound: the member list still matches.
        self.ingest([event(host="LNX", channel="session-9.scope", message="session-3.scope line",
                           timestamp=recent())])
        self.assertEqual(self.get("/events", channel_family="session-*.scope", **scope)["total"], 2)
        self.assertEqual(self.get("/events", channel_family="kernel", **scope)["total"], 0)

    def test_the_channel_list_names_families_instead_of_their_members(self):
        body = self.get("/events/channels")
        # Members stay selectable one by one: a fold is a guess.
        self.assertEqual(body["families"], [{"key": "session-*.scope", "label": "session-*.scope",
                                             "count": 3, "name_count": 2,
                                             "members": ["session-3.scope", "session-7.scope"]}])
        self.assertEqual(sorted(c["name"] for c in body["channels"]), ["Security", "kernel", "sshd.service"])
        self.assertEqual(self.get("/events/channels", source_computer="WIN")["families"], [])

    def test_the_channel_list_folds_before_its_cap(self):
        # 250 small session units used to fill the 200 entries and push real
        # channels out; folded first, they are one family.
        for n in range(100, 350):
            self.insert_event("BUSY", channel=f"session-{n}.scope")
        body = self.get("/events/channels", source_computer="BUSY")
        self.assertEqual((body["channels"], body["truncated"]), ([], False))
        [family] = body["families"]
        self.assertEqual((family["key"], family["count"], family["name_count"], len(family["members"])),
                         ("session-*.scope", 250, 250, 50))

    def test_the_family_resolver_reads_every_distinct_name(self):
        for channel in (None, "", "Session-3.scope", "zzz", "aaa"):
            self.insert_event("LNX", channel=channel)

        async def resolve():
            db = await get_db()
            try:
                return await members(db, "SESSION-*.SCOPE")
            finally:
                await db.close()

        self.assertEqual(sorted(asyncio.run(resolve())), ["Session-3.scope", "session-3.scope", "session-7.scope"])
        conn = sqlite3.connect(self.path)
        try:
            loose = {row[0] for row in conn.execute(_DISTINCT_NAMES)}
            plain = {row[0] for row in conn.execute(
                "SELECT DISTINCT channel FROM events WHERE channel IS NOT NULL AND channel != ''")}
        finally:
            conn.close()
        self.assertEqual(loose, plain)

    def test_the_name_index_follows_names_stored_after_it_was_built(self):
        sessions = ["session-3.scope", "session-3.scope", "session-7.scope"]
        self.assertEqual(self.channels(self.get("/events", channel_family="session-*.scope")), sessions)
        self.ingest([event(host="LNX", channel="session-11.scope", message="later", timestamp=recent())])
        self.assertEqual(self.channels(self.get("/events", channel_family="session-*.scope")),
                         sorted(sessions + ["session-11.scope"]))
        # Rows of a name can go; the name then selects nothing.
        self.execute("DELETE FROM events WHERE channel = 'session-7.scope'")
        self.assertEqual(self.channels(self.get("/events", channel_family="session-*.scope")),
                         ["session-11.scope", "session-3.scope", "session-3.scope"])

    def test_too_many_names_refuse_a_family_filter(self):
        # The work a sender's made-up names can cause stays bounded.
        with mock.patch.object(channel_families, "NAME_INDEX_MAX", 3), \
                mock.patch.object(channel_families, "_index", None):
            response = self.client.get("/api/v1/events", params={"channel_family": "session-*.scope"})
            self.assertEqual(response.status_code, 400)
            self.assertIn("filter by channel instead", response.json()["detail"])
            self.assertEqual(self.get("/events", channel="kernel")["total"], 1)

    def test_a_full_index_recovers_once_names_are_purged(self):
        # Purged names leave the index at its next rebuild, so a refusal is
        # not for good.
        with mock.patch.object(channel_families, "NAME_INDEX_MAX", 3), \
                mock.patch.object(channel_families, "NAME_INDEX_REBUILD_SECONDS", 0.0), \
                mock.patch.object(channel_families, "_index", None):
            refused = self.client.get("/api/v1/events", params={"channel_family": "session-*.scope"})
            self.assertEqual(refused.status_code, 400)
            self.execute("DELETE FROM events WHERE channel IN ('kernel', 'sshd.service')")
            self.assertEqual(self.get("/events", channel_family="session-*.scope")["total"], 3)

    def test_a_key_longer_than_any_shape_selects_nothing(self):
        self.assertEqual(self.get("/events", channel_family="s" * 300)["total"], 0)

    def test_the_channel_list_says_when_a_limit_cut_it(self):
        with mock.patch.object(events_router, "CHANNEL_NAMES_READ", 2):
            body = self.get("/events/channels")
        self.assertTrue(body["truncated"])
        events_router._channels_cache.clear()
        self.ingest([event(host="LNX", channel=name, message="x", timestamp=recent())
                     for name in ("container-1.scope", "container-2.scope")])
        with mock.patch.object(events_router, "CHANNELS_LIMIT", 1):
            body = self.get("/events/channels")
        self.assertEqual((len(body["families"]), body["truncated"]), (1, True))

    def test_a_family_page_walks_ingest_order_not_the_channel_index(self):
        # A family is often most of a host's rows: sorting all of them off the
        # channel index would make every page as slow as the whole family.
        clauses, params = filter_clauses(source_computer="LNX", channel_in=["session-3.scope", "session-7.scope"])
        conn = sqlite3.connect(self.path)
        try:
            plan = " | ".join(row[3] for row in conn.execute(
                f"EXPLAIN QUERY PLAN SELECT id FROM events WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC LIMIT 25", params))
        finally:
            conn.close()
        self.assertNotIn("idx_events_channel", plan)
        self.assertNotIn("TEMP B-TREE", plan)


class ShapeTest(unittest.TestCase):
    CASES = {
        "session-2320.scope": "session-*.scope",
        "session-c1.scope": "session-c*.scope",
        "user@1000.service": "user@*.service",
        "getty@tty1.service": "getty@tty*.service",
        "serial-getty@ttyS0.service": "serial-getty@ttyS*.service",
        "db@14-main.service": "db@*-main.service",
        "systemd-coredump@0-1234-0.service": "systemd-coredump@*-*-*.service",
        # Instances an operator named keep apart.
        "vpn@client.service": "vpn@client.service",
        "vpn@server.service": "vpn@server.service",
        "run-r5f9e2c1b0a8d4e6f.scope": "run-r*.scope",
        "container-" + "ab12" * 16 + ".scope": "container-*.scope",
        "app.browser-6f1c2a3b-0d4e-4f5a-8b9c-0123456789ab.scope": "app.browser-*.scope",
        "runtime8.2-pool.service": "runtime*.*-pool.service",
        "Security": "Security",
        "Microsoft-Windows-Sysmon/Operational": "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational":
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        "Windows PowerShell": "Windows PowerShell",
        "kernel": "kernel",
        # A word made of hex letters is not an id without a digit.
        "deadbeefcafe.service": "deadbeefcafe.service",
    }

    def test_shapes(self):
        for name, expected in self.CASES.items():
            self.assertEqual(shape(name), expected, name)

    def test_a_shape_is_its_own_shape_and_its_own_key(self):
        for name in self.CASES:
            self.assertEqual(shape(shape(name)), shape(name), name)
            self.assertEqual(family_key(family_key(name)), family_key(name), name)
        self.assertEqual(family_key("SESSION-12.Scope"), "session-*.scope")

    def test_long_names_are_shaped_in_linear_time_or_not_at_all(self):
        # Names come from senders: a long run of hex letters must not cost
        # time that grows with the square of its length.
        for name in ("a" * 256, "a" * 255 + "1", "a" * 100_000, "1" * 100_000):
            started = time.perf_counter()
            shape(name)
            self.assertLess(time.perf_counter() - started, 0.05, len(name))
        self.assertEqual(shape("a" * 300 + "1"), "a" * 300 + "1")

    def test_two_names_make_a_family_and_one_stays_itself(self):
        entries = fold([("session-1.scope", 2), ("session-2.scope", 1), ("user@1000.service", 4),
                        ("Kernel", 1), ("kernel", 2), ("SECURITY", 1), ("Security", 1),
                        ("Microsoft-Windows-Win32k/Operational", 1), ("", 9), (None, 9), ("zero", 0)])
        self.assertEqual([(e.label, e.count, e.name_count, e.channel, e.channel_family) for e in entries], [
            ("user@1000.service", 4, 1, "user@1000.service", None),
            ("kernel", 3, 1, "kernel", None),
            ("session-*.scope", 3, 2, None, "session-*.scope"),
            ("SECURITY", 2, 1, "SECURITY", None),
            ("Microsoft-Windows-Win32k/Operational", 1, 1, "Microsoft-Windows-Win32k/Operational", None),
        ])
        self.assertEqual(entries[2].members, (("session-1.scope", 2), ("session-2.scope", 1)))


if __name__ == "__main__":
    unittest.main()

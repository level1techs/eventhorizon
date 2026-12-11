"""The triage history hash chain: format 1, the walk, and what verify detects.

Format 1 is frozen: the golden vectors below are literal values from the
design review, and tests/fixtures/history_chain_v1.sql was written once by
v0.1.  A later release that changes how a row is hashed fails here instead
of reporting an honest database as broken.
"""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import history_verify as hv

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "history_chain_v1.sql"
FIXTURE_HEADS = {
    "finding_history": (5, "3c94b90affc182d57a427434eedbd97ac86dd95648564669e1f2f3d4bde9f49c"
                           "c4ba1a92feca6b8b43e6db42efe2ae9f"),
    "benign_rule_versions": (3, "45a96a6952a4c5f552e78d5379e15b98cc28dbaad17356f0ea0bdcc6c4a00c59"
                                "081f929b54235f00ae0b6973bf198c01"),
}
GOLDEN_CHAIN_ID = "000102030405060708090a0b0c0d0e0f"
# U+0043 ... U+002F: quote, backslash, line feed, tab, U+0001, DEL, U+2028,
# a non-BMP emoji, a combining accent and NUL.
NASTY = "".join(chr(c) for c in (
    0x43, 0x61, 0x66, 0xE9, 0x20, 0x22, 0x71, 0x22, 0x20, 0x5C, 0x20, 0x0A, 0x09, 0x01, 0x20,
    0x7F, 0x20, 0x2028, 0x20, 0x1F600, 0x20, 0x65, 0x301, 0x20, 0x00, 0x2F))


def golden_rows():
    first = {"finding_id": 42, "at": "2026-12-10T12:00:00.000000Z", "actor": "bearer",
             "actor_address": "2001:db8::10", "action": "status", "from_status": "open",
             "to_status": "acknowledged", "note": "first look", "detail_json": None}
    second = {"finding_id": 42, "at": "2026-12-10T12:00:01.000000Z", "actor": "system:retention",
              "actor_address": None, "action": "status", "from_status": "acknowledged",
              "to_status": None, "note": NASTY, "detail_json": '{"previous_note":"first look"}'}
    return first, second


def load_fixture(path=":memory:"):
    conn = sqlite3.connect(path, isolation_level=None)
    conn.executescript(FIXTURE.read_text(encoding="ascii"))
    return conn


def finding_row(n, **over):
    row = {"finding_id": n, "at": f"2026-12-11T10:00:{n % 60:02d}.000000Z", "actor": "bearer",
           "actor_address": "192.0.2.1", "action": "status", "from_status": "open",
           "to_status": "acknowledged", "note": f"note {n}", "detail_json": None}
    row.update(over)
    return row


def append_raw(conn, table, rows, chain_id):
    """Append rows the way the writer does, without the collector."""
    names = hv.column_names(table)
    head = conn.execute(f"SELECT id, row_hash FROM {table} ORDER BY id DESC LIMIT 1").fetchone()
    row_id, prev = head if head else (0, hv.genesis(table, chain_id))
    for row in rows:
        row_id += 1
        digest = hv.row_hash(prev, table, row_id, row)
        conn.execute(
            f"INSERT INTO {table} (id, {', '.join(names)}, hash_v, prev_hash, row_hash) "
            f"VALUES ({', '.join('?' * (len(names) + 4))})",
            (row_id, *[row[n] for n in names], 1, prev, digest))
        prev = digest
    return row_id, prev


def drop_guards(conn, table):
    for suffix in hv.TRIGGER_SUFFIXES:
        conn.execute(f"DROP TRIGGER {table}_{suffix}")


class GoldenVectorTest(unittest.TestCase):
    def test_genesis(self):
        self.assertEqual(
            hv.genesis("finding_history", GOLDEN_CHAIN_ID),
            "c8ffd50e8d5ad790203acd96888f5d5051d6242c201065ddc912c5271a463d36"
            "5cb9c709e9cd3dd38f6bdb6d942dd3a0")

    def test_row_one(self):
        first, _ = golden_rows()
        canonical = hv.canonical("finding_history", 1, first)
        self.assertEqual(
            canonical,
            b'{"action":"status","actor":"bearer","actor_address":"2001:db8::10",'
            b'"at":"2026-12-10T12:00:00.000000Z","detail_json":null,"finding_id":42,'
            b'"from_status":"open","id":1,"note":"first look","table":"finding_history",'
            b'"to_status":"acknowledged","v":1}')
        self.assertEqual(len(canonical), 244)
        self.assertEqual(
            hv.row_hash(hv.genesis("finding_history", GOLDEN_CHAIN_ID), "finding_history", 1, first),
            "ab73fa5a3dd284315099a9e359ab45c592e831a10e354c82179ef4ed6f1a2c0d"
            "344fa7d7feefb22b2f3bd6ff46f33159")

    def test_row_two_with_awkward_text(self):
        _, second = golden_rows()
        canonical = hv.canonical("finding_history", 2, second)
        self.assertEqual(canonical.hex(), (
            "7b22616374696f6e223a22737461747573222c226163746f72223a2273797374656d3a726574"
            "656e74696f6e222c226163746f725f61646472657373223a6e756c6c2c226174223a22323032"
            "362d31322d31305431323a30303a30312e3030303030305a222c2264657461696c5f6a736f6e"
            "223a227b5c2270726576696f75735f6e6f74655c223a5c226669727374206c6f6f6b5c227d22"
            "2c2266696e64696e675f6964223a34322c2266726f6d5f737461747573223a2261636b6e6f77"
            "6c6564676564222c226964223a322c226e6f7465223a22436166c3a9205c22715c22205c5c20"
            "5c6e5c745c7530303031207f20e280a820f09f98802065cc81205c75303030302f222c227461"
            "626c65223a2266696e64696e675f686973746f7279222c22746f5f737461747573223a6e756c"
            "6c2c2276223a317d"))
        self.assertEqual(len(canonical), 312)
        self.assertEqual(
            hashlib.sha384(canonical).hexdigest(),
            "6c5673b73c91c10ebef7abffea45bb0b605d1321b4bca767a0e71000557a0fce"
            "6fdc0a4a9e4c0172631fbaf52474c658")
        row_one = ("ab73fa5a3dd284315099a9e359ab45c592e831a10e354c82179ef4ed6f1a2c0d"
                   "344fa7d7feefb22b2f3bd6ff46f33159")
        self.assertEqual(
            hv.row_hash(row_one, "finding_history", 2, second),
            "4d4229e37645a62184806be997a7c51718003f297b0fd00ea5efa0b997e417d1"
            "176c2b5a132b8e2f75059eb448783c3b")


class CanonicalTypesTest(unittest.TestCase):
    """A value whose Python type differs from its column would hash one way
    and be stored another, so it is refused before anything is written."""

    def test_wrong_types_are_refused_not_converted(self):
        first, _ = golden_rows()
        refused = {
            "text for an integer": {"finding_id": "42"},
            "bool for an integer": {"finding_id": True},
            "float for an integer": {"finding_id": 42.0},
            "integer for text": {"note": 12345},
            "bytes for text": {"note": b"x"},
            "null where not allowed": {"actor": None},
            "beyond 64 bits": {"finding_id": 2 ** 63},
        }
        for label, change in refused.items():
            with self.subTest(label):
                with self.assertRaises(TypeError):
                    hv.canonical("finding_history", 1, {**first, **change})
        with self.assertRaises(TypeError):
            hv.canonical("finding_history", True, first)
        with self.assertRaises(TypeError):
            hv.canonical("events", 1, first)

    def test_a_lone_surrogate_is_a_clean_error(self):
        first, _ = golden_rows()
        with self.assertRaises(ValueError):
            hv.canonical("finding_history", 1, {**first, "note": "bad " + chr(0xD800)})

    def test_text_is_hashed_as_given(self):
        first, _ = golden_rows()
        composed = hv.canonical("finding_history", 1, {**first, "note": chr(0xE9)})
        decomposed = hv.canonical("finding_history", 1, {**first, "note": "e" + chr(0x301)})
        self.assertNotEqual(composed, decomposed)
        self.assertNotEqual(hv.canonical("finding_history", 1, {**first, "note": ""}),
                            hv.canonical("finding_history", 1, {**first, "note": None}))


class FixtureChainTest(unittest.TestCase):
    def test_the_v1_fixture_verifies_and_ends_on_its_heads(self):
        report = hv.verify_connection(load_fixture())
        self.assertEqual(report["result"], "ok")
        for table, (head_id, head_hash) in FIXTURE_HEADS.items():
            data = report["tables"][table]
            self.assertEqual((data["state"], data["head"]), ("ok", {"head_id": head_id, "head_hash": head_hash}))
            self.assertTrue(data["genesis_link"])
            self.assertEqual(data["triggers"], {"no_update": True, "no_delete": True, "no_replace": True})

    def test_awkward_text_survives_storage(self):
        conn = load_fixture()
        self.assertEqual(conn.execute("SELECT note FROM finding_history WHERE id = 2").fetchone()[0], NASTY)
        detail = conn.execute("SELECT detail_json FROM finding_history WHERE id = 5").fetchone()[0]
        self.assertIn(chr(0x1F600) + chr(9), json.loads(detail)["title"])

    def test_a_column_added_later_leaves_v1_rows_verifying(self):
        conn = load_fixture()
        for table in hv.TABLES:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN operator TEXT")
        report = hv.verify_connection(conn)
        self.assertEqual(report["result"], "ok")

    def test_a_missing_chain_id_breaks_only_at_the_first_row(self):
        conn = load_fixture()
        conn.execute("DELETE FROM app_settings")
        report = hv.verify_connection(conn)
        self.assertIsNone(report["chain_id"])
        for table in hv.TABLES:
            self.assertEqual(report["tables"][table]["breaks"], [{"id": 1, "reason": "genesis_mismatch"}])
            self.assertFalse(report["tables"][table]["genesis_link"])


class DetectionTest(unittest.TestCase):
    """Edits made with raw SQLite after dropping the guards, on a copy."""

    def setUp(self):
        self.chain_id = "5f0e1d2c3b4a69788796a5b4c3d2e1f0"  # the fixture's
        self.conn = load_fixture()
        drop_guards(self.conn, "finding_history")
        self.conn.execute("DELETE FROM finding_history")
        self.head = append_raw(self.conn, "finding_history", [finding_row(n) for n in range(1, 21)],
                               self.chain_id)

    def table(self, anchors=()):
        report = hv.verify_connection(self.conn, anchors)
        return report, report["tables"]["finding_history"]

    def test_a_clean_chain_with_its_head_as_anchor_is_ok(self):
        report, data = self.table([hv.make_anchor("finding_history", *self.head)])
        self.assertEqual((report["result"], data["state"]), ("ok", "ok"))
        self.assertEqual(report["anchors"][0]["result"], "on_chain")

    def test_an_edited_row_is_named_and_the_walk_continues(self):
        self.conn.execute("UPDATE finding_history SET note = 'rewritten' WHERE id = 10")
        report, data = self.table()
        self.assertEqual(report["result"], "broken")
        self.assertEqual(data["breaks"], [{"id": 10, "reason": "row_hash_mismatch"}])
        self.assertEqual(data["head"]["head_id"], 20)

    def test_a_deleted_middle_row_is_a_gap(self):
        self.conn.execute("DELETE FROM finding_history WHERE id = 7")
        _, data = self.table()
        self.assertEqual(data["breaks"], [{"id": 8, "reason": "id_gap"}])

    def test_reordered_rows_break_the_links(self):
        self.conn.execute("UPDATE finding_history SET id = -1 WHERE id = 5")
        self.conn.execute("UPDATE finding_history SET id = 5 WHERE id = 6")
        self.conn.execute("UPDATE finding_history SET id = 6 WHERE id = -1")
        _, data = self.table()
        self.assertEqual(data["state"], "broken")
        self.assertEqual([b["id"] for b in data["breaks"]], [5, 6, 7])
        self.assertTrue(all(b["reason"] == "prev_hash_mismatch" for b in data["breaks"]))

    def test_a_truncated_tail_is_found_by_its_anchor(self):
        recorded = hv.make_anchor("finding_history", *self.head)
        self.conn.execute("DELETE FROM finding_history WHERE id > 15")
        report, data = self.table([recorded])
        self.assertEqual(data["state"], "ok")  # consistent on its own
        self.assertEqual(report["anchors"][0]["result"], "beyond_head")
        self.assertEqual(report["result"], "anchor_not_on_chain")
        # Normal use goes on and the head id passes the recorded one.
        append_raw(self.conn, "finding_history", [finding_row(n) for n in range(100, 110)], self.chain_id)
        report, data = self.table([recorded])
        self.assertEqual((data["state"], data["head"]["head_id"]), ("ok", 25))
        self.assertEqual(report["anchors"][0]["result"], "not_on_chain")

    def test_a_recomputed_rewrite_verifies_but_misses_the_anchor(self):
        recorded = hv.make_anchor("finding_history", *self.head)
        rows = self.conn.execute(hv.select_sql("finding_history"), (0,)).fetchall()
        self.conn.execute("DELETE FROM finding_history")
        names = hv.column_names("finding_history")
        edited = [dict(zip(names, row[1:1 + len(names)])) for row in rows]
        edited[3]["note"] = "rewritten"
        append_raw(self.conn, "finding_history", edited, self.chain_id)
        report, data = self.table([recorded])
        self.assertEqual(data["state"], "ok")
        self.assertEqual(report["anchors"][0]["result"], "not_on_chain")

    def test_anchors_from_another_chain_or_before_the_first_row(self):
        genesis = hv.genesis("finding_history", self.chain_id)
        anchors = [hv.make_anchor("finding_history", 0, genesis),
                   hv.make_anchor("finding_history", *self.head, chain="cd" * 16),
                   hv.make_anchor("finding_history", 3, "00" * 48)]
        report, _ = self.table(anchors)
        self.assertEqual([a["result"] for a in report["anchors"]], ["on_chain", "not_on_chain", "not_on_chain"])
        self.assertEqual(report["anchors"][1]["reason"], "other_chain")

    def test_breaks_are_listed_up_to_a_limit_with_the_total(self):
        self.conn.execute("UPDATE finding_history SET note = 'x'")
        result = hv.walk("finding_history", self.conn.execute(hv.select_sql("finding_history"), (0,)),
                         0, hv.genesis("finding_history", self.chain_id), max_breaks=3)
        self.assertEqual((len(result["breaks"]), result["breaks_total"]), (3, 20))


def append_newer_format(conn, table, count):
    """Rows as a newer build would append them: hash_v 2, linked, not format 1."""
    head_id, prev = conn.execute(f"SELECT id, row_hash FROM {table} ORDER BY id DESC LIMIT 1").fetchone()
    names = hv.column_names(table)
    for row_id in range(head_id + 1, head_id + 1 + count):
        row = finding_row(row_id)
        digest = hashlib.sha384(bytes.fromhex(prev) + f"format 2 row {row_id}".encode()).hexdigest()
        conn.execute(
            f"INSERT INTO {table} (id, {', '.join(names)}, hash_v, prev_hash, row_hash) "
            f"VALUES ({', '.join('?' * (len(names) + 4))})",
            (row_id, *[row[n] for n in names], 2, prev, digest))
        prev = digest
    return head_id + count, prev


class UnknownFormatTest(unittest.TestCase):
    """Rows of a format this build does not know are acceptable only as a
    tail (a newer build appended them); they never hide a change."""

    def setUp(self):
        self.chain_id = "5f0e1d2c3b4a69788796a5b4c3d2e1f0"  # the fixture's
        self.conn = load_fixture()
        drop_guards(self.conn, "finding_history")
        self.conn.execute("DELETE FROM finding_history")
        self.head = append_raw(self.conn, "finding_history", [finding_row(n) for n in range(1, 21)],
                               self.chain_id)

    def table(self, anchors=()):
        report = hv.verify_connection(self.conn, anchors)
        return report, report["tables"]["finding_history"]

    def stored(self, row_id):
        return self.conn.execute("SELECT row_hash FROM finding_history WHERE id = ?", (row_id,)).fetchone()[0]

    def test_the_format_is_inside_the_hashed_bytes(self):
        self.assertIn(b'"v":1', hv.canonical("finding_history", 1, finding_row(1)))

    def test_changing_only_hash_v_on_a_middle_row_is_a_break(self):
        self.conn.execute("UPDATE finding_history SET hash_v = 2 WHERE id = 10")
        report, data = self.table()
        self.assertEqual((report["result"], data["state"]), ("broken", "broken"))
        self.assertEqual(data["breaks"], [{"id": 10, "reason": "hash_v_mismatch"}])
        self.assertEqual(data["unverified"], 0)

    def test_changing_only_hash_v_on_the_last_row_is_a_break(self):
        self.conn.execute("UPDATE finding_history SET hash_v = 99 WHERE id = 20")
        _, data = self.table()
        self.assertEqual((data["breaks"], data["unverified"]), ([{"id": 20, "reason": "hash_v_mismatch"}], 0))

    def test_an_edit_hidden_behind_an_unknown_format_is_broken(self):
        self.conn.execute("UPDATE finding_history SET note = 'rewritten', hash_v = 99 WHERE id = 10")
        recorded = hv.make_anchor("finding_history", 20, self.stored(20))
        before = hv.make_anchor("finding_history", 9, self.stored(9))
        report, data = self.table([recorded, before])
        self.assertEqual((report["result"], data["state"]), ("broken", "broken"))
        self.assertEqual((data["unverified"], data["first_unverified_id"]), (1, 10))
        self.assertEqual(data["breaks_total"], 10)  # rows 11 to 20
        self.assertEqual(data["breaks"][0], {"id": 11, "reason": "known_format_after_unverified"})
        self.assertEqual([a["result"] for a in report["anchors"]], ["unverifiable", "on_chain"])
        self.assertEqual(hv.exit_code(report), 1)

    def test_a_newer_builds_tail_is_unverified_not_broken(self):
        head_id, _ = append_newer_format(self.conn, "finding_history", 3)
        report, data = self.table()
        self.assertEqual((report["result"], data["state"]), ("unverified", "unverified"))
        self.assertEqual((data["unverified"], data["breaks_total"], data["first_unverified_id"]), (3, 0, 21))
        self.assertEqual(data["head"]["head_id"], head_id)
        self.assertEqual(hv.exit_code(report), 3)

    def test_anchors_in_or_after_the_tail_are_not_on_the_chain(self):
        append_newer_format(self.conn, "finding_history", 3)
        anchors = [hv.make_anchor("finding_history", 20, self.stored(20)),   # last format 1 row
                   hv.make_anchor("finding_history", 21, self.stored(21)),   # first unknown row
                   hv.make_anchor("finding_history", 23, self.stored(23)),   # the head
                   hv.make_anchor("finding_history", 22, "0" * 96),
                   hv.make_anchor("finding_history", 24, self.stored(23))]
        report, _ = self.table(anchors)
        self.assertEqual([a["result"] for a in report["anchors"]],
                         ["on_chain", "unverifiable", "unverifiable", "not_on_chain", "beyond_head"])
        self.assertEqual(report["result"], "anchor_not_on_chain")
        report, _ = self.table(anchors[:3])
        self.assertEqual((report["result"], report["ok"]), ("unverified", False))

    def test_a_known_row_after_the_tail_breaks(self):
        """What a rollback to this build would append after a newer build's rows."""
        append_newer_format(self.conn, "finding_history", 2)
        append_raw(self.conn, "finding_history", [finding_row(30)], self.chain_id)
        _, data = self.table()
        self.assertEqual(data["state"], "broken")
        self.assertEqual(data["breaks"], [{"id": 23, "reason": "known_format_after_unverified"}])


class SafeTextTest(unittest.TestCase):
    """Stored text is escaped before a person reads it."""

    def test_every_character_that_acts_on_a_terminal_is_escaped(self):
        bs = chr(92)
        for code in (0x00, 0x07, 0x0A, 0x0D, 0x1B, 0x7F, 0x85, 0x9B, 0x2028, 0x2029, 0x202A, 0x202E,
                     0x2066, 0x2069, 0x200E, 0x200F, 0x061C, 0xDCFF):
            with self.subTest(code=hex(code)):
                self.assertEqual(hv.safe_text("a" + chr(code) + "b"), "a" + bs + "u%04x" % code + "b")
        self.assertEqual(hv.safe_text("C:" + bs + "x"), "C:" + bs + bs + "x")
        ordinary = "Caf" + chr(0xE9) + " " + chr(0x1F600) + " e" + chr(0x301) + " 2001:db8::1"
        self.assertEqual(hv.safe_text(ordinary), ordinary)
        self.assertEqual(hv.safe_text(42), "42")

    def test_shapes_do_not_accept_a_trailing_line_break(self):
        self.assertTrue(hv.valid_chain_id("ab" * 16))
        self.assertFalse(hv.valid_chain_id("ab" * 16 + chr(10)))
        self.assertTrue(hv.valid_hash("ab" * 48))
        self.assertFalse(hv.valid_hash("ab" * 48 + chr(10)))
        with self.assertRaises(ValueError):
            hv.make_anchor("finding_history", 1, "ab" * 48, chain="ab" * 16 + chr(27))

    def test_malformed_stored_values_are_escaped_and_named(self):
        conn = load_fixture()
        drop_guards(conn, "finding_history")
        odd = "2026" + chr(27) + "[2J" + chr(0x202E)
        conn.execute("UPDATE finding_history SET at = ? WHERE id = 1", (odd,))
        conn.execute("UPDATE finding_history SET row_hash = 'short' || char(10) WHERE id = 5")
        data = hv.verify_connection(conn)["tables"]["finding_history"]
        self.assertEqual(data["malformed"], ["head_hash", "first_at"])
        self.assertEqual(data["first_at"], hv.safe_text(odd))
        self.assertEqual(data["head"]["head_hash"], "short" + chr(92) + "u000a")
        self.assertEqual([b["reason"] for b in data["breaks"]], ["row_hash_mismatch", "row_hash_mismatch"])

    def test_text_that_is_not_utf8_breaks_instead_of_stopping_the_walk(self):
        conn = load_fixture()
        drop_guards(conn, "finding_history")
        conn.execute("UPDATE finding_history SET note = CAST(X'4bff28' AS TEXT) WHERE id = 3")
        data = hv.verify_connection(conn)["tables"]["finding_history"]
        self.assertEqual(data["breaks"], [{"id": 3, "reason": "row_hash_mismatch"}])
        self.assertIs(conn.text_factory, str)


class AnchorParsingTest(unittest.TestCase):
    def test_log_lines_and_triples(self):
        digest = "ab" * 48
        lines = [
            f"2026-12-11 10:00:00,000 [INFO] app.history: history-head chain={'cd' * 16} "
            f"table=finding_history id=12 hash={digest}",
            "2026-12-11 10:00:00,000 [INFO] app.main: Starting",
            f"benign_rule_versions:3:{digest.upper()}",
            "",
        ]
        anchors = hv.parse_anchor_lines(lines)
        self.assertEqual(anchors, [
            {"table": "finding_history", "id": 12, "hash": digest, "chain": "cd" * 16},
            {"table": "benign_rule_versions", "id": 3, "hash": digest, "chain": None},
        ])

    def test_bad_anchors_are_refused_with_a_reason(self):
        for text in ("events:1:" + "ab" * 48, "finding_history:x:" + "ab" * 48,
                     "finding_history:1:abc", "finding_history:-1:" + "ab" * 48, "nope"):
            with self.subTest(text):
                with self.assertRaises(ValueError):
                    hv.parse_anchor(text)


if __name__ == "__main__":
    unittest.main()

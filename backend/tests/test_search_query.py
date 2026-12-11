"""The search box's text becomes a safe full-text query.

User text never reaches SQLite's full-text MATCH as syntax: every term is a
quoted string, a trailing star becomes a prefix outside the quotes, terms
without a letter or digit are dropped and reported, and an input without a
usable term runs no search.  The cases and their results are the reference
builder's (critique M6), run against the same five documents with the
tokenizer the index uses.
"""
import random
import re
import sqlite3
import unittest

from app import search

BS = chr(92)
NUL = chr(0)

DOCS = [
    "Process Command Line: C:%sWindows%sSystem32%scmd.exe /c whoami /all" % (BS, BS, BS),
    "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
    "Source Address: 192.168.1.10 Source Port: 54321",
    "QueryName: evil-c2.example.net",
    "Invoke-Mimikatz -DumpCreds svc_backup",
]

NO_TOKEN = "ignored %r: no letter or digit"

# (user text, MATCH expression or None, matching document numbers, notes)
CASES = [
    ("cmd.exe /c", '"cmd.exe" AND "/c"', [1], []),
    ("whoami --", '"whoami"', [1], [NO_TOKEN % "--"]),
    ("-enc", '"-enc"', [2], []),
    ("powersh*", '"powersh" *', [2], []),
    ("Invoke-Mimi*", '"Invoke-Mimi" *', [5], []),
    ("192.168.1.1", '"192.168.1.1"', [], []),
    ("192.168.1.1*", '"192.168.1.1" *', [3], []),
    ('"cmd.exe /c" whoami', '"cmd.exe /c" AND "whoami"', [1], []),
    ('"cmd.exe /c', '"cmd.exe /c"', [1], []),
    ("a* b", '"a" AND "b"', [],
     ["prefix on 'a' needs 3 characters; searched as a whole word"]),
    ("/ - --", None, None, [NO_TOKEN % "/", NO_TOKEN % "-", NO_TOKEN % "--"]),
    ("", None, None, []),
    ('"', None, None, []),
    ("NEAR(a b) OR c:x", '"NEAR(a" AND "b)" AND "OR" AND "c:x"', [], []),
    ("evil-c2.example.net", '"evil-c2.example.net"', [4], []),
    ('x" OR "y', '"x" AND "OR" AND "y"', [], []),
    ("body:cmd AND NOT whoami", '"body:cmd" AND "AND" AND "NOT" AND "whoami"', [], []),
    ("c:%swindows%ssys*" % (BS, BS), '"c:%swindows%ssys" *' % (BS, BS), [1], []),
]

# The only shape the builder may emit: quoted terms (no quote or NUL inside),
# each optionally followed by " *", joined by " AND ".
_TERM = '"[^"' + NUL + ']*"(?: [*])?'
SAFE_EXPRESSION = re.compile("^" + _TERM + "(?: AND " + _TERM + ")*$")


def index():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE VIRTUAL TABLE f USING fts5(body, tokenize='unicode61 remove_diacritics 2')"
    )
    for number, doc in enumerate(DOCS, 1):
        conn.execute("INSERT INTO f (rowid, body) VALUES (?, ?)", (number, doc))
    return conn


class ReferenceCasesTest(unittest.TestCase):
    def setUp(self):
        self.conn = index()
        self.addCleanup(self.conn.close)

    def test_every_reference_case(self):
        for text, expected, documents, notes in CASES:
            with self.subTest(text=text):
                expression, got_notes = search.build_match(text)
                self.assertEqual(expression, expected)
                self.assertEqual(got_notes, notes)
                if expression is None:
                    continue
                rows = self.conn.execute(
                    "SELECT rowid FROM f WHERE f MATCH ? ORDER BY rowid", (expression,)
                ).fetchall()
                self.assertEqual([row[0] for row in rows], documents)

    def test_none_is_no_search(self):
        self.assertEqual(search.build_match(None), (None, []))


class LimitsTest(unittest.TestCase):
    def test_at_most_sixteen_terms(self):
        expression, notes = search.build_match(" ".join("w%d" % n for n in range(20)))
        self.assertEqual(expression.count(" AND "), search.MAX_TERMS - 1)
        self.assertIn('"w15"', expression)
        self.assertNotIn('"w16"', expression)
        self.assertEqual(notes, ["only the first 16 terms are used"])

    def test_input_is_cut_to_512_characters(self):
        expression, _notes = search.build_match("a" * 600)
        self.assertEqual(expression, '"%s"' % ("a" * search.MAX_CHARS))

    def test_nul_and_quotes_inside_a_term_become_spaces(self):
        expression, _notes = search.build_match("ab" + NUL + "cd")
        self.assertEqual(expression, '"ab cd"')
        expression, _notes = search.build_match('ab"cd')
        self.assertEqual(expression, '"ab cd"')

    def test_prefix_counts_letters_and_digits_across_the_term(self):
        self.assertEqual(search.build_match("1.2.3*"), ('"1.2.3" *', []))
        self.assertEqual(search.build_match('"ab"*')[0], '"ab"')
        self.assertEqual(search.build_match('"abc def"*'), ('"abc def" *', []))


class NoSyntaxReachesMatchTest(unittest.TestCase):
    """Whatever the user types, MATCH sees quoted strings, stars and AND only."""

    HOSTILE = [
        'NEAR("a" "b", 2)', "a OR b", "a NOT b", "-a", "a + b", "body : x", "{body}: x",
        "^start", "(", ")", "((a)", '"""', '""a""', '"a" "b', "*", "**", "*a", "a**",
        "AND", "OR NOT", "x" + NUL + '"' + NUL, "col:val*", "'quoted'", "a:b:c",
        BS + '"' + BS, "%_[]", "%sber stra%se" % (chr(0xFC), chr(0xDF)), "c:" + BS + "windows" + BS,
        "rank:bm25", "events_fts:x", "a" + chr(0x3000) + "b",
    ]

    def setUp(self):
        self.conn = index()
        self.addCleanup(self.conn.close)

    def check(self, text):
        expression, notes = search.build_match(text)
        self.assertIsInstance(notes, list)
        if expression is None:
            return
        self.assertRegex(expression, SAFE_EXPRESSION)
        # Runs as a query; a syntax error would raise here.
        self.conn.execute("SELECT rowid FROM f WHERE f MATCH ?", (expression,)).fetchall()

    def test_hostile_inputs(self):
        for text in self.HOSTILE:
            with self.subTest(text=text):
                self.check(text)

    def test_random_inputs_from_query_syntax_characters(self):
        alphabet = ['"', "*", "(", ")", ":", "^", "+", "-", "{", "}", " ", " ", NUL, BS,
                    "a", "b", "1", "AND", "OR", "NOT", "NEAR", ",", ".", "_", chr(0xE9)]
        rng = random.Random(20261211)
        for _ in range(400):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
            with self.subTest(text=text):
                self.check(text)


if __name__ == "__main__":
    unittest.main()

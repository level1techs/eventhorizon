"""The offline history verifier, run as an examiner would run it.

The command is one file that needs only the standard library: it is run
here as ``python -I -S history_verify.py`` (no site packages, no app
package on the path).  On a copy it opens the file as immutable, so the
evidence directory and the file's digest stay as they were, and it refuses
a copy with a non-empty write-ahead log beside it, whose newest rows it
would silently miss.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from app import history_verify as hv
from tests.test_history_chain import (FIXTURE, FIXTURE_HEADS, append_newer_format, append_raw,
                                      drop_guards, finding_row)

SCRIPT = Path(hv.__file__).resolve()


def digest(path):
    return hashlib.sha384(Path(path).read_bytes()).hexdigest()


class VerifyCommandTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.evidence = Path(self.tmp.name) / "evidence"
        self.evidence.mkdir()
        self.db = self.evidence / "copy.db"
        self.write_fixture(self.db)

    def write_fixture(self, path, edit=None):
        conn = sqlite3.connect(path, isolation_level=None)
        conn.executescript(FIXTURE.read_text(encoding="ascii"))
        if edit:
            edit(conn)
        conn.close()

    def run_command(self, *args):
        return subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def test_a_copy_verifies_and_nothing_beside_it_changes(self):
        before = (sorted(os.listdir(self.evidence)), digest(self.db))
        result = self.run_command(self.db)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((sorted(os.listdir(self.evidence)), digest(self.db)), before)
        self.assertEqual(sorted(os.listdir(self.evidence)), ["copy.db"])
        out = result.stdout
        self.assertIn("Result: ok", out)
        self.assertIn("Opened    immutable=1; beside the file: no -wal, no -shm", out)
        self.assertIn("(after the run, unchanged)", out)
        self.assertIn(FIXTURE_HEADS["finding_history"][1], out)
        self.assertIn(hv.CLAIMS, out)

    def test_json_carries_the_examiners_facts(self):
        anchor = "finding_history:%d:%s" % FIXTURE_HEADS["finding_history"]
        result = self.run_command(self.db, "--json", "--anchor", anchor)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["tool"]["name"], "eh-history-verify")
        self.assertEqual(report["tool"]["format_versions"], [1])
        self.assertEqual(report["file"]["sha384_before"], digest(self.db))
        self.assertTrue(report["file"]["unchanged"])
        self.assertEqual((report["file"]["open_mode"], report["file"]["wal_present"]), ("immutable=1", False))
        self.assertEqual(report["verified_from"], "genesis")
        self.assertEqual(report["anchors"][0]["result"], "on_chain")
        self.assertEqual(report["tables"]["benign_rule_versions"]["head"],
                         {"head_id": FIXTURE_HEADS["benign_rule_versions"][0],
                          "head_hash": FIXTURE_HEADS["benign_rule_versions"][1]})
        self.assertEqual(report["claims"], hv.CLAIMS)

    def test_a_non_empty_wal_beside_the_copy_is_refused(self):
        (self.evidence / "copy.db-wal").write_bytes(bytes([0x37, 0x7F, 0x06, 0x82]) + bytes(60))
        before = (sorted(os.listdir(self.evidence)), digest(self.db))
        result = self.run_command(self.db)
        self.assertEqual(result.returncode, 3)
        self.assertIn("VACUUM INTO", result.stderr)
        self.assertIn("--live", result.stderr)
        self.assertEqual((sorted(os.listdir(self.evidence)), digest(self.db)), before)

    def test_an_empty_wal_is_not_a_reason_to_refuse(self):
        (self.evidence / "copy.db-wal").write_bytes(b"")
        result = self.run_command(self.db)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_live_mode_reads_a_running_database(self):
        live = Path(self.tmp.name) / "live.db"
        self.write_fixture(live)
        writer = sqlite3.connect(live, isolation_level=None)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        drop_guards(writer, "finding_history")
        append_raw(writer, "finding_history", [finding_row(50)], "5f0e1d2c3b4a69788796a5b4c3d2e1f0")
        self.assertEqual(self.run_command(live).returncode, 3)  # rows still in the -wal
        result = self.run_command(live, "--live", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["tables"]["finding_history"]["head"]["head_id"], 6)
        self.assertEqual((report["file"]["open_mode"], report["file"]["sha384_before"]), ("mode=ro", None))

    def test_exit_codes(self):
        broken = Path(self.tmp.name) / "broken.db"

        def edit(conn):
            drop_guards(conn, "benign_rule_versions")
            conn.execute("UPDATE benign_rule_versions SET note = 'edited' WHERE id = 2")

        self.write_fixture(broken, edit)
        result = self.run_command(broken)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("row 2: row_hash_mismatch", result.stdout)

        head_id, head_hash = FIXTURE_HEADS["finding_history"]
        result = self.run_command(self.db, "--anchor", f"finding_history:{head_id + 1}:{head_hash}")
        self.assertEqual(result.returncode, 2)
        self.assertIn("beyond_head", result.stdout)
        result = self.run_command(self.db, "--anchor", "finding_history:2:" + "0" * 96)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.run_command(self.db, "--anchor", "nonsense").returncode, 3)
        self.assertEqual(self.run_command(Path(self.tmp.name) / "absent.db").returncode, 3)
        self.assertEqual(self.run_command().returncode, 3)

    def test_rows_in_an_unknown_format_cannot_be_read(self):
        newer = Path(self.tmp.name) / "newer.db"

        def edit(conn):
            drop_guards(conn, "finding_history")
            append_newer_format(conn, "finding_history", 2)

        self.write_fixture(newer, edit)
        result = self.run_command(newer)
        self.assertEqual(result.returncode, 3)
        self.assertIn("finding_history: unverified", result.stdout)

    def test_a_changed_format_version_is_a_break(self):
        changed = Path(self.tmp.name) / "changed.db"

        def edit(conn):
            drop_guards(conn, "finding_history")
            conn.execute("UPDATE finding_history SET hash_v = 2 WHERE id = 3")

        self.write_fixture(changed, edit)
        result = self.run_command(changed)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("row 3: hash_v_mismatch", result.stdout)

    def test_a_database_without_history_is_refused(self):
        bare = Path(self.tmp.name) / "bare.db"
        sqlite3.connect(bare).execute("CREATE TABLE events (id INTEGER PRIMARY KEY)").connection.close()
        result = self.run_command(bare)
        self.assertEqual(result.returncode, 3)
        self.assertIn("no triage history", result.stderr)

    def assert_terminal_safe(self, text):
        unsafe = {chr(code) for code in hv._UNSAFE} - {chr(10)}
        self.assertEqual([hex(ord(ch)) for ch in text if ch in unsafe], [])
        self.assertEqual([line for line in text.splitlines() if line.startswith("Result:")],
                         ["Result: broken"])

    def test_stored_text_cannot_write_to_the_terminal(self):
        tampered = Path(self.tmp.name) / "tampered.db"
        esc, rlo, bs = chr(27), chr(0x202E), chr(92)
        first = "2026-12-11T09:00:00.000000Z" + esc + "[2J" + rlo + "evil"
        last = "x" + chr(10) + "Result: ok" + chr(0x2028) + "y"

        def edit(conn):
            drop_guards(conn, "finding_history")
            conn.execute("UPDATE finding_history SET at = ? WHERE id = 1", (first,))
            conn.execute("UPDATE finding_history SET at = ? WHERE id = 5", (last,))

        self.write_fixture(tampered, edit)
        result = self.run_command(tampered)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assert_terminal_safe(result.stdout)
        line = next(line for line in result.stdout.splitlines() if line.startswith("  rows 5,"))
        self.assertEqual(line, (
            "  rows 5, first at 2026-12-11T09:00:00.000000Z" + bs + "u001b[2J" + bs + "u202eevil (malformed), "
            "last at x" + bs + "u000aResult: ok" + bs + "u2028y (malformed)"))

    def test_a_malformed_hash_is_flagged(self):
        tampered = Path(self.tmp.name) / "tampered.db"
        bad = "not-a-hash" + chr(27) + "[31m"

        def edit(conn):
            drop_guards(conn, "benign_rule_versions")
            conn.execute("UPDATE benign_rule_versions SET row_hash = ? WHERE id = 3", (bad,))

        self.write_fixture(tampered, edit)
        result = self.run_command(tampered)
        self.assertEqual(result.returncode, 1)
        self.assert_terminal_safe(result.stdout)
        self.assertIn("  head id 3, hash not-a-hash" + chr(92) + "u001b[31m (malformed)", result.stdout)
        result = self.run_command(tampered, "--json")
        self.assertTrue(result.stdout.isascii())
        data = json.loads(result.stdout)["tables"]["benign_rule_versions"]
        self.assertEqual(data["malformed"], ["head_hash"])
        self.assertEqual(data["head"]["head_hash"], hv.safe_text(bad))
        self.assertEqual(json.loads(result.stdout)["tables"]["finding_history"]["malformed"], [])

    def test_a_chain_id_with_a_line_break_is_malformed_and_escaped(self):
        tampered = Path(self.tmp.name) / "tampered.db"

        def edit(conn):
            conn.execute("UPDATE app_settings SET value = value || char(10) || 'Result: ok'")

        self.write_fixture(tampered, edit)
        result = self.run_command(tampered)
        self.assertEqual(result.returncode, 1)
        self.assert_terminal_safe(result.stdout)
        self.assertIn('Chain id  MISSING OR MALFORMED (stored: "5f0e1d2c3b4a69788796a5b4c3d2e1f0'
                      + chr(92) + 'u000aResult: ok")', result.stdout)

    def test_saved_log_lines_are_anchors(self):
        head_id, head_hash = FIXTURE_HEADS["finding_history"]
        lines = Path(self.tmp.name) / "heads.log"
        lines.write_text(
            "2026-12-11 09:00:00,000 [INFO] app.main: Starting\n"
            f"2026-12-11 09:00:01,000 [INFO] app.history: history-head "
            f"chain=5f0e1d2c3b4a69788796a5b4c3d2e1f0 table=finding_history id={head_id} hash={head_hash}\n"
            f"2026-12-11 10:00:01,000 [INFO] app.history: history-head "
            f"chain=5f0e1d2c3b4a69788796a5b4c3d2e1f0 table=finding_history id={head_id} hash={head_hash}\n",
            encoding="utf-8")
        result = self.run_command(self.db, "--anchors-file", lines, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([a["result"] for a in json.loads(result.stdout)["anchors"]], ["on_chain"])

    def test_the_module_form_matches_the_file_form(self):
        copy = Path(self.tmp.name) / "copy2.db"
        shutil.copy(self.db, copy)
        module = subprocess.run([sys.executable, "-m", "app.history_verify", str(copy), "--json"],
                                capture_output=True, text=True, timeout=30,
                                cwd=str(SCRIPT.parent.parent))
        self.assertEqual(module.returncode, 0, module.stderr)
        self.assertEqual(json.loads(module.stdout)["tables"], json.loads(
            self.run_command(copy, "--json").stdout)["tables"])


if __name__ == "__main__":
    unittest.main()

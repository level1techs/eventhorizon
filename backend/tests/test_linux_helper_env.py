"""The Linux helper hands the token to Python only through the environment.

During verification the token used to sit on python3 command lines, where
every local user can read it (ps, /proc/<pid>/cmdline) and where snoopy,
which step 2 of the same script installs, logs every exec. The fix runs each
helper as `( export EH_COLLECTOR_TOKEN=...; exec python3 - ... )`: the token
is in that child's environment only, and nothing outlives the subshell.

These tests run the rendered functions with a stub python3 that records its
arguments and environment, under `bash` and under `bash --posix` (POSIX mode
keeps `VAR=value function` assignments exported, which was the trap).
"""
import http.server
import json
import os
import pty
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from app.linux_helper import TOKEN_CHECK_PY, VERIFY_POLL_PY, VERIFY_POST_PY, generate_linux_script

TOKEN = "tok-ENV.only_marker"
BASH = shutil.which("bash")

STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "$EH_STUB_LOG.argv"
printf '%s\\n' "${EH_COLLECTOR_TOKEN:-<unset>}" >> "$EH_STUB_LOG.env"
cat > /dev/null
exit 0
"""


def function_source(script, name):
    """A bash function whose body ends with a PYEOF heredoc."""
    start = script.index(name + "() {\n")
    end = script.index("\nPYEOF\n}\n", start) + len("\nPYEOF\n}\n")
    return script[start:end]


@unittest.skipUnless(BASH, "bash is not installed")
class TokenOnlyInTheEnvironmentTest(unittest.TestCase):
    def setUp(self):
        self.script = generate_linux_script(collector_ip="192.0.2.10", token=TOKEN)
        self.tmp = tempfile.TemporaryDirectory()
        stubs = Path(self.tmp.name, "bin")
        stubs.mkdir()
        python3 = stubs / "python3"
        python3.write_text(STUB, encoding="utf-8")
        python3.chmod(stat.S_IRWXU)
        self.log = os.path.join(self.tmp.name, "calls")
        self.env = dict(os.environ, PATH=str(stubs) + os.pathsep + os.environ.get("PATH", ""),
                        EH_STUB_LOG=self.log)
        self.env.pop("EH_COLLECTOR_TOKEN", None)

    def tearDown(self):
        self.tmp.cleanup()

    def run_functions(self, *bash_args):
        program = "\n".join([
            "set -eu",
            "COLLECTOR_URL='http://192.0.2.10:8000/api/v1/events/ingest'",
            "COLLECTOR_TOKEN='" + TOKEN + "'",
            "LOCAL_HOSTNAME='host1'",
            function_source(self.script, "probe_post"),
            function_source(self.script, "probe_poll"),
            "probe_post",
            "probe_poll 123e4567-e89b-12d3-a456-426614174000",
            # Nothing may be left exported for the commands that follow.
            'echo "after=${EH_COLLECTOR_TOKEN:-unset}"',
            "env > \"$EH_STUB_LOG.child-env\"",
        ])
        return subprocess.run([BASH, *bash_args, "-c", program], env=self.env,
                              capture_output=True, text=True, timeout=60)

    def check(self, *bash_args):
        result = self.run_functions(*bash_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("after=unset", result.stdout)
        argv = Path(self.log + ".argv").read_text().splitlines()
        envs = Path(self.log + ".env").read_text().splitlines()
        self.assertEqual(len(argv), 2)
        self.assertEqual(argv[0], "- http://192.0.2.10:8000/api/v1/events/ingest host1")
        self.assertEqual(argv[1], "- http://192.0.2.10:8000/api/v1/events/ingest host1 "
                                  "123e4567-e89b-12d3-a456-426614174000")
        for line in argv:
            self.assertNotIn(TOKEN, line)
        self.assertEqual(envs, [TOKEN, TOKEN])
        self.assertNotIn(TOKEN, Path(self.log + ".child-env").read_text())

    def test_bash(self):
        self.check()

    def test_bash_posix_mode(self):
        self.check("--posix")


class _FakeIngest(http.server.BaseHTTPRequestHandler):
    """Accepts probe lookups carrying the right token, like the collector."""

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_response(401)
            self.end_headers()
            return
        ok = "probe_lookup" in body and body.get("source_computer") == "host1"
        self.send_response(200 if ok else 400)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "ok", "found": false}')

    def log_message(self, *args):  # keep test output quiet
        pass


@unittest.skipUnless(BASH and shutil.which("python3"), "bash and python3 are needed")
class PreflightTokenCheckTest(unittest.TestCase):
    def setUp(self):
        self.server = http.server.HTTPServer(("127.0.0.1", 0), _FakeIngest)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:%d/api/v1/events/ingest" % self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def token_check(self, token):
        script = generate_linux_script(collector_ip="192.0.2.10", token=TOKEN)
        program = "\n".join([
            "COLLECTOR_URL='" + self.url + "'",
            "COLLECTOR_TOKEN='" + token + "'",
            "LOCAL_HOSTNAME='host1'",
            function_source(script, "token_check"),
            "token_check",
        ])
        env = {k: v for k, v in os.environ.items() if k != "EH_COLLECTOR_TOKEN"}
        return subprocess.run([BASH, "-c", program], env=env, capture_output=True,
                              text=True, timeout=60)

    def test_the_right_token_passes(self):
        result = self.token_check(TOKEN)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_rejected_token_exits_3(self):
        result = self.token_check("tok-wrong")
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("rejected the ingest token", result.stderr)

    def test_preflight_runs_the_check_before_anything_changes(self):
        script = generate_linux_script(collector_ip="192.0.2.10", token=TOKEN)
        preflight = script[script.index("preflight() {"):script.index("# Rollback scaffolding")]
        self.assertLess(preflight.index("health_check ||"), preflight.index("token_check || token_check_rc=$?"))
        self.assertIn('if [ "$token_check_rc" -eq 3 ]; then', preflight)
        self.assertLess(script.index("\npreflight\n"), script.index("MUTATION_STARTED=1"))


def function_body(script, name):
    """Source of a plain bash function (no heredoc)."""
    start = script.index(name + "() {\n")
    end = script.index("\n}\n", start) + 3
    return script[start:end]


@unittest.skipUnless(BASH and shutil.which("python3"), "bash and python3 are needed")
class PromptForIngestTokenTest(unittest.TestCase):
    """The rejected/missing-key prompt: TTY only, validates before continuing."""

    def setUp(self):
        self.server = http.server.HTTPServer(("127.0.0.1", 0), _FakeIngest)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:%d/api/v1/events/ingest" % self.server.server_address[1]
        self.script = generate_linux_script(collector_ip="192.0.2.10", token=TOKEN)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def program(self, url=None):
        return "\n".join([
            "set -u",
            "COLLECTOR_URL='" + (url or self.url) + "'",
            "COLLECTOR_TOKEN='tok-wrong'",
            "LOCAL_HOSTNAME='host1'",
            "TOKEN_REQUIRED=1",
            function_body(self.script, "token_check"),
            function_body(self.script, "prompt_for_ingest_token"),
            "rc=0",
            "prompt_for_ingest_token || rc=$?",
            'echo "prompt_rc=$rc"',
            'echo "token=$COLLECTOR_TOKEN"',
        ])

    def env(self):
        return {k: v for k, v in os.environ.items() if k != "EH_COLLECTOR_TOKEN"}

    def run_with_pty(self, keys, program=None, timeout=30):
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            [BASH, "-c", program or self.program()],
            stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=self.env(),
        )
        os.close(slave)
        try:
            os.write(master, keys.encode())
            out, err = proc.communicate(timeout=timeout)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
        return proc.returncode, out, err

    def test_non_tty_prints_instructions_and_fails_without_blocking(self):
        result = subprocess.run(
            [BASH, "-c", self.program()], env=self.env(),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("prompt_rc=1", result.stdout)
        self.assertIn("token=tok-wrong", result.stdout)
        self.assertIn("Linux Helper -> Generate Script", result.stderr)
        self.assertIn("Ingest keys -> Show -> Copy", result.stderr)
        self.assertIn("No terminal is attached", result.stderr)
        self.assertIn("Nothing was changed", result.stderr)

    def test_pty_accepts_a_pasted_key(self):
        code, out, err = self.run_with_pty(TOKEN + "\n")
        self.assertEqual(code, 0, err)
        self.assertIn("prompt_rc=0", out)
        self.assertIn("token=" + TOKEN, out)
        self.assertIn("Linux Helper -> Generate Script", err)
        self.assertIn("Ingest keys -> Show -> Copy", err)
        self.assertIn("ingest token: accepted", out)

    def test_pty_rejects_a_bad_key_and_reprompts(self):
        code, out, err = self.run_with_pty("tok-pasted.first\n" + TOKEN + "\n")
        self.assertEqual(code, 0, err)
        self.assertIn("prompt_rc=0", out)
        self.assertIn("token=" + TOKEN, out)
        self.assertIn("That key was rejected, check you copied the full key and try again.", err)

    def test_pty_rejects_characters_outside_the_key_charset(self):
        code, out, err = self.run_with_pty("bad key!\n" + TOKEN + "\n")
        self.assertEqual(code, 0, err)
        self.assertIn("prompt_rc=0", out)
        self.assertIn("token=" + TOKEN, out)
        self.assertIn("characters an ingest key cannot contain", err)

    def test_pty_blank_input_aborts_without_changing_the_token(self):
        code, out, err = self.run_with_pty("\n")
        self.assertEqual(code, 0, err)
        self.assertIn("prompt_rc=1", out)
        self.assertIn("token=tok-wrong", out)
        self.assertIn("No key pasted; aborting. Nothing was changed.", err)

    def test_pty_connection_error_does_not_loop_for_another_key(self):
        code, out, err = self.run_with_pty(
            TOKEN + "\n",
            program=self.program(url="http://127.0.0.1:1/api/v1/events/ingest"),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("prompt_rc=1", out)
        self.assertIn("did not answer an ingest check", err)


class NoTokenOnCommandLinesTest(unittest.TestCase):
    def test_python_helpers_read_the_token_from_the_environment(self):
        for source in (VERIFY_POST_PY, VERIFY_POLL_PY, TOKEN_CHECK_PY):
            self.assertIn('token = os.environ.get("EH_COLLECTOR_TOKEN", "")', source)
            self.assertNotIn("sys.argv[4]", source)

    def test_no_command_line_in_the_script_carries_the_token(self):
        script = generate_linux_script(collector_ip="192.0.2.10", token=TOKEN)
        for line in script.splitlines():
            if "COLLECTOR_TOKEN" not in line:
                continue
            with self.subTest(line=line.strip()):
                self.assertNotRegex(line, r"\b(?:py3|python3|env|sudo|curl)\b.*COLLECTOR_TOKEN")

    def test_temp_files_are_removed_on_every_exit(self):
        script = generate_linux_script(collector_ip="192.0.2.10", token=TOKEN)
        self.assertIn('for tmp_file in "$TMP_SHIP" "$TMP_ENV" "$TMP_UNIT"; do', script)
        on_exit = script[script.index("on_exit() {"):]
        self.assertLess(on_exit.index("remove_temp_files"), on_exit.index("if [ \"$UNINSTALL_RUNNING\""))

    def test_the_script_says_to_delete_itself(self):
        script = generate_linux_script(collector_ip="192.0.2.10", token=TOKEN)
        self.assertIn("This script contains the collector's ingest token. Delete it now:", script)


if __name__ == "__main__":
    unittest.main()

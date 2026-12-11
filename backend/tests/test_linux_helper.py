"""Tests for the distro-aware Linux helper generator.

Run in the application image (python3 + bash are enough for these checks):

    docker run --rm \
      -v "$PWD/backend:/app" \
      --entrypoint python3 \
      windows-event-collector-eventhorizon -m unittest discover -s /app/tests -v
"""
import os
import py_compile
import subprocess
import tempfile
import unittest

from app.linux_helper import (
    SHIPPER_PY,
    TOKEN_CHECK_PY,
    VERIFY_POLL_PY,
    VERIFY_POST_PY,
    generate_linux_script,
)


class GeneratedScriptTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = generate_linux_script(
            collector_ip="192.0.2.10",
            collector_port="8000",
            token="test-token",
            profile="investigate",
            collector_hostname="collector.example",
            scheme="http",
        )

    def test_deterministic(self):
        again = generate_linux_script(
            collector_ip="192.0.2.10",
            collector_port="8000",
            token="test-token",
            profile="investigate",
            collector_hostname="collector.example",
            scheme="http",
        )
        self.assertEqual(self.script, again)

    def test_bash_syntax_both_profiles(self):
        for profile in ("baseline", "investigate"):
            script = generate_linux_script(
                collector_ip="192.0.2.10",
                collector_port="8000",
                token="test-token",
                profile=profile,
                collector_hostname="collector.example",
                scheme="http",
            )
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as handle:
                handle.write(script)
                path = handle.name
            try:
                result = subprocess.run(
                    ["bash", "-n", path], capture_output=True, text=True
                )
                self.assertEqual(
                    result.returncode, 0,
                    "bash -n failed for %s: %s" % (profile, result.stderr),
                )
            finally:
                os.unlink(path)

    def test_distro_gate_and_modes(self):
        self.assertIn("/etc/os-release", self.script)
        self.assertIn("DEBIAN_FAMILY", self.script)
        self.assertIn("--journald-only", self.script)
        self.assertIn("--uninstall", self.script)
        self.assertIn("--force", self.script)
        # Debian-only package commands must live behind the mode gate.
        debian_branch = self.script.split('echo "[2/5] Installing snoopy', 1)[1]
        self.assertIn("debconf-set-selections", debian_branch)
        self.assertIn("dpkg-reconfigure", debian_branch)

    def test_preflight_and_rollback(self):
        self.assertIn("sudo -n true", self.script)
        self.assertIn("/api/v1/health", self.script)
        self.assertIn(".eh-backup.", self.script)
        self.assertIn("trap on_exit EXIT", self.script)
        self.assertIn("print_uninstall_hint", self.script)
        self.assertIn("StateDirectoryMode=0700", self.script)
        self.assertIn("UMask=0077", self.script)
        self.assertIn("install_root -m 600", self.script)

    def test_closing_note_matches_what_the_collector_stores(self):
        # The collector stores every event it receives and no longer collapses
        # repeated ones; only explicit drop rules filter known noise.
        self.assertNotIn("repetition collapse", self.script)
        self.assertNotIn("first occurrence", self.script)
        self.assertIn("The collector stores every event it receives.", self.script)

    def test_shipper_periodic_flush_and_self_filter(self):
        self.assertIn("EH_INTERVAL", SHIPPER_PY)
        self.assertIn("SIGHUP", SHIPPER_PY)
        self.assertIn("SIGTERM", SHIPPER_PY)
        self.assertIn("eventhorizon-ship-journal.service", SHIPPER_PY)
        self.assertIn("_primary_ip", SHIPPER_PY)
        self.assertIn('["hostname", "-I"]', SHIPPER_PY)
        self.assertIn('["hostname", "-i"]', SHIPPER_PY)
        self.assertIn('"ip", "-4", "route", "get", "1.1.1.1"', SHIPPER_PY)
        self.assertIn("socket.gethostbyname", SHIPPER_PY)

    def test_onboarding_event_shape(self):
        self.assertIn('"event_id": 9001', VERIFY_POST_PY)
        self.assertIn('"priority": "6"', VERIFY_POST_PY)
        self.assertIn('"timestamp": now', VERIFY_POST_PY)
        self.assertIn("probe_lookup", VERIFY_POST_PY)
        self.assertIn("logger -t eventhorizon-onboarding", self.script)
        self.assertIn("probe $PROBE_ID", self.script)
        self.assertIn("probe_lookup", VERIFY_POLL_PY)

    def test_https_scheme(self):
        script = generate_linux_script(
            collector_ip="collector.example",
            collector_port="8443",
            token="test-token",
            profile="baseline",
            collector_hostname="collector.example",
            scheme="https",
        )
        self.assertIn("COLLECTOR_BASE='https://collector.example:8443'", script)

    def test_embedded_python_compiles(self):
        for name, source in (
            ("shipper", SHIPPER_PY),
            ("verify_post", VERIFY_POST_PY),
            ("verify_poll", VERIFY_POLL_PY),
            ("token_check", TOKEN_CHECK_PY),
        ):
            with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as handle:
                handle.write(source)
                path = handle.name
            try:
                py_compile.compile(path, doraise=True)
            finally:
                os.unlink(path)


class ProbeValidationTest(unittest.TestCase):
    def test_probe_regex(self):
        try:
            from app.routers.ingest import _PROBE_ID_RE
        except ImportError as exc:  # fastapi is only present in the app image
            self.skipTest("application dependencies not installed: %s" % exc)

        self.assertTrue(_PROBE_ID_RE.match("123e4567-e89b-12d3-a456-426614174000"))
        self.assertTrue(_PROBE_ID_RE.match("123e4567e89b12d3a456426614174000"))
        self.assertFalse(_PROBE_ID_RE.match("%"))
        self.assertFalse(_PROBE_ID_RE.match("x" * 8))
        self.assertFalse(_PROBE_ID_RE.match("a" * 65))


if __name__ == "__main__":
    unittest.main()

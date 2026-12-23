"""openwec/entrypoint.sh with a fake openwecd that records the signals it gets.

openwecd loads certificates only at startup, so the entrypoint must restart
it when the collector publishes new files: a watcher sends SIGTERM to the
process the entrypoint became (openwecd, PID 1 in the container) when
`generation` changes.  Before starting, it waits a bounded time for the files.
"""
import contextlib
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ENTRYPOINT = Path(__file__).resolve().parents[2] / "openwec" / "entrypoint.sh"
TEMPLATE_TEXT = '[[collectors]]\nhostname = "__WEF_HOSTNAME__"\nlisten_port = 5986\n'

FAKE_OPENWECD = """#!/bin/bash
echo "started $$ $*" >> "$FAKE_LOG"
trap 'echo "TERM $$" >> "$FAKE_LOG"; exit 0' TERM
while :; do sleep 0.05; done
"""
FAKE_OPENWEC = """#!/bin/bash
echo "openwec $*" >> "$FAKE_LOG"
"""
FILES = {
    "ca.pem": "ca\n",
    "client-ca.pem": "client-ca\n",
    "server-cert.pem": "cert\n",
    "server-key.pem": "key\n",
    "wef-hostname": "wef.example.lan\n",
    "generation": "1111\n",
}


@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class EntrypointWatcherTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.certs = root / "certs"
        self.certs.mkdir()
        for name, text in FILES.items():
            (self.certs / name).write_text(text)
        self.bin = root / "bin"
        self.bin.mkdir()
        for name, text in (("openwecd", FAKE_OPENWECD), ("openwec", FAKE_OPENWEC)):
            path = self.bin / name
            path.write_text(text)
            path.chmod(0o755)
        self.subscriptions = root / "openwec.d"
        self.subscriptions.mkdir()
        self.template = root / "openwec.conf.toml.template"
        self.template.write_text(TEMPLATE_TEXT)
        self.rendered = root / "openwec.conf.toml"
        self.log = root / "fake.log"
        self.proc = None

    def tearDown(self):
        if self.proc is not None:
            # Nothing the entrypoint started may outlive the test.  macOS
            # answers EPERM for a group left with only unreaped zombies.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait()
            self.proc.stdout.close()
            self.proc.stderr.close()
        self.tmp.cleanup()

    def start(self, **extra):
        env = dict(
            os.environ,
            OPENWEC_CERT_DIR=str(self.certs),
            OPENWEC_TEMPLATE=str(self.template),
            OPENWEC_CONFIG=str(self.rendered),
            OPENWEC_BIN_DIR=str(self.bin),
            OPENWEC_SUBSCRIPTIONS_DIR=str(self.subscriptions),
            OPENWEC_WATCH_INTERVAL="0.1",
            OPENWEC_WAIT_SECONDS="5",
            FAKE_LOG=str(self.log),
        )
        env.update(extra)
        self.proc = subprocess.Popen(
            ["bash", str(ENTRYPOINT)], env=env, start_new_session=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        return self.proc

    def log_text(self) -> str:
        return self.log.read_text() if self.log.exists() else ""

    def wait_for(self, predicate, timeout=5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return predicate()

    def publish_generation(self, value: str):
        tmp = self.certs / "generation.tmp"
        tmp.write_text(value + "\n")
        os.replace(tmp, self.certs / "generation")

    def test_runs_the_setup_steps_then_becomes_openwecd(self):
        proc = self.start()
        self.assertTrue(self.wait_for(lambda: "started" in self.log_text()))
        log = self.log_text()
        self.assertIn(f"openwec -c {self.rendered} db init", log)
        self.assertIn(f"openwec -c {self.rendered} subscriptions load {self.subscriptions}", log)
        # exec: openwecd keeps the entrypoint's PID, which is PID 1 in the container.
        self.assertIn(f"started {proc.pid} -c {self.rendered}", log)
        self.assertIn('hostname = "wef.example.lan"', self.rendered.read_text())

    def test_renders_the_certificate_directory_too(self):
        # The wrapper image bakes the template in; a host without Compose
        # subpath support mounts the whole certificate volume and points
        # OPENWEC_CERT_DIR at the published subdirectory instead.
        self.template.write_text('ca_certificate = "__CERT_DIR__/client-ca.pem"\n')
        env = dict(
            os.environ,
            OPENWEC_CERT_DIR=str(self.certs),
            OPENWEC_TEMPLATE=str(self.template),
            OPENWEC_CONFIG=str(self.rendered),
            OPENWEC_RENDER_ONLY="1",
        )
        proc = subprocess.run(
            ["bash", str(ENTRYPOINT)], env=env, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f'ca_certificate = "{self.certs}/client-ca.pem"', self.rendered.read_text())

    def test_a_new_generation_restarts_openwecd_with_sigterm(self):
        proc = self.start()
        self.assertTrue(self.wait_for(lambda: "started" in self.log_text()))
        self.publish_generation("2222")
        self.assertEqual(proc.wait(timeout=5), 0)
        self.assertIn(f"TERM {proc.pid}", self.log_text())
        self.assertIn("published new files", proc.stderr.read())

    def test_openwecd_is_left_alone_while_nothing_changes(self):
        proc = self.start()
        self.assertTrue(self.wait_for(lambda: "started" in self.log_text()))
        time.sleep(0.6)  # several watch intervals
        self.assertIsNone(proc.poll())
        self.assertNotIn("TERM", self.log_text())

    def test_waits_for_files_the_collector_has_not_published_yet(self):
        (self.certs / "server-key.pem").unlink()
        (self.certs / "generation").unlink()
        proc = self.start()
        time.sleep(1.2)
        self.assertIsNone(proc.poll())
        self.assertNotIn("started", self.log_text())
        (self.certs / "server-key.pem").write_text("key\n")
        self.publish_generation("1111")
        self.assertTrue(self.wait_for(lambda: "started" in self.log_text(), 5))

    def test_waits_for_the_client_ca(self):
        (self.certs / "client-ca.pem").unlink()
        (self.certs / "generation").unlink()
        proc = self.start()
        time.sleep(1.2)
        self.assertIsNone(proc.poll())
        self.assertNotIn("started", self.log_text())
        (self.certs / "client-ca.pem").write_text("client-ca\n")
        self.publish_generation("1111")
        self.assertTrue(self.wait_for(lambda: "started" in self.log_text(), 5))

    def test_gives_up_clearly_when_the_files_never_appear(self):
        (self.certs / "server-key.pem").unlink()
        proc = self.start(OPENWEC_WAIT_SECONDS="1")
        _, stderr = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("server-key.pem", stderr)
        self.assertIn("not readable after 1s", stderr)
        self.assertNotIn("started", self.log_text())

    def test_the_watcher_ends_with_openwecd(self):
        proc = self.start()
        self.assertTrue(self.wait_for(lambda: "started" in self.log_text()))
        pid = int(re.search(r"started (\d+)", self.log_text()).group(1))
        os.kill(pid, signal.SIGKILL)  # openwecd dies on its own
        proc.wait(timeout=5)

        def group_gone():
            try:
                os.killpg(proc.pid, 0)
            except (ProcessLookupError, PermissionError):  # EPERM: zombies only (macOS)
                return True
            return False

        self.assertTrue(self.wait_for(group_gone, 3), "the watcher outlived openwecd")


if __name__ == "__main__":
    unittest.main()

"""End to end: the generated Linux helper against stubbed system tools and a fake collector.

This runs the real script as root and changes /etc, /opt and /var/lib, so it
only runs inside a disposable Linux container (or with
EH_LINUX_HELPER_E2E=1), never on a developer's machine. systemctl, journalctl,
logger, apt-get, dpkg, dpkg-query, debconf-set-selections, dpkg-reconfigure
and systemd-tmpfiles are stubs on PATH that log their arguments; the
collector is a small HTTP server in this process. The script itself has no
test switches.

Cases (critique MC9, layer 1):
* a wrong token changes nothing, and without a TTY exits 3 with the paste instructions;
* a rejected token pasted on a TTY is accepted, written to the env file and installed;
* a failure at verification on a first run removes everything it added;
* a failure at verification on a second run leaves the first install as it
  was, byte for byte, with the shipper running again;
* two runs and then --uninstall bring back the original journald.conf.
"""
import glob
import http.server
import json
import os
import pty
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from app.linux_helper import generate_linux_script

GOOD_TOKEN = "tok-e2e.good"
# The collector accepts both, so a second run can install a different env file.
SECOND_TOKEN = "tok-e2e.second"
# Pasted at the interactive prompt after a rejected script token.
PASTED_TOKEN = "ehk_pasted-e2e_key.0123456789"
ACCEPTED_TOKENS = (GOOD_TOKEN, SECOND_TOKEN, PASTED_TOKEN)
JOURNALD_CONF = Path("/etc/systemd/journald.conf")
PRELOAD = Path("/etc/ld.so.preload")
FAKE_SNOOPY = "/usr/local/lib/libsnoopy-test.so"
INSTALLED = (
    Path("/etc/systemd/system/eventhorizon-ship-journal.service"),
    Path("/etc/eventhorizon-linux.env"),
    Path("/opt/event-horizon-linux/ship-journal.py"),
)
STATE_DIR = Path("/var/lib/event-horizon-linux")
ORIGINAL_JOURNALD = "[Journal]\n#Storage=auto\n"


def _bash_major():
    bash = shutil.which("bash")
    if not bash:
        return 0
    out = subprocess.run([bash, "-c", "echo ${BASH_VERSINFO[0]}"], capture_output=True, text=True)
    try:
        return int(out.stdout.strip())
    except ValueError:
        return 0


def _in_container():
    return (os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv")
            or os.environ.get("EH_LINUX_HELPER_E2E") == "1")


def _libc():
    found = glob.glob("/lib/*-linux-gnu/libc.so.6") + glob.glob("/usr/lib/*-linux-gnu/libc.so.6")
    return found[0] if found else ""


ENABLED = (sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0
           and _bash_major() >= 4 and _in_container() and bool(_libc()))
REASON = "needs a disposable Linux container: root, bash 4+, glibc (set EH_LINUX_HELPER_E2E=1 to force)"

STUBS = {
    "systemctl": r"""#!/bin/sh
state="$EH_STUB_STATE"
echo "systemctl $*" >> "$state/log"
cmd="$1"; shift
unit=""
for arg in "$@"; do case "$arg" in -*) ;; *) unit="$arg" ;; esac; done
ours=0
[ "$unit" = "eventhorizon-ship-journal.service" ] && ours=1
case "$cmd" in
  is-active)
    if [ "$ours" -eq 1 ] && [ ! -f "$state/active" ]; then echo inactive; exit 3; fi
    echo active; exit 0 ;;
  is-enabled)
    if [ "$ours" -eq 1 ] && [ ! -f "$state/enabled" ]; then echo disabled; exit 1; fi
    echo enabled; exit 0 ;;
  enable) [ "$ours" -eq 1 ] && : > "$state/enabled"; exit 0 ;;
  disable) [ "$ours" -eq 1 ] && rm -f "$state/enabled"; exit 0 ;;
  start|restart) [ "$ours" -eq 1 ] && : > "$state/active"; exit 0 ;;
  stop) [ "$ours" -eq 1 ] && rm -f "$state/active"; exit 0 ;;
esac
exit 0
""",
    "apt-get": r"""#!/bin/sh
echo "apt-get $*" >> "$EH_STUB_STATE/log"
case " $* " in
  *" install "*) : > "$EH_STUB_STATE/snoopy-installed"; ln -sf "$EH_LIBC" "$EH_FAKE_SNOOPY" ;;
  *" purge "*|*" remove "*) rm -f "$EH_STUB_STATE/snoopy-installed" "$EH_FAKE_SNOOPY" ;;
esac
exit 0
""",
    "dpkg-query": r"""#!/bin/sh
if [ -f "$EH_STUB_STATE/snoopy-installed" ]; then printf 'install ok installed'; exit 0; fi
exit 1
""",
    "dpkg": r"""#!/bin/sh
echo "$EH_FAKE_SNOOPY"
""",
    "debconf-set-selections": "#!/bin/sh\ncat > /dev/null\n",
    "dpkg-reconfigure": r"""#!/bin/sh
grep -q libsnoopy /etc/ld.so.preload 2>/dev/null || echo "$EH_FAKE_SNOOPY" >> /etc/ld.so.preload
""",
    "logger": "#!/bin/sh\necho \"logger $*\" >> \"$EH_STUB_STATE/log\"\n",
    "journalctl": "#!/bin/sh\nexit 0\n",
    "systemd-tmpfiles": "#!/bin/sh\nexit 0\n",
}


class _Collector(http.server.BaseHTTPRequestHandler):
    mode = "ok"  # ok | fail-verify

    def _reply(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - http.server API
        self._reply(200, {"status": "ok"})

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.headers.get("Authorization") not in tuple("Bearer " + t for t in ACCEPTED_TOKENS):
            self._reply(401, {"detail": "Invalid or missing ingest token"})
        elif isinstance(body, dict) and body.get("probe_lookup"):
            self._reply(200, {"found": True, "level": "info", "timestamp": "2026-12-10T00:00:00Z"})
        elif isinstance(body, dict) and body.get("heartbeat"):
            self._reply(200, {"heartbeat": True})
        else:
            self._reply(200, {"inserted": 0 if _Collector.mode == "fail-verify" else 1})

    def log_message(self, *args):
        pass


@unittest.skipUnless(ENABLED, REASON)
class LinuxHelperEndToEndTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp.name)
        self.saved = {path: path.read_bytes() for path in (JOURNALD_CONF, PRELOAD) if path.exists()}
        self.had_journal_dir = Path("/var/log/journal").exists()
        self._clean()
        JOURNALD_CONF.parent.mkdir(parents=True, exist_ok=True)
        JOURNALD_CONF.write_text(ORIGINAL_JOURNALD)
        stubs = tmp / "bin"
        stubs.mkdir()
        for name, text in STUBS.items():
            (stubs / name).write_text(text)
            (stubs / name).chmod(stat.S_IRWXU)
        self.state = tmp / "state"
        self.state.mkdir()
        (self.state / "log").write_text("")
        self.env = dict(os.environ, PATH=str(stubs) + os.pathsep + os.environ.get("PATH", ""),
                        EH_STUB_STATE=str(self.state), EH_LIBC=_libc(),
                        EH_FAKE_SNOOPY=FAKE_SNOOPY)
        self.env.pop("EH_COLLECTOR_TOKEN", None)
        _Collector.mode = "ok"
        self.server = http.server.HTTPServer(("127.0.0.1", 0), _Collector)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self._clean()
        for path, data in self.saved.items():
            path.write_bytes(data)
        if JOURNALD_CONF not in self.saved and JOURNALD_CONF.exists():
            JOURNALD_CONF.unlink()
        if PRELOAD not in self.saved and PRELOAD.exists():
            PRELOAD.unlink()
        if not self.had_journal_dir and Path("/var/log/journal").exists():
            shutil.rmtree("/var/log/journal", ignore_errors=True)
        self.tmp.cleanup()

    def _clean(self):
        for path in INSTALLED:
            if path.exists():
                path.unlink()
        shutil.rmtree("/opt/event-horizon-linux", ignore_errors=True)
        shutil.rmtree(STATE_DIR, ignore_errors=True)
        for backup in glob.glob(str(JOURNALD_CONF) + ".eh-backup.*"):
            os.unlink(backup)
        if PRELOAD.exists():
            kept = [line for line in PRELOAD.read_text().splitlines() if "libsnoopy" not in line]
            PRELOAD.write_text("".join(line + "\n" for line in kept))
        if os.path.lexists(FAKE_SNOOPY):
            os.unlink(FAKE_SNOOPY)

    def run_script(self, *args, token=GOOD_TOKEN):
        script = generate_linux_script(collector_ip="127.0.0.1",
                                       collector_port=str(self.server.server_address[1]),
                                       token=token, scheme="http")
        path = Path(self.tmp.name) / "setup.sh"
        path.write_text(script)
        return subprocess.run(["bash", str(path), "--force", *args], env=self.env,
                              capture_output=True, text=True, timeout=300,
                              stdin=subprocess.DEVNULL)

    def run_script_with_pty(self, keys, *, token=GOOD_TOKEN):
        script = generate_linux_script(collector_ip="127.0.0.1",
                                       collector_port=str(self.server.server_address[1]),
                                       token=token, scheme="http")
        path = Path(self.tmp.name) / "setup.sh"
        path.write_text(script)
        master, slave = pty.openpty()
        proc = subprocess.Popen(["bash", str(path), "--force"], env=self.env,
                                stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True)
        os.close(slave)
        try:
            os.write(master, keys.encode())
            stdout, stderr = proc.communicate(timeout=300)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
        return proc.returncode, stdout, stderr

    def snapshot(self):
        files = list(INSTALLED) + [JOURNALD_CONF, STATE_DIR / "install-state"]
        return {str(path): path.read_bytes() for path in files if path.exists()}

    def calls(self):
        return (self.state / "log").read_text().splitlines()

    def assert_nothing_installed(self):
        for path in INSTALLED:
            self.assertFalse(path.exists(), path)
        self.assertFalse(STATE_DIR.exists())
        self.assertEqual(JOURNALD_CONF.read_text(), ORIGINAL_JOURNALD)
        self.assertNotIn("libsnoopy", PRELOAD.read_text() if PRELOAD.exists() else "")

    def test_a_wrong_token_changes_nothing(self):
        result = self.run_script(token="tok-e2e.wrong")
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assert_nothing_installed()
        self.assertFalse([call for call in self.calls() if call.startswith("apt-get")])

    def test_a_rejected_token_without_a_tty_exits_3_with_instructions(self):
        result = self.run_script(token="tok-e2e.wrong")
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("rejected this script's ingest key", result.stderr)
        self.assertIn("Linux Helper -> Generate Script", result.stderr)
        self.assertIn("Ingest keys -> Show -> Copy", result.stderr)
        self.assertIn("No terminal is attached", result.stderr)
        self.assert_nothing_installed()

    def test_a_rejected_key_pasted_on_a_terminal_is_written_to_the_env_file(self):
        code, stdout, stderr = self.run_script_with_pty(
            "ehk_wrong-e2e_key\n" + PASTED_TOKEN + "\n", token="tok-e2e.wrong")
        self.assertEqual(code, 0, stdout + stderr)
        self.assertIn("Linux Helper -> Generate Script", stderr)
        self.assertIn("Ingest keys -> Show -> Copy", stderr)
        self.assertIn("That key was rejected, check you copied the full key and try again.", stderr)
        self.assertIn("ingest token: accepted", stdout)
        env_text = Path("/etc/eventhorizon-linux.env").read_text()
        self.assertIn("EH_COLLECTOR_TOKEN=" + PASTED_TOKEN, env_text)
        self.assertTrue((self.state / "active").exists())
        self.assertIn("systemctl restart eventhorizon-ship-journal.service", self.calls())

    def test_failure_at_verify_on_a_first_run_removes_everything(self):
        _Collector.mode = "fail-verify"
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("rollback complete", result.stdout)
        self.assert_nothing_installed()
        self.assertIn("apt-get purge -y -qq snoopy", self.calls())

    def test_failure_at_verify_on_a_second_run_keeps_the_first_install(self):
        first = self.run_script()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        # After the first install an administrator changed journald.conf; the
        # second run (with another token, so its env file differs) changes it
        # back and then fails. Both must be as they were before that run.
        conf = JOURNALD_CONF.read_text().replace("Storage=persistent", "Storage=volatile")
        JOURNALD_CONF.write_text(conf)
        before = self.snapshot()
        (self.state / "log").write_text("")
        _Collector.mode = "fail-verify"
        second = self.run_script(token=SECOND_TOKEN)
        self.assertNotEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("rollback complete", second.stdout)
        self.assertEqual(self.snapshot(), before)
        self.assertTrue((self.state / "active").exists(), "the shipper must be running again")
        self.assertTrue((self.state / "enabled").exists())
        self.assertIn("systemctl restart eventhorizon-ship-journal.service", self.calls())
        self.assertFalse((STATE_DIR / "rollback").exists())

    def test_two_runs_then_uninstall_bring_back_the_original_journald_conf(self):
        for attempt in (1, 2):
            result = self.run_script()
            self.assertEqual(result.returncode, 0, (attempt, result.stdout + result.stderr))
        state = (STATE_DIR / "install-state").read_text()
        self.assertEqual(state.count("JOURNALD_BACKUP="), 1)
        uninstall = self.run_script("--uninstall")
        self.assertEqual(uninstall.returncode, 0, uninstall.stdout + uninstall.stderr)
        self.assert_nothing_installed()


if __name__ == "__main__":
    unittest.main()

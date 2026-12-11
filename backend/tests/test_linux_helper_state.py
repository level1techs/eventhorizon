"""The Linux helper keeps two records: the original install state and a per-run snapshot.

* install-state records the host as the first install found it, for
  --uninstall. A second run used to delete and rewrite it, which lost the
  original journald.conf backup and the auditd marker.
* The rollback snapshot records the host as this run found it. A failed
  second run used to restore the original journald.conf underneath a working
  install, delete the only copy of it, and disable a shipper that worked.

These tests run the rendered functions against temporary paths, with the
privileged wrappers replaced by plain commands and systemctl and apt-get by
stubs that log their arguments. The script itself has no test hooks: the
paths are its ordinary variables, set here before the functions run.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.linux_helper import generate_linux_script

BASH = shutil.which("bash")
FUNCTIONS = ("state_value", "record_original", "run_change", "snapshot_value", "snapshot_file",
             "restore_file", "take_snapshot", "prepare_state_dir", "disable_auditd_if_ours",
             "rollback_failed", "restore_snapshot", "rollback")

HARNESS = r"""
set -u
as_root() { "$@"; }
grep_root() { grep "$@"; }
grep_t() { grep "$@"; }
tee_root() { tee "$@"; }
cp_root() { cp "$@"; }
rm_root() { rm "$@"; }
mkdir_root() { mkdir "$@"; }
chmod_root() { chmod "$@"; }
sed_root() {
  # The scripts only run `sed -i EXPR FILE`; BSD and GNU sed differ on -i.
  if [ "$1" = "-i" ]; then sed "$2" "$3" > "$3.tmp" && mv "$3.tmp" "$3"; else sed "$@"; fi
}
sys() {
  echo "systemctl $*" >> "$LOG"
  case "$1" in
    is-active|is-enabled) return "$UNIT_STATE_RC" ;;
  esac
  case " $* " in
    *" $FAIL_SYSTEMCTL "*) return 1 ;;
  esac
  return 0
}
apt_get() {
  # grep -c prints 0 and then fails when nothing matches.
  echo "apt-get $* (preload lines: $( (grep -c libsnoopy "$PRELOAD_FILE" 2>/dev/null) || true))" >> "$LOG"
  return 0
}
die() { echo "DIE: $*" >&2; exit 1; }
STATE_DIR="$ROOT/var/lib/event-horizon-linux"
STATE_FILE="$STATE_DIR/install-state"
SNAPSHOT_DIR="$STATE_DIR/rollback"
UNIT_PATH="$ROOT/etc/systemd/system/eventhorizon-ship-journal.service"
ENV_PATH="$ROOT/etc/eventhorizon-linux.env"
SHIPPER_DIR="$ROOT/opt/event-horizon-linux"
JOURNALD_CONF="$ROOT/etc/systemd/journald.conf"
PRELOAD_FILE="$ROOT/etc/ld.so.preload"
PRE_VARLIB=0
ROLLBACK_FAILURES=0
"""


def function_source(script, name):
    start = script.index("\n" + name + "() {\n") + 1
    end = script.index("\n}\n", start) + 3
    return script[start:end]


@unittest.skipUnless(BASH, "bash is not installed")
class StateRecordTest(unittest.TestCase):
    def setUp(self):
        script = generate_linux_script(collector_ip="192.0.2.10", token="tok")
        self.functions = "\n".join(function_source(script, name) for name in FUNCTIONS)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for folder in ("etc/systemd/system", "var/lib", "opt"):
            (self.root / folder).mkdir(parents=True)
        self.log = self.root / "calls.log"
        self.log.write_text("")

    def tearDown(self):
        self.tmp.cleanup()

    def bash(self, body, *bash_args, unit_state_rc=0, fail_systemctl="-"):
        env = dict(os.environ, ROOT=str(self.root), LOG=str(self.log),
                   UNIT_STATE_RC=str(unit_state_rc), FAIL_SYSTEMCTL=fail_systemctl)
        program = HARNESS + self.functions + "\n" + body
        return subprocess.run([BASH, *bash_args, "-c", program], env=env,
                              capture_output=True, text=True, timeout=60)

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def calls(self):
        return self.log.read_text().splitlines()

    def test_install_state_is_append_only(self):
        result = self.bash(
            'mkdir -p "$STATE_DIR"\n'
            "record_original JOURNALD_BACKUP /etc/first\n"
            "record_original JOURNALD_BACKUP /etc/second\n"
            "record_original AUDITD_ENABLED_BY_US 1\n"
            'echo "value=$(state_value JOURNALD_BACKUP)"\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("value=/etc/first", result.stdout)
        state = (self.root / "var/lib/event-horizon-linux/install-state").read_text()
        self.assertEqual(state, "JOURNALD_BACKUP=/etc/first\nAUDITD_ENABLED_BY_US=1\n")

    def second_run(self, *bash_args, fail_systemctl="-"):
        originals = {
            "etc/systemd/system/eventhorizon-ship-journal.service": "unit v1\n",
            "etc/eventhorizon-linux.env": "EH_COLLECTOR_TOKEN=old\n",
            "opt/event-horizon-linux/ship-journal.py": "shipper v1\n",
            "etc/systemd/journald.conf": "Storage=persistent\n",
            "var/lib/event-horizon-linux/install-state": "JOURNALD_BACKUP=/etc/first\n",
            "etc/ld.so.preload": "",
        }
        for relative, text in originals.items():
            self.write(relative, text)
        # The shipper was enabled and running before this run (rc 0).
        result = self.bash(
            "take_snapshot 1\n"
            # What a failing run changes before it fails:
            'printf "unit v2\\n" > "$UNIT_PATH"\n'
            'printf "EH_COLLECTOR_TOKEN=new\\n" > "$ENV_PATH"\n'
            'printf "shipper v2\\n" > "$SHIPPER_DIR/ship-journal.py"\n'
            "run_change JOURNALD_CHANGED 1\n"
            'printf "Storage=volatile\\n" > "$JOURNALD_CONF"\n'
            "run_change INSTALLED_SNOOPY_PKG 1\n"
            "run_change ADDED_SNOOPY_PRELOAD 1\n"
            'printf "/lib/libsnoopy.so\\n" >> "$PRELOAD_FILE"\n'
            "record_original SNOOPY_PKG_BY_US 1\n"
            "run_change UNIT_TOUCHED 1\n"
            "rollback\n"
            'echo "failures=$ROLLBACK_FAILURES"\n',
            *bash_args, unit_state_rc=0, fail_systemctl=fail_systemctl)
        return originals, result

    def test_a_failed_second_run_puts_everything_back(self):
        for bash_args in ((), ("--posix",)):
            with self.subTest(bash=bash_args):
                self.setUp()
                originals, result = self.second_run(*bash_args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("failures=0", result.stdout)
                for relative, text in originals.items():
                    self.assertEqual((self.root / relative).read_text(), text, relative)
                calls = self.calls()
                self.assertIn("systemctl stop eventhorizon-ship-journal.service", calls)
                self.assertIn("systemctl enable eventhorizon-ship-journal.service", calls)
                self.assertIn("systemctl restart eventhorizon-ship-journal.service", calls)
                self.assertNotIn("systemctl disable eventhorizon-ship-journal.service", calls)
                # The preload line goes before the package is purged.
                self.assertIn("apt-get purge -y -qq snoopy (preload lines: 0)", calls)
                self.assertFalse((self.root / "var/lib/event-horizon-linux/rollback").exists())
                self.assertTrue((self.root / "var/lib/event-horizon-linux").is_dir())
                self.tearDown()

    def test_a_failed_first_run_removes_what_it_added(self):
        self.write("etc/systemd/journald.conf", "#Storage=auto\n")
        result = self.bash(
            'mkdir -p "$STATE_DIR"\n'
            "take_snapshot 0\n"
            "run_change JOURNALD_CHANGED 1\n"
            'printf "Storage=persistent\\n" > "$JOURNALD_CONF"\n'
            "record_original JOURNALD_HAD_FILE 1\n"
            'mkdir -p "$SHIPPER_DIR" && printf "shipper\\n" > "$SHIPPER_DIR/ship-journal.py"\n'
            'printf "EH_COLLECTOR_TOKEN=new\\n" > "$ENV_PATH"\n'
            "run_change UNIT_TOUCHED 1\n"
            'printf "unit\\n" > "$UNIT_PATH"\n'
            "rollback\n",
            unit_state_rc=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "etc/systemd/journald.conf").read_text(), "#Storage=auto\n")
        for relative in ("etc/eventhorizon-linux.env", "opt/event-horizon-linux",
                         "etc/systemd/system/eventhorizon-ship-journal.service",
                         "var/lib/event-horizon-linux"):
            self.assertFalse((self.root / relative).exists(), relative)
        calls = self.calls()
        self.assertIn("systemctl disable eventhorizon-ship-journal.service", calls)
        self.assertNotIn("systemctl restart eventhorizon-ship-journal.service", calls)

    def test_rollback_failures_are_counted_and_reported(self):
        _originals, result = self.second_run(fail_systemctl="restart eventhorizon-ship-journal.service")
        self.assertIn("failures=1", result.stdout)
        self.assertIn("rollback incomplete: 1 step(s) failed", result.stderr)
        self.assertIn("rollback step failed: restart eventhorizon-ship-journal.service", result.stderr)

    def test_a_snapshot_left_by_a_killed_run_is_restored_first(self):
        self.write("etc/eventhorizon-linux.env", "EH_COLLECTOR_TOKEN=old\n")
        result = self.bash(
            'mkdir -p "$STATE_DIR"\n'
            "take_snapshot 1\n"
            'printf "EH_COLLECTOR_TOKEN=half-written\\n" > "$ENV_PATH"\n'
            # The process died here. The next run starts:
            "prepare_state_dir\n"
            'echo "env=$(cat "$ENV_PATH")"\n'
            'test -f "$SNAPSHOT_DIR/snapshot.env" && echo "fresh snapshot"\n',
            unit_state_rc=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("A previous run did not finish", result.stdout)
        self.assertIn("env=EH_COLLECTOR_TOKEN=old", result.stdout)
        self.assertIn("fresh snapshot", result.stdout)


class ScriptOrderTest(unittest.TestCase):
    def setUp(self):
        self.script = generate_linux_script(collector_ip="192.0.2.10", token="tok")

    def test_state_directory_and_snapshot_come_before_any_change(self):
        main = self.script[self.script.index("\nMUTATION_STARTED=1\n"):]
        self.assertLess(main.index("prepare_state_dir"), main.index("configure_journald"))
        self.assertLess(main.index("verify_install"), main.index('rm_root -rf "$SNAPSHOT_DIR"'))

    def test_install_state_is_never_deleted_or_rewritten_by_an_install(self):
        install = self.script[self.script.index("configure_journald() {"):self.script.index("do_uninstall() {")]
        self.assertNotIn('rm_root -f "$STATE_FILE"', install)
        self.assertIn('first_backup="$(state_value JOURNALD_BACKUP)"', install)
        self.assertIn("record_original JOURNALD_BACKUP", install)
        self.assertIn("record_original SNOOPY_PKG_BY_US 1", install)
        self.assertIn("record_original SNOOPY_PRELOAD_BY_US 1", install)
        self.assertIn("record_original JOURNAL_DIR_BY_US 1", install)
        self.assertIn("record_original AUDITD_ENABLED_BY_US 1", install)

    def test_a_rerun_restarts_the_shipper(self):
        self.assertIn("sys restart eventhorizon-ship-journal.service", self.script)
        self.assertNotIn("sys enable --now eventhorizon-ship-journal.service", self.script)

    def test_uninstall_removes_only_the_snoopy_this_helper_installed(self):
        uninstall = self.script[self.script.index("do_uninstall() {"):]
        self.assertIn('if [ "$SNOOPY_PRELOAD_BY_US" = "1" ]', uninstall)
        self.assertIn('if [ "$SNOOPY_PKG_BY_US" = "1" ]', uninstall)
        self.assertLess(uninstall.index("sed_root -i '/libsnoopy/d'"), uninstall.index("apt_get purge"))
        self.assertNotIn("apt_get remove", uninstall)


if __name__ == "__main__":
    unittest.main()

"""The capture the setup script runs is served on its own, for a lab.

A lab checks what setup changes by recording a host before and after it and
comparing the two. A capture written only for the lab would test code that
never ships, and a section that fails quietly would be empty before and
after. The helper therefore serves the functions the setup script runs
before its first change as a script on its own, the way it serves a
forwarder block (capture_step.command of GET /api/v1/helper/windows). It
fails loudly: CAPTURE-INCOMPLETE and exit code 1.

Neither PowerShell nor a Windows host is available to the test suite, so
these checks read the generated text.
"""
import asyncio
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import database, windows_helper
from app.config import settings
from app.database import init_db
from app.main import app
from app.windows_helper import FORWARDERS, get_capture_step, render_capture_script
from tests import helper_renders
from tests.test_windows_forwarder_blocks import helper_functions, undefined_calls

FUNCTION = re.compile(r"^function ([A-Za-z][\w-]*) \{", re.M)
TOKEN = "Tok3n.capture_7Q~x+y/z=9-0"
# .NET calls that change something, with the targets they may take: only the
# folder the capture writes.
WRITES = {
    "WriteAllLines": ("(Join-Path $tmp ",),
    "WriteAllText": ("(Join-Path $XmlDir ",),
    "Copy": ("$config",),
    "CreateDirectory": ("$tmp", "(Join-Path $tmp ", "$agentCopies"),
    "Move": ("$tmp",),
    "Delete": ("$tmp",),
}
READS = {"Exists", "GetFiles", "ReadAllText", "GetAccessControl", "GetLastWriteTimeUtc"}


def code(text):
    """The text without comment-based help and comment lines."""
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


class StandaloneCaptureTest(unittest.TestCase):
    def setUp(self):
        self.script = render_capture_script()

    def test_it_defines_every_function_it_calls(self):
        self.assertEqual(undefined_calls(self.script, helper_functions()), [])

    def test_it_runs_exactly_the_functions_the_setup_script_runs(self):
        setup = helper_renders.windows_scripts()["windows/wef/standard/https/open"]
        names = FUNCTION.findall(windows_helper._CAPTURE_FUNCTIONS)
        self.assertEqual(sorted(FUNCTION.findall(self.script)), sorted(names))
        for name in names:
            with self.subTest(function=name):
                self.assertEqual(helper_renders.function_text(self.script, name),
                                 helper_renders.function_text(setup, name))

    def test_it_sets_the_variables_the_functions_read_before_running_them(self):
        call = self.script.index("$captureProblem = Save-EhHostState $Destination $null")
        for line in ("$SystemDir = [Environment]::SystemDirectory\n",
                     "$EhDir     = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon'\n"):
            with self.subTest(line=line):
                self.assertLess(self.script.index(line), call)
        self.assertIn("#Requires -RunAsAdministrator\n", self.script)
        self.assertIn("#Requires -Version 5.1\n", self.script)
        self.assertIn("#Requires -PSEdition Desktop\n", self.script)
        self.assertLess(self.script.index("if ([Environment]::Is64BitOperatingSystem -and -not "
                                          "[Environment]::Is64BitProcess) {"), call)

    def test_it_writes_only_a_new_folder_and_fails_loudly(self):
        s = self.script
        self.assertIn("[Parameter(Mandatory = $true)][string]$Destination", s)
        resolve = s.index("$Destination = $ExecutionContext.SessionState.Path."
                          "GetUnresolvedProviderPathFromPSPath($Destination)")
        refuse = s.index("if ([System.IO.Directory]::Exists($Destination) -or "
                         "[System.IO.File]::Exists($Destination)) {")
        call = s.index("$captureProblem = Save-EhHostState $Destination $null")
        self.assertLess(resolve, refuse)
        self.assertLess(refuse, call)
        self.assertIn("exit 1", s[refuse:call])
        failure = s[call:s.index("\n}\n", call)]
        self.assertIn("Write-Host ('CAPTURE-INCOMPLETE: ' + $captureProblem)", failure)
        self.assertTrue(failure.rstrip().endswith("exit 1"))
        self.assertTrue(s.rstrip().endswith("Write-Host ('CAPTURE-COMPLETE: ' + $Destination) "
                                            "-ForegroundColor Green\nexit 0"))

    def test_it_changes_nothing_but_the_folder_it_writes(self):
        body = code(self.script)
        for forbidden in ("Set-RegValue", "Set-ItemProperty", "New-ItemProperty", "Remove-Item", "New-Item ",
                          "Set-Service", "Start-Service", "Stop-Service", "Restart-Service",
                          "Register-ScheduledTask", "Unregister-ScheduledTask", "Start-ScheduledTask",
                          "Stop-ScheduledTask", "Import-PfxCertificate", "Set-Acl", "Set-Content",
                          "Add-Content", "Out-File", "Invoke-WebRequest", "Add-EhOursFact", "SetValue(",
                          "DeleteValue(", "CreateSubKey(", "SetAccessControl(", "-addstore", "/add",
                          "-accepteula", "wecutil", "icacls", "wevtutil", "-OutFile"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, body)
        tools = set(re.findall(r"Join-Path \$SystemDir '([\w.]+)'\) (\S+)", body))
        self.assertEqual(tools, {("auditpol.exe", "/backup"), ("sc.exe", "sdshow")})
        calls = re.findall(r"\[System\.IO\.(?:File|Directory)\]::(\w+)\(([^,)]+(?:\))?)", body)
        self.assertTrue(calls)
        for method, target in calls:
            with self.subTest(method=method, target=target):
                if method in READS:
                    continue
                self.assertIn(method, WRITES)
                self.assertTrue(target.startswith(WRITES[method]), target)
        # A copy could only go into a folder of the capture, which this
        # script never asks for (test_windows_capture_protection).
        self.assertIn("[System.IO.File]::Copy($config, (Join-Path $CopyDir $name), $false)", body)
        self.assertIn("'agents.txt'       = { Get-EhAgentState $agentCopies }", body)
        self.assertIn("'tasks.txt'        = { Get-EhTaskState (Join-Path $tmp 'tasks') }", body)

    def test_the_check_finds_a_write_elsewhere(self):
        body = "[System.IO.File]::WriteAllText($TokenFile, $x)\n[System.IO.File]::AppendAllText((Join-Path $tmp 'x'), 'y')"
        calls = re.findall(r"\[System\.IO\.(?:File|Directory)\]::(\w+)\(([^,)]+(?:\))?)", body)
        self.assertFalse(calls[0][1].startswith(WRITES[calls[0][0]]))
        self.assertNotIn(calls[1][0], WRITES)


class CaptureStepTest(unittest.TestCase):
    def test_the_step_carries_the_script_and_points_at_the_docs(self):
        step = get_capture_step()
        self.assertEqual(step["key"], "capture")
        self.assertEqual(step["command"], render_capture_script())
        self.assertEqual(step["filename"], "event-horizon-capture.ps1")
        self.assertIn("docs/WINDOWS-UNDO.md", step["note"])
        self.assertIn("read only", step["title"].lower())


class CaptureRouteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in ("auth_mode", "public_url", "ingest_token")}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = "none"
        settings.public_url = "https://collector.example.lan:8443"
        settings.ingest_token = TOKEN
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def test_the_helper_serves_the_capture_on_its_own_for_every_forwarder(self):
        for forwarder in FORWARDERS:
            with self.subTest(forwarder=forwarder):
                response = self.client.get("/api/v1/helper/windows", params={"forwarder": forwarder})
                self.assertEqual(response.status_code, 200, response.text)
                step = response.json()["capture_step"]
                self.assertEqual(step, get_capture_step())
                self.assertNotIn(TOKEN, step["command"])


if __name__ == "__main__":
    unittest.main()

"""Every run deals with what earlier versions left behind.

Earlier versions kept a forwarder with the ingest token in its text in
%ProgramData%\\EventHorizon, ran it from a SYSTEM task, and turned on script
block invocation logging, which floods the PowerShell channel the forwarders
read. Whatever the selected forwarder, the scripts now remove those tasks and
files and turn invocation logging back off.
"""
import unittest

from tests import helper_renders

STEP_1 = "Write-Step 'Enabling audit policy subcategories'"
OLD_FOLDER = "$old = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'EventHorizon'"


class LegacyCleanupFunctionTest(unittest.TestCase):
    def setUp(self):
        script = helper_renders.windows_scripts()["windows/wef/standard/http/open"]
        self.function = helper_renders.function_text(script, "Remove-LegacyEventHorizon")
        self.assertIsNotNone(self.function)

    def test_tasks_that_run_from_the_old_folder_are_stopped_and_removed(self):
        self.assertIn(OLD_FOLDER, self.function)
        self.assertIn("@('EventHorizon-PowerShellForward', 'EventHorizon-Forward')", self.function)
        self.assertIn("$text.IndexOf($old, [System.StringComparison]::OrdinalIgnoreCase)", self.function)
        stop = self.function.index("Stop-ScheduledTask -TaskName $name")
        remove = self.function.index("Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop")
        self.assertLess(stop, remove)

    def test_files_are_deleted_by_name_and_the_folder_only_when_empty(self):
        reparse = self.function.index("if ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {")
        delete = self.function.index("[System.IO.File]::Delete($path)")
        self.assertLess(reparse, delete)
        for name in ("'forward-events.ps1'", "'ingest.token'", "'last-forward.txt'", "'laptop-state.json'"):
            self.assertIn(name, self.function)
        self.assertIn("[System.IO.Directory]::Delete($old, $false)", self.function)
        # Never recursive, and the old folder is never written to.
        for forbidden in ("-Recurse", "Delete($old, $true)", "WriteAllText", "Set-Content", "New-Item"):
            self.assertNotIn(forbidden, self.function)

    def test_failures_are_reported(self):
        self.assertIn("Add-Failure 'legacy-cleanup' ('could not remove the old scheduled task '", self.function)
        self.assertIn("Add-Failure 'legacy-cleanup' ('could not delete '", self.function)


class LegacyCleanupRunsEverywhereTest(unittest.TestCase):
    def test_every_setup_script_cleans_up_before_step_1(self):
        for key, script in helper_renders.windows_scripts().items():
            with self.subTest(script=key):
                call = script.index("\nRemove-LegacyEventHorizon\n")
                self.assertLess(script.index("if (-not (Initialize-EhDirectory $EhDir)) {"), call)
                self.assertLess(call, script.index(STEP_1))

    def test_laptop_cleans_up_during_configure(self):
        script = helper_renders.laptop_scripts()["laptop/standard/http/open"]
        configure = script.index("if ($Configure -and -not $WhatIf) {")
        self.assertLess(configure, script.index("    Remove-LegacyEventHorizon\n"))


class InvocationLoggingTest(unittest.TestCase):
    def test_invocation_logging_is_turned_off(self):
        scripts = dict(helper_renders.windows_scripts())
        scripts.update(helper_renders.laptop_scripts())
        for key, script in scripts.items():
            with self.subTest(script=key):
                self.assertIn("-Name 'EnableScriptBlockInvocationLogging' -Value 0 -Type DWord", script)
                self.assertNotIn("-Name 'EnableScriptBlockInvocationLogging' -Value 1", script)
                self.assertNotIn("invocation logging'", script)


if __name__ == "__main__":
    unittest.main()

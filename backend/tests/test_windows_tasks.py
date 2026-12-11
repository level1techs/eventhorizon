"""Scheduled tasks are registered from XML definitions with explicit settings.

Task Scheduler's defaults stop a task after 72 hours, skip it on battery and
never time out a hung repeating run, so the generated scripts define each task
in XML. These tests parse the embedded definitions; only "Task Scheduler
accepts it" is left for a Windows host.
"""
import re
import unittest
import xml.etree.ElementTree as ET

from tests import helper_renders

NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
PLACEHOLDER = re.compile(r"\{\{[A-Z_]+\}\}")


def parse_task(script, variable):
    body = helper_renders.here_string(script, variable)
    if body is None:
        raise AssertionError("no $%s here-string in the script" % variable)
    # The declaration says UTF-16, as Task Scheduler's own exports do.
    return body, ET.fromstring(body.encode("utf-16"))


def text(node, path):
    found = node.find(path, NS)
    return None if found is None else found.text


class ForwarderTaskTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        self.body, self.root = parse_task(self.script, "taskXml")

    def test_settings_bound_each_run_and_allow_battery(self):
        expected = {
            "MultipleInstancesPolicy": "IgnoreNew",
            "ExecutionTimeLimit": "PT15M",
            "DisallowStartIfOnBatteries": "false",
            "StopIfGoingOnBatteries": "false",
            "AllowHardTerminate": "true",
            "StartWhenAvailable": "true",
            "Enabled": "true",
        }
        for name, value in expected.items():
            with self.subTest(setting=name):
                self.assertEqual(text(self.root, "t:Settings/t:" + name), value)

    def test_trigger_repeats_every_five_minutes_without_a_duration(self):
        trigger = self.root.find("t:Triggers/t:TimeTrigger", NS)
        self.assertIsNotNone(trigger)
        self.assertEqual(text(trigger, "t:Repetition/t:Interval"), "PT5M")
        self.assertEqual(text(trigger, "t:Repetition/t:StopAtDurationEnd"), "false")
        self.assertIsNone(trigger.find("t:Repetition/t:Duration", NS))
        self.assertEqual(text(trigger, "t:StartBoundary"), "{{START_BOUNDARY}}")
        self.assertIn("$taskXml.Replace('{{START_BOUNDARY}}', (Get-Date).ToString('s'))", self.script)

    def test_runs_as_system_with_the_full_powershell_path(self):
        self.assertEqual(text(self.root, "t:Principals/t:Principal/t:UserId"), "S-1-5-18")
        self.assertEqual(text(self.root, "t:Principals/t:Principal/t:RunLevel"), "HighestAvailable")
        self.assertEqual(text(self.root, "t:Actions/t:Exec/t:Command"), "{{COMMAND}}")
        arguments = text(self.root, "t:Actions/t:Exec/t:Arguments")
        for part in ("-NoProfile", "-NonInteractive", "-ExecutionPolicy Bypass", '-File "{{SCRIPT}}"'):
            self.assertIn(part, arguments)
        self.assertIn(
            "$PowerShellExe = Join-Path ([Environment]::SystemDirectory) "
            "'WindowsPowerShell\\v1.0\\powershell.exe'", self.script)

    def test_every_placeholder_is_filled_xml_escaped(self):
        self.assertEqual(set(PLACEHOLDER.findall(self.body)),
                         {"{{START_BOUNDARY}}", "{{COMMAND}}", "{{SCRIPT}}"})
        self.assertIn("$taskXml.Replace('{{COMMAND}}', "
                      "[System.Security.SecurityElement]::Escape($PowerShellExe))", self.script)
        self.assertIn("$taskXml.Replace('{{SCRIPT}}', "
                      "[System.Security.SecurityElement]::Escape($ForwardScript))", self.script)

    def test_registered_from_the_xml(self):
        self.assertIn("Register-ScheduledTask -TaskName $TaskName -Xml $taskXml -Force", self.script)
        self.assertNotIn("schtasks.exe /create", self.script)

    def test_smoke_test_runs_through_the_task_as_system(self):
        register = self.script.index("Register-ScheduledTask -TaskName $TaskName")
        start = self.script.index("Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop")
        self.assertLess(register, start)
        self.assertIn("Get-ScheduledTaskInfo -TaskName $TaskName", self.script)
        self.assertIn("$smokeCode = [int64]$smokeInfo.LastTaskResult", self.script)
        # Still running (267009) or not started (267011) is not a result yet,
        # and a result from before this run does not count.
        self.assertIn("if ($smokeCode -eq 267009 -or $smokeCode -eq 267011) { continue }", self.script)
        self.assertIn("if ($smokeInfo.LastRunTime -lt $smokeStart.AddSeconds(-5)) { continue }",
                      self.script)
        self.assertIn("did not finish within 2 minutes", self.script)
        # The old smoke test ran the forwarder in the administrator's session.
        self.assertNotIn("-File $ForwardScript", self.script)


class FluentBitTaskTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.windows_scripts()["windows/fluentbit/standard/http/open"]
        self.body, self.root = parse_task(self.script, "fluentTaskXml")

    def test_daemon_settings(self):
        self.assertIsNotNone(self.root.find("t:Triggers/t:BootTrigger", NS))
        expected = {
            "ExecutionTimeLimit": "PT0S",
            "MultipleInstancesPolicy": "IgnoreNew",
            "DisallowStartIfOnBatteries": "false",
            "StopIfGoingOnBatteries": "false",
            "RestartOnFailure/t:Interval": "PT1M",
            "RestartOnFailure/t:Count": "999",
        }
        for name, value in expected.items():
            with self.subTest(setting=name):
                self.assertEqual(text(self.root, "t:Settings/t:" + name), value)
        self.assertEqual(text(self.root, "t:Principals/t:Principal/t:UserId"), "S-1-5-18")
        self.assertEqual(text(self.root, "t:Actions/t:Exec/t:Command"), "{{COMMAND}}")
        self.assertEqual(text(self.root, "t:Actions/t:Exec/t:Arguments"), '-c "{{CONFIG}}"')
        self.assertEqual(set(PLACEHOLDER.findall(self.body)), {"{{COMMAND}}", "{{CONFIG}}"})

    def test_running_instance_is_stopped_before_registering_again(self):
        stop = self.script.index("Stop-ScheduledTask -TaskName 'fluent-bit'")
        register = self.script.index(
            "Register-ScheduledTask -TaskName 'fluent-bit' -Xml $fluentTaskXml -Force")
        self.assertLess(stop, register)
        self.assertIn("if ($fluentState -ne 'Running') { $fluentStopped = $true; break }", self.script)
        self.assertIn("did not stop within 30 seconds", self.script)
        self.assertNotIn("New-ScheduledTaskTrigger", self.script)


class EveryTaskDefinitionParsesTest(unittest.TestCase):
    def test_all_renders(self):
        found = 0
        for key, script in helper_renders.powershell_renders().items():
            for variable in re.findall(r"\$(\w+) = @'\r?\n<\?xml", script):
                with self.subTest(render=key, variable=variable):
                    _body, root = parse_task(script, variable)
                    self.assertEqual(root.tag, "{%s}Task" % NS["t"])
                    found += 1
        self.assertGreater(found, 0)


if __name__ == "__main__":
    unittest.main()

"""The capture never leaves another system's secrets where any user can read them.

Agent configurations this script did not write can hold other systems'
credentials, such as an output password or an API key. The stand-alone
capture copied them into a folder of the operator's choosing, created with
inherited permissions, so any local user could read them there (a folder on
the desktop or under C:\\temp). Now the stand-alone capture records only what
a comparison needs, size, last write time, SHA-256 and descriptor, and
copies no configuration; only the setup's own record keeps copies, for a
later restore, in its state folder. Every capture folder is created for
SYSTEM and Administrators only and checked before anything is written in it.

Neither PowerShell nor a Windows host is available to the test suite, so
these checks read the generated text.
"""
import re
import unittest
from pathlib import Path

from app import windows_helper
from app.windows_helper import get_capture_step, render_capture_script
from tests import helper_renders
from tests.test_windows_ours_record import inside

SDDL = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
SETUP = "windows/wef/standard/https/open"
RECORD = ("Save-EhHostState (Join-Path (Join-Path $EhDir 'state') 'original') $EhFolderState "
          "-CopyAgentConfigs")


class StandaloneCopiesNoConfigurationTest(unittest.TestCase):
    def setUp(self):
        self.script = render_capture_script()
        self.agents = helper_renders.function_text(self.script, "Get-EhAgentState")
        self.save = helper_renders.function_text(self.script, "Save-EhHostState")

    def test_the_standalone_capture_never_asks_for_copies(self):
        main = self.script[self.script.index("$Destination = $ExecutionContext"):]
        self.assertIn("$captureProblem = Save-EhHostState $Destination $null\n", main)
        # No code outside the function definitions names the switch.
        outside = re.sub(r"^function [\w-]+ \{\n.*?^\}$", "", self.script, flags=re.S | re.M)
        outside = re.sub(r"<#.*?#>", "", outside, flags=re.S)
        code = [line for line in outside.splitlines() if not line.lstrip().startswith("#")]
        self.assertEqual([line for line in code if "CopyAgentConfigs" in line], [])

    def test_a_configuration_is_copied_only_into_a_folder_the_record_asks_for(self):
        # Get-EhAgentState copies only into a folder it is given ...
        self.assertEqual(self.agents.count("[System.IO.File]::Copy("), 1)
        copy = self.agents.index("[System.IO.File]::Copy($config, (Join-Path $CopyDir $name), $false)")
        self.assertTrue(inside(self.agents, self.agents.index("} elseif ($CopyDir) {"), copy))
        self.assertLess(self.agents.index("IndexOf('/api/v1/events'"), copy)
        # ... and Save-EhHostState gives it one only with -CopyAgentConfigs.
        self.assertIn("param([string]$Destination, [string[]]$FolderState, [switch]$CopyAgentConfigs)",
                      self.save)
        self.assertIn("$agentCopies = ''\n", self.save)
        given = self.save.index("$agentCopies = Join-Path $tmp 'agents'")
        self.assertTrue(inside(self.save, self.save.index("if ($CopyAgentConfigs) {"), given))
        self.assertEqual(len(re.findall(r"\$agentCopies = ", self.save)), 2)
        self.assertIn("'agents.txt'       = { Get-EhAgentState $agentCopies }", self.save)

    def test_a_comparison_gets_size_time_hash_and_descriptor_instead(self):
        for needle in (
            "$facts = 'size=' + (New-Object System.IO.FileInfo $config).Length",
            "'|modified=' + [System.IO.File]::GetLastWriteTimeUtc($config).ToString('o')",
            "'|sha256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $config -ErrorAction Stop).Hash",
            "'|sddl=' + [System.IO.File]::GetAccessControl($config, $sections)"
            ".GetSecurityDescriptorSddlForm($sections)",
            "$lines.Add($config + '|present|not written by this script, not copied|' + $facts)",
            "$lines.Add($config + '|present|written by this script|' + $facts)",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.agents)

    def test_the_setup_record_keeps_copies_for_a_later_restore(self):
        scripts = dict(helper_renders.windows_scripts())
        scripts.update(helper_renders.laptop_scripts())
        for key, script in scripts.items():
            with self.subTest(script=key):
                self.assertIn(RECORD + "\n", script)


class ProtectedFolderTest(unittest.TestCase):
    def setUp(self):
        script = render_capture_script()
        self.save = helper_renders.function_text(script, "Save-EhHostState")
        self.check = helper_renders.function_text(script, "Test-EhProtectedFolder")
        self.assertIsNotNone(self.check)

    def test_the_folder_is_restricted_as_it_is_created_and_checked_before_the_first_write(self):
        f = self.save
        sddl = f.index("$sd.SetSecurityDescriptorSddlForm('" + SDDL + "')")
        create = f.index("[void][System.IO.Directory]::CreateDirectory($tmp, $sd)")
        check = f.index("$problem = Test-EhProtectedFolder $tmp")
        stop = f.index("if ($problem) { throw $problem }", check)
        self.assertLess(sddl, create)
        self.assertLess(create, check)
        self.assertLess(check, stop)
        for write in ("CreateDirectory((Join-Path $tmp", "CreateDirectory($agentCopies)",
                      "& (Join-Path $SystemDir 'auditpol.exe') /backup", "[System.IO.File]::Write"):
            with self.subTest(write=write):
                self.assertLess(stop, f.index(write))
        # The tmp folder is never created any other way.
        self.assertEqual(re.findall(r"CreateDirectory\(\$tmp\b[^)]*\)", f), ["CreateDirectory($tmp, $sd)"])

    def test_a_folder_that_is_not_restricted_stops_the_capture_and_leaves_nothing(self):
        f = self.save
        catch = f.index("} catch {", f.index("[System.IO.Directory]::Move($tmp, $Destination)"))
        failure = f[catch:f.index("\n    }\n", catch)]
        self.assertIn("[System.IO.Directory]::Delete($tmp, $true)", failure)
        self.assertIn("return $problem", failure)
        script = render_capture_script()
        call = script.index("$captureProblem = Save-EhHostState $Destination $null")
        self.assertIn("Write-Host ('CAPTURE-INCOMPLETE: ' + $captureProblem)", script[call:])
        self.assertIn("exit 1", script[call:])

    def test_an_existing_record_with_a_broader_descriptor_is_refused(self):
        f = self.save
        exists = f.index("if ([System.IO.Directory]::Exists($Destination)) {")
        kept = f[exists:f.index("\n    }\n", exists)]
        check = kept.index("$problem = Test-EhProtectedFolder $Destination")
        refuse = kept.index("if ($problem) { return ('the record exists, but ' + $problem) }")
        self.assertLess(check, refuse)
        self.assertLess(refuse, kept.index("return ''"))
        # The stand-alone script refuses an existing folder before it calls the capture.
        script = render_capture_script()
        self.assertLess(script.index("if ([System.IO.Directory]::Exists($Destination) -or "
                                     "[System.IO.File]::Exists($Destination)) {"),
                        script.index("$captureProblem = Save-EhHostState $Destination $null"))

    def test_the_check_reads_back_owner_inheritance_and_every_entry_by_sid(self):
        for needle in (
            "$ok = @('S-1-5-32-544', 'S-1-5-18')",
            "if ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { $bad += 'reparse point' }",
            "if ($ok -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) "
            "{ $bad += 'owner' }",
            "if (-not $acl.AreAccessRulesProtected) { $bad += 'inherits' }",
            "foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {",
            "if ($ok -notcontains $rule.IdentityReference.Value) { $bad += ('ace ' + $rule.IdentityReference.Value) }",
            "if ($bad.Count -gt 0) {",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.check)
        # The descriptor the setup gives the protected folder.
        setup = helper_renders.windows_scripts()[SETUP]
        self.assertIn("$sd.SetSecurityDescriptorSddlForm('" + SDDL + "')",
                      helper_renders.function_text(setup, "Initialize-EhDirectory"))


class WordingTest(unittest.TestCase):
    CLAIMS = ("no secret", "nothing secret", "copies nothing")

    def test_nothing_claims_the_capture_copies_no_secret(self):
        texts = dict(helper_renders.powershell_renders())
        step = get_capture_step()
        texts["capture_step"] = "\n".join(str(value) for key, value in step.items() if key != "command")
        texts["windows_helper.py"] = Path(windows_helper.__file__).read_text(encoding="utf-8")
        for key, text in texts.items():
            for claim in self.CLAIMS:
                with self.subTest(text=key, claim=claim):
                    self.assertNotIn(claim, text.lower())

    def test_the_capture_says_where_third_party_secrets_may_go(self):
        texts = {
            "setup": helper_renders.windows_scripts()[SETUP],
            "laptop": helper_renders.laptop_scripts()["laptop/standard/https/token"],
            "capture": render_capture_script(),
        }
        for key, text in texts.items():
            with self.subTest(text=key):
                self.assertIn("may hold third-party secrets", text)
                self.assertIn("only SYSTEM and Administrators", text)
                self.assertIn("the stand-alone capture never copies them", text)
                self.assertIn("are never copied", text)
        explanation = get_capture_step()["explanation"]
        self.assertIn("third-party secrets", explanation)
        self.assertIn("SYSTEM and Administrators", explanation)


if __name__ == "__main__":
    unittest.main()

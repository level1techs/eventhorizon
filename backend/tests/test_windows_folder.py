"""Everything a SYSTEM task runs or trusts lives in a protected folder.

The forwarder used to live in %ProgramData%\\EventHorizon, a folder standard
users can create and write to, and a SYSTEM task ran it every five minutes.
The scripts now use %ProgramFiles%\\EventHorizon, created with an
administrators-and-SYSTEM-only descriptor and read back by SID before step 1.
"""
import re
import unittest

from tests import helper_renders

SDDL = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
STEP_1 = "Write-Step 'Enabling audit policy subcategories'"
EH_DIR = "$EhDir         = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon'"
ARCH_CHECK = "if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {"


class RequirementsTest(unittest.TestCase):
    def test_windows_powershell_51_desktop_64_bit(self):
        scripts = dict(helper_renders.windows_scripts())
        scripts.update(helper_renders.laptop_scripts())
        for key, script in scripts.items():
            with self.subTest(script=key):
                self.assertIn("#Requires -Version 5.1\n", script)
                self.assertIn("#Requires -PSEdition Desktop\n", script)
                self.assertIn(ARCH_CHECK, script)
                # Refused before any path is computed from ProgramFiles.
                self.assertLess(script.index(ARCH_CHECK), script.index(EH_DIR))


class FolderFunctionTest(unittest.TestCase):
    def setUp(self):
        script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        self.function = helper_renders.function_text(script, "Initialize-EhDirectory")
        self.assertIsNotNone(self.function)

    def test_descriptor_is_applied_when_the_folder_is_created(self):
        self.assertIn("$sd.SetSecurityDescriptorSddlForm('" + SDDL + "')", self.function)
        self.assertIn("[void][System.IO.Directory]::CreateDirectory($Path, $sd)", self.function)
        self.assertNotIn("New-Item", self.function)
        self.assertNotIn("icacls", self.function)

    def test_existing_folder_is_reset_unless_it_is_a_reparse_point(self):
        reparse = self.function.index("elseif ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint)")
        reset = self.function.index("[System.IO.Directory]::SetAccessControl($Path, $sd)")
        self.assertLess(reparse, reset)

    def test_read_back_by_sid_fails_closed(self):
        for needle in (
            "$ok = @('S-1-5-32-544', 'S-1-5-18')",
            "$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
            "if (-not $acl.AreAccessRulesProtected) { $bad += 'inherits' }",
            "$acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])",
            "if ($bad.Count -gt 0) {",
            "return $false",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.function)


class SetupScriptTest(unittest.TestCase):
    def test_folder_is_secured_before_step_1_or_the_script_stops(self):
        guard = "if (-not (Initialize-EhDirectory $EhDir)) {"
        for key, script in helper_renders.windows_scripts().items():
            with self.subTest(script=key):
                self.assertIn(EH_DIR, script)
                start = script.index(guard)
                self.assertIn("exit 1", script[start:start + 300])
                self.assertLess(start, script.index(STEP_1))

    def test_powershell_forwarder_lives_in_the_folder_and_never_creates_it(self):
        script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        block = helper_renders.forwarder_block(script, "powershell")
        # The stand-alone shims create registry keys; only the code after them counts.
        block = block[block.index("# --- end stand-alone safety"):]
        self.assertIn(
            "$ForwardDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon'",
            block)
        forwarder = helper_renders.here_string(script, "forwardCode")
        self.assertIn("$StateDir = $PSScriptRoot", forwarder)
        for text in (block, forwarder):
            self.assertNotIn("New-Item", text)
            self.assertNotIn("CreateDirectory", text)
        # The task is registered only after the forwarder was written there.
        self.assertLess(block.index("$forwarderWritten = $true"),
                        block.index("if ($forwarderWritten) {"))
        self.assertLess(block.index("if ($forwarderWritten) {"),
                        block.index("Register-ScheduledTask -TaskName $TaskName"))

    def test_nothing_is_kept_in_programdata_any_more(self):
        old_folder = re.compile(r"ProgramData[^\n]*EventHorizon")
        for key, text in helper_renders.powershell_renders().items():
            # Comments may name the old folder (the cleanup explains itself).
            code = "\n".join(line for line in text.splitlines()
                             if not line.lstrip().startswith("#"))
            with self.subTest(render=key):
                self.assertIsNone(old_folder.search(code))


class LaptopTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.laptop_scripts()["laptop/standard/http/token"]

    def test_elevated_runs_use_the_protected_folder_others_the_profile(self):
        self.assertIn("$StateDir = $EhDir", self.script)
        self.assertIn(
            "$StateDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'EventHorizon'",
            self.script)
        init = self.script.index("if (-not (Initialize-EhDirectory $StateDir)) {")
        self.assertLess(init, self.script.index("if ($Configure -and -not $WhatIf) {"))
        self.assertNotIn("icacls", self.script)


if __name__ == "__main__":
    unittest.main()

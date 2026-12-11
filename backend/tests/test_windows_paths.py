"""System paths come from the system, and system tools are called by full path.

$env:ProgramFiles, $env:ProgramData, $env:TEMP and a bare tool name all come
from an environment that a process of the same user can prepare before the
script is elevated, and under SYSTEM %TEMP% is a folder any user can write to.
"""
import re
import unittest

from app.windows_helper import get_instructions
from tests import helper_renders

TOOLS = ("auditpol", "wevtutil", "sc", "certutil", "icacls", "schtasks", "net", "wecutil", "powershell", "winrm")
# A tool name in command position: at the start of a line, after the call
# operator, or after an opening parenthesis.
BARE_TOOL = re.compile(r"(?:^\s*|&\s*|\(\s*)(" + "|".join(TOOLS) + r")(?:\.exe)?\s", re.M)
ENV_PATH = re.compile(r"\$env:(?:ProgramFiles|ProgramData|TEMP|TMP|LOCALAPPDATA|SystemRoot|windir)\b", re.I)


def code(text):
    """The text without comment-based help blocks and comment lines."""
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


class FullPathTest(unittest.TestCase):
    def test_no_system_tool_is_called_by_bare_name(self):
        for key, text in helper_renders.powershell_renders().items():
            with self.subTest(render=key):
                self.assertEqual(BARE_TOOL.findall(code(text)), [])

    def test_no_path_comes_from_the_environment(self):
        for key, text in helper_renders.powershell_renders().items():
            with self.subTest(render=key):
                self.assertIsNone(ENV_PATH.search(code(text)))

    def test_the_system_directory_is_resolved_once(self):
        scripts = dict(helper_renders.windows_scripts())
        scripts.update(helper_renders.laptop_scripts())
        for key, text in scripts.items():
            with self.subTest(script=key):
                self.assertIn("$SystemDir     = [Environment]::SystemDirectory", text)
        for key, text in helper_renders.forwarder_snippets().items():
            with self.subTest(snippet=key):
                self.assertIn("if (-not $SystemDir) { $SystemDir = [Environment]::SystemDirectory }", text)

    def test_the_audit_backup_is_staged_in_the_protected_folder(self):
        script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        self.assertIn("$auditStage = New-EhStagingDir", script)
        self.assertIn("$auditCsv = Join-Path $auditStage 'auditpolicy.csv'", script)
        self.assertIn("Remove-EhStagingDir $auditStage", script)

    def test_the_first_audit_policy_backup_is_kept_in_the_protected_folder(self):
        scripts = dict(helper_renders.windows_scripts())
        scripts.update(helper_renders.laptop_scripts())
        for key, text in scripts.items():
            with self.subTest(script=key):
                backup = text.index("& (Join-Path $SystemDir 'auditpol.exe') /backup ('/file:' + $auditBackup)")
                first_change = text.index("    Set-AuditSubcategory $sub")
                self.assertLess(backup, first_change)
                self.assertIn("$auditBackupDir = Join-Path $EhDir 'backup'", text)
                self.assertIn("[System.IO.Directory]::GetFiles($auditBackupDir, 'auditpol-*.csv')", text)
                self.assertIn("('auditpol-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '.csv')", text)
                # A re-run after the backup was removed saves a changed policy,
                # so nothing calls it the original.
                step_1 = text[text.index("# ---- Step 1:"):text.index("# ---- Step 2:")]
                self.assertNotIn("original", step_1.lower())

    def test_log_sizes_are_only_ever_raised(self):
        script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        function = helper_renders.function_text(script, "Set-LogSize")
        check = function.index("if ($null -ne $log -and [int64]$log.MaximumSizeInBytes -ge $Bytes) {")
        change = function.index("& (Join-Path $SystemDir 'wevtutil.exe') sl $Channel")
        self.assertLess(check, change)
        self.assertIn("return", function[check:change])

    def test_the_check_finds_a_bare_tool(self):
        self.assertEqual(BARE_TOOL.findall("& certutil.exe -addstore -f Root $p"), ["certutil"])
        self.assertEqual(BARE_TOOL.findall("$m = (net localgroup $g)"), ["net"])
        self.assertEqual(BARE_TOOL.findall("& (Join-Path $SystemDir 'net.exe') localgroup $g"), [])
        self.assertEqual(BARE_TOOL.findall("& winrm.exe set winrm/config/client x"), ["winrm"])


class SystemToolCheckTest(unittest.TestCase):
    """A tool that cannot start must stop the script before it changes anything.

    The native-result check reads $LASTEXITCODE, which a command that never
    started does not set: a missing tool would otherwise be reported as OK with
    the exit code of the command before it (seen on a Windows lab host with
    winrm.exe, which does not exist; WinRM ships as winrm.cmd).
    """

    USED = re.compile(r"Join-Path \$SystemDir '([A-Za-z0-9_.-]+\.exe)'")
    CHECKED = re.compile(r"foreach \(\$Tool in @\(([^)]*)\)\)")

    def test_every_tool_a_script_runs_is_checked_before_it_changes_anything(self):
        families = (
            ("windows", helper_renders.windows_scripts(), "if (-not (Initialize-EhDirectory $EhDir))"),
            ("laptop", helper_renders.laptop_scripts(), "\n    Remove-LegacyEventHorizon\n"),
        )
        for family, renders, first_change in families:
            for key, text in renders.items():
                with self.subTest(family=family, render=key):
                    match = self.CHECKED.search(text)
                    self.assertIsNotNone(match, "the up-front tool check is missing")
                    checked = set(re.findall(r"'([^']+)'", match.group(1)))
                    self.assertLessEqual(set(self.USED.findall(text)), checked)
                    self.assertLess(match.start(), text.index(first_change))

    def test_no_render_gives_the_winrm_client_a_certificate_setting(self):
        # winrm/config/client has no CertificateThumbprint property; WEF picks the
        # machine certificate issued by the SubscriptionManager entry's IssuerCA.
        for key, text in helper_renders.powershell_renders().items():
            with self.subTest(render=key):
                body = code(text)
                self.assertNotIn("CertificateThumbprint", body)
                self.assertNotIn("winrm/config/client", body)

    def test_the_wef_instructions_claim_no_winrm_client_certificate_setting(self):
        for required in (False, True):
            with self.subTest(token_required=required):
                text = " ".join(get_instructions("wef", token_required=required))
                self.assertNotIn("thumbprint", text.lower())
                self.assertIn("IssuerCA", text)


if __name__ == "__main__":
    unittest.main()

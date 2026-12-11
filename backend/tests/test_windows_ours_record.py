"""What the scripts added is recorded as proven facts in ours.txt.

The record of the host as found (state\\original) says what was there before.
ours.txt says what the scripts themselves added: one KEY=value fact per line
in %ProgramFiles%\\EventHorizon\\state\\ours.txt, appended only after the
change succeeded and was read back, so that an undo can later tell what is
proven to be this script's from what merely looks like it. It holds names,
paths, thumbprints and the exact registry data written, never a secret.

Neither PowerShell nor a Windows host is available to the test suite, so
these checks read the generated text.
"""
import re
import unittest

from tests import helper_renders

KEYS = ("CA_ADDED", "CLIENT_CERT", "CLIENT_KEY", "SUBMGR", "SYSMON_INSTALLED", "ELR_MEMBER_ADDED", "TASK",
        "WINLOGBEAT_SERVICE_CREATED")
# The only expressions a fact may record: a thumbprint, a path, a name, the
# exact registry data written, or 1.
VALUES = {
    "CA_ADDED": {"$WefCaSha1", "$CollectorCaSha1"},
    "CLIENT_CERT": {"$WefInstalled.Thumbprint"},
    "CLIENT_KEY": {"$WefKeyPath"},
    "SUBMGR": {"($wefName + '|' + $wefReadText)"},
    "SYSMON_INSTALLED": {"'1'"},
    "ELR_MEMBER_ADDED": {"'1'"},
    "TASK": {"$TaskName", "'fluent-bit'"},
    "WINLOGBEAT_SERVICE_CREATED": {"'1'"},
}
CALL = re.compile(r"Add-EhOursFact '(?P<key>[A-Z_]+)' (?P<value>.+) '(?P<step>[a-z-]+)'(?=\s*\}?\s*$)")
WEF = "windows/wef/standard/https/open"

# For each fact: the render, the steps before the call in text order, and the
# call. A step marked True is a block opener that must contain the call: the
# call is only reached when its condition (the success, then the read-back)
# held. A step marked False only has to come first.
CHECKS = {
    "CA_ADDED (native WEF)": (WEF, [
        ("& (Join-Path $SystemDir 'certutil.exe') -addstore -f Root $WefCaPath | Out-Null", False),
        ("if ($LASTEXITCODE -ne 0) {", False),
        ("} else {", True),
        ("Write-Host ('  OK: collector CA ' + $WefCaSha1 + ' trusted in LocalMachine\\Root')", False),
        ("if (Test-Path -LiteralPath ('Cert:\\LocalMachine\\Root\\' + $WefCaSha1)) {", True),
    ], "Add-EhOursFact 'CA_ADDED' $WefCaSha1 'forwarder-wef'"),
    "CA_ADDED (laptop)": ("laptop/standard/https/token", [
        ("& (Join-Path $SystemDir 'certutil.exe') -addstore -f Root $caPath | Out-Null", False),
        ("if (Test-NativeResult 'ca-trust' 'certutil -addstore -f Root' $LASTEXITCODE) {", True),
        ("if (Test-Path -LiteralPath ('Cert:\\LocalMachine\\Root\\' + $CollectorCaSha1)) {", True),
    ], "Add-EhOursFact 'CA_ADDED' $CollectorCaSha1 'ca-trust'"),
    "CLIENT_CERT": (WEF, [
        ("Import-PfxCertificate -FilePath $PfxPath", False),
        ("$WefImported = $true", False),
        ("} elseif (-not $WefInstalled.HasPrivateKey) {", False),
        ("} else {", True),
        ("$WefCertVerified = $true", False),
        ("if ($WefImported) {", True),
    ], "Add-EhOursFact 'CLIENT_CERT' $WefInstalled.Thumbprint 'forwarder-wef'"),
    "CLIENT_KEY": (WEF, [
        ("if (Test-Path -LiteralPath $WefCandidate) { $WefKeyPath = $WefCandidate; break }", False),
        ("could not locate the private key file for the imported WEF certificate", False),
        ("} else {", True),
        ("if ($WefImported -and $WefCertVerified) {", True),
    ], "Add-EhOursFact 'CLIENT_KEY' $WefKeyPath 'forwarder-wef'"),
    "SUBMGR": (WEF, [
        ("Set-RegValue -Path $wefRegPath -Name $wefName -Value $wefUrl", False),
        ("if ($wefValueOk) {", True),
        ("if ($wefReadOk) {", True),
        ("} elseif ($wefReadText -cne $wefUrl) {", False),
        ("} else {", True),
        ("Write-Host ('  OK: SubscriptionManager ' + $wefName + ' = ' + $wefReadText)", False),
    ], "Add-EhOursFact 'SUBMGR' ($wefName + '|' + $wefReadText) 'forwarder-wef'"),
    "SYSMON_INSTALLED (setup)": ("windows/powershell/standard/http/open", [
        ("& $serviceImage -c $ConfigPath | Out-Null", False),
        ("} else {", True),
        ("& $sysmonExe -accepteula -i $ConfigPath | Out-Null", False),
        ("if (Test-NativeResult 'sysmon-install' 'Sysmon64 install' $LASTEXITCODE) {", True),
        ("if ($null -ne (Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue)) {", True),
    ], "Add-EhOursFact 'SYSMON_INSTALLED' '1' 'sysmon-install'"),
    "SYSMON_INSTALLED (laptop)": ("laptop/standard/http/open", [
        ("& $sysmonExe -accepteula -i $ConfigPath | Out-Null", False),
        ("if (Test-NativeResult 'sysmon-install' 'Sysmon64 install' $LASTEXITCODE) {", True),
        ("if ($null -ne (Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue)) {", True),
    ], "Add-EhOursFact 'SYSMON_INSTALLED' '1' 'sysmon-install'"),
    "ELR_MEMBER_ADDED": (WEF, [
        ("$WefElrAdded = $false", False),
        ("& (Join-Path $SystemDir 'net.exe') localgroup $group $networkService /add", False),
        ("$WefElrAdded = (Test-NativeResult 'forwarder-wef' ('add NETWORK SERVICE (' + $networkService", False),
        ("$members = (& (Join-Path $SystemDir 'net.exe') localgroup $group 2>$null) -join", False),
        ("if ($members -notmatch [regex]::Escape($networkService)) {", False),
        ("} elseif ($WefElrAdded) {", True),
    ], "Add-EhOursFact 'ELR_MEMBER_ADDED' '1' 'forwarder-wef'"),
    "TASK (PowerShell forwarder)": ("windows/powershell/standard/http/open", [
        ("Register-ScheduledTask -TaskName $TaskName -Xml $taskXml -Force -ErrorAction Stop | Out-Null", False),
        ("$registeredTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop", False),
        ("if ($null -ne $registeredTask) {", True),
    ], "Add-EhOursFact 'TASK' $TaskName 'forwarder-powershell'"),
    "TASK (Fluent Bit)": ("windows/fluentbit/standard/http/open", [
        ("Register-ScheduledTask -TaskName 'fluent-bit' -Xml $fluentTaskXml -Force -ErrorAction Stop | Out-Null",
         False),
        ("if ($null -ne (Get-ScheduledTask -TaskName 'fluent-bit' -ErrorAction SilentlyContinue)) {", True),
    ], "Add-EhOursFact 'TASK' 'fluent-bit' 'forwarder-fluentbit'"),
    "WINLOGBEAT_SERVICE_CREATED": ("windows/winlogbeat/standard/http/open", [
        ("$beatServiceBefore = Get-Service -Name 'winlogbeat' -ErrorAction SilentlyContinue", False),
        ("-ExecutionPolicy Bypass -File $BeatInstaller", False),
        ("if (Test-NativeResult 'forwarder-winlogbeat' 'install-service-winlogbeat.ps1' $LASTEXITCODE) {", True),
        ("if ($null -eq $beatServiceBefore -and $null -ne (Get-Service -Name 'winlogbeat' "
         "-ErrorAction SilentlyContinue)) {", True),
    ], "Add-EhOursFact 'WINLOGBEAT_SERVICE_CREATED' '1' 'forwarder-winlogbeat'"),
}


def code(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def facts(text):
    """(key, value, step) of every Add-EhOursFact call in the code of ``text``."""
    found = []
    for line in code(text).splitlines():
        if "Add-EhOursFact '" in line:
            match = CALL.search(line)
            assert match, line
            found.append((match.group("key"), match.group("value"), match.group("step")))
    return found


def inside(text, opener, call):
    """Whether the call at index ``call`` is in the block the line at ``opener`` opens."""
    start = text.rfind("\n", 0, opener) + 1
    end = text.index("\n", opener)
    if call < end:
        return text.index("{", opener) < call
    base = len(text[start:opener]) - len(text[start:opener].lstrip(" "))
    for line in text[end + 1:text.index("\n", call)].splitlines():
        if line.strip() and not line.lstrip().startswith("#") and len(line) - len(line.lstrip(" ")) <= base:
            return False
    return True


class FactTest(unittest.TestCase):
    def test_every_fact_is_written_after_its_success_check(self):
        renders = helper_renders.powershell_renders()
        for name, (key, steps, call) in CHECKS.items():
            with self.subTest(fact=name):
                text = renders[key]
                self.assertEqual(text.count(call), 1)
                position = 0
                openers = []
                for snippet, opens in steps:
                    position = text.index(snippet, position)
                    if opens:
                        openers.append(position)
                    position += len(snippet)
                where = text.index(call)
                self.assertLess(position, where)
                for opener in openers:
                    self.assertTrue(inside(text, opener, where), text[opener:where])

    def test_the_check_finds_a_call_outside_its_block(self):
        text = "if ($ok) {\n    Write-Host 'x'\n}\nAdd-EhOursFact 'TASK' $TaskName 'step'\n"
        self.assertFalse(inside(text, 0, text.index("Add-EhOursFact")))
        text = "if ($ok) {\n    Write-Host 'x'\n} else {\n    Add-EhOursFact 'TASK' $TaskName 'step'\n}\n"
        self.assertFalse(inside(text, 0, text.index("Add-EhOursFact")))
        self.assertTrue(inside(text, text.index("} else {"), text.index("Add-EhOursFact")))
        text = "if ($ok) { Add-EhOursFact 'TASK' $TaskName 'step' }\n"
        self.assertTrue(inside(text, 0, text.index("Add-EhOursFact")))

    def test_every_fact_is_checked_and_every_key_is_recorded(self):
        calls = set()
        for text in helper_renders.powershell_renders().values():
            calls.update(facts(text))
        self.assertEqual({key for key, _value, _step in calls}, set(KEYS))
        checked = {call for _key, _steps, call in CHECKS.values()}
        for key, value, step in calls:
            with self.subTest(fact=key, value=value):
                self.assertIn("Add-EhOursFact '%s' %s '%s'" % (key, value, step), checked)

    def test_no_fact_records_a_secret(self):
        for render, text in helper_renders.powershell_renders().items():
            for key, value, _step in facts(text):
                with self.subTest(render=render, fact=key):
                    self.assertIn(value, VALUES[key])
                    for secret in ("$pw", "token", "pfx", "password", "$ch", "cfg"):
                        self.assertNotIn(secret, value.lower())

    def test_the_laptop_records_its_own_changes(self):
        # -Configure installs Sysmon and, for an https collector URL (decided
        # at run time: -CollectorUrl), trusts the collector CA.
        for key, script in helper_renders.laptop_scripts().items():
            with self.subTest(script=key):
                keys = {fact for fact, _value, _step in facts(script)}
                self.assertEqual(keys, {"SYSMON_INSTALLED", "CA_ADDED"})


class WriterTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.windows_scripts()[WEF]
        self.function = helper_renders.function_text(self.script, "Add-EhOursFact")
        self.assertIsNotNone(self.function)

    def test_lines_are_only_ever_appended_as_utf8_without_a_byte_order_mark(self):
        f = self.function
        self.assertIn("$oursFile = Join-Path $stateDir 'ours.txt'", f)
        self.assertIn("$utf8 = New-Object System.Text.UTF8Encoding $false", f)
        self.assertIn("[System.IO.File]::AppendAllText($oursFile, $text, $utf8)", f)
        for forbidden in ("WriteAllText", "WriteAllLines", "Delete(", "Move(", "Remove-Item", "Set-Content",
                          "Out-File", "Add-Content", "FileMode]::Create", "Truncate"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, f)
        self.assertIn("$text = 'SCHEMA=1' + [Environment]::NewLine + $text", f)

    def test_a_torn_last_line_keeps_a_line_of_its_own(self):
        f = self.function
        self.assertIn("[System.IO.FileMode]::Open, [System.IO.FileAccess]::Read", f)
        self.assertIn("[void]$stream.Seek(-1, [System.IO.SeekOrigin]::End)", f)
        self.assertIn("if ($stream.ReadByte() -ne 10) { $text = [Environment]::NewLine + $text }", f)

    def test_a_value_with_a_line_break_is_refused(self):
        f = self.function
        guard = f.index("if ($line.IndexOf([char]10) -ge 0 -or $line.IndexOf([char]13) -ge 0) {")
        self.assertLess(guard, f.index("AppendAllText"))
        self.assertIn("return", f[guard:f.index("try {")])

    def test_the_protected_folder_is_never_created_here(self):
        f = self.function
        refuse = f.index("if (-not [System.IO.Directory]::Exists($EhDir)) { throw")
        self.assertLess(refuse, f.index("[void][System.IO.Directory]::CreateDirectory($stateDir)"))
        self.assertEqual(f.count("CreateDirectory("), 1)

    def test_a_record_that_cannot_be_written_is_a_failed_step(self):
        self.assertIn("Add-Failure $Step ('could not record ' + $line + ' in ' + $oursFile", self.function)
        self.assertIn("Write-Host ('  OK: recorded ' + $line + ' in ' + $oursFile)", self.function)

    def test_both_scripts_carry_the_same_writer(self):
        for key, script in helper_renders.laptop_scripts().items():
            with self.subTest(script=key):
                self.assertEqual(helper_renders.function_text(script, "Add-EhOursFact"), self.function)


class StandaloneBlockTest(unittest.TestCase):
    def test_a_block_that_records_a_fact_carries_the_writer(self):
        script = helper_renders.windows_scripts()[WEF]
        real = helper_renders.function_text(script, "Add-EhOursFact")
        indented = "\n".join("    " + line if line else line for line in real.splitlines())
        for key, snippet in helper_renders.forwarder_snippets().items():
            with self.subTest(snippet=key):
                if facts(snippet):
                    self.assertIn("if (-not (Get-Command Add-EhOursFact -ErrorAction SilentlyContinue)) {\n"
                                  + indented + "\n}", snippet)
                    self.assertIn("if (-not $EhDir) { $EhDir = Join-Path ([Environment]::GetFolderPath("
                                  "'ProgramFiles')) 'EventHorizon' }", snippet)
                    shims = snippet[:snippet.index("# --- end stand-alone safety")]
                    self.assertEqual(shims.count("$EhDir = Join-Path"), 1)
                else:
                    self.assertNotIn("Add-EhOursFact", snippet)

    def test_the_blocks_that_change_something_of_their_own_record_it(self):
        recorded = {key.split("/")[1] for key, snippet in helper_renders.forwarder_snippets().items()
                    if facts(snippet)}
        self.assertEqual(recorded, {"powershell", "fluentbit", "winlogbeat", "wef"})


if __name__ == "__main__":
    unittest.main()

"""docs/WINDOWS-UNDO.md names every change the Windows scripts make.

The page says, per change, what setup does, where the setting as found is
recorded and how to undo it by hand. The list of changes is derived from the
generated scripts: every line that changes something on a host must belong
to a known kind of change below, and the page must name what that line
changes. A script change without a line on the page fails here; so does a
new kind of change that nobody added to the table.
"""
import re
import unittest
from pathlib import Path

from tests import helper_renders

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
UNDO = DOCS / "WINDOWS-UNDO.md"

# A line changes something when it calls a cmdlet or function with one of
# these verbs, a .NET method that writes, deletes or moves, a system tool,
# a program by variable, or downloads to a file.
VERBS = ("Set|New|Remove|Register|Unregister|Start|Stop|Restart|Enable|Disable|Install|Uninstall|Import|"
         "Clear|Move|Copy|Rename|Grant|Revoke|Limit|Protect|Initialize|Save|Add|Out|Export|Write")
COMMAND = re.compile(r"(?<![\w-])(?:" + VERBS + r")-[A-Z]\w*")
# Commands with a changing verb that change nothing on the host.
NOT_CHANGES = {"New-Object", "Add-Failure", "Add-Type", "Start-Sleep", "Import-Csv", "Out-Null", "Out-String",
               "Limit-EhEvent", "Export-ScheduledTask", "Write-Host", "Write-Step"}
NET_WRITE = re.compile(r"\]::(?:WriteAll\w+|AppendAll\w+|Delete|Copy|Move|CreateDirectory|SetAccessControl)\("
                       r"|ExtractToFile\(|\.(?:DeleteValue|SetValue|CreateSubKey|DeleteSubKey\w*)\(")
TOOL = re.compile(r"& \(Join-Path (?:\$SystemDir|\(\[Environment\]::SystemDirectory\)) '([^']+)'\)|& \$\w+ ")
DOWNLOAD = re.compile(r"-OutFile ")


def logical_lines(text):
    """Code lines, backtick continuations joined, help and comments dropped."""
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    pending = ""
    for line in text.splitlines():
        if line.rstrip().endswith("`"):
            pending += line.strip()[:-1] + " "
            continue
        full = (pending + line.strip()).strip()
        pending = ""
        if full and not full.startswith("#"):
            yield full


def without_strings(line):
    line = re.sub(r"'(?:[^']|'')*'", "''", line)
    return re.sub(r'"(?:[^"`]|`.)*"', '""', line)


def changes(line):
    """Whether a code line changes something on the host."""
    if line.startswith("function ") or "Get-Command " in line:
        return False
    bare = without_strings(line)
    if any(command not in NOT_CHANGES for command in COMMAND.findall(bare)):
        return True
    return bool(NET_WRITE.search(bare) or TOOL.search(line) or DOWNLOAD.search(bare))


def assigned(script, variable):
    """The literal a script assigns to $variable."""
    return re.search(r"\$" + re.escape(variable) + r"\s*=\s*'([^']+)'", script).group(1)


def joined(script, variable):
    """The last path segment of $variable = Join-Path <base> '<path>'."""
    return re.search(r"\$" + re.escape(variable) + r" = Join-Path \$\w+ '([^']+)'", script).group(1).split("\\")[-1]


def audit_subcategories(match, script):
    names = []
    for listed in re.findall(r"foreach \(\$sub in @\(([^)]*)\)\) \{\s*Set-AuditSubcategory", script):
        names.extend(re.findall(r"'([^']+)'", listed))
    return names


def registry_value(match, script):
    name = match.group("name")
    if name == "$wefName":
        return ["SubscriptionManager"]
    name = name.strip("'")
    if name == "*":
        return ["ModuleNames", "`*`"]
    return [name]


def registry_key(match, script):
    return [assigned(script, "psRoot").replace("HKLM:\\", "HKLM\\", 1)]


def channel(match, script):
    value = match.group(1)
    return [assigned(script, value[1:]) if value.startswith("$") else value.strip("'")]


def task(match, script):
    value = match.group(1)
    return [assigned(script, value[1:]) if value.startswith("$") else value.strip("'")]


def agent_config(match, script):
    return [joined(script, match.group(1))]


def group(index):
    return lambda match, script: [match.group(index)]


def fixed(*terms):
    return lambda match, script: list(terms)


READ_ONLY = fixed()

# (pattern on a changing line, the words the page must contain for it)
KINDS = [
    # Step 1: audit policy, and the first-run backup.
    (r"^Set-AuditSubcategory \$sub", audit_subcategories),
    (r"^Set-AuditSubcategory '([^']+)'", group(1)),  # the opt-in subcategory
    (r"auditpol\.exe'\) /set \('/subcategory:' \+ \$Subcategory\)", READ_ONLY),  # inside Set-AuditSubcategory
    (r"auditpol\.exe'\) /backup \('/file:' \+ \$auditBackup\)", fixed("auditpol-<date>.csv")),
    (r"CreateDirectory\(\$auditBackupDir\)", fixed("auditpol-<date>.csv")),
    (r"auditpol\.exe'\) /backup \('/file:' \+ \$auditCsv\)", fixed("staging")),
    # Steps 2 and 3, and the native WEF policy value: registry.
    (r"^Set-RegValue -Path (?P<path>.+?) -Name (?P<name>'[^']+'|\$\w+)", registry_value),
    (r"New-Item -Path \$psRoot -Force", registry_key),
    (r"^New-Item -Path \$Path -Force -ErrorAction Stop", READ_ONLY),  # inside Set-RegValue
    (r"^New-ItemProperty -Path \$Path -Name \$Name ", READ_ONLY),  # inside Set-RegValue
    # Steps 5 and 6: the Sysmon channel descriptor and log sizes.
    (r"^Set-LogSize -Channel (\$\w+|'[^']+')", channel),
    (r"wevtutil\.exe'\) sl \$Channel \('/ms:' \+ \$Bytes\)", READ_ONLY),  # inside Set-LogSize
    (r"wevtutil\.exe'\) sl \$sysmonChannel \('/ca:' \+ \$channelSddl\)",
     fixed("Microsoft-Windows-Sysmon/Operational", "channel access")),
    (r"wevtutil\.exe'\) gl ", READ_ONLY),
    # Step 4: Sysmon.
    (r"Install-SysmonBinary \$sysmonExe", fixed("Sysmon.zip", "Sysmon64.exe")),
    (r"Invoke-WebRequest -Uri 'https://download\.sysinternals\.com/files/Sysmon\.zip' -OutFile \$zip",
     fixed("Sysmon.zip")),
    (r"ExtractToFile\(\$entry, \$staged, \$true\)", fixed("Sysmon.zip")),
    (r"CreateDirectory\(\(Split-Path -Parent \$Destination\)\)", fixed("%ProgramFiles%\\Sysmon")),
    (r"\[System\.IO\.File\]::Copy\(\$staged, \$Destination, \$true\)", fixed("%ProgramFiles%\\Sysmon")),
    (r"\[System\.IO\.File\]::Delete\(\$sysmonExe\)", fixed("Sysmon64.exe")),
    (r"Invoke-WebRequest -Uri \$ConfigUrl -OutFile \$ConfigPath", fixed("sysmonconfig-<profile>.xml")),
    (r"Remove-Item -Path \$ConfigPath ", fixed("sysmonconfig-<profile>.xml")),
    (r"^& \$sysmonExe -accepteula -i \$ConfigPath", fixed("Sysmon64", "SysmonDrv", "EulaAccepted")),
    (r"^& \$serviceImage -c \$ConfigPath", fixed("Sysmon64.exe -c")),
    (r"sc\.exe'\) (?:query|sdshow) ", READ_ONLY),
    # Services: the native WEF block, Sysmon and the agents.
    (r"(?:Start|Stop|Restart)-Service -Name '([^']+)'", group(1)),
    (r"Set-Service -Name '([^']+)' -StartupType", group(1)),
    # The protected folder, its staging folders and the records in it.
    (r"Initialize-EhDirectory \$(?:EhDir|StateDir)", fixed("%ProgramFiles%\\EventHorizon")),
    (r"\[System\.IO\.Directory\]::(?:CreateDirectory|SetAccessControl)\(\$Path, \$sd\)",
     fixed("%ProgramFiles%\\EventHorizon")),
    (r"New-EhStagingDir$|Remove-EhStagingDir |CreateDirectory\(\$dir\)|\]::Delete\(\$Dir, \$true\)",
     fixed("staging")),
    (r"Save-EhHostState ", fixed("state\\original")),
    (r"auditpol\.exe'\) /backup \('/file:' \+ \$auditFile\)", fixed("state\\original", "auditpol.csv")),
    (r"CreateDirectory\(\$tmp, \$sd\)|CreateDirectory\(\(Join-Path \$tmp |WriteAllLines\(\(Join-Path \$tmp "
     r"|\]::Move\(\$tmp, \$Destination\)|\]::Delete\(\$tmp, \$true\)|WriteAllText\(\(Join-Path \$XmlDir ",
     fixed("state\\original")),
    (r"CreateDirectory\(\$agentCopies\)|\]::Copy\(\$config, \(Join-Path \$CopyDir \$name\), \$false\)",
     fixed("state\\original\\agents", "third-party secrets")),
    (r"Add-EhOursFact '([A-Z_]+)'", lambda match, script: ["ours.txt", match.group(1)]),
    (r"CreateDirectory\(\$stateDir\)|AppendAllText\(\$oursFile, ", fixed("ours.txt")),
    # What earlier versions left in ProgramData.
    (r"^Remove-LegacyEventHorizon$", fixed("%ProgramData%\\EventHorizon")),
    (r"Stop-ScheduledTask -TaskName \$name |Unregister-ScheduledTask -TaskName \$name "
     r"|\]::Delete\(\$path\)|\]::Delete\(\$old, \$false\)",
     fixed("%ProgramData%\\EventHorizon", "EventHorizon-Forward", "EventHorizon-PowerShellForward")),
    # The ingest token.
    (r"Install-IngestToken \$TokenSource \$TokenFile", fixed("ingest.token")),
    (r"WriteAllText\(\$Destination, \$script:EhTokenText|\]::Delete\(\$Source\)", fixed("ingest.token")),
    # Native WEF.
    (r"Invoke-WebRequest -Uri \$(?:WefCaUrl|caUrl) -OutFile ", fixed("staging")),
    (r"certutil\.exe'\) -addstore -f Root ", fixed("LocalMachine\\Root", "CA_ADDED")),
    (r"Import-PfxCertificate -FilePath \$PfxPath -CertStoreLocation Cert:\\LocalMachine\\My ",
     fixed("LocalMachine\\My", "wef-client.pfx")),
    (r"\]::Delete\(\$WefSecretFile\)", fixed("wef-client.pfx", "wef-client.password")),
    (r"icacls\.exe'\) \$WefKeyPath /grant '\*S-1-5-20:R'", fixed("S-1-5-20", "MachineKeys")),
    (r"net\.exe'\) localgroup \$group \$networkService /add", fixed("Event Log Readers", "NETWORK SERVICE")),
    (r"net\.exe'\) localgroup \$group 2>\$null", READ_ONLY),
    (r"wecutil\.exe'\) qc /q", fixed("wecutil qc", "Wecsvc")),
    # The PowerShell forwarder and the files it keeps.
    (r"WriteAllText\(\$ForwardScript, ", fixed("forward-events.ps1")),
    (r"schtasks\.exe'\) /delete /tn '([^']+)'", group(1)),
    (r"(?:Register|Start|Stop)-ScheduledTask -TaskName (\$TaskName|'[^']+')", task),
    (r"WriteAllText\(\$StatusFile, |^Save-ForwardStatus ", fixed("forward-status.json")),
    (r"WriteAllText\(\$CursorFile, ", fixed("forward-cursor.json")),
    (r"\]::Delete\(\$LegacyCursorFile\)", fixed("last-forward.txt")),
    # The agents.
    (r"Protect-AgentConfig \$(\w+) ", agent_config),
    (r"WriteAllText\(\$(NxlogConf|FluentConf|BeatConf), ", agent_config),
    (r"WriteAllText\(\$Path, ''\)|icacls\.exe'\) \$Path /inheritance:r ", fixed("/inheritance:r")),
    (r"powershell\.exe'\) -NoProfile -ExecutionPolicy Bypass -File \$BeatInstaller",
     fixed("install-service-winlogbeat.ps1")),
    # The laptop script.
    (r"\]::CreateDirectory\(\$StateDir\)", fixed("%LOCALAPPDATA%\\EventHorizon")),
    (r"^Save-Cursors |Set-Content -Path \$tmp |Move-Item -Path \$tmp -Destination \$StateFile "
     r"|Move-Item -Path \$StateFile -Destination \$backup ", fixed("laptop-state.json")),
    (r"New-Item -Path \$dir -ItemType Directory |WriteAllBytes\(\$dpapiFile, ",
     fixed("ingest.token.dpapi", "%LOCALAPPDATA%\\EventHorizon")),
]
KINDS = [(re.compile(pattern), terms) for pattern, terms in KINDS]


def required_terms(renders):
    """{term: an example line that needs it}, and the changing lines no kind claims."""
    terms, unclaimed = {}, set()
    for script in renders.values():
        for line in logical_lines(script):
            if not changes(line):
                continue
            claimed = False
            for pattern, derive in KINDS:
                match = pattern.search(line)
                if match:
                    claimed = True
                    for term in derive(match, script):
                        terms.setdefault(term, line)
            if not claimed:
                unclaimed.add(line)
    return terms, unclaimed


class EveryChangeIsOnThePageTest(unittest.TestCase):
    def setUp(self):
        self.page = UNDO.read_text(encoding="utf-8")
        self.terms, self.unclaimed = required_terms(helper_renders.powershell_renders())

    def test_every_changing_line_is_a_known_kind_of_change(self):
        self.assertEqual(sorted(self.unclaimed), [])
        self.assertGreater(len(self.terms), 60)

    def test_the_page_names_what_every_change_changes(self):
        missing = {term: line for term, line in self.terms.items() if term not in self.page}
        self.assertEqual(missing, {})

    def test_the_check_finds_a_new_change(self):
        script = ("$psRoot = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell'\n"
                  "Set-RegValue -Path ($psRoot + '\\Transcription') -Name 'EnableTranscripting' -Value 1 `\n"
                  "    -Type DWord -Step 'x'\n"
                  "New-NetFirewallRule -DisplayName 'x'\n"
                  "Write-Host 'run Stop-ScheduledTask -TaskName x by hand'\n")
        terms, unclaimed = required_terms({"sample": script})
        self.assertIn("EnableTranscripting", terms)
        self.assertNotIn("EnableTranscripting", self.page)
        self.assertEqual(unclaimed, {"New-NetFirewallRule -DisplayName 'x'"})


class PageContentTest(unittest.TestCase):
    def setUp(self):
        self.page = UNDO.read_text(encoding="utf-8")

    def test_the_title_and_the_record(self):
        self.assertTrue(self.page.startswith("# What the script changes and how to undo it\n"))
        for needle in ("state\\original", "ours.txt", "PROVENANCE=after-earlier-run",
                       "None of the undo commands on this page has been run in a lab yet"):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.page)

    def test_the_never_list(self):
        never = self.page[self.page.index("## What never to do"):]
        for needle in ("wevtutil cl", "Clear-EventLog", "Limit-EventLog", "auditpol /restore", "/clear",
                       "/remove", "Remove-Item -Recurse", "Remove-ItemProperty", "remoting session",
                       "domain controller", "ELR_MEMBER_ADDED=1", "name alone", "WELC_TLS_MODE=provided"):
            with self.subTest(needle=needle):
                self.assertIn(needle, never)

    def test_the_audit_undo_is_per_subcategory_never_a_restore(self):
        audit = self.page[self.page.index("### Audit policy"):self.page.index("### Command line")]
        self.assertIn("auditpol /set /subcategory:", audit)
        self.assertIn("Subcategory GUID", audit)
        for line in self.page.splitlines():
            if "auditpol /restore" in line:
                with self.subTest(line=line):
                    self.assertRegex(line.lower(), r"never|not ")

    def test_the_provided_tls_caveat(self):
        section = self.page[self.page.index("## Certificates when the collector uses WELC_TLS_MODE=provided"):]
        for needle in ("ca.pem", "organization", "Root", "CLIENT_CERT"):
            with self.subTest(needle=needle):
                self.assertIn(needle, section)

    def test_the_lab_compare_has_an_allow_list_and_a_positive_control(self):
        lab = self.page[self.page.index("## Lab: capture before and after setup"):]
        for needle in ("capture_step", "event-horizon-capture.ps1", "-Destination", "CAPTURE-COMPLETE",
                       "CAPTURE-INCOMPLETE", "Compare-Object", "Expected differences", "Positive control",
                       "blind", "state\\original", "SYSTEM and Administrators only", "elevated",
                       "never copies"):
            with self.subTest(needle=needle):
                self.assertIn(needle, lab)

    def test_the_pages_that_describe_setup_link_here(self):
        for name in ("INGEST-FORWARDERS.md", "WINDOWS-AUDIT-POLICY.md"):
            with self.subTest(page=name):
                text = (DOCS / name).read_text(encoding="utf-8")
                self.assertIn("(WINDOWS-UNDO.md", text)
                # Neither recommends restoring the whole audit policy any more.
                self.assertNotIn("auditpol /restore /file:<that file>`\nundoes", text)
                for line in text.splitlines():
                    if "auditpol /restore" in line:
                        self.assertRegex(line.lower(), r"never|not ")


if __name__ == "__main__":
    unittest.main()

"""The setup scripts record the host as they found it before changing it.

Only the audit policy had a record, a backup taken on the first run, so
nothing on a host said what the other changes had replaced, and a backup
taken after a failed first run held the policy the script had set. Before
step 1 the setup script, and the laptop script at the start of -Configure,
now write the settings they can change to
%ProgramFiles%\\EventHorizon\\state\\original, once: into original.tmp-<id>
first, renamed when every section is complete, and never written again. A
capture that fails stops the run before any change.

Neither PowerShell nor a Windows host is available to the test suite, so
these checks read the generated text.
"""
import re
import unittest

from app import windows_helper
from tests import helper_renders

STEP_1 = "Write-Step 'Enabling audit policy subcategories'"
INIT = "if (-not (Initialize-EhDirectory $EhDir)) {"
FOLDER_STATE = "$EhFolderState = @(Get-EhFolderState)"
CAPTURE = ("$captureProblem = Save-EhHostState (Join-Path (Join-Path $EhDir 'state') 'original') "
           "$EhFolderState -CopyAgentConfigs")
FUNCTION = re.compile(r"^function ([A-Za-z][\w-]*) \{", re.M)
SCRIPT = "windows/wef/standard/https/open"


def capture_function_names():
    """The functions the capture consists of, as the module defines them."""
    names = FUNCTION.findall(windows_helper._CAPTURE_FUNCTIONS)
    assert "Save-EhHostState" in names and "Get-EhFolderState" in names, names
    return names


def capture_text(script):
    """The source of every capture function, as the script renders it."""
    parts = []
    for name in capture_function_names():
        text = helper_renders.function_text(script, name)
        assert text is not None, name
        parts.append(text)
    return "\n".join(parts)


def code(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def stop_branch(script, call):
    """The if block that follows the capture call, up to its closing brace."""
    start = script.index("if ($captureProblem) {", call)
    indent = script[script.rindex("\n", 0, start) + 1:start]
    return script[start:script.index("\n" + indent + "}\n", start)]


class SetupOrderTest(unittest.TestCase):
    def test_the_capture_runs_before_step_1_and_stops_the_run_on_failure(self):
        for key, script in helper_renders.windows_scripts().items():
            with self.subTest(script=key):
                call = script.index(CAPTURE)
                self.assertEqual(script.count("Save-EhHostState ("), 1)
                # The protected folder exists by then; nothing else has changed.
                self.assertLess(script.index(INIT), call)
                self.assertLess(script.index("Remove-EhStagingDir (Join-Path $EhDir 'staging')"), call)
                self.assertLess(call, script.index("\nRemove-LegacyEventHorizon\n"))
                self.assertLess(call, script.index(STEP_1))
                if "/wef/" not in key:
                    self.assertLess(call, script.index("if (-not (Install-IngestToken $TokenSource $TokenFile)) {"))
                stop = stop_branch(script, call)
                self.assertIn("Stopped before step 1", stop)
                self.assertIn("$captureProblem", stop)
                self.assertTrue(stop.rstrip().endswith("exit 1"), stop)

    def test_the_folder_is_read_before_it_is_created_or_reset(self):
        for key, script in helper_renders.windows_scripts().items():
            with self.subTest(script=key):
                self.assertLess(script.index(FOLDER_STATE), script.index(INIT))
                # After the up-front checks, which stop without changing anything.
                self.assertLess(script.index("$MissingTools = @()"), script.index(FOLDER_STATE))


class CaptureFunctionTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.windows_scripts()[SCRIPT]
        self.function = helper_renders.function_text(self.script, "Save-EhHostState")
        self.assertIsNotNone(self.function)

    def test_written_to_a_tmp_folder_and_renamed_when_complete(self):
        f = self.function
        tmp = f.index("$tmp = $Destination + '.tmp-' + [guid]::NewGuid().ToString('N')")
        create = f.index("[void][System.IO.Directory]::CreateDirectory($tmp, $sd)")
        rename = f.index("[System.IO.Directory]::Move($tmp, $Destination)")
        self.assertLess(tmp, create)
        self.assertLess(create, rename)
        writes = list(re.finditer(r"\[System\.IO\.File\]::Write\w+\(\(Join-Path (\$\w+) ", f))
        self.assertGreaterEqual(len(writes), 2)
        for write in writes:
            with self.subTest(write=write.group(0)):
                self.assertEqual(write.group(1), "$tmp")
                self.assertLess(write.start(), rename)
        self.assertIn("$auditFile = Join-Path $tmp 'auditpol.csv'", f)
        # Nothing after the rename but the report: the rename is the last step.
        catch = f.index("} catch {", rename)
        self.assertEqual(f[rename:catch].count("\n"), 1)
        # A failure removes only the tmp folder of this call and returns the reason.
        failure = f[catch:f.index("\n    }\n", catch)]
        self.assertIn("[System.IO.Directory]::Delete($tmp, $true)", failure)
        self.assertIn("return $problem", failure)

    def test_an_existing_record_is_never_written_again(self):
        f = self.function
        exists = f.index("if ([System.IO.Directory]::Exists($Destination)) {")
        kept = f[exists:f.index("\n    }\n", exists)]
        self.assertIn("return ''", kept)
        self.assertLess(exists, f.index("CreateDirectory"))
        self.assertLess(exists, f.index("Get-EhFolderState"))
        # $Destination is only checked, reported, named for the tmp folder
        # and renamed into; nothing deletes or writes it.
        allowed = (
            "param([string]$Destination, [string[]]$FolderState, [switch]$CopyAgentConfigs)",
            "if ([System.IO.Directory]::Exists($Destination)) {",
            "$problem = Test-EhProtectedFolder $Destination",
            "$tmp = $Destination + '.tmp-' + [guid]::NewGuid().ToString('N')",
            "[System.IO.Directory]::Move($tmp, $Destination)",
        )
        for line in code(f).splitlines():
            if "$Destination" not in line:
                continue
            with self.subTest(line=line.strip()):
                self.assertTrue(line.strip() in allowed or line.strip().startswith("Write-Host ("), line)

    def test_the_scripts_name_the_record_folder_only_in_the_capture_call(self):
        scripts = dict(helper_renders.windows_scripts())
        scripts.update(helper_renders.laptop_scripts())
        for key, script in scripts.items():
            with self.subTest(script=key):
                lines = [line for line in code(script).splitlines() if "'original'" in line]
                self.assertEqual(len(lines), 1, lines)
                self.assertIn(CAPTURE, lines[0])

    def test_the_audit_backup_is_validated(self):
        f = self.function
        backup = f.index("& (Join-Path $SystemDir 'auditpol.exe') /backup ('/file:' + $auditFile) | Out-Null")
        exit_check = f.index("if ($LASTEXITCODE -ne 0) { throw ('auditpol /backup exited with code ' + $LASTEXITCODE) }")
        self.assertLess(backup, exit_check)
        # The header row is localized: columns are read by position.
        self.assertIn("Import-Csv -LiteralPath $auditFile -Header 'Machine', 'Target', 'Subcategory', "
                      "'Guid', 'Inclusion', 'Exclusion', 'Value'", f)
        self.assertIn("if ($auditRows.Count -lt 50) { throw", f)
        self.assertIn("{0CCE923F-69AE-11D9-BED3-505054503030}", f)

    def test_every_section_is_a_file_of_its_own(self):
        for name in ("auditpol.csv", "registry.txt", "logs.txt", "log-counts.txt", "services.txt",
                     "groups.txt", "certificates.txt", "keys.txt", "tasks.txt", "agents.txt",
                     "folders.txt", "meta.txt"):
            with self.subTest(file=name):
                self.assertIn("'" + name + "'", self.function)
        # Sorted text, UTF-8 without a byte order mark.
        self.assertIn("[Array]::Sort($lines, [System.StringComparer]::Ordinal)", self.function)
        self.assertIn("$utf8 = New-Object System.Text.UTF8Encoding $false", self.function)

    def test_earlier_onboarding_is_recorded_as_provenance(self):
        f = self.function
        self.assertIn("$meta.Add('PROVENANCE=first-run')", f)
        self.assertIn("$meta.Add('PROVENANCE=after-earlier-run')", f)
        for sign in ("eh-folder|legacy-folder", "'auditpol-*.csv'", "'EventHorizon-PowerShellForward', "
                     "'EventHorizon-Forward'", "'sysmonconfig-*.xml'"):
            with self.subTest(sign=sign):
                self.assertIn(sign, f)

    def test_the_folder_state_never_throws(self):
        f = helper_renders.function_text(self.script, "Get-EhFolderState")
        loop = f.index("foreach ($label in @($folders.Keys)) {")
        self.assertLess(f.index("try {", loop), f.index("$root = New-Object System.IO.DirectoryInfo $path"))
        self.assertIn("'|unreadable|'", f)
        # Never through a link.
        self.assertIn("if ($reparse) { continue }", f)
        self.assertIn("-band [System.IO.FileAttributes]::ReparsePoint) -eq 0) { $pending.Enqueue($entry) }", f)


class CaptureTargetsTest(unittest.TestCase):
    """The capture covers what the scripts change, derived from the scripts."""

    def setUp(self):
        self.scripts = dict(helper_renders.windows_scripts())
        self.scripts.update(helper_renders.laptop_scripts())
        self.script = self.scripts[SCRIPT]

    def test_every_registry_value_the_scripts_write(self):
        registry = helper_renders.function_text(self.script, "Get-EhRegistryState")
        trees = re.findall(r"'(HKLM\\[^'|]+)'", registry[:registry.index("$values = @(")])
        values = set(re.findall(r"'(HKLM\\[^'|]+\|[^']+)'", registry))
        found = 0
        call = re.compile(r"Set-RegValue -Path (?P<path>'[^']+'|\(\$psRoot \+ '[^']+'\)|\$\w+)\s*`?\s*"
                          r"-Name (?P<name>'[^']+'|\$\w+)")
        for key, script in self.scripts.items():
            for match in call.finditer(code(script)):
                path = self.resolve(match.group("path"), script)
                with self.subTest(script=key, path=path):
                    found += 1
                    self.assertTrue(any(path == tree or path.startswith(tree + "\\") for tree in trees), path)
                    if match.group("name").startswith("'"):
                        self.assertIn(path + "|" + match.group("name").strip("'"), values)
        self.assertGreater(found, 0)

    @staticmethod
    def resolve(expression, script):
        if expression.startswith("'"):
            path = expression.strip("'")
        elif expression.startswith("($psRoot"):
            root = re.search(r"\$psRoot = '([^']+)'", script).group(1)
            path = root + re.search(r"'([^']+)'", expression).group(1)
        else:
            path = re.search(re.escape(expression) + r" = '([^']+)'", script).group(1)
        return path.replace("HKLM:\\", "HKLM\\", 1)

    def test_every_event_log_the_scripts_size_and_the_sysmon_descriptor(self):
        logs = helper_renders.function_text(self.script, "Get-EhLogState")
        channels = set(re.findall(r"Set-LogSize -Channel '([^']+)'", self.script))
        channels.add(re.search(r"\$sysmonChannel = '([^']+)'", self.script).group(1))
        self.assertEqual(len(channels), 5)
        for channel in channels:
            with self.subTest(channel=channel):
                self.assertIn("'" + channel + "'", logs)
        self.assertIn("'ForwardedEvents'", logs)
        self.assertIn("$lines.Add($channel + '|SecurityDescriptor|' + $log.SecurityDescriptor)", logs)
        self.assertIn("$lines.Add($channel + '|MaximumSizeInBytes|' + $log.MaximumSizeInBytes)", logs)

    def test_every_service_the_scripts_start_stop_or_install(self):
        services = helper_renders.function_text(self.script, "Get-EhServiceState")
        listed = re.search(r"foreach \(\$name in @\(([^)]*)\)\) \{", services).group(1)
        touched = set()
        for script in self.scripts.values():
            touched.update(re.findall(r"(?:Start|Stop|Restart|Set|Get)-Service -Name '([^']+)'", code(script)))
        self.assertLessEqual({"WinRM", "Wecsvc", "Sysmon64", "nxlog", "winlogbeat"}, touched)
        for name in touched | {"SysmonDrv"}:
            with self.subTest(service=name):
                self.assertIn("'" + name + "'", listed)
        # State and start mode, and the start values from the service key.
        self.assertIn("'|State=' + $item.State + '|StartMode=' + $item.StartMode", services)
        registry = helper_renders.function_text(self.script, "Get-EhRegistryState")
        self.assertIn("@('Start', 'DelayedAutostart', 'ImagePath', 'ObjectName')", registry)

    def test_every_task_the_scripts_register_or_remove(self):
        tasks = helper_renders.function_text(self.script, "Get-EhTaskState")
        names = set()
        for script in self.scripts.values():
            text = code(script)
            names.update(re.findall(r"Register-ScheduledTask -TaskName '([^']+)'", text))
            names.update(re.findall(r"\$TaskName = '([^']+)'", text))
            names.update(re.findall(r"/delete /tn '([^']+)'", text))
        legacy = helper_renders.function_text(self.script, "Remove-LegacyEventHorizon")
        names.update(re.findall(r"'(EventHorizon-[A-Za-z]+)'", legacy))
        self.assertEqual(names, {"EventHorizon-PowerShellForward", "EventHorizon-Forward", "fluent-bit"})
        for name in names:
            with self.subTest(task=name):
                self.assertIn("'" + name + "'", tasks)
        # Every task by path and name, and the definition of ours.
        self.assertIn("$lines.Add('task|' + $task.TaskPath + $task.TaskName)", tasks)
        self.assertIn("Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath", tasks)

    def test_every_agent_configuration_the_blocks_write(self):
        agents = helper_renders.function_text(self.script, "Get-EhAgentState")
        files = set()
        for key in ("windows/nxlog/standard/http/token", "windows/fluentbit/standard/http/token",
                    "windows/winlogbeat/standard/http/token"):
            script = self.scripts[key]
            for variable in re.findall(r"if \(Protect-AgentConfig (\$\w+) ", script):
                assigned = re.search(re.escape(variable) + r" = Join-Path \$\w+ '([^']+)'", script).group(1)
                files.add(assigned.split("\\")[-1])
        self.assertEqual(files, {"nxlog.conf", "fluent-bit.conf", "winlogbeat.yml"})
        for name in files:
            with self.subTest(file=name):
                self.assertIn("'" + name + "'", agents)

    def test_group_membership_by_sid_and_the_certificate_stores(self):
        groups = helper_renders.function_text(self.script, "Get-EhGroupState")
        self.assertIn("$groupSid = 'S-1-5-32-573'", groups)
        self.assertIn("[System.Security.Principal.SecurityIdentifier]::new($sidBytes, 0).Value", groups)
        self.assertIn("Get-LocalGroupMember -SID $groupSid", groups)
        self.assertIn("S-1-5-32-573", helper_renders.forwarder_block(self.script, "wef"))
        certificates = helper_renders.function_text(self.script, "Get-EhCertificateState")
        self.assertIn("foreach ($storeName in @('Root', 'My', 'CA')) {", certificates)
        self.assertIn("[System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly", certificates)

    def test_sysmon_and_the_folders_are_recorded(self):
        files = helper_renders.function_text(self.script, "Get-EhFileState")
        self.assertIn("$sysmonFolder = Join-Path $programFiles 'Sysmon'", files)
        self.assertIn("'Sysmon64.exe'", files)
        self.assertIn("'SysmonDrv.sys'", files)
        folders = helper_renders.function_text(self.script, "Get-EhFolderState")
        self.assertIn("'eh-folder'     = $EhDir", folders)
        self.assertIn("'legacy-folder' = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) "
                      "'EventHorizon')", folders)


class NoSecretInTheCaptureTest(unittest.TestCase):
    def test_the_capture_never_names_the_token_or_the_client_certificate_files(self):
        for key in ("windows/powershell/standard/http/token", "windows/wef/standard/https/open",
                    "laptop/standard/https/token"):
            script = helper_renders.powershell_renders()[key]
            text = capture_text(script)
            for forbidden in ("$TokenFile", "$TokenSource", "ingest.token", "$EhToken", "$script:EhToken",
                              ".pfx", "wef-client", "$PfxPath", "$PfxPasswordFile", "$pw", "password",
                              "Export-PfxCertificate"):
                with self.subTest(script=key, forbidden=forbidden):
                    self.assertNotIn(forbidden.lower(), code(text).lower())

    def test_only_agent_configurations_this_script_did_not_write_are_copied(self):
        script = helper_renders.windows_scripts()[SCRIPT]
        text = code(capture_text(script))
        self.assertEqual(re.findall(r"\[System\.IO\.File\]::Copy\(([^,]+),", text), ["$config"])
        self.assertNotIn("Copy-Item", text)
        agents = helper_renders.function_text(script, "Get-EhAgentState")
        check = agents.index("[System.IO.File]::ReadAllText($config).IndexOf('/api/v1/events', "
                             "[System.StringComparison]::OrdinalIgnoreCase) -ge 0")
        copy = agents.index("[System.IO.File]::Copy($config, (Join-Path $CopyDir $name), $false)")
        self.assertLess(check, copy)
        self.assertIn("} elseif ($CopyDir) {", agents[check:copy])
        # $config only ever takes the fixed list of agent configurations.
        self.assertIn("foreach ($config in $configs) {", agents)
        self.assertEqual(len(re.findall(r"\$config = ", agents)), 0)

    def test_hashes_are_taken_of_agent_configurations_and_sysmon_files_only(self):
        script = helper_renders.windows_scripts()[SCRIPT]
        text = code(capture_text(script))
        self.assertEqual(sorted(set(re.findall(r"Get-FileHash -Algorithm SHA256 -LiteralPath (\$\w+)", text))),
                         ["$config", "$file"])
        files = helper_renders.function_text(script, "Get-EhFileState")
        self.assertNotIn("$EhDir", files)
        self.assertNotIn("EventHorizon", files)


class LaptopTest(unittest.TestCase):
    def test_configure_records_the_host_before_its_first_change(self):
        for key, script in helper_renders.laptop_scripts().items():
            with self.subTest(script=key):
                configure = script.index("if ($Configure -and -not $WhatIf) {")
                tools = script.index("foreach ($Tool in @(", configure)
                call = script.index("    " + CAPTURE + "\n")
                self.assertLess(tools, call)
                self.assertLess(call, script.index("    Remove-LegacyEventHorizon\n"))
                self.assertLess(call, script.index(STEP_1))
                if "/https/" in key:
                    self.assertLess(call, script.index("Write-Step 'Trusting the collector CA certificate'"))
                stop = stop_branch(script, call)
                self.assertIn("-Configure stopped before changing any setting", stop)
                self.assertTrue(stop.rstrip().endswith("exit 1"), stop)
                state = script.index("if ($Configure -and $IsAdmin -and -not $WhatIf) { " + FOLDER_STATE + " }")
                self.assertLess(state, script.index("if (-not (Initialize-EhDirectory $StateDir)) {"))

    def test_the_laptop_runs_the_same_capture(self):
        windows = helper_renders.windows_scripts()[SCRIPT]
        for key, script in helper_renders.laptop_scripts().items():
            for name in capture_function_names():
                with self.subTest(script=key, function=name):
                    self.assertEqual(helper_renders.function_text(script, name),
                                     helper_renders.function_text(windows, name))


if __name__ == "__main__":
    unittest.main()

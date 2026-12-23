# What the script changes and how to undo it

This page lists every change the Windows setup script makes (and the laptop
script's `-Configure`, and a forwarder block run on its own), where the
setting as the host had it is recorded, and the command that undoes the
change by hand. There is no automatic uninstall yet.

Read each command before you run it, and run it only when the record proves
the change is the script's: [What never to do](#what-never-to-do) lists the
rules. Run everything in an elevated 64-bit Windows PowerShell 5.1 on the
host. None of the undo commands on this page has been run in a lab yet; the
lab procedure at the end checks what setup changes and that the record sees
it.

## The record on each host

Before step 1 changes anything, the setup script writes the settings it can
change, as the host has them, to
`%ProgramFiles%\EventHorizon\state\original\`. It writes them once: into
`original.tmp-<id>` first, renamed to `original` when every section is
complete, and never written again, so a later run never records the
script's own values as the original. When the record cannot be written, the
run stops before step 1 and says why. The laptop script's `-Configure` does
the same, into the same folder: there is one record per host. The folder
can be read only by SYSTEM and Administrators.

| File in `state\original` | What it holds |
|---|---|
| `auditpol.csv` | `auditpol /backup` of the whole audit policy, checked to hold at least 50 subcategory rows and Credential Validation |
| `registry.txt` | every registry key the script writes values in, with every subkey and value (kind and unexpanded data), the keys it creates, and each value it writes; `absent` where there was none |
| `logs.txt` | for Security, System, Application, `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Sysmon/Operational` and ForwardedEvents: enabled, maximum size, retention, file path and the channel access descriptor |
| `log-counts.txt` | file size, record count and oldest record number of the same logs |
| `services.txt` | state, start mode, account and image of EventLog, WinRM, Wecsvc, Sysmon64, SysmonDrv, nxlog and winlogbeat, every service or driver that looks like Sysmon, and the descriptors of WinRM and Wecsvc |
| `groups.txt` | the members of Event Log Readers (`S-1-5-32-573`), by SID |
| `certificates.txt` | thumbprint, expiry, private key and subject of every certificate in `LocalMachine\Root`, `LocalMachine\My` and `LocalMachine\CA` |
| `keys.txt` | name and descriptor of every machine key file under `%ProgramData%\Microsoft\Crypto\RSA\MachineKeys` and `...\Crypto\Keys` |
| `tasks.txt`, `tasks\` | the path and name of every scheduled task, and the XML (UTF-16) of each task named `EventHorizon-PowerShellForward`, `EventHorizon-Forward` or `fluent-bit` |
| `agents.txt`, `agents\` | each agent configuration a forwarder block writes: absent, or its size, last write time, SHA-256 and descriptor, and whether this script wrote it; a copy in `agents\` of one it did not write |
| `folders.txt` | `%ProgramFiles%\EventHorizon` and `%ProgramData%\EventHorizon` before this run (descriptor and entries by name), the files in `%ProgramFiles%\Sysmon` and the copies Sysmon installs in the Windows folder (size and SHA-256), and the files the agents keep |
| `meta.txt` | `SCHEMA=1`, the time, the computer, `DOMAIN_ROLE` (4 or 5 is a domain controller), the line count of each file, and `PROVENANCE` |

Agent configurations the script did not write may hold third-party secrets,
such as another system's output password or API key. The setup's record
copies them into `state\original\agents` only, for a later restore, and the
lab capture never copies them. The ingest token, `.pfx` files, their
passwords and private keys are never copied.

`PROVENANCE=first-run` means nothing of an earlier run was found.
`PROVENANCE=after-earlier-run` (with `SIGN=` lines that say what was found:
the protected folder, the old `%ProgramData%\EventHorizon` folder, the
script's tasks, a Sysmon configuration it downloads, an audit policy backup)
means an earlier version had already changed the host before the record was
written. Hosts set up before this version get that record on their next run.
There, a value in `original` that equals what the script sets is unknown,
not the original: leave it as it is.

`%ProgramFiles%\EventHorizon\state\ours.txt` holds what the scripts proved
they added, one `KEY=value` line each, appended only after the change
succeeded and was read back. It starts with `SCHEMA=1`, is UTF-8 without a
byte order mark and is never rewritten. A last line without a line end was
cut off by an interrupted run: ignore it, and ignore any line that is not
one of these:

| Line | Written when |
|---|---|
| `CA_ADDED=<sha1>` | the script added the collector CA to `LocalMachine\Root`, and the store lists it |
| `CLIENT_CERT=<thumbprint>` | the native WEF block imported this certificate from `wef-client.pfx` into `LocalMachine\My`, with its private key |
| `CLIENT_KEY=<path>` | the private key file of that certificate |
| `SUBMGR=<name>\|<data>` | the script wrote this SubscriptionManager value and read it back unchanged |
| `SYSMON_INSTALLED=1` | the script installed Sysmon (`-i`), and the Sysmon64 service exists |
| `ELR_MEMBER_ADDED=1` | the script added NETWORK SERVICE to Event Log Readers, and the group lists it |
| `TASK=<name>` | the script registered this task and read it back: `EventHorizon-PowerShellForward` or `fluent-bit` |
| `WINLOGBEAT_SERVICE_CREATED=1` | the vendor installer created the winlogbeat service, which did not exist before |

To look at the record:

```powershell
$state = Join-Path $env:ProgramFiles 'EventHorizon\state'
Get-Content -Encoding UTF8 (Join-Path $state 'ours.txt')
Get-Content -Encoding UTF8 (Join-Path $state 'original\meta.txt')
Select-String -SimpleMatch 'EnableModuleLogging' -LiteralPath (Join-Path $state 'original\registry.txt')
```

`%ProgramFiles%\EventHorizon\backup\auditpol-<date>.csv` is the older audit
backup the first run saves before step 1. It may not be the policy as it
was: a host set up by an earlier version, or a first run whose backup
failed, saved it after the script's own changes. Use
`state\original\auditpol.csv`.

## Changes and how to undo them

Each part names what setup does, where the setting as found is recorded,
and the command that sets it back. The record supplies the values; the
names of what to touch come from this page, never from the record.

### Audit policy

**Setup** (step 1) sets these subcategories to Success and Failure with
`auditpol /set /subcategory:<name>`: Credential Validation, Kerberos
Authentication Service, Kerberos Service Ticket Operations, Other Account
Logon Events, Process Creation, Logon, Logoff, Account Lockout, Special
Logon, Security Group Management, User Account Management, Audit Policy
Change, Authentication Policy Change, Sensitive Privilege Use, Removable
Storage, Other Logon/Logoff Events, Registry and File System. It sets
Filtering Platform Connection to Failure only (Success and Failure when the
script was generated with `-IncludeAllowedConnections`). Before its first
change it saves `backup\auditpol-<date>.csv`.

**Recorded** in `state\original\auditpol.csv`.

**Undo** one subcategory at a time, matched by `Subcategory GUID` (names
are localized), and only where the subcategory still has the value the
script set and the original differs. This prints the commands and changes
nothing:

```powershell
$orig = Join-Path $env:ProgramFiles 'EventHorizon\state\original\auditpol.csv'
$now = Join-Path ([System.IO.Path]::GetTempPath()) 'auditpol-now.csv'
auditpol /backup "/file:$now"
# The subcategories the script sets, with the value it sets (3 Success and
# Failure, 2 Failure only). Check the GUIDs with: auditpol /list /subcategory:* /v
$ours = @{
    '{0CCE923F-69AE-11D9-BED3-505054503030}' = '3'   # Credential Validation
    '{0CCE9242-69AE-11D9-BED3-505054503030}' = '3'   # Kerberos Authentication Service
    '{0CCE9240-69AE-11D9-BED3-505054503030}' = '3'   # Kerberos Service Ticket Operations
    '{0CCE9241-69AE-11D9-BED3-505054503030}' = '3'   # Other Account Logon Events
    '{0CCE922B-69AE-11D9-BED3-505054503030}' = '3'   # Process Creation
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = '3'   # Logon
    '{0CCE9216-69AE-11D9-BED3-505054503030}' = '3'   # Logoff
    '{0CCE9217-69AE-11D9-BED3-505054503030}' = '3'   # Account Lockout
    '{0CCE921B-69AE-11D9-BED3-505054503030}' = '3'   # Special Logon
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = '3'   # Security Group Management
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = '3'   # User Account Management
    '{0CCE922F-69AE-11D9-BED3-505054503030}' = '3'   # Audit Policy Change
    '{0CCE9230-69AE-11D9-BED3-505054503030}' = '3'   # Authentication Policy Change
    '{0CCE9228-69AE-11D9-BED3-505054503030}' = '3'   # Sensitive Privilege Use
    '{0CCE9245-69AE-11D9-BED3-505054503030}' = '3'   # Removable Storage
    '{0CCE921C-69AE-11D9-BED3-505054503030}' = '3'   # Other Logon/Logoff Events
    '{0CCE921E-69AE-11D9-BED3-505054503030}' = '3'   # Registry
    '{0CCE921D-69AE-11D9-BED3-505054503030}' = '3'   # File System
    '{0CCE9226-69AE-11D9-BED3-505054503030}' = '2'   # Filtering Platform Connection (3 with -IncludeAllowedConnections)
}
$flags = @{
    '0' = '/success:disable /failure:disable'; '1' = '/success:enable /failure:disable'
    '2' = '/success:disable /failure:enable';  '3' = '/success:enable /failure:enable'
}
# The header row is localized: columns by position.
$columns = 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value'
$before = @{}
Import-Csv $orig -Header $columns | Select-Object -Skip 1 | Where-Object { $_.Guid } |
    ForEach-Object { $before[$_.Guid.ToUpper()] = $_.Value }
Import-Csv $now -Header $columns | Select-Object -Skip 1 | Where-Object { $_.Guid } | ForEach-Object {
    $guid = $_.Guid.ToUpper()
    if (-not $ours.ContainsKey($guid) -or -not $before.ContainsKey($guid)) { return }
    if ($_.Value -ne $ours[$guid]) { '# {0}: changed since setup, left as it is' -f $_.Subcategory; return }
    if ($before[$guid] -eq $_.Value) { return }
    'auditpol /set /subcategory:"{0}" {1}   # {2}: {3} back to {4}' -f $guid, $flags[$before[$guid]], $_.Subcategory, $_.Value, $before[$guid]
}
```

Run the printed `auditpol /set` lines you agree with.
Never use `auditpol /restore` for this: it replaces the whole policy from
the file, including every subcategory changed after setup, the per-user
policy and the audit options. Never `/clear` or `/remove` either. When Group Policy
sets the advanced audit policy on this host (a domain member, or a local
policy), a value set back by hand holds only until the policy applies
again; check with `gpupdate /target:computer /force` and
`auditpol /get /category:*`, and change the policy instead.

### Command line in process creation events

**Setup** (step 2) sets `ProcessCreationIncludeCmdLine_Enabled` = 1
(DWord) under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`,
creating the key when it is missing.

**Recorded** in `registry.txt`, on the line
`value|HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit|ProcessCreationIncludeCmdLine_Enabled|...`.

**Undo** with the registry procedure below.

### PowerShell logging

**Setup** (step 3) creates `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell`
when it is missing, and under it sets:

| Key | Value | Data |
|---|---|---|
| `ModuleLogging` | `EnableModuleLogging` | 1 (DWord) |
| `ModuleLogging\ModuleNames` | `*` | `*` (String) |
| `ScriptBlockLogging` | `EnableScriptBlockLogging` | 1 (DWord) |
| `ScriptBlockLogging` | `EnableScriptBlockInvocationLogging` | 0 (DWord) |

Earlier versions set `EnableScriptBlockInvocationLogging` to 1; on a host
they set up, the original may hold that 1.

**Recorded** in `registry.txt`: each key `present` or `absent`, each value
with its kind and data, or `absent`.

**Undo** with the registry procedure below. The value named `*` in
`ModuleNames` must be deleted with the .NET call shown there:
`Remove-ItemProperty -Name '*'` takes the name as a wildcard and deletes
every value in the key, including module names someone else listed.

### The registry procedure

A line of `registry.txt` reads `value|<key>|<name>|<kind>|<data>` or
`value|<key>|<name>|absent`, and `key|<key>|present` or `key|<key>|absent`.
DWord data is hex (`0x00000001`); string data follows `text:`, or `hex:`
when it is not printable ASCII.

1. Read the value as it is now:

   ```powershell
   $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging', $true)
   $key.GetValueKind('EnableModuleLogging'); $key.GetValue('EnableModuleLogging')
   ```

2. Change it only when it still holds what the script writes (the tables
   above) and the recorded original differs. Otherwise someone changed it
   after setup: leave it.
3. When the original was `absent`, delete the value; otherwise write the
   original back with the recorded kind:

   ```powershell
   $key.DeleteValue('EnableModuleLogging', $false)
   $key.SetValue('EnableModuleLogging', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
   $key.Close()
   ```

   For the value named `*`, open `...\ModuleLogging\ModuleNames` and call
   `$key.DeleteValue('*', $false)`: the .NET call takes the name literally.
4. Remove a key only when `registry.txt` says `key|...|absent` and it is
   empty now, deepest key first:

   ```powershell
   $path = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'
   $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
   $empty = ($key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0); $key.Close()
   if ($empty) { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($path) }
   ```

When a Group Policy sets the same value, deleting it leaves the host
without that logging until the policy applies again; check with
`gpupdate /target:computer /force` and read the value again.

### Sysmon

**Setup** (step 4):

- checks `%ProgramFiles%\Sysmon\Sysmon64.exe`; a copy that fails the
  signature check is deleted, without a copy, and replaced from one
  download of `Sysmon.zip` from Sysinternals, staged in
  `%ProgramFiles%\EventHorizon\staging`; the folder `%ProgramFiles%\Sysmon`
  is created when it is missing;
- downloads the collector's configuration to
  `%ProgramFiles%\Sysmon\sysmonconfig-<profile>.xml`, and deletes it again
  when its hash does not match;
- when Sysmon is not installed, runs `Sysmon64.exe -accepteula -i`, which
  installs the Sysmon64 service and the SysmonDrv driver, copies itself to
  the Windows folder, registers the `Microsoft-Windows-Sysmon/Operational`
  channel, and sets `EulaAccepted` under `HKCU\Software\Sysinternals` for
  the administrator who ran setup (recorded as `SYSMON_INSTALLED=1`);
- when Sysmon is installed, applies the configuration with
  `Sysmon64.exe -c` (the image the service runs): the previous
  configuration is replaced;
- starts the Sysmon64 service when it is stopped.

**Recorded** in `services.txt` (Sysmon64, SysmonDrv, anything else like
Sysmon), `folders.txt` (the files in `%ProgramFiles%\Sysmon` and the copies
in the Windows folder, with SHA-256), `registry.txt` (the service keys,
`HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters` with the
rules that were active, and `HKCU\Software\Sysinternals`), and
`SYSMON_INSTALLED=1` in `ours.txt`.

**Undo** only with `SYSMON_INSTALLED=1` in `ours.txt` and Sysmon64 absent
in `original\services.txt`. Uninstalling Sysmon removes its channel, so
export the log first, to a folder you keep:

```powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\keep\sysmon-operational.evtx
$image = (Get-CimInstance Win32_Service -Filter "Name='Sysmon64'").PathName.Trim('"')
& $image -u
```

Use plain `-u`, not `-u force`. Then delete, by name, the files the script
wrote in `%ProgramFiles%\Sysmon`: `sysmonconfig-standard.xml`,
`sysmonconfig-hardened.xml`, and `Sysmon64.exe` when `original\folders.txt`
does not list it; then the folder, only when it is empty:
`[System.IO.Directory]::Delete((Join-Path $env:ProgramFiles 'Sysmon'), $false)`.
When Sysmon was installed before setup, leave it: see
[What cannot be undone](#what-cannot-be-undone).

### Sysmon channel access

**Setup** (step 5) sets the channel access of
`Microsoft-Windows-Sysmon/Operational` with `wevtutil sl ... /ca:`, so that
Event Log Readers and NETWORK SERVICE can read it:
`O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)(A;;0x1;;;NS)`.

**Recorded** in `logs.txt`
(`Microsoft-Windows-Sysmon/Operational|SecurityDescriptor|...`; `absent`
when Sysmon was not installed, and then the channel goes with Sysmon) and in
`registry.txt` (the channel key, `ChannelAccess`).

**Undo** only when the descriptor is still exactly the one above and the
original differs:

```powershell
(Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational).SecurityDescriptor
wevtutil sl Microsoft-Windows-Sysmon/Operational "/ca:<SecurityDescriptor from original\logs.txt>"
```

### Event log sizes

**Setup** (step 6) raises the maximum size of Security (256 MiB), System
(64 MiB), Application (64 MiB), `Microsoft-Windows-PowerShell/Operational`
(256 MiB) and `Microsoft-Windows-Sysmon/Operational` (1 GiB). A log that is
already larger keeps its size.

**Recorded** in `logs.txt` (`MaximumSizeInBytes`).

**Undo**: leave the sizes. A smaller maximum shortens retention and takes
effect only when the log is next cleared; never clear a log to make it take
effect. If you must, `wevtutil sl Security /ms:<MaximumSizeInBytes from
original\logs.txt>` sets the old maximum.

### Native WEF

The native WEF block (step 8) makes these changes.

**Collector CA.** When the CA is not in `LocalMachine\Root` yet, the block
downloads it into `staging`, checks both fingerprints the script carries,
and adds it with `certutil -addstore -f Root` (recorded as
`CA_ADDED=<sha1>`). Undo only with `CA_ADDED` in `ours.txt`, the thumbprint
absent from `Root` in `original\certificates.txt`, and not when the
collector uses `WELC_TLS_MODE=provided` (see the section on that mode).
Remove the client certificate first, then:

```powershell
Remove-Item -LiteralPath 'Cert:\LocalMachine\Root\<CA_ADDED sha1>'
Get-ChildItem Cert:\LocalMachine\My, Cert:\LocalMachine\CA | Where-Object Thumbprint -eq '<CA_ADDED sha1>'
```

The second line finds a copy of the CA that the `.pfx` import may have put
in `LocalMachine\My` or `LocalMachine\CA`; remove it the same way only when
`original\certificates.txt` does not list it in that store.

**Client certificate and its key.** The block imports `wef-client.pfx` into
`LocalMachine\My` with its private key (`CLIENT_CERT=<thumbprint>`,
`CLIENT_KEY=<path>`), then deletes `wef-client.pfx` and
`wef-client.password` next to the script, and grants NETWORK SERVICE
(`S-1-5-20`) read access to the key file under `MachineKeys` or
`Crypto\Keys`. On a later run without the files it uses an installed
certificate whose chain root matches the pinned client CA, which is never
recorded as the script's. Undo only for a thumbprint in `ours.txt`:

```powershell
Remove-Item -LiteralPath 'Cert:\LocalMachine\My\<CLIENT_CERT thumbprint>' -DeleteKey
Test-Path -LiteralPath '<CLIENT_KEY path>'
```

`Test-Path` must print `False`: the key file and its NETWORK SERVICE grant
are gone. (`certutil -delstore` leaves the key file behind.) Nothing revokes
the certificate on the collector, and a copy of the `.pfx` may remain where
it was downloaded.

**WinRM.** The block sets the WinRM service to start automatically, starts
it, and restarts it. **Recorded** in `services.txt` and `registry.txt`
(`Start`, `DelayedAutostart`). **Undo**: leave it running. Never stop WinRM
or lower its start type from a remoting session or while a WinRM listener
exists (`Get-ChildItem WSMan:\localhost\Listener`). Otherwise set the
recorded start type back with `sc.exe config WinRM start= demand` (`Start`
3), `auto` (2), `delayed-auto` (2 with `DelayedAutostart` 1) or `disabled`
(4).

**NETWORK SERVICE in Event Log Readers.** The block runs
`net localgroup "Event Log Readers" "NETWORK SERVICE" /add` (names
translated from `S-1-5-32-573` and `S-1-5-20`) when the group does not list
it (`ELR_MEMBER_ADDED=1`). **Recorded** in `groups.txt`. **Undo** only when
`ELR_MEMBER_ADDED=1` is in `ours.txt`, `original\groups.txt` does not list
`S-1-5-20`, `DOMAIN_ROLE` in `meta.txt` is not 4 or 5 (on a domain
controller the group is shared by every domain controller), and no other
SubscriptionManager value remains:

```powershell
$group = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-573').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
$account = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-20').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
net localgroup $group $account /delete
```

**Windows Event Collector.** The block runs `wecutil qc /q`, which
configures the Wecsvc service (its start type, and possibly more that a lab
has not mapped yet), and stops and starts Wecsvc. **Recorded** in
`services.txt` (including its descriptor) and `registry.txt`. **Undo**:
leave it; set the recorded start type back with `sc.exe config Wecsvc
start= ...` as for WinRM when you are sure nothing else on the host uses
it.

**SubscriptionManager.** The block writes one value under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager`:
the entry whose `Server=` host is this collector, or the next free number,
with
`Server=https://<WEF host>:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<CA SHA-1>`
(`SUBMGR=<name>|<data>`), and restarts WinRM. **Recorded** in
`registry.txt`. **Undo**: delete the value only when its data is exactly
the recorded data (a Group Policy may have rewritten the key), then restart
WinRM at the console:

```powershell
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager', $true)
if ($key.GetValue('<name>') -ceq '<data>') { $key.DeleteValue('<name>', $false) }
$key.Close()
Restart-Service WinRM -Force
```

### PowerShell forwarder

**Setup** (step 8) writes `%ProgramFiles%\EventHorizon\forward-events.ps1`,
deletes the old task `EventHorizon-Forward` with `schtasks /delete`,
registers the task `EventHorizon-PowerShellForward` from XML (every five
minutes as SYSTEM, recorded as `TASK=EventHorizon-PowerShellForward`) and
starts it once. Each run of the forwarder writes `forward-cursor.json` and
`forward-status.json` next to itself and deletes an old `last-forward.txt`.

**Recorded** in `tasks.txt` and, when a task of that name existed before,
`tasks\EventHorizon-PowerShellForward.xml`.

**Undo** only when the task's action runs
`%ProgramFiles%\EventHorizon\forward-events.ps1`:

```powershell
(Get-ScheduledTask -TaskName EventHorizon-PowerShellForward).Actions | Format-List Execute, Arguments
Disable-ScheduledTask -TaskName EventHorizon-PowerShellForward | Out-Null
Stop-ScheduledTask -TaskName EventHorizon-PowerShellForward
(Get-ScheduledTask -TaskName EventHorizon-PowerShellForward).State   # repeat until it is not Running
Unregister-ScheduledTask -TaskName EventHorizon-PowerShellForward -Confirm:$false
```

Then delete the forwarder's files (see the protected folder below).

### Agent forwarders

For an http collector the nxlog, Fluent Bit and Winlogbeat blocks change
these (an https collector gets no agent configuration):

- `%ProgramFiles%\nxlog\conf\nxlog.conf`,
  `%ProgramFiles%\fluent-bit\conf\fluent-bit.conf` or
  `%ProgramFiles%\Winlogbeat\winlogbeat.yml`: created empty when missing,
  restricted with `icacls /inheritance:r /grant:r *S-1-5-18:F
  *S-1-5-32-544:F` (the descriptor is replaced), and its content replaced
  by a configuration that holds the ingest token;
- the nxlog service is restarted, which starts a stopped one;
- the task `fluent-bit` is registered with `-Force`, replacing a task of
  that name, and started (`TASK=fluent-bit`);
- `install-service-winlogbeat.ps1` (the vendor's installer) creates the
  winlogbeat service, or creates it again, and it is started
  (`WINLOGBEAT_SERVICE_CREATED=1` when it did not exist);
- the agents then write their own data (`fluent-bit.log`, `winlog.db`,
  `%ProgramData%\winlogbeat`).

**Recorded** in `agents.txt` (absent; or size, time, SHA-256, descriptor,
and whether this script wrote it), `state\original\agents` (a copy of a
configuration the script did not write; it may hold third-party secrets),
`tasks.txt` and `tasks\fluent-bit.xml` (when such a task existed), and
`services.txt`.

**Undo**: the configurations hold the ingest token, so stop the agent
first. When `agents.txt` says the file was copied, put the copy and the
recorded descriptor back:

```powershell
$file = Join-Path $env:ProgramFiles 'nxlog\conf\nxlog.conf'
Copy-Item -LiteralPath (Join-Path $env:ProgramFiles 'EventHorizon\state\original\agents\nxlog.conf') -Destination $file
$acl = Get-Acl -LiteralPath $file
$acl.SetSecurityDescriptorSddlForm('<sddl from agents.txt>')
Set-Acl -LiteralPath $file -AclObject $acl
```

When it says `absent`, delete the file. When it says "written by this
script", an earlier run had already written it and its original is not
recorded: delete it or replace it with your own. Re-register the `fluent-bit`
task from `tasks\fluent-bit.xml` when one was recorded
(`Register-ScheduledTask -TaskName fluent-bit -Xml (Get-Content -Raw -LiteralPath <file>) -Force`),
otherwise unregister it, only with `TASK=fluent-bit` in `ours.txt`. Remove
the winlogbeat service only with `WINLOGBEAT_SERVICE_CREATED=1` and
winlogbeat absent in `original\services.txt` (`Stop-Service winlogbeat`,
then the vendor's `uninstall-service-winlogbeat.ps1` or
`sc.exe delete winlogbeat`). The nxlog service state is not set back.
Rotate the ingest token on the collector when the host is no longer
trusted.

### The protected folder

**Setup** creates `%ProgramFiles%\EventHorizon` for SYSTEM and
Administrators only, or resets an existing folder's owner and descriptor,
before step 1. It holds `ingest.token` (moved from next to the script, which
is deleted there), `forward-events.ps1`, `forward-cursor.json`,
`forward-status.json`, `laptop-state.json` (elevated laptop runs),
`backup\auditpol-<date>.csv`, `staging` (empty after a complete run),
`state\original` and `state\ours.txt`.

**Recorded** in `folders.txt`: the `eh-folder` line says whether the folder
existed, with its descriptor and entries.

**Undo** last, file by file:

```powershell
$eh = Join-Path $env:ProgramFiles 'EventHorizon'
foreach ($name in 'ingest.token', 'forward-events.ps1', 'forward-cursor.json', 'forward-status.json', 'laptop-state.json') {
    $file = Join-Path $eh $name
    if ([System.IO.File]::Exists($file)) { [System.IO.File]::Delete($file) }
}
```

Delete `ingest.token` first. Keep `state` and `backup` until everything
else is undone, then remove their files by name and each folder only when
it is empty. Remove `%ProgramFiles%\EventHorizon` itself only when it is
empty and `folders.txt` says it was absent; otherwise set its recorded
descriptor back.

### What earlier versions left behind

Every run removes what earlier versions kept in `%ProgramData%\EventHorizon`,
a folder standard users can write to: the tasks `EventHorizon-PowerShellForward`
and `EventHorizon-Forward` when they run a script from there, the files
`forward-events.ps1`, `last-forward.txt`, `ingest.token`,
`laptop-state.json` and `laptop-state.json.tmp`, and the folder when it is
then empty. This is not undone; `folders.txt` and `tasks.txt` record what
was there.

### Laptop script

`-Configure` runs steps 1 to 6 above with the same record, and for an https
collector trusts the collector CA in `LocalMachine\Root` (`CA_ADDED`).
Elevated runs keep `laptop-state.json` and `ingest.token` in
`%ProgramFiles%\EventHorizon`. Standard-user runs keep `laptop-state.json`
in `%LOCALAPPDATA%\EventHorizon`, and `ingest.token.dpapi` there when the
user saved the token. An elevated undo does not see other users' profiles:
each user deletes those two files.

### A forwarder block run on its own

A block copied into a runbook records its facts in `ours.txt` when
`%ProgramFiles%\EventHorizon` exists; without the folder it reports each
fact it could not record as a failed step. It writes no `state\original`:
only the complete script or `-Configure` does. Undo such a host from
`ours.txt` alone, and leave whatever it cannot prove.

## What cannot be undone

- The Sysmon configuration that was active before setup:
  `registry.txt` keeps its compiled rules (`SysmonDrv\Parameters`) as
  evidence; apply your own configuration file again with `Sysmon64.exe -c`.
- A `Sysmon64.exe` in `%ProgramFiles%\Sysmon` that failed the signature
  check: it is deleted without a copy.
- The files deleted next to the script: `ingest.token`, `wef-client.pfx`
  and `wef-client.password` (copies may remain where they were
  downloaded).
- What earlier versions left in `%ProgramData%\EventHorizon`.
- Events already sent to the collector, and the host's entry there; the
  WEF client certificate is not revoked on the collector.

## What never to do

1. Never clear, shrink by clearing, or disable an event log: no
   `wevtutil cl`, no `Clear-EventLog`, no `Limit-EventLog`.
2. Never run `auditpol /restore`, `/clear` or `/remove`: set back one
   subcategory at a time.
3. Never delete by wildcard or recursively: no `Remove-Item -Recurse`, no
   `Remove-ItemProperty` (the value named `*`), no recursive delete of a
   folder. Delete files by name and a folder only when it is empty.
4. Never stop WinRM or lower its start type from a remoting session or
   while a WinRM listener exists.
5. Never remove NETWORK SERVICE from Event Log Readers on a
   domain controller, while another SubscriptionManager value remains, or
   without `ELR_MEMBER_ADDED=1` in `ours.txt`.
6. Never delete a certificate, task, service, file or registry value on
   the strength of its name alone:

   | Item | Proof that it is the script's |
   |---|---|
   | Task `EventHorizon-PowerShellForward` | its action runs `%ProgramFiles%\EventHorizon\forward-events.ps1` |
   | Task `fluent-bit` | `TASK=fluent-bit`, and it runs `fluent-bit.exe -c` with the recorded configuration as SYSTEM |
   | Files in `%ProgramFiles%\EventHorizon` | the names on this page; anything else stays |
   | SubscriptionManager value | its data equals the `SUBMGR` data exactly |
   | Client certificate | its thumbprint in `CLIENT_CERT` |
   | CA in `LocalMachine\Root` | `CA_ADDED`, and absent from `Root` in `certificates.txt` |
   | Registry values | the data is what the script writes, and the original differs |
   | Audit subcategories | the same, per GUID |
   | Sysmon | `SYSMON_INSTALLED=1`, and Sysmon64 absent in `services.txt` |
   | Agent configuration | it names this collector's `/api/v1/events` path, as the script writes it, and `agents.txt` says whether it was there before |
   | winlogbeat service | `WINLOGBEAT_SERVICE_CREATED=1`, and absent in `services.txt` |

7. Never act on a line of the record that this page does not describe.
8. Never set back a value that is unknown (a record with
   `PROVENANCE=after-earlier-run` that equals what the script sets), and
   never set back to anything less protected than the record says.
9. Never remove the collector CA or a client certificate when the
   collector uses `WELC_TLS_MODE=provided`.

## Certificates when the collector uses WELC_TLS_MODE=provided

With `WELC_TLS_MODE=provided` the operator supplies `ca.pem`
([CONFIGURATION.md](CONFIGURATION.md)), so the CA whose fingerprints the
script carries can be your organization's own CA. Then:

- the CA was most likely in `LocalMachine\Root` before setup, and other
  machine certificates (for remote desktop, network access or directory
  services) chain to it: removing it breaks them;
- "every certificate issued by the CA" includes certificates the script
  never imported, and when no `.pfx` is given the script itself uses an
  installed machine certificate that chains to that CA.

Leave both to whoever runs that CA. Even a `CLIENT_CERT` thumbprint should
be removed only by agreement with them.

## Lab: capture before and after setup

The helper serves the capture the setup script runs as a script on its own,
so a lab tests the code that ships: `GET /api/v1/helper/windows` returns it
as `capture_step.command`, to save as `event-horizon-capture.ps1`. The
first lab run of a new script version also shows what setup really changes.

The capture is read only. It writes only to the folder named by
`-Destination`, through `<Destination>.tmp-<id>` while it runs, which it
creates for SYSTEM and Administrators only, with inheritance disabled, and
checks before writing anything. It refuses a folder that exists. It
never copies an agent configuration: it records each one's size, last
write time, SHA-256 and descriptor. Read and compare the folders from an
elevated prompt.

1. On a machine that trusts the collector's certificate:

   ```bash
   curl -s "http://<collector>:8000/api/v1/helper/windows" \
     | python3 -c 'import json,sys; print(json.load(sys.stdin)["capture_step"]["command"])' \
     > event-horizon-capture.ps1
   ```

   Copy it to the test host, and generate the setup script as usual.
2. Take a snapshot of a host that never ran setup.
3. Capture before setup, in an elevated 64-bit Windows PowerShell 5.1:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\event-horizon-capture.ps1 -Destination C:\ehlab\before
   ```

   The last line must be `CAPTURE-COMPLETE`. `CAPTURE-INCOMPLETE` names the
   section that failed (exit code 1): stop and report it. In
   `C:\ehlab\before\meta.txt`, `SECTION=auditpol.csv` must count at least 50,
   and `tasks.txt`, `certificates.txt` and `services.txt` must not be 0.
4. Run setup.
5. Capture again into `C:\ehlab\after`.
6. Compare:

   ```powershell
   function Compare-EhCapture {
       param([string]$Before, [string]$After)
       foreach ($file in Get-ChildItem -LiteralPath $Before -Recurse -File) {
           $name = $file.FullName.Substring($Before.Length + 1)
           $other = Join-Path $After $name
           if (-not (Test-Path -LiteralPath $other)) { "== $name only in $Before"; continue }
           # The last line on both sides keeps an empty file comparable.
           $left = @(Get-Content -LiteralPath $file.FullName) + '<end>'
           $right = @(Get-Content -LiteralPath $other) + '<end>'
           $diff = Compare-Object $left $right -CaseSensitive
           if ($diff) { "== $name"; $diff | ForEach-Object { $_.SideIndicator + ' ' + $_.InputObject } }
       }
       foreach ($file in Get-ChildItem -LiteralPath $After -Recurse -File) {
           $name = $file.FullName.Substring($After.Length + 1)
           if (-not (Test-Path -LiteralPath (Join-Path $Before $name))) { "== $name only in $After" }
       }
   }
   Compare-EhCapture C:\ehlab\before C:\ehlab\after > C:\ehlab\before-after.txt
   Compare-EhCapture C:\ehlab\before "$env:ProgramFiles\EventHorizon\state\original" > C:\ehlab\before-original.txt
   ```

   `<=` lines are as before, `=>` lines as after. The second comparison
   checks the record setup wrote: it must match `before` except in
   `meta.txt` and `log-counts.txt`, and in `agents.txt` and the `agents`
   copies where setup copied a configuration it did not write.
7. Send `before-after.txt`, `before-original.txt` and both `meta.txt`
   files.

### Expected differences

Written down before the run; anything else that differs is a finding:

- `meta.txt`: `CREATED_UTC`, `PROVENANCE` and its `SIGN` lines, and the
  `SECTION` counts;
- `log-counts.txt`: every line (logs grow);
- `certificates.txt`: roots that Windows adds to `LocalMachine\Root` on its
  own; list them;
- `tasks.txt`: tasks Windows adds or removes on its own; list them;
- `keys.txt`: key files that other software creates; list them;
- the changes in the positive control below.

### Positive control

The before and after comparison must show each change setup made. A change
that does not show means the capture is blind there: report it.

| Change | Where it shows |
|---|---|
| Audit subcategories | `auditpol.csv`: Setting Value 3, or 2 for Filtering Platform Connection, where it was different |
| Command line and PowerShell logging | `registry.txt`: the values and the created keys |
| Log sizes | `logs.txt`: `MaximumSizeInBytes`, where it was smaller |
| Sysmon | `services.txt` (Sysmon64, SysmonDrv), `folders.txt` (`%ProgramFiles%\Sysmon` and the Windows folder), `registry.txt` (`SysmonDrv\Parameters`, `EulaAccepted`), `logs.txt` (the channel) |
| Sysmon channel access | `logs.txt`: `SecurityDescriptor`; `registry.txt`: `ChannelAccess` |
| The protected folder | `folders.txt`: `eh-folder` and its entries |
| PowerShell forwarder | `tasks.txt` and `tasks\EventHorizon-PowerShellForward.xml` |
| WEF: CA and client certificate | `certificates.txt`: `Root` and `My` (and the CA copy in `My` or `CA`, if the import left one) |
| WEF: key file grant | `keys.txt`: `S-1-5-20` in the key file's descriptor |
| WEF: Event Log Readers | `groups.txt`: `S-1-5-20` |
| WEF: WinRM and Wecsvc | `services.txt`, the descriptor lines, and `registry.txt` (`Start`, `DelayedAutostart`) |
| WEF: SubscriptionManager | `registry.txt` |

The capture cannot see the files setup deletes next to the script, WinRM
listeners and URL reservations (compare `netsh http show urlacl` and
`Get-ChildItem WSMan:\localhost\Listener` by hand before and after
`wecutil qc`), running processes, data the agents write later, or other
users' profiles.

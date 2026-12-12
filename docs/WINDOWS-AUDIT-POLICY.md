# Windows audit policy for Event Horizon

Event Horizon consumes the Windows Security channel. Most of what it shows —
4624 logons, 4625 failures, 4688 process creation — only exists if the
corresponding audit policy is enabled first. This document covers the
`auditpol` commands the onboarding helper and the UI generate, the one mistake
that breaks them, how to verify the result, and the PowerShell `sc` alias trap
that makes an installed Sysmon service look missing.

Run everything below in an **elevated** PowerShell (Run as Administrator).
`auditpol` fails with `Access is denied` otherwise.

---

## Categories vs subcategories

`auditpol` accepts two different selectors, and they are not interchangeable:

| Selector | Scope | Example |
| --- | --- | --- |
| `/category:"<name>"` | every subcategory inside the category | `/category:"Account Logon"` |
| `/subcategory:"<name>"` | exactly one subcategory | `/subcategory:"Credential Validation"` |

`Account Logon`, `Account Management`, `Logon/Logoff`, `Object Access`,
`Policy Change`, `Privilege Use`, `Detailed Tracking`, `System`, and
`DS Access` are **categories**. They are valid after `/category:` and invalid
after `/subcategory:`.

Passing one to `/subcategory:` produces:

```text
auditpol /set /subcategory:"Account Logon" /success:enable /failure:enable
Error 0x00000057 occurred: The parameter is incorrect.
```

`0x00000057` is 87 decimal — `ERROR_INVALID_PARAMETER`. Nothing is changed;
the command fails as a whole. The same happens with
`/subcategory:"Account Management"`, `/subcategory:"Logon/Logoff"`, and the
other category names.

### Correct expansions

These are the expansions the baseline below uses; the generated script sets
a subset of them (see [What Event Horizon generates](#what-event-horizon-generates)).
Every name below is a real subcategory.

| Category | Subcategories |
| --- | --- |
| Account Logon | Credential Validation, Kerberos Authentication Service, Kerberos Service Ticket Operations, Other Account Logon Events |
| Account Management | Computer Account Management, Security Group Management, Distribution Group Management, Application Group Management, Other Account Management Events, User Account Management |
| Detailed Tracking | Process Creation, Process Termination |
| Logon/Logoff | Logon, Logoff, Account Lockout, Special Logon, Other Logon/Logoff Events |
| Object Access | File System, Registry, Removable Storage, Filtering Platform Connection (failure only) |
| Policy Change | Audit Policy Change, Authentication Policy Change |
| Privilege Use | Sensitive Privilege Use |
| System | Security State Change, System Integrity |

A few Account Management subcategories (Computer Account Management,
Distribution Group Management, Application Group Management) only generate
events on domain controllers. Enabling them on a workstation is harmless; it
simply stays quiet.

---

## Baseline script

Copy-paste the whole block. It uses only valid subcategories and is grouped by
category so it lines up with the table above.

```powershell
# Event Horizon baseline audit policy
# Run in an elevated PowerShell. /success:enable /failure:enable = audit both.

# --- Detailed Tracking ---
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"Process Termination" /success:enable /failure:enable

# --- Logon/Logoff ---
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable
auditpol /set /subcategory:"Special Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable

# --- Account Logon (category: do NOT pass "Account Logon" to /subcategory:) ---
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Other Account Logon Events" /success:enable /failure:enable

# --- Account Management (category: expand it as below) ---
auditpol /set /subcategory:"Computer Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Distribution Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Application Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Other Account Management Events" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable

# --- Object Access ---
auditpol /set /subcategory:"File System" /success:enable /failure:enable
auditpol /set /subcategory:"Registry" /success:enable /failure:enable
auditpol /set /subcategory:"Removable Storage" /success:enable /failure:enable

# Filtering Platform Connection: failures only. Success auditing logs every
# permitted connection and port bind (events 5156 and 5158), which measured
# about 265,000 events an hour on one workstation; Sysmon event 3 already
# records permitted connections with the process that made them.
# The subcategory is absent on some SKUs. If this line errors, ignore it and
# continue; the remaining commands are unaffected.
auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:enable

# --- Policy Change ---
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable
auditpol /set /subcategory:"Authentication Policy Change" /success:enable /failure:enable

# --- Privilege Use ---
auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable

# --- System ---
auditpol /set /subcategory:"Security State Change" /success:enable /failure:enable
auditpol /set /subcategory:"System Integrity" /success:enable /failure:enable
```

Plain `auditpol` calls do not abort a pasted block when one line fails, so the
SKU-dependent entry cannot take the rest of the script down with it.

### Existing hosts that already log every allowed connection

An older helper enabled **success** auditing for Filtering Platform
Connection. The policy stays on until it is changed explicitly, so such a host
keeps writing event 5156 for every permitted connection and 5158 for every
permitted port bind. Stop new ones while keeping blocked connections (5157):

```powershell
auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:enable
```

This changes the policy only. Events already stored remain until they age out
of retention or are purged; `POST /api/v1/events/purge` removes a noisy
event id for one host and time range (see
[Configuration](CONFIGURATION.md#purging-one-noisy-event-type)). The generated
setup script now sets this subcategory to failures only and re-running it also
turns success auditing off on a host that had it. Pass
`-IncludeAllowedConnections` to opt back into success auditing: that is high
volume, because it logs every allowed connection and local port bind.

If you are wrapping this in automation that treats native-command failures as
errors, use a tolerant loop instead:

```powershell
function Set-EhAuditSubcategory {
    param([string]$Subcategory)
    auditpol /set "/subcategory:$Subcategory" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning ("Could not enable '{0}' (auditpol exit {1}); continuing" -f $Subcategory, $LASTEXITCODE)
    }
}

$subcategories = @(
    'Process Creation', 'Process Termination',
    'Logon', 'Logoff', 'Account Lockout', 'Special Logon', 'Other Logon/Logoff Events',
    'Credential Validation', 'Kerberos Authentication Service',
    'Kerberos Service Ticket Operations', 'Other Account Logon Events',
    'Computer Account Management', 'Security Group Management',
    'Distribution Group Management', 'Application Group Management',
    'Other Account Management Events', 'User Account Management',
    'File System', 'Registry', 'Removable Storage',
    'Audit Policy Change', 'Authentication Policy Change',
    'Sensitive Privilege Use',
    'Security State Change', 'System Integrity'
)

foreach ($sub in $subcategories) { Set-EhAuditSubcategory $sub }

# Failures only (see the note above the plain commands).
auditpol /set "/subcategory:Filtering Platform Connection" /success:disable /failure:enable | Out-Null
```

### Category shortcut

Setting a whole category at once is valid and shorter:

```powershell
auditpol /set /category:"Account Logon" /success:enable /failure:enable
auditpol /set /category:"Account Management" /success:enable /failure:enable
```

This applies Success and Failure to **every** subcategory under the category,
including ones a workstation does not use. It is convenient for a broad
baseline and coarser than naming subcategories: you cannot audit just one
subcategory this way, and you inherit anything Microsoft adds to that category
in a future release. The generated helper names subcategories explicitly so the
result is predictable.

Do not use the shortcut for **Object Access**: it would turn on success
auditing for Filtering Platform Connection, which this baseline keeps at
failures only (see the note above the plain commands).

---

## Command-line auditing

4688 process creation events carry the command line only when this registry
value is set:

```powershell
$path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $path -Force | Out-Null
New-ItemProperty -Path $path -Name 'ProcessCreationIncludeCmdLine_Enabled' `
    -Value 1 -PropertyType DWord -Force
```

- Requires the `Process Creation` subcategory to be enabled, otherwise there is
  no 4688 to enrich.
- Takes effect for events generated after the write; no reboot required.
- The Group Policy equivalent is *Computer Configuration > Administrative
  Templates > System > Audit Process Creation > Include command line in process
  creation events*.

---

## Verification

### Per category, human readable

```powershell
auditpol /get /category:"Logon/Logoff"
auditpol /get /category:"Account Logon"
```

Look for `Success and Failure` in the *Inclusion Setting* column. Output text is
localized, which makes parsing it fragile on non-English Windows — use the CSV
form below when a script needs to check the setting.

### Locale-independent, via CSV

```powershell
auditpol /backup /file:C:\audit.csv
```

The file has one row per subcategory and seven columns:

```text
Machine Name, Policy Target, Subcategory, Subcategory GUID, Inclusion Setting, Exclusion Setting, Setting Value
```

`Setting Value` is the machine-readable setting:

| Value | Meaning |
| --- | --- |
| 0 | No Auditing |
| 1 | Success |
| 2 | Failure |
| 3 | Success and Failure |

So `Setting Value = 3` means the subcategory audits both outcomes.

Two practical notes:

- On non-English Windows the **header row is localized**, but the column order
  is fixed. Parse by position, or match on `Subcategory GUID`, rather than
  relying on the English header text.
- `Subcategory GUID` is also the fix for localization problems with `/set`
  itself (see the troubleshooting table).

To list subcategories that are not fully auditing:

```powershell
$rows = Get-Content C:\audit.csv | Select-Object -Skip 1 | ForEach-Object {
    $c = $_ -split ','
    [pscustomobject]@{
        Subcategory  = $c[2]
        SubcategoryGuid = $c[3]
        SettingValue = $c[6]
    }
}
$rows | Where-Object { $_.SettingValue -ne '3' } | Format-Table -AutoSize
```

### Event-level check

After generating some activity:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 1
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 1
```

A 4688 with an empty *Process Command Line* means the registry value in the
previous section is missing, not that auditing failed.

### Verify Sysmon

Sysmon runs as its own service, independent of the audit policy above. Confirm
it is installed and producing events before debugging forwarding:

```powershell
# Correct from PowerShell (sc.exe, not the sc alias):
sc.exe query Sysmon64
Get-Service Sysmon64

# If the service name is unclear:
Get-Service *sysmon*

# Confirm Sysmon is producing events:
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5 |
  Select-Object TimeCreated, Id, ProviderName
```

In PowerShell, `sc` is an alias for `Set-Content`, not the service control
tool. A bare `sc query Sysmon64` writes a file named `query` and prints
nothing useful — see the troubleshooting table.

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Error 0x00000057 occurred: The parameter is incorrect.` | A **category** was passed to `/subcategory:` — most often `Account Logon` or `Account Management`. | Use a real subcategory from the expansion table, or switch to `/category:`. |
| `Access is denied.` / `Error 0x5` | PowerShell is not elevated. | Run as Administrator. `auditpol /set` always needs elevation. |
| `The specified subcategory is invalid.` | Typo in the name, or an English subcategory name on a localized Windows install. | Check spelling; on a localized OS use the localized name or the subcategory GUID: `/subcategory:{0CCE923F-69AE-11D9-BED3-505054503030}` (Credential Validation). Get GUIDs from `auditpol /get /category:* /r`. |
| Setting applies, but no events appear | A domain GPO overrides the local setting on refresh; or the policy has not refreshed; or no matching activity has occurred yet. | Re-run `auditpol /get /category:"…"` after `gpupdate /force`; fix the setting in the GPO instead of locally. |
| Kerberos subcategories enabled, nothing logged | Kerberos Authentication Service and Kerberos Service Ticket Operations only produce events against a domain controller / when Kerberos is actually used. | Expected on a standalone workstation. Enabling them is harmless. |
| Some subcategories silently missing from `auditpol /get` | Not every subcategory exists on every SKU (for example `Filtering Platform Connection`). | Skip it; the rest of the baseline is unaffected. |
| `sc query Sysmon64` prints nothing, but Services shows Sysmon64 | PowerShell aliases `sc` to `Set-Content` | use `sc.exe query Sysmon64` or `Get-Service Sysmon64` |

---

## Group Policy caveat

If Advanced Audit Policy Configuration is managed by domain GPO, local
`auditpol` settings are **not durable**. They are overwritten at the next policy
refresh — normally every 90 minutes with a random offset, immediately after
`gpupdate /force`, or at reboot.

Practical consequences:

- After a refresh, re-check with `auditpol /get /category:"…"` rather than
  assuming the earlier command still holds.
- To make the settings permanent in a managed environment, configure them under
  *Computer Configuration > Windows Settings > Security Settings > Advanced
  Audit Policy Configuration* and let the GPO deliver them.
- If legacy audit policy (the old category-level *Local Security Policy > Audit
  Policy* node) is also configured, it can win over subcategory settings.
  *Computer Configuration > Windows Settings > Security Settings > Local
  Policies > Security Options > Audit: Force audit policy subcategory settings
  (Windows Vista or later) to override audit policy category settings* makes
  the subcategory settings authoritative. The registry equivalent is
  `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 1`.

---

## What Event Horizon generates

The generated helper script (`GET /api/v1/helper/windows`) enables
subcategories in three groups, defined in `backend/app/windows_helper.py`:

- `ACCOUNT_LOGON_SUBCATEGORIES` — the four Account Logon subcategories.
- `BASELINE_AUDIT_SUBCATEGORIES` — Process Creation; Logon, Logoff, Account
  Lockout and Special Logon; Security Group Management and User Account
  Management; Audit Policy Change and Authentication Policy Change; Sensitive
  Privilege Use; Removable Storage; and the pre-existing
  `Other Logon/Logoff Events`, `Registry`, and `File System` entries.
- `FAILURE_ONLY_AUDIT_SUBCATEGORIES` — `Filtering Platform Connection`, set
  with `/success:disable /failure:enable`, so a re-run also turns success
  auditing off on a host that had it. Blocked connections (5157) are kept;
  the 5156/5158 stream of every allowed connection is not. Pass
  `-IncludeAllowedConnections` to the generated script to audit successes as
  well (high volume).

The script leaves the rest of the baseline above alone (Process Termination,
the domain-controller Account Management subcategories, Other Account
Management Events, Security State Change and System Integrity); run those
lines by hand if you want them.

Each one is applied through `auditpol /set /subcategory:<name>` with the name
coming from the list, so no category name can reach `/subcategory:`. Before
its first change on a host the script records the policy as it found it, with
every other setting it changes, in `%ProgramFiles%\EventHorizon\state\original`,
and saves it with `auditpol /backup` to
`%ProgramFiles%\EventHorizon\backup\auditpol-<date>.csv`, keeping that first
file on later runs. To undo the changes, set back only the subcategories the
script changed, one by one, as
[What the script changes and how to undo it](WINDOWS-UNDO.md#audit-policy)
shows. Do not use `auditpol /restore /file:<that file>`: it would not only
undo the script's changes but replace the whole policy, including what was
changed after setup. Its verification step then reads `auditpol /backup`
output and checks the `Credential Validation` row (Setting Value 3), which is
why that subcategory is worth keeping enabled even on a workstation, and the
`Filtering Platform Connection` row (Setting Value 2; 3 when the script was
run with `-IncludeAllowedConnections`; a SKU without that subcategory is
noted, not failed).

The Windows Helper page exposes a manual baseline under **Advanced: audit
policy reference** (`frontend/src/views/WindowsHelper.vue`), with copy buttons
for the baseline, the 4688 command-line registry value, and the verification
commands. That panel and the generated script share one rule: only
subcategory names ever reach `/subcategory:`.

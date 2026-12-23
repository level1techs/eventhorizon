"""Generate the Windows onboarding script for Event Horizon.

Design notes (why this file looks the way it does):

* The Sysmon config is served by the collector itself
  (``/api/v1/config/sysmon-config``), not fetched from GitHub. Installs are
  LAN-local, pinned to the vendored copy in ``backend/app/data/``, and keep
  working when the Windows host has no internet access.
* The expected SHA-256 of the selected profile is embedded when the script
  is generated, and the script refuses to install a downloaded config that
  does not match it. A hash fetched at run time from the same origin would
  catch corruption, not tampering.
* Every step reports honestly. Native commands are checked via
  ``$LASTEXITCODE``, cmdlets via ``try/catch`` plus read-back. Nothing prints
  success unless the exit code says so, and the script ends with either
  ``=== Setup Complete (all steps OK) ===`` or the list of failed steps.
* All ``Write-Host`` string literals are single-quoted. A prior bug had
  double-quoted ``Write-Host`` lines containing a bare ``&`` (PowerShell's
  call operator), which broke parsing. Do not reintroduce double-quoted
  ``Write-Host`` literals.
"""

from __future__ import annotations

import re

from app.helper_inputs import (
    CollectorEndpoint,
    normalize_host,
    substitute_once,
)

SYSMON_PROFILES = ("standard", "hardened")
DEFAULT_COLLECTOR_PORT = "8000"

# Forwarders the helper can generate a working configuration for.  The order is
# the order the UI offers them: the Windows agentless (native WEF) path first,
# then the in-box PowerShell shipper and the third-party agents.
FORWARDERS = ("wef", "powershell", "winlogbeat", "nxlog", "fluentbit")
# Windows agentless (native WEF) is the default: Windows' built-in Event
# Forwarding sends the events, so no agent is installed on the endpoint.
DEFAULT_FORWARDER = "wef"
FORWARDER_NAMES = {
    "powershell": "PowerShell (built-in)",
    "winlogbeat": "Winlogbeat",
    "nxlog": "nxlog",
    "fluentbit": "Fluent Bit",
    "wef": "native WEF",
}

# Audit policy: the real *subcategories* a monitoring product needs.
# NOTE: "Account Logon" and "Logon/Logoff" are categories, not subcategories -
# passing them to auditpol /set fails (a long-standing bug in this helper).
ACCOUNT_LOGON_SUBCATEGORIES = (
    "Credential Validation",
    "Kerberos Authentication Service",
    "Kerberos Service Ticket Operations",
    "Other Account Logon Events",
)

BASELINE_AUDIT_SUBCATEGORIES = (
    "Process Creation",
    "Logon",
    "Logoff",
    "Account Lockout",
    "Special Logon",
    "Security Group Management",
    "User Account Management",
    "Audit Policy Change",
    "Authentication Policy Change",
    "Sensitive Privilege Use",
    "Removable Storage",
    # Pre-existing baseline kept for continuity with earlier helper versions.
    "Other Logon/Logoff Events",
    "Registry",
    "File System",
)

# Audited for failures only by default. Success auditing of Filtering Platform
# Connection logs every permitted connection and port bind (events 5156 and
# 5158): about 265,000 events an hour on one test workstation. Blocked
# connections (5157) stay; Sysmon event 3 already records permitted
# connections with the process that made them. A re-run turns success
# auditing off on hosts that had it. -IncludeAllowedConnections opts back
# into success auditing (high volume: every allowed connection).
FAILURE_ONLY_AUDIT_SUBCATEGORIES = (
    "Filtering Platform Connection",
)


def normalize_profile(profile: str | None) -> str:
    """Map an API-supplied profile onto a Sysmon profile name.

    The UI historically sends ``baseline``/``investigate``. Anything that is not
    an explicit ``hardened`` request gets the byte-exact upstream config.
    """
    value = (profile or "").strip().lower()
    return value if value in SYSMON_PROFILES else "standard"


def _require_profile(profile: str | None) -> str:
    value = (profile or "").strip().lower()
    if value not in SYSMON_PROFILES:
        raise ValueError(
            f"unknown Sysmon profile {profile!r}; expected one of {SYSMON_PROFILES}"
        )
    return value


def normalize_forwarder(forwarder: str | None) -> str:
    """Map an API-supplied forwarder onto a supported id.

    Unknown values fall back to the default instead of producing a script with
    no forwarding section, so the API can always echo the *effective* choice.
    """
    value = (forwarder or "").strip().lower()
    return value if value in FORWARDERS else DEFAULT_FORWARDER


def _require_forwarder(forwarder: str | None) -> str:
    value = (forwarder or "").strip().lower()
    if value not in FORWARDERS:
        raise ValueError(
            f"unknown forwarder {forwarder!r}; expected one of {FORWARDERS}"
        )
    return value


def _endpoint_from_base(collector_base: str, host: str, port: str) -> CollectorEndpoint:
    """Validate host and port, and require collector_base to be built from them."""
    scheme, separator, rest = str(collector_base or "").partition("://")
    endpoint = CollectorEndpoint(scheme if separator else "", host, port)
    if rest.lower() != f"{endpoint.host}:{endpoint.port}":
        raise ValueError("collector_base must be scheme://host:port for the given host and port")
    return endpoint


# Setup steps shared by the always-connected helper script and the laptop
# helper.  Extracted verbatim so both scripts run the same audit-policy,
# PowerShell-logging, Sysmon, channel-ACL and log-sizing code instead of
# maintaining two copies that can drift apart.
_SETUP_FUNCTIONS = r"""$script:Failures  = New-Object System.Collections.Generic.List[string]
$script:StepNo    = 0
$script:StepTotal = 8

function Add-Failure {
    param([string]$Step, [string]$Detail)
    $message = $Step + ' :: ' + $Detail
    $script:Failures.Add($message) | Out-Null
    Write-Host ('  FAILED: ' + $message) -ForegroundColor Red
    # Also surface the failure on the error stream for log capture. Deliberately
    # not the Write-Error cmdlet: PowerShell formats that as a multi-line record
    # pointing at this helper function, which hides the step that actually failed.
    [Console]::Error.WriteLine('EH-SETUP-FAILURE: ' + $message)
}

function Write-Step {
    param([string]$Text)
    $script:StepNo = $script:StepNo + 1
    Write-Host ('[' + $script:StepNo + '/' + $script:StepTotal + '] ' + $Text) -ForegroundColor Yellow
}

function Test-NativeResult {
    param([string]$Step, [string]$What, [int]$Code)
    if ($Code -ne 0) {
        Add-Failure $Step ($What + ' exited with code ' + $Code)
        return $false
    }
    Write-Host ('  OK: ' + $What) -ForegroundColor DarkGray
    return $true
}

function Set-AuditSubcategory {
    param([string]$Subcategory, [switch]$FailureOnly)
    $success = '/success:enable'
    $label = 'subcategory ' + $Subcategory
    if ($FailureOnly) {
        $success = '/success:disable'
        $label = $label + ' (failure only)'
    }
    & (Join-Path $SystemDir 'auditpol.exe') /set ('/subcategory:' + $Subcategory) $success /failure:enable | Out-Null
    Test-NativeResult 'auditpol' $label $LASTEXITCODE | Out-Null
}

function Set-RegValue {
    param([string]$Path, [string]$Name, [object]$Value, [string]$Type, [string]$Step)
    try {
        if (-not (Test-Path -Path $Path)) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
    } catch {
        Add-Failure $Step ('registry write failed: ' + $Path + ' :: ' + $Name + ' :: ' + $_.Exception.Message)
        return
    }
    $read = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    if ($null -eq $read) {
        Add-Failure $Step ('registry read-back missing: ' + $Path + ' :: ' + $Name)
        return
    }
    if ([string]$read -ne [string]$Value) {
        Add-Failure $Step ('registry read-back mismatch: ' + $Path + ' :: ' + $Name + ' = ' + [string]$read)
        return
    }
    Write-Host ('  OK: ' + $Name + ' = ' + [string]$Value) -ForegroundColor DarkGray
}

function Set-LogSize {
    param([string]$Channel, [int64]$Bytes)
    # Only ever raise the maximum size: a larger one someone chose stays.
    $log = Get-WinEvent -ListLog $Channel -ErrorAction SilentlyContinue
    if ($null -ne $log -and [int64]$log.MaximumSizeInBytes -ge $Bytes) {
        Write-Host ('  OK: channel ' + $Channel + ' max size ' + $log.MaximumSizeInBytes + ' (already at least ' + $Bytes + ')') -ForegroundColor DarkGray
        return
    }
    & (Join-Path $SystemDir 'wevtutil.exe') sl $Channel ('/ms:' + $Bytes) | Out-Null
    Test-NativeResult 'log-size' ('channel ' + $Channel + ' max size ' + $Bytes) $LASTEXITCODE | Out-Null
}

# Everything a SYSTEM task runs or trusts lives in one folder under Program
# Files, where only administrators can create names, so nobody can prepare
# the folder or a junction in its place. The descriptor is applied as the
# folder is created (no window with an inherited ACL), and an existing folder
# is reset to it. The result is read back by SID, since account names are
# localized, and anything unexpected stops the script.
function Initialize-EhDirectory {
    param([string]$Path)
    $sd = New-Object System.Security.AccessControl.DirectorySecurity
    $sd.SetSecurityDescriptorSddlForm('O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    $di = New-Object System.IO.DirectoryInfo $Path
    try {
        if (-not $di.Exists) {
            [void][System.IO.Directory]::CreateDirectory($Path, $sd)
        } elseif ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            Add-Failure 'eh-folder' ($Path + ' is a reparse point (a junction or link); refusing to use it')
            return $false
        } else {
            [System.IO.Directory]::SetAccessControl($Path, $sd)
        }
        $di.Refresh()
        $acl = $di.GetAccessControl([System.Security.AccessControl.AccessControlSections]'Owner,Access')
    } catch {
        Add-Failure 'eh-folder' ('could not create or secure ' + $Path + ': ' + $_.Exception.Message)
        return $false
    }
    $ok = @('S-1-5-32-544', 'S-1-5-18')
    $bad = @()
    if ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { $bad += 'reparse point' }
    if ($ok -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { $bad += 'owner' }
    if (-not $acl.AreAccessRulesProtected) { $bad += 'inherits' }
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($ok -notcontains $r.IdentityReference.Value) { $bad += ('ace ' + $r.IdentityReference.Value) }
    }
    if ($bad.Count -gt 0) {
        Add-Failure 'eh-folder' ($Path + ' failed the owner and ACL check: ' + ($bad -join ', '))
        return $false
    }
    Write-Host ('  OK: ' + $Path + ' is restricted to SYSTEM and Administrators') -ForegroundColor DarkGray
    return $true
}

# Earlier versions kept the forwarder (with the ingest token in its text),
# its cursor and the laptop state in %ProgramData%\EventHorizon, a folder
# standard users can write to. Treat it as untrusted: stop and remove the
# tasks that run a script from it, delete the files those versions wrote, by
# name, and remove the folder only if it is then empty. Nothing is ever
# written there, and it is never deleted recursively.
function Remove-LegacyEventHorizon {
    $old = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'EventHorizon'
    foreach ($name in @('EventHorizon-PowerShellForward', 'EventHorizon-Forward')) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($null -eq $task) { continue }
        $runsFromOld = $false
        foreach ($action in @($task.Actions)) {
            $text = [string]$action.Execute + ' ' + [string]$action.Arguments
            if ($text.IndexOf($old, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $runsFromOld = $true }
        }
        if (-not $runsFromOld) { continue }
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        try {
            Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop
            Write-Host ('  OK: removed the old scheduled task ' + $name + ', which ran a script from ' + $old) -ForegroundColor DarkGray
        } catch {
            Add-Failure 'legacy-cleanup' ('could not remove the old scheduled task ' + $name + ': ' + $_.Exception.Message)
        }
    }
    $di = New-Object System.IO.DirectoryInfo $old
    if (-not $di.Exists) { return }
    if ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Add-Failure 'legacy-cleanup' ($old + ' is a reparse point (a junction or link); not touching it. Check where it points and remove it by hand.')
        return
    }
    foreach ($file in @('forward-events.ps1', 'last-forward.txt', 'ingest.token', 'laptop-state.json', 'laptop-state.json.tmp')) {
        $path = Join-Path $old $file
        if (-not [System.IO.File]::Exists($path)) { continue }
        try {
            [System.IO.File]::Delete($path)
            Write-Host ('  OK: deleted ' + $path + ' (written by an earlier version)') -ForegroundColor DarkGray
        } catch {
            Add-Failure 'legacy-cleanup' ('could not delete ' + $path + ': ' + $_.Exception.Message)
        }
    }
    try {
        [System.IO.Directory]::Delete($old, $false)
        Write-Host ('  OK: removed ' + $old) -ForegroundColor DarkGray
    } catch {
        Write-Host ('  WARNING: ' + $old + ' still holds files this script did not write, so it was left in place: ' + $_.Exception.Message) -ForegroundColor Yellow
    }
}

# Downloads are staged in a fresh folder inside the protected folder (it
# inherits that ACL), so no other user can swap what is checked before it is
# used. Each staging folder is removed when its step ends; leftovers of an
# interrupted run are removed before step 1.
function New-EhStagingDir {
    $dir = Join-Path (Join-Path $EhDir 'staging') ([guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($dir)
    return $dir
}

function Remove-EhStagingDir {
    param([string]$Dir)
    if ($Dir -and [System.IO.Directory]::Exists($Dir)) {
        try {
            [System.IO.Directory]::Delete($Dir, $true)
        } catch {
            Write-Host ('  WARNING: could not remove ' + $Dir + ': ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}

# Sysmon runs as SYSTEM with a driver, so the binary must be Sysmon from
# Microsoft: a valid Authenticode signature, a chain to a Microsoft root
# (built with the certificates in the signature, so it works offline and
# after the signing certificate expires), a Microsoft Corporation signer,
# the Sysinternals Sysmon product name, and version 15 or later (older
# versions have known privilege escalations). Returns '' or the reason.
$MsRoots = @('3B1EFD3A66EA28B16697394703A72CA340A05BD5',   # Microsoft Root Certificate Authority 2010
             '8F43288AD272F3103B6FB1428485EA3014C0BCFE')   # Microsoft Root Certificate Authority 2011
function Test-SysmonBinary {
    param([string]$Path)       # returns '' when acceptable, else the reason
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ([string]$sig.Status -ne 'Valid') { return ('Authenticode status ' + [string]$sig.Status) }
    $leaf = $sig.SignerCertificate
    if ($null -eq $leaf) { return 'no signer certificate' }
    $extra = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    $extra.Import($Path)                                   # certificates embedded in the signature
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreNotTimeValid
    [void]$chain.ChainPolicy.ExtraStore.AddRange($extra)
    $built = $chain.Build($leaf)
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    $detail = 'signer "' + $leaf.Subject + '" [' + $leaf.Thumbprint + '], root "' + $root.Subject + '" [' + $root.Thumbprint + ']'
    if (-not $built) { return ('chain did not build: ' + $detail) }
    if ($MsRoots -notcontains $root.Thumbprint) { return ('root is not a Microsoft root: ' + $detail) }
    if ($leaf.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') { return ('signer is not Microsoft Corporation: ' + $detail) }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    if ($vi.ProductName -ne 'Sysinternals Sysmon') { return ('not Sysmon: ProductName "' + $vi.ProductName + '"') }
    if ($vi.FileMajorPart -lt 15) { return ('Sysmon ' + $vi.FileVersion + ' is older than 15.0') }
    return ''
}

# Downloads Sysmon.zip once into a staging folder, extracts only Sysmon64.exe
# (never the whole archive), checks it, and copies it to $Destination, where
# it is checked again. Returns '' or the reason it failed.
function Install-SysmonBinary {
    param([string]$Destination)
    $stage = ''
    try {
        $stage = New-EhStagingDir
        $zip = Join-Path $stage 'Sysmon.zip'
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing -ErrorAction Stop
        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $staged = Join-Path $stage 'Sysmon64.exe'
        $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $entry = $null
            foreach ($candidate in $archive.Entries) {
                if ([string]::Equals($candidate.FullName, 'Sysmon64.exe', [System.StringComparison]::OrdinalIgnoreCase)) { $entry = $candidate }
            }
            if ($null -eq $entry) { return 'Sysmon.zip has no Sysmon64.exe at its top level' }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $staged, $true)
        } finally {
            $archive.Dispose()
        }
        $problem = Test-SysmonBinary $staged
        if ($problem) { return ('the downloaded Sysmon64.exe failed verification: ' + $problem) }
        [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $Destination))
        [System.IO.File]::Copy($staged, $Destination, $true)
        return (Test-SysmonBinary $Destination)
    } catch {
        return ('could not download or unpack Sysmon: ' + $_.Exception.Message)
    } finally {
        Remove-EhStagingDir $stage
    }
}

# The executable the Sysmon64 service runs, or '' when it cannot be found.
function Get-SysmonServiceImage {
    try {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64'" -ErrorAction Stop
    } catch {
        return ''
    }
    if ($null -eq $service) { return '' }
    $image = ([string]$service.PathName).Trim()
    if ($image.StartsWith('"')) {
        $end = $image.IndexOf('"', 1)
        if ($end -lt 1) { return '' }
        return $image.Substring(1, $end - 1)
    }
    return $image
}

# The collector CA becomes a trusted root, so only the CA whose fingerprints
# were embedded when this script was generated is accepted; a CA served by
# anyone else on the way is refused. Returns '' or the reason.
function Test-CollectorCa {
    param([string]$Path, [string]$Sha1, [string]$Sha256)
    try {
        $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $Path
    } catch {
        return ('cannot read ' + $Path + ' as a certificate: ' + $_.Exception.Message)
    }
    # Not named $sha256: PowerShell names are case-insensitive, and that
    # would overwrite the $Sha256 parameter.
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    $actual256 = [System.BitConverter]::ToString($hasher.ComputeHash($ca.RawData)).Replace('-', '')
    if ($ca.Thumbprint -ne $Sha1 -or $actual256 -ne $Sha256) {
        return ('its fingerprints (SHA-1 ' + $ca.Thumbprint + ', SHA-256 ' + $actual256 + ') differ from the ones this script carries (SHA-1 ' + $Sha1 + ', SHA-256 ' + $Sha256 + '); generate a new script from the collector')
    }
    return ''
}"""

# The ingest token is never part of a generated script: PowerShell can log a
# script's whole text (event 4104), and the forwarders ship that log to the
# collector. It comes from a file instead. These functions touch the token
# only with .NET calls and language constructs, never as a cmdlet or function
# parameter or as pipeline input, which module logging (event 4103) records.
# Shared by the Windows setup scripts (except native WEF) and the laptop script.
_TOKEN_FUNCTIONS = r"""function Find-IngestTokenSource {
    param([string]$Explicit)
    # The file named by -IngestTokenFile, else ingest.token next to this script.
    if ($Explicit) {
        return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Explicit)
    }
    if ($PSScriptRoot) {
        $candidate = Join-Path $PSScriptRoot 'ingest.token'
        if ([System.IO.File]::Exists($candidate)) { return $candidate }
    }
    return ''
}

function Read-IngestTokenSource {
    param([string]$Source)
    # Keeps the token in $script:EhTokenText; returns '' or the reason it is unusable.
    $script:EhTokenText = ''
    if (-not [System.IO.File]::Exists($Source)) { return ($Source + ' does not exist') }
    try {
        $t = [System.IO.File]::ReadAllText($Source).Trim()
    } catch {
        return ('could not read ' + $Source + ': ' + $_.Exception.Message)
    }
    if ($t -notmatch '^[A-Za-z0-9._~+/=-]{1,512}$') {
        return ($Source + ' does not hold an ingest token (one line of letters, digits and . _ ~ + / = -)')
    }
    $script:EhTokenText = $t
    return ''
}

function Install-IngestToken {
    param([string]$Source, [string]$Destination)
    # Moves the token read by Read-IngestTokenSource into $Destination, inside
    # the protected folder, and deletes $Source so no copy stays behind.
    try {
        [System.IO.File]::WriteAllText($Destination, $script:EhTokenText, [System.Text.Encoding]::ASCII)
        $t = [System.IO.File]::ReadAllText($Destination).Trim()
    } catch {
        $script:EhTokenText = ''
        Add-Failure 'ingest-token' ('could not write ' + $Destination + ': ' + $_.Exception.Message)
        return $false
    }
    $written = ($t -ceq $script:EhTokenText)
    $script:EhTokenText = ''
    $t = ''
    if (-not $written) {
        Add-Failure 'ingest-token' ('the token written to ' + $Destination + ' did not read back')
        return $false
    }
    Write-Host ('  OK: ingest token installed at ' + $Destination) -ForegroundColor DarkGray
    if ([string]::Equals([System.IO.Path]::GetFullPath($Source), [System.IO.Path]::GetFullPath($Destination), [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    try {
        [System.IO.File]::Delete($Source)
        Write-Host ('  OK: deleted ' + $Source + '; the token is kept only in ' + $Destination) -ForegroundColor DarkGray
    } catch {
        Add-Failure 'ingest-token' ('the token was installed, but ' + $Source + ' could not be deleted; delete it by hand: ' + $_.Exception.Message)
    }
    return $true
}"""

# The one way events are posted, shared by the scheduled forwarder
# (forward-events.ps1) and the laptop script. Both define $IngestUrl and keep
# the token in $script:EhToken; events are dictionaries.
_SEND_FUNCTIONS = r"""# Posting events: the body is UTF-8 bytes with charset=utf-8 (a string body
# goes out as ISO-8859-1), the token header is added by a .NET call that
# module logging does not record, and a request stays under 4 MiB (the
# collector accepts 8). A batch the collector rejects as too large (413) is
# split in half; a single event still too large is sent shortened, marked
# with "truncated". A batch that is sent again, for example after a timeout,
# may be stored twice.
$script:EhMaxBatchBytes = 4194304
$script:EhSendError = ''

function ConvertTo-EhBody {
    param([System.Collections.Generic.List[object]]$Batch)
    $json = ConvertTo-Json -InputObject $Batch -Depth 6 -Compress
    if (-not $json.StartsWith('[')) { $json = '[' + $json + ']' }
    # The leading comma returns the byte array as one object, instead of
    # writing every byte to the pipeline.
    return ,([System.Text.Encoding]::UTF8.GetBytes($json))
}

function Limit-EhEvent {
    param($Item)
    # Shortens the parts that can make one event too large, and marks it.
    $text = [string]$Item['message']
    $Item['truncated'] = $true
    $Item['original_message_length'] = $text.Length
    if ($text.Length -gt 65536) {
        $Item['message'] = $text.Substring(0, 65536) + ' [truncated by the forwarder]'
    }
    if ($Item.ContainsKey('raw_json')) { $Item['raw_json'] = '' }
    if ($Item.ContainsKey('event_data') -and $null -ne $Item['event_data']) {
        foreach ($property in @($Item['event_data'].PSObject.Properties)) {
            $value = [string]$property.Value
            if ($value.Length -gt 65536) {
                $property.Value = $value.Substring(0, 65536) + ' [truncated by the forwarder]'
            }
        }
    }
}

function Send-EhBody {
    param([byte[]]$Body)
    # One POST, tried again after 2, 4 and 8 seconds when there was no
    # answer, a 429 or a 5xx. Returns the HTTP status (0: no answer).
    $code = 0
    foreach ($delay in @(0, 2, 4, 8)) {
        if ($delay -gt 0) { Start-Sleep -Seconds $delay }
        $code = 0
        try {
            $req = [System.Net.WebRequest]::Create($IngestUrl)
            $req.Method = 'POST'
            $req.ContentType = 'application/json; charset=utf-8'
            $req.ContentLength = $Body.Length
            $req.Timeout = 60000
            $req.ReadWriteTimeout = 60000
            if ($script:EhToken) { $req.Headers.Add('Authorization', 'Bearer ' + $script:EhToken) }
            $stream = $req.GetRequestStream()
            try { $stream.Write($Body, 0, $Body.Length) } finally { $stream.Close() }
            $response = $req.GetResponse()
            $code = [int]$response.StatusCode
            $response.Close()
        } catch {
            $script:EhSendError = $_.Exception.Message
            $ex = $_.Exception
            while ($null -ne $ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
            if ($null -ne $ex -and $null -ne $ex.Response) {
                $code = [int]$ex.Response.StatusCode
                $script:EhSendError = 'HTTP ' + $code
                try {
                    $reader = New-Object System.IO.StreamReader($ex.Response.GetResponseStream())
                    $detail = $reader.ReadToEnd()
                    $reader.Close()
                    if ($detail.Length -gt 300) { $detail = $detail.Substring(0, 300) }
                    $script:EhSendError = 'HTTP ' + $code + ': ' + $detail
                } catch {
                    # The status alone is enough to act on.
                }
                $ex.Response.Close()
            }
        }
        if ($code -ge 200 -and $code -lt 300) {
            $script:EhSendError = ''
            return $code
        }
        if ($code -ne 0 -and $code -ne 429 -and $code -lt 500) { return $code }
    }
    return $code
}

function Send-EhRange {
    param([System.Collections.Generic.List[object]]$Events, [int]$Start, [int]$Count)
    if ($Count -le 0) { return $true }
    $body = ConvertTo-EhBody ($Events.GetRange($Start, $Count))
    if ($body.Length -le $script:EhMaxBatchBytes) {
        $code = Send-EhBody $body
        if ($code -ge 200 -and $code -lt 300) { return $true }
        if ($code -ne 413) { return $false }
    }
    if ($Count -gt 1) {
        $half = [int][Math]::Floor($Count / 2)
        if (-not (Send-EhRange $Events $Start $half)) { return $false }
        return (Send-EhRange $Events ($Start + $half) ($Count - $half))
    }
    $item = $Events[$Start]
    if ($item.ContainsKey('truncated')) {
        $script:EhSendError = 'one event is too large for the collector even after shortening'
        return $false
    }
    Limit-EhEvent $item
    return (Send-EhRange $Events $Start 1)
}

function Send-EhEvents {
    param([System.Collections.Generic.List[object]]$Events)
    # $true when the collector accepted every event. Otherwise
    # $script:EhSendError says why, and nothing after the failed request
    # was sent.
    $script:EhSendError = ''
    return (Send-EhRange $Events 0 $Events.Count)
}"""

# The host as the setup script found it. Before its first change the setup
# script (and the laptop script's -Configure) writes the settings it can
# change to <EhDir>\state\original, once, and the helper serves the same
# functions on their own as the before and after capture of a lab test
# (render_capture_script). They read and never change anything but the
# folder they write, which they create for SYSTEM and Administrators only.
# Agent configurations the scripts did not write may hold other systems'
# credentials: only the setup's own record copies them (-CopyAgentConfigs),
# into its state folder, for a later restore; the stand-alone capture never
# does. They call no other helper, so a stand-alone render needs no shims.
_CAPTURE_FUNCTIONS = r"""# ---- The settings this script can change, as the host has them (read only) ----
# Before its first change the setup script writes them to
# <EhDir>\state\original, once: into original.tmp-<id> first, renamed to
# original when every section is complete, and never written again. A lab
# runs the same functions before and after setup and compares the folders.
# Each section is one file of sorted, line-oriented text, UTF-8 without a
# byte order mark, in a folder that only SYSTEM and Administrators can
# read. Agent configurations this script did not write may hold third-party
# secrets: the setup's record copies them into that folder for a later
# restore, and the stand-alone capture never copies them. The ingest token,
# .pfx files, their passwords and private keys are never copied.

# '' when $Path is a folder, not a link, owned by Administrators or SYSTEM,
# whose descriptor is protected and grants SYSTEM and Administrators only
# (read back by SID, since account names are localized); else what is wrong.
function Test-EhProtectedFolder {
    param([string]$Path)
    $di = New-Object System.IO.DirectoryInfo $Path
    try {
        $acl = $di.GetAccessControl([System.Security.AccessControl.AccessControlSections]'Owner,Access')
    } catch {
        return ('the descriptor of ' + $Path + ' cannot be read: ' + ($_.Exception.Message -replace '\s+', ' '))
    }
    $ok = @('S-1-5-32-544', 'S-1-5-18')
    $bad = @()
    if ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { $bad += 'reparse point' }
    if ($ok -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { $bad += 'owner' }
    if (-not $acl.AreAccessRulesProtected) { $bad += 'inherits' }
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($ok -notcontains $rule.IdentityReference.Value) { $bad += ('ace ' + $rule.IdentityReference.Value) }
    }
    if ($bad.Count -gt 0) {
        return ($Path + ' is not restricted to SYSTEM and Administrators (' + ($bad -join ', ') + ')')
    }
    return ''
}

# The protected folder and the folder earlier versions used, each with its
# descriptor and its entries by name. The setup script reads this before
# Initialize-EhDirectory creates or resets the protected folder. A problem
# is recorded in the lines; this never throws.
function Get-EhFolderState {
    $lines = New-Object System.Collections.Generic.List[string]
    $folders = [ordered]@{
        'eh-folder'     = $EhDir
        'legacy-folder' = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'EventHorizon')
    }
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner,Group,Access'
    foreach ($label in @($folders.Keys)) {
        $path = $folders[$label]
        try {
            $root = New-Object System.IO.DirectoryInfo $path
            if (-not $root.Exists) {
                $lines.Add($label + '|' + $path + '|absent')
                continue
            }
            $reparse = (($root.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
            $lines.Add($label + '|' + $path + '|present|reparse=' + $reparse + '|sddl=' + $root.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections))
            if ($reparse) { continue }
            # Entries by name, at most about 1000, never through a link.
            $pending = New-Object System.Collections.Generic.Queue[System.IO.DirectoryInfo]
            $pending.Enqueue($root)
            $seen = 0
            while ($pending.Count -gt 0 -and $seen -lt 1000) {
                foreach ($entry in $pending.Dequeue().GetFileSystemInfos()) {
                    $seen++
                    $relative = $entry.FullName.Substring($root.FullName.Length).TrimStart('\')
                    if ($entry -is [System.IO.DirectoryInfo]) {
                        $lines.Add($label + '|' + $path + '|dir|' + $relative)
                        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) { $pending.Enqueue($entry) }
                    } else {
                        $lines.Add($label + '|' + $path + '|file|' + $relative)
                    }
                }
            }
        } catch {
            $lines.Add($label + '|' + $path + '|unreadable|' + ($_.Exception.Message -replace '\s+', ' '))
        }
    }
    return $lines.ToArray()
}

# The kind and data of one registry value: a DWord or QWord in hex, a string
# as text: when it is printable ASCII, anything else as hex: of its bytes (a
# string in UTF-16LE, a MultiString joined by NUL characters). Data is read
# without expanding environment variables, as it is stored.
function Format-EhRegistryValue {
    param([Microsoft.Win32.RegistryKey]$Key, [string]$Name)
    $kind = $Key.GetValueKind($Name)
    $data = $Key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $text = ''
    $bytes = $null
    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $text = '0x' + ([int32]$data).ToString('X8')
    } elseif ($kind -eq [Microsoft.Win32.RegistryValueKind]::QWord) {
        $text = '0x' + ([int64]$data).ToString('X16')
    } elseif ($kind -eq [Microsoft.Win32.RegistryValueKind]::String -or $kind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) {
        if ([string]$data -cmatch '^[ -~]*$') {
            $text = 'text:' + [string]$data
        } else {
            $bytes = [System.Text.Encoding]::Unicode.GetBytes([string]$data)
        }
    } elseif ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
        $bytes = [System.Text.Encoding]::Unicode.GetBytes(([string[]]$data) -join [string][char]0)
    } elseif ($data -is [byte[]]) {
        $bytes = $data
    } else {
        $bytes = New-Object byte[] 0
    }
    if ($null -ne $bytes) { $text = 'hex:' + [System.BitConverter]::ToString($bytes).Replace('-', '') }
    $label = $Name
    if ($Name -cnotmatch '^[ -~]*$' -or $Name.Contains('|')) {
        $label = 'hex:' + [System.BitConverter]::ToString([System.Text.Encoding]::Unicode.GetBytes($Name)).Replace('-', '')
    }
    return ($label + '|' + [string]$kind + '|' + $text)
}

# The registry keys this script writes values in, whole, with every subkey
# and value; the keys it creates; the single values it writes or reads
# elsewhere. Whatever is missing is marked absent.
function Get-EhRegistryState {
    $lines = New-Object System.Collections.Generic.List[string]
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $hives = @{
        'HKLM' = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        'HKCU' = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
    }
    $trees = @(
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational',
        'HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters',
        'HKCU\Software\Sysinternals'
    )
    # Keys this script creates when they are missing.
    $keys = @(
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
    )
    $values = @(
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit|ProcessCreationIncludeCmdLine_Enabled',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging|EnableModuleLogging',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames|*',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockInvocationLogging',
        'HKLM\SYSTEM\CurrentControlSet\Control\Lsa|SCENoApplyLegacyAuditPolicy'
    )
    foreach ($service in @('WinRM', 'Wecsvc', 'Sysmon64', 'SysmonDrv', 'nxlog', 'winlogbeat')) {
        foreach ($valueName in @('Start', 'DelayedAutostart', 'ImagePath', 'ObjectName')) {
            $values += ('HKLM\SYSTEM\CurrentControlSet\Services\' + $service + '|' + $valueName)
        }
    }
    foreach ($tree in $trees) {
        $pending = New-Object System.Collections.Generic.Stack[string]
        $pending.Push($tree)
        while ($pending.Count -gt 0) {
            $path = $pending.Pop()
            $split = $path.IndexOf('\')
            $key = $hives[$path.Substring(0, $split)].OpenSubKey($path.Substring($split + 1), $false)
            [void]$seen.Add('key|' + $path)
            if ($null -eq $key) {
                $lines.Add('key|' + $path + '|absent')
                continue
            }
            try {
                $lines.Add('key|' + $path + '|present')
                foreach ($valueName in $key.GetValueNames()) {
                    [void]$seen.Add('value|' + $path + '|' + $valueName)
                    $lines.Add('value|' + $path + '|' + (Format-EhRegistryValue $key $valueName))
                }
                foreach ($child in $key.GetSubKeyNames()) { $pending.Push($path + '\' + $child) }
            } finally {
                $key.Close()
            }
        }
    }
    foreach ($path in $keys) {
        if ($seen.Contains('key|' + $path)) { continue }
        $split = $path.IndexOf('\')
        $key = $hives[$path.Substring(0, $split)].OpenSubKey($path.Substring($split + 1), $false)
        if ($null -eq $key) {
            $lines.Add('key|' + $path + '|absent')
        } else {
            $key.Close()
            $lines.Add('key|' + $path + '|present')
        }
    }
    foreach ($entry in $values) {
        $bar = $entry.IndexOf('|')
        $path = $entry.Substring(0, $bar)
        $valueName = $entry.Substring($bar + 1)
        if ($seen.Contains('value|' + $path + '|' + $valueName)) { continue }
        $split = $path.IndexOf('\')
        $key = $hives[$path.Substring(0, $split)].OpenSubKey($path.Substring($split + 1), $false)
        if ($null -eq $key) {
            $lines.Add('value|' + $path + '|' + $valueName + '|absent|no key')
            continue
        }
        try {
            if (@($key.GetValueNames()) -contains $valueName) {
                $lines.Add('value|' + $path + '|' + (Format-EhRegistryValue $key $valueName))
            } else {
                $lines.Add('value|' + $path + '|' + $valueName + '|absent')
            }
        } finally {
            $key.Close()
        }
    }
    foreach ($hive in $hives.Values) { $hive.Close() }
    return $lines.ToArray()
}

# The settings of the event logs this script sizes or reads, the Sysmon
# channel descriptor among them. With -Counts: the file size, record count
# and oldest record number instead, which change all the time.
function Get-EhLogState {
    param([switch]$Counts)
    $lines = New-Object System.Collections.Generic.List[string]
    $present = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($logName in [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()) { [void]$present.Add($logName) }
    if (-not $present.Contains('Security')) { throw 'the Security log is not among the logs of this host' }
    foreach ($channel in @('Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational', 'ForwardedEvents')) {
        if (-not $present.Contains($channel)) {
            $lines.Add($channel + '|absent')
            continue
        }
        $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
        if ($Counts) {
            $lines.Add($channel + '|FileSize|' + $log.FileSize)
            $lines.Add($channel + '|RecordCount|' + $log.RecordCount)
            $lines.Add($channel + '|OldestRecordNumber|' + $log.OldestRecordNumber)
        } else {
            $lines.Add($channel + '|IsEnabled|' + $log.IsEnabled)
            $lines.Add($channel + '|MaximumSizeInBytes|' + $log.MaximumSizeInBytes)
            $lines.Add($channel + '|LogMode|' + $log.LogMode)
            $lines.Add($channel + '|LogFilePath|' + $log.LogFilePath)
            $lines.Add($channel + '|SecurityDescriptor|' + $log.SecurityDescriptor)
        }
    }
    return $lines.ToArray()
}

# The state, start mode, account and image of the services and drivers this
# script starts, restarts, reconfigures or installs; any other one that looks
# like Sysmon; and the descriptors of WinRM and Wecsvc.
function Get-EhServiceState {
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($name in @('EventLog', 'WinRM', 'Wecsvc', 'Sysmon64', 'SysmonDrv', 'nxlog', 'winlogbeat')) {
        $filter = "Name='" + $name + "'"
        $item = Get-CimInstance -ClassName Win32_Service -Filter $filter -ErrorAction Stop
        $type = 'service'
        if ($null -eq $item) {
            $item = Get-CimInstance -ClassName Win32_SystemDriver -Filter $filter -ErrorAction Stop
            $type = 'driver'
        }
        if ($null -eq $item) {
            if ($name -eq 'EventLog') { throw 'the EventLog service is not among the services of this host' }
            $lines.Add($name + '|absent')
        } else {
            $lines.Add($name + '|' + $type + '|State=' + $item.State + '|StartMode=' + $item.StartMode + '|StartName=' + $item.StartName + '|PathName=' + $item.PathName)
        }
    }
    foreach ($item in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop) + @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop)) {
        if (([string]$item.Name + ' ' + [string]$item.PathName) -match 'sysmon') {
            $lines.Add('sysmon-like|' + $item.Name + '|' + $item.PathName)
        }
    }
    foreach ($name in @('WinRM', 'Wecsvc')) {
        $descriptor = ((& (Join-Path $SystemDir 'sc.exe') sdshow $name 2>&1 | Out-String) -replace '\s+', ' ').Trim()
        $lines.Add($name + '|sdshow|exit ' + $LASTEXITCODE + '|' + $descriptor)
    }
    return $lines.ToArray()
}

# The members of Event Log Readers (S-1-5-32-573), by SID.
function Get-EhGroupState {
    $lines = New-Object System.Collections.Generic.List[string]
    $groupSid = 'S-1-5-32-573'
    try {
        $groupName = (New-Object System.Security.Principal.SecurityIdentifier $groupSid).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        $group = [ADSI]('WinNT://' + [Environment]::MachineName + '/' + $groupName + ',group')
        foreach ($member in @($group.psbase.Invoke('Members'))) {
            $sidBytes = [byte[]]$member.GetType().InvokeMember('objectSid', [System.Reflection.BindingFlags]::GetProperty, $null, $member, $null)
            $lines.Add($groupSid + '|member|' + [System.Security.Principal.SecurityIdentifier]::new($sidBytes, 0).Value)
        }
    } catch {
        # A second way to read the members, before giving up.
        $lines.Clear()
        foreach ($member in @(Get-LocalGroupMember -SID $groupSid -ErrorAction Stop)) {
            $lines.Add($groupSid + '|member|' + $member.SID.Value)
        }
    }
    if ($lines.Count -eq 0) { $lines.Add($groupSid + '|no members') }
    return $lines.ToArray()
}

# The thumbprint, expiry, private key and subject of every certificate in
# LocalMachine\Root, \My and \CA.
function Get-EhCertificateState {
    $lines = New-Object System.Collections.Generic.List[string]
    $roots = 0
    foreach ($storeName in @('Root', 'My', 'CA')) {
        $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($storeName, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        try {
            foreach ($certificate in $store.Certificates) {
                if ($storeName -eq 'Root') { $roots++ }
                $subject = $certificate.Subject.Replace([string][char]13, ' ').Replace([string][char]10, ' ')
                $lines.Add($storeName + '|' + $certificate.Thumbprint + '|' + $certificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) + '|key=' + $certificate.HasPrivateKey + '|' + $subject)
            }
        } finally {
            $store.Close()
        }
    }
    if ($roots -eq 0) { throw 'LocalMachine\Root holds no certificate at all' }
    return $lines.ToArray()
}

# The names and descriptors of the machine private key files, where a key
# that a removed certificate left behind shows.
function Get-EhKeyFileState {
    $lines = New-Object System.Collections.Generic.List[string]
    $base = [Environment]::GetFolderPath('CommonApplicationData')
    $access = [System.Security.AccessControl.AccessControlSections]::Access
    foreach ($relative in @('Microsoft\Crypto\RSA\MachineKeys', 'Microsoft\Crypto\Keys')) {
        $dir = Join-Path $base $relative
        if (-not [System.IO.Directory]::Exists($dir)) {
            $lines.Add($relative + '|absent')
            continue
        }
        try {
            $files = [System.IO.Directory]::GetFiles($dir)
        } catch {
            $lines.Add($relative + '|unreadable|' + ($_.Exception.Message -replace '\s+', ' '))
            continue
        }
        foreach ($file in $files) {
            try {
                $sddl = [System.IO.File]::GetAccessControl($file, $access).GetSecurityDescriptorSddlForm($access)
            } catch {
                $sddl = 'unreadable: ' + $_.Exception.GetType().Name
            }
            $lines.Add($relative + '|' + [System.IO.Path]::GetFileName($file) + '|' + $sddl)
        }
    }
    return $lines.ToArray()
}

# The path and name of every scheduled task, and the definition of each task
# with a name this script registers or removes, written to $XmlDir in
# UTF-16, the encoding the exported XML declares.
function Get-EhTaskState {
    param([string]$XmlDir)
    $lines = New-Object System.Collections.Generic.List[string]
    $taskErrors = $null
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue -ErrorVariable taskErrors)
    if ($tasks.Count -eq 0) { throw 'Get-ScheduledTask returned no task at all' }
    if ($null -ne $taskErrors) {
        foreach ($taskError in $taskErrors) { $lines.Add('error|' + ($taskError.Exception.Message -replace '\s+', ' ')) }
    }
    foreach ($task in $tasks) { $lines.Add('task|' + $task.TaskPath + $task.TaskName) }
    foreach ($name in @('EventHorizon-PowerShellForward', 'EventHorizon-Forward', 'fluent-bit')) {
        $matching = @($tasks | Where-Object { $_.TaskName -eq $name })
        if ($matching.Count -eq 0) {
            $lines.Add('definition|' + $name + '|absent')
            continue
        }
        foreach ($task in $matching) {
            $fileName = ($task.TaskPath + $task.TaskName).Trim('\').Replace('\', '_') + '.xml'
            $definition = Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop
            [System.IO.File]::WriteAllText((Join-Path $XmlDir $fileName), $definition, [System.Text.Encoding]::Unicode)
            $lines.Add('definition|' + $task.TaskPath + $task.TaskName + '|tasks\' + $fileName)
        }
    }
    return $lines.ToArray()
}

# The agent configurations the forwarder blocks write: whether each exists,
# with what a comparison needs (size, last write time, SHA-256, descriptor)
# and whether this script wrote it (it then names the collector's
# /api/v1/events path and holds the ingest token, and is never copied). One
# this script did not write may hold third-party secrets: it is copied only
# when $CopyDir names a folder, which only the setup's own record does.
function Get-EhAgentState {
    param([string]$CopyDir)
    $lines = New-Object System.Collections.Generic.List[string]
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $configs = @(
        (Join-Path (Join-Path (Join-Path $programFiles 'nxlog') 'conf') 'nxlog.conf'),
        (Join-Path (Join-Path (Join-Path $programFiles 'fluent-bit') 'conf') 'fluent-bit.conf'),
        (Join-Path (Join-Path $programFiles 'Winlogbeat') 'winlogbeat.yml')
    )
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner,Group,Access'
    foreach ($config in $configs) {
        if (-not [System.IO.File]::Exists($config)) {
            $lines.Add($config + '|absent')
            continue
        }
        try {
            $facts = 'size=' + (New-Object System.IO.FileInfo $config).Length + '|modified=' + [System.IO.File]::GetLastWriteTimeUtc($config).ToString('o') + '|sha256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $config -ErrorAction Stop).Hash + '|sddl=' + [System.IO.File]::GetAccessControl($config, $sections).GetSecurityDescriptorSddlForm($sections)
            if ([System.IO.File]::ReadAllText($config).IndexOf('/api/v1/events', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $lines.Add($config + '|present|written by this script|' + $facts)
            } elseif ($CopyDir) {
                $name = [System.IO.Path]::GetFileName($config)
                [System.IO.File]::Copy($config, (Join-Path $CopyDir $name), $false)
                $lines.Add($config + '|present|not written by this script, copied to agents\' + $name + '|' + $facts)
            } else {
                $lines.Add($config + '|present|not written by this script, not copied|' + $facts)
            }
        } catch {
            $lines.Add($config + '|present|unreadable|' + ($_.Exception.Message -replace '\s+', ' '))
        }
    }
    return $lines.ToArray()
}

# Sysmon's folder in Program Files and the copies Sysmon installs, with size
# and SHA-256, and whether the files the agents keep exist.
function Get-EhFileState {
    $lines = New-Object System.Collections.Generic.List[string]
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $windows = [Environment]::GetFolderPath('Windows')
    $hashed = New-Object System.Collections.Generic.List[string]
    $sysmonFolder = Join-Path $programFiles 'Sysmon'
    if ([System.IO.Directory]::Exists($sysmonFolder)) {
        $lines.Add('folder|' + $sysmonFolder + '|present')
        foreach ($file in [System.IO.Directory]::GetFiles($sysmonFolder)) { $hashed.Add($file) }
    } else {
        $lines.Add('folder|' + $sysmonFolder + '|absent')
    }
    $hashed.Add((Join-Path $windows 'Sysmon64.exe'))
    $hashed.Add((Join-Path $windows 'SysmonDrv.sys'))
    $hashed.Add((Join-Path (Join-Path (Join-Path $windows 'System32') 'drivers') 'SysmonDrv.sys'))
    foreach ($file in $hashed) {
        if (-not [System.IO.File]::Exists($file)) {
            $lines.Add('file|' + $file + '|absent')
            continue
        }
        try {
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file -ErrorAction Stop).Hash
        } catch {
            $hash = 'unreadable'
        }
        $lines.Add('file|' + $file + '|size=' + (New-Object System.IO.FileInfo $file).Length + '|sha256=' + $hash)
    }
    foreach ($kept in @(
        (Join-Path (Join-Path $programFiles 'fluent-bit') 'fluent-bit.log'),
        (Join-Path (Join-Path $programFiles 'fluent-bit') 'winlog.db'),
        (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'winlogbeat')
    )) {
        if ([System.IO.File]::Exists($kept) -or [System.IO.Directory]::Exists($kept)) {
            $lines.Add('agent-data|' + $kept + '|present')
        } else {
            $lines.Add('agent-data|' + $kept + '|absent')
        }
    }
    return $lines.ToArray()
}

# Writes the sections above to $Destination, once, and returns '' when the
# record is complete (written now, or kept from an earlier run), else the
# reason it is not. $FolderState is the folder state as the caller read it
# before creating or resetting the protected folder; when it is not given,
# it is read here. -CopyAgentConfigs, which only the setup's own record
# under <EhDir>\state passes, keeps copies of the agent configurations this
# script did not write, for a later restore.
function Save-EhHostState {
    param([string]$Destination, [string[]]$FolderState, [switch]$CopyAgentConfigs)
    if ([System.IO.Directory]::Exists($Destination)) {
        # Never written again, and not kept with a broader descriptor.
        $problem = Test-EhProtectedFolder $Destination
        if ($problem) { return ('the record exists, but ' + $problem) }
        Write-Host ('  OK: kept the record of the settings this host had before the first run: ' + $Destination) -ForegroundColor DarkGray
        return ''
    }
    if ($null -eq $FolderState) { $FolderState = @(Get-EhFolderState) }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $tmp = $Destination + '.tmp-' + [guid]::NewGuid().ToString('N')
    $counts = New-Object System.Collections.Generic.List[string]
    $section = 'create ' + $tmp
    try {
        # Restricted to SYSTEM and Administrators as it is created, the
        # descriptor the setup gives the protected folder, and read back
        # before anything is written in it; the rename keeps it.
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm('O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][System.IO.Directory]::CreateDirectory($tmp, $sd)
        $problem = Test-EhProtectedFolder $tmp
        if ($problem) { throw $problem }
        [void][System.IO.Directory]::CreateDirectory((Join-Path $tmp 'tasks'))
        $agentCopies = ''
        if ($CopyAgentConfigs) {
            $agentCopies = Join-Path $tmp 'agents'
            [void][System.IO.Directory]::CreateDirectory($agentCopies)
        }
        # The audit policy, validated: a backup that is empty or cut short is
        # no record. The header row is localized, so columns go by position.
        $section = 'auditpol.csv'
        $auditFile = Join-Path $tmp 'auditpol.csv'
        & (Join-Path $SystemDir 'auditpol.exe') /backup ('/file:' + $auditFile) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw ('auditpol /backup exited with code ' + $LASTEXITCODE) }
        $auditRows = @(Import-Csv -LiteralPath $auditFile -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value' | Where-Object { $_.Guid -match '^\{[0-9A-Fa-f-]{36}\}$' })
        if ($auditRows.Count -lt 50) { throw ('the backup has ' + $auditRows.Count + ' subcategory rows; at least 50 were expected') }
        if (@($auditRows | Where-Object { $_.Guid -eq '{0CCE923F-69AE-11D9-BED3-505054503030}' }).Count -ne 1) { throw 'the backup has no Credential Validation row' }
        $counts.Add('SECTION=auditpol.csv|' + $auditRows.Count)
        $parts = [ordered]@{
            'registry.txt'     = { Get-EhRegistryState }
            'logs.txt'         = { Get-EhLogState }
            'log-counts.txt'   = { Get-EhLogState -Counts }
            'services.txt'     = { Get-EhServiceState }
            'groups.txt'       = { Get-EhGroupState }
            'certificates.txt' = { Get-EhCertificateState }
            'keys.txt'         = { Get-EhKeyFileState }
            'tasks.txt'        = { Get-EhTaskState (Join-Path $tmp 'tasks') }
            'agents.txt'       = { Get-EhAgentState $agentCopies }
            'folders.txt'      = { $FolderState; Get-EhFileState }
        }
        foreach ($file in @($parts.Keys)) {
            $section = $file
            [string[]]$lines = @(& $parts[$file])
            [Array]::Sort($lines, [System.StringComparer]::Ordinal)
            [System.IO.File]::WriteAllLines((Join-Path $tmp $file), $lines, $utf8)
            $counts.Add('SECTION=' + $file + '|' + $lines.Count)
        }
        # Signs that an earlier run changed this host first: then these are
        # not the settings it had before any run.
        $section = 'meta.txt'
        $signs = New-Object System.Collections.Generic.List[string]
        foreach ($line in @($FolderState)) {
            if ($line -match '^(eh-folder|legacy-folder)\|[^|]*\|present\|') { $signs.Add($Matches[1] + ' existed before this run') }
        }
        $backupDir = Join-Path $EhDir 'backup'
        if ([System.IO.Directory]::Exists($backupDir) -and [System.IO.Directory]::GetFiles($backupDir, 'auditpol-*.csv').Count -gt 0) {
            $signs.Add('an audit policy backup of an earlier run')
        }
        foreach ($name in @('EventHorizon-PowerShellForward', 'EventHorizon-Forward')) {
            if ($null -ne (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { $signs.Add('the scheduled task ' + $name) }
        }
        $sysmonFolder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Sysmon'
        if ([System.IO.Directory]::Exists($sysmonFolder) -and [System.IO.Directory]::GetFiles($sysmonFolder, 'sysmonconfig-*.xml').Count -gt 0) {
            $signs.Add('a Sysmon configuration file this script downloads')
        }
        $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $meta = New-Object System.Collections.Generic.List[string]
        $meta.Add('SCHEMA=1')
        $meta.Add('CREATED_UTC=' + [DateTime]::UtcNow.ToString('o'))
        $meta.Add('COMPUTER=' + [Environment]::MachineName)
        $meta.Add('DOMAIN_ROLE=' + $computer.DomainRole)
        $meta.Add('OS_VERSION=' + [Environment]::OSVersion.Version)
        $meta.Add('POWERSHELL=' + $PSVersionTable.PSVersion)
        $meta.Add('USER_SID=' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        if ($signs.Count -eq 0) {
            $meta.Add('PROVENANCE=first-run')
        } else {
            $meta.Add('PROVENANCE=after-earlier-run')
            foreach ($sign in $signs) { $meta.Add('SIGN=' + $sign) }
        }
        $meta.AddRange($counts)
        [System.IO.File]::WriteAllLines((Join-Path $tmp 'meta.txt'), $meta.ToArray(), $utf8)
        $section = 'rename'
        [System.IO.Directory]::Move($tmp, $Destination)
    } catch {
        $problem = $section + ': ' + ($_.Exception.Message -replace '\s+', ' ')
        try { [System.IO.Directory]::Delete($tmp, $true) } catch { }
        return $problem
    }
    Write-Host ('  OK: recorded the settings this script can change, as this host had them, in ' + $Destination) -ForegroundColor DarkGray
    return ''
}"""

# What a script proved it added, for an undo to tell from what merely looks
# like it. Forwarder blocks record facts too, so a block on its own carries
# this function as a shim (_helper_shims).
_OURS_FUNCTION = r"""function Add-EhOursFact {
    param([string]$Key, [string]$Value, [string]$Step)
    $stateDir = Join-Path $EhDir 'state'
    $oursFile = Join-Path $stateDir 'ours.txt'
    $line = $Key + '=' + $Value
    if ($line.IndexOf([char]10) -ge 0 -or $line.IndexOf([char]13) -ge 0) {
        Add-Failure $Step ('not recorded in ' + $oursFile + ' because the value holds a line break: ' + $Key)
        return
    }
    try {
        # Only the complete setup script creates the protected folder.
        if (-not [System.IO.Directory]::Exists($EhDir)) { throw ($EhDir + ' does not exist') }
        [void][System.IO.Directory]::CreateDirectory($stateDir)
        $utf8 = New-Object System.Text.UTF8Encoding $false
        $text = $line + [Environment]::NewLine
        if (-not [System.IO.File]::Exists($oursFile)) {
            $text = 'SCHEMA=1' + [Environment]::NewLine + $text
        } else {
            # A last line an interrupted run cut off keeps a line of its own.
            $stream = [System.IO.File]::Open($oursFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            try {
                if ($stream.Length -gt 0) {
                    [void]$stream.Seek(-1, [System.IO.SeekOrigin]::End)
                    if ($stream.ReadByte() -ne 10) { $text = [Environment]::NewLine + $text }
                }
            } finally {
                $stream.Close()
            }
        }
        [System.IO.File]::AppendAllText($oursFile, $text, $utf8)
    } catch {
        Add-Failure $Step ('could not record ' + $line + ' in ' + $oursFile + ': ' + $_.Exception.Message)
        return
    }
    Write-Host ('  OK: recorded ' + $line + ' in ' + $oursFile) -ForegroundColor DarkGray
}"""

# The setup script and the laptop script carry the capture and the writer.
_RECORD_FUNCTIONS = _CAPTURE_FUNCTIONS + "\n\n" + r"""# ---- ours.txt: what this script proved it added ----
# One fact per line in <EhDir>\state\ours.txt, as KEY=value, appended only
# after the change succeeded and was read back: CA_ADDED, CLIENT_CERT,
# CLIENT_KEY, SUBMGR, SYSMON_INSTALLED, ELR_MEMBER_ADDED, TASK and
# WINLOGBEAT_SERVICE_CREATED. UTF-8 without a byte order mark; the first
# line is SCHEMA=1. A line is never rewritten, and a reader ignores a last
# line without a line end (a run cut off while writing it). Names, paths,
# thumbprints and the exact registry data written; never a secret.
""" + _OURS_FUNCTION

_SETUP_STEPS = r"""# ---- Step 1: Audit policy (real subcategories, not categories) ----
Write-Step 'Enabling audit policy subcategories'
# Before the first change on this host, save the audit policy as found, with
# its date, in the protected folder. Later runs keep that first backup.
# Restore it with: auditpol /restore /file:<that file>
$auditBackupDir = Join-Path $EhDir 'backup'
$auditBackups = @()
if ([System.IO.Directory]::Exists($auditBackupDir)) {
    $auditBackups = @([System.IO.Directory]::GetFiles($auditBackupDir, 'auditpol-*.csv'))
}
if ($auditBackups.Count -gt 0) {
    Write-Host ('  Audit policy backup from the first run on this host: ' + $auditBackups[0]) -ForegroundColor DarkGray
} else {
    try {
        [void][System.IO.Directory]::CreateDirectory($auditBackupDir)
        $auditBackup = Join-Path $auditBackupDir ('auditpol-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '.csv')
        & (Join-Path $SystemDir 'auditpol.exe') /backup ('/file:' + $auditBackup) | Out-Null
        Test-NativeResult 'audit-backup' ('auditpol /backup of the policy as this run found it, to ' + $auditBackup) $LASTEXITCODE | Out-Null
    } catch {
        Add-Failure 'audit-backup' ('could not back up the audit policy to ' + $auditBackupDir + ': ' + $_.Exception.Message)
    }
}
foreach ($sub in @(%(account_logon_list)s)) {
    Set-AuditSubcategory $sub
}
foreach ($sub in @(%(baseline_audit_list)s)) {
    Set-AuditSubcategory $sub
}
foreach ($sub in @(%(failure_only_audit_list)s)) {
    Set-AuditSubcategory $sub -FailureOnly
}
# Opt-in for operators who need every permitted connection: success auditing
# of Filtering Platform Connection is the 5156/5158 firehose. The default
# (failure only) keeps blocked connections (5157).
if ($IncludeAllowedConnections) {
    Set-AuditSubcategory 'Filtering Platform Connection'
}

# ---- Step 2: Command line in process creation events ----
Write-Step 'Enabling command line capture in process creation events'
Set-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
    -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord -Step 'cmdline-audit'

# ---- Step 3: PowerShell logging ----
Write-Step 'Enabling PowerShell module and script block logging'
$psRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
# Prior bug: New-Item -Path $psRoot -Name 'ModuleLogging' fails when the parent
# key does not exist. Create the full path with -Force instead.
if (-not (Test-Path -Path $psRoot)) { New-Item -Path $psRoot -Force | Out-Null }
Set-RegValue -Path ($psRoot + '\ModuleLogging') -Name 'EnableModuleLogging' -Value 1 -Type DWord -Step 'powershell-logging'
Set-RegValue -Path ($psRoot + '\ModuleLogging\ModuleNames') -Name '*' -Value '*' -Type String -Step 'powershell-logging'
Set-RegValue -Path ($psRoot + '\ScriptBlockLogging') -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord -Step 'powershell-logging'
# Invocation logging writes a start and a stop event for every script block
# that runs, which floods PowerShell/Operational, a channel the forwarders
# read. Earlier versions of this script turned it on; turn it back off.
Set-RegValue -Path ($psRoot + '\ScriptBlockLogging') -Name 'EnableScriptBlockInvocationLogging' -Value 0 -Type DWord -Step 'powershell-logging'

# ---- Step 4: Sysmon (download, verify, install or update) ----
Write-Step 'Installing or updating Sysmon with the pinned config'
$sysmonExe = Join-Path $SysmonDir 'Sysmon64.exe'
$sysmonReady = $false
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    Add-Failure 'sysmon-binary' 'this is ARM64 Windows, and this script installs only the x64 Sysmon64.exe; install Sysmon64a.exe from Sysinternals by hand'
} else {
    # The copy in Program Files is checked on every run. One that fails is
    # deleted and replaced by a single fresh download that must pass the same
    # check; nothing that fails is ever run.
    $sysmonProblem = 'not present at ' + $sysmonExe
    if ([System.IO.File]::Exists($sysmonExe)) {
        try { $sysmonProblem = Test-SysmonBinary $sysmonExe } catch { $sysmonProblem = 'check failed: ' + $_.Exception.Message }
        if ($sysmonProblem) {
            Write-Host ('  ' + $sysmonExe + ' failed verification (' + $sysmonProblem + '); downloading a fresh copy') -ForegroundColor Yellow
            try { [System.IO.File]::Delete($sysmonExe) } catch { }
        }
    }
    if ($sysmonProblem) { $sysmonProblem = Install-SysmonBinary $sysmonExe }
    if ($sysmonProblem) {
        Add-Failure 'sysmon-binary' ($sysmonProblem + ' - Sysmon was not installed or updated')
    } else {
        Write-Host ('  OK: ' + $sysmonExe + ' is Sysmon 15 or later, signed by Microsoft') -ForegroundColor DarkGray
        $sysmonReady = $true
    }
}

if ($sysmonReady) {
    # The expected hash was embedded when this script was generated, so a
    # config served by anyone else on the way cannot match it.
    $expectedSha256 = $SysmonConfigSha256
    $hashOk = ($expectedSha256 -match '^[0-9a-f]{64}$')
    if (-not $hashOk) {
        Add-Failure 'sysmon-config' 'this script carries no expected hash for the Sysmon config; generate a new script from the collector'
        Write-Host '  Skipping Sysmon install: no verified config hash' -ForegroundColor Yellow
    } else {
        $configOk = $false
        try {
            Invoke-WebRequest -Uri $ConfigUrl -OutFile $ConfigPath -UseBasicParsing -ErrorAction Stop
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $ConfigPath).Hash.ToLower()
            if ($actual -ne $expectedSha256) {
                throw ('the Sysmon config from ' + $ConfigUrl + ' has SHA-256 ' + $actual + ', but this script expects ' + $expectedSha256 + '. Generate a new script from the collector: its config changed after this script was made, or the download was altered')
            }
            $configOk = $true
            Write-Host ('  Config downloaded and hash verified: ' + $actual) -ForegroundColor DarkGray
        } catch {
            Add-Failure 'sysmon-config' ($_.Exception.Message)
            if (Test-Path -Path $ConfigPath) { Remove-Item -Path $ConfigPath -Force -ErrorAction SilentlyContinue }
        }

        if (-not $configOk) {
            Write-Host '  Skipping Sysmon install: config download or hash verification failed' -ForegroundColor Yellow
        } else {
            if (-not (Test-Path -Path $ConfigPath)) {
                Add-Failure 'sysmon-config' ('config file not found at ' + $ConfigPath + ' - refusing to install')
                $configOk = $false
            }
        }

        if ($configOk) {
            $existing = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
            if ($null -ne $existing) {
                # Apply the config with the image the service runs, after the
                # same check: a repaired copy in Program Files can be newer
                # than the installed service.
                $serviceImage = Get-SysmonServiceImage
                $imageProblem = 'the image path of the Sysmon64 service could not be read'
                if ($serviceImage) {
                    try { $imageProblem = Test-SysmonBinary $serviceImage } catch { $imageProblem = 'check failed: ' + $_.Exception.Message }
                }
                if ($imageProblem) {
                    Add-Failure 'sysmon-install' ('the Sysmon64 service runs ' + $serviceImage + ', which failed verification (' + $imageProblem + '); the config was not applied')
                } else {
                    Write-Host ('  Sysmon64 service already installed - applying config with -c using ' + $serviceImage) -ForegroundColor DarkGray
                    & $serviceImage -c $ConfigPath | Out-Null
                    Test-NativeResult 'sysmon-install' 'Sysmon64 config apply' $LASTEXITCODE | Out-Null
                }
            } else {
                & $sysmonExe -accepteula -i $ConfigPath | Out-Null
                if (Test-NativeResult 'sysmon-install' 'Sysmon64 install' $LASTEXITCODE) {
                    # Installed by this run, and the service exists now.
                    if ($null -ne (Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue)) { Add-EhOursFact 'SYSMON_INSTALLED' '1' 'sysmon-install' }
                }
            }

            & (Join-Path $SystemDir 'sc.exe') query Sysmon64 | Out-Null
            Test-NativeResult 'sysmon-service' 'sc.exe query Sysmon64' $LASTEXITCODE | Out-Null

            $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
            if ($null -eq $svc) {
                Add-Failure 'sysmon-service' 'Get-Service Sysmon64 returned no service'
            } elseif ($svc.Status -ne 'Running') {
                try {
                    Start-Service -Name 'Sysmon64' -ErrorAction Stop
                    Start-Sleep -Seconds 2
                } catch {
                    Add-Failure 'sysmon-service' ('Start-Service failed: ' + $_.Exception.Message)
                }
                $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
                if ($null -ne $svc -and $svc.Status -eq 'Running') {
                    Write-Host '  Sysmon64 service state: Running' -ForegroundColor DarkGray
                } else {
                    Add-Failure 'sysmon-service' 'Sysmon64 is not Running after start attempt'
                }
            } else {
                Write-Host '  Sysmon64 service state: Running' -ForegroundColor DarkGray
            }
        }
    }
}

# ---- Step 5: Sysmon channel ACL for WEF (documented WEF prerequisite) ----
Write-Step 'Granting the Event Log Readers group access to the Sysmon channel'
$sysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
$channelSddl = 'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)(A;;0x1;;;NS)'
& (Join-Path $SystemDir 'wevtutil.exe') sl $sysmonChannel ('/ca:' + $channelSddl) | Out-Null
if (Test-NativeResult 'sysmon-acl' 'wevtutil sl Sysmon channelAccess' $LASTEXITCODE) {
    $channelConfig = & (Join-Path $SystemDir 'wevtutil.exe') gl $sysmonChannel 2>&1
    if ($LASTEXITCODE -ne 0) {
        Add-Failure 'sysmon-acl' ('could not read back channel config (exit ' + $LASTEXITCODE + ')')
    } elseif (-not ($channelConfig -match 'S-1-5-32-573')) {
        Add-Failure 'sysmon-acl' 'channelAccess read-back does not contain S-1-5-32-573 (Event Log Readers)'
    } else {
        Write-Host '  channelAccess includes Event Log Readers (S-1-5-32-573)' -ForegroundColor DarkGray
    }
}

# ---- Step 6: Event log sizing (default 20 MB Security log rolls over) ----
Write-Step 'Sizing event logs for central collection'
Set-LogSize -Channel 'Security' -Bytes 268435456
Set-LogSize -Channel 'System' -Bytes 67108864
Set-LogSize -Channel 'Application' -Bytes 67108864
Set-LogSize -Channel 'Microsoft-Windows-PowerShell/Operational' -Bytes 268435456
# The Sysmon channel only exists once Sysmon is installed; tolerate its absence.
& (Join-Path $SystemDir 'wevtutil.exe') gl $sysmonChannel 2>&1 | Out-Null
if ($LASTEXITCODE -eq 0) {
    Set-LogSize -Channel $sysmonChannel -Bytes 1073741824
} else {
    Add-Failure 'log-size' 'Sysmon channel is missing - cannot size it to 1 GB'
}"""

_SCRIPT_TEMPLATE = r"""<#
.SYNOPSIS
    Event Horizon - Windows endpoint setup (Sysmon + audit policy + log sizing)
.DESCRIPTION
    Configures this Windows host for central event collection by an Event Horizon
    collector. Installs or updates Sysmon with a collector-served, hash-verified
    configuration profile, enables the audit subcategories a monitoring product
    needs, turns on PowerShell logging, grants the Event Log Readers group access
    to the Sysmon channel, and sizes the event logs so they survive WEF draining.

    Steps are ordered by dependency. Every step is checked and nothing prints
    success unless the check passed. The last line is either
    "=== Setup Complete (all steps OK) ===" or a list of failed steps.
%(param_help)s
.NOTES
    Generated by Event Horizon for Sysmon profile '%(profile)s'.
    Collector: %(collector_base)s
    Run as Administrator. Requires Windows PowerShell 5.1+ (Windows 10/11 or
    Windows Server 2016+). Tested pattern: -c (config update) on re-run, -i on
    first install, so the script is idempotent.
%(exit_codes)s
#>

#Requires -RunAsAdministrator
#Requires -Version 5.1
#Requires -PSEdition Desktop
[CmdletBinding()]
param(
%(param_block)s
)

$ErrorActionPreference = 'Continue'
# Windows PowerShell 5.1 on older Windows versions offers only TLS 1.0 for web
# requests; HTTPS collectors and the Sysmon download need TLS 1.2.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# In 32-bit PowerShell on 64-bit Windows, ProgramFiles is the x86 folder and
# the system directory is redirected, so every path below would be wrong.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host 'Run this script in 64-bit Windows PowerShell; this is the 32-bit (x86) one. Nothing was changed.' -ForegroundColor Red
    exit 1
}

$CollectorBase = '%(collector_base)s'
$IngestUrl     = '%(ingest_url)s'
$SysmonProfile = '%(profile)s'
$ConfigUrl     = "$CollectorBase/api/v1/config/sysmon-config?profile=$SysmonProfile"
# SHA-256 of the collector's config for this profile when this script was generated.
$SysmonConfigSha256 = '%(sysmon_sha256)s'
$SystemDir     = [Environment]::SystemDirectory
$SysmonDir     = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Sysmon'
$ConfigPath    = Join-Path $SysmonDir ('sysmonconfig-' + $SysmonProfile + '.xml')
$EhDir         = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon'
%(token_variables)s

%(setup_functions)s

%(record_functions)s
%(token_functions)s

Write-Host '=== Event Horizon - Event Log Collector Setup ===' -ForegroundColor Cyan
Write-Host ('Collector: ' + $CollectorBase) -ForegroundColor Gray
Write-Host ('Sysmon profile: ' + $SysmonProfile) -ForegroundColor Gray
Write-Host ''
%(token_check)s
# ---- Before step 1: the system tools this script runs ----
# Each is called by full path. A missing one would otherwise fail on its own
# step, and a stale exit code from the command before it could hide that.
$MissingTools = @()
foreach ($Tool in @('auditpol.exe', 'certutil.exe', 'icacls.exe', 'net.exe', 'sc.exe', 'schtasks.exe', 'wecutil.exe', 'wevtutil.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $SystemDir $Tool))) { $MissingTools += $Tool }
}
if ($MissingTools.Count -gt 0) {
    Write-Host ('Stopped before step 1: these system tools are missing from ' + $SystemDir + ': ' + ($MissingTools -join ', ') + '. Nothing was changed.') -ForegroundColor Red
    exit 1
}
# ---- Before step 1: the protected EventHorizon folder ----
# Read only: the folder as this run found it, for the record below.
$EhFolderState = @(Get-EhFolderState)
if (-not (Initialize-EhDirectory $EhDir)) {
    Write-Host ('Stopped before step 1: ' + $EhDir + ' could not be created and secured. Nothing else was changed.') -ForegroundColor Red
    exit 1
}
# Staged downloads an interrupted run left behind.
Remove-EhStagingDir (Join-Path $EhDir 'staging')
# ---- Before step 1: the settings this script can change, as found ----
# Written once, to state\original in the protected folder, before anything
# else changes; without that record nothing is changed.
$captureProblem = Save-EhHostState (Join-Path (Join-Path $EhDir 'state') 'original') $EhFolderState -CopyAgentConfigs
if ($captureProblem) {
    Write-Host ('Stopped before step 1: the settings of this host could not be recorded before changing them (' + $captureProblem + '). Nothing was changed but ' + $EhDir + ' itself.') -ForegroundColor Red
    exit 1
}
%(token_install)s
# ---- Before step 1: what earlier versions left in %%ProgramData%% ----
Remove-LegacyEventHorizon

%(setup_steps)s

# ---- Step 7: Verify what was actually configured ----
Write-Step 'Verifying configuration'
$secLog = Get-WinEvent -ListLog 'Security' -ErrorAction SilentlyContinue
if ($null -eq $secLog) {
    Add-Failure 'verify' 'Security log could not be read'
} elseif ($secLog.MaximumSizeInBytes -lt 268435456) {
    Add-Failure 'verify' ('Security log max size is ' + $secLog.MaximumSizeInBytes + ' bytes, expected 268435456')
} else {
    Write-Host ('  Security log max size: ' + $secLog.MaximumSizeInBytes + ' bytes') -ForegroundColor DarkGray
}

$sysLog = Get-WinEvent -ListLog $sysmonChannel -ErrorAction SilentlyContinue
if ($null -eq $sysLog) {
    Add-Failure 'verify' 'Sysmon operational channel does not exist'
} elseif (-not $sysLog.IsEnabled) {
    Add-Failure 'verify' 'Sysmon operational channel exists but is disabled'
} else {
    Write-Host ('  Sysmon channel enabled, max size: ' + $sysLog.MaximumSizeInBytes + ' bytes') -ForegroundColor DarkGray
}

$psLog = Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' -ErrorAction SilentlyContinue
if ($null -eq $psLog) {
    Add-Failure 'verify' 'PowerShell operational channel does not exist'
} else {
    Write-Host ('  PowerShell channel max size: ' + $psLog.MaximumSizeInBytes + ' bytes') -ForegroundColor DarkGray
}

# Locale-independent audit verification: 'auditpol /backup' writes a CSV keyed by
# subcategory GUID with a numeric Setting Value (0 none, 1 success, 2 failure,
# 3 both) - reading it avoids parsing localized 'auditpol /get' text.
# The backup goes to a staging folder inside the protected folder, not to
# %%TEMP%%: under SYSTEM that is a folder any user can prepare a link in.
$auditStage = New-EhStagingDir
$auditCsv = Join-Path $auditStage 'auditpolicy.csv'
& (Join-Path $SystemDir 'auditpol.exe') /backup ('/file:' + $auditCsv) | Out-Null
if (Test-NativeResult 'verify' 'auditpol /backup' $LASTEXITCODE) {
    $auditRows = @(Import-Csv -Path $auditCsv -ErrorAction SilentlyContinue)
    $credRow = $auditRows |
        Where-Object { $_.'Subcategory GUID' -eq '{0CCE923F-69AE-11D9-BED3-505054503030}' } |
        Select-Object -First 1
    if ($null -eq $credRow) {
        Add-Failure 'verify' 'Credential Validation row missing from auditpol backup'
    } elseif ([int]$credRow.'Setting Value' -ne 3) {
        Add-Failure 'verify' ('Credential Validation Setting Value is ' + $credRow.'Setting Value' + ', expected 3 (Success and Failure)')
    } else {
        Write-Host '  Credential Validation audit: Success and Failure (verified via auditpol /backup)' -ForegroundColor DarkGray
    }
    # Filtering Platform Connection: failures only (2) by default. Matched by
    # GUID, or by name where the GUID column differs; the subcategory is absent
    # on some SKUs. -IncludeAllowedConnections asks for success auditing too (3).
    $wfpRow = $auditRows |
        Where-Object { $_.'Subcategory GUID' -eq '{0CCE9226-69AE-11D9-BED3-505054503030}' -or $_.'Subcategory' -eq 'Filtering Platform Connection' } |
        Select-Object -First 1
    if ($null -eq $wfpRow) {
        Write-Host '  Filtering Platform Connection is not in the audit policy on this system; nothing to verify' -ForegroundColor DarkGray
    } elseif ($IncludeAllowedConnections) {
        if ([int]$wfpRow.'Setting Value' -ne 3) {
            Add-Failure 'verify' ('Filtering Platform Connection Setting Value is ' + $wfpRow.'Setting Value' + ', expected 3 (Success and Failure; -IncludeAllowedConnections)')
        } else {
            Write-Host '  Filtering Platform Connection audit: Success and Failure (verified via auditpol /backup)' -ForegroundColor DarkGray
        }
    } elseif ([int]$wfpRow.'Setting Value' -ne 2) {
        Add-Failure 'verify' ('Filtering Platform Connection Setting Value is ' + $wfpRow.'Setting Value' + ', expected 2 (Failure only)')
    } else {
        Write-Host '  Filtering Platform Connection audit: Failure only (verified via auditpol /backup)' -ForegroundColor DarkGray
    }
}
Remove-EhStagingDir $auditStage

# ---- Step 8: forward events with the selected forwarder ----
%(forwarding_block)s

# ---- Summary: never claim success that was not observed ----
Write-Host ''
if ($script:Failures.Count -eq 0) {
    Write-Host 'Verification commands:' -ForegroundColor Gray
    Write-Host '  Get-Service Sysmon64'
    Write-Host '  Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 10'
    Write-Host '  Get-WinEvent -LogName Security -MaxEvents 5 | Where-Object { $_.Id -eq 4688 }'
    Write-Host '  Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational -MaxEvents 5'
    Write-Host ''
    Write-Host '=== Setup Complete (all steps OK) ===' -ForegroundColor Green
    exit 0
}
Write-Host ('=== Setup completed with ' + $script:Failures.Count + ' failures ===') -ForegroundColor Red
Write-Host ('FAILED STEPS: ' + $script:Failures.Count) -ForegroundColor Red
foreach ($failure in $script:Failures) {
    Write-Host ('  - ' + $failure) -ForegroundColor Red
}
exit 1
"""


def _ps_single_quote(value: str) -> str:
    """Escape a value for a PowerShell single-quoted literal."""
    return str(value).replace("'", "''")


# Per-forwarder parts of the script template. Native WEF never uses the
# ingest token, so its script has no token parameter, file or check at all.
_TOKEN_PARAM_HELP = r""".PARAMETER IngestTokenFile
    Path to a file that holds the collector's ingest token. Defaults to
    ingest.token next to this script. The token is moved into the protected
    %ProgramFiles%\EventHorizon folder and the file is deleted; a later run
    without a file keeps the installed token. The token is never part of this
    script: download ingest.token from the Windows Helper page."""

_WEF_PARAM_HELP = r""".PARAMETER WefClientPfx
    Optional path to the per-machine WEF client certificate (.pfx). Defaults to
    wef-client.pfx next to this script. Its password is read only from
    wef-client.password next to the .pfx, never from a parameter: command
    lines and cmdlet parameters are logged."""

_AUDIT_PARAM_HELP = r""".PARAMETER IncludeAllowedConnections
    Also audit successful Filtering Platform connections (events 5156 and
    5158), not only blocked ones (5157). High volume: this logs every
    permitted connection and local port bind on the host."""

# Before anything changes: find a usable token, or stop with exit code 3.
_TOKEN_CHECK = r"""
# ---- Before step 1: the ingest token, which is never part of this script ----
# A token file is used when one is given or lies next to this script;
# otherwise the token an earlier run installed. Nothing changes before this.
$TokenSource = Find-IngestTokenSource $IngestTokenFile
if ($TokenSource) {
    $tokenProblem = Read-IngestTokenSource $TokenSource
    if ($tokenProblem) {
        Write-Host ('Cannot use the ingest token: ' + $tokenProblem + '. Nothing was changed.') -ForegroundColor Red
        exit 3
    }
} elseif ($TokenRequired -and -not [System.IO.File]::Exists($TokenFile)) {
    Write-Host 'This collector requires an ingest token, and none was found. Nothing was changed.' -ForegroundColor Red
    Write-Host 'Sign in to the Event Horizon web UI, download ingest.token from the Windows Helper page, save it next to this script (or pass -IngestTokenFile <path>), and run the script again.' -ForegroundColor Red
    exit 3
}
"""

# Once the protected folder exists: move the token into it.
_TOKEN_INSTALL = r"""if ($TokenSource) {
    if (-not (Install-IngestToken $TokenSource $TokenFile)) {
        Write-Host ('Stopped before step 1: the ingest token could not be installed in ' + $TokenFile + '.') -ForegroundColor Red
        exit 3
    }
} elseif ([System.IO.File]::Exists($TokenFile)) {
    Write-Host ('  OK: using the ingest token installed at ' + $TokenFile) -ForegroundColor DarkGray
}"""


_CA_SHA1_HEX = re.compile(r"^[0-9A-Fa-f]{40}$")
_CA_SHA1_COLONS = re.compile(r"^(?:[0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}$")


def _normalize_ca_sha1(value: str) -> str:
    """Return the IssuerCA form Windows expects, or '' when unusable.

    Windows compares ``IssuerCA`` as uppercase hex without separators. Accept
    either a bare 40-character fingerprint or the colon-separated display
    form, and never inject arbitrary text into the PowerShell literal.
    """
    text = str(value or "").strip()
    if _CA_SHA1_COLONS.fullmatch(text):
        text = text.replace(":", "")
    elif not _CA_SHA1_HEX.fullmatch(text):
        return ""
    return text.upper()


_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def normalize_sha256(value: str) -> str:
    """Return a lowercase 64-character hex digest, or '' when unusable."""
    text = str(value or "").strip().lower()
    return text if _SHA256_HEX.fullmatch(text) else ""


_CA_SHA256_HEX = re.compile(r"^[0-9A-Fa-f]{64}$")
_CA_SHA256_COLONS = re.compile(r"^(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$")


def _normalize_ca_sha256(value: str) -> str:
    """Return the CA SHA-256 as uppercase hex without colons, or '' when unusable."""
    text = str(value or "").strip()
    if _CA_SHA256_COLONS.fullmatch(text):
        text = text.replace(":", "")
    elif not _CA_SHA256_HEX.fullmatch(text):
        return ""
    return text.upper()


def _ps_array(items: tuple[str, ...]) -> str:
    return ", ".join("'" + _ps_single_quote(item) + "'" for item in items)


# ---------------------------------------------------------------------------
# Forwarding sections
#
# One block per forwarder, inserted into the generated script at step 8.  Each
# block is self-contained PowerShell and carries BEGIN/END markers so the
# tests can extract exactly the selected forwarder's section
# (tests/helper_renders.py, forwarder_block).  Keep the blocks free of other
# forwarders' names: tests/test_windows_forwarder_blocks.py asserts that no
# other forwarder's distinctive token leaks into a section.
# ---------------------------------------------------------------------------

# The helper API exposes each forwarding block on its own
# (``forwarder_step.command``), and operators paste those blocks into existing
# runbooks.  A copied block must not die on an undefined helper, so every block
# starts with these idempotent shims.  In the complete script the real
# functions are already defined, so
# Get-Command finds them and every shim body is skipped -- the full script's
# failure list, messages and signatures stay authoritative.  Keep the shim
# signatures byte-compatible with the real helpers above (Add-Failure takes
# $Detail, Set-RegValue takes $Type and $Step).  Set-RegValue deliberately
# does not read back here: the WEF block asserts the value explicitly so a
# standalone paste reports one clear failure.
_HELPER_SHIMS = r"""
# --- stand-alone safety: these helpers exist in the full script -------------
# If this block was copied out of the generated script, define the helpers it
# calls.  When the block runs inside the full script these guards are no-ops.
if (-not $SystemDir) { $SystemDir = [Environment]::SystemDirectory }
if (-not (Get-Command Add-Failure -ErrorAction SilentlyContinue)) {
    $script:EhStandaloneFailures = New-Object System.Collections.Generic.List[string]
    function Add-Failure {
        param([string]$Step, [string]$Detail)
        $message = $Step + ' :: ' + $Detail
        $script:EhStandaloneFailures.Add($message) | Out-Null
        Write-Host ('  FAILED: ' + $message) -ForegroundColor Red
        [Console]::Error.WriteLine('EH-SETUP-FAILURE: ' + $message)
    }
}
if (-not (Get-Command Test-NativeResult -ErrorAction SilentlyContinue)) {
    function Test-NativeResult {
        param([string]$Step, [string]$What, [int]$Code)
        if ($Code -ne 0) {
            Add-Failure $Step ($What + ' exited with code ' + $Code)
            return $false
        }
        Write-Host ('  OK: ' + $What) -ForegroundColor DarkGray
        return $true
    }
}
if (-not (Get-Command Set-RegValue -ErrorAction SilentlyContinue)) {
    function Set-RegValue {
        param([string]$Path, [string]$Name, [object]$Value, [string]$Type, [string]$Step)
        try {
            if (-not (Test-Path -Path $Path)) {
                New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
            }
            New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        } catch {
            Add-Failure $Step ('registry write failed: ' + $Path + ' :: ' + $Name + ' :: ' + $_.Exception.Message)
        }
    }
}
# --- end stand-alone safety -------------------------------------------------
"""
_SHIMS_END = "# --- end stand-alone safety"


def _setup_function(name: str) -> str:
    """The source of one function in _SETUP_FUNCTIONS."""
    match = re.search(
        r"^function " + re.escape(name) + r" \{\n.*?^\}$", _SETUP_FUNCTIONS, re.S | re.M
    )
    if match is None:
        raise ValueError(f"{name} is not defined in _SETUP_FUNCTIONS")
    return match.group(0)


def _shim(name: str, source: str) -> str:
    """Define the function in ``source`` unless ``name`` already exists."""
    body = "\n".join("    " + line if line else line for line in source.splitlines())
    return (
        f"if (-not (Get-Command {name} -ErrorAction SilentlyContinue)) {{\n"
        f"{body}\n"
        "}\n"
    )


# The native WEF block also stages the collector CA it downloads, checks it
# and removes the staging folder. Test-CollectorCa and Remove-EhStagingDir
# are copied from the setup functions. New-EhStagingDir is not: only the
# complete script creates the protected folder, with its SYSTEM and
# Administrators ACL, so on its own the block stages in that folder when it
# exists and otherwise reports a failure instead of creating it with an
# inherited ACL. A CA that is already trusted needs no staging at all.
_WEF_NEW_STAGING_DIR = r"""function New-EhStagingDir {
    # Only the complete setup script creates the protected folder; never here.
    if (-not [System.IO.Directory]::Exists($EhDir)) {
        throw ($EhDir + ' does not exist; run the complete setup script once, which creates it for SYSTEM and Administrators only')
    }
    $dir = Join-Path (Join-Path $EhDir 'staging') ([guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($dir)
    return $dir
}"""
_EHDIR_DEFAULT = (
    "if (-not $EhDir) { $EhDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon' }\n"
)
_WEF_HELPER_SHIMS = _HELPER_SHIMS.replace(
    _SHIMS_END,
    _EHDIR_DEFAULT
    + _shim("New-EhStagingDir", _WEF_NEW_STAGING_DIR)
    + _shim("Remove-EhStagingDir", _setup_function("Remove-EhStagingDir"))
    + _shim("Test-CollectorCa", _setup_function("Test-CollectorCa"))
    + _SHIMS_END,
    1,
)


def _helper_shims(forwarder: str, block: str) -> str:
    """The stand-alone shims one forwarder block needs.

    A block that records a fact in ours.txt also gets Add-EhOursFact, copied
    from the real function, and the default $EhDir. Like the rest of a block
    on its own, the function never creates the protected folder: without the
    folder it reports that the fact could not be recorded.
    """
    shims = _WEF_HELPER_SHIMS if forwarder == "wef" else _HELPER_SHIMS
    if "Add-EhOursFact '" not in block:
        return shims
    extra = _shim("Add-EhOursFact", _OURS_FUNCTION)
    if _EHDIR_DEFAULT not in shims:
        extra = _EHDIR_DEFAULT + extra
    return shims.replace(_SHIMS_END, extra + _SHIMS_END, 1)

# Scheduled tasks are registered from XML (Register-ScheduledTask -Xml), so the
# tests can parse the definition and every setting is explicit. Placeholders in
# {{BRACES}} are filled by PowerShell at run time, XML-escaped.
#
# Trap (do not reintroduce): an earlier implementation used
#   New-ScheduledTaskTrigger ... -RepetitionDuration ([TimeSpan]::MaxValue)
# which serialises to <Duration>P99999999DT23H59M59S</Duration>. Task Scheduler
# rejects that value as out of range ("The task XML contains a value which is
# incorrectly formatted or out of range") and registration fails. A repetition
# without a <Duration> element repeats indefinitely, which is what
# schtasks.exe /sc minute /mo 5 writes.
_PS_FORWARD_BLOCK = r"""
# ==== EVENT HORIZON FORWARDER: powershell BEGIN ====
__HELPER_SHIMS__
# Built-in PowerShell shipper - no third-party agent and no dependencies
# beyond Windows PowerShell 5.1. One script is written once, scheduled every
# five minutes as SYSTEM, and started once through the task as a smoke test.
# It lives in the protected EventHorizon folder under Program Files, which
# the setup creates (SYSTEM and Administrators only) before step 1. This
# block never creates that folder, so it cannot get a weaker ACL.
$ForwardDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon'
$ForwardScript = Join-Path $ForwardDir 'forward-events.ps1'

$forwardCode = @'
$ErrorActionPreference = 'Stop'
# Runs later as a scheduled task: enable TLS 1.2 here too (see the main script).
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$IngestUrl = '__INGEST_URL__'
# State lives next to this script, in the protected folder the setup made.
# Never create that folder here: a missing folder must not come back with an
# ACL someone else chose.
$StateDir = $PSScriptRoot
# Per channel, the TimeCreated and RecordId of the newest event sent, as JSON.
# Earlier versions kept one time for every channel in last-forward.txt.
$CursorFile = Join-Path $StateDir 'forward-cursor.json'
$LegacyCursorFile = Join-Path $StateDir 'last-forward.txt'
# The ingest token is read from that folder at run time; this script's text,
# which PowerShell may log, never holds it. Exit 3: required but missing.
$TokenRequired = __TOKEN_REQUIRED__
$TokenFile = Join-Path $StateDir 'ingest.token'
# The scheduled task has no other output: every run records its outcome in
# forward-status.json next to this script.
$StatusFile = Join-Path $StateDir 'forward-status.json'
$script:ChannelStatus = [ordered]@{}
function Save-ForwardStatus {
    param([string]$Result, [int]$Sent, [string]$Detail)
    try {
        $status = [ordered]@{
            version  = 1
            time_utc = (Get-Date).ToUniversalTime().ToString('o')
            result   = $Result
            sent     = $Sent
            channels = $script:ChannelStatus
            error    = $Detail
        }
        [System.IO.File]::WriteAllText($StatusFile, (ConvertTo-Json -InputObject $status -Depth 4), [System.Text.Encoding]::ASCII)
    } catch {
        [Console]::Error.WriteLine('could not write ' + $StatusFile + ': ' + $_.Exception.Message)
    }
}
$script:EhToken = ''
if ([System.IO.File]::Exists($TokenFile)) { $script:EhToken = [System.IO.File]::ReadAllText($TokenFile).Trim() }
if ($TokenRequired -and -not $script:EhToken) {
    Save-ForwardStatus 'token-missing' 0 ('no ingest token at ' + $TokenFile)
    exit 3
}

__SEND_FUNCTIONS__

# Each channel resumes from its own cursor: the TimeCreated (UTC) and
# RecordId of the newest event sent from it. The query asks for events at or
# after the cursor's time, to the millisecond, so every run reads that event
# again: a record at or before the cursor's time whose RecordId is at or
# below the cursor's was sent already and is skipped. A cleared log starts
# its RecordIds again, but its new events are newer than the cursor's time,
# so none of them is skipped. A channel without a cursor starts ten minutes
# back, or at the one time an earlier version kept for all channels (that
# event is sent once more: there is no RecordId for it).
$defaultStart = (Get-Date).ToUniversalTime().AddMinutes(-10)
$cursor = @{}
if ([System.IO.File]::Exists($CursorFile)) {
    try {
        $saved = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($CursorFile))
        foreach ($entry in $saved.channels.PSObject.Properties) {
            $time = $entry.Value.time_utc
            if ($time -isnot [datetime]) {
                $time = [datetime]::Parse([string]$time, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
            }
            $cursor[$entry.Name] = @{ time = $time.ToUniversalTime(); record_id = [long]$entry.Value.record_id }
        }
    } catch {
        $cursor = @{}
    }
} elseif ([System.IO.File]::Exists($LegacyCursorFile)) {
    $raw = [System.IO.File]::ReadAllText($LegacyCursorFile).Trim()
    if ($raw) {
        try { $defaultStart = [datetime]::Parse($raw).ToUniversalTime() } catch { }
    }
}
# Each run reads at most the newest 500 events per channel since the cursor.
# A channel with more than that in five minutes loses the older ones: this
# forwarder is not lossless. Native WEF is the evidence-grade path.
$channels = @('Security', 'System', 'Application',
              'Microsoft-Windows-Sysmon/Operational',
              'Microsoft-Windows-PowerShell/Operational')
$records = New-Object System.Collections.Generic.List[object]
foreach ($channel in $channels) {
    if (-not (Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue)) { continue }
    $last = $cursor[$channel]
    if ($null -eq $last) {
        $last = @{ time = $defaultStart; record_id = 0 }
        $cursor[$channel] = $last
    }
    # The start time goes into the query as UTC text. Get-WinEvent would turn
    # a StartTime into local clock text, to the second, and read it back as
    # local time, which moves a UTC time by the UTC offset.
    $startUtc = $last.time.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    $read = @(Get-WinEvent -LogName $channel -FilterXPath ("*[System[TimeCreated[@SystemTime>='" + $startUtc + "']]]") -MaxEvents 500 -ErrorAction SilentlyContinue)
    # capped: the channel had 500 or more new events, so older ones were skipped.
    $script:ChannelStatus[$channel] = [ordered]@{ read = $read.Count; capped = ($read.Count -ge 500) }
    $newestTime = $last.time
    $newestRecord = $null
    foreach ($record in $read) {
        $created = $record.TimeCreated.ToUniversalTime()
        if ($created -le $last.time -and $record.RecordId -le $last.record_id) { continue }
        $records.Add($record)
        if ($created -gt $newestTime) { $newestTime = $created }
        if ($null -eq $newestRecord -or $record.RecordId -gt $newestRecord) { $newestRecord = $record.RecordId }
    }
    # Saved only once the collector has accepted the whole batch.
    if ($null -ne $newestRecord) { $cursor[$channel] = @{ time = $newestTime; record_id = $newestRecord } }
}
if ($records.Count -eq 0) {
    Save-ForwardStatus 'ok' 0 ''
    exit 0
}
# Built in a foreach statement, so no script block runs per event. Each
# event carries its record id and the numeric Windows level as well as the
# level name; level and Level differ only in case, which PowerShell's own
# hashtables cannot hold, hence a dictionary with an ordinal comparer.
$batch = New-Object System.Collections.Generic.List[object]
foreach ($record in $records) {
    $numericLevel = 0
    if ($null -ne $record.Level) { $numericLevel = [int]$record.Level }
    $levelName = 'info'
    if ($numericLevel -eq 1) { $levelName = 'critical' } elseif ($numericLevel -eq 2) { $levelName = 'error' } elseif ($numericLevel -eq 3) { $levelName = 'warning' }
    $created = $record.TimeCreated.ToUniversalTime()
    $item = [System.Collections.Generic.Dictionary[string,object]]::new([System.StringComparer]::Ordinal)
    $item['source_computer'] = $env:COMPUTERNAME
    $item['channel'] = $record.LogName
    $item['event_id'] = $record.Id
    $item['record_id'] = $record.RecordId
    $item['provider_name'] = $record.ProviderName
    $item['timestamp'] = $created.ToString('o')
    $item['level'] = $levelName
    $item['Level'] = $numericLevel
    $item['message'] = $record.Message
    $batch.Add($item)
}
if (-not (Send-EhEvents $batch)) {
    [Console]::Error.WriteLine('forward failed: ' + $script:EhSendError)
    Save-ForwardStatus 'error' 0 $script:EhSendError
    exit 1
}
# The collector accepted every event: save each channel's cursor.
$cursorState = [ordered]@{ version = 1; channels = [ordered]@{} }
foreach ($channel in $channels) {
    if ($cursor.ContainsKey($channel)) {
        $cursorState.channels[$channel] = [ordered]@{ time_utc = $cursor[$channel].time.ToString('o'); record_id = $cursor[$channel].record_id }
    }
}
[System.IO.File]::WriteAllText($CursorFile, (ConvertTo-Json -InputObject $cursorState -Depth 4), [System.Text.Encoding]::ASCII)
if ([System.IO.File]::Exists($LegacyCursorFile)) {
    try { [System.IO.File]::Delete($LegacyCursorFile) } catch { }
}
Save-ForwardStatus 'ok' $batch.Count ''
exit 0
'@
$forwarderWritten = $false
if (-not [System.IO.Directory]::Exists($ForwardDir)) {
    Add-Failure 'forwarder-powershell' ($ForwardDir + ' does not exist; run the complete setup script, which creates it for SYSTEM and Administrators only')
} else {
    try {
        [System.IO.File]::WriteAllText($ForwardScript, $forwardCode, (New-Object System.Text.ASCIIEncoding))
        $forwarderWritten = $true
    } catch {
        Add-Failure 'forwarder-powershell' ('could not write ' + $ForwardScript + ': ' + $_.Exception.Message)
    }
}

# Continuous forwarding: the same script every five minutes as SYSTEM. The
# task is registered from XML so every setting is explicit: a run that hangs
# is stopped after 15 minutes, a run still going when the next one is due
# makes that one skip (IgnoreNew), and the task also runs on battery. The
# trigger is what schtasks /sc minute /mo 5 writes: a repetition without a
# <Duration>, which repeats indefinitely.
$TaskName = 'EventHorizon-PowerShellForward'
$PowerShellExe = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$taskXml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <TimeTrigger>
      <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>{{START_BOUNDARY}}</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{{COMMAND}}</Command>
      <Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{{SCRIPT}}"</Arguments>
    </Exec>
  </Actions>
</Task>
'@
$taskXml = $taskXml.Replace('{{START_BOUNDARY}}', (Get-Date).ToString('s'))
$taskXml = $taskXml.Replace('{{COMMAND}}', [System.Security.SecurityElement]::Escape($PowerShellExe))
$taskXml = $taskXml.Replace('{{SCRIPT}}', [System.Security.SecurityElement]::Escape($ForwardScript))
# Earlier helper versions registered this task as EventHorizon-Forward. Remove
# the legacy name so an upgraded host cannot run two shippers. A missing task
# is expected here (schtasks exits 1), so it is deliberately not a failure.
& (Join-Path $SystemDir 'schtasks.exe') /delete /tn 'EventHorizon-Forward' /f 2>$null | Out-Null
# -Force replaces an existing EventHorizon-PowerShellForward, so re-runs are
# idempotent.
$registeredTask = $null
if ($forwarderWritten) {
    try {
        Register-ScheduledTask -TaskName $TaskName -Xml $taskXml -Force -ErrorAction Stop | Out-Null
        $registeredTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        Write-Host ('  OK: scheduled task ' + $TaskName + ' runs every 5 minutes as SYSTEM (time limit ' + [string]$registeredTask.Settings.ExecutionTimeLimit + ', overlapping runs: ' + [string]$registeredTask.Settings.MultipleInstances + ')') -ForegroundColor DarkGray
    } catch {
        Add-Failure 'forwarder-powershell' ('scheduled task registration (' + $TaskName + ') failed: ' + $_.Exception.Message)
    }
}
# Registered and read back: the task is this script's.
if ($null -ne $registeredTask) { Add-EhOursFact 'TASK' $TaskName 'forwarder-powershell' }

# Smoke test through the task itself, so it runs as SYSTEM with the account,
# proxy settings and profile of every later run, which a run from this
# session would not prove. LastTaskResult 267009 means the run is still
# going and 267011 that it has not started; LastRunTime tells this run from
# an earlier one.
$smokeStarted = $false
if ($null -ne $registeredTask) {
    $smokeStart = Get-Date
    try {
        Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        $smokeStarted = $true
    } catch {
        Add-Failure 'forwarder-powershell' ('could not start the scheduled task ' + $TaskName + ': ' + $_.Exception.Message)
    }
}
if ($smokeStarted) {
    $smokeResult = $null
    $smokeDeadline = $smokeStart.AddMinutes(2)
    while ((Get-Date) -lt $smokeDeadline) {
        Start-Sleep -Seconds 3
        $smokeInfo = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($null -eq $smokeInfo) { continue }
        if ($smokeInfo.LastRunTime -lt $smokeStart.AddSeconds(-5)) { continue }
        $smokeCode = [int64]$smokeInfo.LastTaskResult
        if ($smokeCode -eq 267009 -or $smokeCode -eq 267011) { continue }
        $smokeResult = $smokeCode
        break
    }
    $smokeStatus = ''
    $statusPath = Join-Path $ForwardDir 'forward-status.json'
    if ([System.IO.File]::Exists($statusPath)) {
        try {
            $parsed = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($statusPath))
            $smokeStatus = ' (status: ' + [string]$parsed.result + ', sent ' + [string]$parsed.sent
            if ([string]$parsed.error) { $smokeStatus = $smokeStatus + ', error: ' + [string]$parsed.error }
            $smokeStatus = $smokeStatus + ')'
        } catch {
            $smokeStatus = ''
        }
    }
    if ($null -eq $smokeResult) {
        Add-Failure 'forwarder-powershell' ('the first scheduled run of ' + $TaskName + ' did not finish within 2 minutes; check Get-ScheduledTaskInfo -TaskName ' + $TaskName)
    } elseif ($smokeResult -eq 0) {
        Write-Host ('  OK: the first scheduled run (as SYSTEM) completed' + $smokeStatus) -ForegroundColor DarkGray
    } else {
        Add-Failure 'forwarder-powershell' ('the first scheduled run of ' + $TaskName + ' (as SYSTEM) ended with result ' + $smokeResult + ' (0x' + $smokeResult.ToString('X') + ')' + $smokeStatus)
    }
}
# ==== EVENT HORIZON FORWARDER: powershell END ====
"""

# Agent configurations hold the ingest token. Each one is restricted to
# SYSTEM and Administrators before the token is written into it (the agents
# run as SYSTEM), and the ACL is read back by SID. The content is then written
# with a .NET call: Set-Content would put the whole configuration, token
# included, into the PowerShell log as a cmdlet parameter.
_PROTECT_CONFIG_FUNCTION = r"""function Protect-AgentConfig {
    param([string]$Path, [string]$Step)
    try {
        if (-not [System.IO.File]::Exists($Path)) { [System.IO.File]::WriteAllText($Path, '') }
    } catch {
        Add-Failure $Step ('could not create ' + $Path + ': ' + $_.Exception.Message)
        return $false
    }
    $icaclsOutput = & (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') $Path /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' 2>&1
    if ($LASTEXITCODE -ne 0) {
        Add-Failure $Step ('icacls could not restrict ' + $Path + ' (exit ' + $LASTEXITCODE + '): ' + (($icaclsOutput | Out-String).Trim()))
        return $false
    }
    $acl = [System.IO.File]::GetAccessControl($Path)
    $bad = @()
    if (-not $acl.AreAccessRulesProtected) { $bad += 'inherits' }
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if (@('S-1-5-18', 'S-1-5-32-544') -notcontains $r.IdentityReference.Value) { $bad += ('ace ' + $r.IdentityReference.Value) }
    }
    if ($bad.Count -gt 0) {
        Add-Failure $Step ($Path + ' is not restricted to SYSTEM and Administrators (' + ($bad -join ', ') + '); the configuration was not written')
        return $false
    }
    return $true
}"""


_NXLOG_BLOCK = r"""
# ==== EVENT HORIZON FORWARDER: nxlog BEGIN ====
__HELPER_SHIMS__
__PROTECT_CONFIG__
# nxlog Community Edition: im_msvistalog reads the Windows event logs and
# om_http posts one JSON event per request to the collector. AddHeader carries
# the bearer token on current nxlog CE builds (4.x/5.x).
$NxlogDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'nxlog'
$NxlogConf = Join-Path $NxlogDir 'conf\nxlog.conf'
# The token comes from the protected folder (installed before step 1); it
# never appears in this script's text.
$Token = ''
if ($TokenFile -and [System.IO.File]::Exists($TokenFile)) { $Token = [System.IO.File]::ReadAllText($TokenFile).Trim() }
if (-not (Test-Path -Path $NxlogConf)) {
    Add-Failure 'forwarder-nxlog' ('nxlog is not installed at ' + $NxlogDir + ' - download it from https://nxlog.co/products/nxlog-community-edition/download and install it, then re-run this script')
} elseif ($TokenRequired -and -not $Token) {
    Add-Failure 'forwarder-nxlog' ('no ingest token is installed at ' + $TokenFile + '; nxlog.conf was not changed')
} else {
    $nxlogCfg = @"
define ROOT C:\Program Files\nxlog

Moduledir %ROOT%\modules
CacheDir %ROOT%\data
Pidfile %ROOT%\data\nxlog.pid
SpoolDir %ROOT%\data
LogFile %ROOT%\data\nxlog.log

<Extension _json>
    Module xm_json
</Extension>

<Input in>
    Module im_msvistalog
    <QueryXML>
        <QueryList>
            <Query Id="0" Path="Security"><Select Path="Security">*</Select></Query>
            <Query Id="1" Path="System"><Select Path="System">*</Select></Query>
            <Query Id="2" Path="Application"><Select Path="Application">*</Select></Query>
            <Query Id="3" Path="Microsoft-Windows-Sysmon/Operational"><Select Path="Microsoft-Windows-Sysmon/Operational">*</Select></Query>
            <Query Id="4" Path="Microsoft-Windows-PowerShell/Operational"><Select Path="Microsoft-Windows-PowerShell/Operational">*</Select></Query>
        </QueryList>
    </QueryXML>
</Input>

<Output out>
    Module om_http
    URL __INGEST_URL__
    ContentType application/json
__NXLOG_AUTH_LINE__
    Exec `$source_computer = `$Computer; `$channel = `$Channel; `$event_id = `$EventID; `$provider_name = `$SourceName; `$timestamp = `$EventTime; `$level = `$Severity; `$message = `$Message; to_json();
</Output>

<Route 1>
    Path in => out
</Route>
"@
    $nxlogWritten = $false
    if (Protect-AgentConfig $NxlogConf 'forwarder-nxlog') {
        try {
            [System.IO.File]::WriteAllText($NxlogConf, $nxlogCfg + [Environment]::NewLine, [System.Text.Encoding]::ASCII)
            $nxlogWritten = $true
        } catch {
            Add-Failure 'forwarder-nxlog' ('could not write ' + $NxlogConf + ': ' + $_.Exception.Message)
        }
    }
    if ($nxlogWritten) {
        try {
            Restart-Service -Name 'nxlog' -ErrorAction Stop
            Start-Sleep -Seconds 2
            $nxlogSvc = Get-Service -Name 'nxlog' -ErrorAction Stop
            Write-Host ('  OK: nxlog service is ' + $nxlogSvc.Status) -ForegroundColor DarkGray
        } catch {
            Add-Failure 'forwarder-nxlog' ('could not restart the nxlog service: ' + $_.Exception.Message)
        }
    }
}
# ==== EVENT HORIZON FORWARDER: nxlog END ====
"""

_FLUENTBIT_BLOCK = r"""
# ==== EVENT HORIZON FORWARDER: fluentbit BEGIN ====
__HELPER_SHIMS__
__PROTECT_CONFIG__
# Fluent Bit: the winlog input reads the channels, a modify filter renames the
# Windows fields onto the Event Horizon schema, and the http output sends a
# JSON array to the ingest endpoint.
$FluentDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'fluent-bit'
$FluentExe = Join-Path $FluentDir 'bin\fluent-bit.exe'
$FluentConf = Join-Path $FluentDir 'conf\fluent-bit.conf'
# The token comes from the protected folder (installed before step 1); it
# never appears in this script's text.
$Token = ''
if ($TokenFile -and [System.IO.File]::Exists($TokenFile)) { $Token = [System.IO.File]::ReadAllText($TokenFile).Trim() }
if (-not (Test-Path -Path $FluentExe)) {
    Add-Failure 'forwarder-fluentbit' ('Fluent Bit is not installed at ' + $FluentExe + ' - download the Windows zip from https://github.com/fluent/fluent-bit/releases/latest, extract it to C:\Program Files\fluent-bit, then re-run this script')
} elseif ($TokenRequired -and -not $Token) {
    Add-Failure 'forwarder-fluentbit' ('no ingest token is installed at ' + $TokenFile + '; fluent-bit.conf was not changed')
} else {
    $fluentCfg = @"
[SERVICE]
    Flush 5
    Grace 30
    Log_File C:\Program Files\fluent-bit\fluent-bit.log

[INPUT]
    Name winlog
    Channels Security,System,Application,Microsoft-Windows-Sysmon/Operational,Microsoft-Windows-PowerShell/Operational
    Interval_Sec 5
    DB C:\Program Files\fluent-bit\winlog.db

[FILTER]
    Name modify
    Match *
    Rename Computer source_computer
    Rename Channel channel
    Rename EventID event_id
    Rename SourceName provider_name
    Rename TimeCreated timestamp

[OUTPUT]
    Name http
    Match *
    Host __HOST__
    Port __PORT__
    URI /api/v1/events/ingest
    Format json
    Json_Date_Key eh_ingest_time
__FLUENT_AUTH_LINE__
"@
    $fluentWritten = $false
    if (Protect-AgentConfig $FluentConf 'forwarder-fluentbit') {
        try {
            [System.IO.File]::WriteAllText($FluentConf, $fluentCfg + [Environment]::NewLine, [System.Text.Encoding]::ASCII)
            $fluentWritten = $true
        } catch {
            Add-Failure 'forwarder-fluentbit' ('could not write ' + $FluentConf + ': ' + $_.Exception.Message)
        }
    }
    # Fluent Bit is a long-running process that a scheduled task starts at
    # boot. The task has no execution time limit (the default stops it after
    # three days), runs on battery, and restarts fluent-bit after a failure.
    $fluentTaskXml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{{COMMAND}}</Command>
      <Arguments>-c "{{CONFIG}}"</Arguments>
    </Exec>
  </Actions>
</Task>
'@
    $fluentTaskXml = $fluentTaskXml.Replace('{{COMMAND}}', [System.Security.SecurityElement]::Escape($FluentExe))
    $fluentTaskXml = $fluentTaskXml.Replace('{{CONFIG}}', [System.Security.SecurityElement]::Escape($FluentConf))
    # Stop a running instance before registering again: otherwise a re-run
    # starts a second fluent-bit on the same winlog.db.
    $fluentStopped = $true
    if ($fluentWritten -and $null -ne (Get-ScheduledTask -TaskName 'fluent-bit' -ErrorAction SilentlyContinue)) {
        Stop-ScheduledTask -TaskName 'fluent-bit' -ErrorAction SilentlyContinue
        $fluentStopped = $false
        $fluentDeadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $fluentDeadline) {
            $fluentState = [string](Get-ScheduledTask -TaskName 'fluent-bit' -ErrorAction SilentlyContinue).State
            if ($fluentState -ne 'Running') { $fluentStopped = $true; break }
            Start-Sleep -Seconds 1
        }
    }
    if (-not $fluentWritten) {
        Write-Host '  Skipping the fluent-bit task: its configuration was not written' -ForegroundColor Yellow
    } elseif (-not $fluentStopped) {
        Add-Failure 'forwarder-fluentbit' 'the running fluent-bit task did not stop within 30 seconds, so it was not registered again; run Stop-ScheduledTask -TaskName fluent-bit and re-run this script'
    } else {
        try {
            Register-ScheduledTask -TaskName 'fluent-bit' -Xml $fluentTaskXml -Force -ErrorAction Stop | Out-Null
            if ($null -ne (Get-ScheduledTask -TaskName 'fluent-bit' -ErrorAction SilentlyContinue)) { Add-EhOursFact 'TASK' 'fluent-bit' 'forwarder-fluentbit' }
            Start-ScheduledTask -TaskName 'fluent-bit' -ErrorAction Stop
            Start-Sleep -Seconds 2
            if (Get-Process -Name 'fluent-bit' -ErrorAction SilentlyContinue) {
                Write-Host '  OK: fluent-bit is running' -ForegroundColor DarkGray
            } else {
                Add-Failure 'forwarder-fluentbit' 'fluent-bit did not stay running; check C:\Program Files\fluent-bit\fluent-bit.log'
            }
        } catch {
            Add-Failure 'forwarder-fluentbit' ('could not register or start the fluent-bit task: ' + $_.Exception.Message)
        }
    }
}
# ==== EVENT HORIZON FORWARDER: fluentbit END ====
"""

_WEF_BLOCK = r"""
# ==== EVENT HORIZON FORWARDER: wef BEGIN ====
__HELPER_SHIMS__
# Native Windows Event Forwarding (source-initiated subscription). Windows
# connects to the OpenWEC sidecar on the collector over HTTPS/5986; the sidecar
# relays events to the collector's normal ingest endpoint.
#
# OpenWEC authenticates clients with mutual TLS, so this machine needs its own
# client certificate signed by the collector client CA. Issue it in the collector UI:
# Windows Helper -> Windows agentless (native WEF) -> Download client certificate (.pfx), then save the
# PFX and its one-time password next to this script:
#   wef-client.pfx
#   wef-client.password
# The script also accepts -WefClientPfx <path>. The password is read only
# from wef-client.password next to the .pfx, never from a parameter: process
# creation events record command lines and module logging records cmdlet
# parameters. It becomes a SecureString through .NET calls alone.
#
# On a later run the .pfx is gone (it is deleted once imported): a
# certificate already installed for this machine that chains to the pinned
# client CA is used instead. Newer collectors use two CAs: the server CA
# (WefCaSha1/WefCaSha256) is trusted in LocalMachine\Root and serves
# /api/v1/config/ca-cert; a separate client CA (WefClientCaSha1) signs client
# certificates and is the IssuerCA that selects them. Legacy single-CA
# collectors have the same fingerprint for both.
# The server CA lets Windows trust the collector's certificate on port 5986.
# Both server fingerprints were embedded when this script was generated, so a
# CA served by anyone else on the way is refused (a CA rotation needs a new
# script). The PEM is staged inside the protected folder.
$WefCaSha1 = '__CA_SHA1__'
$WefCaSha256 = '__CA_SHA256__'
$WefClientCaSha1 = '__CLIENT_CA_SHA1__'
$WefCaOk = $false
if ($WefCaSha1 -notmatch '^[0-9A-F]{40}$' -or $WefCaSha256 -notmatch '^[0-9A-F]{64}$') {
    Add-Failure 'forwarder-wef' 'this script carries no collector CA fingerprint (the collector had no CA when it was generated); enable TLS on the collector and generate a new script'
} elseif ($WefClientCaSha1 -notmatch '^[0-9A-F]{40}$') {
    Add-Failure 'forwarder-wef' 'this script carries no client CA SHA-1, so the client certificate cannot be selected; enable TLS on the collector and generate a new script'
} elseif (Test-Path -LiteralPath ('Cert:\LocalMachine\Root\' + $WefCaSha1)) {
    Write-Host ('  OK: collector CA ' + $WefCaSha1 + ' is already trusted in LocalMachine\Root') -ForegroundColor DarkGray
    $WefCaOk = $true
} else {
    $WefCaUrl = '__COLLECTOR_BASE__' + '/api/v1/config/ca-cert'
    $WefCaStage = ''
    try {
        $WefCaStage = New-EhStagingDir
        $WefCaPath = Join-Path $WefCaStage 'eventhorizon-ca.pem'
        Invoke-WebRequest -Uri $WefCaUrl -OutFile $WefCaPath -UseBasicParsing -ErrorAction Stop
        $WefCaProblem = Test-CollectorCa $WefCaPath $WefCaSha1 $WefCaSha256
        if ($WefCaProblem) {
            Add-Failure 'forwarder-wef' ('refusing to trust the CA downloaded from ' + $WefCaUrl + ': ' + $WefCaProblem)
        } else {
            & (Join-Path $SystemDir 'certutil.exe') -addstore -f Root $WefCaPath | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Add-Failure 'forwarder-wef' ('certutil could not add the collector CA to LocalMachine\Root (exit ' + $LASTEXITCODE + ')')
            } else {
                Write-Host ('  OK: collector CA ' + $WefCaSha1 + ' trusted in LocalMachine\Root') -ForegroundColor DarkGray
                $WefCaOk = $true
                # This run added the CA: recorded once the store lists it.
                if (Test-Path -LiteralPath ('Cert:\LocalMachine\Root\' + $WefCaSha1)) {
                    Add-EhOursFact 'CA_ADDED' $WefCaSha1 'forwarder-wef'
                } else {
                    Write-Host ('  WARNING: certutil reported success, but LocalMachine\Root does not list ' + $WefCaSha1 + '; it was not recorded in ours.txt') -ForegroundColor Yellow
                }
            }
        }
    } catch {
        # Without the CA, WEF cannot trust port 5986: a hard failure.
        Add-Failure 'forwarder-wef' ('could not download the collector CA from ' + $WefCaUrl + ': ' + $_.Exception.Message)
    } finally {
        Remove-EhStagingDir $WefCaStage
    }
}

$WefScriptDir = $PSScriptRoot
if (-not $WefScriptDir) { $WefScriptDir = (Get-Location).Path }
$PfxPath = $WefClientPfx
if ($PfxPath) {
    if (-not [System.IO.Path]::IsPathRooted($PfxPath)) {
        $PfxPath = Join-Path $WefScriptDir $PfxPath
    }
} else {
    $PfxPath = Join-Path $WefScriptDir 'wef-client.pfx'
}
$PfxPasswordFile = Join-Path (Split-Path -Parent $PfxPath) 'wef-client.password'
$WefClientCert = $null
$WefImported = $false
$WefCertVerified = $false
if (Test-Path -Path $PfxPath) {
    if (-not (Test-Path -Path $PfxPasswordFile)) {
        Add-Failure 'forwarder-wef' ('No WEF client certificate password found. Save the one-time password next to the .pfx as wef-client.password. Missing: ' + $PfxPasswordFile)
    } else {
        try {
            $pw = New-Object System.Security.SecureString
            foreach ($ch in [System.IO.File]::ReadAllText($PfxPasswordFile).Trim().ToCharArray()) { $pw.AppendChar($ch) }
            $pw.MakeReadOnly()
            $cert = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation Cert:\LocalMachine\My -Password $pw -ErrorAction Stop
            $WefClientCert = $cert
            $WefImported = $true
            Write-Host ('  OK: imported WEF client certificate ' + $WefClientCert.Thumbprint) -ForegroundColor DarkGray
        } catch {
            Add-Failure 'forwarder-wef' ('could not import the WEF client certificate from ' + $PfxPath + ': ' + $_.Exception.Message)
        }
    }
} else {
    $now = Get-Date
    $WefExisting = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.HasPrivateKey -and $_.NotAfter -gt $now.AddDays(14) -and
        ($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq '1.3.6.1.5.5.7.3.2' })
    } | Where-Object {
        $c = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $c.ChainPolicy.RevocationMode = 'NoCheck'
        [void]$c.Build($_)
        $c.ChainElements[$c.ChainElements.Count - 1].Certificate.Thumbprint -eq $WefClientCaSha1
    } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($null -ne $WefExisting) {
        $WefClientCert = $WefExisting
        Write-Host ('  OK: using the installed WEF client certificate ' + $WefExisting.Thumbprint + ', valid until ' + $WefExisting.NotAfter.ToString('yyyy-MM-dd')) -ForegroundColor DarkGray
    } else {
        Add-Failure 'forwarder-wef' ('No WEF client certificate found: no .pfx at ' + $PfxPath + ' and no installed certificate for this machine that chains to the collector CA. On the Event Horizon server open Windows Helper -> Windows agentless (native WEF), enter this machine''s FQDN, download the .pfx and its password, save them next to this script as wef-client.pfx / wef-client.password, then re-run.')
    }
}
if ($null -ne $WefClientCert) {
    # Re-read the store: Import-PfxCertificate can return an object even when
    # the private key did not persist, and WEF authentication needs the key.
    $WefInstalled = Get-ChildItem -Path Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $WefClientCert.Thumbprint } |
        Select-Object -First 1
    if ($null -eq $WefInstalled) {
        Add-Failure 'forwarder-wef' ('WEF client certificate ' + $WefClientCert.Thumbprint + ' is not present in LocalMachine\My')
    } elseif (-not $WefInstalled.HasPrivateKey) {
        Add-Failure 'forwarder-wef' ('WEF client certificate ' + $WefClientCert.Thumbprint + ' has no private key')
    } else {
        Write-Host ('  OK: WEF client certificate ' + $WefInstalled.Thumbprint + ' has a private key in LocalMachine\My') -ForegroundColor DarkGray
        $WefCertVerified = $true
        # Only a certificate this run imported is this script's, never one it found.
        if ($WefImported) { Add-EhOursFact 'CLIENT_CERT' $WefInstalled.Thumbprint 'forwarder-wef' }
        # The only renewal signal an operator gets.
        if ($WefInstalled.NotAfter -lt (Get-Date).AddDays(30)) {
            Write-Host ('  WARNING: the WEF client certificate ' + $WefInstalled.Thumbprint + ' expires on ' + $WefInstalled.NotAfter.ToString('yyyy-MM-dd') + '; issue a new one in Windows Helper -> Windows agentless (native WEF) and run this script with it') -ForegroundColor Yellow
        }
    }
    # The .pfx and its password are an exportable copy of this machine's WEF
    # identity. Delete them once this run imported and verified them; a copy
    # can remain wherever they were downloaded (there is no secure erase).
    if ($WefImported -and $WefCertVerified) {
        foreach ($WefSecretFile in @($PfxPath, $PfxPasswordFile)) {
            try {
                [System.IO.File]::Delete($WefSecretFile)
                Write-Host ('  OK: deleted ' + $WefSecretFile + '; copies may remain where it was downloaded, for example the browser download folder') -ForegroundColor DarkGray
            } catch {
                Add-Failure 'forwarder-wef' ('the certificate was imported, but ' + $WefSecretFile + ' could not be deleted; delete it by hand: ' + $_.Exception.Message)
            }
        }
    }
    # The Windows Event Collector service runs as NETWORK SERVICE and opens the
    # private key itself. Import-PfxCertificate grants only SYSTEM and
    # Administrators, so grant NETWORK SERVICE read on the key file. A machine
    # key can live in either store: CAPI keys are in RSA\MachineKeys and CNG
    # keys are in Crypto\Keys. Probe both with the certificate's key name; a
    # previous version guessed one store and silently missed the grant.
    $WefKeyNames = New-Object System.Collections.Generic.List[string]
    $WefKeyCert = $WefInstalled
    if ($null -eq $WefKeyCert) { $WefKeyCert = $WefClientCert }
    try {
        $WefRsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($WefKeyCert)
        if ($null -ne $WefRsa) {
            if ($WefRsa -is [System.Security.Cryptography.RSACng]) {
                $WefKeyNames.Add([string]$WefRsa.Key.UniqueName) | Out-Null
            }
            try {
                $WefCapiName = [string]$WefRsa.CspKeyContainerInfo.UniqueKeyContainerName
                if ($WefCapiName) { $WefKeyNames.Add($WefCapiName) | Out-Null }
            } catch {
                # CNG keys have no CAPI container name; the CNG name above is authoritative.
            }
        }
    } catch {
        # Reported below: without a key name there is no path to grant.
    }
    $WefKeyNames = @($WefKeyNames | Where-Object { $_ } | Select-Object -Unique)
    $WefKeyPaths = @()
    foreach ($WefKeyName in $WefKeyNames) {
        $WefKeyPaths += (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('Microsoft\Crypto\RSA\MachineKeys\' + $WefKeyName))
        $WefKeyPaths += (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('Microsoft\Crypto\Keys\' + $WefKeyName))
    }
    $WefKeyPath = $null
    foreach ($WefCandidate in $WefKeyPaths) {
        if (Test-Path -LiteralPath $WefCandidate) { $WefKeyPath = $WefCandidate; break }
    }
    if (-not $WefKeyPath) {
        # A CNG unique name can be stored under a CAPI-style filename prefix.
        # Search both stores for a file containing the reported key name before
        # declaring the key unreachable.
        foreach ($WefKeyDir in @('Microsoft\Crypto\RSA\MachineKeys', 'Microsoft\Crypto\Keys')) {
            $WefKeyBase = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $WefKeyDir
            foreach ($WefKeyName in $WefKeyNames) {
                $WefHit = Get-ChildItem -LiteralPath $WefKeyBase -Filter ('*' + $WefKeyName + '*') -File -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($null -ne $WefHit) { $WefKeyPath = $WefHit.FullName; break }
            }
            if ($WefKeyPath) { break }
        }
    }
    if (-not $WefKeyPath) {
        if ($WefKeyPaths.Count -gt 0) {
            $WefTried = $WefKeyPaths -join '; '
        } else {
            $WefTried = 'no private key container name was reported by the certificate'
        }
        Add-Failure 'forwarder-wef' ('could not locate the private key file for the imported WEF certificate; NETWORK SERVICE cannot be granted read access. Tried: ' + $WefTried)
    } else {
        # The key file of a certificate this run imported and verified is this
        # script's too. Recorded now: the .pfx is gone after this run.
        if ($WefImported -and $WefCertVerified) { Add-EhOursFact 'CLIENT_KEY' $WefKeyPath 'forwarder-wef' }
        # By SID: account names are localized (S-1-5-20 is NETWORK SERVICE).
        $WefAclResult = & (Join-Path $SystemDir 'icacls.exe') $WefKeyPath /grant '*S-1-5-20:R' 2>&1
        $WefAclExit = $LASTEXITCODE
        if ($WefAclExit -ne 0) {
            Add-Failure 'forwarder-wef' ('icacls could not grant NETWORK SERVICE (S-1-5-20) read access to ' + $WefKeyPath + ' (exit ' + $WefAclExit + '): ' + (($WefAclResult | Out-String).Trim()))
        } else {
            # Exit code 0 is not proof: read the ACL back by SID and assert the entry.
            $WefNsCanRead = $false
            try {
                $WefKeyAcl = [System.IO.File]::GetAccessControl($WefKeyPath)
                foreach ($r in $WefKeyAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                    if ($r.IdentityReference.Value -eq 'S-1-5-20' -and [string]$r.AccessControlType -eq 'Allow' -and ($r.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadData)) { $WefNsCanRead = $true }
                }
            } catch {
                Add-Failure 'forwarder-wef' ('could not read the ACL of ' + $WefKeyPath + ': ' + $_.Exception.Message)
            }
            if ($WefNsCanRead) {
                Write-Host ('  OK: NETWORK SERVICE (S-1-5-20) can read the certificate private key: ' + $WefKeyPath) -ForegroundColor DarkGray
            } else {
                Add-Failure 'forwarder-wef' ('NETWORK SERVICE (S-1-5-20) read access is missing after icacls on ' + $WefKeyPath + '; Wecsvc cannot use the certificate')
            }
        }
    }
    # Nothing selects the certificate explicitly: WEF uses the machine certificate
    # (LocalMachine My store, with a private key) issued by the CA that the
    # SubscriptionManager entry names in IssuerCA. WinRM has no client setting
    # for it; `winrm set winrm/config/client` rejects CertificateThumbprint.
}

try {
    Set-Service -Name 'WinRM' -StartupType Automatic -ErrorAction Stop
    Start-Service -Name 'WinRM' -ErrorAction Stop
} catch {
    Add-Failure 'forwarder-wef' ('could not enable the WinRM service: ' + $_.Exception.Message)
}

# WEF reads event logs as NETWORK SERVICE; Security requires membership here.
# Without it a subscription can enumerate and deliver System/Application while
# Security stays pinned at bookmark RecordId 1.  Join the native command output
# into one string first: -notmatch against a string array returns the
# non-matching members, so an unjoined check is always true.
# net.exe takes names, which are localized: translate them from the SIDs
# (S-1-5-32-573 Event Log Readers, S-1-5-20 NETWORK SERVICE), so English
# hosts run the same commands as before and other languages work too.
$group = 'Event Log Readers'
$networkService = 'NETWORK SERVICE'
try {
    $group = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-573').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    $networkService = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-20').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
} catch {
    Write-Host ('  WARNING: could not translate the group or account SID, using the English names: ' + $_.Exception.Message) -ForegroundColor Yellow
}
$WefElrAdded = $false
$members = (& (Join-Path $SystemDir 'net.exe') localgroup $group 2>$null) -join "`n"
if ($members -notmatch [regex]::Escape($networkService)) {
    & (Join-Path $SystemDir 'net.exe') localgroup $group $networkService /add
    $WefElrAdded = (Test-NativeResult 'forwarder-wef' ('add NETWORK SERVICE (' + $networkService + ') to Event Log Readers (' + $group + ')') $LASTEXITCODE)
} else {
    Write-Host ('  OK: ' + $networkService + ' already in ' + $group) -ForegroundColor DarkGray
}
# read back
$members = (& (Join-Path $SystemDir 'net.exe') localgroup $group 2>$null) -join "`n"
if ($members -notmatch [regex]::Escape($networkService)) {
    Add-Failure 'forwarder-wef' ('NETWORK SERVICE (' + $networkService + ') missing from Event Log Readers (' + $group + ')')
} elseif ($WefElrAdded) {
    # This run added it, and the group lists it now.
    Add-EhOursFact 'ELR_MEMBER_ADDED' '1' 'forwarder-wef'
}

& (Join-Path $SystemDir 'wecutil.exe') qc /q
Test-NativeResult 'forwarder-wef' 'wecutil qc /q' $LASTEXITCODE | Out-Null

# Microsoft requires IssuerCA=<CA SHA-1> so the WEF client selects the
# certificate issued by this collector: the pinned client CA SHA-1,
# uppercase hex without colons, as Windows compares it.
$WefHost = '__WEF_HOST__'
$WefIssuerCa = $WefClientCaSha1

# Build the one canonical policy value. The "Server=" prefix is mandatory:
# without it Windows logs Event 107 and never registers a subscription. There
# is no code path that writes a bare URL.
$wefUrl = ''
$wefRegPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
$wefPattern = '^Server=https?://[^,]+,\s*Refresh=\d+(,\s*IssuerCA=[0-9A-Fa-f]{40})?$'
$wefValueOk = $false
if (-not $WefIssuerCa -or $WefIssuerCa -notmatch '^[0-9A-F]{40}$') {
    Add-Failure 'forwarder-wef' 'This script carries no collector CA SHA-1, so the client certificate cannot be selected; enable TLS on the collector and generate a new script.'
} else {
    $wefUrl = 'Server=https://' + $WefHost + ':5986/wsman/SubscriptionManager/WEC,Refresh=60' + ',IssuerCA=' + $WefIssuerCa
    if ($wefUrl -notmatch $wefPattern) {
        Add-Failure 'forwarder-wef' ('SubscriptionManager value failed validation (must match ' + $wefPattern + '): ' + $wefUrl)
    } elseif (([regex]::Matches($wefUrl, 'Server=')).Count -ne 1) {
        Add-Failure 'forwarder-wef' ('SubscriptionManager value must contain Server= exactly once: ' + $wefUrl)
    } else {
        $wefValueOk = $true
    }
}
# Write to our own entry: the value whose Server= host is this collector.
# An entry for another collector is never overwritten; when none is ours,
# the next free number is used.
$wefName = ''
$wefTaken = @()
$wefKey = Get-Item -Path $wefRegPath -ErrorAction SilentlyContinue
if ($null -ne $wefKey) {
    foreach ($valueName in $wefKey.GetValueNames()) {
        if ($valueName -match '^\d+$') { $wefTaken += [int]$valueName }
        if (-not $wefName) {
            $valueText = [string]$wefKey.GetValue($valueName)
            if ($valueText -match '^\s*Server=https?://([^:/,]+)') {
                if ($Matches[1] -eq $WefHost) { $wefName = $valueName }
            }
        }
    }
}
if (-not $wefName) {
    $wefIndex = 1
    while ($wefTaken -contains $wefIndex) { $wefIndex++ }
    $wefName = [string]$wefIndex
}
if ($wefValueOk) {
    Set-RegValue -Path $wefRegPath -Name $wefName -Value $wefUrl -Type String -Step 'forwarder-wef'
}
# Read the policy value back explicitly. A silently missing or malformed
# SubscriptionManager value is the most common reason WEF never contacts the
# collector, so this assertion must be part of the block whether it runs
# standalone or embedded. Do not read back a value we refused to write.
if ($wefValueOk) {
    $wefRead = $null
    $wefReadOk = $true
    try {
        $wefRead = (Get-ItemProperty -Path $wefRegPath -Name $wefName -ErrorAction Stop).$wefName
    } catch {
        $wefReadOk = $false
        Add-Failure 'forwarder-wef' ('SubscriptionManager read-back failed: ' + $wefRegPath + ' :: ' + $wefName + ' :: ' + $_.Exception.Message)
    }
    if ($wefReadOk) {
        $wefReadText = [string]$wefRead
        if ($null -eq $wefRead) {
            Add-Failure 'forwarder-wef' ('SubscriptionManager read-back missing: ' + $wefRegPath + ' :: ' + $wefName)
        } elseif (-not $wefReadText.StartsWith('Server=', [System.StringComparison]::Ordinal)) {
            Add-Failure 'forwarder-wef' ('SubscriptionManager read-back has no Server= prefix: ' + $wefReadText)
        } elseif ($wefReadText -notmatch [regex]::Escape($WefHost)) {
            Add-Failure 'forwarder-wef' ('SubscriptionManager read-back does not contain the expected host ' + $WefHost + ': ' + $wefReadText)
        } elseif ($wefReadText -cnotmatch 'IssuerCA=[0-9A-F]{40}') {
            Add-Failure 'forwarder-wef' ('SubscriptionManager read-back has no uppercase 40-hex IssuerCA: ' + $wefReadText)
        } elseif ($wefReadText -cne $wefUrl) {
            Add-Failure 'forwarder-wef' ('SubscriptionManager read-back mismatch: expected ' + $wefUrl + ' got ' + $wefReadText)
        } else {
            Write-Host ('  OK: SubscriptionManager ' + $wefName + ' = ' + $wefReadText) -ForegroundColor DarkGray
            Add-EhOursFact 'SUBMGR' ($wefName + '|' + $wefReadText) 'forwarder-wef'
        }
    }
}

# Reload the client configuration and policy in the processes that use them.
# Restarting WinRM ends any PowerShell remoting session, including one this
# script runs in. Then the restart is left to the operator, and since the new
# policy is not active until it happens, that is a failed step.
if ($null -ne $PSSenderInfo) {
    Add-Failure 'forwarder-wef' 'this script runs in a PowerShell remoting session, so WinRM was not restarted (that would end the session) and the new SubscriptionManager value is not active yet; run on this host: Restart-Service WinRM -Force'
} else {
    try {
        Restart-Service -Name 'WinRM' -Force -ErrorAction Stop
    } catch {
        Add-Failure 'forwarder-wef' ('could not restart WinRM: ' + $_.Exception.Message)
    }
}
try {
    Stop-Service -Name 'Wecsvc' -Force -ErrorAction SilentlyContinue
} catch {
    # The explicit Wecsvc check below reports the real state.
}
try {
    Start-Service -Name 'Wecsvc' -ErrorAction Stop
} catch {
    Add-Failure 'forwarder-wef' ('could not start the Windows Event Collector service (Wecsvc): ' + $_.Exception.Message)
}
$WefSvc = Get-Service -Name 'Wecsvc' -ErrorAction SilentlyContinue
if ($null -eq $WefSvc) {
    Add-Failure 'forwarder-wef' 'the Windows Event Collector service (Wecsvc) is not installed'
} elseif ($WefSvc.Status -ne 'Running') {
    Add-Failure 'forwarder-wef' ('the Windows Event Collector service (Wecsvc) is ' + $WefSvc.Status)
} else {
    Write-Host '  OK: Wecsvc is running' -ForegroundColor DarkGray
}
# ==== EVENT HORIZON FORWARDER: wef END ====
"""

_WINLOGBEAT_BLOCK = r"""
# ==== EVENT HORIZON FORWARDER: winlogbeat BEGIN ====
__HELPER_SHIMS__
__PROTECT_CONFIG__
# Winlogbeat speaks the Elasticsearch _bulk protocol. Event Horizon exposes an
# ES-compatible POST /api/v1/events/_bulk; the path below makes Winlogbeat use
# it, and allow_older_versions lets a current 8.x beat talk to the 7.17-
# compatible probe this collector presents.
$BeatDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Winlogbeat'
$BeatExe = Join-Path $BeatDir 'winlogbeat.exe'
$BeatInstaller = Join-Path $BeatDir 'install-service-winlogbeat.ps1'
# The token comes from the protected folder (installed before step 1); it
# never appears in this script's text.
$Token = ''
if ($TokenFile -and [System.IO.File]::Exists($TokenFile)) { $Token = [System.IO.File]::ReadAllText($TokenFile).Trim() }
if (-not (Test-Path -Path $BeatExe)) {
    Add-Failure 'forwarder-winlogbeat' ('Winlogbeat is not installed at ' + $BeatExe + ' - download it from https://www.elastic.co/downloads/beats/winlogbeat, extract it to C:\Program Files\Winlogbeat, then re-run this script')
} elseif ($TokenRequired -and -not $Token) {
    Add-Failure 'forwarder-winlogbeat' ('no ingest token is installed at ' + $TokenFile + '; winlogbeat.yml was not changed')
} else {
    $beatCfg = @"
winlogbeat.event_logs:
  - name: Security
  - name: System
  - name: Application
  - name: Microsoft-Windows-Sysmon/Operational
  - name: Microsoft-Windows-PowerShell/Operational
  - name: Microsoft-Windows-TaskScheduler/Operational
  - name: Microsoft-Windows-Windows Defender/Operational

output.elasticsearch:
  hosts: ["__COLLECTOR_BASE__"]
  path: "/api/v1/events"
  index: "winlogbeat"
  allow_older_versions: true
__WINLOGBEAT_AUTH_LINES__

setup.template.enabled: false
setup.ilm.enabled: false
"@
    $BeatConf = Join-Path $BeatDir 'winlogbeat.yml'
    $beatWritten = $false
    if (Protect-AgentConfig $BeatConf 'forwarder-winlogbeat') {
        try {
            [System.IO.File]::WriteAllText($BeatConf, $beatCfg + [Environment]::NewLine, [System.Text.Encoding]::ASCII)
            $beatWritten = $true
        } catch {
            Add-Failure 'forwarder-winlogbeat' ('could not write ' + $BeatConf + ': ' + $_.Exception.Message)
        }
    }
    if (-not $beatWritten) {
        # Protect-AgentConfig or the write reported why; the service is left as it was.
    } elseif (-not (Test-Path -Path $BeatInstaller)) {
        Add-Failure 'forwarder-winlogbeat' ('install-service-winlogbeat.ps1 is missing from ' + $BeatDir)
    } else {
        $beatServiceBefore = Get-Service -Name 'winlogbeat' -ErrorAction SilentlyContinue
        & (Join-Path $SystemDir 'WindowsPowerShell\v1.0\powershell.exe') -NoProfile -ExecutionPolicy Bypass -File $BeatInstaller
        if (Test-NativeResult 'forwarder-winlogbeat' 'install-service-winlogbeat.ps1' $LASTEXITCODE) {
            # Created by this run: absent before the installer, present after it.
            if ($null -eq $beatServiceBefore -and $null -ne (Get-Service -Name 'winlogbeat' -ErrorAction SilentlyContinue)) {
                Add-EhOursFact 'WINLOGBEAT_SERVICE_CREATED' '1' 'forwarder-winlogbeat'
            }
        }
        try {
            Start-Service -Name 'winlogbeat' -ErrorAction Stop
            Start-Sleep -Seconds 2
            $beatSvc = Get-Service -Name 'winlogbeat' -ErrorAction Stop
            Write-Host ('  OK: winlogbeat service is ' + $beatSvc.Status) -ForegroundColor DarkGray
        } catch {
            Add-Failure 'forwarder-winlogbeat' ('could not start the winlogbeat service: ' + $_.Exception.Message)
        }
    }
}
# ==== EVENT HORIZON FORWARDER: winlogbeat END ====
"""


# The agents get no TLS trust settings yet, so they cannot verify an https
# collector. Until they do, their block only reports that.
AGENT_FORWARDERS = ("winlogbeat", "nxlog", "fluentbit")
_AGENT_HTTPS_BLOCK = r"""
# ==== EVENT HORIZON FORWARDER: __FORWARDER__ BEGIN ====
__HELPER_SHIMS__
# This collector is reached over https, and this script cannot give
# __NAME__ the collector CA yet, so it does not configure it.
Add-Failure 'forwarder-__FORWARDER__' '__NAME__ cannot be configured for an https collector yet: this script gives the agent no collector CA. Use the PowerShell or native WEF forwarder.'
# ==== EVENT HORIZON FORWARDER: __FORWARDER__ END ====
"""


def _forwarder_block(forwarder: str) -> str:
    return {
        "powershell": _PS_FORWARD_BLOCK,
        "nxlog": _NXLOG_BLOCK,
        "fluentbit": _FLUENTBIT_BLOCK,
        "wef": _WEF_BLOCK,
        "winlogbeat": _WINLOGBEAT_BLOCK,
    }[forwarder]


def build_forwarding_section(
    forwarder: str,
    collector_base: str,
    host: str,
    port: str,
    token_required: bool = False,
    ca_sha1: str = "",
    wef_host: str = "",
    ca_sha256: str = "",
    client_ca_sha1: str = "",
) -> str:
    """Render the forwarding block for one forwarder.

    The ingest token is never embedded. ``token_required`` says whether the
    collector requires one: the agent configs then carry an Authorization
    header built at run time from the token installed in the protected
    folder, and the PowerShell forwarder refuses to run without one.
    ``ca_sha1`` and ``ca_sha256`` pin the server CA the WEF block downloads
    and trusts in LocalMachine\\Root. ``client_ca_sha1`` pins the client CA
    whose SHA-1 selects the client certificate as ``IssuerCA`` and is the
    chain root of an installed client certificate; when empty it falls back
    to ``ca_sha1`` (legacy single-CA mode).

    ``wef_host`` is the host forwarders use for native WEF on port 5986; empty
    means ``host``.

    Raises ValueError unless host, port and WEF host pass app.helper_inputs:
    this is the choke point every forwarding section goes through.
    """
    forwarder = _require_forwarder(forwarder)
    endpoint = _endpoint_from_base(collector_base, host, port)
    wef = normalize_host(wef_host) if wef_host else endpoint.host
    token_required = bool(token_required) and forwarder != "wef"
    if forwarder in AGENT_FORWARDERS and endpoint.scheme == "https":
        block = _AGENT_HTTPS_BLOCK
    else:
        block = _forwarder_block(forwarder)
    block = (
        f"Write-Step 'Configuring {FORWARDER_NAMES[forwarder]} forwarding'\n" + block
    )

    no_token = "# The collector accepts events without an ingest token."
    nxlog_auth = "    AddHeader Authorization: Bearer $Token" if token_required else no_token
    fluent_auth = "    Header Authorization Bearer $Token" if token_required else no_token
    winlogbeat_auth = (
        '  headers:\n    Authorization: "Bearer $Token"' if token_required else no_token
    )

    replacements = {
        "__INGEST_URL__": f"{endpoint.base_url}/api/v1/events/ingest",
        "__COLLECTOR_BASE__": endpoint.base_url,
        "__HOST__": endpoint.host,
        "__WEF_HOST__": wef,
        "__PORT__": endpoint.port,
        "__TOKEN_REQUIRED__": "$true" if token_required else "$false",
        "__SEND_FUNCTIONS__": _SEND_FUNCTIONS,
        "__NXLOG_AUTH_LINE__": nxlog_auth,
        "__FLUENT_AUTH_LINE__": fluent_auth,
        "__WINLOGBEAT_AUTH_LINES__": winlogbeat_auth,
        "__HELPER_SHIMS__": _helper_shims(forwarder, block),
        "__PROTECT_CONFIG__": _PROTECT_CONFIG_FUNCTION,
        "__FORWARDER__": forwarder,
        "__NAME__": FORWARDER_NAMES[forwarder],
        "__CA_SHA1__": _normalize_ca_sha1(ca_sha1),
        "__CA_SHA256__": _normalize_ca_sha256(ca_sha256),
        "__CLIENT_CA_SHA1__": _normalize_ca_sha1(client_ca_sha1 or ca_sha1),
    }
    return substitute_once(block, replacements).strip() + "\n"


def _ui_snippet(block: str) -> str:
    """Drop the setup-time step header and harness markers for the UI panel."""
    lines = [
        line
        for line in block.splitlines()
        if not line.startswith("# ==== EVENT HORIZON FORWARDER:")
        and not line.startswith("Write-Step ")
    ]
    return "\n".join(lines).strip()


_UNTESTED = (
    "This configuration has not been tested on a Windows host yet: confirm that events arrive "
    "in Event Horizon after setup."
)


def get_forwarder_step(
    forwarder: str,
    collector_base: str,
    host: str,
    port: str,
    token_required: bool = False,
    tls_mode: str = "auto",
    ca_sha1: str = "",
    wef_host: str = "",
    ca_sha256: str = "",
    client_ca_sha1: str = "",
) -> dict:
    """Return the UI step (title/explanation/command/verify/note) for a forwarder."""
    forwarder = _require_forwarder(forwarder)
    name = FORWARDER_NAMES[forwarder]
    block = build_forwarding_section(
        forwarder, collector_base, host, port, token_required, ca_sha1=ca_sha1,
        wef_host=wef_host, ca_sha256=ca_sha256, client_ca_sha1=client_ca_sha1,
    )

    explanation = {
        "powershell": (
            "Forward events with the built-in PowerShell shipper: no agent to install and no "
            "dependencies beyond PowerShell 5.1. The generated script writes a small forwarder, "
            "registers the EventHorizon-PowerShellForward scheduled task to run it every five "
            "minutes as SYSTEM (15-minute time limit, overlapping runs skipped, allowed on "
            "battery), then starts the task once and checks its result as a smoke test."
        ),
        "nxlog": (
            "nxlog Community Edition reads the Security, System, Application, Sysmon and "
            "PowerShell channels with im_msvistalog and posts JSON to the collector with "
            "om_http. The generated config renames nxlog's native fields onto the Event Horizon "
            "schema and sends the ingest token in an Authorization header."
        ),
        "fluentbit": (
            "Fluent Bit's winlog input reads the selected channels, a modify filter renames the "
            "Windows fields onto the Event Horizon schema, and the http output posts a JSON "
            "array to /api/v1/events/ingest. A scheduled task runs it at startup as SYSTEM."
        ),
        "wef": (
            "Windows agentless (native WEF) is the default: Windows' built-in Event "
            "Forwarding sends the events, so no agent is installed on the endpoint. "
            "The script only configures Sysmon, audit policy, logging and the "
            "subscription. It uses the OpenWEC sidecar: each machine gets its own client "
            "certificate signed by the collector CA, trusts that CA, enables WinRM, and points "
            "its SubscriptionManager policy at the sidecar's HTTPS endpoint with IssuerCA set. "
            "The sidecar relays received events to the normal ingest endpoint."
        ),
        "winlogbeat": (
            "Winlogbeat ships Windows channels over the Elasticsearch bulk protocol. Event "
            "Horizon exposes POST /api/v1/events/_bulk with the same ingest-token rule as the "
            "normal ingest endpoint, and the generated winlogbeat.yml points the ES output at it."
        ),
    }[forwarder]

    verify = {
        "powershell": (
            "schtasks.exe /query /tn 'EventHorizon-PowerShellForward' /fo LIST /v\n"
            "# Expected: Status Ready, Run As User SYSTEM, Repeat: Every 5 minutes\n"
            "Start-ScheduledTask -TaskName 'EventHorizon-PowerShellForward'; Start-Sleep -Seconds 30\n"
            "(Get-ScheduledTaskInfo -TaskName 'EventHorizon-PowerShellForward').LastTaskResult\n"
            "# Expected: 0, then new rows in the Event Horizon UI"
        ),
        "nxlog": (
            "Get-Service nxlog\n"
            "# Expected: Running\n"
            "Get-Content 'C:\\Program Files\\nxlog\\data\\nxlog.log' -Tail 20\n"
            "# Expected: no connection/HTTP errors; rows appear in the Event Horizon UI"
        ),
        "fluentbit": (
            "Get-ScheduledTask -TaskName 'fluent-bit'\n"
            "# Expected: Ready/Running\n"
            "Get-Process fluent-bit -ErrorAction SilentlyContinue\n"
            "# Expected: a running fluent-bit process"
        ),
        "wef": (
            "Get-Service WinRM, Wecsvc\n"
            "# Expected: both Running\n"
            "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\EventForwarding\\SubscriptionManager'\n"
            "# Expected: the value whose Server= names this collector contains Refresh=60 and IssuerCA=<CA SHA-1>\n"
            "Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.HasPrivateKey -and $_.EnhancedKeyUsageList.Value -contains '1.3.6.1.5.5.7.3.2' }\n"
            "# Expected: the machine's WEF client certificate with a private key\n"
            "Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { $_.Subject -like '*Event Horizon*' }\n"
            "# Expected: the collector CA is present in LocalMachine\\Root"
        ),
        "winlogbeat": (
            "Get-Service winlogbeat\n"
            "# Expected: Running\n"
            "Get-Content \"$env:ProgramFiles\\Winlogbeat\\logs\\winlogbeat\" -Tail 20\n"
            "# Expected: no bulk/HTTP errors; rows appear in the Event Horizon UI"
        ),
    }[forwarder]

    notes = {
        "powershell": (
            "No extra software. The scheduled task runs every five minutes as SYSTEM and reads "
            "at most the newest 500 events per channel since that channel's cursor, so a channel that logs "
            "more than that between runs loses the older events: this forwarder is not lossless. "
            "Use native WEF for evidence-grade collection. A batch sent again after a failure "
            "may be stored twice."
        ),
        "nxlog": (
            "om_http sends one event per request in its default BatchMode. AddHeader requires a "
            "current nxlog CE build (4.x/5.x); if an older build rejects AddHeader, update nxlog "
            "or front the collector with a proxy that injects the Authorization header. " + _UNTESTED
        ),
        "fluentbit": (
            "The winlog input reads the Security channel, so the Fluent Bit task must run as "
            "SYSTEM (the generated task does). " + _UNTESTED
        ),
        "wef": (
            "Requires the OpenWEC sidecar container on the collector (published on port 5986) "
            "and a client certificate issued for this machine. Download the .pfx and its "
            "one-time password from Windows Helper -> Windows agentless (native WEF) and save "
            "them next to the setup script as wef-client.pfx / wef-client.password before running "
            "it. The sidecar relays to the normal ingest endpoint."
        ),
        "winlogbeat": (
            "Winlogbeat has no generic HTTP output; it speaks the Elasticsearch _bulk protocol. "
            "The path setting sends bulk requests to /api/v1/events/_bulk. " + _UNTESTED
        ),
    }

    warning = ""
    available = True
    if forwarder in AGENT_FORWARDERS and _endpoint_from_base(collector_base, host, port).scheme == "https":
        available = False
        warning = (
            f"{name} cannot be configured for an https collector yet: the generated configuration "
            "gives the agent no collector CA, so it could not verify the collector. Use the "
            "PowerShell or native WEF forwarder."
        )
    if forwarder == "wef" and str(tls_mode or "").strip().lower() == "off":
        available = False
        warning = (
            "Windows agentless (native WEF) needs the OpenWEC sidecar's HTTPS listener and a collector CA, but this "
            "collector runs with WELC_TLS_MODE=off. Enable TLS (or use PowerShell, Winlogbeat, "
            "nxlog, or Fluent Bit) before following these steps."
        )

    return {
        "key": "forwarder",
        "title": f"Forward events with {name}",
        "explanation": explanation,
        "command": _ui_snippet(block),
        "verify": verify,
        "note": notes[forwarder],
        "warning": warning,
        "available": available,
    }


def get_verify_step(forwarder: str) -> dict:
    """Return the final verification step, which is forwarder-aware."""
    forwarder = _require_forwarder(forwarder)
    service_line = {
        "powershell": "schtasks.exe /query /tn 'EventHorizon-PowerShellForward' /fo LIST",
        "nxlog": "Get-Service nxlog",
        "fluentbit": "Get-ScheduledTask -TaskName 'fluent-bit'",
        "wef": "Get-Service WinRM",
        "winlogbeat": "Get-Service winlogbeat",
    }[forwarder]
    command = (
        "# Local verification\n"
        "sc.exe query Sysmon64\n"
        "Get-Service Sysmon64\n"
        f"{service_line}\n"
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'} -MaxEvents 3\n"
        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 3\n"
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 3\n"
        "\n"
        "# Collector-side: open the dashboard and confirm this computer shows as online\n"
        "# with a rising event count."
    )
    return {
        "key": "verify",
        "title": "Verify setup",
        "explanation": (
            "Confirm each component is running and that events are arriving at the collector. "
            f"This step checks both the local Windows state and the {FORWARDER_NAMES[forwarder]} "
            "forwarding path."
        ),
        "command": command,
        "verify": (
            "# Expected: all services/tasks RUNNING, events visible in the Event Horizon UI,\n"
            "# and the computer card shows \"online\" with recent last-seen."
        ),
    }


# The capture the setup script runs before its first change, on its own: a
# lab runs it before and after setup and compares the folders, so the lab
# tests the code that ships. The capture functions call no other helper; the
# script sets the two variables they read.
_CAPTURE_SCRIPT_TEMPLATE = r"""<#
.SYNOPSIS
    Event Horizon - record the settings the setup script can change (read only).
.DESCRIPTION
    Writes the settings the Event Horizon setup script can change to a new
    folder, one file of sorted text per section: the audit policy, the
    registry keys and values, the event log settings with the Sysmon channel
    descriptor, services and drivers, the members of Event Log Readers by
    SID, the Root, My and CA certificate stores, the machine key files, the
    scheduled tasks, the agent configurations (size, last write time,
    SHA-256 and descriptor; never their content), and the folders it uses.
    It changes nothing else on this host.

    The setup script runs the same functions once, before its first change,
    into %ProgramFiles%\EventHorizon\state\original. In a lab, run this
    script before setup and after it, into two new folders, and compare
    them; docs/WINDOWS-UNDO.md in the Event Horizon repository lists the
    differences to expect.
.PARAMETER Destination
    The folder to write. It must not exist yet. The capture is written to
    <Destination>.tmp-<id> first, a folder created for SYSTEM and
    Administrators only, and renamed when every section is complete; read
    and compare it from an elevated prompt.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\event-horizon-capture.ps1 -Destination C:\ehlab\before
.NOTES
    Run as Administrator in 64-bit Windows PowerShell 5.1.
    Exit codes: 0 complete (the last line starts with CAPTURE-COMPLETE),
    1 incomplete (the last line starts with CAPTURE-INCOMPLETE, and nothing
    is left at Destination).
#>

#Requires -RunAsAdministrator
#Requires -Version 5.1
#Requires -PSEdition Desktop
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Destination
)

$ErrorActionPreference = 'Continue'

# In 32-bit PowerShell on 64-bit Windows, ProgramFiles is the x86 folder and
# the system directory is redirected, so the paths below would be wrong.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host 'CAPTURE-INCOMPLETE: run this script in 64-bit Windows PowerShell; this is the 32-bit (x86) one.' -ForegroundColor Red
    exit 1
}

$SystemDir = [Environment]::SystemDirectory
$EhDir     = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon'

@@CAPTURE_FUNCTIONS@@

$Destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if ([System.IO.Directory]::Exists($Destination) -or [System.IO.File]::Exists($Destination)) {
    Write-Host ('CAPTURE-INCOMPLETE: ' + $Destination + ' exists already; name a new folder.') -ForegroundColor Red
    exit 1
}
Write-Host ('Recording the settings the Event Horizon setup script can change in ' + $Destination) -ForegroundColor Cyan
$captureProblem = Save-EhHostState $Destination $null
if ($captureProblem) {
    Write-Host ('CAPTURE-INCOMPLETE: ' + $captureProblem) -ForegroundColor Red
    exit 1
}
Write-Host ('CAPTURE-COMPLETE: ' + $Destination) -ForegroundColor Green
exit 0
"""

CAPTURE_FILENAME = "event-horizon-capture.ps1"


def render_capture_script() -> str:
    """The read-only capture the setup script runs, as a script on its own."""
    return substitute_once(_CAPTURE_SCRIPT_TEMPLATE, {"@@CAPTURE_FUNCTIONS@@": _CAPTURE_FUNCTIONS})


def get_capture_step() -> dict:
    """The capture on its own, served like a forwarder block (for a lab)."""
    return {
        "key": "capture",
        "title": "Record the settings setup can change (read only, for a lab)",
        "explanation": (
            "Before its first change the setup script writes the settings it can change to "
            "%ProgramFiles%\\EventHorizon\\state\\original, once. This script runs the same capture "
            "on its own into a new folder, created for SYSTEM and Administrators only: run it before "
            "setup and after it, then compare the two folders. It changes nothing else on the host. "
            "Agent configurations the setup script did not write may hold third-party secrets: this "
            "script records only their size, last write time, SHA-256 and descriptor, never their "
            "content."
        ),
        "command": render_capture_script(),
        "filename": CAPTURE_FILENAME,
        "note": (
            "Run it elevated, in 64-bit Windows PowerShell, with -Destination naming a new folder. "
            "docs/WINDOWS-UNDO.md describes the comparison, the differences to expect, and the "
            "manual undo commands."
        ),
    }


def render_setup_steps() -> str:
    """Expand the shared audit lists inside the extracted setup steps."""
    return _SETUP_STEPS % {
        "account_logon_list": _ps_array(ACCOUNT_LOGON_SUBCATEGORIES),
        "baseline_audit_list": _ps_array(BASELINE_AUDIT_SUBCATEGORIES),
        "failure_only_audit_list": _ps_array(FAILURE_ONLY_AUDIT_SUBCATEGORIES),
    }


def generate_windows_script(
    collector_ip: str,
    collector_port: str = DEFAULT_COLLECTOR_PORT,
    profile: str = "standard",
    forwarder: str = DEFAULT_FORWARDER,
    ca_sha1: str = "",
    scheme: str = "http",
    wef_host: str = "",
    token_required: bool = False,
    sysmon_sha256: str = "",
    ca_sha256: str = "",
    client_ca_sha1: str = "",
) -> str:
    """Render the Windows onboarding script.

    ``profile`` is ``standard`` (byte-exact SwiftOnSecurity upstream) or
    ``hardened`` (upstream plus LSASS-access and raw-disk-read rules). The
    collector serves both and pins the expected SHA-256.

    ``forwarder`` selects the step-8 forwarding section.  It is required to be
    one of :data:`FORWARDERS`; the API normalizes unknown values first so the
    response always echoes the effective choice.  ``ca_sha1`` and
    ``ca_sha256`` pin the server CA the WEF block trusts; ``client_ca_sha1``
    pins the client CA SHA-1 used as ``IssuerCA`` and for the
    installed-certificate chain check (empty falls back to ``ca_sha1``).

    ``scheme`` and the address come from the collector's public URL;
    ``wef_host`` is the native WEF host (empty means the same host).

    The ingest token is never embedded: PowerShell can log a script's whole
    text. The script reads it from ``-IngestTokenFile`` or ``ingest.token``
    next to it and moves it into the protected folder. ``token_required``
    says whether the collector requires one; the script then stops with exit
    code 3 before changing anything when none is available. Native WEF never
    uses the ingest token.

    ``sysmon_sha256`` is the SHA-256 of the collector's config for
    ``profile``; the script refuses a downloaded config that differs. Empty
    or malformed, the script refuses the Sysmon config step.

    Raises ValueError unless the address passes app.helper_inputs.
    """
    profile = _require_profile(profile)
    forwarder = _require_forwarder(forwarder)
    endpoint = CollectorEndpoint(scheme, collector_ip, collector_port or DEFAULT_COLLECTOR_PORT)
    collector_base = endpoint.base_url
    ingest_url = f"{collector_base}/api/v1/events/ingest"

    if forwarder == "wef":
        # The OpenWEC bridge posts with its own token; nothing on a WEF
        # endpoint sends to the ingest endpoint.
        token_required = False
        exit_codes = "    Exit codes: 0 all steps OK, 1 a step failed."
        token_parts = {
            "param_help": _WEF_PARAM_HELP + "\n" + _AUDIT_PARAM_HELP,
            "param_block": (
                "    [string]$WefClientPfx = '',\n"
                "    [switch]$IncludeAllowedConnections = $false"
            ),
            "token_variables": (
                "# Native WEF does not use the ingest token; the collector's WEF bridge has its own."
            ),
            "token_functions": "",
            "token_check": "",
            "token_install": "",
        }
    else:
        exit_codes = (
            "    Exit codes: 0 all steps OK, 1 a step failed, 3 no usable ingest token\n"
            "    (nothing was changed)."
        )
        token_parts = {
            "param_help": _TOKEN_PARAM_HELP + "\n" + _AUDIT_PARAM_HELP,
            "param_block": (
                "    [string]$IngestTokenFile = '',\n"
                "    [switch]$IncludeAllowedConnections = $false"
            ),
            "token_variables": (
                "$TokenRequired = " + ("$true" if token_required else "$false") + "\n"
                "$TokenFile     = Join-Path $EhDir 'ingest.token'"
            ),
            "token_functions": "\n" + _TOKEN_FUNCTIONS + "\n",
            "token_check": _TOKEN_CHECK,
            "token_install": _TOKEN_INSTALL,
        }

    forwarding_block = build_forwarding_section(
        forwarder, collector_base, endpoint.host, endpoint.port, token_required,
        ca_sha1=ca_sha1, wef_host=wef_host, ca_sha256=ca_sha256,
        client_ca_sha1=client_ca_sha1,
    )

    return _SCRIPT_TEMPLATE % {
        "exit_codes": exit_codes,
        "sysmon_sha256": normalize_sha256(sysmon_sha256),
        "profile": profile,
        "collector_base": collector_base,
        "ingest_url": ingest_url,
        "setup_functions": _SETUP_FUNCTIONS,
        "record_functions": _RECORD_FUNCTIONS,
        "setup_steps": render_setup_steps(),
        "account_logon_list": _ps_array(ACCOUNT_LOGON_SUBCATEGORIES),
        "baseline_audit_list": _ps_array(BASELINE_AUDIT_SUBCATEGORIES),
        "failure_only_audit_list": _ps_array(FAILURE_ONLY_AUDIT_SUBCATEGORIES),
        "forwarding_block": forwarding_block,
        **token_parts,
    }


def get_instructions(forwarder: str = DEFAULT_FORWARDER, token_required: bool = False) -> list[str]:
    """Setup instructions for the selected forwarder.

    The common steps are forwarder-independent; the forwarding step and its
    prerequisites are not.  Keep the list ordered the way the UI presents the
    work so an operator can follow it top to bottom.
    """
    forwarder = _require_forwarder(forwarder)
    name = FORWARDER_NAMES[forwarder]

    common = [
        "Run this script as Administrator on each Windows machine you want to monitor.",
        "The script installs or updates Sysmon from a config served by this collector and verifies its SHA-256 before installing; it also enables audit subcategories, PowerShell logging, the Sysmon channel ACL for WEF, and larger event logs (a log that is already larger keeps its size).",
        "Before running Sysmon the script checks the binary: a valid signature that chains to a Microsoft root, signer Microsoft Corporation, product Sysinternals Sysmon, version 15 or later. A copy that fails is replaced by one fresh download from Sysinternals, staged in %ProgramFiles%\\EventHorizon; offline hosts can place Sysmon64.exe in %ProgramFiles%\\Sysmon themselves.",
        "Two Sysmon profiles are served: 'standard' (byte-exact SwiftOnSecurity sysmon-config v74) and 'hardened' (standard plus LSASS process-access and raw-disk-read rules). Pick one with ?profile=hardened on the helper endpoint.",
        "The script is idempotent: a second run applies the config with -c instead of reinstalling Sysmon.",
        "Filtering Platform Connection is audited for failures only by default: blocked connections (5157) without the 5156/5158 flood of every allowed connection. Pass -IncludeAllowedConnections to audit successes too; that is high volume.",
        "Every step is checked and the script exits non-zero if anything failed; the final line lists FAILED STEPS.",
    ]
    if token_required and forwarder != "wef":
        common.append(
            "This collector requires an ingest token, and the script never contains it, because "
            "PowerShell can log a script's text. Download ingest.token from this page while signed "
            "in and save it next to the script, or pass -IngestTokenFile <path>. The script moves it "
            "into %ProgramFiles%\\EventHorizon (SYSTEM and Administrators only) and deletes the file; "
            "a later run without a file keeps the installed token. Without a token it stops with "
            "exit code 3 before changing anything."
        )

    forwarding = {
        "powershell": [
            "Forwarding prerequisite: none. The built-in PowerShell shipper needs no extra software; Windows PowerShell 5.1 is already present on supported Windows versions.",
            "The script writes %ProgramFiles%\\EventHorizon\\forward-events.ps1, in a folder only SYSTEM and Administrators can access, and registers the EventHorizon-PowerShellForward scheduled task from an XML definition to run every five minutes as SYSTEM, with a 15-minute time limit, overlapping runs skipped, and runs allowed on battery. It then starts the task once and waits up to two minutes for its result, so the smoke test runs as SYSTEM like every later run.",
            "The forwarder reads the Security, System, Application, Sysmon and PowerShell channels, each since its own cursor, at most the newest 500 events per channel per run: a channel that logs more than that in five minutes loses the older events. It is not lossless; native WEF is the evidence-grade path. A batch sent again after a failure may be stored twice, because the collector stores every event it receives.",
        ],
        "winlogbeat": [
            "Forwarding prerequisite: download Winlogbeat 8.x from https://www.elastic.co/downloads/beats/winlogbeat and extract it to C:\\Program Files\\Winlogbeat before running the script.",
            "Winlogbeat has no generic HTTP output; it speaks the Elasticsearch _bulk protocol. Event Horizon exposes POST /api/v1/events/_bulk and a minimal ES-compatible probe, so set output.elasticsearch.path to /api/v1/events.",
            "The generated config sets allow_older_versions: true (the collector advertises Elasticsearch 7.17.0), disables template and ILM setup, and sends the ingest token in an Authorization header when one is configured.",
        ],
        "nxlog": [
            "Forwarding prerequisite: install nxlog Community Edition from https://nxlog.co/products/nxlog-community-edition/download (default C:\\Program Files\\nxlog) before running the script.",
            "The generated nxlog.conf uses im_msvistalog -> om_http, renames nxlog's native fields onto the Event Horizon schema, and sends one JSON event per request (BatchMode none).",
            "When WELC_INGEST_TOKEN is set, the config sends it with AddHeader Authorization: Bearer. AddHeader requires a current nxlog CE build (4.x/5.x); on an older build, update nxlog or front the collector with a proxy that injects the header.",
        ],
        "fluentbit": [
            "Forwarding prerequisite: download the Fluent Bit Windows zip from https://github.com/fluent/fluent-bit/releases/latest and extract it to C:\\Program Files\\fluent-bit before running the script.",
            "The generated config uses the winlog input -> modify filter -> http output with Format json, so each request is a JSON array accepted by /api/v1/events/ingest.",
            "The script registers a scheduled task named fluent-bit that starts it at boot as SYSTEM (the winlog input needs that privilege to read the Security channel), with no execution time limit, runs allowed on battery and a restart after a failure. A running fluent-bit task is stopped before the task is registered again.",
        ],
        "wef": [
            "Forwarding prerequisite (before you run the script): the OpenWEC sidecar container must be running on the collector and publishing port 5986 (docker compose service 'openwec'). Windows agentless (native WEF) does not work without it.",
            "Also before you run the script: OpenWEC authenticates WEF clients with mutual TLS. In Windows Helper -> Windows agentless (native WEF), enter this machine's FQDN, download the .pfx and its one-time password, and save them next to the setup script as wef-client.pfx and wef-client.password. The script fails cleanly if the certificate is missing.",
            "The script imports the PFX into LocalMachine\\My, asserts the certificate has a private key, then deletes the .pfx and password files. It grants NETWORK SERVICE read access to the private key. Nothing selects the certificate explicitly: Windows uses the machine certificate issued by the CA that the SubscriptionManager value names in IssuerCA. A later run without the files uses the installed certificate if it chains to this collector's CA, and warns when it expires within 30 days.",
            "The script carries the server CA's SHA-1 and SHA-256 from the moment it is generated. It trusts that CA in LocalMachine\\Root (refusing a downloaded CA whose fingerprints differ), enables WinRM, runs wecutil qc, and sets the SubscriptionManager policy to Server=https://<collector>:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<client CA SHA-1>. The client CA SHA-1 is pinned separately; newer collectors use a separate client CA, while legacy single-CA installs use the same fingerprint for both. After a CA rotation, generate a new script.",
            "The script restarts WinRM and Wecsvc and asserts Wecsvc is running, since both processes cache client and policy state.",
            "Windows agentless (native WEF) cannot work when the collector runs with WELC_TLS_MODE=off: there is no CA/server certificate for the sidecar to present. Enable TLS or choose another forwarder.",
        ],
    }[forwarder]

    verify = {
        "powershell": "Verify with: schtasks.exe /query /tn 'EventHorizon-PowerShellForward' /fo LIST and confirm new rows appear in the Event Horizon UI. Remove it with: schtasks.exe /delete /tn 'EventHorizon-PowerShellForward' /f.",
        "winlogbeat": "Verify with: Get-Service winlogbeat and confirm new rows appear in the Event Horizon UI.",
        "nxlog": "Verify with: Get-Service nxlog, check C:\\Program Files\\nxlog\\data\\nxlog.log, and confirm new rows appear in the Event Horizon UI.",
        "fluentbit": "Verify with: Get-ScheduledTask -TaskName 'fluent-bit', Get-Process fluent-bit, and confirm new rows appear in the Event Horizon UI.",
        "wef": "Verify with: Get-Service WinRM, Get-Service Wecsvc, Get-ChildItem Cert:\\LocalMachine\\My (the machine certificate has a private key), read back the SubscriptionManager registry value (it contains IssuerCA=), and confirm new rows appear in the Event Horizon UI.",
    }[forwarder]

    return common + forwarding + [f"Selected forwarder: {name}. {verify}"]

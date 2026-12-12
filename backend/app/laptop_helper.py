"""Generate the on-demand PowerShell forwarder for laptops and portable hosts.

Why this file exists
--------------------
The main Windows Helper script configures a machine that is *always* connected:
it installs a persistent shipper (or an agent) and then exits.  A laptop that is
only sometimes on the LAN (or VPN) needs the opposite trade-off:

* no service, no scheduled task, no startup entry;
* a cursor per event channel, so a run forwards everything since the last
  acknowledged batch and nothing twice;
* a connectivity gate that exits before touching state when the collector is
  unreachable, so a failed run never skips events.

The setup half (Sysmon, audit policy, PowerShell logging, log sizing, the
Sysmon channel ACL) is not reimplemented here.  It is the exact PowerShell
text the always-connected helper uses (``_SETUP_FUNCTIONS`` and
``_SETUP_STEPS`` in :mod:`app.windows_helper`); only the invocation differs.

Design constraints baked into the generated script:

* Windows PowerShell 5.1, no external modules.
* ASCII-only output for the 5.1 console encoding.
* Every ``Write-Host`` literal is single-quoted (a double-quoted literal with a
  bare ``&`` broke an earlier helper script at parse time).
* No scheduled-task or service registration code of any kind - the script is
  the only trigger.
"""

from __future__ import annotations

from app.helper_inputs import CollectorEndpoint, substitute_once
from app.windows_helper import (
    DEFAULT_COLLECTOR_PORT,
    _normalize_ca_sha1,
    _normalize_ca_sha256,
    _ps_array,
    _ps_single_quote,
    normalize_profile,
    normalize_sha256,
    render_setup_steps,
    _RECORD_FUNCTIONS,
    _SEND_FUNCTIONS,
    _SETUP_FUNCTIONS,
    _TOKEN_FUNCTIONS,
)

DEFAULT_SCHEME = "http"

# The same channel set the WEF subscription reads.  The laptop script skips
# channels that do not exist on the host (Get-WinEvent -ListLog).
LAPTOP_CHANNELS = (
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WinRM/Operational",
)

TOTAL_EVENT_CAP = 20000
BATCH_SIZE = 100


def _normalize_scheme(scheme: str | None) -> str:
    value = (scheme or "").strip().lower()
    return value if value in ("http", "https") else DEFAULT_SCHEME


def _collector_url(collector_ip: str, collector_port: str, scheme: str) -> str:
    """Build the base URL baked into the script.

    ``collector_ip`` must be a bare host name or IPv4 address; anything that
    app.helper_inputs refuses to embed raises ValueError.
    """
    endpoint = CollectorEndpoint(
        _normalize_scheme(scheme), collector_ip, collector_port or DEFAULT_COLLECTOR_PORT
    )
    return endpoint.base_url


_LAPTOP_TEMPLATE = r"""<#
.SYNOPSIS
    Event Horizon - on-demand event forwarding for laptops and portable computers.
.DESCRIPTION
    Forwards Windows event logs to an Event Horizon collector, then exits.  It
    installs no service, no task and no startup entry: this machine reports only
    while this script is running and connected.

    A cursor is kept in laptop-state.json: in %ProgramFiles%\EventHorizon
    (SYSTEM and Administrators only) when the script runs elevated, otherwise
    in %LOCALAPPDATA%\EventHorizon for the current user.  Each channel
    remembers the last record id the collector acknowledged, so a run forwards
    everything since the previous successful run.  If the collector is
    unreachable the script exits with code 2 before touching state.

    Use -Configure once to apply the same Sysmon profile, audit policy,
    PowerShell logging, command-line auditing, log sizing and Sysmon channel
    ACL as the always-connected Windows Helper script.
.PARAMETER CollectorUrl
    Base URL of the collector, for example http://collector.example.lan:8000.
    This script carries the SHA-256 of the Sysmon config of the collector
    that generated it: pointed at another collector, -Configure stops at the
    Sysmon config check. Generate the script from the collector you use.
.PARAMETER LookbackDays
    On the first run for a channel (no cursor yet), how far back to read.
.PARAMETER MaxEventsPerChannel
    Maximum events read from any one channel in a single run.  Re-run the
    script to continue a larger backlog.
.PARAMETER Configure
    Apply the one-time system configuration (requires Administrator).  Without
    this switch the script only reads and forwards; it never changes system
    settings.
.PARAMETER IncludeAllowedConnections
    With -Configure, also audit successful Filtering Platform connections
    (events 5156 and 5158), not only blocked ones (5157).  High volume: this
    logs every permitted connection and local port bind.  The default audits
    failures only.
.PARAMETER ResetCursor
    Move the cursor file aside and treat every channel as a first run.
.PARAMETER IngestTokenFile
    Path to a file that holds the collector's ingest token. Defaults to
    ingest.token next to this script. The token is moved into the state
    folder and the file is deleted; later runs use the installed token. The
    token is never part of this script.
.PARAMETER WhatIf
    Print what would be sent, send nothing, and leave the cursor unchanged.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\event-horizon-laptop.ps1 -Configure
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\event-horizon-laptop.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\event-horizon-laptop.ps1 -WhatIf
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\event-horizon-laptop.ps1 -ResetCursor
.NOTES
    Generated by Event Horizon for Sysmon profile '@@PROFILE@@'.
    Collector: @@COLLECTOR_URL@@
    Exit codes: 0 success, 1 configuration or upload failure, 2 collector
    unreachable (state untouched), 3 ingest token required but unavailable.
    Run as Administrator for the Security channel and for -Configure.
#>

#Requires -Version 5.1
#Requires -PSEdition Desktop
# Deliberately no RunAsAdministrator requirement: forwarding System and
# Application can work as a standard user.  Administrator is enforced at run
# time for -Configure and warned about for the Security channel.
param(
    [string]$CollectorUrl = '@@COLLECTOR_URL@@',
    [int]$LookbackDays = 7,
    [int]$MaxEventsPerChannel = 5000,
    [switch]$Configure,
    [switch]$IncludeAllowedConnections,
    [switch]$ResetCursor,
    [switch]$WhatIf,
    [string]$IngestTokenFile = ''
)

$ErrorActionPreference = 'Continue'
# Windows PowerShell 5.1 on older Windows versions offers only TLS 1.0 for web
# requests; an HTTPS collector needs TLS 1.2.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# In 32-bit PowerShell on 64-bit Windows, ProgramFiles is the x86 folder and
# the system directory is redirected, so the paths below would be wrong.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host 'Run this script in 64-bit Windows PowerShell; this is the 32-bit (x86) one. Nothing was changed.' -ForegroundColor Red
    exit 1
}

$CollectorUrl  = $CollectorUrl.Trim().TrimEnd('/')
$CollectorBase = $CollectorUrl
$IngestUrl     = $CollectorUrl + '/api/v1/events/ingest'
$HealthUrl     = $CollectorUrl + '/api/v1/health'
$SysmonProfile = '@@PROFILE@@'
$ConfigUrl     = $CollectorUrl + '/api/v1/config/sysmon-config?profile=' + $SysmonProfile
# SHA-256 of the collector's config for this profile when this script was generated.
$SysmonConfigSha256 = '@@SYSMON_SHA256@@'
# Fingerprints of the collector CA (https only), trusted by -Configure.
$CollectorCaSha1   = '@@CA_SHA1@@'
$CollectorCaSha256 = '@@CA_SHA256@@'
$SystemDir     = [Environment]::SystemDirectory
$SysmonDir     = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Sysmon'
$ConfigPath    = Join-Path $SysmonDir ('sysmonconfig-' + $SysmonProfile + '.xml')
$EhDir         = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'EventHorizon'
$TokenRequired = @@TOKEN_REQUIRED@@
$TotalEventCap = @@TOTAL_EVENT_CAP@@
$BatchSize     = @@BATCH_SIZE@@
$IsHttps       = $CollectorUrl -match '^https://'
$Channels      = @(@@CHANNEL_LIST@@)

@@SETUP_FUNCTIONS@@

@@RECORD_FUNCTIONS@@

@@TOKEN_FUNCTIONS@@

function Test-Administrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Test-Collector {
    param([string]$Url)
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop
        if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 300) {
            return $true
        }
    } catch {
        # The caller prints the actionable message; the exception text is not
        # useful on a laptop that is simply off the network.
    }
    return $false
}

function Convert-Level {
    param($Record)
    $numeric = 0
    try { $numeric = [int]$Record.Level } catch { $numeric = 0 }
    switch ($numeric) {
        1 { return 'critical' }
        2 { return 'error' }
        3 { return 'warning' }
        default {
            $name = ''
            try { $name = [string]$Record.LevelDisplayName } catch { $name = '' }
            if ($name -match '(?i)crit') { return 'critical' }
            if ($name -match '(?i)err') { return 'error' }
            if ($name -match '(?i)warn') { return 'warning' }
            return 'info'
        }
    }
}

function Convert-ToEventObject {
    param($Record)

    $rawXml = ''
    try { $rawXml = $Record.ToXml() } catch { $rawXml = '' }

    $eventData = [ordered]@{}
    $correlationId = ''
    if ($rawXml) {
        try {
            $doc = [xml]$rawXml
            foreach ($item in @($doc.Event.EventData.Data)) {
                if ($null -ne $item -and $item.Name) {
                    $eventData[[string]$item.Name] = [string]$item.'#text'
                }
            }
        } catch {
            # EventData is absent on some records (for example pure UserData
            # events).  The flat fields above still carry the event.
        }
        try {
            if ($null -ne $doc.Event.System.Correlation) {
                $correlationId = [string]$doc.Event.System.Correlation.ActivityID
            }
        } catch {
            $correlationId = ''
        }
    }

    $timestamp = ''
    try { $timestamp = $Record.TimeCreated.ToUniversalTime().ToString('o') } catch { $timestamp = '' }

    $userSid = ''
    try { if ($null -ne $Record.UserId) { $userSid = [string]$Record.UserId } } catch { $userSid = '' }

    $computerName = ''
    try { $computerName = [string]$Record.MachineName } catch { $computerName = '' }

    $processId = $null
    try { if ($null -ne $Record.ProcessId) { $processId = [int]$Record.ProcessId } } catch { $processId = $null }

    $threadId = $null
    try { if ($null -ne $Record.ThreadId) { $threadId = [int]$Record.ThreadId } } catch { $threadId = $null }

    $keywords = ''
    try { if ($null -ne $Record.Keywords) { $keywords = [string]$Record.Keywords } } catch { $keywords = '' }

    $recordId = $null
    try { if ($null -ne $Record.RecordId) { $recordId = [int64]$Record.RecordId } } catch { $recordId = $null }

    $numericLevel = 0
    try { if ($null -ne $Record.Level) { $numericLevel = [int]$Record.Level } } catch { $numericLevel = 0 }

    # level and Level differ only in case, which PowerShell's own hashtables
    # cannot hold: a dictionary with an ordinal comparer carries both.
    $item = [System.Collections.Generic.Dictionary[string,object]]::new([System.StringComparer]::Ordinal)
    $item['source_computer'] = $env:COMPUTERNAME
    $item['channel'] = [string]$Record.LogName
    $item['event_id'] = [int]$Record.Id
    $item['record_id'] = $recordId
    $item['provider_name'] = [string]$Record.ProviderName
    $item['timestamp'] = $timestamp
    $item['level'] = (Convert-Level $Record)
    $item['Level'] = $numericLevel
    $item['message'] = [string]$Record.Message
    $item['computer_name'] = $computerName
    $item['user_sid'] = $userSid
    $item['process_id'] = $processId
    $item['thread_id'] = $threadId
    $item['correlation_id'] = $correlationId
    $item['keywords'] = $keywords
    $item['source_type'] = 'windows'
    $item['event_data'] = [PSCustomObject]$eventData
    $item['raw_json'] = $rawXml
    return $item
}

@@SEND_FUNCTIONS@@

function Read-Cursors {
    $cursors = @{}
    if (-not (Test-Path -Path $StateFile)) { return $cursors }
    try {
        $rawState = Get-Content -Path $StateFile -Raw -ErrorAction Stop
        if (-not $rawState -or -not $rawState.Trim()) { return $cursors }
        $state = ConvertFrom-Json -InputObject $rawState
        if ($null -ne $state -and $null -ne $state.channels) {
            foreach ($property in $state.channels.PSObject.Properties) {
                $last = 0
                try { $last = [int64]$property.Value.last_record_id } catch { $last = 0 }
                if ($last -gt 0) { $cursors[[string]$property.Name] = $last }
            }
        }
    } catch {
        Write-Host ('WARNING: could not read the cursor file ' + $StateFile + ': ' + $_.Exception.Message) -ForegroundColor Yellow
        Write-Host 'Starting from the lookback window instead.' -ForegroundColor Yellow
        return @{}
    }
    return $cursors
}

function Save-Cursors {
    param([hashtable]$Cursors)
    try {
        $out = [ordered]@{
            version      = 1
            channels     = [ordered]@{}
            last_run_utc = (Get-Date).ToUniversalTime().ToString('o')
        }
        foreach ($key in @($Cursors.Keys)) {
            $out.channels[[string]$key] = [ordered]@{ last_record_id = [int64]$Cursors[$key] }
        }
        $json = ConvertTo-Json -InputObject $out -Depth 5
        $tmp = $StateFile + '.tmp'
        Set-Content -Path $tmp -Value $json -Encoding ASCII
        Move-Item -Path $tmp -Destination $StateFile -Force
        return $true
    } catch {
        Write-Host ('  WARNING: could not write the cursor file ' + $StateFile + ': ' + $_.Exception.Message) -ForegroundColor Yellow
        return $false
    }
}

function Read-IngestToken {
    # Sets $script:EhToken from, in order: ingest.token in the state folder,
    # the DPAPI file this user saved, or an interactive prompt. The token is
    # never embedded in this script and never printed, and it is touched only
    # with .NET calls and language constructs, never passed to a cmdlet.
    $script:EhToken = ''
    if ([System.IO.File]::Exists($TokenFile)) {
        try {
            $t = [System.IO.File]::ReadAllText($TokenFile).Trim()
            if ($t) {
                $script:EhToken = $t
                Write-Host ('Using the ingest token from ' + $TokenFile) -ForegroundColor DarkGray
                return
            }
        } catch {
            Write-Host ('WARNING: could not read ' + $TokenFile + ': ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }

    $dpapiFile = Join-Path (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'EventHorizon') 'ingest.token.dpapi'
    if ([System.IO.File]::Exists($dpapiFile)) {
        try {
            Add-Type -AssemblyName System.Security -ErrorAction Stop
            $protected = [System.IO.File]::ReadAllBytes($dpapiFile)
            $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
                $protected, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
            $t = [System.Text.Encoding]::UTF8.GetString($plainBytes).Trim()
            if ($t) {
                $script:EhToken = $t
                Write-Host 'Using the DPAPI-protected ingest token for this user.' -ForegroundColor DarkGray
                return
            }
        } catch {
            Write-Host ('WARNING: could not decrypt ' + $dpapiFile + ': ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }

    if (-not $TokenRequired) { return }

    Write-Host 'This collector requires an ingest token.' -ForegroundColor Yellow
    Write-Host 'Save ingest.token next to this script (or pass -IngestTokenFile <path>), or enter the token below.' -ForegroundColor Yellow
    try {
        $secure = Read-Host -AsSecureString 'Ingest token (input hidden)'
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $t = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        if (-not $t) { return }
        $script:EhToken = $t

        $save = Read-Host 'Save this token for the current user with DPAPI? [y/N]'
        if ($save -match '^(?i)y(es)?$') {
            try {
                Add-Type -AssemblyName System.Security -ErrorAction Stop
                $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($t)
                $protected = [System.Security.Cryptography.ProtectedData]::Protect(
                    $plainBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
                $dir = Split-Path -Parent $dpapiFile
                if (-not (Test-Path -Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
                [System.IO.File]::WriteAllBytes($dpapiFile, $protected)
                Write-Host ('Saved the DPAPI-protected token to ' + $dpapiFile) -ForegroundColor DarkGray
            } catch {
                Write-Host ('WARNING: could not save the token: ' + $_.Exception.Message) -ForegroundColor Yellow
            }
        }
    } catch {
        $script:EhToken = ''
    }
}

$IsAdmin = Test-Administrator
# Elevated runs keep cursor and token in the protected machine folder, the
# same one the Windows setup script uses. Standard-user runs keep their own
# in this user's profile and never touch the machine folder.
if ($IsAdmin) {
    $StateDir = $EhDir
} else {
    $StateDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'EventHorizon'
}
$StateFile = Join-Path $StateDir 'laptop-state.json'
$TokenFile = Join-Path $StateDir 'ingest.token'

if ($Configure -and -not $IsAdmin) {
    Write-Host 'The -Configure setup needs an elevated PowerShell (Run as Administrator). Nothing was changed.' -ForegroundColor Red
    exit 1
}

Write-Host '=== Event Horizon - Laptop On-Demand Forwarder ===' -ForegroundColor Cyan
Write-Host ('Collector: ' + $CollectorUrl) -ForegroundColor Gray
Write-Host ('Sysmon profile: ' + $SysmonProfile) -ForegroundColor Gray
Write-Host ('First-run lookback: ' + $LookbackDays + ' day(s)') -ForegroundColor Gray
if ($WhatIf) {
    Write-Host 'WhatIf mode: nothing will be sent and no state will be changed.' -ForegroundColor Yellow
}
if (-not $IsAdmin) {
    Write-Host ('NOTE: running without elevation. Security is usually unreadable; this user''s cursor is kept in ' + $StateDir + '. Use an elevated prompt for complete forwarding.') -ForegroundColor Yellow
}
Write-Host ''

# --- Connectivity gate -------------------------------------------------------
# Run this before any collection or state change.  A laptop off the VPN must
# not consume its cursor: the next connected run has to see the same events.
$Reachable = Test-Collector $HealthUrl
$script:TlsBypass = $false
$script:OldCallback = $null
if (-not $Reachable -and $Configure -and $IsHttps -and $IsAdmin -and -not $WhatIf) {
    # The collector CA is not trusted yet on a first HTTPS run.  Accept the
    # certificate for the bootstrap download only; the CA is installed below
    # and every later request uses normal validation again.
    Write-Host 'NOTE: the collector certificate is not trusted yet; bootstrap mode accepts it to install the CA.' -ForegroundColor Yellow
    try {
        $script:OldCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { param($sender, $cert, $chain, $errors) return $true }
        $script:TlsBypass = $true
    } catch {
        $script:TlsBypass = $false
    }
    if ($script:TlsBypass) { $Reachable = Test-Collector $HealthUrl }
}

if (-not $Reachable) {
    Write-Host ('Collector unreachable at ' + $CollectorUrl + '. Nothing was forwarded; your position is unchanged. Re-run when connected to the LAN or VPN.') -ForegroundColor Red
    try {
        $collectorUri = [Uri]$CollectorUrl
        $tcpOk = Test-NetConnection -ComputerName $collectorUri.Host -Port $collectorUri.Port -InformationLevel Quiet -WarningAction SilentlyContinue
        if ($tcpOk) {
            Write-Host ('TCP connect to ' + $collectorUri.Host + ':' + $collectorUri.Port + ' succeeded, but ' + $HealthUrl + ' did not return HTTP 2xx.') -ForegroundColor Yellow
        } else {
            Write-Host ('TCP connect to ' + $collectorUri.Host + ':' + $collectorUri.Port + ' also failed - the machine is offline or not on the VPN.') -ForegroundColor Yellow
        }
    } catch {
        # Test-NetConnection is best-effort; the message above is authoritative.
    }
    if ($script:TlsBypass) {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $script:OldCallback
    }
    exit 2
}

# --- Ingest token ------------------------------------------------------------
# Resolved before anything changes, so a run that cannot forward changes
# nothing. A token file given with -IngestTokenFile, or lying next to this
# script, is checked now and moved into the state folder below.
$TokenSource = ''
$script:EhToken = ''
if (-not $WhatIf) {
    $TokenSource = Find-IngestTokenSource $IngestTokenFile
    if ($TokenSource) {
        $tokenProblem = Read-IngestTokenSource $TokenSource
        if ($tokenProblem) {
            Write-Host ('Cannot use the ingest token: ' + $tokenProblem + '. Nothing was configured or forwarded; your position is unchanged.') -ForegroundColor Red
            exit 3
        }
    } else {
        Read-IngestToken
        if ($TokenRequired -and -not $script:EhToken) {
            Write-Host 'This collector requires an ingest token. Nothing was configured or forwarded; your position is unchanged. Save ingest.token next to this script, pass -IngestTokenFile <path>, or re-run interactively.' -ForegroundColor Red
            exit 3
        }
    }
}

# --- State directory ---------------------------------------------------------
# Elevated: the protected machine folder, created or reset by the same
# function the Windows setup script uses (it also holds -Configure's staging
# files). Standard user: a folder in this user's profile.
# Read only: what the protected folder held before this run, for the record
# -Configure writes before its first change.
$EhFolderState = $null
if ($Configure -and $IsAdmin -and -not $WhatIf) { $EhFolderState = @(Get-EhFolderState) }
if (-not $WhatIf) {
    if ($IsAdmin) {
        if (-not (Initialize-EhDirectory $StateDir)) {
            Write-Host ('ERROR: ' + $StateDir + ' could not be created and secured. Nothing was configured or forwarded; your position is unchanged.') -ForegroundColor Red
            exit 1
        }
        # Staged downloads an interrupted -Configure run left behind.
        Remove-EhStagingDir (Join-Path $StateDir 'staging')
    } elseif (-not [System.IO.Directory]::Exists($StateDir)) {
        try {
            [void][System.IO.Directory]::CreateDirectory($StateDir)
            Write-Host ('Created state directory ' + $StateDir) -ForegroundColor DarkGray
        } catch {
            Write-Host ('WARNING: could not create ' + $StateDir + ': ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}

if ($TokenSource) {
    if (-not (Install-IngestToken $TokenSource $TokenFile)) {
        Write-Host ('ERROR: the ingest token could not be installed in ' + $TokenFile + '. Nothing was configured or forwarded.') -ForegroundColor Red
        exit 3
    }
    $script:EhToken = [System.IO.File]::ReadAllText($TokenFile).Trim()
}

# --- One-time configuration (optional) ---------------------------------------
if ($WhatIf -and $Configure) {
    Write-Host 'WhatIf mode: -Configure was specified, but no system settings will be changed.' -ForegroundColor Yellow
    Write-Host ''
}

if ($Configure -and -not $WhatIf) {
    # The system tools -Configure runs, each called by full path: stop before
    # changing anything if one is missing, rather than fail on its own step.
    $MissingTools = @()
    foreach ($Tool in @('auditpol.exe', 'certutil.exe', 'sc.exe', 'wevtutil.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $SystemDir $Tool))) { $MissingTools += $Tool }
    }
    if ($MissingTools.Count -gt 0) {
        Write-Host ('-Configure stopped: these system tools are missing from ' + $SystemDir + ': ' + ($MissingTools -join ', ') + '. Nothing was changed.') -ForegroundColor Red
        exit 1
    }

    # Before the first change: the settings -Configure can change, as found,
    # written once to state\original in the protected folder.
    $captureProblem = Save-EhHostState (Join-Path (Join-Path $EhDir 'state') 'original') $EhFolderState -CopyAgentConfigs
    if ($captureProblem) {
        Write-Host ('-Configure stopped before changing any setting: the settings of this host could not be recorded first (' + $captureProblem + ').') -ForegroundColor Red
        exit 1
    }

    # Tasks and files earlier versions left in %ProgramData%\EventHorizon.
    Remove-LegacyEventHorizon

    if ($IsHttps) {
        $script:StepTotal = 7
    } else {
        $script:StepTotal = 6
    }

    if ($IsHttps) {
        Write-Step 'Trusting the collector CA certificate'
        # Only the CA whose fingerprints this script carries is trusted; the
        # PEM is staged inside the protected folder.
        if ($CollectorCaSha1 -notmatch '^[0-9A-F]{40}$' -or $CollectorCaSha256 -notmatch '^[0-9A-F]{64}$') {
            Write-Host '  This script carries no collector CA fingerprint, so no CA was installed; the collector certificate must be trusted already.' -ForegroundColor Yellow
        } elseif (Test-Path -LiteralPath ('Cert:\LocalMachine\Root\' + $CollectorCaSha1)) {
            Write-Host ('  OK: collector CA ' + $CollectorCaSha1 + ' is already trusted in LocalMachine\Root') -ForegroundColor DarkGray
        } else {
            $caUrl = $CollectorUrl + '/api/v1/config/ca-cert'
            $caStage = ''
            try {
                $caStage = New-EhStagingDir
                $caPath = Join-Path $caStage 'eventhorizon-ca.pem'
                Invoke-WebRequest -Uri $caUrl -OutFile $caPath -UseBasicParsing -ErrorAction Stop
                $caProblem = Test-CollectorCa $caPath $CollectorCaSha1 $CollectorCaSha256
                if ($caProblem) {
                    Add-Failure 'ca-trust' ('refusing to trust the CA downloaded from ' + $caUrl + ': ' + $caProblem)
                } else {
                    & (Join-Path $SystemDir 'certutil.exe') -addstore -f Root $caPath | Out-Null
                    if (Test-NativeResult 'ca-trust' 'certutil -addstore -f Root' $LASTEXITCODE) {
                        # This run added the CA: recorded once the store lists it.
                        if (Test-Path -LiteralPath ('Cert:\LocalMachine\Root\' + $CollectorCaSha1)) {
                            Add-EhOursFact 'CA_ADDED' $CollectorCaSha1 'ca-trust'
                        } else {
                            Write-Host ('  WARNING: certutil reported success, but LocalMachine\Root does not list ' + $CollectorCaSha1 + '; it was not recorded in ours.txt') -ForegroundColor Yellow
                        }
                    }
                }
            } catch {
                Add-Failure 'ca-trust' ('could not download the collector CA from ' + $caUrl + ': ' + $_.Exception.Message)
            } finally {
                Remove-EhStagingDir $caStage
            }
        }

        # Restore normal certificate validation and prove the CA is now trusted.
        if ($script:TlsBypass) {
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $script:OldCallback
            $script:TlsBypass = $false
            if (-not (Test-Collector $HealthUrl)) {
                Add-Failure 'ca-trust' 'the collector certificate is still not trusted after installing the CA'
            }
        }
    }

@@SETUP_STEPS@@
}

# --- Cursor ------------------------------------------------------------------
$channelCursors = Read-Cursors

if ($ResetCursor) {
    if ($WhatIf) {
        Write-Host ('WhatIf: would move ' + $StateFile + ' aside and restart from ' + $LookbackDays + ' day(s).') -ForegroundColor Yellow
        # Preview the post-reset position, not the cursor that would be moved.
        $channelCursors = @{}
    } elseif (Test-Path -Path $StateFile) {
        $backup = $StateFile + '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
        try {
            Move-Item -Path $StateFile -Destination $backup -Force -ErrorAction Stop
            $channelCursors = @{}
            Write-Host ('Cursor reset: moved ' + $StateFile + ' to ' + $backup) -ForegroundColor Yellow
        } catch {
            Write-Host ('ERROR: could not move ' + $StateFile + ' aside: ' + $_.Exception.Message) -ForegroundColor Red
            exit 1
        }
    } else {
        Write-Host 'Cursor reset requested, but no cursor file existed; starting from the lookback window.' -ForegroundColor Yellow
        $channelCursors = @{}
    }
}

# --- Collection and forwarding ----------------------------------------------
$totalSelected = 0
$totalSent = 0
$failedChannels = 0
$capped = $false

foreach ($channel in $Channels) {
    $logInfo = Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue
    if ($null -eq $logInfo) {
        Write-Host ('Skipping ' + $channel + ': channel not present on this computer.') -ForegroundColor DarkGray
        continue
    }

    $remaining = $TotalEventCap - $totalSelected
    if ($remaining -le 0) {
        $capped = $true
        break
    }
    $take = [Math]::Min($MaxEventsPerChannel, $remaining)
    if ($take -le 0) { continue }

    $lastRecordId = 0
    $hasCursor = $false
    if ($channelCursors.ContainsKey($channel)) {
        $lastRecordId = [int64]$channelCursors[$channel]
        $hasCursor = $true
    }

    if ($hasCursor) {
        # A cleared log restarts its record ids at 1.  Without this guard the
        # channel would silently forward nothing forever.
        $newest = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($null -ne $newest) {
            $newestId = 0
            try { $newestId = [int64]$newest.RecordId } catch { $newestId = 0 }
            if ($newestId -gt 0 -and $newestId -lt $lastRecordId) {
                Write-Host ('  NOTE: ' + $channel + ' appears to have been cleared (newest record ' + $newestId + ' is below cursor ' + $lastRecordId + '); restarting from the lookback window.') -ForegroundColor Yellow
                $lastRecordId = 0
                $hasCursor = $false
            }
        }
    }

    $rawEvents = @()
    try {
        if ($hasCursor) {
            # Filter by RecordId on the server.  Reading the oldest N records
            # of the whole log would re-read pre-cursor history forever on a
            # channel with a long backlog.
            $xpath = '*[System[EventRecordID > ' + $lastRecordId + ']]'
            $rawEvents = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -MaxEvents $take -Oldest -ErrorAction Stop)
        } else {
            $since = (Get-Date).AddDays(-1 * [Math]::Abs($LookbackDays))
            $rawEvents = @(Get-WinEvent -FilterHashtable @{ LogName = $channel; StartTime = $since } -MaxEvents $take -Oldest -ErrorAction Stop)
        }
    } catch {
        if ($_.Exception.Message -match 'No events were found') {
            $rawEvents = @()
        } else {
            Write-Host ('  WARNING: could not read ' + $channel + ': ' + $_.Exception.Message) -ForegroundColor Yellow
            continue
        }
    }

    $events = @()
    if ($hasCursor -and $lastRecordId -gt 0) {
        $events = @($rawEvents | Where-Object { [int64]$_.RecordId -gt $lastRecordId })
    } else {
        $events = @($rawEvents)
    }
    $events = @($events | Sort-Object RecordId)
    if ($events.Count -eq 0) { continue }

    $totalSelected = $totalSelected + $events.Count
    $firstId = [int64]$events[0].RecordId
    $lastId = [int64]$events[$events.Count - 1].RecordId
    # Convert before batching: ConvertTo-Json on a raw EventLogRecord emits its
    # .NET property names, not the flat schema the collector expects.
    $converted = New-Object System.Collections.Generic.List[object]
    foreach ($record in $events) { $converted.Add((Convert-ToEventObject $record)) }

    if ($WhatIf) {
        Write-Host ($channel + ': ' + $events.Count + ' event(s) would be sent (record ' + $firstId + '->' + $lastId + ')') -ForegroundColor Cyan
        continue
    }

    $channelOk = $true
    $sentThisChannel = 0
    for ($offset = 0; $offset -lt $converted.Count; $offset = $offset + $BatchSize) {
        $batch = $converted.GetRange($offset, [Math]::Min($BatchSize, $converted.Count - $offset))
        if (Send-EhEvents $batch) {
            $sentThisChannel = $sentThisChannel + $batch.Count
        } else {
            Write-Host ('  ERROR: the collector did not accept a batch: ' + $script:EhSendError) -ForegroundColor Red
            $channelOk = $false
            break
        }
    }

    if ($channelOk) {
        $channelCursors[$channel] = $lastId
        Save-Cursors $channelCursors | Out-Null
        $totalSent = $totalSent + $sentThisChannel
        Write-Host ($channel + ': ' + $sentThisChannel + ' sent (record ' + $firstId + '->' + $lastId + ')') -ForegroundColor Green
    } else {
        $failedChannels = $failedChannels + 1
        Write-Host ($channel + ': ' + $sentThisChannel + ' sent before the failure; cursor unchanged. The whole channel will be sent again on the next run, so events already accepted from it may be stored twice.') -ForegroundColor Red
    }

    if ($events.Count -ge $take -and $take -lt $remaining) {
        Write-Host ('  NOTE: ' + $channel + ' may have more events than the per-channel cap (' + $MaxEventsPerChannel + '). Run the script again to continue.') -ForegroundColor Yellow
    }
}

if ($capped) {
    Write-Host ('NOTE: total event cap (' + $TotalEventCap + ') reached. Remaining events stay queued; run this script again to continue.') -ForegroundColor Yellow
}

Write-Host ''
if ($WhatIf) {
    Write-Host ('WhatIf total: ' + $totalSelected + ' event(s) would be sent. Nothing was sent and the cursor is unchanged.') -ForegroundColor Cyan
    exit 0
}

if ($totalSelected -eq 0) {
    Write-Host 'No new events to forward.' -ForegroundColor Gray
} else {
    Write-Host ('Total: ' + $totalSent + ' event(s) sent.') -ForegroundColor Cyan
}

if ($script:Failures.Count -gt 0) {
    Write-Host ('Configuration failed in ' + $script:Failures.Count + ' step(s):') -ForegroundColor Red
    foreach ($failure in $script:Failures) {
        Write-Host ('  - ' + $failure) -ForegroundColor Red
    }
}

Write-Host ''
Write-Host 'Reminder: no service or task is installed. This machine will not report again until you run this script while connected.' -ForegroundColor Yellow

if ($failedChannels -gt 0 -or $script:Failures.Count -gt 0) {
    exit 1
}
exit 0
"""


def generate_laptop_script(
    collector_ip: str,
    collector_port: str = DEFAULT_COLLECTOR_PORT,
    token_required: bool = False,
    profile: str = "standard",
    scheme: str = DEFAULT_SCHEME,
    sysmon_sha256: str = "",
    ca_sha1: str = "",
    ca_sha256: str = "",
) -> str:
    """Render the on-demand laptop forwarder.

    The ingest token is never embedded.  ``token_required`` says whether the
    collector requires one; the generated script then resolves it at run time
    from ``-IngestTokenFile`` or ``ingest.token`` next to the script (moved
    into its state folder), ``ingest.token`` in its state folder (``%ProgramFiles%\\EventHorizon``
    when elevated, ``%LOCALAPPDATA%\\EventHorizon`` otherwise), a DPAPI file
    for the current user, or an interactive prompt, and exits 3 before
    changing anything when none is available.
    """
    sysmon_profile = normalize_profile(profile)
    base_url = _collector_url(collector_ip, collector_port, scheme)

    replacements = {
        "@@COLLECTOR_URL@@": _ps_single_quote(base_url),
        "@@PROFILE@@": _ps_single_quote(sysmon_profile),
        "@@SYSMON_SHA256@@": normalize_sha256(sysmon_sha256),
        "@@CA_SHA1@@": _normalize_ca_sha1(ca_sha1),
        "@@CA_SHA256@@": _normalize_ca_sha256(ca_sha256),
        "@@TOKEN_REQUIRED@@": "$true" if token_required else "$false",
        "@@TOTAL_EVENT_CAP@@": str(TOTAL_EVENT_CAP),
        "@@BATCH_SIZE@@": str(BATCH_SIZE),
        "@@CHANNEL_LIST@@": _ps_array(LAPTOP_CHANNELS),
        "@@SETUP_FUNCTIONS@@": _SETUP_FUNCTIONS,
        "@@RECORD_FUNCTIONS@@": _RECORD_FUNCTIONS,
        "@@TOKEN_FUNCTIONS@@": _TOKEN_FUNCTIONS,
        "@@SEND_FUNCTIONS@@": _SEND_FUNCTIONS,
        "@@SETUP_STEPS@@": render_setup_steps(),
    }

    return substitute_once(_LAPTOP_TEMPLATE, replacements)


def get_instructions(token_required: bool = False) -> list[str]:
    """Operator-facing steps for the Laptop card, in display order."""
    token_steps = []
    if token_required:
        token_steps = [
            "This collector requires an ingest token, and the script never contains it. Download "
            "ingest.token from this page while signed in and save it next to the script, or pass "
            "-IngestTokenFile <path>. The first run moves it into the script's state folder and "
            "deletes the file; without a token the script stops with exit code 3.",
        ]
    return [
        "Save the download as event-horizon-laptop.ps1 on the laptop.",
        *token_steps,
        "First run, in an elevated PowerShell in the download folder: powershell -ExecutionPolicy Bypass -File .\\event-horizon-laptop.ps1 -Configure",
        "Every later run, whenever the laptop is on the LAN or VPN: powershell -ExecutionPolicy Bypass -File .\\event-horizon-laptop.ps1",
        "The script exits 2 without changing its cursor when the collector is unreachable, so an offline run never skips events.",
        "Use -WhatIf to preview what would be sent, and -ResetCursor to move the cursor aside and start again from the lookback window.",
        "Nothing is installed: no service, no scheduled task, no startup entry. The laptop reports only while this script is running.",
        "Run elevated when possible: the Security channel requires Administrator. Elevated runs keep the cursor in %ProgramFiles%\\EventHorizon, which only SYSTEM and Administrators can access; standard-user runs keep their own cursor in %LOCALAPPDATA%\\EventHorizon.",
    ]

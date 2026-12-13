<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import {
  getComputers,
  getLaptopScript,
  getSetupVerification,
  getWindowsHelper,
  issueWefClientCert,
} from '@/api'
import type {
  ComputerResponse,
  LaptopScriptResponse,
  SetupVerificationResponse,
  WindowsConfigResponse,
  WindowsForwarder,
} from '@/types'
import Panel from '@/components/Panel.vue'
import { usePollWhileVisible } from '@/composables/usePollWhileVisible'
import { collectorBaseUrl } from '@/utils/collector'
import { ingestTokenView } from '@/utils/ingestToken'

const computers = ref<ComputerResponse[]>([])
const selectedComputer = ref('')
const sysmonProfile = ref<'standard' | 'hardened'>('standard')
// Windows agentless (native WEF) is the default: Windows' built-in Event
// Forwarding sends the events, so no agent is installed on the endpoint. The
// other options install a third-party forwarder on the Windows machine.
const forwarder = ref<WindowsForwarder>('wef')

// Short labels shown in the selector, plus the one-line description rendered
// underneath it. Keep these in the same order the backend advertises.
const forwarderOptions: Array<{
  value: WindowsForwarder
  label: string
  description: string
}> = [
  {
    value: 'wef',
    label: 'Windows Agentless (native WEF) — default',
    description:
      "Windows' built-in Event Forwarding (native WEF): no agent is installed on the endpoint. The script configures Sysmon, audit policy, logging and the subscription; the collector's OpenWEC sidecar receives the events.",
  },
  {
    value: 'powershell',
    label: 'PowerShell (built-in) — no agent',
    description: 'Uses Windows PowerShell 5.1 only: a small shipper script runs every 5 minutes as SYSTEM.',
  },
  {
    value: 'winlogbeat',
    label: 'Winlogbeat — Elastic agent',
    description: 'Winlogbeat 8.x ships channels over the Elasticsearch bulk API.',
  },
  {
    value: 'nxlog',
    label: 'nxlog — Community Edition',
    description: 'nxlog CE reads the channels with im_msvistalog and posts JSON to the ingest endpoint.',
  },
  {
    value: 'fluentbit',
    label: 'Fluent Bit — lightweight agent',
    description: 'Fluent Bit reads the channels with its winlog input and posts JSON arrays.',
  },
]

const currentForwarder = computed(
  () => forwarderOptions.find((o) => o.value === forwarder.value) ?? forwarderOptions[0],
)

const profileDescription = computed(() =>
  sysmonProfile.value === 'hardened'
    ? 'Hardened adds LSASS process-access and raw-disk-read rules on top of the standard config.'
    : 'Standard is the byte-exact SwiftOnSecurity sysmon-config v74 baseline.',
)

// The script configures an agent but never installs it. Surface that before
// the user runs anything, instead of letting the script fail at step 8.
const forwarderPrerequisite = computed(() => {
  switch (forwarder.value) {
    case 'winlogbeat':
      return {
        text: 'Winlogbeat 8.x must already be installed at C:\\Program Files\\Winlogbeat.',
        href: 'https://www.elastic.co/downloads/beats/winlogbeat',
        label: 'Download Winlogbeat',
      }
    case 'nxlog':
      return {
        text: 'nxlog Community Edition must already be installed at C:\\Program Files\\nxlog.',
        href: 'https://nxlog.co/products/nxlog-community-edition/download',
        label: 'Download nxlog',
      }
    case 'fluentbit':
      return {
        text: 'Fluent Bit must already be extracted to C:\\Program Files\\fluent-bit.',
        href: 'https://github.com/fluent/fluent-bit/releases/latest',
        label: 'Download Fluent Bit',
      }
    default:
      return null
  }
})

// Manual audit-policy reference. The Copy buttons render these strings
// verbatim, so keep the text byte-exact. Backslashes are doubled where a
// literal Windows path is needed inside this template literal.
const auditBaseline = `# Detailed Tracking
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"Process Termination" /success:enable /failure:enable

# Logon / Logoff
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable
auditpol /set /subcategory:"Special Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable

# Account Logon  (category -> four subcategories)
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Other Account Logon Events" /success:enable /failure:enable

# Account Management  (category -> six subcategories)
auditpol /set /subcategory:"Computer Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Distribution Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Application Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Other Account Management Events" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable

# Object Access
auditpol /set /subcategory:"File System" /success:enable /failure:enable
auditpol /set /subcategory:"Registry" /success:enable /failure:enable
auditpol /set /subcategory:"Removable Storage" /success:enable /failure:enable
# Failures only: success auditing logs every permitted connection and port
# bind (5156, 5158), and Sysmon event 3 already records them. The generated
# script takes -IncludeAllowedConnections if you need successes too (high
# volume: every allowed connection).
# May be unavailable on some editions; an error on this line is harmless:
auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:enable

# Policy Change
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable
auditpol /set /subcategory:"Authentication Policy Change" /success:enable /failure:enable

# Privilege Use
auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable

# System
auditpol /set /subcategory:"Security State Change" /success:enable /failure:enable
auditpol /set /subcategory:"System Integrity" /success:enable /failure:enable`

const cmdlineAudit = `# 4688 has no command line until this is set:
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" \`
  -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force`

const wfpRemediation = `auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:enable`

const auditVerify = `auditpol /get /category:"Account Logon"
auditpol /get /category:"Account Management"
auditpol /get /subcategory:"Process Creation"
# Locale-independent check (Setting Value = 3 means Success and Failure):
auditpol /backup /file:$env:TEMP\\audit.csv`

const generated = ref<WindowsConfigResponse | null>(null)
const generating = ref(false)
const genError = ref('')
// The selection `generated` was made for. When it differs from the current
// one (a regeneration is running or failed), the script on hand is stale:
// it may carry another forwarder or profile than the selectors show.
const generatedFor = ref('')
const selectionKey = computed(() =>
  [selectedComputer.value, sysmonProfile.value, forwarder.value].join('|'),
)
const scriptStale = computed(
  () => generated.value !== null && generatedFor.value !== selectionKey.value,
)

// The laptop script is a separate download from the always-connected setup
// script: nothing is installed, and the cursor lives on the laptop.
const laptopGenerated = ref<LaptopScriptResponse | null>(null)
const laptopGenerating = ref(false)
const laptopError = ref('')
const laptopGeneratedFor = ref('')
const laptopStale = computed(
  () => laptopGenerated.value !== null && laptopGeneratedFor.value !== sysmonProfile.value,
)

// Ingest token status for each download (see utils/ingestToken.ts). Native
// WEF does not use the ingest token; the template says so instead.
const setupToken = computed(() =>
  generated.value && !scriptStale.value ? ingestTokenView(generated.value) : null,
)
const laptopToken = computed(() =>
  laptopGenerated.value && !laptopStale.value ? ingestTokenView(laptopGenerated.value) : null,
)
const setupDownloadBlocked = computed(
  () => !generated.value || scriptStale.value || !!setupToken.value?.blockScriptDownload,
)

const caUrl = computed(() => `${collectorBaseUrl()}/api/v1/config/ca-cert`)

// ---------------------------------------------------------------------------
// WEF diagnostics.
//
// The host is the one the generated WEF script puts in the SubscriptionManager
// value (WELC_WEF_HOSTNAME, or the host of WELC_PUBLIC_URL), as the helper
// endpoint reports it. The address this page is served from can differ. Until
// the helper has answered, a placeholder stands in. The script is deliberately
// tolerant of missing services, channels and certificates: a WEF host can be
// missing any of them and still produce a useful report.
//
// Backslashes are doubled and PowerShell backticks are escaped because this
// is a JavaScript template literal; the rendered text is plain PowerShell.
// ---------------------------------------------------------------------------
const wefCollectorHost = computed(() => generated.value?.wef_host || '<WEF host>')

const wefDiagnosticsScript = computed(() => `# --- Event Horizon WEF diagnostics -----------------------------------------
# Read-only. Run in an elevated PowerShell on the Windows machine.
Write-Host "== Identity =="
hostname
[System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName

Write-Host "\`n== Services =="
Get-Service Wecsvc, WinRM, EventLog -ErrorAction SilentlyContinue |
  Format-Table Name, Status, StartType -AutoSize

Write-Host "\`n== Forwarding / collector channels =="
$candidates = @(
  'Microsoft-Windows-Forwarding/Operational',
  'Microsoft-Windows-Eventlog-ForwardingPlugin/Operational',
  'Microsoft-Windows-EventCollector/Operational',
  'ForwardedEvents'
)
foreach ($log in $candidates) {
  $l = Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue
  if ($l) {
    Write-Host ("  {0}: present (enabled={1}, records={2})" -f $log, $l.IsEnabled, $l.RecordCount)
  } else {
    Write-Host ("  {0}: channel not present on this machine" -f $log)
  }
}

Write-Host "\`n== SubscriptionManager policy (current vs expected) =="
$p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\EventForwarding\\SubscriptionManager' -ErrorAction SilentlyContinue
$expected = '${wefCollectorHost.value}'
if ($p) {
  $numbered = @($p.PSObject.Properties.Name | Where-Object { $_ -match '^\\d+$' })
  if ($numbered.Count -eq 0) {
    Write-Host "  Key exists but has no numbered SubscriptionManager values."
  }
  foreach ($k in $numbered) {
    $v = $p.$k
    Write-Host ("  SubscriptionManager[{0}] = {1}" -f $k, $v)
    if ($v -notmatch [regex]::Escape($expected)) {
      Write-Host ("  WARNING: this entry does not point at {0} - stale policy?" -f $expected) -ForegroundColor Yellow
    }
  }
} else {
  Write-Host "  SubscriptionManager policy key is absent."
}

Write-Host "\`n== WinRM client =="
winrm get winrm/config/client

Write-Host "\`n== Client certificates (LocalMachine\\My) =="
Get-ChildItem Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue |
  Format-Table Subject, Thumbprint, NotAfter, HasPrivateKey -AutoSize

Write-Host "\`n== Trusted collector CA =="
Get-ChildItem Cert:\\LocalMachine\\Root -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like '*Event Horizon*' } |
  Format-List Subject, Thumbprint, NotAfter

Write-Host "\`n== Client cert private-key ACL =="
$ehCert = Get-ChildItem Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue |
  Where-Object { $_.Subject -like 'CN=*' -and $_.HasPrivateKey } |
  Sort-Object NotAfter -Descending | Select-Object -First 5
foreach ($c in $ehCert) {
  $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
  if ($rsa) {
    foreach ($base in @("$env:ProgramData\\Microsoft\\Crypto\\RSA\\MachineKeys", "$env:ProgramData\\Microsoft\\Crypto\\Keys")) {
      $p = Join-Path $base $rsa.Key.UniqueName
      if (Test-Path $p) {
        Write-Host ("  " + $c.Subject + " -> " + $p)
        icacls.exe $p
      }
    }
  }
}

Write-Host "\`n== Reachability =="
Test-NetConnection '${wefCollectorHost.value}' -Port 5986 | Format-List ComputerName, RemotePort, TcpTestSucceeded

Write-Host "\`n== Recent forwarding / collector events =="
foreach ($log in $candidates) {
  $l = Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue
  if ($l) {
    Write-Host ("\`n-- {0} (enabled={1}, records={2}) --" -f $log, $l.IsEnabled, $l.RecordCount)
    Get-WinEvent -LogName $log -MaxEvents 20 -ErrorAction SilentlyContinue |
      Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List
  } else {
    Write-Host ("\`n-- {0}: channel not present --" -f $log)
    Write-Host "   Some channels only exist after the Event Collector role is configured."
    Write-Host "   If this is the source-side channel, enable it with: wevtutil sl '$log' /e:true"
  }
}

Write-Host "\`n== Outbound WinRM attempts to the collector =="
Get-WinEvent -LogName 'Microsoft-Windows-WinRM/Operational' -MaxEvents 200 -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match '${wefCollectorHost.value}|5986|wsman' } |
  Select-Object TimeCreated, Id, Message -First 20 | Format-List`)

const wefEnableChannelCommand =
  "wevtutil sl 'Microsoft-Windows-Forwarding/Operational' /e:true"

// A one-liner that still works on builds where only the old channel name exists.
const wefLogQueryCommand =
  "$log = if (Get-WinEvent -ListLog 'Microsoft-Windows-Forwarding/Operational' -ErrorAction SilentlyContinue) { 'Microsoft-Windows-Forwarding/Operational' } else { 'Microsoft-Windows-Eventlog-ForwardingPlugin/Operational' }; Get-WinEvent -LogName $log -MaxEvents 20 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List"

const wefPolicyRefreshCommand = `gpupdate /force
Restart-Service Wecsvc -Force
Restart-Service WinRM -Force`

const fullScript = computed(() => generated.value?.script || '')
const scriptFilename = computed(
  () => generated.value?.filename || 'event-horizon-configure-windows.ps1',
)
const runCommand = computed(
  () => `powershell -ExecutionPolicy Bypass -File .\\${scriptFilename.value}`,
)

const laptopConfigureCommand =
  'powershell -ExecutionPolicy Bypass -File .\\event-horizon-laptop.ps1 -Configure'
const laptopRunCommand =
  'powershell -ExecutionPolicy Bypass -File .\\event-horizon-laptop.ps1'
const laptopCommandBlock = `# first time (installs Sysmon, audit policy, logging):
${laptopConfigureCommand}

# every time you're connected:
${laptopRunCommand}`
const verifyCommand = computed(
  () =>
    generated.value?.verify_step?.command ||
    '# Generate the setup script first to populate the verification commands.',
)

async function loadComputers() {
  try {
    const res = await getComputers()
    // This page onboards Windows machines, so only list Windows (or legacy
    // unlabelled) hosts. Linux machines belong on the Linux Helper page.
    computers.value = (res.items ?? []).filter(
      (c) => !c.os || String(c.os).toLowerCase() !== 'linux',
    )
    // Deliberately do NOT auto-select the first computer: the default is the
    // "Select a computer" option (empty value), because these pages onboard
    // machines. The user picks a specific hostname only when they want to check
    // live status for an existing machine.
  } catch {
    /* best-effort */
  }
}

let generateSeq = 0

async function generateScript() {
  const seq = ++generateSeq
  const key = selectionKey.value
  generating.value = true
  genError.value = ''
  try {
    const res = await getWindowsHelper({
      computer: selectedComputer.value || undefined,
      profile: sysmonProfile.value,
      forwarder: forwarder.value,
    })
    if (seq !== generateSeq) return
    generated.value = res
    generatedFor.value = key
  } catch (e) {
    if (seq !== generateSeq) return
    genError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === generateSeq) generating.value = false
  }
}

/** Save the ingest token as ingest.token: the token text only, no newline. */
function downloadIngestToken(token: string) {
  const blob = new Blob([token], { type: 'text/plain' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'ingest.token'
  a.click()
  URL.revokeObjectURL(url)
}

function requestSignIn() {
  window.dispatchEvent(new Event('eh:show-auth'))
}

let laptopSeq = 0

async function loadLaptopScript() {
  const seq = ++laptopSeq
  const profile = sysmonProfile.value
  laptopGenerating.value = true
  laptopError.value = ''
  try {
    const res = await getLaptopScript({ profile })
    if (seq !== laptopSeq) return
    laptopGenerated.value = res
    laptopGeneratedFor.value = profile
  } catch (e) {
    if (seq !== laptopSeq) return
    laptopError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === laptopSeq) laptopGenerating.value = false
  }
}

function downloadLaptop() {
  if (!laptopGenerated.value || laptopStale.value) return
  const blob = new Blob([laptopGenerated.value.script], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = laptopGenerated.value.filename || 'event-horizon-laptop.ps1'
  a.click()
  URL.revokeObjectURL(url)
}

function downloadGenerated() {
  if (!generated.value || setupDownloadBlocked.value) return
  const blob = new Blob([generated.value.script], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = generated.value.filename || 'event-horizon-configure-windows.ps1'
  a.click()
  URL.revokeObjectURL(url)
}

// ---------------------------------------------------------------------------
// WEF client certificate.
//
// OpenWEC authenticates WEF clients with mutual TLS, so every machine needs
// its own certificate. The password is shown once per issuance and kept only
// in component state: never write it to localStorage, a cookie, or the URL.
// ---------------------------------------------------------------------------
const wefFqdn = ref('')
const wefIssuing = ref(false)
const wefError = ref('')
const wefPassword = ref('')
const wefIssuedFor = ref('')
const wefThumbprint = ref('')

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64)
  const buffer = new ArrayBuffer(binary.length)
  const bytes = new Uint8Array(buffer)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

async function downloadWefCert() {
  const fqdn = wefFqdn.value.trim()
  if (!fqdn) {
    wefError.value = "Enter this machine's FQDN first."
    return
  }

  wefIssuing.value = true
  wefError.value = ''
  // A new issuance replaces the previous one; do not leave an old password on
  // screen next to a newly downloaded PFX.
  wefPassword.value = ''
  wefIssuedFor.value = ''
  wefThumbprint.value = ''

  try {
    const res = await issueWefClientCert(fqdn)
    const bytes = base64ToBytes(res.pfx_b64)
    const blob = new Blob([bytes], { type: 'application/x-pkcs12' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${res.hostname || fqdn}.pfx`
    a.click()
    URL.revokeObjectURL(url)

    wefPassword.value = res.password
    wefIssuedFor.value = res.hostname || fqdn
    wefThumbprint.value = res.thumbprint_sha1
  } catch (e) {
    wefError.value = e instanceof Error ? e.message : String(e)
  } finally {
    wefIssuing.value = false
  }
}

function copyText(text: string, key?: string) {
  // navigator.clipboard only exists in secure contexts (HTTPS/localhost).
  // This app is served over plain HTTP, so fall back to the legacy
  // execCommand path via a temporary textarea.
  const fallback = () => {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.top = '-1000px'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      document.body.removeChild(ta)
      return ok
    } catch {
      return false
    }
  }

  const done = () => {
    if (key) {
      copiedKey.value = key
      window.setTimeout(() => {
        if (copiedKey.value === key) copiedKey.value = ''
      }, 1500)
    }
  }

  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).then(
      () => done(),
      () => {
        if (fallback()) done()
      },
    )
  } else if (fallback()) {
    done()
  }
}

const copiedKey = ref('')

// ---------------------------------------------------------------------------
// The ordered actions the operator actually has to take. The setup script does
// the configuration itself; only commands that are genuinely separate from it
// are presented as actions. Commands that already run inside the script carry
// the "included in the script — for reference only" badge.
// ---------------------------------------------------------------------------
interface ActionStep {
  key: string
  title: string
  explanation: string
  command: string
  badge: string
  copyKey: string
  included: boolean
}

const visibleSteps = computed<ActionStep[]>(() => {
  const list: ActionStep[] = [
    {
      key: 'run',
      title: 'Download and run the setup script',
      explanation:
        'Download the script above, open an elevated PowerShell in the folder where it was saved, and run the command below. The script checks every step and prints a final pass or fail summary.',
      command: runCommand.value,
      badge: 'Run this',
      copyKey: 'step-run',
      included: false,
    },
  ]

  if (forwarder.value === 'wef') {
    list.push({
      key: 'ca',
      title: 'Trust the collector certificate (native WEF only)',
      explanation:
        'Native WEF connects to the collector over HTTPS on port 5986, so this host must trust the collector CA. The script downloads and installs it automatically; use this only if that step failed or you are configuring WEF by hand.',
      command: 'certutil -addstore -f Root .\\eventhorizon-ca.pem',
      badge: 'Included in the script — for reference only',
      copyKey: 'step-ca',
      included: true,
    })
  }

  list.push({
    key: 'confirm',
    title: 'Confirm events arrive',
    explanation:
      'Run these checks on the Windows host, or open the Events page filtered to this computer. New rows should appear within a few minutes.',
    command: verifyCommand.value,
    badge: 'Run after the script',
    copyKey: 'step-confirm',
    included: false,
  })

  return list
})

const eventsTarget = computed(() => ({
  path: '/events',
  query: selectedComputer.value ? { computer: selectedComputer.value } : {},
}))
const eventsLabel = computed(() =>
  selectedComputer.value ? `Open Events for ${selectedComputer.value} →` : 'Open Events →',
)

// ---------------------------------------------------------------------------
// Live verification for the optional target computer.
// ---------------------------------------------------------------------------
const verification = ref<SetupVerificationResponse | null>(null)
const verifying = ref(false)
const verifyError = ref('')

async function refreshVerification() {
  verifying.value = true
  verifyError.value = ''
  try {
    // Only check the collector when a specific machine is selected. With the
    // default "Select a computer" option there is no sensible target.
    if (!selectedComputer.value) {
      verification.value = null
      return
    }
    verification.value = await getSetupVerification(selectedComputer.value)
  } catch (e) {
    verifyError.value = e instanceof Error ? e.message : String(e)
  } finally {
    verifying.value = false
  }
}

// Re-check every 30 s while the tab is visible, and once when it becomes
// visible again.
usePollWhileVisible(() => void refreshVerification(), 30000)

onMounted(() => {
  loadComputers()
  refreshVerification()
  generateScript()
  loadLaptopScript()
})

// Changing the target must immediately re-check live status for that machine.
watch(selectedComputer, () => {
  refreshVerification()
})

// Every selector feeds the generated script, so re-fetch on any change. The
// request sequence in generateScript() keeps a slow response from overwriting
// a newer selection.
watch([selectedComputer, sysmonProfile, forwarder], () => {
  generateScript()
})

// The laptop script only embeds the Sysmon profile, but re-fetching on every
// selector change costs nothing and keeps both downloads in step.
watch(sysmonProfile, () => {
  loadLaptopScript()
})

// Do not leave a one-time password visible after switching to another
// forwarder; it belongs only to the WEF card.
watch(forwarder, (value) => {
  if (value !== 'wef') {
    wefPassword.value = ''
    wefError.value = ''
  }
})
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Windows Helper</h1>
        <p class="muted" style="margin: 0">
          Set up a Windows machine to send its event logs to this collector.
        </p>
      </div>
    </div>

    <!-- 1. The single primary action: choose options, download one script. -->
    <Panel>
      <template #head>
        <div>
          <h2>Set up this machine</h2>
          <p class="muted" style="margin: 6px 0 0; max-width: 78ch">
            One script configures Sysmon, audit policy, PowerShell logging and the selected
            forwarder. <strong>Windows agentless</strong> — uses Windows' built-in Event
            Forwarding; no agent is installed on the endpoint. For WEF the script only configures
            Sysmon, audit policy, logging and the subscription, and the collector's OpenWEC sidecar
            receives the forwarded events.
            <strong>NOTE:</strong> This assumes the computer and the event collector are always
            connected — either on the same LAN, or via a VPN technology like WireGuard,
            Tailscale, Pangolin, etc.
          </p>
          <div class="alert alert-info" style="margin: 10px 0 0; max-width: 78ch">
            If you have a <strong>LAPTOP or portable computer</strong>, please use the PowerShell
            LAPTOP script. You will have to run that script when you're connected to forward your
            event logs.
          </div>
        </div>
      </template>
      <div class="stack" style="gap: 16px">
        <div class="form-row">
          <div class="field grow">
            <label for="wh-forwarder">Forwarder</label>
            <select id="wh-forwarder" v-model="forwarder">
              <option v-for="opt in forwarderOptions" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </option>
            </select>
            <p class="forwarder-default-note">
              <strong>Windows agentless is the default.</strong> The other options install a
              third-party forwarder on the Windows machine instead.
            </p>
            <p class="muted field-hint">{{ currentForwarder.description }}</p>
            <p v-if="forwarderPrerequisite" class="prereq">
              <strong>Before you run:</strong> {{ forwarderPrerequisite.text }}
              <a :href="forwarderPrerequisite.href" target="_blank" rel="noopener">
                {{ forwarderPrerequisite.label }}
              </a>
            </p>
          </div>
          <div class="field grow">
            <label for="wh-sysmon">Sysmon profile</label>
            <select id="wh-sysmon" v-model="sysmonProfile">
              <option value="standard">Standard (SwiftOnSecurity v74)</option>
              <option value="hardened">Hardened (+ LSASS / raw-disk rules)</option>
            </select>
            <p class="muted field-hint">{{ profileDescription }}</p>
          </div>
        </div>

        <!-- WEF needs a per-machine client certificate (mutual TLS). The PFX
             and its one-time password come from the collector; the setup
             script consumes both from the folder it is run in. -->
        <div v-if="forwarder === 'wef'" class="wef-cert-card">
          <div class="wef-cert-head">
            <span class="eyebrow-label">WEF certificate — do this before you run the script</span>
            <h3 class="wef-cert-title">Issue this machine's client certificate</h3>
            <p class="muted field-hint" style="margin: 4px 0 0">
              Windows agentless (native WEF) is the default, but OpenWEC authenticates WEF
              clients with mutual TLS. Each machine needs its own certificate signed by this
              collector's CA, or the handshake fails with
              <code class="mono">NoCertificatesPresented</code>. Issue it first, then download the
              setup script.
            </p>
          </div>

          <div class="field">
            <label for="wef-fqdn">Machine FQDN</label>
            <input
              id="wef-fqdn"
              v-model="wefFqdn"
              type="text"
              placeholder="DESKTOP-ABC.example.lan"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
            />
            <p class="muted field-hint">
              On the Windows machine run
              <code class="mono">[System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName</code>
              and paste the result.
            </p>
          </div>

          <div class="row" style="gap: 8px; align-items: center; flex-wrap: wrap">
            <button
              class="btn"
              :disabled="wefIssuing || !wefFqdn.trim()"
              @click="downloadWefCert"
            >
              <span v-if="wefIssuing" class="spinner sm"></span>
              Download client certificate (.pfx)
            </button>
            <span v-if="wefIssuing" class="muted">Issuing…</span>
          </div>

          <div v-if="wefError" class="alert alert-error" role="alert">{{ wefError }}</div>

          <div v-if="wefPassword" class="wef-password">
            <p class="wef-password-warning">
              <strong>shown once</strong> — save it next to the .pfx as
              <code class="mono">wef-client.password</code>. It cannot be retrieved again.
            </p>
            <div class="copy-row">
              <input
                class="wef-password-field mono"
                readonly
                :value="wefPassword"
                aria-label="WEF client certificate password"
              />
              <button class="btn btn-sm" @click="copyText(wefPassword, 'wef-password')">
                {{ copiedKey === 'wef-password' ? 'Copied!' : 'Copy' }}
              </button>
            </div>
            <p class="muted field-hint" style="margin: 0">
              {{ wefIssuedFor }} · thumbprint
              <span class="mono">{{ wefThumbprint }}</span>
            </p>
          </div>

          <ol class="wef-steps">
            <li>Download the <code class="mono">.pfx</code> above — this comes before running the script.</li>
            <li>Save the password as <code class="mono">wef-client.password</code> next to it.</li>
            <li>Download the setup script.</li>
            <li>
              Rename the download to <code class="mono">wef-client.pfx</code>, then put it,
              <code class="mono">wef-client.password</code> and the setup script in the same
              folder.
            </li>
            <li>Run the script as Administrator.</li>
          </ol>
        </div>

        <div v-if="genError" class="alert alert-error" role="alert">
          Could not generate the script: {{ genError }}
          <template v-if="generated">
            The download stays off until a script for the current selection is generated.
          </template>
          <button class="btn btn-sm" style="margin-left: 8px" @click="generateScript">Retry</button>
        </div>

        <div class="row" style="gap: 8px; align-items: center; flex-wrap: wrap">
          <button
            class="btn btn-primary"
            :disabled="generating || setupDownloadBlocked"
            @click="downloadGenerated"
          >
            <span v-if="generating" class="spinner sm"></span>
            Download setup script (.ps1)
          </button>
          <button class="btn" :disabled="!generated || scriptStale" @click="copyText(fullScript, 'script')">
            {{ copiedKey === 'script' ? 'Copied!' : 'Copy script' }}
          </button>
          <span v-if="generating" class="muted">Generating…</span>
        </div>

        <p v-if="forwarder === 'wef'" class="muted token-line">
          Native forwarding does not use the ingest token.
        </p>
        <div v-else-if="setupToken" class="row token-line" style="gap: 8px; align-items: center; flex-wrap: wrap">
          <button
            v-if="setupToken.downloadToken"
            class="btn"
            @click="downloadIngestToken(setupToken.downloadToken)"
          >
            Download ingest.token
          </button>
          <span :class="setupToken.state === 'signed-out' ? 'warn-text' : 'muted'">
            {{ setupToken.text }}
          </span>
          <button
            v-if="setupToken.state === 'signed-out'"
            class="btn btn-sm"
            @click="requestSignIn"
          >
            Sign in
          </button>
        </div>
        <p class="muted download-hint">
          This is the complete script — run it as Administrator.
        </p>

        <div>
          <span class="eyebrow-label">Run it</span>
          <div class="copy-row" style="margin-top: 6px">
            <pre class="code-block">{{ runCommand }}</pre>
            <button class="btn btn-sm" @click="copyText(runCommand, 'run')">
              {{ copiedKey === 'run' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
          <p class="muted field-hint">
            Run in an elevated PowerShell (Administrator), in the folder where you saved the file.
          </p>
        </div>

        <div>
          <span class="eyebrow-label">What this script does</span>
          <ul class="what-list">
            <li>
              Enables the audit policy subcategories for logon, process creation, account
              management and policy change.
            </li>
            <li>
              Turns on command-line auditing so 4688 process-creation events include the command
              line.
            </li>
            <li>Enables PowerShell module and script-block logging (events 4103 and 4104).</li>
            <li>
              Installs or updates Sysmon with the
              <strong>{{ sysmonProfile }}</strong> profile, hash-verified from this collector.
            </li>
            <li>
              Configures
              <strong>{{ generated?.forwarder_name || currentForwarder.label }}</strong>
              forwarding.
            </li>
          </ul>
        </div>
      </div>
    </Panel>

    <!-- 1b. Laptop / portable computer: on demand, no persistence. -->
    <Panel
      title="Laptop / portable computer"
      subtitle="Intermittent connectivity: no agent and no service. Run this script when the machine is online; it remembers where it left off."
    >
      <div class="stack" style="gap: 14px">
        <div class="row" style="gap: 8px; align-items: center; flex-wrap: wrap">
          <button
            class="btn btn-primary"
            :disabled="laptopGenerating || !laptopGenerated || laptopStale"
            @click="downloadLaptop"
          >
            <span v-if="laptopGenerating" class="spinner sm"></span>
            Download laptop script (.ps1)
          </button>
          <span v-if="laptopGenerating" class="muted">Generating…</span>
          <span v-else-if="laptopGenerated" class="muted">
            {{ laptopGenerated.collector_url }} · Sysmon {{ laptopGenerated.profile }}
          </span>
        </div>

        <div v-if="laptopToken" class="row token-line" style="gap: 8px; align-items: center; flex-wrap: wrap">
          <button
            v-if="laptopToken.downloadToken"
            class="btn"
            @click="downloadIngestToken(laptopToken.downloadToken)"
          >
            Download ingest.token
          </button>
          <span :class="laptopToken.state === 'signed-out' ? 'warn-text' : 'muted'">
            {{ laptopToken.text }}
          </span>
          <button
            v-if="laptopToken.state === 'signed-out'"
            class="btn btn-sm"
            @click="requestSignIn"
          >
            Sign in
          </button>
        </div>

        <div v-if="laptopError" class="alert alert-error" role="alert">
          Could not generate the laptop script: {{ laptopError }}
          <button class="btn btn-sm" style="margin-left: 8px" @click="loadLaptopScript">
            Retry
          </button>
        </div>

        <div>
          <span class="eyebrow-label">Run it</span>
          <div class="copy-row" style="margin-top: 6px">
            <pre class="code-block">{{ laptopCommandBlock }}</pre>
            <button class="btn btn-sm" @click="copyText(laptopCommandBlock, 'laptop-run')">
              {{ copiedKey === 'laptop-run' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <ul class="what-list">
          <li>
            Forwards everything since the last run (default lookback 7 days on the first run).
          </li>
          <li>
            Exits without changing state if the collector is unreachable, so an offline run never
            skips events.
          </li>
          <li><code class="mono">-WhatIf</code> to preview what would be sent, sending nothing.</li>
          <li><code class="mono">-ResetCursor</code> to move the cursor aside and start over.</li>
        </ul>

        <p class="muted" style="margin: 0">
          Nothing is installed: no service, no scheduled task, no startup entry. This machine will
          not report again until you run the script while connected. Run it from an elevated
          PowerShell - the Security channel requires Administrator.
        </p>
      </div>
    </Panel>

    <!-- 2. The ordered actions, with commands the script already runs marked. -->
    <Panel
      title="Steps"
      subtitle="Do these in order. The script performs the configuration; only the commands marked “Run this” or “Run after the script” need to be run separately."
    >
      <div class="stack" style="gap: 16px">
        <div v-for="(step, i) in visibleSteps" :key="step.key" class="step-card">
          <div class="row" style="gap: 10px; align-items: center; flex-wrap: wrap">
            <span class="step-num">{{ i + 1 }}</span>
            <h3 class="step-title">{{ step.title }}</h3>
            <span class="step-badge" :class="step.included ? 'step-badge-ref' : 'step-badge-run'">
              {{ step.badge }}
            </span>
          </div>
          <p style="margin: 0">{{ step.explanation }}</p>

          <p v-if="step.key === 'ca'" class="muted" style="margin: 0">
            <a :href="caUrl" download="eventhorizon-ca.pem">Download the collector CA</a>
            (the script does this automatically).
          </p>

          <div class="copy-row">
            <pre class="code-block">{{ step.command }}</pre>
            <button class="btn btn-sm" @click="copyText(step.command, step.copyKey)">
              {{ copiedKey === step.copyKey ? 'Copied!' : 'Copy' }}
            </button>
          </div>

          <div v-if="step.key === 'confirm'" class="stack" style="gap: 10px">
            <div class="field" style="max-width: 26rem">
              <label for="wh-comp">Check a computer's live status (optional)</label>
              <select id="wh-comp" v-model="selectedComputer">
                <option value="">— Select a computer —</option>
                <option v-for="c in computers" :key="c.id" :value="c.hostname">
                  {{ c.hostname }}
                </option>
              </select>
            </div>
            <div class="row" style="gap: 8px; align-items: center; flex-wrap: wrap">
              <button
                class="btn btn-sm"
                :disabled="verifying || !selectedComputer"
                @click="refreshVerification"
              >
                <span v-if="verifying" class="spinner sm"></span>
                {{ verifying ? 'Checking…' : 'Refresh status' }}
              </button>
              <span v-if="selectedComputer && verification?.found" class="muted">
                <strong class="mono">{{ verification.computer }}</strong> is
                <span :class="verification.online ? 'ok-text' : 'warn-text'">
                  {{ verification.online ? 'online' : 'offline' }}
                </span>
                <span v-if="verification.total_events != null">
                  · {{ verification.total_events.toLocaleString() }} events
                </span>
              </span>
              <span v-else-if="selectedComputer" class="muted">
                No collector data for <strong class="mono">{{ selectedComputer }}</strong> yet.
              </span>
            </div>
            <div v-if="verifyError" class="alert alert-error" role="status">{{ verifyError }}</div>
            <RouterLink :to="eventsTarget" class="btn btn-sm" style="align-self: flex-start">
              {{ eventsLabel }}
            </RouterLink>
          </div>
        </div>
      </div>
    </Panel>

    <!-- 3. Exactly one script view, closed by default. -->
    <details class="details-block">
      <summary>Preview generated script</summary>
      <div v-if="generating" class="empty-state" style="margin-top: 10px">
        <span class="empty-title">Generating…</span>
      </div>
      <div v-else-if="generated" class="stack" style="gap: 10px; margin-top: 10px">
        <div v-if="scriptStale" class="alert alert-warn" style="margin: 0">
          Stale: this script was generated for an earlier selection, not the one above.
        </div>
        <dl class="kv">
          <dt>Computer</dt><dd class="mono">{{ generated.computer || '—' }}</dd>
          <dt>Profile</dt><dd class="mono">{{ generated.profile }}</dd>
          <dt>Forwarder</dt><dd class="mono">{{ generated.forwarder }}</dd>
          <dt>Ingest URL</dt><dd class="mono">{{ generated.ingest_url }}</dd>
          <dt>Ingest token</dt>
          <dd>
            {{
              generated.forwarder === 'wef'
                ? 'Not used by native forwarding'
                : ingestTokenView(generated).text
            }}
          </dd>
        </dl>
        <div class="copy-row">
          <pre class="code-block" style="max-height: 420px; overflow: auto">{{ generated.script }}</pre>
          <button class="btn btn-sm" :disabled="scriptStale" @click="copyText(generated.script, 'script')">
            {{ copiedKey === 'script' ? 'Copied!' : 'Copy' }}
          </button>
        </div>
      </div>
      <div v-else class="empty-state" style="margin-top: 10px">
        <span class="empty-title">No script generated yet</span>
        <span class="empty-body">
          Pick a forwarder and Sysmon profile above. The script is generated automatically.
        </span>
      </div>
    </details>

    <!-- 4. Manual reference, kept collapsed so it does not compete with the action. -->
    <details class="details-block">
      <summary>Advanced: audit policy reference</summary>
      <div class="stack" style="gap: 16px; margin-top: 10px">
        <p style="margin: 0">
          Windows auditing uses <strong>categories</strong> and <strong>subcategories</strong>.
          Commands must target a subcategory — passing a category name (for example
          <code class="mono">"Account Logon"</code> or <code class="mono">"Account Management"</code>)
          fails with <strong>Error 0x00000057: The parameter is incorrect</strong>.
        </p>
        <p class="muted" style="margin: 0">
          The setup script already sets these correctly. Use this block only if you are configuring
          auditing by hand.
        </p>

        <div>
          <span class="eyebrow-label">Recommended baseline</span>
          <div class="copy-row" style="margin-top: 6px">
            <pre class="code-block">{{ auditBaseline }}</pre>
            <button class="btn btn-sm" @click="copyText(auditBaseline, 'audit-baseline')">
              {{ copiedKey === 'audit-baseline' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <div>
          <span class="eyebrow-label">Existing hosts: stop 5156 noise</span>
          <p style="margin: 6px 0">
            A host configured by an older helper may still audit every allowed connection
            (5156) and port bind (5158). Keep blocked connections (5157) but stop the flood:
          </p>
          <div class="copy-row">
            <pre class="code-block">{{ wfpRemediation }}</pre>
            <button class="btn btn-sm" @click="copyText(wfpRemediation, 'audit-wfp')">
              {{ copiedKey === 'audit-wfp' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
          <p class="muted" style="margin: 6px 0 0">
            This stops new events. Rows already stored stay until purged; the collector's
            <code class="mono">POST /api/v1/events/purge</code> endpoint removes them
            (see docs/CONFIGURATION.md).
          </p>
        </div>

        <div>
          <span class="eyebrow-label">Command-line auditing (4688)</span>
          <p style="margin: 6px 0">
            4688 process-creation events carry no command line until this registry value is set:
          </p>
          <div class="copy-row">
            <pre class="code-block">{{ cmdlineAudit }}</pre>
            <button class="btn btn-sm" @click="copyText(cmdlineAudit, 'audit-cmdline')">
              {{ copiedKey === 'audit-cmdline' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <div>
          <span class="eyebrow-label">Verification</span>
          <div class="copy-row" style="margin-top: 6px">
            <pre class="code-block">{{ auditVerify }}</pre>
            <button class="btn btn-sm" @click="copyText(auditVerify, 'audit-verify')">
              {{ copiedKey === 'audit-verify' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <details class="details-block">
          <summary>Troubleshooting</summary>
          <div class="data-table-wrap" style="margin-top: 10px">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Symptom</th>
                  <th>Cause</th>
                  <th>Fix</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><code class="mono">Error 0x00000057: The parameter is incorrect</code></td>
                  <td>a category name was passed to <code class="mono">/subcategory:</code></td>
                  <td>use <code class="mono">/category:</code> or one of its subcategories (see block above)</td>
                </tr>
                <tr>
                  <td><code class="mono">Access is denied</code></td>
                  <td>PowerShell not elevated</td>
                  <td>run as Administrator</td>
                </tr>
                <tr>
                  <td><code class="mono">The specified subcategory is invalid</code></td>
                  <td>typo or localized name</td>
                  <td><code class="mono">auditpol /list /subcategory:* /v</code> to see exact names</td>
                </tr>
                <tr>
                  <td>Settings revert after a while</td>
                  <td>domain GPO manages Advanced Audit Policy</td>
                  <td>re-check after <code class="mono">gpupdate /force</code>; change the GPO instead</td>
                </tr>
                <tr>
                  <td>No 4688 events</td>
                  <td>Process Creation auditing off, or no command line</td>
                  <td>enable the subcategory + the registry value above</td>
                </tr>
                <tr>
                  <td><code class="mono">sc query Sysmon64</code> prints nothing, but Services shows Sysmon64</td>
                  <td>PowerShell aliases <code class="mono">sc</code> to <code class="mono">Set-Content</code></td>
                  <td>use <code class="mono">sc.exe query Sysmon64</code> or <code class="mono">Get-Service Sysmon64</code></td>
                </tr>
              </tbody>
            </table>
          </div>
        </details>
      </div>
    </details>

    <!-- 5. WEF-only diagnostics. Collapsed by default and deliberately kept
         out of the normal setup path: this is a read-only triage tool. -->
    <details v-if="forwarder === 'wef'" class="details-block" data-testid="wef-diagnostics">
      <summary>Advanced: WEF diagnostics</summary>
      <div class="stack" style="gap: 16px; margin-top: 10px">
        <p style="margin: 0">
          Run this on the Windows machine when WEF is configured but no events arrive. It reports
          the services, the forwarding and collector channels that actually exist, the
          <code class="mono">SubscriptionManager</code> policy, the client certificate, the
          trusted collector CA, reachability on 5986, and recent WinRM and forwarding events.
        </p>
        <p class="muted" style="margin: 0">
          A missing channel is not the same as an empty channel. The diagnostics list every
          candidate name instead of assuming one, because WEF uses different channels on the
          source and on the collector, and older builds use different names again.
        </p>

        <div>
          <span class="eyebrow-label">Diagnostic script</span>
          <div class="copy-row" style="margin-top: 6px">
            <pre class="code-block" style="max-height: 420px; overflow: auto">{{ wefDiagnosticsScript }}</pre>
            <button class="btn btn-sm" @click="copyText(wefDiagnosticsScript, 'wef-diag-script')">
              {{ copiedKey === 'wef-diag-script' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <div>
          <span class="eyebrow-label">Enable the source-side channel</span>
          <p style="margin: 6px 0">
            This only works when the channel exists. If it is absent, run
            <code class="mono">wecutil qc /q</code> first; on older builds the source-side channel
            is <code class="mono">Microsoft-Windows-Eventlog-ForwardingPlugin/Operational</code>.
          </p>
          <div class="copy-row">
            <pre class="code-block">{{ wefEnableChannelCommand }}</pre>
            <button
              class="btn btn-sm"
              @click="copyText(wefEnableChannelCommand, 'wef-diag-enable')"
            >
              {{ copiedKey === 'wef-diag-enable' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <div>
          <span class="eyebrow-label">Query the source-side log</span>
          <p class="muted" style="margin: 6px 0">
            Uses the current channel name and falls back to the older name when it is absent.
          </p>
          <div class="copy-row">
            <pre class="code-block">{{ wefLogQueryCommand }}</pre>
            <button class="btn btn-sm" @click="copyText(wefLogQueryCommand, 'wef-diag-log')">
              {{ copiedKey === 'wef-diag-log' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <div>
          <span class="eyebrow-label">After changing the subscription policy</span>
          <p style="margin: 6px 0">
            <code class="mono">Wecsvc</code> and WinRM cache the old policy and client state.
            After editing the policy, force a refresh, restart both services, then wait
            60–90 seconds before checking the forwarding log again.
          </p>
          <div class="copy-row">
            <pre class="code-block">{{ wefPolicyRefreshCommand }}</pre>
            <button
              class="btn btn-sm"
              @click="copyText(wefPolicyRefreshCommand, 'wef-diag-refresh')"
            >
              {{ copiedKey === 'wef-diag-refresh' ? 'Copied!' : 'Copy' }}
            </button>
          </div>
        </div>

        <div>
          <span class="eyebrow-label">Reading the output</span>
          <div class="data-table-wrap" style="margin-top: 10px">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Output</th>
                  <th>Meaning</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><code class="mono">Wecsvc</code> missing or <code class="mono">Stopped</code></td>
                  <td>Event Collector role not configured, or the service is stopped</td>
                  <td>
                    Run the generated setup script (it runs <code class="mono">wecutil qc</code>),
                    or <code class="mono">Start-Service Wecsvc</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code class="mono">Microsoft-Windows-Forwarding/Operational</code> present,
                    0 records
                  </td>
                  <td>No outbound forwarding attempt has been logged yet</td>
                  <td>
                    Not a fault by itself. Finish the policy and certificate steps, restart the
                    services, and re-check after 60–90 seconds
                  </td>
                </tr>
                <tr>
                  <td>
                    <code class="mono">Microsoft-Windows-Eventlog-ForwardingPlugin/Operational</code>
                    absent
                  </td>
                  <td>Older or collector-side channel name; absent on many current builds</td>
                  <td>
                    Not a fault. Current source-side events are in
                    <code class="mono">Microsoft-Windows-Forwarding/Operational</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code class="mono">Microsoft-Windows-EventCollector/Operational</code> or
                    <code class="mono">ForwardedEvents</code> absent or empty
                  </td>
                  <td>
                    Event Collector role not configured here, or this machine is a pure source
                  </td>
                  <td>
                    Expected on a source-only machine. On a collector, run
                    <code class="mono">wecutil qc</code> and configure a subscription
                  </td>
                </tr>
                <tr>
                  <td>No certificate in <code class="mono">LocalMachine\My</code></td>
                  <td>Client certificate not installed</td>
                  <td>
                    Download the <code class="mono">.pfx</code> and password from the WEF
                    certificate card, then re-run the setup script
                  </td>
                </tr>
                <tr>
                  <td>Certificate present but <code class="mono">HasPrivateKey: False</code></td>
                  <td>PFX imported without its private key</td>
                  <td>
                    Re-import with <code class="mono">Import-PfxCertificate</code> from the
                    <code class="mono">.pfx</code>, not just the <code class="mono">.cer</code>
                  </td>
                </tr>
                <tr>
                  <td>Private-key ACL lacks <code class="mono">NETWORK SERVICE</code></td>
                  <td>
                    <code class="mono">Wecsvc</code> runs as Network Service and cannot use the
                    certificate for mutual TLS
                  </td>
                  <td>
                    <code class="mono">icacls "&lt;keypath&gt;" /grant "NETWORK SERVICE:R"</code>,
                    then restart <code class="mono">Wecsvc</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code class="mono">SubscriptionManager</code> policy missing
                    <code class="mono">IssuerCA=</code>
                  </td>
                  <td>Windows cannot select the client certificate</td>
                  <td>
                    Re-run the setup script, or append
                    <code class="mono">,IssuerCA=&lt;CA SHA-1&gt;</code> to the policy value
                  </td>
                </tr>
                <tr>
                  <td>
                    <code class="mono">SubscriptionManager</code> entry names a host other than
                    <code class="mono">&lt;expected host&gt;</code>
                  </td>
                  <td>Stale policy, or <code class="mono">Wecsvc</code> has not re-read it</td>
                  <td>
                    <code class="mono">gpupdate /force</code>, restart
                    <code class="mono">Wecsvc</code> and WinRM, wait 60–90 seconds, then re-run
                    the diagnostics
                  </td>
                </tr>
                <tr>
                  <td><code class="mono">Event 105</code> / <code class="mono">2150859046</code></td>
                  <td>
                    WinRM could not reach the subscription manager: wrong address, blocked 5986,
                    or TLS rejected
                  </td>
                  <td>
                    Compare the URL in the message with the current policy; check reachability
                    and certificate trust
                  </td>
                </tr>
                <tr>
                  <td><code class="mono">TcpTestSucceeded: False</code></td>
                  <td>Network path to the collector on 5986 is blocked</td>
                  <td>
                    Check the VLAN and firewall between this host and the collector on port 5986
                  </td>
                </tr>
                <tr>
                  <td>WinRM log shows 401/403 or certificate errors</td>
                  <td>Certificate not trusted by the collector, or the wrong EKU</td>
                  <td>
                    Re-issue the certificate from the Helper; confirm it is CA-signed with
                    <code class="mono">clientAuth</code>
                  </td>
                </tr>
                <tr>
                  <td>Forwarding log shows subscription errors</td>
                  <td>Collector is not serving a matching subscription</td>
                  <td>Check the collector's OpenWEC subscription and its logs</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </details>
  </div>
</template>

<style scoped>
.field-hint {
  margin: 6px 0 0;
  font-size: 0.75rem;
  line-height: 1.35;
}

.forwarder-default-note {
  margin: 6px 0 0;
  font-size: 0.75rem;
  line-height: 1.35;
}

.download-hint {
  margin: -8px 0 0;
  font-size: 0.78rem;
}

.token-line {
  margin: 0;
  font-size: 0.8rem;
}

.prereq {
  margin: 8px 0 0;
  padding: 6px 9px;
  border-radius: 6px;
  background: rgba(234, 179, 8, 0.1);
  border: 1px solid rgba(234, 179, 8, 0.28);
  font-size: 0.75rem;
  line-height: 1.4;
}

.wef-cert-card {
  border: 1px solid rgba(96, 165, 250, 0.35);
  border-radius: 10px;
  background: rgba(59, 130, 246, 0.06);
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.wef-cert-head {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.wef-cert-title {
  margin: 0;
  font-size: 0.95rem;
}

.wef-password {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: 8px;
  border: 1px solid rgba(234, 179, 8, 0.35);
  background: rgba(234, 179, 8, 0.08);
}

.wef-password-warning {
  margin: 0;
  font-size: 0.78rem;
  line-height: 1.4;
  color: var(--warn, #fbbf24);
}

.wef-password-field {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 0.85rem;
}

.wef-steps {
  margin: 0;
  padding-left: 20px;
  font-size: 0.82rem;
  line-height: 1.5;
}

.wef-steps li + li {
  margin-top: 2px;
}

.what-list {
  margin: 8px 0 0;
  padding-left: 20px;
  line-height: 1.55;
}

.what-list li + li {
  margin-top: 4px;
}

.step-card {
  border: 1px solid var(--border, rgba(148, 163, 184, 0.25));
  border-radius: 10px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.step-num {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border-radius: 999px;
  background: rgba(59, 130, 246, 0.18);
  color: var(--accent, #60a5fa);
  font-size: 0.78rem;
  font-weight: 700;
  flex: none;
}

.step-title {
  margin: 0;
  font-size: 1rem;
}

.step-badge {
  font-size: 0.7rem;
  padding: 2px 8px;
  border-radius: 999px;
  font-weight: 600;
  letter-spacing: 0.01em;
}

.step-badge-run {
  background: rgba(34, 197, 94, 0.14);
  color: var(--ok, #4ade80);
}

.step-badge-ref {
  background: rgba(234, 179, 8, 0.14);
  color: var(--warn, #facc15);
}
</style>

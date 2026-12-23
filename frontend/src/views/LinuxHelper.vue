<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import {
  createIngestKey,
  deleteIngestKey,
  getComputers,
  getIngestKeys,
  getLinuxHelper,
  getSetupVerification,
  UnauthorizedError,
} from '@/api'
import type {
  ComputerResponse,
  IngestKey,
  LinuxConfigResponse,
  SetupVerificationResponse,
} from '@/types'
import Panel from '@/components/Panel.vue'
import Tabs from '@/components/Tabs.vue'
import StatusPill from '@/components/StatusPill.vue'
import EmptyState from '@/components/EmptyState.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import { usePollWhileVisible } from '@/composables/usePollWhileVisible'
import { fmtTime } from '@/composables/useTimezone'
import { collectorBaseUrl } from '@/utils/collector'
import { ingestTokenView } from '@/utils/ingestToken'

const computers = ref<ComputerResponse[]>([])
const selectedComputer = ref('')
const profile = ref<'baseline' | 'investigate'>('baseline')

const keys = ref<IngestKey[]>([])
const keysEnvTokenSet = ref(true)
const keysLoading = ref(true)
const keysError = ref('')
const revealed = ref<Record<number, boolean>>({})
const keysWarning = computed(() => keys.value.length > 0 && !keysEnvTokenSet.value)
// Linux computers the key list has never seen use a key. `keys[].computer`
// is filled on first ingest, so a freshly generated script shows here as
// unkeyed until the host ships its first event.
const keyedHosts = computed(
  () =>
    new Set(
      keys.value
        .map((k) => k.computer)
        .filter((name): name is string => !!name),
    ),
)
const unkeyedLinux = computed(() =>
  computers.value.filter((c) => !keyedHosts.value.has(c.hostname)),
)

const steps = ref([
  {
    key: 'journald',
    title: 'Persistent journald',
    done: false,
    status: 'pending' as 'verified' | 'partial' | 'pending',
    detail: '',
    explanation:
      'journald is systemd\u2019s logging service and is always running on modern Ubuntu. By default its logs live in RAM and vanish on reboot. Enabling persistent storage puts them on disk so the shipper can replay what happened before a crash and so Event Horizon can retrieve history across reboots.',
    command: `# Persistent journal storage (survives reboots)
sudo mkdir -p /var/log/journal
sudo systemd-tmpfiles --create --prefix /var/log/journal
# Cap the journal at 10G and keep rate limits sane
sudo sed -i 's/^#\\?Storage=.*/Storage=persistent/' /etc/systemd/journald.conf
sudo sed -i 's/^#\\?SystemMaxUse=.*/SystemMaxUse=10G/' /etc/systemd/journald.conf
sudo sed -i 's/^#\\?RateLimitIntervalSec=.*/RateLimitIntervalSec=5s/' /etc/systemd/journald.conf
sudo sed -i 's/^#\\?RateLimitBurst=.*/RateLimitBurst=10000/' /etc/systemd/journald.conf
sudo systemctl restart systemd-journald
# Verify
journalctl --disk-usage`,
    verify: `systemctl is-active systemd-journald
# Expected: active
test -d /var/log/journal && echo "persistent: yes" || echo "persistent: no"
# Expected: persistent: yes`,
  },
  {
    key: 'snoopy',
    title: 'Install snoopy (command logging)',
    done: false,
    status: 'pending' as 'verified' | 'partial' | 'pending',
    detail: '',
    explanation:
      'Snoopy is the Linux equivalent of Sysmon process-creation logging (Windows Event 4688). It hooks exec via /etc/ld.so.preload and writes one journal/syslog line per command with the user, working directory, and full command line. Snoopy is only installed in full mode on Debian/Ubuntu and derivatives. On Arch/CachyOS/Fedora the helper automatically uses journald-only mode and skips this step entirely. Trade-off: journald alone already covers service, auth, kernel, and audit events without a preload hook; snoopy adds command lines but only sees dynamically linked programs. Statically linked binaries and confined snap applications do not load libsnoopy.so, so they will not appear in snoopy output.',
    command: `# Debian/Ubuntu only. The generated script does this automatically;
# on Arch/CachyOS/Fedora (and with --journald-only) it is skipped.
sudo apt-get update
sudo apt-get install -y snoopy

# Enable the preload hook. On Ubuntu/Debian the package does NOT add
# libsnoopy.so to /etc/ld.so.preload automatically — enable it through the
# package's own debconf switch (upgrade-safe):
echo 'snoopy snoopy/install-ld-preload boolean true' | sudo debconf-set-selections
sudo dpkg-reconfigure --frontend=noninteractive snoopy

# Verify the preload hook is now active:
cat /etc/ld.so.preload
# Expected: a line containing libsnoopy.so

# Baseline config lives in /etc/snoopy.ini. To log only what matters
# (drop the snoopy/spawn noise), review and edit that file.`,
    verify: `cat /etc/ld.so.preload | grep libsnoopy
# Expected: a path containing libsnoopy.so
# Then open a NEW shell/login and run a command; it should appear via:
journalctl -t snoopy -n 5
# Expected: entries like [uid:1000 …] user: command`,
  },
  {
    key: 'sources',
    title: 'Enable useful journal sources',
    done: false,
    status: 'pending' as 'verified' | 'partial' | 'pending',
    detail: '',
    explanation:
      'Beyond snoopy, a few native journal sources are worth having on: sshd/sshd-session auth events, sudo and su via the auth facility, and kernel messages. These cost nothing and give the investigator authentication and privilege-escalation context. The generated script also enables auditd when it is installed but neither active nor enabled, and records that so --uninstall turns it back off; auditd that was already active or enabled is left alone.',
    command: `# Auth/sshd events already land in the journal on Ubuntu.
# Ensure the kernel + auth facilities are not filtered out:
sudo systemctl enable --now systemd-journald

# Install auditd for kernel/system-call auditing (optional but recommended)
sudo apt-get install -y auditd
sudo systemctl enable --now auditd

# Watch what actually arrives:
sudo journalctl -f -t sshd -t sudo`,
    verify: `sudo journalctl -t sshd -n 3
# Expected: recent sshd auth lines (Accepted/Connection)
sudo journalctl -t sudo -n 3
# Expected: sudo invocation lines`,
  },
  {
    key: 'shipper',
    title: 'Install the Event Horizon journald shipper',
    done: false,
    status: 'pending' as 'verified' | 'partial' | 'pending',
    detail: '',
    explanation:
      'The shipper is a small systemd service that tails journald as JSON, maps entries onto the Event Horizon event envelope (source_type=linux_journald, unit, comm, uid, gid, exe…) and POSTs them to the collector. It flushes every EH_INTERVAL seconds (2s default) as well as at EH_BATCH, so a quiet host still ships, and keeps a cursor so nothing is lost between restarts. The shipper is distro-agnostic: it works the same on Debian, Arch, and Fedora.',
    command: `# One-shot: generate a script pre-filled with YOUR collector + token
# 1. Open Event Horizon -> Linux Helper
# 2. Press "Generate Script" and download event-horizon-configure-linux.sh
# 3. Copy it to the Linux machine and run:
sudo bash event-horizon-configure-linux.sh

# Optional: keep a log without losing the script's exit code. A plain
# pipe into tee would report tee's status, not the script's:
sudo bash event-horizon-configure-linux.sh 2>&1 | tee eh-setup.log; echo "exit=\${PIPESTATUS[0]}"

# On Arch/CachyOS/Fedora the script automatically selects journald-only
# mode. To force it on Debian/Ubuntu as well:
sudo bash event-horizon-configure-linux.sh --journald-only

# That script installs /opt/event-horizon-linux/ship-journal.py and a
# systemd unit named eventhorizon-ship-journal.service, then enables it.`,
    verify: `systemctl is-active eventhorizon-ship-journal.service
# Expected: active
sudo journalctl -u eventhorizon-ship-journal.service -n 20
# Expected: no errors; if the collector is up, batches are POSTed
# Collector-side check (this API uses admin auth; substitute a real token):
curl -s -H "Authorization: Bearer <admin-token>" \\
  "${collectorBaseUrl()}/api/v1/events?source_type=linux_journald&os=linux&limit=5"
# Expected: JSON with events and total > 0 for this host`,
  },
  {
    key: 'verify',
    title: 'Verify setup',
    done: false,
    status: 'pending' as 'verified' | 'partial' | 'pending',
    detail: '',
    explanation:
      'Confirm each component is running and that Linux events are arriving at the collector. This step checks both the local machine state and the collector side.',
    command: `# Local verification
systemctl is-active systemd-journald
systemctl is-active eventhorizon-ship-journal.service
cat /etc/ld.so.preload | grep libsnoopy
journalctl -t snoopy -n 3
journalctl -t sshd -n 3

# The generated script already proved end-to-end delivery: it posts one
# synthetic event with the same URL/token as the shipper and exits non-zero
# unless the collector reports inserted >= 1.
#
# Collector-side: open the Event Horizon dashboard and confirm this Linux host
# shows as a computer with a rising event count and rows tagged linux_journald.

# Uninstall / rollback (stops the unit, removes env/opt/state, restores
# journald.conf, removes snoopy + preload line on Debian):
sudo bash event-horizon-configure-linux.sh --uninstall`,
    verify: `# Expected: all services active, snoopy preload present on Debian,
# recent journal lines, and the Linux host visible in the Event Horizon UI
# with events tagged linux_*.
#
# Note: the collector drops a short list of known-noise units (the shipper's
# own log lines, systemd housekeeping units, per-session management), so the
# UI can show fewer rows than the journal. Nothing else is merged or dropped.`,
  },
])

const stepTabs = computed(() =>
  steps.value.map((s, i) => ({ key: s.key, label: `${i + 1}. ${s.title}` })),
)
const activeStep = ref(steps.value[0].key)

const activeStepIndex = computed(() => steps.value.findIndex((s) => s.key === activeStep.value))
const activeStepData = computed(() => steps.value[activeStepIndex.value])

const generated = ref<LinuxConfigResponse | null>(null)
const generating = ref(false)
const genError = ref('')
// The selection `generated` was made for. After the selectors change, or a
// regeneration fails, the script on hand is stale and cannot be downloaded.
const generatedFor = ref('')
const selectionKey = computed(() => [selectedComputer.value, profile.value].join('|'))
const scriptStale = computed(
  () => generated.value !== null && generatedFor.value !== selectionKey.value,
)
// Ingest token status (see utils/ingestToken.ts). The Linux script embeds
// the token, so a signed-out caller gets a script without the token it
// needs, which is not offered for download.
const tokenView = computed(() => (generated.value ? ingestTokenView(generated.value) : null))
const downloadBlocked = computed(
  () => !generated.value || scriptStale.value || !!tokenView.value?.blockScriptDownload,
)

const ingestUrl = computed(() => `${collectorBaseUrl()}/api/v1/events/ingest`)

const completeCount = computed(() => steps.value.filter((s) => s.status === 'verified').length)

async function loadComputers() {
  try {
    const res = await getComputers()
    // This page onboards Linux machines, so only list Linux hosts. Windows
    // machines belong on the Windows Helper page.
    computers.value = (res.items ?? []).filter(
      (c) => c.os && String(c.os).toLowerCase() === 'linux',
    )
    // Deliberately do NOT auto-select the first computer: the default is the
    // "New / unenrolled computer" option (empty value), because these pages
    // onboard machines. The user picks a specific hostname only if they want
    // to anchor the generated script / verification to an existing machine.
  } catch {
    /* best-effort */
  }
}

let keysSeq = 0

async function loadKeys() {
  const seq = ++keysSeq
  keysLoading.value = true
  keysError.value = ''
  try {
    const res = await getIngestKeys()
    if (seq !== keysSeq) return
    keys.value = res.items ?? []
    keysEnvTokenSet.value = res.env_token_set !== false
  } catch (e) {
    if (seq !== keysSeq) return
    keysError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === keysSeq) keysLoading.value = false
  }
}

function toggleReveal(id: number) {
  revealed.value = { ...revealed.value, [id]: !revealed.value[id] }
}

async function removeKey(k: IngestKey) {
  const where = k.computer ? ` used by ${k.computer}` : ''
  if (
    !window.confirm(
      `Delete ingest key #${k.id}${where}? Any machine still sending it will be rejected ` +
        'with 401 on its next ingest.',
    )
  ) {
    return
  }
  keysError.value = ''
  try {
    await deleteIngestKey(k.id)
    const next = { ...revealed.value }
    delete next[k.id]
    revealed.value = next
    await loadKeys()
  } catch (e) {
    keysError.value = e instanceof Error ? e.message : String(e)
  }
}

// Only the latest request may land, so a slow answer cannot replace the
// script for a newer selection.
let generateSeq = 0

async function generateScript() {
  const seq = ++generateSeq
  const key = selectionKey.value
  generating.value = true
  genError.value = ''
  let created: IngestKey | null = null
  try {
    try {
      created = await createIngestKey({ quietUnauthorized: true })
    } catch (e) {
      if (!(e instanceof UnauthorizedError)) throw e
      // Signed out: preview only; the public helper route is called without
      // minting or embedding a key.
    }
    if (seq !== generateSeq) {
      if (created) {
        try {
          await deleteIngestKey(created.id)
        } catch {
          /* best effort */
        }
      }
      return
    }
    const params = {
      computer: selectedComputer.value || undefined,
      profile: profile.value,
    }
    let res: LinuxConfigResponse
    try {
      res = created
        ? await getLinuxHelper({ ...params, key_id: created.id })
        : await getLinuxHelper(params)
    } catch (e) {
      if (created) {
        try {
          await deleteIngestKey(created.id)
        } catch {
          /* best effort */
        }
        await loadKeys()
      }
      throw e
    }
    if (seq !== generateSeq) return
    generated.value = res
    generatedFor.value = key
    await loadKeys()
  } catch (e) {
    if (seq !== generateSeq) return
    genError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === generateSeq) generating.value = false
  }
}

function requestSignIn() {
  window.dispatchEvent(new Event('eh:show-auth'))
}

function downloadGenerated() {
  if (!generated.value || downloadBlocked.value) return
  const blob = new Blob([generated.value.script], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = generated.value.filename || 'event-horizon-configure-linux.sh'
  a.click()
  URL.revokeObjectURL(url)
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
// Auto-verification: poll the collector for live evidence per step.
// ---------------------------------------------------------------------------
const verification = ref<SetupVerificationResponse | null>(null)
const verifying = ref(false)
const verifyError = ref('')
// The computer hostname the current `verification` was fetched for. This lets
// the template show an accurate "checking X" line and a honest empty state
// when nothing / a not-yet-found host is selected.
const verifiedFor = ref<string | null>(null)

async function refreshVerification() {
  verifying.value = true
  verifyError.value = ''
  try {
    // Only check the collector when a specific machine is selected. With the
    // default "New / unenrolled computer" option there is no sensible target,
    // and falling back to "most recent host" would surface the wrong machine
    // (e.g. a Windows host on the Linux page).
    if (!selectedComputer.value) {
      verification.value = null
      verifiedFor.value = null
      for (const step of steps.value) {
        step.status = 'pending'
        step.done = false
        step.detail = ''
      }
      return
    }
    const res = await getSetupVerification(selectedComputer.value)
    verification.value = res
    verifiedFor.value = res.computer ?? null
    if (res.found && res.steps?.length) {
      const byKey = new Map(res.steps.map((s) => [s.key, s]))
      for (const step of steps.value) {
        const v = byKey.get(step.key)
        if (v) {
          step.status = v.status
          step.detail = v.detail || ''
          step.done = v.status === 'verified'
        }
      }
    } else {
      // Target not found (e.g. brand-new hostname): keep every step at its
      // default "pending" so the UI does not pretend to verify something that
      // has no evidence yet.
      for (const step of steps.value) {
        step.status = 'pending'
        step.done = false
        step.detail = ''
      }
    }
  } catch (e) {
    verifyError.value = e instanceof Error ? e.message : String(e)
  } finally {
    verifying.value = false
  }
}

// Re-check every 30 s while the tab is visible, and once when it becomes
// visible again. Ingest keys and the computer list refresh on the same poll
// so a key's machine column fills in and the unkeyed-host warning clears
// after the Linux host starts shipping.
usePollWhileVisible(() => {
  void refreshVerification()
  void loadKeys()
  void loadComputers()
}, 30000)

onMounted(() => {
  loadComputers()
  refreshVerification()
  void loadKeys()
})

// Changing the target must immediately re-check the steps for that machine —
// the dropdown previously had no visible effect on the Steps section.
watch(selectedComputer, () => {
  refreshVerification()
})
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Linux Helper</h1>
        <p class="muted" style="margin: 0">
          Step-by-step configuration to monitor a Linux machine — Debian/Ubuntu with snoopy,
          Arch/CachyOS/Fedora journald-only
        </p>
      </div>
      <div class="spacer"></div>
      <button class="btn btn-primary" :disabled="generating" @click="generateScript">
        <span v-if="generating" class="spinner sm"></span>
        Generate Script
      </button>
    </div>

    <div v-if="genError" class="alert alert-error" role="alert">
      Could not generate the script: {{ genError }}
    </div>

    <div class="alert alert-info">
      These steps run <strong>on the Linux machine</strong> and require sudo.
      The collector address is auto-filled:
      <code class="mono">{{ ingestUrl }}</code>
    </div>

    <div class="alert alert-info">
      <strong>Supported distros.</strong>
      <strong>Debian / Ubuntu</strong> (and derivatives): persistent journald, snoopy
      command-execution logging, and the shipper. <strong>Arch / CachyOS / Fedora / RHEL</strong>
      (and any other systemd distro): journald-only — the generated script detects the distro
      from <code class="mono">/etc/os-release</code> and never runs apt/dpkg/debconf there.
      Command-line/exec logging is unavailable without snoopy, but auth, service, kernel, and
      audit events still ship.
    </div>

    <Panel title="Target & profile">
      <div class="form-row">
        <div class="field grow">
          <label for="lh-comp">Computer</label>
          <select id="lh-comp" v-model="selectedComputer">
            <option value="">— New / unenrolled computer —</option>
            <option v-for="c in computers" :key="c.id" :value="c.hostname">{{ c.hostname }}</option>
          </select>
        </div>
        <div class="field">
          <label for="lh-profile">Profile</label>
          <select id="lh-profile" v-model="profile">
            <option value="baseline">Baseline</option>
            <option value="investigate">Investigate</option>
          </select>
        </div>
      </div>
    </Panel>

    <Panel title="Steps">
      <template #head>
        <div>
          <h2>Steps</h2>
          <p class="muted" style="margin: 2px 0 0; font-size: 0.78rem">
            {{ completeCount }} / {{ steps.length }} steps verified automatically
          </p>
          <p v-if="!selectedComputer" class="muted" style="margin: 2px 0 0; font-size: 0.78rem">
            <span class="warn-text">No target selected.</span> Steps show as pending until you pick a
            machine above — or generate a script to onboard a new one.
          </p>
          <p v-else-if="verification?.found" class="muted" style="margin: 2px 0 0; font-size: 0.78rem">
            Checking <strong class="mono">{{ verification.computer }}</strong>
            <span v-if="verification.online" class="ok-text"> · online</span>
            <span v-else class="warn-text"> · offline</span>
            <span v-if="verification.total_events != null"> · {{ verification.total_events.toLocaleString() }} events</span>
          </p>
          <p v-else class="muted" style="margin: 2px 0 0; font-size: 0.78rem">
            <span class="warn-text">No collector data for <strong class="mono">{{ selectedComputer }}</strong> yet.</span>
            Run the steps below, then this section will auto-verify against live data.
          </p>
        </div>
        <div class="row" style="gap: 8px">
          <button class="btn btn-sm" :disabled="verifying" @click="refreshVerification">
            <span v-if="verifying" class="spinner sm"></span>
            {{ verifying ? 'Checking…' : 'Refresh' }}
          </button>
        </div>
      </template>

      <div v-if="verifyError" class="alert alert-error" role="status">{{ verifyError }}</div>

      <Tabs v-model="activeStep" :tabs="stepTabs" />

      <div v-if="activeStepData" class="stack" style="gap: 16px">
        <div class="row" style="gap: 10px">
          <StatusPill :status="activeStepData.status" :label="activeStepData.status === 'verified' ? 'Verified' : activeStepData.status === 'partial' ? 'Partial' : 'Pending'" />
          <span v-if="activeStepData.detail" class="muted" style="font-size: 0.78rem">{{ activeStepData.detail }}</span>
        </div>

        <div>
          <span class="eyebrow-label">Explanation</span>
          <p style="margin: 6px 0 0">{{ activeStepData.explanation }}</p>
        </div>

        <div>
          <span class="eyebrow-label">Bash command</span>
          <pre class="code-block" style="margin-top: 6px">{{ activeStepData.command }}</pre>
        </div>

        <div>
          <span class="eyebrow-label">Verification</span>
          <pre class="code-block" style="margin-top: 6px">{{ activeStepData.verify }}</pre>
        </div>

        <div class="row">
          <button class="btn" :disabled="activeStepIndex <= 0" @click="activeStep = steps[activeStepIndex - 1].key">← Previous</button>
          <button
            class="btn btn-primary"
            :disabled="activeStepIndex >= steps.length - 1"
            @click="activeStep = steps[activeStepIndex + 1].key"
          >
            Next →
          </button>
        </div>
      </div>

      <div
        class="stack"
        style="
          gap: 10px;
          margin-top: 20px;
          padding-top: 16px;
          border-top: 1px solid var(--border);
        "
      >
        <div>
          <strong>Ready to configure this machine?</strong>
          <p class="muted" style="margin: 4px 0 0; font-size: 0.82rem">
            Generate a pre-filled setup script for the computer and profile selected above. It
            applies these steps on the Linux machine and verifies delivery to the collector.
          </p>
        </div>
        <button
          class="btn btn-primary btn-lg"
          style="width: 100%; padding: 14px 24px; font-size: 1rem; font-weight: 600"
          :disabled="generating"
          @click="generateScript"
        >
          <span v-if="generating" class="spinner sm"></span>
          Generate Script
        </button>
      </div>
    </Panel>

    <Panel title="Generated script" subtitle="Deterministic per input — review before running on Linux">
      <template #actions>
        <button v-if="generated" class="btn" :disabled="downloadBlocked" @click="downloadGenerated">
          Download .sh
        </button>
      </template>

      <div v-if="generated && scriptStale" class="alert alert-warn">
        Stale: this script was generated for an earlier selection. Press
        <strong>Generate Script</strong> again to download one for the selection above.
      </div>

      <div v-if="!generated" class="empty-state">
        <span class="empty-title">No script generated yet</span>
        <span class="empty-body">
          Choose a computer and profile above, then press <strong>Generate Script</strong>. The script is
          transparent — every block is commented with what it does and why.
        </span>
      </div>

      <div v-else class="stack" style="gap: 10px">
        <dl class="kv">
          <dt>Computer</dt><dd class="mono">{{ generated.computer || '—' }}</dd>
          <dt>Profile</dt><dd class="mono">{{ generated.profile }}</dd>
          <dt>Ingest URL</dt><dd class="mono">{{ generated.ingest_url }}</dd>
          <dt>Ingest token</dt>
          <dd>
            <span :class="tokenView?.state === 'signed-out' ? 'warn-text' : ''">{{ tokenView?.text }}</span>
            <button
              v-if="tokenView?.state === 'signed-out'"
              class="btn btn-sm"
              style="margin-left: 8px"
              @click="requestSignIn"
            >
              Sign in
            </button>
          </dd>
        </dl>
        <pre class="code-block" style="max-height: 420px; overflow: auto">{{ generated.script }}</pre>
      </div>
    </Panel>

    <Panel
      title="Ingest keys"
      subtitle="Per-machine keys accepted by the collector; the machine fills in on first use"
    >
      <template #actions>
        <span class="muted" style="font-size: 0.78rem">{{ keys.length }} keys</span>
        <button type="button" class="btn btn-sm" :disabled="keysLoading" @click="loadKeys">
          Refresh
        </button>
      </template>

      <div v-if="keysError" class="alert alert-error" role="alert">{{ keysError }}</div>
      <div v-if="keysWarning" class="alert alert-warn" role="status">
        <strong>Ingest now requires a token for every forwarder.</strong>
        The shared/bridge path needs <code class="mono">WELC_INGEST_TOKEN</code> set; otherwise
        every forwarder needs its own per-machine key.
      </div>
      <div v-if="keys.length > 0 && unkeyedLinux.length > 0" class="alert alert-warn" role="status">
        <strong>Pre-existing computers don't have a key configured. They will also need to have their script re-generated to use a key.</strong>
        <div style="margin-top: 4px">
          {{ unkeyedLinux.length }} Linux computer(s) with no per-machine key recorded:
          <span class="mono">{{ unkeyedLinux.map((c) => c.hostname).join(', ') }}</span>.
          A newly generated script shows here as unkeyed until the host sends its first event.
        </div>
        <div style="margin-top: 4px">
          <strong>Windows/WEF machines need no per-machine key</strong> — they authenticate with
          their client certificate via OpenWEC — and <code class="mono">WELC_INGEST_TOKEN</code>
          must stay set for the bridge.
        </div>
      </div>

      <LoadingSpinner v-if="keysLoading && keys.length === 0" label="Loading ingest keys…" />
      <EmptyState
        v-else-if="keys.length === 0"
        title="No per-machine keys yet"
        body="Press Generate Script while signed in to mint a key and embed it in the Linux script."
      />
      <div v-else class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Machine</th>
              <th class="nowrap">Created</th>
              <th class="nowrap">Last used</th>
              <th class="nowrap">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="k in keys" :key="k.id" :data-key-id="k.id">
              <td>
                <div class="row" style="gap: 6px; flex-wrap: nowrap">
                  <input
                    class="mono ingest-key-input"
                    :type="revealed[k.id] ? 'text' : 'password'"
                    :value="k.key"
                    readonly
                    autocomplete="off"
                    spellcheck="false"
                    aria-label="Ingest key"
                    style="max-width: 300px"
                  />
                  <button
                    type="button"
                    class="btn btn-sm btn-ghost"
                    @click="toggleReveal(k.id)"
                  >
                    {{ revealed[k.id] ? 'Hide' : 'Show' }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    @click="copyText(k.key, 'ingest-key-' + k.id)"
                  >
                    {{ copiedKey === 'ingest-key-' + k.id ? 'Copied!' : 'Copy' }}
                  </button>
                </div>
              </td>
              <td>
                <span v-if="k.computer" class="mono">{{ k.computer }}</span>
                <span v-else class="muted">Not used yet</span>
              </td>
              <td class="nowrap">{{ fmtTime(k.created_at) }}</td>
              <td class="nowrap">{{ fmtTime(k.last_used_at) }}</td>
              <td class="nowrap">
                <button type="button" class="btn btn-sm btn-ghost" @click="removeKey(k)">
                  Delete
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </Panel>

    <Panel title="Uninstall" subtitle="Removes the shipper, snoopy hook, and restores journald.conf">
      <p class="muted" style="margin-top: 0">
        Run the generated script with <code class="mono">--uninstall</code>. It stops and disables
        <code class="mono">eventhorizon-ship-journal.service</code>, removes the env file,
        <code class="mono">/opt/event-horizon-linux</code> and
        <code class="mono">/var/lib/event-horizon-linux</code>, removes snoopy and its
        <code class="mono">/etc/ld.so.preload</code> line on Debian, reverts auditd only if this
        helper enabled it, and restores the backed-up <code class="mono">journald.conf</code>.
      </p>
      <pre class="code-block">sudo bash event-horizon-configure-linux.sh --uninstall</pre>
      <p class="muted" style="margin-bottom: 0">
        If you no longer have the script, download it again from this page — the uninstall path
        does not need the collector to be reachable.
      </p>
    </Panel>

    <Panel title="Why event counts can look lower" subtitle="Known noise is filtered; nothing else is dropped">
      <p style="margin-top: 0">
        The collector stores every event the shipper sends, except a short list of known-noise
        units: the shipper's own log lines, systemd housekeeping units such as tmpfiles and
        journal flushes, and per-session management. Repeated events are not merged. A quiet host also ships nothing until the shipper's <code class="mono">EH_INTERVAL</code>
        flush (2 seconds by default), and the onboarding test event itself is always stored.
      </p>
    </Panel>
  </div>
</template>

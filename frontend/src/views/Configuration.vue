<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  ApiClientError,
  getCaCertUrl,
  getConfig,
  getHealth,
  getStats,
  getTlsInfo,
  setTlsCaScope,
  testLlm,
  updateConfig,
} from '@/api'
import type { LlmProbeResult } from '@/api'
import type {
  ConfigResponse,
  ConfigUpdate,
  HealthResponse,
  HistoryHead,
  TlsInfoResponse,
} from '@/types'
import Panel from '@/components/Panel.vue'
import StatusPill from '@/components/StatusPill.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import { usePollWhileVisible } from '@/composables/usePollWhileVisible'
import { loadTimezone } from '@/composables/useTimezone'
import { clearCredentials, credentialKind, credentialLabel } from '@/utils/auth'
import {
  collectorBaseUrl,
  collectorOverride,
  hasCollectorOverride,
  setCollectorOverride,
} from '@/utils/collector'

const config = ref<ConfigResponse | null>(null)
const health = ref<HealthResponse | null>(null)
const loading = ref(true)
const saving = ref(false)
const error = ref('')
const savedMsg = ref('')

// LLM form (key masked — only sent when a new value is typed)
const llmProvider = ref('openai_compatible')
const llmUrl = ref('')
const llmModel = ref('')
const llmKey = ref('')
const llmClearKey = ref(false)
const llmEnabled = ref(true)

// LLM connection test
const testing = ref(false)
const testResult = ref<LlmProbeResult | null>(null)
const testError = ref('')

// Values as last loaded, so a save only sends LLM fields the user actually
// changed (a retention-only save must not silently create a GUI override).
const loadedLlm = ref({ provider: 'openai_compatible', endpoint: '', model: '', enabled: true })

// Retention form.  These two tiers are all the collector's housekeeping
// applies; findings and AI analyses are not deleted by age, so the panel must
// not invent inputs for them.
const retRaw = ref(90)
const retImportant = ref(90)

// Display form
const tz = ref('UTC')
const tzOptions = [
  'UTC',
  'America/New_York',
  'America/Chicago',
  'America/Denver',
  'America/Los_Angeles',
  'America/Anchorage',
  'America/Phoenix',
  'America/Toronto',
  'America/Sao_Paulo',
  'Europe/London',
  'Europe/Paris',
  'Europe/Berlin',
  'Europe/Amsterdam',
  'Europe/Madrid',
  'Europe/Rome',
  'Europe/Stockholm',
  'Europe/Warsaw',
  'Europe/Moscow',
  'Africa/Cairo',
  'Asia/Dubai',
  'Asia/Kolkata',
  'Asia/Shanghai',
  'Asia/Hong_Kong',
  'Asia/Singapore',
  'Asia/Tokyo',
  'Asia/Seoul',
  'Australia/Sydney',
  'Australia/Melbourne',
  'Pacific/Auckland',
]

// Collector URL override (advanced)
const collectorUrlInput = ref(collectorOverride() ?? '')
const collectorBase = ref(collectorBaseUrl())
const collectorOverrideActive = ref(hasCollectorOverride())

// Auth panel
const authNotice = ref('')

// TLS panel
const tls = ref<TlsInfoResponse | null>(null)
const tlsLoading = ref(true)
const tlsError = ref('')
const copiedKey = ref('')

// CA scope (name constraints) panel
const enrolledCount = ref<number | null>(null)
const caScopeInput = ref('')
const caScopeSaving = ref(false)
const caScopeError = ref('')
const caScopeNotice = ref('')
const caScopeRestart = ref(false)

const healthOk = computed(() => health.value?.status === 'ok')

// The published heads of the triage history (health, read on every poll).
const HISTORY_TABLES = [
  { key: 'finding_history', label: 'Finding history head' },
  { key: 'benign_rule_versions', label: 'Rule versions head' },
] as const

function headText(head: HistoryHead): string {
  if (head.malformed) return 'malformed'
  return `id ${head.head_id ?? '?'} · ${head.head_hash ?? 'unknown'}`
}
const llmReachableText = computed(() => {
  const reachable = health.value?.llm_reachable
  if (reachable === null) return 'not configured'
  if (reachable === undefined) return 'unknown'
  return reachable ? 'yes' : 'no'
})
const uptimeText = computed(() => {
  const s = health.value?.uptime_seconds ?? config.value?.component?.uptime_seconds ?? 0
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d}d ${h}h ${m}m`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m`
})

const llmBadge = computed(() => {
  switch (config.value?.llm.source) {
    case 'gui':
      return { text: 'GUI OVERRIDE', cls: 'badge-info' }
    case 'env':
      return { text: 'ENV DEFAULT', cls: '' }
    case 'unset':
      return { text: 'NOT CONFIGURED', cls: 'badge-warning' }
    default:
      return { text: 'SOURCE UNKNOWN', cls: '' }
  }
})

const defaultEndpointText = computed(() => {
  const defaults = config.value?.llm.defaults
  if (!defaults) return 'not reported by this collector'
  return defaults.endpoint || 'not set in .env'
})

const defaultModelText = computed(() => {
  const defaults = config.value?.llm.defaults
  if (!defaults) return 'not reported by this collector'
  return defaults.model || 'not set in .env'
})

const serverFingerprint = computed(() => tls.value?.server?.fingerprint ?? '')
const caFingerprint = computed(() => tls.value?.ca?.fingerprint ?? '')
const caCertUrl = computed(() => getCaCertUrl())
const caConstraints = computed(() => tls.value?.ca?.constraints ?? null)
const caScopeConstrained = computed(
  () => Array.isArray(caConstraints.value) && caConstraints.value.length > 0,
)
const dnsServerNames = computed(() =>
  (tls.value?.server?.sans ?? [])
    .filter((name) => name.startsWith('DNS:'))
    .map((name) => name.slice(4))
    .filter((name) => name.length > 0),
)
const canSetCaScope = computed(
  () =>
    tls.value?.enabled === true &&
    tls.value?.mode === 'auto' &&
    enrolledCount.value === 0 &&
    tls.value?.ca != null &&
    !caScopeConstrained.value,
)
const caScopeBlockedByEnrollment = computed(
  () => enrolledCount.value !== null && enrolledCount.value > 0,
)
const tlsExpiryWarn = computed(() => {
  const days = tls.value?.server?.days_remaining
  return typeof days === 'number' && days < 30
})

function fmtBytes(n?: number): string {
  if (n === undefined || n === null) return '—'
  if (n < 1024) return `${n} B`
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KiB`
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MiB`
  return `${(n / 1024 ** 3).toFixed(2)} GiB`
}

function hydrateForm(c: ConfigResponse) {
  llmProvider.value = c.llm.provider || 'openai_compatible'
  // The effective value: a GUI override, or the .env default when not overridden.
  llmUrl.value = c.llm.endpoint_url ?? ''
  llmModel.value = c.llm.model_name ?? ''
  llmEnabled.value = c.llm.enabled
  loadedLlm.value = {
    provider: llmProvider.value,
    endpoint: llmUrl.value,
    model: llmModel.value,
    enabled: llmEnabled.value,
  }
  retRaw.value = c.retention.raw_days
  retImportant.value = c.retention.important_days
  tz.value = c.timezone || c.display?.timezone || 'UTC'
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [c, h] = await Promise.all([getConfig(), getHealth()])
    config.value = c
    health.value = h
    hydrateForm(c)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function reloadConfig() {
  const c = await getConfig()
  config.value = c
  hydrateForm(c)
}

async function loadTls() {
  tlsLoading.value = true
  tlsError.value = ''
  try {
    tls.value = await getTlsInfo()
    if (!caScopeInput.value && dnsServerNames.value.length) {
      caScopeInput.value = dnsServerNames.value.join(', ')
    }
  } catch (e) {
    if (e instanceof ApiClientError && e.status === 404) {
      tlsError.value =
        'This collector build does not expose /api/v1/config/tls yet, so TLS facts cannot be shown.'
    } else {
      tlsError.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    tlsLoading.value = false
  }
}

async function loadEnrollment() {
  try {
    const stats = await getStats()
    const count =
      typeof stats.total_computers === 'number' ? stats.total_computers : stats.computers
    enrolledCount.value = typeof count === 'number' ? count : null
  } catch {
    enrolledCount.value = null
  }
}

async function setCaScope() {
  if (!canSetCaScope.value || caScopeSaving.value) return
  const domains = caScopeInput.value
    .split(',')
    .map((name) => name.trim())
    .filter((name) => name.length > 0)
  if (!domains.length) {
    caScopeError.value = 'Enter at least one DNS name for the CA scope.'
    return
  }
  const confirmed = window.confirm(
    `Replace the collector CA and server certificate so the server CA permits only: ${domains.join(', ')}? ` +
      'Every Windows machine must be re-trusted with the new CA, and this cannot be undone.',
  )
  if (!confirmed) return
  caScopeSaving.value = true
  caScopeError.value = ''
  caScopeNotice.value = ''
  caScopeRestart.value = false
  try {
    const result = await setTlsCaScope(domains)
    await loadTls()
    caScopeRestart.value = result.restart_required === true
    caScopeNotice.value = caScopeRestart.value
      ? 'CA scope updated. Restart the collector to load the new certificate on the HTTPS listener.'
      : 'CA scope updated.'
  } catch (e) {
    caScopeError.value = e instanceof Error ? e.message : String(e)
  } finally {
    caScopeSaving.value = false
  }
}

async function save() {
  saving.value = true
  savedMsg.value = ''
  error.value = ''
  try {
    const sourceNow = config.value?.llm.source
    const llmUpdate: NonNullable<ConfigUpdate['llm']> = {}
    let llmTouched = false

    if (llmProvider.value !== loadedLlm.value.provider) {
      llmUpdate.provider = llmProvider.value
      llmTouched = true
    }

    // Blank is the explicit "revert to the .env default" instruction. While
    // the source is still `env`, an untouched field must not be re-sent or it
    // would masquerade as a GUI override.
    const endpoint = llmUrl.value.trim()
    if (endpoint === '') {
      llmUpdate.endpoint_url = ''
      llmTouched = true
    } else if (!(sourceNow === 'env' && endpoint === loadedLlm.value.endpoint)) {
      llmUpdate.endpoint_url = endpoint
      llmTouched = true
    }

    const model = llmModel.value.trim()
    if (model === '') {
      llmUpdate.model_name = ''
      llmTouched = true
    } else if (!(sourceNow === 'env' && model === loadedLlm.value.model)) {
      llmUpdate.model_name = model
      llmTouched = true
    }

    if (llmEnabled.value !== loadedLlm.value.enabled) {
      llmUpdate.enabled = llmEnabled.value
      llmTouched = true
    }

    if (llmClearKey.value) {
      llmUpdate.api_key = ''
      llmTouched = true
    } else if (llmKey.value) {
      llmUpdate.api_key = llmKey.value
      llmTouched = true
    }

    const payload: ConfigUpdate = {
      retention: {
        raw_days: retRaw.value,
        important_days: retImportant.value,
      },
      timezone: tz.value,
    }
    if (llmTouched) payload.llm = llmUpdate

    const sourceBefore = config.value?.llm.source
    await updateConfig(payload)
    // The PUT response shape varies between collector builds; always re-fetch
    // the effective config so the source badge and values are authoritative.
    await reloadConfig()
    llmKey.value = ''
    llmClearKey.value = false

    const sourceAfter = config.value?.llm.source
    if (sourceBefore !== 'env' && sourceAfter === 'env') {
      savedMsg.value = 'Saved — the override was removed and the .env default is active again.'
    } else {
      savedMsg.value = 'Configuration saved.'
    }
    // Reflect the newly-selected timezone across the whole dashboard now.
    await loadTimezone()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    saving.value = false
  }
}

function llmTestMessage(code?: string, status?: number): string {
  switch (code) {
    case 'llm_unreachable':
      return 'Could not reach the LLM endpoint. Check the host, port, and that the model server is running.'
    case 'llm_timeout':
      return 'The LLM endpoint did not answer before the timeout.'
    case 'llm_http_error':
      return status != null
        ? `The LLM endpoint answered with HTTP ${status}. Check the endpoint URL and model name.`
        : 'The LLM endpoint answered with an HTTP error. Check the endpoint URL and model name.'
    case 'llm_bad_response':
      return 'The endpoint answered, but not with an OpenAI-compatible response. Check that the URL ends in /v1.'
    case 'llm_not_configured':
      return 'No LLM endpoint is configured. Enter one here or set one in the collector .env.'
    default:
      return 'The connection test failed. Check the collector log for details.'
  }
}

const testFriendly = computed(() =>
  testResult.value
    ? llmTestMessage(testResult.value.code, testResult.value.upstream_status ?? testResult.value.status)
    : '',
)

// Known probe codes already have an actionable sentence above; their backend
// `detail` only restates it.  An unknown code (proxy error, unexpected 500)
// still gets its detail shown once.
const EXPLAINED_PROBE_CODES = new Set([
  'llm_unreachable',
  'llm_timeout',
  'llm_http_error',
  'llm_bad_response',
  'llm_not_configured',
])

const testDetailText = computed(() => {
  const result = testResult.value
  if (!result || result.ok) return ''
  const detail = (result.detail ?? '').trim()
  if (!detail) return ''
  if (result.code && EXPLAINED_PROBE_CODES.has(result.code)) return ''
  const friendly = testFriendly.value.trim().toLowerCase()
  const normalized = detail.toLowerCase()
  if (normalized === friendly || friendly.includes(normalized) || normalized.includes(friendly)) {
    return ''
  }
  return detail
})

const testModels = computed(() => testResult.value?.models ?? [])

async function runTest() {
  testing.value = true
  testResult.value = null
  testError.value = ''
  try {
    // Send the values currently in the form; the collector applies them to
    // this probe only and never persists them.
    testResult.value = await testLlm({
      endpoint: llmUrl.value.trim(),
      model: llmModel.value.trim(),
      api_key: llmKey.value || undefined,
      enabled: llmEnabled.value,
    })

    const result = testResult.value
    if (result?.ok) {
      const models = result.models ?? []
      const current = llmModel.value.trim()
      if (models.length > 0 && (!current || !models.includes(current))) {
        llmModel.value = models[0]
      }
    }
  } catch (e) {
    if (e instanceof ApiClientError) {
      testResult.value = {
        ok: false,
        code: e.code,
        detail: e.detail || e.message,
        status: e.status || undefined,
      }
    } else {
      testError.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    testing.value = false
  }
}

function copyText(text: string, key: string) {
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
    copiedKey.value = key
    window.setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1500)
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

function openAuthPrompt() {
  window.dispatchEvent(new Event('eh:show-auth'))
}

function clearStoredCredential() {
  clearCredentials()
  authNotice.value = 'Stored credential cleared. Admin requests will prompt again.'
}

function applyCollectorUrl() {
  collectorBase.value = setCollectorOverride(collectorUrlInput.value)
  collectorOverrideActive.value = hasCollectorOverride()
  // Restart so every view and the API client pick up the new target.
  window.location.reload()
}

function resetCollectorUrl() {
  collectorUrlInput.value = ''
  collectorBase.value = setCollectorOverride('')
  collectorOverrideActive.value = false
  window.location.reload()
}

async function refreshHealth() {
  try {
    health.value = await getHealth()
  } catch {
    /* keep last known */
  }
}

// The detailed health check probes the LLM endpoint: not from hidden tabs.
usePollWhileVisible(() => void refreshHealth(), 30000)

onMounted(() => {
  load()
  loadTls()
  loadEnrollment()
  loadTimezone()
})
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Configuration</h1>
        <p class="muted" style="margin: 0">LLM endpoint, retention, authentication, and TLS</p>
      </div>
      <div class="spacer"></div>
      <div class="row" style="gap: 8px">
        <RouterLink to="/helper/linux" class="btn">Linux Helper</RouterLink>
        <RouterLink to="/helper/windows" class="btn btn-primary">Windows Helper</RouterLink>
      </div>
    </div>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="savedMsg" class="alert alert-success">{{ savedMsg }}</div>
    <LoadingSpinner v-if="loading" label="Loading configuration…" />

    <template v-else-if="config">
      <Panel>
        <template #head>
          <div class="row" style="gap: 10px">
            <div>
              <h2>LLM endpoint</h2>
              <p class="muted" style="margin: 2px 0 0; font-size: 0.78rem">
                OpenAI-compatible investigator (AI output is never evidence)
              </p>
            </div>
            <span class="badge" :class="llmBadge.cls">{{ llmBadge.text }}</span>
          </div>
        </template>

        <div class="form-grid">
          <div class="field">
            <label for="llm-provider">Provider</label>
            <select id="llm-provider" v-model="llmProvider">
              <option value="openai_compatible">OpenAI-compatible</option>
              <option value="local">Local (llama.cpp / vLLM)</option>
            </select>
          </div>
          <div class="field">
            <label for="llm-url">Endpoint URL</label>
            <input id="llm-url" v-model="llmUrl" type="url" placeholder="http://localhost:8080/v1" />
            <p v-if="config.llm.source === 'gui'" class="muted" style="margin: 0; font-size: 0.74rem">
              default: {{ defaultEndpointText }}
            </p>
            <p class="muted" style="margin: 0; font-size: 0.74rem">
              Leave blank to use the .env default (shown here). Deleting the value reverts to it.
            </p>
          </div>
          <div class="field">
            <label for="llm-model">Model name</label>
            <input
              id="llm-model"
              v-model="llmModel"
              type="text"
              list="llm-model-options"
              placeholder="e.g. qwen3.5-122b"
            />
            <datalist id="llm-model-options">
              <option v-for="name in testModels" :key="name" :value="name" />
            </datalist>
            <p
              v-if="testResult?.ok && testModels.length"
              class="muted"
              style="margin: 0; font-size: 0.74rem"
            >
              found {{ testModels.length }} models
            </p>
            <p
              v-else-if="testResult?.ok"
              class="muted"
              style="margin: 0; font-size: 0.74rem"
            >
              model list unavailable — enter the model name manually
            </p>
            <p v-if="config.llm.source === 'gui'" class="muted" style="margin: 0; font-size: 0.74rem">
              default: {{ defaultModelText }}
            </p>
            <p class="muted" style="margin: 0; font-size: 0.74rem">
              Leave blank to use the .env default (shown here). Deleting the value reverts to it.
            </p>
          </div>
          <div class="field">
            <label for="llm-key">API key</label>
            <input
              id="llm-key"
              v-model="llmKey"
              type="password"
              autocomplete="new-password"
              :disabled="llmClearKey"
              :placeholder="config.llm.api_key_set ? '•••••••• (set — leave blank to keep)' : 'Not set'"
            />
            <label class="row" style="gap: 6px; align-items: center; text-transform: none; letter-spacing: 0">
              <input id="llm-clear-key" v-model="llmClearKey" type="checkbox" />
              <span style="font-size: 0.78rem">Clear key (send empty value)</span>
            </label>
          </div>
          <div class="field">
            <label class="row" style="gap: 6px; align-items: center; text-transform: none; letter-spacing: 0">
              <input id="llm-enabled" v-model="llmEnabled" type="checkbox" />
              <span style="font-size: 0.78rem">Enable LLM analysis</span>
            </label>
            <p
              v-if="config.llm.source === 'gui' && config.llm.defaults"
              class="muted"
              style="margin: 0; font-size: 0.74rem"
            >
              default: {{ config.llm.defaults.enabled ? 'enabled' : 'disabled' }}
            </p>
          </div>
        </div>

        <div class="row" style="margin-top: 14px; gap: 10px">
          <button class="btn" :disabled="testing" @click="runTest">
            <span v-if="testing" class="spinner sm"></span>
            {{ testing ? 'Testing…' : 'Test connection' }}
          </button>
        </div>

        <div
          v-if="testResult"
          class="alert"
          :class="testResult.ok ? 'alert-success' : 'alert-error'"
          :role="testResult.ok ? 'status' : 'alert'"
          style="margin: 14px 0 0"
        >
          <div>
            <strong>{{ testResult.ok ? 'Connection OK' : 'Connection failed' }}</strong>
            <span v-if="testResult.ok" style="margin-left: 6px">
              The endpoint answered{{ testResult.latency_ms != null ? ` in ${testResult.latency_ms} ms` : '' }}.
            </span>
            <span v-else style="margin-left: 6px">{{ testFriendly }}</span>
            <span v-if="!testResult.ok && testResult.code" class="mono" style="font-size: 0.78rem">
              ({{ testResult.code }})
            </span>
          </div>
          <div
            v-if="testDetailText"
            class="mono"
            style="margin-top: 4px; font-size: 0.76rem; word-break: break-word"
          >
            {{ testDetailText }}
          </div>
        </div>
        <div v-else-if="testError" class="alert alert-error" role="alert" style="margin: 14px 0 0">{{ testError }}</div>
      </Panel>

      <Panel title="Event retention" subtitle="Age-based deletion applied by the collector's housekeeping loop">
        <div class="form-grid">
          <div class="field">
            <label for="ret-raw">Raw event retention (days)</label>
            <input id="ret-raw" v-model.number="retRaw" type="number" min="1" max="3650" />
            <p class="muted" style="margin: 6px 0 0; font-size: 0.74rem">
              <span class="mono">info_retention_days</span>: events outside the important tier.
            </p>
          </div>
          <div class="field">
            <label for="ret-important">Important event retention (days)</label>
            <input id="ret-important" v-model.number="retImportant" type="number" min="1" max="3650" />
            <p class="muted" style="margin: 6px 0 0; font-size: 0.74rem">
              <span class="mono">important_retention_days</span>: warning and above, Windows security,
              Sysmon, PowerShell and Defender telemetry, Linux authentication and privilege events, and
              events an IOC matched or the collector flagged as suspicious.
            </p>
          </div>
        </div>
        <p class="muted" style="margin: 12px 0 0; font-size: 0.76rem">
          Applied by the collector's housekeeping loop. Events that an open or acknowledged finding
          points to are kept until the finding is resolved. Values saved here are stored by the
          collector and take precedence over <code class="mono">WELC_INFO_RETENTION_DAYS</code> and
          <code class="mono">WELC_IMPORTANT_RETENTION_DAYS</code>. Findings and AI analyses are not
          deleted by age.
        </p>
      </Panel>

      <Panel title="Display" subtitle="How timestamps are shown across the dashboard">
        <div class="form-grid">
          <div class="field grow">
            <label for="tz">Time zone</label>
            <select id="tz" v-model="tz">
              <option v-for="z in tzOptions" :key="z" :value="z">{{ z.replace(/_/g, ' ') }}</option>
              <option v-if="tz && !tzOptions.includes(tz)" :value="tz">{{ tz.replace(/_/g, ' ') }}</option>
            </select>
            <p class="muted" style="margin: 6px 0 0; font-size: 0.74rem">
              Server stores times in UTC; this controls how they render here.
            </p>
          </div>
        </div>
      </Panel>

      <Panel title="Collector connection" subtitle="Advanced: where API calls and generated helper scripts point">
        <div class="form-grid">
          <div class="field grow">
            <label for="collector-url">Collector URL</label>
            <input
              id="collector-url"
              v-model="collectorUrlInput"
              type="url"
              :placeholder="collectorBase"
            />
            <p class="muted" style="margin: 0; font-size: 0.74rem">
              Leave blank to use this page's origin (<span class="mono">{{ collectorBase }}</span>).
              Set an explicit URL when the UI is served from a different host or behind a proxy —
              it is saved in this browser as <code class="mono">eh_collector_url</code>.
            </p>
          </div>
        </div>
        <div class="row" style="margin-top: 12px">
          <button class="btn btn-primary" @click="applyCollectorUrl">Apply &amp; reload</button>
          <button class="btn" :disabled="!collectorOverrideActive" @click="resetCollectorUrl">
            Reset to page origin
          </button>
        </div>
      </Panel>

      <Panel title="Authentication" subtitle="Admin credential used by this browser">
        <dl class="kv">
          <dt>Mode</dt>
          <dd class="mono">{{ config.auth?.mode || 'not reported by this collector' }}</dd>
          <dt>Enabled</dt>
          <dd>
            <StatusPill
              v-if="config.auth"
              :status="config.auth.enabled ? 'warn' : 'ok'"
              :label="config.auth.enabled ? 'required' : 'open'"
            />
            <span v-else class="muted">unknown</span>
          </dd>
          <dt>Stored locally</dt>
          <dd>{{ credentialKind ? credentialLabel() : 'none' }}</dd>
        </dl>
        <p class="muted" style="margin: 12px 0 0; font-size: 0.78rem">
          When authentication is enabled, admin endpoints require a bearer token or HTTP basic
          credentials. Ingest, health, helper scripts, TLS information, the CA certificate and the
          static UI stay public.
        </p>
        <div class="row" style="margin-top: 12px">
          <button class="btn btn-primary" @click="openAuthPrompt">Update credential</button>
          <button class="btn" :disabled="!credentialKind" @click="clearStoredCredential">
            Clear stored credential
          </button>
        </div>
        <div v-if="authNotice" class="alert alert-info" style="margin: 12px 0 0">{{ authNotice }}</div>
      </Panel>

      <Panel title="TLS / Certificates" subtitle="HTTPS listener and the CA Windows machines must trust">
        <LoadingSpinner v-if="tlsLoading" label="Reading TLS state…" />

        <div v-else-if="tlsError" class="alert alert-warn" style="margin: 0">{{ tlsError }}</div>

        <template v-else-if="tls">
          <div class="row" style="gap: 10px">
            <StatusPill :status="tls.enabled ? 'ok' : 'warn'" :label="tls.enabled ? 'tls enabled' : 'tls disabled'" />
            <span class="badge">mode: {{ tls.mode }}</span>
          </div>

          <div v-if="!tls.enabled" class="alert alert-warn" style="margin: 14px 0 0">
            <div>
              TLS is not enabled on this collector.
              <span v-if="tls.error"> Reported reason: <span class="mono">{{ tls.error }}</span></span>
            </div>
            <div style="margin-top: 6px">
              Fix: set <code class="mono">WELC_TLS_MODE=auto</code> (self-signed CA + server cert) or
              <code class="mono">WELC_TLS_MODE=provided</code> with a certificate/key pair, then restart
              the collector.
            </div>
          </div>

          <template v-else>
            <dl v-if="tls.server" class="kv" style="margin-top: 14px">
              <dt>Subject</dt>
              <dd class="mono">{{ tls.server.subject || '—' }}</dd>
              <dt>SANs</dt>
              <dd class="mono">{{ tls.server.sans.length ? tls.server.sans.join(', ') : '—' }}</dd>
              <dt>Expires</dt>
              <dd class="mono">{{ tls.server.not_after || '—' }}</dd>
              <dt>Days remaining</dt>
              <dd class="mono" :class="{ 'warn-text': tlsExpiryWarn }">
                {{ tls.server.days_remaining != null ? tls.server.days_remaining : '—' }}
                <span v-if="tlsExpiryWarn"> · expiring soon</span>
              </dd>
            </dl>

            <div v-if="serverFingerprint" style="margin-top: 14px">
              <span class="eyebrow-label">SHA-256 fingerprint (server certificate)</span>
              <div class="copy-row" style="margin-top: 6px">
                <pre class="code-block">{{ serverFingerprint }}</pre>
                <button class="btn btn-sm" @click="copyText(serverFingerprint, 'server-fp')">
                  {{ copiedKey === 'server-fp' ? 'Copied!' : 'Copy' }}
                </button>
              </div>
              <p class="muted" style="margin: 6px 0 0; font-size: 0.74rem">
                Compare this out-of-band with the fingerprint on the collector host before trusting
                the certificate.
              </p>
            </div>

            <div v-if="tls.ca || caFingerprint" style="margin-top: 18px">
              <span class="eyebrow-label">Certificate authority</span>
              <dl class="kv" style="margin-top: 6px">
                <dt>CA subject</dt>
                <dd class="mono">{{ tls.ca?.subject || '—' }}</dd>
                <dt>CA SHA-256</dt>
                <dd class="mono">{{ caFingerprint || '—' }}</dd>
              </dl>
              <div class="row" style="margin-top: 10px">
                <a class="btn" :href="caCertUrl" download>Download CA certificate</a>
              </div>
            </div>

            <div v-if="tls.ca" style="margin-top: 18px">
              <span class="eyebrow-label">CA scope (name constraints)</span>
              <dl class="kv" style="margin-top: 6px">
                <dt>CA scope</dt>
                <dd class="mono">
                  {{
                    caScopeConstrained
                      ? `Constrained to: ${(caConstraints || []).join(', ')}`
                      : 'Unconstrained'
                  }}
                </dd>
                <dt>Client CA</dt>
                <dd class="mono">
                  {{ tls.ca.split ? 'separate (client-ca.pem)' : 'legacy single CA' }}
                </dd>
              </dl>

              <p
                v-if="caScopeBlockedByEnrollment"
                class="muted"
                style="margin: 10px 0 0; font-size: 0.78rem"
              >
                CA scope is read-only: reissue is only possible with no devices enrolled
                ({{ enrolledCount }} enrolled).
              </p>
              <template v-else-if="tls.mode === 'auto'">
                <div v-if="canSetCaScope" class="stack" style="gap: 8px; margin-top: 10px">
                  <div class="field">
                    <label for="ca-scope-domains">DNS names for the constrained server CA</label>
                    <input
                      id="ca-scope-domains"
                      v-model="caScopeInput"
                      type="text"
                      placeholder="collector.example.com, eventhorizon, localhost"
                    />
                    <p class="muted" style="margin: 4px 0 0; font-size: 0.74rem">
                      Comma-separated permitted DNS names (no IPs). They must cover every DNS name
                      on the server certificate. This replaces the collector CA, client CA and
                      server certificate.
                    </p>
                  </div>
                  <div class="row">
                    <button class="btn" :disabled="caScopeSaving" @click="setCaScope">
                      <span v-if="caScopeSaving" class="spinner sm"></span>
                      {{ caScopeSaving ? 'Setting CA scope…' : 'Set CA scope' }}
                    </button>
                  </div>
                </div>
                <p
                  v-else-if="caScopeConstrained"
                  class="muted"
                  style="margin: 10px 0 0; font-size: 0.78rem"
                >
                  This CA already carries name constraints. Changing the scope needs a reissue,
                  which is only possible with no devices enrolled.
                </p>
                <p
                  v-else-if="enrolledCount === null"
                  class="muted"
                  style="margin: 10px 0 0; font-size: 0.78rem"
                >
                  Enrolled device count is unavailable; the CA scope cannot be changed from this
                  page.
                </p>
              </template>
              <p v-else class="muted" style="margin: 10px 0 0; font-size: 0.78rem">
                CA scope is read-only unless <code class="mono">WELC_TLS_MODE=auto</code>.
              </p>

              <div
                v-if="caScopeError"
                class="alert alert-error"
                role="alert"
                style="margin: 10px 0 0"
              >
                {{ caScopeError }}
              </div>
              <div
                v-if="caScopeNotice"
                class="alert"
                :class="caScopeRestart ? 'alert-warn' : 'alert-success'"
                style="margin: 10px 0 0"
              >
                {{ caScopeNotice }}
              </div>
            </div>

            <p class="muted" style="margin: 14px 0 0; font-size: 0.78rem">
              Install this CA as a Trusted Root on each Windows machine, then point Event Forwarding at
              <code class="mono">https://&lt;host&gt;:5986/wsman/SubscriptionManager/WEC</code>.
            </p>
          </template>
        </template>
      </Panel>

      <Panel title="Component">
        <dl class="kv">
          <dt>Version</dt><dd class="mono">{{ config.component.version || config.version }}</dd>
          <dt>Uptime</dt><dd class="mono">{{ uptimeText }}</dd>
          <dt>DB size</dt><dd class="mono">{{ fmtBytes(config.component.db_size_bytes || health?.db_size_bytes) }}</dd>
          <dt>DB path</dt><dd class="mono truncate">{{ config.component.db_path || '—' }}</dd>
          <dt>Ingest token</dt><dd>{{ config.ingest.token_set ? 'set' : 'not set' }}</dd>
          <dt>Max event / batch</dt><dd class="mono">{{ config.ingest.max_event_bytes }} / {{ config.ingest.max_batch_bytes }} B</dd>
        </dl>
      </Panel>

      <Panel title="Health">
        <div class="row" style="gap: 10px">
          <StatusPill :status="healthOk ? 'ok' : 'warn'" :label="health?.status ?? 'unknown'" />
          <span class="muted" style="font-size: 0.78rem">
            LLM reachable: {{ llmReachableText }}
          </span>
        </div>
        <div v-if="health?.checks?.length" class="stack" style="gap: 6px; margin-top: 12px">
          <div v-for="c in health.checks" :key="c.name" class="row" style="gap: 8px">
            <StatusPill :status="c.status" :label="c.name" />
            <span class="muted" style="font-size: 0.78rem">{{ c.detail || '' }}</span>
          </div>
        </div>
        <template v-if="health?.history">
          <dl class="kv" style="margin-top: 12px">
            <dt>History chain</dt>
            <dd class="mono truncate">{{ health.history.chain_id ?? 'missing' }}</dd>
            <template v-for="table in HISTORY_TABLES" :key="table.key">
              <dt>{{ table.label }}</dt>
              <dd class="mono" style="word-break: break-all">{{ headText(health.history[table.key]) }}</dd>
            </template>
          </dl>
          <p class="muted" style="font-size: 0.74rem; margin: 6px 0 0">
            A head counts once it is recorded on a system this host cannot change; a verify that
            finds it on the chain shows the rows up to it are unchanged since then. See "The history
            hash chain" in CONFIGURATION.md.
          </p>
        </template>
      </Panel>

      <div class="form-actions">
        <button class="btn btn-primary" :disabled="saving" @click="save">
          <span v-if="saving" class="spinner sm"></span>
          {{ saving ? 'Saving…' : 'Save configuration' }}
        </button>
      </div>
    </template>
  </div>
</template>

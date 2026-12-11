<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ApiClientError, getEvent, getEventContext, getFindings, triggerAnalysis } from '@/api'
import type {
  AnalyzeAnalysis,
  AnalyzeContext,
  AnalyzeRequest,
  BenignRuleCreateResult,
  EventContext,
  EventResponse,
  FindingResponse,
} from '@/types'
import { normalizeAnalysis } from '@/utils/analysis'
import { eventLevel, severityPillStatus } from '@/utils/level'
import { benignBadge } from '@/utils/benign'
import Panel from '@/components/Panel.vue'
import StatusPill from '@/components/StatusPill.vue'
import Tabs from '@/components/Tabs.vue'
import Timeline from '@/components/Timeline.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import Modal from '@/components/Modal.vue'
import LlmErrorAlert from '@/components/LlmErrorAlert.vue'
import AnalysisResult from '@/components/AnalysisResult.vue'
import BenignRuleModal from '@/components/BenignRuleModal.vue'
import { fmtTime } from '@/composables/useTimezone'

const props = defineProps<{ id: string }>()
const router = useRouter()

const event = ref<EventResponse | null>(null)
const context = ref<EventContext | null>(null)
// A failed related-events lookup is shown as a failure: in an investigation,
// an empty timeline would read as "no related activity".
const contextError = ref('')
const contextLoading = ref(false)
const loading = ref(true)
const error = ref('')

const activeTab = ref('normal')
const tabs = computed(() => [
  { key: 'normal', label: 'Normal' },
  { key: 'investigate', label: 'Investigate' },
  { key: 'advanced', label: 'Advanced' },
])

// LLM analysis
const analyzing = ref(false)
const elapsed = ref(0)
const analysisResult = ref<AnalyzeAnalysis | null>(null)
const findingsCreated = ref<Array<string | number>>([])
const skippedDuplicates = ref(0)
const analysisContext = ref<AnalyzeContext | null>(null)

interface AnalysisError {
  message: string
  code?: string
  status?: number
  detail?: string
  upstreamStatus?: number
}

const analysisError = ref<AnalysisError | null>(null)
const showCloudPreview = ref(false)
const analysisMode = ref<'explain' | 'pattern' | 'thread_summary'>('explain')

// Handoff flavour: the plain LLM Analyze button explains one event and lets
// the operator pick a mode; the Investigate thread action is a cluster/thread
// investigation with the mode and evidence set fixed for that action.
const handoffKind = ref<'analyze' | 'thread'>('analyze')
const modeLocked = ref(false)
const handoffFinding = ref<FindingResponse | null>(null)
const threadLookup = ref(false)
let lookupSeq = 0
let contextSeq = 0

// Set when this page goes away, so a late analysis response cannot navigate
// the user away from wherever they went in the meantime.
let unmounted = false

let elapsedTimer: ReturnType<typeof setInterval> | undefined

// The Investigate action analyses the cluster shown on this tab, not just one
// row: the anchor event plus up to 19 same-host related events.
const THREAD_MAX_EVENTS = 20

const modalTitle = computed(() =>
  analysisResult.value
    ? handoffKind.value === 'thread'
      ? 'Thread Analysis Result'
      : 'LLM Analysis Result'
    : handoffKind.value === 'thread'
      ? 'Pull on this Thread — Cloud Handoff Preview'
      : 'LLM Analysis — Cloud Handoff Preview',
)

const modeLabel = computed(() => {
  switch (analysisMode.value) {
    case 'thread_summary': return 'thread_summary — finding/thread'
    case 'pattern': return 'pattern — event cluster'
    default: return 'explain — one event'
  }
})

function captureError(err: unknown): AnalysisError {
  if (err instanceof ApiClientError) {
    return {
      message: err.message,
      code: err.code,
      status: err.status,
      detail: err.detail,
      upstreamStatus: err.upstreamStatus,
    }
  }
  return { message: err instanceof Error ? err.message : String(err) }
}

function startElapsed() {
  stopElapsed()
  elapsed.value = 0
  elapsedTimer = setInterval(() => {
    elapsed.value += 1
  }, 1000)
}

function stopElapsed() {
  if (elapsedTimer !== undefined) {
    clearInterval(elapsedTimer)
    elapsedTimer = undefined
  }
}

function resetAnalysis() {
  stopElapsed()
  analysisError.value = null
  analysisResult.value = null
  findingsCreated.value = []
  skippedDuplicates.value = 0
  analysisContext.value = null
  handoffFinding.value = null
  threadLookup.value = false
  elapsed.value = 0
}

function openCloudPreview() {
  // Clear a previous result/failure when the modal is opened, not only when
  // the next request starts: otherwise a stale dead-end alert greets the user.
  resetAnalysis()
  handoffKind.value = 'analyze'
  modeLocked.value = false
  analysisMode.value = 'explain'
  showCloudPreview.value = true
}

/**
 * Investigate tab: analyse this thread/cluster with the same handoff flow as
 * LLM Analyze.  If the event is already referenced by a finding, continue that
 * finding as a thread summary; otherwise analyse the anchor plus the related
 * same-host events as a pattern.
 */
async function openThreadHandoff() {
  const anchor = event.value
  if (analyzing.value || !anchor) return
  resetAnalysis()
  handoffKind.value = 'thread'
  modeLocked.value = true
  analysisMode.value = 'pattern'
  showCloudPreview.value = true

  const seq = ++lookupSeq
  threadLookup.value = true
  try {
    // Look up the event on screen, not the id in the URL.
    const page = await getFindings({ event_id: Number(anchor.id), limit: 1 })
    const match = page.items[0] ?? null
    if (seq !== lookupSeq || !showCloudPreview.value || handoffKind.value !== 'thread') return
    if (match) {
      handoffFinding.value = match
      analysisMode.value = 'thread_summary'
    }
  } catch {
    // Best-effort lookup: fall back to a pattern analysis of the cluster.
  } finally {
    if (seq === lookupSeq) threadLookup.value = false
  }
}

function closeModal() {
  // The request is in flight: keep the dialog (and its progress) visible.
  if (analyzing.value) return
  showCloudPreview.value = false
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Defensive support for a future asynchronous backend: if the response has a
 * job_id but no inline analysis, poll the findings list (120 s cap) for a row
 * created for the analysed event.
 */
async function pollForAnalysis(anchorId: string): Promise<AnalyzeAnalysis | null> {
  const started = Date.now()
  const since = new Date(started - 5000).toISOString()
  while (Date.now() - started < 120_000) {
    await sleep(2500)
    if (!showCloudPreview.value) return null
    try {
      const page = await getFindings({ limit: 50 })
      const hit = page.items.find(
        (f) => String(f.event_id ?? '') === anchorId && f.created_at >= since,
      )
      if (hit) return normalizeAnalysis(hit.ai_analysis)
    } catch {
      // Transient list failure: keep polling until the cap.
    }
  }
  throw new ApiClientError(
    'Analysis is taking longer than expected. It may still complete in the background — check Findings in a moment.',
    'llm_timeout',
    0,
  )
}

// The API sends the level as text (see utils/level.ts for the rules). An
// unrecognised level is shown as stored, never as "Information".
const levelInfo = computed(() => (event.value ? eventLevel(event.value) : null))

// Labelled by the mode the tag was written in (see utils/benign.ts).
const badge = computed(() => (event.value?.benign ? benignBadge(event.value.benign) : null))

// --- Mark as benign -------------------------------------------------------

const showBenign = ref(false)
const benignMessage = ref('')

async function onBenignCreated(rule: BenignRuleCreateResult) {
  showBenign.value = false
  benignMessage.value =
    `Benign rule “${rule.name}” created. Tagged events stay visible; ` +
    'the rule does not hide or delete anything (normal retention still applies).'
  await load()
}

const parsedFields = computed(() => {
  return event.value?.parsed_json ?? event.value?.fields ?? {}
})

const relatedEvents = computed<EventResponse[]>(() => {
  const c = context.value
  if (!c) return []
  // related_events carries the per-row relation; timeline is the pre-label
  // fallback for an older collector.
  return c.related_events ?? c.timeline ?? []
})

const otherHosts = computed<EventResponse[]>(() => context.value?.other_hosts ?? [])
const windowMinutes = computed(() => context.value?.window?.minutes ?? 30)
const includeOtherHosts = ref(false)

const relatedCounts = computed(() => {
  const c = context.value
  const related = relatedEvents.value
  return {
    sameComputer: related.length,
    sameProcess: c?.same_process?.length ?? 0,
    sameCorrelation: related.filter((e) => e.relation === 'same_correlation').length,
    sameSignature: related.filter((e) => e.relation === 'same_signature').length,
    sameProvider: c?.same_provider?.length ?? 0,
  }
})

/**
 * Evidence set for a pattern analysis: this event plus the same-host related
 * events shown on the Investigate tab, capped at THREAD_MAX_EVENTS.  These are
 * exactly the ids the handoff preview lists and the request sends.
 */
const patternPreview = computed<Array<{ id: string; channel: string; message: string }>>(() => {
  const rows: Array<{ id: string; channel: string; message: string }> = []
  const seen = new Set<string>()
  const push = (id: string | number | null | undefined, channel?: string, message?: string) => {
    if (id === null || id === undefined || id === '') return
    const key = String(id)
    if (seen.has(key) || rows.length >= THREAD_MAX_EVENTS) return
    seen.add(key)
    rows.push({
      id: key,
      channel: channel || '',
      message: message || '',
    })
  }
  push(event.value?.id, event.value?.channel, event.value?.message)
  for (const ev of relatedEvents.value) push(ev.id, ev.channel, ev.message)
  return rows
})

const patternEventIds = computed<Array<string | number>>(() =>
  patternPreview.value.map((row) => row.id),
)

function previewRow(
  id: string | number | null | undefined,
  channel?: string,
  message?: string,
): { id: string; channel: string; message: string } | null {
  if (id === null || id === undefined || id === '') return null
  return { id: String(id), channel: channel || '', message: message || '' }
}

const threadPreview = computed(() => {
  const finding = handoffFinding.value
  if (!finding) return []
  const events = finding.evidence ?? []
  if (events.length > 0) {
    return events
      .slice(0, 50)
      .map((ev) => previewRow(ev.id, ev.channel, ev.message))
      .filter((row): row is { id: string; channel: string; message: string } => row !== null)
  }
  return (finding.evidence_ids ?? [])
    .slice(0, 50)
    .map((id) => previewRow(id))
    .filter((row): row is { id: string; channel: string; message: string } => row !== null)
})

/** The event/chain list shown in the handoff preview for the selected mode. */
const handoffPreview = computed<{
  label: string
  rows: Array<{ id: string; channel: string; message: string }>
} | null>(() => {
  if (analysisMode.value === 'thread_summary' && handoffFinding.value) {
    return { label: 'Evidence in this thread', rows: threadPreview.value }
  }
  if (analysisMode.value === 'pattern') {
    return { label: 'Events in this analysis', rows: patternPreview.value }
  }
  return null
})

/**
 * The request is built from the event on screen (the one the preview lists),
 * never from the id in the URL, so the two cannot diverge.
 */
function buildAnalysisRequest(anchor: EventResponse): AnalyzeRequest {
  if (analysisMode.value === 'thread_summary') {
    if (handoffFinding.value) {
      return { mode: 'thread_summary', finding_id: String(handoffFinding.value.id) }
    }
    // No parent finding: summarize the cluster that is on screen.
    return { mode: 'thread_summary', event_ids: patternEventIds.value }
  }
  if (analysisMode.value === 'pattern') {
    return { mode: 'pattern', event_ids: patternEventIds.value }
  }
  return { mode: 'explain', event_id: String(anchor.id) }
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    event.value = await getEvent(props.id)
    loadContext()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function loadContext() {
  const anchor = event.value
  if (!anchor) return
  // The other-hosts toggle reloads this; only the latest answer may land.
  const seq = ++contextSeq
  contextLoading.value = true
  contextError.value = ''
  try {
    const result = await getEventContext(String(anchor.id), {
      include_other_hosts: includeOtherHosts.value,
    })
    if (seq === contextSeq) context.value = result
  } catch (e) {
    if (seq !== contextSeq) return
    context.value = null
    contextError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === contextSeq) contextLoading.value = false
  }
}

/** A related-events count, or a dash when the lookup failed. */
function relatedCount(count: number): string | number {
  return contextError.value ? '—' : count
}

async function runAnalysis() {
  const anchor = event.value
  if (analyzing.value || threadLookup.value || !anchor) return
  analysisError.value = null
  analysisResult.value = null
  findingsCreated.value = []
  skippedDuplicates.value = 0
  analysisContext.value = null
  try {
    analyzing.value = true
    startElapsed()
    const response = await triggerAnalysis(buildAnalysisRequest(anchor))
    // The current backend returns the analysis inline.  Keep a polling
    // fallback for a future queued/job response so the UI never silently
    // closes on a bare job id.
    const result = normalizeAnalysis(response.analysis) ?? (await pollForAnalysis(String(anchor.id)))
    if (!result) return
    const created = response.findings_created ?? []
    const target = created.length > 0
      ? created[0]
      : analysisMode.value === 'thread_summary'
        ? response.updated_finding_id ?? null
        : null
    if (target !== null && target !== undefined) {
      // The user left this page while the analysis ran: do not pull them back.
      if (unmounted) return
      // A created finding (or an updated thread parent) is the durable
      // result.  Go straight there: no result flash, no redirect timer.
      showCloudPreview.value = false
      router.push(`/findings/${target}`)
      return
    }
    // No new/updated finding (e.g. every model finding was a duplicate):
    // keep the result inline so the reader decides when to leave.
    analysisResult.value = result
    findingsCreated.value = created
    skippedDuplicates.value = response.skipped_duplicates ?? 0
    analysisContext.value = response.context ?? null
  } catch (e) {
    analysisError.value = captureError(e)
  } finally {
    analyzing.value = false
    stopElapsed()
  }
}

function openEvent(ev: EventResponse) {
  router.push(`/events/${ev.id}`)
}

onMounted(load)
onBeforeUnmount(() => {
  unmounted = true
  stopElapsed()
})
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <RouterLink to="/events" class="muted" style="font-size: 0.78rem">← Event Log</RouterLink>
        <h1 style="margin-top: 4px">Event {{ id }}</h1>
      </div>
      <div class="spacer"></div>
      <button class="btn" :disabled="!event" @click="showBenign = true">
        Mark as benign…
      </button>
      <button class="btn btn-primary" :disabled="analyzing || !event" @click="openCloudPreview">
        <span v-if="analyzing" class="spinner sm"></span>
        LLM Analyze
      </button>
    </div>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="benignMessage" class="alert alert-success">{{ benignMessage }}</div>
    <LoadingSpinner v-if="loading" label="Loading event…" />

    <template v-else-if="event">
      <Panel>
        <template #head>
          <div class="row" style="gap: 10px">
            <StatusPill
              v-if="levelInfo"
              :status="severityPillStatus(levelInfo.severity)"
              :label="levelInfo.label"
            />
            <span class="eyebrow-label">#{{ event.event_id }}</span>
            <span class="muted truncate" style="max-width: 320px">{{ event.channel }}</span>
            <span v-if="badge" class="badge" :class="badge.cls" :title="badge.title">
              {{ badge.label }}
            </span>
          </div>
        </template>

        <Tabs v-model="activeTab" :tabs="tabs" />

        <!-- ============ NORMAL ============ -->
        <div v-if="activeTab === 'normal'" class="stack" style="gap: 16px">
          <div>
            <span class="eyebrow-label">Summary</span>
            <p style="margin: 6px 0 0; font-size: 0.95rem">
              {{ event.summary || event.message || 'No human-readable summary available for this event.' }}
            </p>
          </div>

          <dl class="kv">
            <dt>Computer</dt><dd>{{ event.source_computer }}</dd>
            <dt>Time</dt><dd class="mono">{{ fmtTime(event.timestamp) }}</dd>
            <dt>Received</dt><dd class="mono">{{ fmtTime(event.received_at) }}</dd>
            <dt>Provider</dt><dd>{{ event.provider_name || '—' }}</dd>
            <dt>Category</dt><dd>{{ event.category || event.observation_type || '—' }}</dd>
            <dt>Level</dt><dd class="mono">{{ event.level || '—' }}</dd>
            <dt>Severity</dt><dd>{{ levelInfo?.severity ?? 'not recognised' }}</dd>
            <dt v-if="event.benign">Benign baseline</dt>
            <dd v-if="event.benign">
              {{ event.benign.name || `rule ${event.benign.rule_id}` }}
              <span v-if="event.benign.rule_version != null" class="muted">v{{ event.benign.rule_version }}</span>
              <span class="muted">· {{ event.benign.effective_mode }}</span>
              <span v-if="event.benign.mode_at_tag" class="muted">· tagged in {{ event.benign.mode_at_tag }} mode</span>
            </dd>
            <dt>User SID</dt><dd class="mono">{{ event.user_sid || '—' }}</dd>
            <dt>Process / Thread</dt><dd class="mono">{{ event.process_id ?? '—' }} / {{ event.thread_id ?? '—' }}</dd>
          </dl>

          <div>
            <span class="eyebrow-label">Recommended next action</span>
            <p class="muted" style="margin: 6px 0 0">
              Review related events on the <strong>Investigate</strong> tab, then pull on this thread to have the
              LLM analyse the cluster and open a finding. Use <strong>LLM Analyze</strong> for a single-event
              explanation — AI output is never evidence.
            </p>
          </div>
        </div>

        <!-- ============ INVESTIGATE ============ -->
        <div v-else-if="activeTab === 'investigate'" class="stack" style="gap: 16px">
          <div class="card-grid" style="grid-template-columns: repeat(auto-fit, minmax(150px, 1fr))">
            <div class="metric-card" style="--accent: var(--cyan)">
              <span class="metric-label">Same Computer</span>
              <span class="metric-value" style="font-size: 1.2rem">{{ relatedCount(relatedCounts.sameComputer) }}</span>
            </div>
            <div class="metric-card" style="--accent: var(--cyan)">
              <span class="metric-label">Same Process</span>
              <span class="metric-value" style="font-size: 1.2rem">{{ relatedCount(relatedCounts.sameProcess) }}</span>
            </div>
            <div class="metric-card" style="--accent: var(--amber)">
              <span class="metric-label">Same Correlation</span>
              <span class="metric-value" style="font-size: 1.2rem">{{ relatedCount(relatedCounts.sameCorrelation) }}</span>
            </div>
            <div class="metric-card" style="--accent: var(--amber)">
              <span class="metric-label">Same Signature</span>
              <span class="metric-value" style="font-size: 1.2rem">{{ relatedCount(relatedCounts.sameSignature) }}</span>
            </div>
            <div class="metric-card" style="--accent: var(--green)">
              <span class="metric-label">Same Provider</span>
              <span class="metric-value" style="font-size: 1.2rem">{{ relatedCount(relatedCounts.sameProvider) }}</span>
            </div>
          </div>

          <div>
            <div style="display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap">
              <h3 style="margin: 0">Timeline of related events</h3>
              <span class="muted" style="font-size: 0.78rem">
                Host <strong class="mono">{{ event.source_computer }}</strong>
                · window <strong>±{{ windowMinutes }} min</strong>
              </span>
            </div>
            <p
              v-if="context?.window?.note"
              class="muted"
              style="font-size: 0.75rem; margin: 4px 0 8px"
            >
              {{ context.window.note }}
            </p>
            <label
              style="display: flex; gap: 6px; align-items: center; font-size: 0.78rem; margin: 8px 0"
            >
              <input v-model="includeOtherHosts" type="checkbox" @change="loadContext" />
              Also look for the same signature on other machines
            </label>
            <div v-if="contextError" class="alert alert-error" role="alert">
              Could not load the related events, so this says nothing about related activity:
              {{ contextError }}
              <button type="button" class="btn btn-sm" style="margin-left: 8px" @click="loadContext">
                Retry
              </button>
            </div>
            <p v-else-if="contextLoading && !context" class="muted" style="font-size: 0.78rem">
              Loading related events…
            </p>
            <Timeline
              v-else
              :events="relatedEvents"
              :max="50"
              @select="openEvent"
            />
          </div>

          <div v-if="includeOtherHosts && otherHosts.length > 0">
            <details class="details-block" open>
              <summary>Same signature on other machines ({{ otherHosts.length }})</summary>
              <p class="muted" style="font-size: 0.78rem">
                Same channel, event ID and provider as event #{{ event.event_id }}, but a different
                host. These are kept out of the same-host timeline above.
              </p>
              <Timeline :events="otherHosts" :max="50" @select="openEvent" />
            </details>
          </div>
          <p
            v-else-if="includeOtherHosts && context?.other_hosts_note"
            class="muted"
            style="font-size: 0.78rem"
          >
            {{ context.other_hosts_note }}
          </p>

          <div>
            <span class="eyebrow-label">Provenance</span>
            <dl class="kv" style="margin-top: 6px">
              <dt>Correlation ID</dt><dd class="mono">{{ event.correlation_id || '—' }}</dd>
              <dt>Source type</dt><dd>{{ event.source_type || '—' }}</dd>
              <dt>Raw reference</dt><dd class="mono">{{ event.raw_reference || '—' }}</dd>
              <dt>Immutable raw</dt><dd>{{ event.provenance?.immutable_raw ? 'yes' : '—' }}</dd>
            </dl>
          </div>

          <button
            class="btn btn-primary"
            style="align-self: flex-start"
            :disabled="analyzing"
            title="Analyse this cluster with the LLM"
            @click="openThreadHandoff"
          >
            <span v-if="analyzing" class="spinner sm"></span>
            Pull on this thread (LLM)
          </button>
        </div>

        <!-- ============ ADVANCED ============ -->
        <div v-else class="stack" style="gap: 16px">
          <div>
            <h3>Parsed fields</h3>
            <div class="code-block">{{ JSON.stringify(parsedFields, null, 2) }}</div>
          </div>

          <div>
            <h3>Raw payload</h3>
            <div class="code-block">{{ event.raw_xml || event.raw_json || 'Raw payload not available (gated by authorization).' }}</div>
          </div>

          <dl class="kv">
            <dt>Event ID</dt><dd class="mono">#{{ event.event_id }}</dd>
            <dt>Provider</dt><dd>{{ event.provider_name || '—' }}</dd>
            <dt>Parser</dt><dd class="mono">{{ event.parser_name || '—' }} v{{ event.parser_version || '—' }}</dd>
            <dt>Keywords</dt><dd class="mono">{{ event.keywords || '—' }}</dd>
            <dt>Content hash</dt><dd class="mono truncate">{{ event.content_hash || '—' }}</dd>
            <dt>Receipt ID</dt><dd class="mono">{{ event.receipt_id || '—' }}</dd>
          </dl>
        </div>
      </Panel>
    </template>

    <!-- Cloud handoff preview (privacy: show exactly what leaves the appliance) -->
    <Modal
      :open="showCloudPreview"
      :title="modalTitle"
      :close-on-esc="!analyzing"
      :close-on-overlay="!analyzing"
      @close="closeModal"
    >
      <div v-if="analysisResult" class="stack" style="gap: 12px">
        <AnalysisResult
          :analysis="analysisResult"
          :findings-created="findingsCreated"
          :skipped-duplicates="skippedDuplicates"
          :context="analysisContext"
        />
      </div>
      <div v-else class="stack" style="gap: 12px">
        <div class="alert alert-warn">
          This action sends the following evidence to the configured LLM endpoint. Nothing is sent
          automatically — review exactly what leaves the appliance below.
        </div>
        <dl class="kv">
          <dt>Mode</dt>
          <dd>
            <span v-if="modeLocked">{{ modeLabel }}</span>
            <select v-else v-model="analysisMode" :disabled="analyzing">
              <option value="explain">explain — one event</option>
              <option value="pattern">pattern — event set</option>
              <option value="thread_summary">thread_summary — finding/thread</option>
            </select>
          </dd>
          <template v-if="analysisMode === 'thread_summary' && handoffFinding">
            <dt>Finding</dt><dd class="mono">#{{ handoffFinding.id }}</dd>
            <dt>Title</dt><dd>{{ handoffFinding.title }}</dd>
            <dt>Severity</dt><dd>{{ handoffFinding.severity }}</dd>
            <dt>Evidence</dt>
            <dd class="mono">{{ handoffFinding.evidence_ids?.length ?? 0 }} event(s)</dd>
          </template>
          <template v-else>
            <dt>Event ID</dt><dd class="mono">{{ event?.id }}</dd>
            <dt>Computer</dt><dd>{{ event?.source_computer }}</dd>
            <dt>Channel</dt><dd>{{ event?.channel }}</dd>
            <dt>Timestamp</dt><dd class="mono">{{ fmtTime(event?.timestamp) }}</dd>
            <dt>Summary</dt><dd>{{ event?.summary || event?.message || '—' }}</dd>
            <template v-if="analysisMode === 'pattern'">
              <dt>Cluster</dt>
              <dd class="mono">
                {{ patternEventIds.length }} event(s):
                #{{ patternEventIds.join(', #') }}
              </dd>
            </template>
          </template>
        </dl>
        <details v-if="handoffPreview" class="details-block" open>
          <summary>{{ handoffPreview.label }} ({{ handoffPreview.rows.length }})</summary>
          <div class="stack" style="gap: 5px; margin-top: 6px; max-height: 240px; overflow: auto">
            <div v-for="row in handoffPreview.rows" :key="row.id" style="font-size: 0.78rem">
              <span class="mono">#{{ row.id }}</span>
              <span class="muted"> · {{ row.channel || '—' }}</span>
              <span v-if="row.message">
                — {{ row.message.length > 110 ? `${row.message.slice(0, 110)}…` : row.message }}
              </span>
            </div>
          </div>
        </details>
        <p v-if="threadLookup" class="muted" style="margin: 0; font-size: 0.78rem">
          Checking whether this event already belongs to a finding…
        </p>
        <div class="alert alert-info" style="margin: 0">
          Structured retrieval only — the raw firehose is never sent. AI output is stored as analysis
          with citations and is never treated as evidence.
        </div>
        <div v-if="analyzing" class="loading-state">
          <span class="spinner"></span>
          <span>Analyzing… this can take 10–60 seconds</span>
        </div>
        <p v-if="analyzing" class="muted" style="margin: 0; font-size: 0.78rem">
          Elapsed: {{ elapsed }}s
        </p>
        <LlmErrorAlert
          v-if="analysisError && !analyzing"
          :message="analysisError.message"
          :code="analysisError.code"
          :detail="analysisError.detail"
          :upstream-status="analysisError.upstreamStatus"
          @close="closeModal"
        />
      </div>
      <template #footer>
        <button class="btn btn-ghost" :disabled="analyzing" @click="closeModal">
          {{ analysisResult ? 'Close' : 'Cancel' }}
        </button>
        <button
          v-if="!analysisResult"
          class="btn btn-primary"
          :disabled="analyzing || threadLookup"
          @click="runAnalysis"
        >
          <span v-if="analyzing" class="spinner sm"></span>
          {{ analyzing ? `Analyzing… ${elapsed}s` : analysisError ? 'Retry' : 'Send to LLM' }}
        </button>
      </template>
    </Modal>

    <BenignRuleModal
      :open="showBenign"
      :event-id="event?.id ?? null"
      @close="showBenign = false"
      @created="onBenignCreated"
    />
  </div>
</template>

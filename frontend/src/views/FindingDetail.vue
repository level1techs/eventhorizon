<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ApiClientError, getFinding, getFindingHistory, triggerAnalysis, updateFinding } from '@/api'
import { fmtTime } from '@/composables/useTimezone'
import type {
  AnalyzeAnalysis,
  AnalyzeContext,
  BenignRuleCreateResult,
  EventResponse,
  FindingHistoryEntry,
  FindingResponse,
  FindingStatus,
} from '@/types'
import { analysisCitations, normalizeAnalysis } from '@/utils/analysis'
import { benignBadge } from '@/utils/benign'
import { historyLines } from '@/utils/history'
import Panel from '@/components/Panel.vue'
import StatusPill from '@/components/StatusPill.vue'
import Timeline from '@/components/Timeline.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import Modal from '@/components/Modal.vue'
import LlmErrorAlert from '@/components/LlmErrorAlert.vue'
import AnalysisResult from '@/components/AnalysisResult.vue'
import BenignRuleModal from '@/components/BenignRuleModal.vue'

const props = defineProps<{ id: string }>()
const router = useRouter()

const finding = ref<FindingResponse | null>(null)
const loading = ref(true)
const error = ref('')

// Lifecycle transition modal.
interface LifecycleAction {
  status: FindingStatus
  label: string
  cls: string
}
const showStatusModal = ref(false)
const pendingStatus = ref<FindingStatus | null>(null)
const statusNote = ref('')
const statusError = ref('')
const statusBusy = ref(false)

const STATUS_LABELS: Record<FindingStatus, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  resolved: 'Resolved',
  false_positive: 'False positive',
}

const lifecycleActions = computed<LifecycleAction[]>(() => {
  const state = finding.value?.status ?? 'open'
  const resolve: LifecycleAction = { status: 'resolved', label: 'Resolve', cls: '' }
  const falsePositive: LifecycleAction = {
    status: 'false_positive',
    label: 'False positive',
    cls: '',
  }
  const reopen: LifecycleAction = { status: 'open', label: 'Reopen', cls: '' }
  if (state === 'open') {
    return [
      { status: 'acknowledged', label: 'Acknowledge', cls: 'btn-primary' },
      resolve,
      falsePositive,
    ]
  }
  if (state === 'acknowledged') return [resolve, falsePositive, reopen]
  return [reopen]
})

const pendingAction = computed(
  () => lifecycleActions.value.find((a) => a.status === pendingStatus.value) ?? null,
)

const statusModalTitle = computed(() => {
  switch (pendingStatus.value) {
    case 'acknowledged': return 'Acknowledge finding'
    case 'resolved': return 'Resolve finding'
    case 'false_positive': return 'Mark as false positive'
    case 'open': return 'Reopen finding'
    default: return 'Update finding'
  }
})

function statusLabel(status: FindingStatus | string | undefined): string {
  return STATUS_LABELS[(status as FindingStatus) ?? 'open'] ?? String(status)
}

function statusBadgeCls(status: FindingStatus | string | undefined): string {
  return `badge-status-${String(status ?? 'open').replace(/_/g, '-')}`
}

/** A status in the history list; null means the finding was deleted. */
function historyStatus(status: string | null): string {
  return status === null ? 'deleted' : statusLabel(status)
}

// The API caps a note at this many characters (it is kept in the history).
const NOTE_MAX = 2000

// What the status dialog says about the change being made.
const statusModalNotes = computed(() => {
  const notes = [
    'Changing status does not delete this finding or its linked evidence events. ' +
      "Every change, with its note, stays in the finding's history.",
  ]
  if (pendingStatus.value === 'open') {
    notes.push(
      'Reopening clears the acknowledgement time and note on the finding; the history keeps both.',
    )
  }
  if (pendingStatus.value === 'resolved' || pendingStatus.value === 'false_positive') {
    notes.push(
      'This releases the retention hold on its evidence: retention may then delete those events ' +
        'once they reach their retention age.',
    )
  }
  return notes
})

function beginStatusChange(status: FindingStatus) {
  if (statusBusy.value) return
  pendingStatus.value = status
  statusNote.value = ''
  statusError.value = ''
  showStatusModal.value = true
}

function closeStatusModal() {
  if (statusBusy.value) return
  showStatusModal.value = false
  pendingStatus.value = null
  statusNote.value = ''
  statusError.value = ''
}

async function confirmStatusChange() {
  // Change the finding on screen, never the id in the URL.
  const current = finding.value
  if (!pendingStatus.value || statusBusy.value || !current) return
  statusBusy.value = true
  statusError.value = ''
  try {
    finding.value = await updateFinding(current.id, {
      status: pendingStatus.value,
      note: statusNote.value.trim() || undefined,
    })
    showStatusModal.value = false
    pendingStatus.value = null
    statusNote.value = ''
    await loadHistory()
  } catch (e) {
    statusError.value = e instanceof Error ? e.message : String(e)
  } finally {
    statusBusy.value = false
  }
}

// LLM thread analysis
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
const inlineTargetId = ref<string | number | null>(null)

// Set when this page goes away, so a late analysis response cannot navigate
// the user away from wherever they went in the meantime.
let unmounted = false

let elapsedTimer: ReturnType<typeof setInterval> | undefined

const modalTitle = computed(() =>
  analysisResult.value ? 'Thread Analysis Result' : 'Continue Investigation — Cloud Handoff Preview',
)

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
  inlineTargetId.value = null
  elapsed.value = 0
}

function openCloudPreview() {
  resetAnalysis()
  showCloudPreview.value = true
}

function closeModal() {
  if (analyzing.value) return
  showCloudPreview.value = false
}

function openFinding(id: string | number) {
  showCloudPreview.value = false
  // The thread summary is already saved here; closing reveals the refreshed
  // panel instead of re-navigating to the same route.
  if (String(id) === String(finding.value?.id ?? props.id)) return
  router.push(`/findings/${id}`)
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Defensive support for a future asynchronous backend: poll the analysed
 * finding for a changed ai_analysis (120 s cap).
 */
async function pollForThreadAnalysis(findingId: string, before: unknown): Promise<AnalyzeAnalysis | null> {
  const started = Date.now()
  const beforeText =
    typeof before === 'string' ? before : JSON.stringify(before ?? null)
  while (Date.now() - started < 120_000) {
    await sleep(2500)
    if (!showCloudPreview.value) return null
    try {
      const fresh = await getFinding(findingId)
      const afterText =
        typeof fresh.ai_analysis === 'string'
          ? fresh.ai_analysis
          : JSON.stringify(fresh.ai_analysis ?? null)
      if (afterText !== beforeText) {
        finding.value = fresh
        return normalizeAnalysis(fresh.ai_analysis)
      }
    } catch {
      // Transient read failure: keep polling until the cap.
    }
  }
  throw new ApiClientError(
    'Thread analysis is taking longer than expected. It may still complete in the background — reopen this finding in a moment.',
    'llm_timeout',
    0,
  )
}

function badgeCls(sev: string): string {
  switch (sev) {
    case 'critical': return 'badge-critical'
    case 'high': return 'badge-high'
    case 'medium': return 'badge-warning'
    case 'warning': return 'badge-warning'
    case 'low': return 'badge-info'
    default: return 'badge-info'
  }
}

// Labelled by the mode the tag was written in (see utils/benign.ts).
const badge = computed(() => (finding.value?.benign ? benignBadge(finding.value.benign) : null))

// --- History ---------------------------------------------------------------
// A plain list, oldest first; "Created" comes from the finding row itself.

const historyEntries = ref<FindingHistoryEntry[]>([])
const historyError = ref('')
const historyRows = computed(() => historyLines(historyEntries.value))

async function loadHistory() {
  try {
    historyEntries.value = (await getFindingHistory(String(finding.value?.id ?? props.id))).items
    historyError.value = ''
  } catch (e) {
    historyError.value = e instanceof Error ? e.message : String(e)
  }
}

// --- Mark as benign -------------------------------------------------------

const showBenign = ref(false)
const benignMessage = ref('')

function openBenign() {
  showBenign.value = true
}

async function onBenignCreated(rule: BenignRuleCreateResult) {
  showBenign.value = false
  benignMessage.value =
    `Benign rule “${rule.name}” created. This finding keeps its original ` +
    'severity and status; matching events are tagged from now on.'
  await load()
}

const evidence = computed<EventResponse[]>(() => finding.value?.evidence ?? [])
const related = computed<FindingResponse[]>(() => finding.value?.related ?? [])
const ai = computed<AnalyzeAnalysis | null>(() => normalizeAnalysis(finding.value?.ai_analysis))
const aiCitations = computed(() => analysisCitations(ai.value))

const aiState = computed(() => {
  const a = ai.value
  if (!a) return { cls: 'info', text: 'NO AI ANALYSIS' }
  if (a.status === 'pending' || a.status === 'running') {
    return { cls: 'warn', text: (a.status ?? 'running').toUpperCase() }
  }
  if (a.status === 'failed') return { cls: 'err', text: 'FAILED' }
  return { cls: 'ok', text: 'AI ANALYZED' }
})

async function load() {
  loading.value = true
  error.value = ''
  try {
    finding.value = await getFinding(props.id)
    await loadHistory()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function refreshFinding() {
  try {
    finding.value = await getFinding(String(finding.value?.id ?? props.id))
  } catch {
    // Keep the previous copy; the modal already shows the response.
  }
  await loadHistory()
}

async function continueThread() {
  // Analyse the finding on screen (the one the preview lists), never the id
  // in the URL.
  const current = finding.value
  if (analyzing.value || !current) return
  const findingId = String(current.id)
  const before = current.ai_analysis ?? null
  analysisError.value = null
  analysisResult.value = null
  findingsCreated.value = []
  skippedDuplicates.value = 0
  analysisContext.value = null
  try {
    analyzing.value = true
    startElapsed()
    const response = await triggerAnalysis({ mode: 'thread_summary', finding_id: findingId })
    const result = normalizeAnalysis(response.analysis) ?? (await pollForThreadAnalysis(findingId, before))
    if (!result) return
    const created = response.findings_created ?? []
    const updated = response.updated_finding_id ?? null
    const target = created.length > 0 ? created[0] : updated
    if (target !== null && target !== undefined && String(target) !== findingId) {
      // The user left this page while the analysis ran: do not pull them back.
      if (unmounted) return
      // A new durable finding: go straight there.  No result flash, no timer.
      showCloudPreview.value = false
      router.push(`/findings/${target}`)
      return
    }
    // No new finding, or the summary updated this finding: keep the result
    // inline so the reader can finish it in place, then close at their pace.
    analysisResult.value = result
    findingsCreated.value = created
    skippedDuplicates.value = response.skipped_duplicates ?? 0
    analysisContext.value = response.context ?? null
    inlineTargetId.value = target ?? null
    // The backend persists thread summaries onto this finding even when the
    // model's findings were duplicates, so refresh the panel behind the modal.
    await refreshFinding()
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
      <div style="min-width: 0">
        <RouterLink to="/findings" class="muted" style="font-size: 0.78rem">← Findings</RouterLink>
        <div class="row" style="gap: 10px; align-items: center; margin-top: 4px">
          <h1 style="margin: 0">{{ finding?.title ?? 'Finding' }}</h1>
          <span v-if="finding" class="badge" :class="statusBadgeCls(finding.status)">
            {{ statusLabel(finding.status) }}
          </span>
          <span v-if="badge" class="badge" :class="badge.cls" :title="badge.title">
            {{ badge.label }}
          </span>
        </div>
      </div>
      <div class="spacer"></div>
      <div class="row" style="gap: 8px; flex-wrap: wrap; justify-content: flex-end">
        <button
          v-for="action in lifecycleActions"
          :key="action.status"
          class="btn"
          :class="action.cls"
          :disabled="statusBusy"
          @click="beginStatusChange(action.status)"
        >
          {{ action.label }}
        </button>
        <button class="btn btn-primary" :disabled="analyzing || !finding" @click="openCloudPreview">
          <span v-if="analyzing" class="spinner sm"></span>
          Continue thread (AI)
        </button>
        <button
          class="btn"
          :disabled="statusBusy || !finding?.event_id"
          title="Create a scoped, tag-only baseline from this finding's anchor event"
          @click="openBenign"
        >
          Mark as benign…
        </button>
      </div>
    </div>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="benignMessage" class="alert alert-success">{{ benignMessage }}</div>
    <LoadingSpinner v-if="loading" label="Loading finding…" />

    <template v-else-if="finding">
      <Panel title="Finding">
        <div class="row" style="gap: 10px; margin-bottom: 12px">
          <span class="badge" :class="badgeCls(finding.severity)">{{ finding.severity }}</span>
          <span class="badge badge-info">{{ finding.type }}</span>
          <span class="badge" :class="statusBadgeCls(finding.status)">{{ statusLabel(finding.status) }}</span>
          <span v-if="badge" class="badge" :class="badge.cls" :title="badge.title">
            {{ badge.label }}
          </span>
          <StatusPill :status="aiState.cls" :label="aiState.text" />
        </div>
        <p style="margin: 0 0 14px">{{ finding.description || 'No description.' }}</p>
        <dl class="kv">
          <dt>ID</dt><dd class="mono">{{ finding.id }}</dd>
          <dt>Status</dt>
          <dd><span class="badge" :class="statusBadgeCls(finding.status)">{{ statusLabel(finding.status) }}</span></dd>
          <dt v-if="finding.benign">Benign baseline</dt>
          <dd v-if="finding.benign">
            {{ finding.benign.name || `rule ${finding.benign.rule_id}` }}
            <span v-if="finding.benign.rule_version != null" class="muted">v{{ finding.benign.rule_version }}</span>
            <span class="muted">· {{ finding.benign.effective_mode }}</span>
            <span v-if="finding.benign.mode_at_tag" class="muted">· tagged in {{ finding.benign.mode_at_tag }} mode</span>
            <span v-if="finding.benign.shadow_until && finding.benign.effective_mode === 'shadow'" class="muted">
              · shadow until {{ fmtTime(finding.benign.shadow_until) }}
            </span>
          </dd>
          <dt>Acknowledged</dt>
          <dd class="mono">{{ finding.acknowledged_at ? fmtTime(finding.acknowledged_at) : '—' }}</dd>
          <dt v-if="finding.acknowledged_note">Note</dt>
          <dd v-if="finding.acknowledged_note" style="white-space: pre-wrap">{{ finding.acknowledged_note }}</dd>
          <dt>Created</dt><dd class="mono">{{ fmtTime(finding.created_at) }}</dd>
          <dt>Computer</dt><dd>{{ finding.computer || '—' }}</dd>
          <dt>Anchor event</dt>
          <dd>
            <RouterLink v-if="finding.event_id" :to="`/events/${finding.event_id}`" class="mono">{{ finding.event_id }}</RouterLink>
            <span v-else class="muted">—</span>
          </dd>
        </dl>
      </Panel>

      <Panel title="History" subtitle="Every change to this finding, oldest first">
        <div v-if="historyError" class="alert alert-error" role="alert" style="margin: 0">
          History not loaded: {{ historyError }}
        </div>
        <div v-else class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Change</th>
                <th>Status</th>
                <th>Note</th>
                <th>By</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td class="mono">{{ fmtTime(finding.created_at) }}</td>
                <td>Created</td>
                <td class="muted">—</td>
                <td class="muted">{{ finding.model_used ? `by ${finding.model_used}` : '' }}</td>
                <td class="muted">—</td>
              </tr>
              <template v-for="line in historyRows" :key="line.id">
                <tr v-if="line.gapBefore">
                  <td colspan="5" class="muted" style="font-size: 0.78rem">
                    The status changed here without a history row (an older release, or a direct
                    database change).
                  </td>
                </tr>
                <tr>
                  <td class="mono">{{ fmtTime(line.at) }}</td>
                  <td>{{ line.label }}</td>
                  <td>
                    <template v-if="line.from !== line.to">
                      {{ historyStatus(line.from) }} → {{ historyStatus(line.to) }}
                    </template>
                    <template v-else>{{ historyStatus(line.to) }}</template>
                  </td>
                  <td style="white-space: pre-wrap">{{ line.note ?? '' }}</td>
                  <td class="mono muted">{{ line.actor }}</td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="Evidence chain" subtitle="Linked events in this thread">
        <Timeline v-if="evidence.length > 0" :events="evidence" @select="openEvent" />
        <div v-else class="empty-state" style="padding: 20px">
          <span class="empty-title">No evidence events loaded</span>
          <span class="empty-body">Evidence IDs: {{ finding.evidence_ids?.join(', ') || 'none' }}</span>
        </div>
        <p
          v-if="finding.missing_evidence_ids && finding.missing_evidence_ids.length > 0"
          class="muted"
          role="status"
          style="margin: 10px 0 0; font-size: 0.78rem"
        >
          {{ finding.missing_evidence_ids.length }} linked event(s) are no longer stored (IDs
          {{ finding.missing_evidence_ids.join(', ') }}): removed by retention, by deleting a computer,
          or by an earlier release's repeat collapse.
        </p>
      </Panel>

      <Panel title="AI analysis" subtitle="Model output is analysis, never evidence">
        <template #actions>
          <span class="muted" style="font-size: 0.74rem">{{ finding.model_used || ai?.model || '—' }}</span>
        </template>
        <div v-if="!ai" class="empty-state" style="padding: 24px">
          <span class="empty-title">No AI analysis yet</span>
          <span class="empty-body">Run “Continue thread” to produce a durable thread summary with citations.</span>
        </div>
        <div v-else-if="ai.status === 'pending' || ai.status === 'running'" class="loading-state">
          <span class="spinner"></span><span>Analysis in progress…</span>
        </div>
        <div v-else-if="ai.status === 'failed'" class="alert alert-error" style="margin: 0">
          Analysis failed: {{ ai.error || 'unknown error' }}
        </div>
        <div v-else class="stack" style="gap: 12px">
          <AnalysisResult :analysis="ai" />
          <div v-if="aiCitations.length > 0">
            <span class="eyebrow-label">Citations</span>
            <div class="row" style="margin-top: 6px">
              <RouterLink
                v-for="c in aiCitations"
                :key="c"
                :to="`/events/${c}`"
                class="badge badge-info"
                style="text-decoration: none"
              >
                {{ c }}
              </RouterLink>
            </div>
          </div>
        </div>
      </Panel>

      <Panel v-if="related.length > 0" title="Related findings">
        <div class="stack" style="gap: 8px">
          <RouterLink
            v-for="r in related"
            :key="r.id"
            :to="`/findings/${r.id}`"
            class="row"
            style="padding: 8px 10px; border: 1px solid var(--border); border-radius: 6px; text-decoration: none; color: var(--fg)"
          >
            <span class="badge" :class="badgeCls(r.severity)">{{ r.severity }}</span>
            <span class="grow truncate">{{ r.title }}</span>
            <span class="muted mono" style="font-size: 0.72rem">{{ fmtTime(r.created_at) }}</span>
          </RouterLink>
        </div>
      </Panel>
    </template>

    <Modal
      :open="showStatusModal"
      :title="statusModalTitle"
      width="520px"
      :close-on-esc="!statusBusy"
      :close-on-overlay="!statusBusy"
      @close="closeStatusModal"
    >
      <div class="stack" style="gap: 12px">
        <div class="alert alert-info" style="margin: 0">
          <p v-for="note in statusModalNotes" :key="note" style="margin: 0 0 6px">{{ note }}</p>
        </div>
        <div class="field">
          <label for="status-note">Note (optional, kept in the history)</label>
          <textarea
            id="status-note"
            v-model="statusNote"
            placeholder="Why is this finding being changed?"
            :maxlength="NOTE_MAX"
            :disabled="statusBusy"
          ></textarea>
          <span class="muted" style="font-size: 0.72rem">{{ statusNote.length }} / {{ NOTE_MAX }}</span>
        </div>
        <div v-if="statusError" class="alert alert-error" role="alert" style="margin: 0">{{ statusError }}</div>
      </div>
      <template #footer>
        <button class="btn btn-ghost" :disabled="statusBusy" @click="closeStatusModal">Cancel</button>
        <button
          class="btn"
          :class="pendingAction?.cls || 'btn-primary'"
          :disabled="statusBusy"
          @click="confirmStatusChange"
        >
          <span v-if="statusBusy" class="spinner sm"></span>
          {{ statusBusy ? 'Updating…' : pendingAction?.label || 'Update' }}
        </button>
      </template>
    </Modal>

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
        <p v-if="inlineTargetId === null" class="muted" style="margin: 0; font-size: 0.78rem">
          No new finding was created. This result is shown here only.
        </p>
        <p v-else class="muted" style="margin: 0; font-size: 0.78rem">
          The thread summary has been saved to this finding. Close this dialog to read it in the panel.
        </p>
      </div>
      <div v-else class="stack" style="gap: 12px">
        <div class="alert alert-warn">
          This sends the finding and its evidence chain to the configured LLM endpoint for a thread
          summary. Nothing leaves the appliance without this explicit action.
        </div>
        <dl class="kv">
          <dt>Finding</dt><dd class="mono">#{{ finding?.id }}</dd>
          <dt>Title</dt><dd>{{ finding?.title }}</dd>
          <dt>Severity</dt><dd>{{ finding?.severity }}</dd>
          <dt>Evidence</dt><dd class="mono">{{ finding?.evidence_ids?.length ?? 0 }} event(s)</dd>
        </dl>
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
          v-if="analysisResult && inlineTargetId !== null"
          class="btn btn-primary"
          @click="openFinding(inlineTargetId)"
        >
          Open finding →
        </button>
        <button
          v-else-if="!analysisResult"
          class="btn btn-primary"
          :disabled="analyzing"
          @click="continueThread"
        >
          <span v-if="analyzing" class="spinner sm"></span>
          {{ analyzing ? `Analyzing… ${elapsed}s` : analysisError ? 'Retry' : 'Send to LLM' }}
        </button>
      </template>
    </Modal>

    <BenignRuleModal
      :open="showBenign"
      :event-id="finding?.event_id ?? null"
      :finding-id="finding?.id ?? null"
      @close="showBenign = false"
      @created="onBenignCreated"
    />
  </div>
</template>

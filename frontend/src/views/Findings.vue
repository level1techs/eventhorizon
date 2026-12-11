<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  bulkFindings,
  getFindings,
  purgeFindings,
  updateFinding,
  type FindingBulkAction,
} from '@/api'
import type {
  BenignRuleCreateResult,
  FindingResponse,
  FindingStatus,
  FindingStatusCounts,
} from '@/types'
import Panel from '@/components/Panel.vue'
import EmptyState from '@/components/EmptyState.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import Modal from '@/components/Modal.vue'
import BenignRuleModal from '@/components/BenignRuleModal.vue'
import { fmtTime } from '@/composables/useTimezone'
import { benignBadge } from '@/utils/benign'

const router = useRouter()

type StatusTab = 'all' | FindingStatus

const statusTabs: Array<{ key: StatusTab; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'open', label: 'Open' },
  { key: 'acknowledged', label: 'Acknowledged' },
  { key: 'resolved', label: 'Resolved' },
  { key: 'false_positive', label: 'False positive' },
]

const STATUS_LABELS: Record<FindingStatus, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  resolved: 'Resolved',
  false_positive: 'False positive',
}

// Pages of PAGE_SIZE rows, filtered on the server. Offsets stay multiples of
// the page size (the API turns an offset into a page number).
const PAGE_SIZE = 50

const findings = ref<FindingResponse[]>([])
const total = ref(0)
const page = ref(1)
// Per-severity totals for the current status and type filters; null when the
// collector does not report them.
const severityCounts = ref<Record<string, number> | null>(null)
const loading = ref(true)
const error = ref('')
const actionMessage = ref('')

const statusFilter = ref<StatusTab>('all')
const counts = ref<FindingStatusCounts>({
  open: 0,
  acknowledged: 0,
  resolved: 0,
  false_positive: 0,
})

const severityFilter = ref('')
const typeFilter = ref('')

const severities = ['critical', 'high', 'medium', 'low', 'warning', 'info']
const types = ['security', 'reliability', 'pattern', 'ioc']

const selected = ref<Set<string>>(new Set())
const bulkNote = ref('')
const bulkBusy = ref(false)
const rowBusy = ref<string | null>(null)

// From the collector's severity_counts, which apply the status and type
// filters but never the severity filter, so picking a severity does not
// collapse the chart to one bar. Severities outside the list above are summed
// into "other", so the bars always add up to the total.
const severityBreakdown = computed(() => {
  const source = severityCounts.value
  if (!source) return []
  const rows = severities.map((s) => ({ severity: s, count: Number(source[s] ?? 0) || 0 }))
  let other = 0
  for (const [key, value] of Object.entries(source)) {
    if (!severities.includes(key)) other += Number(value) || 0
  }
  if (other > 0) rows.push({ severity: 'other', count: other })
  return rows
})

const totalPages = computed(() => Math.max(1, Math.ceil(total.value / PAGE_SIZE)))

const rangeText = computed(() => {
  if (findings.value.length === 0) return `0 of ${total.value}`
  const first = (page.value - 1) * PAGE_SIZE + 1
  return `${first}–${first + findings.value.length - 1} of ${total.value}`
})

const maxSeverity = computed(() => Math.max(1, ...severityBreakdown.value.map((s) => s.count)))

const allCount = computed(
  () =>
    counts.value.open +
    counts.value.acknowledged +
    counts.value.resolved +
    counts.value.false_positive,
)

const emptyTitle = computed(() => {
  if (severityFilter.value || typeFilter.value) return 'No findings match these filters'
  return statusFilter.value === 'all'
    ? 'No findings'
    : `No ${STATUS_LABELS[statusFilter.value].toLowerCase()} findings`
})

function countFor(key: StatusTab): number {
  return key === 'all' ? allCount.value : counts.value[key]
}

function statusLabel(status: FindingStatus | string | undefined): string {
  return STATUS_LABELS[(status as FindingStatus) ?? 'open'] ?? String(status)
}

function statusBadgeCls(status: FindingStatus | string | undefined): string {
  const key = String(status ?? 'open').replace(/_/g, '-')
  return `badge-status-${key}`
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


// --- Mark as benign -------------------------------------------------------

const showBenign = ref(false)
const benignTarget = ref<FindingResponse | null>(null)

function openBenign(f: FindingResponse) {
  benignTarget.value = f
  showBenign.value = true
}

function closeBenign() {
  showBenign.value = false
  benignTarget.value = null
}

async function onBenignCreated(rule: BenignRuleCreateResult) {
  showBenign.value = false
  benignTarget.value = null
  actionMessage.value = `Benign rule “${rule.name}” created. Existing events keep their severity; matching events are tagged from now on.`
  await load()
}

let autoSelectedStatus = false
// Filter changes and page moves share one token: only the latest answer may
// replace the list.
let loadSeq = 0

async function load() {
  const seq = ++loadSeq
  loading.value = true
  try {
    const res = await getFindings({
      status: statusFilter.value === 'all' ? undefined : statusFilter.value,
      severity: severityFilter.value || undefined,
      type: typeFilter.value || undefined,
      limit: PAGE_SIZE,
      offset: (page.value - 1) * PAGE_SIZE,
    })
    if (seq !== loadSeq) return
    findings.value = res.items ?? []
    total.value = res.total ?? 0
    if (res.status_counts) counts.value = res.status_counts
    severityCounts.value = res.severity_counts ?? null
    error.value = ''

    // First visit: open findings are the working queue. Fall back to All when
    // there is nothing open.
    if (!autoSelectedStatus) {
      autoSelectedStatus = true
      if (statusFilter.value === 'all' && counts.value.open > 0) {
        statusFilter.value = 'open'
        await load()
        return
      }
    }

    // Acknowledging or deleting the last rows of the last page leaves it
    // empty: move to the new last page.
    if (findings.value.length === 0 && page.value > totalPages.value) {
      page.value = totalPages.value
      await load()
      return
    }

    // Drop selections that are no longer in the current view.
    const present = new Set(findings.value.map((f) => String(f.id)))
    selected.value = new Set([...selected.value].filter((id) => present.has(id)))
  } catch (e) {
    if (seq !== loadSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

function selectStatus(key: StatusTab) {
  if (statusFilter.value === key) return
  statusFilter.value = key
  page.value = 1
  selected.value = new Set()
  actionMessage.value = ''
  void load()
}

function goPage(p: number) {
  if (p < 1 || p > totalPages.value || p === page.value) return
  page.value = p
  void load()
}

watch([severityFilter, typeFilter], () => {
  page.value = 1
  selected.value = new Set()
  void load()
})

function openFinding(f: FindingResponse) {
  router.push(`/findings/${f.id}`)
}

function isSelected(id: string | number): boolean {
  return selected.value.has(String(id))
}

function toggleSelected(id: string | number) {
  const key = String(id)
  const next = new Set(selected.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  selected.value = next
}

async function runBulk(action: FindingBulkAction) {
  if (bulkBusy.value) return
  const ids = [...selected.value].map(Number).filter((id) => Number.isFinite(id))
  if (ids.length === 0) return
  if (
    action === 'delete' &&
    !window.confirm(
      `Delete ${ids.length} selected finding(s)? This cannot be undone; each keeps a ` +
        'tombstone in its history. Their linked events are kept.',
    )
  ) {
    return
  }

  bulkBusy.value = true
  error.value = ''
  actionMessage.value = ''
  try {
    const res = await bulkFindings({
      ids,
      action,
      note: bulkNote.value.trim() || undefined,
    })
    const changed = res.updated ?? res.deleted ?? 0
    actionMessage.value =
      action === 'delete'
        ? `${changed} finding(s) deleted.`
        : `${changed} finding(s) updated.`
    selected.value = new Set()
    bulkNote.value = ''
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    bulkBusy.value = false
  }
}

async function acknowledgeOne(f: FindingResponse) {
  if (rowBusy.value) return
  rowBusy.value = String(f.id)
  error.value = ''
  actionMessage.value = ''
  try {
    await updateFinding(f.id, { status: 'acknowledged' })
    actionMessage.value = `Finding ${f.id} acknowledged.`
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    rowBusy.value = null
  }
}

// --- Cleanup modal ---------------------------------------------------------

const cleanupAges = [7, 30, 90, 180]
const cleanupStatusOptions: Array<{ value: FindingStatus; label: string }> = [
  { value: 'acknowledged', label: 'Acknowledged' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'false_positive', label: 'False positive' },
]

const showCleanup = ref(false)
const cleanupDays = ref(30)
const cleanupStatuses = ref<FindingStatus[]>(['resolved', 'false_positive'])
const cleanupCount = ref(0)
const cleanupCounting = ref(false)
const cleanupConfirm = ref('')
const cleanupBusy = ref(false)
const cleanupError = ref('')
const cleanupDone = ref('')

let cleanupTimer: ReturnType<typeof setTimeout> | undefined
let cleanupSeq = 0

function scheduleCleanupCount() {
  if (cleanupTimer !== undefined) clearTimeout(cleanupTimer)
  cleanupTimer = setTimeout(() => {
    cleanupTimer = undefined
    void refreshCleanupCount()
  }, 250)
}

async function refreshCleanupCount() {
  if (!showCleanup.value) return
  if (cleanupStatuses.value.length === 0) {
    cleanupCount.value = 0
    return
  }
  const seq = ++cleanupSeq
  cleanupCounting.value = true
  try {
    const res = await purgeFindings({
      older_than_days: cleanupDays.value,
      status: [...cleanupStatuses.value],
      dry_run: true,
    })
    if (seq === cleanupSeq) cleanupCount.value = res.matched
  } catch (e) {
    if (seq === cleanupSeq) cleanupError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === cleanupSeq) cleanupCounting.value = false
  }
}

function toggleCleanupStatus(value: FindingStatus) {
  const next = new Set(cleanupStatuses.value)
  if (next.has(value)) next.delete(value)
  else next.add(value)
  cleanupStatuses.value = [...next]
  cleanupDone.value = ''
  scheduleCleanupCount()
}

function openCleanup() {
  cleanupDays.value = 30
  cleanupStatuses.value = ['resolved', 'false_positive']
  cleanupCount.value = 0
  cleanupConfirm.value = ''
  cleanupError.value = ''
  cleanupDone.value = ''
  showCleanup.value = true
  void refreshCleanupCount()
}

function closeCleanup() {
  if (cleanupBusy.value) return
  showCleanup.value = false
  cleanupConfirm.value = ''
}

async function runCleanup() {
  if (cleanupBusy.value) return
  if (cleanupConfirm.value.trim().toUpperCase() !== 'DELETE') return
  if (cleanupStatuses.value.length === 0) return

  cleanupBusy.value = true
  cleanupError.value = ''
  cleanupDone.value = ''
  try {
    const res = await purgeFindings({
      older_than_days: cleanupDays.value,
      status: [...cleanupStatuses.value],
    })
    cleanupDone.value = `${res.deleted} finding(s) deleted. Linked events were kept.`
    cleanupConfirm.value = ''
    await load()
    await refreshCleanupCount()
  } catch (e) {
    cleanupError.value = e instanceof Error ? e.message : String(e)
  } finally {
    cleanupBusy.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Findings</h1>
        <p class="muted" style="margin: 0">{{ rangeText }} finding(s)</p>
      </div>
      <div class="spacer"></div>
      <button class="btn" @click="openCleanup">Clean up…</button>
    </div>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="actionMessage" class="alert alert-success">{{ actionMessage }}</div>

    <div class="status-tabs" role="tablist" aria-label="Finding status">
      <button
        v-for="tab in statusTabs"
        :key="tab.key"
        class="status-tab"
        :class="{ active: statusFilter === tab.key }"
        role="tab"
        :aria-selected="statusFilter === tab.key"
        @click="selectStatus(tab.key)"
      >
        {{ tab.label }}
        <span class="tab-count">{{ countFor(tab.key) }}</span>
      </button>
    </div>

    <div v-if="selected.size > 0" class="panel bulk-bar">
      <div class="bulk-bar-row">
        <strong>{{ selected.size }}</strong>&nbsp;selected
        <input
          v-model="bulkNote"
          type="text"
          maxlength="2000"
          class="bulk-note"
          placeholder="Note (optional)"
          aria-label="Bulk action note"
        />
      </div>
      <div class="bulk-bar-actions">
        <button class="btn btn-sm" :disabled="bulkBusy" @click="runBulk('acknowledge')">Acknowledge</button>
        <button class="btn btn-sm" :disabled="bulkBusy" @click="runBulk('resolve')">Resolve</button>
        <button class="btn btn-sm" :disabled="bulkBusy" @click="runBulk('false_positive')">False positive</button>
        <button class="btn btn-sm" :disabled="bulkBusy" @click="runBulk('reopen')">Reopen</button>
        <button class="btn btn-sm btn-danger" :disabled="bulkBusy" @click="runBulk('delete')">Delete</button>
        <span v-if="bulkBusy" class="spinner sm"></span>
      </div>
    </div>

    <Panel
      v-if="severityBreakdown.length > 0"
      title="Severity breakdown"
      subtitle="All severities for the selected status and type"
    >
      <div class="stack" style="gap: 8px">
        <div v-for="s in severityBreakdown" :key="s.severity" class="row" style="gap: 10px">
          <span class="badge" :class="badgeCls(s.severity)" style="width: 90px; justify-content: center">{{ s.severity }}</span>
          <div style="flex: 1; height: 12px; background: var(--panel-inner); border-radius: 3px; overflow: hidden">
            <div
              class="sev-bar"
              :class="`sev-${s.severity}`"
              :style="{ width: `${Math.max(2, Math.round((s.count / maxSeverity) * 100))}%` }"
            ></div>
          </div>
          <span class="mono" style="width: 40px; text-align: right">{{ s.count }}</span>
        </div>
      </div>
    </Panel>

    <Panel title="Filters">
      <div class="form-row">
        <div class="field">
          <label for="fn-sev">Severity</label>
          <select id="fn-sev" v-model="severityFilter">
            <option value="">All</option>
            <option v-for="s in severities" :key="s" :value="s">{{ s }}</option>
          </select>
        </div>
        <div class="field">
          <label for="fn-type">Type</label>
          <select id="fn-type" v-model="typeFilter">
            <option value="">All</option>
            <option v-for="t in types" :key="t" :value="t">{{ t }}</option>
          </select>
        </div>
      </div>
    </Panel>

    <LoadingSpinner v-if="loading" label="Loading findings…" />

    <EmptyState
      v-else-if="findings.length === 0"
      :title="emptyTitle"
      body="Findings appear when deterministic detectors or LLM analysis flag activity on monitored computers."
    />

    <div v-else class="card-grid">
      <div
        v-for="f in findings"
        :key="f.id"
        class="card finding-card"
        :class="{ 'benign-card': !!f.benign }"
        @click="openFinding(f)"
      >
        <div class="row" style="justify-content: space-between; gap: 8px; align-items: flex-start">
          <div class="row" style="gap: 8px; align-items: center">
            <input
              type="checkbox"
              :checked="isSelected(f.id)"
              :aria-label="`Select finding ${f.id}`"
              @click.stop
              @change="toggleSelected(f.id)"
            />
            <span class="badge" :class="badgeCls(f.severity)">{{ f.severity }}</span>
          </div>
          <div class="row" style="gap: 6px; align-items: center">
            <span
              v-if="f.benign"
              class="badge"
              :class="benignBadge(f.benign).cls"
              :title="benignBadge(f.benign).title"
            >
              {{ benignBadge(f.benign).label }}
            </span>
            <span class="badge" :class="statusBadgeCls(f.status)">{{ statusLabel(f.status) }}</span>
            <span v-if="f.ai_analysis" class="badge badge-success">AI</span>
          </div>
        </div>
        <!-- The keyboard path to the detail page is this link. The card keeps
             its click for the mouse, but no key handler of its own, so Enter
             and Space on the checkbox and buttons act on them. -->
        <h3 style="margin: 10px 0 4px">
          <RouterLink :to="`/findings/${f.id}`" class="finding-title-link" @click.stop>
            {{ f.title }}
          </RouterLink>
        </h3>
        <p class="muted" style="margin: 0 0 10px; font-size: 0.8rem; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden">
          {{ f.description || 'No description.' }}
        </p>
        <div class="row" style="justify-content: space-between; font-size: 0.74rem">
          <span class="muted mono">{{ f.type }}</span>
          <span class="muted mono">{{ fmtTime(f.created_at) }}</span>
        </div>
        <div class="row" style="margin-top: 8px; font-size: 0.74rem; gap: 8px">
          <span class="mono">{{ (f.evidence_ids?.length ?? 0) }} evidence</span>
          <span v-if="f.computer" class="muted">· {{ f.computer }}</span>
          <span class="spacer"></span>
          <button class="btn btn-sm btn-ghost" @click.stop="openBenign(f)">
            Mark benign…
          </button>
          <button
            v-if="f.status === 'open'"
            class="btn btn-sm btn-ghost"
            :disabled="rowBusy === String(f.id)"
            @click.stop="acknowledgeOne(f)"
          >
            <span v-if="rowBusy === String(f.id)" class="spinner sm"></span>
            Acknowledge
          </button>
        </div>
      </div>
    </div>

    <div v-if="totalPages > 1" class="pagination">
      <button class="btn" :disabled="page <= 1 || loading" @click="goPage(page - 1)">← Prev</button>
      <span>{{ page }} / {{ totalPages }}</span>
      <button class="btn" :disabled="page >= totalPages || loading" @click="goPage(page + 1)">Next →</button>
    </div>

    <Modal
      :open="showCleanup"
      title="Clean up findings"
      width="600px"
      :close-on-esc="!cleanupBusy"
      :close-on-overlay="!cleanupBusy"
      @close="closeCleanup"
    >
      <div class="stack" style="gap: 14px">
        <div class="alert alert-warn" style="margin: 0">
          <strong>Purging is irreversible.</strong> It deletes the matching findings;
          each leaves a tombstone in its history (title, severity, type, status and
          evidence ids, not its description or analysis). Their events, evidence and
          retention are untouched.
        </div>

        <div class="form-row">
          <div class="field">
            <label for="cleanup-age">Older than</label>
            <select id="cleanup-age" v-model.number="cleanupDays" @change="scheduleCleanupCount">
              <option v-for="d in cleanupAges" :key="d" :value="d">{{ d }} days</option>
            </select>
          </div>
          <div class="field" style="flex: 1">
            <span class="form-label">Statuses to include</span>
            <div class="row" style="gap: 14px; flex-wrap: wrap">
              <label v-for="opt in cleanupStatusOptions" :key="opt.value" class="check-row">
                <input
                  type="checkbox"
                  :checked="cleanupStatuses.includes(opt.value)"
                  @change="toggleCleanupStatus(opt.value)"
                />
                {{ opt.label }}
              </label>
            </div>
          </div>
        </div>

        <div class="cleanup-count">
          <span class="muted">Matching findings</span>
          <strong class="mono">{{ cleanupCounting ? '…' : cleanupCount }}</strong>
        </div>

        <div class="field">
          <label for="cleanup-confirm">Type DELETE to confirm</label>
          <input
            id="cleanup-confirm"
            v-model="cleanupConfirm"
            type="text"
            autocomplete="off"
            placeholder="DELETE"
            :disabled="cleanupBusy"
          />
        </div>

        <div v-if="cleanupError" class="alert alert-error" role="alert" style="margin: 0">{{ cleanupError }}</div>
        <div v-if="cleanupDone" class="alert alert-success" style="margin: 0">{{ cleanupDone }}</div>
      </div>
      <template #footer>
        <button class="btn btn-ghost" :disabled="cleanupBusy" @click="closeCleanup">Close</button>
        <button
          class="btn btn-danger"
          :disabled="
            cleanupBusy ||
            cleanupCount === 0 ||
            cleanupStatuses.length === 0 ||
            cleanupConfirm.trim().toUpperCase() !== 'DELETE'
          "
          @click="runCleanup"
        >
          <span v-if="cleanupBusy" class="spinner sm"></span>
          Purge {{ cleanupCount }} finding(s)
        </button>
      </template>
    </Modal>

    <BenignRuleModal
      :open="showBenign"
      :event-id="benignTarget?.event_id ?? null"
      :finding-id="benignTarget?.id ?? null"
      @close="closeBenign"
      @created="onBenignCreated"
    />
  </div>
</template>

<style scoped>
.status-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.status-tab {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--panel);
  color: var(--dim);
  font-family: var(--font-display);
  font-size: 0.76rem;
  font-weight: 600;
  cursor: pointer;
  transition: border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}
.status-tab:hover {
  color: var(--fg);
  border-color: var(--border-strong);
}
.status-tab.active {
  color: var(--cyan);
  border-color: color-mix(in srgb, var(--cyan) 55%, transparent);
  background: color-mix(in srgb, var(--cyan) 9%, transparent);
}
.tab-count {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  opacity: 0.8;
}
.bulk-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  padding: 10px 14px;
  border-color: color-mix(in srgb, var(--cyan) 35%, transparent);
}
.bulk-bar-row {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 0.82rem;
}
.bulk-note {
  width: 220px;
  padding: 5px 8px;
  font-size: 0.78rem;
}
.bulk-bar-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-left: auto;
}
.check-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 0.82rem;
  color: var(--fg);
}
.cleanup-count {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--panel-inner);
}
.cleanup-count strong {
  font-size: 1.1rem;
  color: var(--fg);
}
.finding-card {
  cursor: pointer;
  transition: border-color var(--dur-fast) var(--ease), transform var(--dur-fast) var(--ease);
  display: flex;
  flex-direction: column;
}
.finding-card:hover {
  border-color: color-mix(in srgb, var(--cyan) 45%, transparent);
  transform: translateY(-1px);
}
.finding-title-link {
  color: inherit;
  text-decoration: none;
}
.finding-title-link:hover,
.finding-title-link:focus-visible {
  text-decoration: underline;
}
.sev-bar {
  height: 100%;
  border-radius: 3px;
  transition: width var(--dur-base) var(--ease);
}
.sev-critical, .sev-high { background: linear-gradient(90deg, var(--red), color-mix(in srgb, var(--red) 30%, transparent)); }
.sev-medium, .sev-warning { background: linear-gradient(90deg, var(--amber), color-mix(in srgb, var(--amber) 30%, transparent)); }
.sev-low, .sev-info { background: linear-gradient(90deg, var(--cyan), color-mix(in srgb, var(--cyan) 30%, transparent)); }
.sev-other { background: linear-gradient(90deg, var(--dim), color-mix(in srgb, var(--dim) 30%, transparent)); }
.benign-card {
  border-style: dashed;
  opacity: 0.78;
}
.benign-card:hover {
  opacity: 1;
}
</style>

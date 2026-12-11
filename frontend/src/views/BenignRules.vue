<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  deleteBenignRule,
  getBenignRules,
  updateBenignRule,
} from '@/api'
import type { BenignEffectiveMode, BenignMatch, BenignRule } from '@/types'
import Panel from '@/components/Panel.vue'
import EmptyState from '@/components/EmptyState.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import { fmtShortDate, fmtShortDateTime, fmtTime } from '@/composables/useTimezone'

const rules = ref<BenignRule[]>([])
const loading = ref(true)
const error = ref('')
const message = ref('')
const busy = ref<number | null>(null)

const summary = computed(() => {
  const counts = { active: 0, shadow: 0, expired: 0, disabled: 0 }
  for (const rule of rules.value) {
    const mode = rule.effective_mode
    if (mode === 'active') counts.active += 1
    else if (mode === 'shadow') counts.shadow += 1
    else if (mode === 'expired') counts.expired += 1
    else counts.disabled += 1
  }
  return counts
})

function modeBadgeCls(mode: BenignEffectiveMode): string {
  switch (mode) {
    case 'active': return 'badge-benign badge-benign-active'
    case 'shadow': return 'badge-benign badge-benign-shadow'
    case 'expired': return 'badge-benign badge-benign-expired'
    case 'disabled': return 'badge-benign badge-benign-disabled'
    default: return 'badge-benign badge-benign-expired'
  }
}

function matchEntries(match: BenignMatch): Array<{ key: string; value: string }> {
  const labels: Record<string, string> = {
    image_path: 'img',
    channel: 'chan',
    event_id: 'event',
    destination: 'dest',
    computer: 'host',
  }
  return Object.entries(match).map(([key, value]) => ({
    key: labels[key] || key,
    value: String(value),
  }))
}

// Keep the Match column compact: at most two chips, middle-truncated so the
// drive/root and the filename tail both stay visible.  The full value stays
// available in the tooltip.
const MATCH_CHIP_LIMIT = 2
const MATCH_CHIP_CHARS = 23

function visibleMatches(match: BenignMatch) {
  return matchEntries(match).slice(0, MATCH_CHIP_LIMIT)
}

function hiddenMatches(match: BenignMatch) {
  return matchEntries(match).slice(MATCH_CHIP_LIMIT)
}

function truncateMatch(value: string): string {
  if (value.length <= MATCH_CHIP_CHARS) return value
  // Keep both ends: for image paths the filename (and the widened app-*
  // segment) is at the tail, while the drive/root is at the head.
  const head = 5
  const tail = MATCH_CHIP_CHARS - head - 1
  return `${value.slice(0, head)}…${value.slice(-tail)}`
}

function hiddenMatchTitle(match: BenignMatch): string {
  return hiddenMatches(match)
    .map((entry) => `${entry.key}: ${entry.value}`)
    .join('\n')
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const response = await getBenignRules()
    rules.value = response.items ?? []
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function toggle(rule: BenignRule) {
  busy.value = rule.id
  error.value = ''
  message.value = ''
  try {
    await updateBenignRule(rule.id, { enabled: !rule.enabled })
    message.value = `Rule “${rule.name}” ${rule.enabled ? 'disabled' : 'enabled'}.`
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}

async function promote(rule: BenignRule) {
  busy.value = rule.id
  error.value = ''
  message.value = ''
  try {
    await updateBenignRule(rule.id, { mode: 'tag' })
    message.value = `Rule “${rule.name}” promoted from shadow to active.`
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}

async function revoke(rule: BenignRule) {
  if (
    !window.confirm(
      `Revoke “${rule.name}”? Future events stop matching. Events and findings ` +
        'already tagged keep their benign tag — nothing is deleted or untagged.',
    )
  ) {
    return
  }
  busy.value = rule.id
  error.value = ''
  message.value = ''
  try {
    await deleteBenignRule(rule.id)
    message.value =
      `Rule “${rule.name}” revoked. Historical tags were kept; no events were deleted.`
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}

onMounted(load)
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Benign baselines</h1>
        <p class="muted" style="margin: 0">
          Reviewed patterns that tag future events as expected. Tag-only: nothing
          is hidden, suppressed, or deleted.
        </p>
      </div>
      <div class="spacer"></div>
      <span class="status-pill info">{{ rules.length }} rule(s)</span>
    </div>

    <div class="alert alert-info" style="margin: 0">
      <strong>Shadow mode is the safety net.</strong>
      A new rule starts in shadow: matching events are tagged, but the UI shows
      the badge as <span class="badge badge-benign badge-benign-shadow">BENIGN · SHADOW</span>
      and findings keep their normal severity and status. After the shadow period
      ends (or an operator promotes the rule), the same tag renders as
      <span class="badge badge-benign badge-benign-active">BENIGN · ACTIVE</span>.
      Expired rules stop matching; tags already applied remain.
    </div>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="message" class="alert alert-success">{{ message }}</div>

    <div v-if="!loading && rules.length > 0" class="row" style="gap: 10px">
      <span class="badge badge-benign badge-benign-active">ACTIVE {{ summary.active }}</span>
      <span class="badge badge-benign badge-benign-shadow">SHADOW {{ summary.shadow }}</span>
      <span class="badge badge-benign badge-benign-expired">EXPIRED {{ summary.expired }}</span>
      <span class="badge badge-benign badge-benign-disabled">DISABLED {{ summary.disabled }}</span>
    </div>

    <LoadingSpinner v-if="loading" label="Loading benign baselines…" />

    <EmptyState
      v-else-if="rules.length === 0"
      title="No benign baselines yet"
      body="Open an event or finding and choose “Mark as benign…” to propose a scoped rule. The preview shows how many existing events would match before you create it."
    />

    <Panel v-else title="Rules">
      <div class="data-table-wrap">
        <table class="data-table rules-table">
          <colgroup>
            <col class="col-name" />
            <col class="col-match" />
            <col class="col-scope" />
            <col class="col-mode" />
            <col class="col-hits" />
            <col class="col-last" />
            <col class="col-expires" />
            <col class="col-actions" />
          </colgroup>
          <thead>
            <tr>
              <th>Name / note</th>
              <th>Match</th>
              <th>Scope</th>
              <th>Mode</th>
              <th class="nowrap">Matches</th>
              <th class="nowrap" title="Last matched">Last</th>
              <th class="nowrap">Expires</th>
              <th class="nowrap">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="rule in rules" :key="rule.id">
              <td class="rule-name-cell" data-label="Rule">
                <strong class="rule-name" :title="rule.name">{{ rule.name }}</strong>
                <div v-if="rule.note" class="muted rule-note" :title="rule.note">
                  {{ rule.note }}
                </div>
                <div class="muted mono rule-meta">
                  #{{ rule.id }} · created {{ fmtTime(rule.created_at) }}
                  <span v-if="rule.created_by"> · {{ rule.created_by }}</span>
                </div>
                <div v-if="rule.needs_review" class="rule-meta">
                  <span
                    class="badge badge-warning"
                    :title="(rule.review_reasons ?? []).join('; ') || 'Review this rule'"
                  >
                    NEEDS REVIEW
                  </span>
                </div>
              </td>
              <td class="rule-match-cell" data-label="Match">
                <div class="match-list">
                  <span
                    v-for="entry in visibleMatches(rule.match)"
                    :key="entry.key"
                    class="match-chip mono"
                    :title="`${entry.key}: ${entry.value}`"
                  >
                    <span class="muted">{{ entry.key }}=</span>{{ truncateMatch(entry.value) }}
                  </span>
                  <span
                    v-if="hiddenMatches(rule.match).length > 0"
                    class="match-chip match-more mono"
                    :title="hiddenMatchTitle(rule.match)"
                  >
                    +{{ hiddenMatches(rule.match).length }} more
                  </span>
                </div>
              </td>
              <td class="nowrap" data-label="Scope">
                <span v-if="rule.scope === 'all'" class="badge badge-info" title="All computers">
                  all
                </span>
                <span v-else class="mono scope-host" :title="rule.computer || ''">
                  {{ rule.computer }}
                </span>
              </td>
              <td class="nowrap" data-label="Mode">
                <span class="badge" :class="modeBadgeCls(rule.effective_mode)">
                  {{ rule.effective_mode.toUpperCase() }}
                </span>
                <div
                  v-if="rule.mode === 'shadow' && rule.shadow_until"
                  class="muted rule-meta mode-until"
                  :title="`shadow until ${fmtTime(rule.shadow_until)}`"
                >
                  until {{ fmtTime(rule.shadow_until) }}
                </div>
              </td>
              <td class="mono nowrap" data-label="Matches">{{ rule.match_count }}</td>
              <td
                class="mono nowrap date-cell"
                data-label="Last matched"
                :title="rule.last_matched_at ? fmtTime(rule.last_matched_at) : undefined"
              >
                {{ rule.last_matched_at ? fmtShortDateTime(rule.last_matched_at) : '—' }}
              </td>
              <td
                class="mono nowrap date-cell"
                data-label="Expires"
                :title="rule.expires_at ? fmtTime(rule.expires_at) : 'Never expires'"
              >
                {{ rule.expires_at ? fmtShortDate(rule.expires_at) : 'never' }}
              </td>
              <td class="rule-actions-cell" data-label="Actions">
                <div class="rule-actions">
                  <button
                    class="icon-btn"
                    :disabled="busy === rule.id"
                    :title="rule.enabled ? `Disable “${rule.name}”` : `Enable “${rule.name}”`"
                    :aria-label="rule.enabled ? `Disable ${rule.name}` : `Enable ${rule.name}`"
                    @click="toggle(rule)"
                  >
                    <svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true">
                      <path d="M12 2v10" />
                      <path d="M6.4 6.4a8 8 0 1 0 11.2 0" />
                    </svg>
                  </button>
                  <button
                    v-if="rule.mode === 'shadow' && rule.effective_mode !== 'expired'"
                    class="icon-btn icon-btn-primary"
                    :disabled="busy === rule.id || !rule.enabled"
                    title="Promote: end the shadow period now"
                    :aria-label="`Promote ${rule.name}`"
                    @click="promote(rule)"
                  >
                    <svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true">
                      <path d="M12 19V5" />
                      <path d="m5 12 7-7 7 7" />
                    </svg>
                  </button>
                  <button
                    class="icon-btn icon-btn-danger"
                    :disabled="busy === rule.id"
                    :title="`Revoke “${rule.name}”`"
                    :aria-label="`Revoke ${rule.name}`"
                    @click="revoke(rule)"
                  >
                    <svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true">
                      <path d="M3 6h18" />
                      <path d="M8 6V4h8v2" />
                      <path d="M19 6l-1 14H6L5 6" />
                      <path d="M10 11v5M14 11v5" />
                    </svg>
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="muted" style="margin: 12px 0 0; font-size: 0.78rem">
        Revoking deletes the rule and stops future matches. Events and findings
        that were already tagged keep their <code class="mono">benign_rule_id</code>;
        this page never deletes events.
      </p>
    </Panel>
  </div>
</template>

<style scoped>
/* Fixed layout keeps the long image path from widening the Match column and
   pushing Expires/Actions out of the wrapper.  Percentages are tuned so the
   name column stays >=180px at the 1240px table breakpoint. */
.rules-table {
  table-layout: fixed;
  width: 100%;
}
.rules-table .col-name { width: 19.5%; }
.rules-table .col-match { width: 19%; }
.rules-table .col-scope { width: 10.75%; }
.rules-table .col-mode { width: 9.75%; }
.rules-table .col-hits { width: 9%; }
.rules-table .col-last { width: 10%; }
.rules-table .col-expires { width: 9.5%; }
.rules-table .col-actions { width: 12.5%; }
.rules-table th,
.rules-table td {
  padding-left: 8px;
  padding-right: 8px;
  overflow: hidden;
}
.rule-name,
.rule-note,
.rule-meta,
.scope-host,
.mode-until {
  display: block;
  max-width: 100%;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.rule-name {
  font-size: 0.86rem;
}
.rule-note {
  font-size: 0.76rem;
  margin-top: 3px;
}
.rule-meta {
  font-size: 0.69rem;
  margin-top: 4px;
}
.date-cell {
  font-size: 0.7rem;
}
.match-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  max-width: 100%;
}
.match-chip {
  display: block;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.62rem;
  padding: 2px 6px;
  border: 1px solid var(--border);
  border-radius: 4px;
  background: var(--panel-inner);
}
.match-more {
  color: var(--dim);
}
.rule-actions {
  display: flex;
  flex-wrap: nowrap;
  justify-content: flex-end;
  gap: 4px;
}
.icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
  width: 28px;
  height: 28px;
  padding: 0;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--panel-inner);
  color: var(--fg);
  cursor: pointer;
  transition: border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}
.icon-btn svg {
  fill: none;
  stroke: currentColor;
  stroke-width: 2;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.icon-btn:hover:not(:disabled) {
  border-color: var(--border-strong);
  color: var(--cyan);
}
.icon-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.icon-btn-primary:hover:not(:disabled) {
  color: var(--green);
}
.icon-btn-danger {
  color: var(--red);
  border-color: color-mix(in srgb, var(--red) 35%, var(--border));
}
.icon-btn-danger:hover:not(:disabled) {
  color: var(--red);
  border-color: var(--red);
}

/* Below the table breakpoint, rows become cards: every field and action stays
   reachable without horizontal scrolling (1024px and 390px checks). */
@media (max-width: 1239px) {
  .rules-table {
    table-layout: auto;
  }
  .rules-table colgroup,
  .rules-table thead {
    display: none;
  }
  .rules-table,
  .rules-table tbody,
  .rules-table tr,
  .rules-table td {
    display: block;
    width: 100%;
  }
  .rules-table tr {
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
  }
  .rules-table tr:last-child {
    border-bottom: 0;
  }
  .rules-table td {
    padding: 4px 0;
    border-bottom: 0;
    display: flex;
    align-items: baseline;
    gap: 10px;
    min-width: 0;
  }
  .rules-table td::before {
    content: attr(data-label);
    flex: 0 0 86px;
    color: var(--dim);
    font-family: var(--font-display);
    font-size: 0.62rem;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }
  .rules-table td.rule-name-cell {
    display: block;
    padding: 0 0 8px;
  }
  .rules-table td.rule-name-cell::before {
    display: none;
  }
  .rules-table td.rule-match-cell .match-list {
    flex: 1;
    min-width: 0;
  }
  .rules-table td.rule-actions-cell {
    padding-top: 8px;
  }
  .rules-table td.rule-actions-cell::before {
    align-self: center;
  }
  .rule-actions {
    justify-content: flex-start;
  }
}
</style>

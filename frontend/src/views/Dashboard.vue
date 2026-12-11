<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { getEvents, getStats } from '@/api'
import type { EventResponse, StatsResponse } from '@/types'
import MetricCard from '@/components/MetricCard.vue'
import Panel from '@/components/Panel.vue'
import StatusPill from '@/components/StatusPill.vue'
import EmptyState from '@/components/EmptyState.vue'
import ConnectionActions from '@/components/ConnectionActions.vue'
import { usePollWhileVisible } from '@/composables/usePollWhileVisible'
import { useLiveFeed } from '@/composables/useSse'
import { fmtTime, timezone } from '@/composables/useTimezone'
import { annotateBuckets, gapLabel } from '@/utils/chart'
import { createRefresher } from '@/utils/refresh'

const router = useRouter()

const stats = ref<StatsResponse | null>(null)
const recentEvents = ref<EventResponse[]>([])
const loading = ref(true)
const error = ref('')
const lastRefresh = ref<Date | null>(null)
// True once the recent events have loaded. Until then an empty list means
// the request failed, which must not read as "no events yet".
const recentLoaded = ref(false)

// One token per request kind, so a quick recent-events reload never discards
// a slower stats response (or the other way round).
let statsSeq = 0
let recentSeq = 0

async function loadStats(): Promise<void> {
  const seq = ++statsSeq
  try {
    const s = await getStats()
    if (seq === statsSeq) stats.value = s
  } catch (e) {
    if (seq === statsSeq) throw e
  }
}

async function loadRecent(): Promise<void> {
  const seq = ++recentSeq
  try {
    const ev = await getEvents({ limit: 20 })
    if (seq === recentSeq) {
      recentEvents.value = ev.items ?? []
      recentLoaded.value = true
    }
  } catch (e) {
    if (seq === recentSeq) throw e
  }
}

async function load(options: { withStats?: boolean } = {}) {
  try {
    await Promise.all([options.withStats === false ? undefined : loadStats(), loadRecent()])
    error.value = ''
    lastRefresh.value = new Date()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

// One coalescing refresh for every trigger, silent and at most every 5
// seconds. Stream messages only say that rows were stored, so they reload
// the recent events; the statistics are due again with each poll.
let statsDue = false
const refresher = createRefresher(() => {
  const withStats = statsDue
  statsDue = false
  return load({ withStats })
}, 5000)

function refreshRecent() {
  refresher.request()
}

function refreshAll() {
  statsDue = true
  refresher.request()
}

useLiveFeed({
  onData: refreshRecent,
  onReopen: refreshRecent,
})

// Every 60 s while the tab is visible, and once when it becomes visible.
usePollWhileVisible(refreshAll, 60_000)

const timelineBuckets = computed(() => {
  const tl = stats.value?.timeline ?? []
  if (tl.length > 0) return tl
  // Fallback: derive a 24h histogram from recent events if the API has no timeline.
  const buckets: Array<{ bucket: string; count: number }> = []
  const now = Date.now()
  for (let i = 23; i >= 0; i--) {
    const t = new Date(now - i * 3600_000)
    buckets.push({ bucket: t.toISOString(), count: 0 })
  }
  for (const ev of recentEvents.value) {
    const t = new Date(ev.timestamp ?? ev.received_at)
    if (Number.isNaN(t.getTime())) continue
    const idx = Math.max(0, Math.min(23, Math.floor((now - t.getTime()) / 3600_000)))
    buckets[23 - idx].count += 1
  }
  return buckets
})

const maxBar = computed(() => Math.max(1, ...timelineBuckets.value.map((b) => b.count)))

// Annotated buckets with offline-gap markers (see utils/chart.ts).
const chartBuckets = computed(() => annotateBuckets(timelineBuckets.value))

const computerSummary = computed(() => {
  const s = stats.value
  if (!s) return []
  return [
    { status: 'ok', label: 'Online', count: s.computers_online },
    // Not seen in the last 5 minutes (the collector's online window).
    { status: 'warn', label: 'Offline', count: Math.max(0, s.computers - s.computers_online) },
  ]
})

const fmt = new Intl.NumberFormat('en-US')

/** A metric value, or a dash while the statistics are missing (never a 0). */
function metric(value: number | undefined): string {
  return stats.value ? fmt.format(value ?? 0) : '—'
}

function retry() {
  loading.value = true
  void load()
}

function barHeight(count: number): string {
  // Square-root scale: keeps small counts visible next to huge peaks (the raw
  // range can be 5 -> 10000+) without the top-end compression of a log scale
  // (which made 3k look nearly identical to 10k). Sqrt spreads the upper
  // range monotonically while still lifting small bars off the floor.
  const sqrtMax = Math.sqrt(maxBar.value)
  const sqrtCount = Math.sqrt(Math.max(count, 0))
  return `${Math.max(4, Math.round((sqrtCount / sqrtMax) * 100))}%`
}

function hourLabel(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  // Hour-only, honoring the configured display timezone.
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: timezone.value,
      hour: '2-digit',
    }).format(d)
  } catch {
    return d.toLocaleTimeString([], { hour: '2-digit' })
  }
}

function openEvent(ev: EventResponse) {
  router.push(`/events/${ev.id}`)
}

onMounted(() => {
  void load()
})

onBeforeUnmount(() => refresher.cancel())
</script>

<template>
  <div class="stack">
    <div v-if="error" class="alert alert-error" role="status">{{ error }}</div>

    <div class="page-head">
      <div>
        <h1>Overview</h1>
        <p class="muted" style="margin: 0">
          Last refresh: {{ lastRefresh ? fmtTime(lastRefresh.toISOString()) : '—' }} · refreshes every 60 s
        </p>
      </div>
      <div class="spacer"></div>
      <ConnectionActions />
    </div>

    <div class="card-grid">
      <MetricCard label="Total Events" :value="metric(stats?.total_events)" sub="all time" accent="cyan" />
      <MetricCard label="Last 24 h" :value="metric(stats?.events_24h)" sub="events received" accent="green" />
      <MetricCard
        label="Computers"
        :value="metric(stats?.computers)"
        :sub="stats ? `${stats.computers_online} online` : '—'"
        accent="amber"
      />
      <MetricCard
        label="Open Findings"
        :value="metric(stats?.findings_open)"
        :sub="stats ? `${stats.findings_critical} critical` : '—'"
        accent="red"
      />
    </div>

    <div class="card-grid" style="grid-template-columns: 2fr 1fr">
      <Panel title="Event Timeline" subtitle="Events per hour, last 24h">
        <div v-if="loading" class="loading-state"><span class="spinner"></span></div>
        <div v-else-if="!stats" class="empty-state" style="padding: 20px">
          <span class="empty-title">Timeline unavailable</span>
          <span class="empty-body">The statistics could not be loaded.</span>
          <button type="button" class="btn btn-sm" @click="retry">Retry</button>
        </div>
        <div v-else class="bar-chart" role="img" aria-label="Events per hour over the last 24 hours">
          <div class="bar-plot">
            <template v-for="b in chartBuckets" :key="b.bucket">
              <div
                v-if="b.gapBefore"
                class="gap-divider"
                :title="`${gapLabel(b.gapHours)}`"
              ></div>
              <div
                class="bar-col"
                :class="{ 'bar-zero': b.isZero }"
                :title="b.isZero ? `${hourLabel(b.bucket)} — no events (offline/quiet)` : `${hourLabel(b.bucket)} — ${b.count} events`"
              >
                <span class="bar-count">{{ b.count > 0 ? b.count : '' }}</span>
                <div class="bar" :style="{ height: barHeight(b.count) }"></div>
              </div>
            </template>
          </div>
          <div class="bar-labels" aria-hidden="true">
            <span
              v-for="(b, i) in chartBuckets"
              :key="b.bucket"
              class="bar-label"
              :class="{ 'label-gap': i % 3 === 0 }"
            >{{ i % 3 === 0 ? hourLabel(b.bucket) : '' }}</span>
          </div>
        </div>
      </Panel>

      <Panel title="Computers">
        <div class="stack" style="gap: 8px">
          <p v-if="!stats && !loading" class="muted" style="margin: 0; font-size: 0.8rem">
            Computer counts unavailable.
          </p>
          <div v-for="c in computerSummary" :key="c.label" class="row" style="justify-content: space-between">
            <StatusPill :status="c.status" :label="c.label" />
            <span class="mono" style="font-size: 1.1rem">{{ c.count }}</span>
          </div>
          <RouterLink to="/computers" class="btn btn-sm">All computers →</RouterLink>
        </div>
      </Panel>
    </div>

    <Panel title="Recent Events" subtitle="Last 20 events">
      <template #actions>
        <RouterLink to="/events" class="btn btn-sm">Event Log →</RouterLink>
      </template>
      <div v-if="loading" class="loading-state"><span class="spinner"></span></div>
      <div v-else-if="!recentLoaded" class="empty-state" style="padding: 20px">
        <span class="empty-title">Recent events unavailable</span>
        <span class="empty-body">The request failed; this does not mean there are no events.</span>
        <button type="button" class="btn btn-sm" @click="retry">Retry</button>
      </div>
      <EmptyState
        v-else-if="recentEvents.length === 0"
        title="No events yet"
        body="Forward Windows event logs to the collector to see them here. Start with the Windows Helper."
      >
        <RouterLink to="/helper/windows" class="btn btn-primary btn-sm">Open Windows Helper</RouterLink>
      </EmptyState>
      <div v-else class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th class="nowrap">Time</th>
              <th class="nowrap">Computer</th>
              <th class="hide-sm">Channel</th>
              <th>ID</th>
              <th>Severity</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ev in recentEvents" :key="ev.id" class="clickable" @click="openEvent(ev)">
              <td class="mono nowrap">{{ fmtTime(ev.timestamp ?? ev.received_at) }}</td>
              <td class="nowrap">{{ ev.source_computer }}</td>
              <td class="truncate hide-sm" style="max-width: 200px">{{ ev.channel }}</td>
              <td class="mono">#{{ ev.event_id }}</td>
              <td><StatusPill :status="ev.severity" /></td>
              <td class="truncate" style="max-width: 380px">
                {{ ev.summary || ev.message || ev.provider_name }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </Panel>

  </div>
</template>

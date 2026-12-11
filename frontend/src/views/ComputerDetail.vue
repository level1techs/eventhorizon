<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { deleteComputer, getComputer, getComputerEvents, getEvents } from '@/api'
import type { ChannelBar, ComputerEventsResponse, ComputerResponse, EventResponse } from '@/types'
import Panel from '@/components/Panel.vue'
import StatusPill from '@/components/StatusPill.vue'
import LoadingSpinner from '@/components/LoadingSpinner.vue'
import EmptyState from '@/components/EmptyState.vue'
import Modal from '@/components/Modal.vue'
import { fmtTime, fmtTimeOnly } from '@/composables/useTimezone'
import { annotateBuckets, gapLabel } from '@/utils/chart'

const props = defineProps<{ id: string }>()
const router = useRouter()

const computer = ref<ComputerResponse | null>(null)
const eventsData = ref<ComputerEventsResponse | null>(null)
const loading = ref(true)
const error = ref('')

// The Events panel's channel choice: '' (all), `c:<channel>` or
// `f:<family>`, so a family's shape can never pass for a channel name.
const channelChoice = ref('')

// Remove-computer flow
const showRemoveModal = ref(false)
const removing = ref(false)
const removeError = ref('')

/** The event-list filter for one bar, or for a panel choice. */
type ChannelFilter = { channel: string } | { channel_family: string }

/** A bar's filter; null for "Other", which adds up several channels. */
function barFilter(bar: ChannelBar): ChannelFilter | null {
  if (bar.channel_family) return { channel_family: bar.channel_family }
  if (bar.channel) return { channel: bar.channel }
  return null
}

function choiceOf(bar: ChannelBar): string {
  return bar.channel_family ? `f:${bar.channel_family}` : `c:${bar.channel ?? ''}`
}

function filterOf(choice: string | undefined): ChannelFilter | null {
  const value = choice ?? ''
  if (value.startsWith('f:')) return { channel_family: value.slice(2) }
  if (value.startsWith('c:')) return { channel: value.slice(2) }
  return null
}

/**
 * This machine's events in the Event Log. Always the plain list: the bars
 * count every stored event, while the grouped view shows a recent window.
 */
function eventsLink(filter: ChannelFilter | null = null) {
  const host = computer.value?.hostname
  if (!host) return { path: '/events' }
  return { path: '/events', query: { computer: host, ...(filter ?? {}), grouped: '0' } }
}

function openRemove() {
  removeError.value = ''
  showRemoveModal.value = true
}

async function confirmRemove() {
  if (!computer.value || removing.value) return
  removing.value = true
  removeError.value = ''
  try {
    const result = await deleteComputer(computer.value.id)
    showRemoveModal.value = false
    router.push({ path: '/computers', query: { removed: result.deleted_computer || computer.value.hostname } })
  } catch (e) {
    // Keep the modal open and show the failure where the user acted.
    removeError.value = e instanceof Error ? e.message : String(e)
  } finally {
    removing.value = false
  }
}

/**
 * The "Events by channel" bars, as the collector counted them. Names that
 * differ only in numbers or ids (session-2320.scope, session-2491.scope)
 * come as one family bar; every bar but "Other" says how to list its events.
 */
const bars = computed(() => eventsData.value?.channel_bars ?? [])
const linkedBars = computed(() => bars.value.filter((bar) => barFilter(bar) !== null))
const otherBar = computed(() => bars.value.find((bar) => barFilter(bar) === null) ?? null)
const maxChannel = computed(() => Math.max(1, ...bars.value.map((bar) => bar.count)))

function barTitle(bar: ChannelBar): string {
  if (bar.channel_family) {
    return `Open the events of the ${bar.name_count} channels named like ${bar.label}`
  }
  return `Open the events of ${bar.label}`
}

// Events panel: the newest events from the computer, or with a channel
// chosen, the newest of that channel from the event list itself, so the
// panel previews exactly what "Open filtered log" opens. The latest choice
// wins over a slower earlier answer.
const chosenItems = ref<EventResponse[] | null>(null)
const panelLoading = ref(false)
const panelError = ref('')
let panelSeq = 0

watch(channelChoice, async (choice) => {
  const seq = ++panelSeq
  const filter = filterOf(choice)
  panelError.value = ''
  if (!filter || !computer.value) {
    chosenItems.value = null
    panelLoading.value = false
    return
  }
  panelLoading.value = true
  try {
    const res = await getEvents({ source_computer: computer.value.hostname, ...filter, limit: 50 })
    if (seq !== panelSeq) return
    chosenItems.value = res.items ?? []
  } catch (e) {
    if (seq !== panelSeq) return
    chosenItems.value = []
    panelError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === panelSeq) panelLoading.value = false
  }
})

const panelEvents = computed(() => chosenItems.value ?? eventsData.value?.items ?? [])

const maxOverTime = computed(() => Math.max(1, ...(eventsData.value?.over_time ?? []).map((b) => b.count)))

// Annotated buckets with offline-gap markers (see utils/chart.ts).
const chartBuckets = computed(() => annotateBuckets(eventsData.value?.over_time ?? []))

function overTimeHeight(count: number): string {
  // Square-root scale: keeps small counts visible next to huge peaks without
  // the top-end compression of a log scale (which made 3k look nearly
  // identical to 10k). Sqrt spreads the upper range monotonically.
  const sqrtMax = Math.sqrt(maxOverTime.value)
  const sqrtCount = Math.sqrt(Math.max(count, 0))
  return `${Math.max(4, Math.round((sqrtCount / sqrtMax) * 100))}%`
}

function statusOf(c: ComputerResponse | null): string {
  return c?.status ?? c?.enrollment_status ?? 'unknown'
}

function isLinux(c: ComputerResponse | null): boolean {
  return !!c?.os && String(c.os).toLowerCase() === 'linux'
}

function lastSeen(c: ComputerResponse | null): string {
  if (!c?.last_seen) return 'never'
  return fmtTime(c.last_seen)
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [c, ev] = await Promise.all([getComputer(props.id), getComputerEvents(props.id)])
    computer.value = c
    eventsData.value = ev
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function openEvent(ev: EventResponse) {
  router.push(`/events/${ev.id}`)
}

onMounted(load)
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <RouterLink to="/computers" class="muted" style="font-size: 0.78rem">← Computers</RouterLink>
        <h1 style="margin-top: 4px">{{ computer?.hostname ?? 'Computer' }}</h1>
      </div>
      <div class="spacer"></div>
      <RouterLink to="/helper/windows" class="btn">Configuration guide</RouterLink>
      <button class="btn btn-danger" @click="openRemove">Remove computer</button>
    </div>

    <Panel v-if="computer" title="How this machine is monitored">
      <template v-if="isLinux(computer)">
        <p style="margin: 0 0 12px">
          This machine reports through a small shipper that reads <strong>systemd-journald</strong>
          (and optionally <strong>snoopy</strong> for process execution) and posts normalized events
          to this collector — no Windows-specific components are involved. Install or repair it from
          the Linux Helper.
        </p>
        <p style="margin: 0">
          New to this? The Level1Techs community has a getting-started guide:
          <a href="https://forum.level1techs.com/t/event-horizon-getting-started/261854" target="_blank" rel="noopener">Event Horizon — Getting Started</a>.
        </p>
      </template>
      <template v-else>
        <p style="margin: 0 0 12px">
          This machine reports through <strong>Windows Event Forwarding</strong>, which is built into
          Windows itself — there is no agent to install and nothing to keep updated for basic
          collection. Windows forwards the Security, System, Application, and PowerShell channels to
          this collector, where they are stored, indexed, and shown here.
        </p>
        <p style="margin: 0 0 12px">
          For deeper visibility, install <strong>Sysmon</strong> — a free monitoring utility published
          by Microsoft (Sysinternals). Sysmon adds process-creation detail with command lines, network
          connections, file and registry changes, driver loads, and DNS queries. It is optional:
          without it you get the built-in event logs; with it you get the telemetry that makes
          investigations practical. The Windows Helper generates a script that installs Sysmon with a
          vetted configuration and turns on the matching audit policies.
        </p>
        <p style="margin: 0">
          New to this? The Level1Techs community has a getting-started guide:
          <a href="https://forum.level1techs.com/t/event-horizon-getting-started/261854" target="_blank" rel="noopener">Event Horizon — Getting Started</a>.
        </p>
      </template>
    </Panel>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <LoadingSpinner v-if="loading" label="Loading computer…" />

    <template v-else-if="computer">
      <Panel title="Identity">
        <div class="row" style="gap: 16px">
          <StatusPill :status="statusOf(computer)" />
          <dl class="kv grow">
            <dt>IP address</dt><dd class="mono">{{ computer.ip_address || '—' }}</dd>
            <dt>OS version</dt><dd>{{ computer.os_version || '—' }}</dd>
            <dt>Forwarding</dt><dd class="mono">{{ computer.forwarding_method || '—' }}</dd>
            <template v-if="isLinux(computer)">
              <dt>Shipper / Snoopy</dt><dd class="mono">{{ computer.sysmon_version || '—' }}</dd>
            </template>
            <template v-else>
              <dt>Sysmon</dt><dd class="mono">{{ computer.sysmon_version || '—' }}</dd>
            </template>
            <dt>Last seen</dt><dd class="mono">{{ lastSeen(computer) }}</dd>
            <dt>Clock skew</dt><dd class="mono">{{ computer.clock_skew_seconds != null ? `${Math.round(computer.clock_skew_seconds)}s` : '—' }}</dd>
          </dl>
        </div>
      </Panel>

      <div class="card-grid" style="grid-template-columns: repeat(auto-fit, minmax(160px, 1fr))">
        <div class="metric-card" style="--accent: var(--cyan)">
          <span class="metric-label">Total Events</span>
          <span class="metric-value" style="font-size: 1.3rem">{{ (computer.event_count ?? 0).toLocaleString() }}</span>
        </div>
        <div class="metric-card" style="--accent: var(--green)">
          <span class="metric-label">Events (24h)</span>
          <span class="metric-value" style="font-size: 1.3rem">{{ (computer.events_24h ?? 0).toLocaleString() }}</span>
        </div>
        <div class="metric-card" style="--accent: var(--amber)">
          <span class="metric-label">Enrollment</span>
          <span class="metric-value" style="font-size: 1.3rem; text-transform: capitalize">{{ computer.enrollment_status ?? 'unknown' }}</span>
        </div>
      </div>

      <Panel title="Events by channel">
        <div v-if="bars.length === 0" class="empty-state" style="padding: 20px">
          <span class="empty-title">No channel data</span>
        </div>
        <div v-else class="stack" style="gap: 8px">
          <component
            :is="barFilter(bar) ? 'RouterLink' : 'div'"
            v-for="bar in bars"
            :key="barFilter(bar) ? choiceOf(bar) : 'other'"
            :to="barFilter(bar) ? eventsLink(barFilter(bar)) : undefined"
            class="row channel-row"
            :class="{ 'channel-row-static': !barFilter(bar) }"
            style="gap: 10px"
            :title="barFilter(bar) ? barTitle(bar) : undefined"
          >
            <span class="truncate channel-name" style="width: 260px; font-size: 0.8rem" :title="bar.label">
              {{ bar.label }}<span v-if="bar.channel_family" class="muted"> · {{ bar.name_count }} channels</span>
            </span>
            <div style="flex: 1; height: 14px; background: var(--panel-inner); border-radius: 3px; overflow: hidden">
              <div
                class="channel-bar"
                :style="{ width: `${Math.max(2, Math.round((bar.count / maxChannel) * 100))}%` }"
              ></div>
            </div>
            <span class="mono" style="font-size: 0.74rem; width: 60px; text-align: right">{{ bar.count }}</span>
          </component>
          <p v-if="otherBar" class="muted other-note">
            Other adds up {{ otherBar.name_count }} smaller channels. The Event Log's Channel filter lists each
            of them.
          </p>
        </div>
      </Panel>

      <Panel title="Events over time">
        <div v-if="(eventsData?.over_time ?? []).length === 0" class="empty-state" style="padding: 20px">
          <span class="empty-title">No time-series data</span>
        </div>
        <div v-else class="bar-chart">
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
                :title="b.isZero ? `${fmtTime(b.bucket)} — no events (offline/quiet)` : `${fmtTime(b.bucket)} — ${b.count} events`"
              >
                <span class="bar-count">{{ b.count > 0 ? b.count : '' }}</span>
                <div class="bar" :style="{ height: overTimeHeight(b.count) }"></div>
              </div>
            </template>
          </div>
          <div class="bar-labels" aria-hidden="true">
            <span
              v-for="(b, i) in chartBuckets"
              :key="b.bucket"
              class="bar-label"
              :class="{ 'label-gap': i % 3 === 0 }"
            >{{ i % 3 === 0 ? fmtTimeOnly(b.bucket) : '' }}</span>
          </div>
        </div>
      </Panel>

      <Panel title="Events">
        <template #actions>
          <div class="row" style="gap: 8px; justify-content: flex-end">
            <RouterLink :to="eventsLink()" class="btn btn-sm btn-primary">
              View all events for this machine →
            </RouterLink>
            <div class="field" style="min-width: 240px">
              <select v-model="channelChoice" aria-label="Channel">
                <option value="">All channels</option>
                <option v-for="bar in linkedBars" :key="choiceOf(bar)" :value="choiceOf(bar)">{{ bar.label }}</option>
              </select>
            </div>
            <RouterLink :to="eventsLink(filterOf(channelChoice))" class="btn btn-sm btn-ghost">
              Open filtered log →
            </RouterLink>
          </div>
        </template>

        <div v-if="panelError" class="alert alert-error" role="alert">{{ panelError }}</div>
        <LoadingSpinner v-if="panelLoading" label="Loading events…" />
        <EmptyState
          v-else-if="panelEvents.length === 0"
          title="No events"
          :body="channelChoice ? 'No events in this channel.' : 'No events from this machine yet.'"
        />
        <div v-else class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Channel</th>
                <th>ID</th>
                <th>Severity</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="ev in panelEvents" :key="ev.id" class="clickable" @click="openEvent(ev)">
                <td class="mono">{{ fmtTime(ev.timestamp ?? ev.received_at) }}</td>
                <td class="truncate" style="max-width: 220px">{{ ev.channel }}</td>
                <td class="mono">#{{ ev.event_id }}</td>
                <td><StatusPill :status="ev.severity" /></td>
                <td class="truncate" style="max-width: 360px">{{ ev.summary || ev.message || ev.provider_name }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </Panel>
    </template>

    <Modal :open="showRemoveModal" title="Remove this computer?" @close="showRemoveModal = false">
      <div class="stack" style="gap: 12px">
        <p style="margin: 0">
          Computer: <span class="mono">{{ computer?.hostname }}</span>
        </p>
        <p style="margin: 0">
          <strong>This permanently deletes all events, findings, and telemetry collected from this machine.</strong>
        </p>
        <p class="warn-text" style="margin: 0">
          <strong>This action cannot be undone.</strong>
        </p>
        <p class="muted" style="margin: 0">
          The triage history of its findings is kept: each deleted finding leaves a tombstone
          (title, severity, status and evidence ids) in the history.
        </p>
        <p class="muted" style="margin: 0">
          The machine itself is unaffected. If it is still forwarding, it will reappear on its next event.
        </p>
        <div v-if="removeError" class="alert alert-error" role="alert" style="margin: 0">{{ removeError }}</div>
      </div>
      <template #footer>
        <button class="btn btn-ghost" :disabled="removing" @click="showRemoveModal = false">Cancel</button>
        <button class="btn btn-danger" :disabled="removing" @click="confirmRemove">
          <span v-if="removing" class="spinner sm"></span>
          {{ removing ? 'Removing…' : 'Remove permanently' }}
        </button>
      </template>
    </Modal>
  </div>
</template>

<style scoped>
.channel-bar {
  height: 100%;
  background: linear-gradient(90deg, var(--cyan), color-mix(in srgb, var(--cyan) 30%, transparent));
  border-radius: 3px;
  transition: width var(--dur-base) var(--ease);
}
.channel-row {
  text-decoration: none;
  color: inherit;
  cursor: pointer;
  padding: 2px 4px;
  border-radius: 4px;
}
.channel-row:hover {
  background: var(--panel-inner);
}
.channel-row:hover .channel-name {
  text-decoration: underline;
}
.channel-row-static,
.channel-row-static:hover {
  cursor: default;
  background: none;
}
.channel-row-static:hover .channel-name {
  text-decoration: none;
}
.other-note {
  margin: 2px 0 0;
  font-size: 0.75rem;
}
</style>

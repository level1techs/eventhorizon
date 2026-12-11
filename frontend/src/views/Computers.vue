<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { getComputers } from '@/api'
import type { ComputerResponse } from '@/types'
import Panel from '@/components/Panel.vue'
import StatusPill from '@/components/StatusPill.vue'
import EmptyState from '@/components/EmptyState.vue'
import ConnectionActions from '@/components/ConnectionActions.vue'
import { useLiveFeed } from '@/composables/useSse'
import { usePollWhileVisible } from '@/composables/usePollWhileVisible'
import { createRefresher } from '@/utils/refresh'

const route = useRoute()
const router = useRouter()

const computers = ref<ComputerResponse[]>([])
const loading = ref(true)
const error = ref('')
// Failure of a silent background reload; the last good list stays on screen.
const refreshError = ref('')
const search = ref('')
const statusFilter = ref('')

// ComputerDetail redirects here with ?removed=<hostname> after a successful
// delete. Keep the notice dismissible and strip the parameter from the URL so
// a reload or back-navigation does not resurrect it.
const removedHost = ref(typeof route.query.removed === 'string' ? route.query.removed : '')

function dismissRemoved() {
  removedHost.value = ''
  const query = { ...route.query }
  delete query.removed
  router.replace({ path: '/computers', query })
}

const statuses = ['online', 'recent', 'offline', 'pending', 'revoked']

const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return computers.value.filter((c) => {
    if (statusFilter.value && (c.status ?? 'unknown') !== statusFilter.value) return false
    if (!q) return true
    return (
      c.hostname.toLowerCase().includes(q) ||
      (c.ip_address ?? '').toLowerCase().includes(q) ||
      (c.os_version ?? '').toLowerCase().includes(q)
    )
  })
})

function statusOf(c: ComputerResponse): string {
  return c.status ?? c.enrollment_status ?? 'unknown'
}

function lastSeen(c: ComputerResponse): string {
  if (!c.last_seen) return 'never'
  const d = new Date(c.last_seen)
  if (Number.isNaN(d.getTime())) return c.last_seen
  const diff = Date.now() - d.getTime()
  const mins = Math.floor(diff / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  return `${Math.floor(hrs / 24)}d ago`
}

let loadSeq = 0

async function load(options: { silent?: boolean } = {}) {
  const seq = ++loadSeq
  if (!options.silent) loading.value = true
  try {
    const res = await getComputers()
    if (seq !== loadSeq) return
    computers.value = res.items ?? []
    error.value = ''
    refreshError.value = ''
  } catch (e) {
    if (seq !== loadSeq) return
    const message = e instanceof Error ? e.message : String(e)
    if (options.silent) refreshError.value = `Live refresh failed: ${message}`
    else error.value = message
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

// A stream message says rows were stored, but a batch mixes hosts, so status,
// last-seen time and counts come from a reload, at most every 5 seconds.
const refresher = createRefresher(() => load({ silent: true }), 5000)

useLiveFeed({
  onData: () => refresher.request(),
  onReopen: () => refresher.request(),
})

// A host whose traffic is all filtered as noise produces no stream message,
// yet the collector still updates its last-seen time: poll slowly as well.
usePollWhileVisible(() => refresher.request(), 60_000)

onMounted(() => {
  void load()
})

onBeforeUnmount(() => refresher.cancel())
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Computers</h1>
        <p class="muted" style="margin: 0">{{ computers.length }} known machine(s)</p>
      </div>
      <div class="spacer"></div>
      <ConnectionActions />
    </div>

    <div v-if="removedHost" class="alert alert-success row" style="justify-content: space-between">
      <span><strong>{{ removedHost }}</strong> was removed, along with all of its events and findings.</span>
      <button class="btn btn-sm btn-ghost" @click="dismissRemoved">Dismiss</button>
    </div>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="refreshError" class="alert alert-warn" role="status">{{ refreshError }}</div>

    <Panel title="Filter">
      <div class="form-row">
        <div class="field grow">
          <label for="c-search">Search</label>
          <input id="c-search" v-model="search" type="search" placeholder="Hostname, IP, or OS…" />
        </div>
        <div class="field">
          <label for="c-status">Status</label>
          <select id="c-status" v-model="statusFilter">
            <option value="">All</option>
            <option v-for="s in statuses" :key="s" :value="s">{{ s }}</option>
          </select>
        </div>
      </div>
    </Panel>

    <div v-if="loading" class="loading-state"><span class="spinner"></span><span>Loading computers…</span></div>

    <EmptyState
      v-else-if="filtered.length === 0"
      title="No computers"
      body="No Windows machines are forwarding events yet. Use the Windows Helper to configure one."
    >
      <RouterLink to="/helper/windows" class="btn btn-primary">Open Windows Helper</RouterLink>
    </EmptyState>

    <div v-else class="card-grid">
      <div
        v-for="c in filtered"
        :key="c.id"
        class="card computer-card"
        role="button"
        tabindex="0"
        @click="router.push(`/computers/${c.id}`)"
        @keydown.enter="router.push(`/computers/${c.id}`)"
      >
        <div class="row" style="justify-content: space-between; gap: 8px">
          <h3 style="margin: 0" class="truncate">{{ c.hostname }}</h3>
          <StatusPill :status="statusOf(c)" />
        </div>
        <dl class="kv" style="margin-top: 10px">
          <dt>IP</dt><dd class="mono">{{ c.ip_address || '—' }}</dd>
          <dt>OS</dt><dd class="truncate">{{ c.os_version || '—' }}</dd>
          <dt>Last seen</dt><dd>{{ lastSeen(c) }}</dd>
          <dt>Events</dt><dd class="mono">{{ (c.event_count ?? 0).toLocaleString() }}</dd>
          <dt>Forwarder</dt><dd class="mono">{{ c.forwarding_method || '—' }}</dd>
          <dt>Sysmon</dt><dd class="mono">{{ c.sysmon_version || '—' }}</dd>
        </dl>
        <div class="row" style="margin-top: 10px">
          <span class="btn btn-sm">Details →</span>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.computer-card {
  cursor: pointer;
  transition: border-color var(--dur-fast) var(--ease), transform var(--dur-fast) var(--ease);
}
.computer-card:hover {
  border-color: color-mix(in srgb, var(--cyan) 45%, transparent);
  transform: translateY(-1px);
}
/* The global .kv grid (minmax(130px,200px) 1fr) is far too wide for a
   250px card - it leaves ~70px for values and long strings like the OS
   version wrap after a couple of characters. Use a compact two-column
   layout with a narrow label column. */
.computer-card .kv {
  grid-template-columns: 76px 1fr;
  gap: 4px 10px;
}
.computer-card .kv dd {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>

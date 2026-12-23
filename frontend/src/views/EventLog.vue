<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { getComputers, getEventChannels, getEventGroups, getEvents } from '@/api'
import type {
  ComputerResponse,
  EventChannelList,
  EventFilters,
  EventGroup,
  EventResponse,
  EventWindow,
  SearchInfo,
} from '@/types'
import Panel from '@/components/Panel.vue'
import Tabs from '@/components/Tabs.vue'
import EventCard from '@/components/EventCard.vue'
import EmptyState from '@/components/EmptyState.vue'
import { useLiveFeed } from '@/composables/useSse'
import { fmtTime, timezone } from '@/composables/useTimezone'
import { toCsv } from '@/utils/csv'
import { createRefresher } from '@/utils/refresh'
import {
  CONTAINS_HELP,
  MEMBERS_PAGE_SIZE,
  WORDS_HELP,
  countLabel,
  groupId,
  loadGroupedPreference,
  memberFilters,
  saveGroupedPreference,
  searchStatus,
  spanLabel,
  totalLabel,
  windowText,
} from '@/utils/eventGroups'

const route = useRoute()
const router = useRouter()

const events = ref<EventResponse[]>([])
const total = ref(0)
const loading = ref(true)
const error = ref('')
// Failure of a silent background refetch; the last good page stays on screen.
const refreshError = ref('')
// Rows the collector stored since this page opened (from stream signals).
const liveCount = ref(0)
// Why the page on screen may be out of date, when it is not refetched by
// itself: '' (current), 'new' (rows were stored) or 'reconnected' (the
// stream was down for a while).
const staleReason = ref<'' | 'new' | 'reconnected'>('')

// Filters
const search = ref('')
const computer = ref('')
// The Channel select's value: '' (all), `c:<channel>` or `f:<family>`, so a
// family's shape can never pass for a channel name. The URL and the API take
// plain `channel` or `channel_family`.
const channelChoice = ref('')
const eventId = ref('')
const level = ref('')
const fromDate = ref('')
const toDate = ref('')
const benignFilter = ref<'yes' | 'no' | 'only'>('yes')
// Any substring over the last 24 hours (search_mode=contains) instead of
// whole words from the search index.
const contains = ref(false)

// Grouped view: identical events once, with a count. Off by default and
// remembered per browser.
const grouped = ref(loadGroupedPreference())
const groups = ref<EventGroup[]>([])
const groupsHasMore = ref(false)
// The window the collector grouped over, and the id bound that keeps later
// pages and member lists of this view stable while events arrive.
const groupWindow = ref<EventWindow | null>(null)
const groupMaxId = ref<number | null>(null)
// The filters the lines on screen were built from: a group's members are
// listed with these, not with inputs changed since (or after a failed reload).
const groupFilters = ref<EventFilters>({})
// How the last search ran: mode, notes, capped count, index progress.
const searchInfo = ref<SearchInfo | null>(null)

interface MembersState {
  loading: boolean
  error: string
  items: EventResponse[]
  total: number
  page: number
  // The request this state waits for: a slower, older answer is dropped.
  token: number
}
// Expanded groups and their member pages, keyed by groupId (key and rule).
const members = ref<Record<string, MembersState>>({})
let memberSeq = 0

// The From and To inputs are read in this browser's time zone (that is how
// datetime-local inputs work). The labels name that zone, and the range is
// repeated below in the collector's display time zone, which the results
// use.
function browserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'browser time'
  } catch {
    return 'browser time'
  }
}
const browserZone = browserTimeZone()

/** A datetime-local value as an ISO instant, or '' when empty or invalid. */
function inputInstant(value: string): string {
  if (!value) return ''
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? '' : d.toISOString()
}

const rangeText = computed(() => {
  const from = inputInstant(fromDate.value)
  const to = inputInstant(toDate.value)
  if (!from && !to) return ''
  const start = from ? fmtTime(from) : 'the oldest event'
  const end = to ? fmtTime(to) : 'now'
  return `Range in the display time zone (${timezone.value}): ${start} to ${end}.`
})

// True when the computer filter came from a deep link, so the "Filtered to"
// chip can offer a Clear that resets only that filter.
const computerFromUrl = ref(false)

function queryValue(value: unknown): string {
  if (Array.isArray(value)) {
    const first = value.find((entry) => typeof entry === 'string' && entry)
    return typeof first === 'string' ? first : ''
  }
  return typeof value === 'string' ? value : ''
}

/** Convert an ISO timestamp (or a datetime-local value) to the input format. */
function toDatetimeLocal(value: string): string {
  if (!value) return ''
  // Already datetime-local compatible: YYYY-MM-DDTHH:mm.
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) return value
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/**
 * Seed the filter refs from the route query. This is a read-only mapping:
 * filter changes never write back to the URL, so there is no sync loop.
 * Deep links come from ComputerDetail (`computer`, `channel` or
 * `channel_family`, `grouped=0`) and from any bookmarked Event Log URL
 * (`q`/`search`, `event_id`, `level`, `from`, `to`).
 */
function seedFromQuery() {
  const q = route.query
  search.value = queryValue(q.q) || queryValue(q.search)
  computer.value = queryValue(q.computer)
  // The select holds one choice: a channel, else a family.
  const channelName = queryValue(q.channel)
  const family = queryValue(q.channel_family)
  channelChoice.value = channelName ? `c:${channelName}` : family ? `f:${family}` : ''
  // A link that counts every stored event (a computer's channel bars) asks
  // for the plain list; the remembered preference stays as it is.
  const view = queryValue(q.grouped)
  if (view === '0' || view === '1') grouped.value = view === '1'
  eventId.value = queryValue(q.event_id)
  level.value = queryValue(q.level)
  fromDate.value = toDatetimeLocal(queryValue(q.from))
  toDate.value = toDatetimeLocal(queryValue(q.to))
  computerFromUrl.value = !!computer.value
}

// Seed before the initial load and before the filter watcher is registered.
seedFromQuery()

function clearComputerFilter() {
  computer.value = ''
  computerFromUrl.value = false
  // The filter watcher reloads with the remaining filters.
}

// Pagination
const page = ref(1)
const pageSize = 25

const computers = ref<ComputerResponse[]>([])
// Whether the computer list was read: without it, a name missing from the
// (still empty) list cannot be called unknown.
const computersLoaded = ref(false)
const channelList = ref<EventChannelList>({ names: [], families: [] })

/** The listed computer the filter names, in any case (the filter ignores case). */
const computerMatch = computed(() => {
  const name = computer.value.trim().toLowerCase()
  return name ? computers.value.find((entry) => entry.hostname.toLowerCase() === name) ?? null : null
})

/**
 * The Computer select's options. A deep link can name a host this collector
 * has never heard from: it stays selectable (and marked unknown) so the
 * select shows what the URL carried instead of going blank. A listed host in
 * another case is not unknown; the link's spelling stays the filter value
 * while the option shows the stored one.
 */
const computerOptions = computed(() => {
  const current = computer.value
  const name = current.trim()
  if (!name) return { extra: null }
  const match = computerMatch.value
  if (!match) return { extra: { value: current, label: `${name} (unknown)` } }
  if (match.hostname !== current) return { extra: { value: current, label: match.hostname } }
  return { extra: null }
})

// True only when the list was read and the linked host is not in it, so a
// failed metadata request never lets the page claim a computer is unknown.
const unknownComputer = computed(
  () => computersLoaded.value && !!computer.value.trim() && !computerMatch.value,
)

const activeTab = ref('normal')

const tabs = computed(() => [
  { key: 'normal', label: 'Normal' },
  { key: 'investigate', label: 'Investigate' },
  { key: 'advanced', label: 'Advanced' },
])

const expanded = ref<Record<string, boolean>>({})
let searchTimer: ReturnType<typeof setTimeout> | null = null

const totalPages = computed(() => Math.max(1, Math.ceil(total.value / pageSize)))
const offset = computed(() => (page.value - 1) * pageSize)

/** One result line: an event, or a group of identical events (grouped view). */
interface ResultRow {
  key: string
  event: EventResponse
  group: EventGroup | null
}

const rows = computed<ResultRow[]>(() => {
  if (!grouped.value) {
    return events.value.map((ev) => ({ key: `e${ev.id}`, event: ev, group: null }))
  }
  // Single rows (no key yet, never grouped, or no identical twin in the
  // window) stay ordinary event cards, in place.
  return groups.value.map((g) =>
    g.grouped && g.count > 1
      ? { key: groupId(g), event: g.event, group: g }
      : { key: `e${g.event.id}`, event: g.event, group: null },
  )
})

// The grouped view has no total: it must not show a number of groups as "events".
const headline = computed(() =>
  grouped.value
    ? 'Identical events shown once, with a count'
    : `${totalLabel(total.value, searchInfo.value)} events`,
)
const searchPlaceholder = computed(() =>
  contains.value ? 'Any part of the text' : 'Words, numbers, prefix*, "a phrase"',
)
const searchLine = computed(() => {
  const status = searchStatus(searchInfo.value, grouped.value)
  const scope = searchInfo.value?.window
  const searched = scope && !grouped.value ? `Searched ${windowText(scope, fmtTime)}.` : ''
  return [status, searched].filter(Boolean).join(' ')
})
const windowLine = computed(() => {
  const scope = groupWindow.value
  if (!scope) return ''
  return `Grouped over ${windowText(scope, fmtTime)}. From reaches back ${spanLabel(scope.max_hours)} at most.`
})
const emptyTitle = computed(() => {
  if (unknownComputer.value) return 'Unknown computer'
  return grouped.value ? 'Nothing to group' : 'No events match'
})
const emptyBody = computed(() => {
  if (unknownComputer.value) {
    return `No computer named ${computer.value.trim()} has reported to this collector.`
  }
  return grouped.value
    ? `Nothing in this window matches. Set From to look further back (up to ${spanLabel(groupWindow.value?.max_hours ?? 168)}), or clear filters.`
    : 'Try widening the time range or clearing filters. On page 1, new events appear by themselves unless a search or an end time is set.'
})

const levelOptions = [
  { value: '1', label: '1 · Critical' },
  { value: '2', label: '2 · Error' },
  { value: '3', label: '3 · Warning' },
  { value: '4', label: '4 · Information' },
  { value: '5', label: '5 · Verbose' },
]

// Shared by user-triggered and automatic loads: only the latest response may
// replace the list, so a slow background refetch cannot overwrite the result
// of a filter the user just changed.
let loadSeq = 0

/** The page's filters and search, as both lists take them. */
function baseFilters(): EventFilters {
  return {
    search: search.value || undefined,
    search_mode: search.value && contains.value ? 'contains' : undefined,
    source_computer: computer.value || undefined,
    ...channelFilterOf(channelChoice.value),
    event_id: eventId.value || undefined,
    level: level.value || undefined,
    benign: benignFilter.value,
    from: inputInstant(fromDate.value) || undefined,
    to: inputInstant(toDate.value) || undefined,
  }
}

/**
 * Load the current page. A silent load (automatic refetch) keeps the list on
 * screen instead of showing the spinner, and reports a failure quietly.
 */
async function load(options: { silent?: boolean } = {}) {
  const seq = ++loadSeq
  if (!options.silent) loading.value = true
  staleReason.value = ''
  try {
    const filters = baseFilters()
    if (grouped.value) {
      const res = await getEventGroups({
        ...filters,
        limit: pageSize,
        offset: offset.value,
        // Page 1 sets the bound; later pages keep it, so groups do not move
        // between pages while events arrive.
        max_id: page.value > 1 ? (groupMaxId.value ?? undefined) : undefined,
      })
      if (seq !== loadSeq) return
      groups.value = res.groups ?? []
      groupsHasMore.value = !!res.has_more
      groupWindow.value = res.window ?? null
      groupMaxId.value = res.max_id ?? null
      groupFilters.value = filters
      searchInfo.value = res.search ?? null
      events.value = []
      total.value = 0
      refreshMembers()
    } else {
      const res = await getEvents({ ...filters, limit: pageSize, offset: offset.value })
      if (seq !== loadSeq) return
      events.value = res.items ?? []
      total.value = res.total ?? 0
      searchInfo.value = res.search ?? null
      groups.value = []
      groupWindow.value = null
    }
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

/**
 * The live view: the plain list, page 1, no free-text search and no end
 * time. A start time alone is the usual way to watch from a point onwards,
 * so it stays live. The grouped view never refetches by itself (each
 * refetch would regroup the window and move the lines under the reader):
 * stream signals raise the "New events received" banner instead.
 */
function autoRefreshAllowed(): boolean {
  return !grouped.value && page.value === 1 && !search.value.trim() && !toDate.value
}

// At most one automatic refetch every 5 seconds, however fast signals come.
const refresher = createRefresher(async () => {
  // The user may have moved off the live view since the request.
  if (!autoRefreshAllowed()) {
    if (!staleReason.value) staleReason.value = 'new'
    return
  }
  await load({ silent: true })
}, 5000)

function onStreamSignal(reason: 'new' | 'reconnected') {
  if (autoRefreshAllowed()) {
    refresher.request()
  } else if (staleReason.value !== 'new') {
    staleReason.value = reason
  }
}

function refreshNow() {
  // A grouped page after the first keeps its id bound; new events show from page 1.
  if (grouped.value) page.value = 1
  void load()
}

// Offered when the collector cannot list its channels (an older build, or
// an error): the common Windows channels.
const FALLBACK_CHANNELS = [
  'Security',
  'System',
  'Application',
  'Microsoft-Windows-Sysmon/Operational',
  'Microsoft-Windows-PowerShell/Operational',
]

async function loadComputerOptions() {
  try {
    const res = await getComputers()
    computers.value = res.items ?? []
    computersLoaded.value = true
  } catch {
    /* best-effort: the picker keeps its current options */
  }
}

/** The channels the collector has stored, Linux units included, and their families. */
async function loadChannelOptions() {
  try {
    channelList.value = await getEventChannels()
  } catch {
    channelList.value = { names: FALLBACK_CHANNELS, families: [] }
  }
}

/**
 * The event-list filter a Channel select value stands for. A select whose
 * value matches no option gives undefined: no filter.
 */
function channelFilterOf(choice: string | undefined): Pick<EventFilters, 'channel' | 'channel_family'> {
  const value = choice ?? ''
  if (value.startsWith('f:')) return { channel_family: value.slice(2) }
  if (value.startsWith('c:')) return { channel: value.slice(2) }
  return {}
}

/**
 * The Channel select's options. Each family comes whole, then its most
 * frequent members one by one (a family is a guess from the names), then the
 * other channels. A deep link can name a channel or a family this list lacks:
 * it stays selectable so the filter shows what the URL carried, also when
 * a later link changes it.
 */
const channelOptions = computed(() => {
  const families = channelList.value.families.map((family) => ({
    key: family.key,
    label: family.label,
    all: { value: `f:${family.key}`, label: `${family.label} (all ${family.name_count} channels)` },
    members: family.members.map((name) => ({ value: `c:${name}`, label: name })),
  }))
  const names = [...new Set(channelList.value.names)]
    .sort()
    .map((name) => ({ value: `c:${name}`, label: name }))
  const listed = new Set([
    ...families.flatMap((family) => [family.all.value, ...family.members.map((member) => member.value)]),
    ...names.map((name) => name.value),
  ])
  const current = channelChoice.value ?? ''
  const extra = current && !listed.has(current) ? { value: current, label: current.slice(2) } : null
  return { families, names, extra }
})

function loadMeta() {
  void loadComputerOptions()
  void loadChannelOptions()
}

function applyFilters() {
  page.value = 1
  load()
}

function resetFilters() {
  search.value = ''
  computer.value = ''
  channelChoice.value = ''
  eventId.value = ''
  level.value = ''
  fromDate.value = ''
  toDate.value = ''
  benignFilter.value = 'yes'
  contains.value = false
  page.value = 1
  load()
}

function goPage(p: number) {
  if (p < 1 || p > totalPages.value) return
  page.value = p
  load()
}

/** Grouped view paging: no total, so Next follows has_more. */
function goGroupPage(p: number) {
  if (p < 1 || (p > page.value && !groupsHasMore.value)) return
  page.value = p
  load()
}

function memberState(row: ResultRow): MembersState | undefined {
  return members.value[row.key]
}

function memberPage(row: ResultRow): number {
  return memberState(row)?.page ?? 1
}

function memberPages(row: ResultRow): number {
  const state = memberState(row)
  return state ? Math.max(1, Math.ceil(state.total / MEMBERS_PAGE_SIZE)) : 1
}

/** One page of a group's members: the event list with the group's filters. */
async function loadMembers(row: ResultRow, memberPageNumber: number) {
  const group = row.group
  if (!group) return
  const previous = memberState(row)
  const token = ++memberSeq
  members.value = {
    ...members.value,
    [row.key]: {
      loading: true,
      error: '',
      items: previous?.items ?? [],
      total: previous?.total ?? 0,
      page: memberPageNumber,
      token,
    },
  }
  try {
    const res = await getEvents(
      memberFilters(group, groupFilters.value, groupWindow.value, groupMaxId.value, searchInfo.value, memberPageNumber),
    )
    // Collapsed meanwhile, or asked for again since.
    if (memberState(row)?.token !== token) return
    members.value = {
      ...members.value,
      [row.key]: {
        loading: false,
        error: '',
        items: res.items ?? [],
        total: res.total ?? 0,
        page: memberPageNumber,
        token,
      },
    }
  } catch (e) {
    if (memberState(row)?.token !== token) return
    members.value = {
      ...members.value,
      [row.key]: {
        loading: false,
        error: e instanceof Error ? e.message : String(e),
        items: [],
        total: 0,
        page: memberPageNumber,
        token,
      },
    }
  }
}

function toggleGroup(row: ResultRow) {
  if (memberState(row)) {
    const next = { ...members.value }
    delete next[row.key]
    members.value = next
  } else {
    void loadMembers(row, 1)
  }
}

/** After the groups reload, groups still open on the page reload their members. */
function refreshMembers() {
  const open = members.value
  members.value = {}
  for (const row of rows.value) {
    if (row.group && open[row.key]) void loadMembers(row, 1)
  }
}

// Template helpers: a group row's figures, safe for a row without a group.
function groupCount(row: ResultRow): string {
  return row.group ? countLabel(row.group.count) : ''
}

function groupCountTitle(row: ResultRow): string {
  return row.group ? `${row.group.count.toLocaleString()} identical events in the window` : ''
}

function groupSeen(row: ResultRow): string {
  if (!row.group) return ''
  return `First seen ${fmtTime(row.group.first_seen)} · last seen ${fmtTime(row.group.last_seen)}`
}

function flaggedCount(row: ResultRow): number {
  return row.group ? row.group.flagged : 0
}

function flaggedIds(row: ResultRow): number[] {
  return row.group ? row.group.flagged_ids : []
}

function flaggedText(row: ResultRow): string {
  const count = flaggedCount(row)
  const shown = flaggedIds(row).length
  const which = shown < count ? ` (the newest ${shown}):` : ':'
  return count === 1
    ? 'One of these is referenced by a finding or an IOC match:'
    : `${count} of these are referenced by findings or IOC matches${which}`
}

function toggleExpand(id: string) {
  expanded.value[id] = !expanded.value[id]
}

function openEvent(ev: EventResponse) {
  router.push(`/events/${ev.id}`)
}

// Export columns. created_at is when the collector stored the event: the one
// timestamp a sender cannot influence.
const CSV_COLUMNS = [
  'id',
  'timestamp',
  'created_at',
  'source_computer',
  'channel',
  'event_id',
  'provider_name',
  'level',
  'severity',
  'message',
]

/** The rows on screen as CSV, neutralized for spreadsheets (utils/csv.ts). */
function exportCsv() {
  const csv = toCsv(events.value, CSV_COLUMNS, (ev, column) => ev[column as keyof EventResponse])
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `event-horizon-events-${new Date().toISOString().slice(0, 10)}.csv`
  a.click()
  URL.revokeObjectURL(url)
}

// Stream messages are signals that rows were stored, not rows to show: the
// list and its total always come from a refetch with the current filters.
useLiveFeed({
  onData: (count) => {
    liveCount.value += count
    onStreamSignal('new')
  },
  onReopen: () => onStreamSignal('reconnected'),
})

watch(
  [search, computer, channelChoice, eventId, level, fromDate, toDate, benignFilter],
  () => {
    // The chip only represents a computer filter carried in by the URL. Once
    // the user changes the select, this is an ordinary in-page filter.
    if (computer.value !== queryValue(route.query.computer)) {
      computerFromUrl.value = false
    }
    // Debounce free-text search; immediate for selects.
    if (searchTimer) clearTimeout(searchTimer)
    if (search.value) {
      searchTimer = setTimeout(applyFilters, 400)
    } else {
      applyFilters()
    }
  },
)

// Contains changes nothing until there is something to search for.
watch(contains, () => {
  if (search.value) applyFilters()
})

/** Remember the user's own toggle; never a view that a link asked for. */
function onGroupedToggle(event: Event) {
  saveGroupedPreference((event.target as HTMLInputElement).checked)
}

watch(grouped, () => {
  members.value = {}
  page.value = 1
  load()
})

// Re-seed when the URL changes while already on /events (e.g. clicking a
// channel link on one computer page and then another). Only read the URL —
// filters never push, so this cannot loop.
watch(
  () => route.query,
  () => {
    seedFromQuery()
  },
  { deep: true },
)

onMounted(() => {
  load()
  loadMeta()
})

onBeforeUnmount(() => {
  if (searchTimer) clearTimeout(searchTimer)
  refresher.cancel()
})
</script>

<template>
  <div class="stack">
    <div class="page-head">
      <div>
        <h1>Event Log</h1>
        <p class="muted" style="margin: 0">{{ headline }}</p>
      </div>
      <div class="spacer"></div>
      <span v-if="liveCount > 0" class="status-pill ok" :title="`${liveCount} event(s) stored since this page opened`">
        LIVE +{{ liveCount }}
      </span>
      <label class="inline-check" for="f-grouped">
        <input id="f-grouped" v-model="grouped" type="checkbox" @change="onGroupedToggle" />
        Group identical events
      </label>
      <button class="btn" :disabled="grouped || events.length === 0" @click="exportCsv">Export this page</button>
    </div>
    <p v-if="grouped" class="muted export-note">
      Export is off while identical events are grouped; turn grouping off to export the rows shown.
    </p>
    <p v-else class="muted export-note">
      Export this page saves the rows shown as CSV. Values that start with = + - @ get a leading
      apostrophe so spreadsheets do not run them as formulas.
    </p>

    <div v-if="error" class="alert alert-error" role="alert">{{ error }}</div>
    <div v-if="refreshError" class="alert alert-warn" role="status">{{ refreshError }}</div>

    <Panel title="Filters">
      <div class="form-row">
        <div class="field grow">
          <label for="f-search">Search</label>
          <input
            id="f-search"
            v-model="search"
            type="search"
            :placeholder="searchPlaceholder"
          />
        </div>
        <div class="field">
          <label>&nbsp;</label>
          <label class="inline-check" for="f-contains" title="Match any substring, over the last 24 hours at most">
            <input id="f-contains" v-model="contains" type="checkbox" />
            Contains
          </label>
        </div>
        <div class="field">
          <label for="f-comp">Computer</label>
          <select id="f-comp" v-model="computer">
            <option value="">All</option>
            <option v-if="computerOptions.extra" :value="computerOptions.extra.value">
              {{ computerOptions.extra.label }}
            </option>
            <option v-for="c in computers" :key="c.hostname" :value="c.hostname">{{ c.hostname }}</option>
          </select>
        </div>
        <div class="field">
          <label for="f-channel">Channel</label>
          <select id="f-channel" v-model="channelChoice">
            <option value="">All</option>
            <option v-if="channelOptions.extra" :value="channelOptions.extra.value">
              {{ channelOptions.extra.label }}
            </option>
            <optgroup v-for="family in channelOptions.families" :key="family.key" :label="family.label">
              <option :value="family.all.value">{{ family.all.label }}</option>
              <option v-for="member in family.members" :key="member.value" :value="member.value">
                {{ member.label }}
              </option>
            </optgroup>
            <optgroup v-if="channelOptions.families.length > 0 && channelOptions.names.length > 0" label="Channels">
              <option v-for="name in channelOptions.names" :key="name.value" :value="name.value">{{ name.label }}</option>
            </optgroup>
            <template v-else>
              <option v-for="name in channelOptions.names" :key="name.value" :value="name.value">{{ name.label }}</option>
            </template>
          </select>
        </div>
        <div class="field" style="width: 90px">
          <label for="f-eid">Event ID</label>
          <input id="f-eid" v-model="eventId" type="number" min="0" placeholder="e.g. 4688" />
        </div>
        <div class="field">
          <label for="f-level">Level</label>
          <select id="f-level" v-model="level">
            <option value="">All</option>
            <option v-for="o in levelOptions" :key="o.value" :value="o.value">{{ o.label }}</option>
          </select>
        </div>
        <div class="field">
          <label for="f-benign">Show benign</label>
          <select id="f-benign" v-model="benignFilter">
            <option value="yes">Yes (de-emphasised)</option>
            <option value="no">No — hide tagged</option>
            <option value="only">Only tagged</option>
          </select>
        </div>
        <div class="field">
          <label for="f-from">From ({{ browserZone }})</label>
          <input id="f-from" v-model="fromDate" type="datetime-local" />
        </div>
        <div class="field">
          <label for="f-to">To ({{ browserZone }})</label>
          <input id="f-to" v-model="toDate" type="datetime-local" />
        </div>
        <div class="field">
          <label>&nbsp;</label>
          <button class="btn btn-ghost" @click="resetFilters">Reset</button>
        </div>
      </div>
      <p class="muted search-help">{{ contains ? CONTAINS_HELP : WORDS_HELP }}</p>
      <p v-if="searchLine" class="search-status" role="status">{{ searchLine }}</p>
      <p v-if="rangeText" class="muted" style="margin: 8px 0 0; font-size: 0.76rem">
        {{ rangeText }}
      </p>
    </Panel>

    <div v-if="staleReason" class="alert alert-info row" role="status">
      <span class="grow">
        {{ staleReason === 'new' ? 'New events received.' : 'The live feed reconnected; events may have arrived meanwhile.' }}
      </span>
      <button type="button" class="btn btn-sm" @click="refreshNow">Refresh</button>
    </div>

    <Panel title="Results">
      <template #actions>
        <div class="row" style="gap: 10px; justify-content: flex-end">
          <span v-if="computerFromUrl && computer" class="filter-chip">
            Filtered to <strong class="mono">{{ computer }}</strong>
            <button class="chip-clear" type="button" @click="clearComputerFilter">Clear</button>
          </span>
          <span v-if="grouped" class="muted" style="font-size: 0.78rem">Page {{ page }}</span>
          <span v-else class="muted" style="font-size: 0.78rem">Page {{ page }} / {{ totalPages }}</span>
        </div>
      </template>

      <p v-if="grouped && windowLine" class="muted window-line">{{ windowLine }}</p>

      <div v-if="loading" class="loading-state"><span class="spinner"></span><span>Loading events…</span></div>

      <EmptyState
        v-else-if="rows.length === 0"
        :title="emptyTitle"
        :body="emptyBody"
      >
        <button v-if="unknownComputer" type="button" class="btn btn-sm" @click="clearComputerFilter">
          Clear filter
        </button>
      </EmptyState>

      <div v-else class="stack" style="gap: 8px">
        <template v-for="row in rows" :key="row.key">
          <EventCard
            v-if="row.group"
            :event="row.event"
            :expanded="!!memberState(row)"
            class="group-row"
            :class="{ 'benign-row': !!row.event.benign }"
            @toggle="toggleGroup(row)"
            @open="openEvent(row.event)"
          >
            <template #badges>
              <span class="badge badge-info group-count" :title="groupCountTitle(row)">{{ groupCount(row) }}</span>
              <span
                v-if="flaggedCount(row) > 0"
                class="badge badge-warning"
                title="Members referenced by a finding or an IOC match"
              >
                {{ flaggedCount(row) }} flagged
              </span>
            </template>
            <div class="stack" style="gap: 8px">
              <p class="muted group-seen">{{ groupSeen(row) }}</p>
              <p v-if="flaggedCount(row) > 0" class="group-flagged">
                {{ flaggedText(row) }}
                <RouterLink v-for="id in flaggedIds(row)" :key="id" :to="`/events/${id}`" class="mono">#{{ id }}</RouterLink>
              </p>
              <div v-if="memberState(row)?.loading" class="loading-state">
                <span class="spinner"></span><span>Loading the identical events…</span>
              </div>
              <div v-else-if="memberState(row)?.error" class="alert alert-error" role="alert">
                Could not list the identical events: {{ memberState(row)?.error }}
              </div>
              <ul v-else class="group-members">
                <li v-for="member in memberState(row)?.items ?? []" :key="member.id">
                  <span class="mono">{{ fmtTime(member.timestamp) }}</span>
                  <span class="mono muted">#{{ member.id }}</span>
                  <span class="truncate">{{ member.source_computer }}</span>
                  <button class="btn btn-sm btn-ghost" @click="openEvent(member)">Open →</button>
                </li>
              </ul>
              <div v-if="memberPages(row) > 1" class="pagination">
                <button class="btn btn-sm" :disabled="memberPage(row) <= 1" @click="loadMembers(row, memberPage(row) - 1)">
                  ← Prev
                </button>
                <span>{{ memberPage(row) }} / {{ memberPages(row) }}</span>
                <button
                  class="btn btn-sm"
                  :disabled="memberPage(row) >= memberPages(row)"
                  @click="loadMembers(row, memberPage(row) + 1)"
                >
                  Next →
                </button>
              </div>
            </div>
          </EventCard>
          <EventCard
            v-else
            :event="row.event"
            :expanded="!!expanded[row.event.id]"
            :class="{ 'benign-row': !!row.event.benign }"
            @toggle="toggleExpand(row.event.id)"
            @open="openEvent(row.event)"
          >
            <Tabs v-model="activeTab" :tabs="tabs" />

            <!-- Normal -->
            <div v-if="activeTab === 'normal'" class="stack" style="gap: 8px">
              <p style="margin: 0">{{ row.event.summary || row.event.message || 'No human-readable summary for this event.' }}</p>
              <dl class="kv">
                <dt>Provider</dt><dd>{{ row.event.provider_name || '—' }}</dd>
                <dt>Category</dt><dd>{{ row.event.category || row.event.observation_type || '—' }}</dd>
                <dt>User</dt><dd>{{ row.event.user_sid || '—' }}</dd>
                <dt>PID / TID</dt><dd>{{ row.event.process_id ?? '—' }} / {{ row.event.thread_id ?? '—' }}</dd>
              </dl>
            </div>

            <!-- Investigate -->
            <div v-else-if="activeTab === 'investigate'" class="stack" style="gap: 8px">
              <p class="muted" style="margin: 0">
                Context for this event loads on the detail page. Pull on this thread to investigate related activity.
              </p>
              <dl class="kv">
                <dt>Correlation</dt><dd class="mono">{{ row.event.correlation_id || '—' }}</dd>
                <dt>Source type</dt><dd>{{ row.event.source_type || '—' }}</dd>
                <dt>Raw ref</dt><dd class="mono">{{ row.event.raw_reference || '—' }}</dd>
              </dl>
              <button class="btn btn-primary btn-sm" @click="openEvent(row.event)">Pull on this thread →</button>
            </div>

            <!-- Advanced -->
            <div v-else class="stack" style="gap: 8px">
              <dl class="kv">
                <dt>Event ID</dt><dd class="mono">#{{ row.event.event_id }}</dd>
                <dt>Parser</dt><dd class="mono">{{ row.event.parser_name || '—' }} v{{ row.event.parser_version || '—' }}</dd>
                <dt>Received</dt><dd class="mono">{{ fmtTime(row.event.received_at) }}</dd>
                <dt>Content hash</dt><dd class="mono truncate">{{ row.event.content_hash || '—' }}</dd>
              </dl>
              <div class="code-block">{{ JSON.stringify(row.event.parsed_json ?? row.event.fields ?? {}, null, 2) }}</div>
            </div>
          </EventCard>
        </template>
      </div>

      <div v-if="grouped && (page > 1 || groupsHasMore)" class="pagination">
        <button class="btn" :disabled="page <= 1" @click="goGroupPage(page - 1)">← Prev</button>
        <span>{{ page }}</span>
        <button class="btn" :disabled="!groupsHasMore" @click="goGroupPage(page + 1)">Next →</button>
      </div>
      <div v-else-if="!grouped && totalPages > 1" class="pagination">
        <button class="btn" :disabled="page <= 1" @click="goPage(page - 1)">← Prev</button>
        <span>{{ page }} / {{ totalPages }}</span>
        <button class="btn" :disabled="page >= totalPages" @click="goPage(page + 1)">Next →</button>
      </div>
    </Panel>
  </div>
</template>

<style scoped>
.export-note {
  margin: -6px 0 0;
  font-size: 0.74rem;
  text-align: right;
}
/* Tagged rows stay in place and interactive; they are simply de-emphasised
   until hovered, so a benign baseline can never "hide" something important. */
.benign-row {
  opacity: 0.64;
  border-left: 2px dashed color-mix(in srgb, var(--green) 45%, transparent);
}
.benign-row:hover,
.benign-row:focus-within {
  opacity: 1;
}
.inline-check {
  display: flex;
  gap: 6px;
  align-items: center;
  font-size: 0.78rem;
  letter-spacing: 0;
  text-transform: none;
  color: var(--fg);
  white-space: nowrap;
  cursor: pointer;
}
.search-help,
.search-status,
.window-line {
  margin: 8px 0 0;
  font-size: 0.76rem;
}
.window-line {
  margin: 0 0 8px;
}
.group-count {
  font-variant-numeric: tabular-nums;
}
.group-seen,
.group-flagged {
  margin: 0;
  font-size: 0.8rem;
}
.group-flagged a {
  margin-left: 6px;
}
.group-members {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.group-members li {
  display: flex;
  gap: 10px;
  align-items: center;
  font-size: 0.8rem;
}
</style>

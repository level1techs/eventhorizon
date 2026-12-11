// @vitest-environment jsdom
//
// The Event Log's grouped view: the toggle is remembered, group lines show
// their count and expand into their members, the window is shown, export is
// off, and stream signals raise the banner instead of refetching. The search
// box sends contains mode and shows what the search ignored.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getConfig: vi.fn(),
  getEvents: vi.fn(),
  getEventGroups: vi.fn(),
  getEventChannels: vi.fn(),
  getComputers: vi.fn(),
}))

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, ...api }
})

// Captures the view's live-feed handlers, so a test can send a signal.
const feed = vi.hoisted(() => ({
  handlers: {} as { onData?: (count: number) => void; onReopen?: () => void },
}))

vi.mock('@/composables/useSse', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/composables/useSse')>()
  return {
    ...actual,
    useLiveFeed: (handlers: { onData?: (count: number) => void; onReopen?: () => void }) => {
      feed.handlers = handlers
    },
  }
})

import EventLog from '@/views/EventLog.vue'
import router from '@/router'

const TIMES = String.fromCharCode(0xd7)

function memoryStorage() {
  const data = new Map<string, string>()
  return {
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => {
      data.set(key, String(value))
    },
    removeItem: (key: string) => {
      data.delete(key)
    },
    clear: () => data.clear(),
  }
}

function eventRow(id: number, message = 'An account was successfully logged on.') {
  return {
    id,
    source_computer: 'HOST-A',
    channel: 'Security',
    event_id: 4624,
    provider_name: 'Microsoft-Windows-Security-Auditing',
    timestamp: '2026-12-10T10:00:00Z',
    level: 'information',
    severity: 'info',
    message,
    created_at: '2026-12-10T10:00:01Z',
  }
}

const WINDOW = {
  from: '2026-12-09T10:00:00.000000Z',
  to: null,
  clamped: false,
  default_hours: 24,
  max_hours: 168,
}

function groupsResponse() {
  return {
    groups: [
      {
        group_key: 'k1',
        benign_rule_id: null,
        grouped: true,
        count: 3,
        first_seen: '2026-12-10T08:00:00.000000Z',
        last_seen: '2026-12-10T10:00:00.000000Z',
        newest_id: 42,
        flagged: 1,
        flagged_ids: [40],
        event: eventRow(42),
      },
      {
        group_key: null,
        benign_rule_id: null,
        grouped: false,
        count: 1,
        first_seen: '2026-12-10T09:00:00.000000Z',
        last_seen: '2026-12-10T09:00:00.000000Z',
        newest_id: 41,
        flagged: 0,
        flagged_ids: [],
        event: eventRow(41, 'a single row'),
      },
    ],
    page: 1,
    page_size: 25,
    has_more: false,
    max_id: 42,
    window: WINDOW,
    search: null,
  }
}

function listResponse(items = [eventRow(1)], search: unknown = null) {
  return { items, total: items.length, limit: 25, offset: 0, has_more: false, search }
}

async function mountLog() {
  const wrapper = mount(EventLog, { global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}

describe('Event Log grouped view', () => {
  beforeEach(async () => {
    vi.clearAllMocks()
    vi.stubGlobal('localStorage', memoryStorage())
    feed.handlers = {}
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('unexpected request in test'))))
    api.getConfig.mockResolvedValue({ version: 'test', timezone: 'UTC' })
    api.getEventChannels.mockResolvedValue({ names: ['Security'], families: [] })
    api.getComputers.mockResolvedValue({ items: [], total: 0 })
    api.getEvents.mockResolvedValue(listResponse())
    api.getEventGroups.mockResolvedValue(groupsResponse())
    await router.push('/events')
    await router.isReady()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('is off by default; switching it on groups, remembers it and shows the window', async () => {
    const wrapper = await mountLog()
    expect(api.getEvents).toHaveBeenCalledTimes(1)
    expect(api.getEventGroups).not.toHaveBeenCalled()

    await wrapper.find('#f-grouped').setValue(true)
    await flushPromises()
    expect(api.getEventGroups).toHaveBeenCalledTimes(1)
    expect(api.getEventGroups.mock.calls[0][0].max_id).toBeUndefined()
    expect(localStorage.getItem('eh_events_grouped')).toBe('1')

    const text = wrapper.text()
    expect(text).toContain(TIMES + '3')
    expect(text).toContain('1 flagged')
    expect(text).toContain('Grouped over event time')
    // One group line and one single row, in the order the collector sent.
    expect(wrapper.findAll('.event-card')).toHaveLength(2)
    expect(wrapper.findAll('.event-card')[0].classes()).toContain('group-row')
    expect(wrapper.findAll('.group-row')).toHaveLength(1)
    expect(text).not.toContain('0 events')
    const exportButton = wrapper.findAll('button').find((b) => b.text() === 'Export this page')
    expect(exportButton?.attributes('disabled')).toBeDefined()
    expect(text).toContain('Export is off while identical events are grouped')
    wrapper.unmount()
  })

  it('raises the banner on stream signals instead of refetching', async () => {
    localStorage.setItem('eh_events_grouped', '1')
    const wrapper = await mountLog()
    expect(api.getEventGroups).toHaveBeenCalledTimes(1)

    feed.handlers.onData?.(5)
    await flushPromises()
    expect(api.getEventGroups).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('New events received.')

    const refresh = wrapper.findAll('button').find((b) => b.text() === 'Refresh')
    await refresh?.trigger('click')
    await flushPromises()
    expect(api.getEventGroups).toHaveBeenCalledTimes(2)
    expect(api.getEventGroups.mock.calls[1][0].max_id).toBeUndefined()
    wrapper.unmount()
  })

  it('expands a group into its members, listed with the group key, window and id bound', async () => {
    localStorage.setItem('eh_events_grouped', '1')
    api.getEvents.mockResolvedValue(listResponse([eventRow(42), eventRow(40), eventRow(38)]))
    const wrapper = await mountLog()

    await wrapper.find('.group-row .event-card-head').trigger('click')
    await flushPromises()
    const filters = api.getEvents.mock.calls.at(-1)?.[0]
    expect(filters).toMatchObject({
      group_key: 'k1',
      benign_rule_id: 0,
      from: WINDOW.from,
      max_id: 42,
      limit: 25,
      offset: 0,
    })
    expect(wrapper.findAll('.group-members li')).toHaveLength(3)
    expect(wrapper.text()).toContain('First seen')
    expect(wrapper.find('.group-flagged a').attributes('href')).toBe('/events/40')

    // Collapsing and grouping off returns to the plain list.
    await wrapper.find('.group-row .event-card-head').trigger('click')
    expect(wrapper.findAll('.group-members li')).toHaveLength(0)
    await wrapper.find('#f-grouped').setValue(false)
    await flushPromises()
    expect(localStorage.getItem('eh_events_grouped')).toBeNull()
    expect(api.getEvents.mock.calls.at(-1)?.[0].group_key).toBeUndefined()
    wrapper.unmount()
  })

  it('lists members with the filters the lines were built from', async () => {
    localStorage.setItem('eh_events_grouped', '1')
    const wrapper = await mountLog()
    // A reload with another filter fails: the old lines stay on screen.
    api.getEventGroups.mockRejectedValueOnce(new Error('collector unreachable'))
    await wrapper.find('#f-channel').setValue('c:Security')
    await flushPromises()
    expect(wrapper.text()).toContain('collector unreachable')
    await wrapper.find('.group-row .event-card-head').trigger('click')
    await flushPromises()
    const filters = api.getEvents.mock.calls.at(-1)?.[0]
    expect(filters.group_key).toBe('k1')
    expect(filters.channel).toBeUndefined()
    wrapper.unmount()
  })

  it('drops a member page that answers after a newer request', async () => {
    localStorage.setItem('eh_events_grouped', '1')
    const wrapper = await mountLog()
    let answerOld: (value: unknown) => void = () => {}
    let answerNew: (value: unknown) => void = () => {}
    api.getEvents
      .mockImplementationOnce(() => new Promise((resolve) => (answerOld = resolve)))
      .mockImplementationOnce(() => new Promise((resolve) => (answerNew = resolve)))
    const head = () => wrapper.find('.group-row .event-card-head')
    await head().trigger('click') // open: the first request
    await head().trigger('click') // close
    await head().trigger('click') // open again: the second request
    answerNew(listResponse([eventRow(42), eventRow(40)]))
    await flushPromises()
    answerOld(listResponse([eventRow(1)]))
    await flushPromises()
    expect(wrapper.findAll('.group-members li')).toHaveLength(2)
    wrapper.unmount()
  })

  it('shows a group of one as a plain event card', async () => {
    localStorage.setItem('eh_events_grouped', '1')
    const response = groupsResponse()
    response.groups[0].count = 1
    api.getEventGroups.mockResolvedValue(response)
    const wrapper = await mountLog()
    expect(wrapper.findAll('.event-card')).toHaveLength(2)
    expect(wrapper.findAll('.group-row')).toHaveLength(0)
    expect(wrapper.text()).not.toContain(TIMES + '1')
    wrapper.unmount()
  })
})

describe('Event Log search line', () => {
  beforeEach(async () => {
    vi.clearAllMocks()
    vi.stubGlobal('localStorage', memoryStorage())
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('unexpected request in test'))))
    api.getConfig.mockResolvedValue({ version: 'test', timezone: 'UTC' })
    api.getEventChannels.mockResolvedValue({ names: ['Security'], families: [] })
    api.getComputers.mockResolvedValue({ items: [], total: 0 })
    api.getEvents.mockResolvedValue(
      listResponse([eventRow(1, 'whoami /all')], {
        mode: 'words',
        query: 'whoami --',
        expression: '"whoami"',
        notes: ["ignored '--': no letter or digit"],
        total_capped: false,
        indexed_pct: 40,
        index_complete: false,
      }),
    )
    await router.push({ path: '/events', query: { q: 'whoami --' } })
    await router.isReady()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('shows the help line, what the search ignored and how far the index is', async () => {
    const wrapper = await mountLog()
    expect(api.getEvents.mock.calls[0][0]).toMatchObject({ search: 'whoami --' })
    expect(api.getEvents.mock.calls[0][0].search_mode).toBeUndefined()
    const text = wrapper.text()
    expect(text).toContain('Whole words and numbers')
    expect(text).toContain("Ignored '--': no letter or digit.")
    expect(text).toContain('40% indexed')
    wrapper.unmount()
  })

  it('sends contains mode when the toggle is on', async () => {
    const wrapper = await mountLog()
    await wrapper.find('#f-contains').setValue(true)
    await flushPromises()
    expect(api.getEvents).toHaveBeenCalledTimes(2)
    expect(api.getEvents.mock.calls.at(-1)?.[0]).toMatchObject({
      search: 'whoami --',
      search_mode: 'contains',
    })
    expect(wrapper.text()).toContain('Contains: any part of the message')
    wrapper.unmount()
  })
})

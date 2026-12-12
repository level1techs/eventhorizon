// @vitest-environment jsdom
//
// The Event Log's Channel filter with channel families. A deep link with
// channel_family sends it (and no channel) and shows the family; grouped=0
// opens the plain list without changing the remembered view. Choosing a
// channel replaces the family, Reset clears it, and a later deep link to a
// value the list lacks stays selectable. The grouped view and its member
// lists send the family too.
import { beforeEach, describe, expect, it, vi } from 'vitest'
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

vi.mock('@/composables/useSse', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/composables/useSse')>()
  return { ...actual, useLiveFeed: () => {} }
})

import EventLog from '@/views/EventLog.vue'
import router from '@/router'
import { GROUPED_KEY } from '@/utils/eventGroups'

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

const CHANNELS = {
  names: ['kernel', 'sshd.service'],
  families: [
    {
      key: 'session-*.scope',
      label: 'session-*.scope',
      count: 3,
      name_count: 2,
      members: ['session-3.scope', 'session-7.scope'],
    },
  ],
}

function eventRow(id: number) {
  return {
    id,
    source_computer: 'test-host',
    channel: 'session-3.scope',
    event_id: 0,
    provider_name: 'journald',
    timestamp: '2026-12-11T10:00:00Z',
    level: 'info',
    severity: 'info',
    message: `line ${id}`,
    created_at: '2026-12-11T10:00:01Z',
  }
}

const WINDOW = { from: '2026-12-10T10:00:00.000000Z', to: null, clamped: false, default_hours: 24, max_hours: 168 }

function groupsResponse() {
  return {
    groups: [
      {
        group_key: 'k1',
        benign_rule_id: null,
        grouped: true,
        count: 2,
        first_seen: '2026-12-11T09:00:00.000000Z',
        last_seen: '2026-12-11T10:00:00.000000Z',
        newest_id: 2,
        flagged: 0,
        flagged_ids: [],
        event: eventRow(2),
      },
    ],
    page: 1,
    page_size: 25,
    has_more: false,
    max_id: 2,
    window: WINDOW,
    search: null,
  }
}

async function open(path: string) {
  await router.push(path)
  await router.isReady()
  const wrapper = mount(EventLog, { global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}

function lastListFilters() {
  return api.getEvents.mock.calls[api.getEvents.mock.calls.length - 1][0]
}

const FAMILY_LINK = '/events?computer=test-host&channel_family=session-*.scope&grouped=0'

describe('Event Log channel families', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal('localStorage', memoryStorage())
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('unexpected request in test'))))
    api.getConfig.mockResolvedValue({ version: 'test', timezone: 'UTC' })
    api.getEventChannels.mockResolvedValue(CHANNELS)
    api.getComputers.mockResolvedValue({ items: [], total: 0 })
    api.getEvents.mockResolvedValue({ items: [eventRow(1)], total: 1, limit: 25, offset: 0, has_more: false, search: null })
    api.getEventGroups.mockResolvedValue(groupsResponse())
  })

  it('sends channel_family from a deep link and shows the family', async () => {
    const wrapper = await open(FAMILY_LINK)
    expect(lastListFilters()).toMatchObject({ source_computer: 'test-host', channel_family: 'session-*.scope' })
    expect(lastListFilters().channel).toBeUndefined()
    const select = wrapper.find('#f-channel').element as HTMLSelectElement
    expect(select.value).toBe('f:session-*.scope')
    expect(select.selectedOptions[0].textContent?.trim()).toBe('session-*.scope (all 2 channels)')
    // Its members stay selectable one by one.
    const values = Array.from(select.options).map((option) => option.value)
    expect(values).toEqual(expect.arrayContaining(['c:session-3.scope', 'c:session-7.scope', 'c:kernel']))
    wrapper.unmount()
  })

  it('opens the plain list when the link asks, and keeps the remembered grouped view', async () => {
    localStorage.setItem(GROUPED_KEY, '1')
    const wrapper = await open(FAMILY_LINK)
    expect(api.getEventGroups).not.toHaveBeenCalled()
    expect(api.getEvents).toHaveBeenCalled()
    expect((wrapper.find('#f-grouped').element as HTMLInputElement).checked).toBe(false)
    expect(localStorage.getItem(GROUPED_KEY)).toBe('1')
    // The user's own toggle is remembered.
    await wrapper.find('#f-grouped').setValue(true)
    await flushPromises()
    expect(localStorage.getItem(GROUPED_KEY)).toBe('1')
    await wrapper.find('#f-grouped').setValue(false)
    await flushPromises()
    expect(localStorage.getItem(GROUPED_KEY)).not.toBe('1')
    wrapper.unmount()
  })

  it('replaces the family with a chosen channel, and Reset clears it', async () => {
    const wrapper = await open(FAMILY_LINK)
    await wrapper.find('#f-channel').setValue('c:session-3.scope')
    await flushPromises()
    expect(lastListFilters()).toMatchObject({ channel: 'session-3.scope' })
    expect(lastListFilters().channel_family).toBeUndefined()
    const reset = wrapper.findAll('button').find((button) => button.text() === 'Reset')
    await reset?.trigger('click')
    await flushPromises()
    expect(lastListFilters().channel).toBeUndefined()
    expect(lastListFilters().channel_family).toBeUndefined()
    expect((wrapper.find('#f-channel').element as HTMLSelectElement).value).toBe('')
    wrapper.unmount()
  })

  it('keeps a later deep link to an unlisted family selectable', async () => {
    const wrapper = await open(FAMILY_LINK)
    await router.push('/events?computer=test-host&channel_family=container-*.scope&grouped=0')
    await flushPromises()
    const select = wrapper.find('#f-channel').element as HTMLSelectElement
    expect(select.value).toBe('f:container-*.scope')
    expect(select.selectedOptions[0].textContent?.trim()).toBe('container-*.scope')
    expect(lastListFilters()).toMatchObject({ channel_family: 'container-*.scope' })
    wrapper.unmount()
  })

  it('sends the family to the grouped view and its member lists', async () => {
    const wrapper = await open('/events?computer=test-host&channel_family=session-*.scope&grouped=1')
    expect(api.getEventGroups).toHaveBeenCalledWith(
      expect.objectContaining({ source_computer: 'test-host', channel_family: 'session-*.scope' }),
    )
    await wrapper.find('.group-row .event-card-head').trigger('click')
    await flushPromises()
    expect(lastListFilters()).toMatchObject({ channel_family: 'session-*.scope', group_key: 'k1' })
    wrapper.unmount()
  })
})

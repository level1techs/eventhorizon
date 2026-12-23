// @vitest-environment jsdom
//
// An Event Log deep link can name a computer this collector has never heard
// from. The Computer select used to go blank (selectedIndex -1) and the empty
// state suggested widening the time range. The linked name must stay in the
// select, marked unknown, and the empty state must say the computer never
// reported, with a Clear filter action that empties the select and the chip.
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

const COMPUTERS = { items: [{ id: 1, hostname: 'DESKTOP-M73KUNS' }], total: 1 }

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

function computerSelect(wrapper: Awaited<ReturnType<typeof open>>) {
  return wrapper.find('#f-comp').element as HTMLSelectElement
}

function clearButton(wrapper: Awaited<ReturnType<typeof open>>) {
  return wrapper.findAll('button').find((button) => button.text() === 'Clear filter')
}

describe('Event Log unknown computer deep link', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal('localStorage', memoryStorage())
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('unexpected request in test'))))
    api.getConfig.mockResolvedValue({ version: 'test', timezone: 'UTC' })
    api.getEventChannels.mockResolvedValue({ names: [], families: [] })
    api.getComputers.mockResolvedValue(COMPUTERS)
    api.getEvents.mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
      has_more: false,
      search: null,
    })
    api.getEventGroups.mockResolvedValue({
      groups: [],
      page: 1,
      page_size: 25,
      has_more: false,
      max_id: null,
      window: { from: '2026-12-10T10:00:00.000000Z', to: null, clamped: false, default_hours: 24, max_hours: 168 },
      search: null,
    })
  })

  it('shows an unknown deep-linked computer and says it never reported', async () => {
    const wrapper = await open('/events?computer=NOT-A-REAL-HOST')
    expect(lastListFilters()).toMatchObject({ source_computer: 'NOT-A-REAL-HOST' })
    const select = computerSelect(wrapper)
    expect(select.value).toBe('NOT-A-REAL-HOST')
    expect(select.selectedOptions[0].textContent?.trim()).toBe('NOT-A-REAL-HOST (unknown)')
    expect(wrapper.text()).toContain('No computer named NOT-A-REAL-HOST has reported to this collector.')
    expect(wrapper.text()).not.toContain('Try widening the time range')
    expect(clearButton(wrapper)).toBeTruthy()
    wrapper.unmount()
  })

  it('clears the chip and the select with Clear filter', async () => {
    const wrapper = await open('/events?computer=NOT-A-REAL-HOST')
    await clearButton(wrapper)?.trigger('click')
    await flushPromises()
    expect(computerSelect(wrapper).value).toBe('')
    expect(wrapper.find('.filter-chip').exists()).toBe(false)
    expect(lastListFilters().source_computer).toBeUndefined()
    wrapper.unmount()
  })

  it('keeps the ordinary empty message for a computer the collector knows', async () => {
    const wrapper = await open('/events?computer=DESKTOP-M73KUNS')
    const select = computerSelect(wrapper)
    expect(select.value).toBe('DESKTOP-M73KUNS')
    expect(select.selectedOptions[0].textContent?.trim()).toBe('DESKTOP-M73KUNS')
    expect(wrapper.text()).toContain('Try widening the time range or clearing filters.')
    expect(clearButton(wrapper)).toBeUndefined()
    wrapper.unmount()
  })

  it('matches a listed host in any case and shows its stored spelling', async () => {
    // The host filter is case-insensitive, so a hand-written link is about the
    // listed host, not an unknown one.
    const wrapper = await open('/events?computer=desktop-m73kuns')
    const select = computerSelect(wrapper)
    expect(select.value).toBe('desktop-m73kuns')
    expect(select.selectedOptions[0].textContent?.trim()).toBe('DESKTOP-M73KUNS')
    expect(wrapper.text()).not.toContain('(unknown)')
    wrapper.unmount()
  })
})

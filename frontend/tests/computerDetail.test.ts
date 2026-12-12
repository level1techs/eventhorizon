// @vitest-environment jsdom
//
// A computer's "Events by channel": every bar that links opens the Event Log
// on exactly what it counts (one channel, or a family of channels whose names
// differ only in numbers), always as the plain list. "Other" is no link and
// no choice. The Events panel previews a chosen channel through the event
// list, and the latest choice wins.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getComputer: vi.fn(),
  getComputerEvents: vi.fn(),
  getEvents: vi.fn(),
  deleteComputer: vi.fn(),
}))

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, ...api }
})

import ComputerDetail from '@/views/ComputerDetail.vue'
import router from '@/router'

function eventRow(id: number, channel: string) {
  return {
    id,
    source_computer: 'test-host',
    channel,
    event_id: 0,
    provider_name: 'journald',
    timestamp: '2026-12-11T10:00:00Z',
    level: 'info',
    severity: 'info',
    message: `${channel} line ${id}`,
    created_at: '2026-12-11T10:00:01Z',
  }
}

const BARS = [
  { label: 'session-*.scope', count: 42, name_count: 14, channel_family: 'session-*.scope' },
  { label: 'kernel', count: 30, name_count: 1, channel: 'kernel' },
  { label: 'Other (4 channels)', count: 41, name_count: 4 },
]

function target(href: string | undefined) {
  const url = new URL(href ?? '', 'http://collector.test')
  return { path: url.pathname, query: Object.fromEntries(url.searchParams) }
}

async function mountPage() {
  await router.push('/computers/7')
  await router.isReady()
  const wrapper = mount(ComputerDetail, { props: { id: '7' }, global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}

describe('computer page channel drill-down', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.getComputer.mockResolvedValue({
      id: 7,
      hostname: 'test-host',
      os: 'linux',
      event_count: 113,
      events_24h: 10,
      enrollment_status: 'active',
    })
    api.getComputerEvents.mockResolvedValue({
      computer: 'test-host',
      items: [eventRow(3, 'session-3.scope')],
      total: 113,
      channel_bars: BARS,
      over_time: [],
    })
    api.getEvents.mockResolvedValue({ items: [eventRow(9, 'kernel')], total: 30 })
  })

  it('links a family bar with channel_family and a channel bar with channel, as the plain list', async () => {
    const wrapper = await mountPage()
    const links = wrapper.findAll('a.channel-row')
    expect(links).toHaveLength(2)
    expect(target(links[0].attributes('href'))).toEqual({
      path: '/events',
      query: { computer: 'test-host', channel_family: 'session-*.scope', grouped: '0' },
    })
    expect(target(links[1].attributes('href'))).toEqual({
      path: '/events',
      query: { computer: 'test-host', channel: 'kernel', grouped: '0' },
    })
    expect(links[0].text()).toContain('14 channels')
    const all = wrapper.findAll('a').find((a) => a.text().includes('View all events for this machine'))
    expect(target(all?.attributes('href')).query).toEqual({ computer: 'test-host', grouped: '0' })
    wrapper.unmount()
  })

  it('shows Other as a plain row with a hint, never as a link or a choice', async () => {
    const wrapper = await mountPage()
    const other = wrapper.findAll('.channel-row').find((row) => row.text().includes('Other (4 channels)'))
    expect(other?.element.tagName).toBe('DIV')
    expect(other?.attributes('href')).toBeUndefined()
    expect(wrapper.text()).toContain('Other adds up 4 smaller channels')
    expect(wrapper.findAll('select option').map((option) => option.text())).toEqual([
      'All channels',
      'session-*.scope',
      'kernel',
    ])
    wrapper.unmount()
  })

  it('previews a chosen channel through the event list and opens the same filter', async () => {
    const wrapper = await mountPage()
    await wrapper.find('select').setValue('c:kernel')
    await flushPromises()
    expect(api.getEvents).toHaveBeenCalledWith({ source_computer: 'test-host', channel: 'kernel', limit: 50 })
    expect(wrapper.find('tbody').text()).toContain('kernel line 9')
    const open = wrapper.findAll('a').find((a) => a.text().includes('Open filtered log'))
    expect(target(open?.attributes('href')).query).toEqual({ computer: 'test-host', channel: 'kernel', grouped: '0' })

    await wrapper.find('select').setValue('f:session-*.scope')
    await flushPromises()
    expect(api.getEvents).toHaveBeenLastCalledWith({
      source_computer: 'test-host',
      channel_family: 'session-*.scope',
      limit: 50,
    })
    wrapper.unmount()
  })

  it('keeps the latest choice when an earlier answer arrives last', async () => {
    let answerKernel: (value: unknown) => void = () => {}
    api.getEvents
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            answerKernel = resolve
          }),
      )
      .mockResolvedValueOnce({ items: [eventRow(11, 'session-3.scope')], total: 1 })
    const wrapper = await mountPage()
    await wrapper.find('select').setValue('c:kernel')
    await wrapper.find('select').setValue('f:session-*.scope')
    await flushPromises()
    answerKernel({ items: [eventRow(9, 'kernel')], total: 30 })
    await flushPromises()
    const rows = wrapper.find('tbody').text()
    expect(rows).toContain('session-3.scope line 11')
    expect(rows).not.toContain('kernel line 9')
    wrapper.unmount()
  })
})

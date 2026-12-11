// @vitest-environment jsdom
//
// The routed page must follow the record in the URL: going from /events/1 to
// /events/2 loads event 2 instead of leaving event 1 on screen, while a
// query-only change on the same page keeps the page instance.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getConfig: vi.fn(),
  getPublicHealth: vi.fn(),
  getEvent: vi.fn(),
  getEventContext: vi.fn(),
  getComputers: vi.fn(),
}))

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, ...api }
})

import App from '@/App.vue'
import router from '@/router'

/** Stands in for the browser EventSource, which jsdom does not provide. */
class FakeEventSource {
  url: string
  onopen: (() => void) | null = null
  onmessage: ((event: { data: string }) => void) | null = null
  onerror: (() => void) | null = null
  closed = false

  constructor(url: string) {
    this.url = url
  }

  close() {
    this.closed = true
  }
}

function eventRow(id: number) {
  return {
    id,
    source_computer: 'HOST-A',
    channel: 'Security',
    event_id: 4624,
    provider_name: 'Microsoft-Windows-Security-Auditing',
    timestamp: '2026-12-10T10:00:00Z',
    level: 'information',
    severity: 'info',
    message: `event number ${id}`,
    created_at: '2026-12-10T10:00:01Z',
  }
}

describe('routed page key', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeEventSource)
    // Anything not mocked above must not reach the network.
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new Error('unexpected request in test'))),
    )
    api.getConfig.mockResolvedValue({ version: 'test', timezone: 'UTC', api_docs_enabled: false })
    api.getPublicHealth.mockResolvedValue({ status: 'ok' })
    api.getEvent.mockImplementation(async (id: string) => eventRow(Number(id)))
    api.getEventContext.mockResolvedValue({
      event_id: '',
      source_computer: 'HOST-A',
      window: { from: '', to: '', minutes: 30 },
      related_events: [],
      same_computer: [],
      same_process: [],
      same_correlation: [],
      same_provider: [],
      timeline: [],
    })
    api.getComputers.mockResolvedValue({ items: [], total: 0 })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('loads the new record when only the route id changes', async () => {
    await router.push('/events/1')
    await router.isReady()
    const wrapper = mount(App, { global: { plugins: [router] } })
    await flushPromises()
    expect(api.getEvent).toHaveBeenLastCalledWith('1')
    expect(wrapper.text()).toContain('event number 1')

    await router.push('/events/2')
    await flushPromises()
    expect(api.getEvent).toHaveBeenLastCalledWith('2')
    expect(wrapper.text()).toContain('event number 2')
    expect(wrapper.text()).not.toContain('event number 1')

    wrapper.unmount()
  })

  it('keeps the page instance when only the query changes', async () => {
    await router.push('/computers')
    await router.isReady()
    const wrapper = mount(App, { global: { plugins: [router] } })
    await flushPromises()
    expect(api.getComputers).toHaveBeenCalledTimes(1)

    await router.replace({ path: '/computers', query: { removed: 'HOST-A' } })
    await flushPromises()
    expect(api.getComputers).toHaveBeenCalledTimes(1)

    wrapper.unmount()
  })
})

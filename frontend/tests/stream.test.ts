import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  createStreamOwner,
  signalCount,
  type StreamHandlers,
  type StreamState,
} from '@/utils/stream'

interface FakeConnection {
  url: string
  handlers: StreamHandlers
  closed: boolean
}

/** A stream owner wired to a fake EventSource factory and a fake page visibility. */
function setup(options: { authorized?: () => Promise<boolean>; hidden?: boolean } = {}) {
  const connections: FakeConnection[] = []
  const states: StreamState[] = []
  const data: number[] = []
  const listeners = new Set<() => void>()
  let hidden = options.hidden ?? false
  let reopens = 0

  const owner = createStreamOwner({
    url: () => '/api/v1/events/stream',
    connect: (url, handlers) => {
      const connection: FakeConnection = { url, handlers, closed: false }
      connections.push(connection)
      return {
        close: () => {
          connection.closed = true
        },
      }
    },
    visibility: {
      hidden: () => hidden,
      subscribe: (listener) => {
        listeners.add(listener)
        return () => {
          listeners.delete(listener)
        }
      },
    },
    authorized: options.authorized ?? (async () => true),
    onStateChange: (state) => states.push(state),
    onData: (count) => data.push(count),
    onReopen: () => {
      reopens += 1
    },
    random: () => 0.5,
  })

  return {
    owner,
    connections,
    states,
    data,
    reopens: () => reopens,
    latest: () => connections[connections.length - 1],
    listenerCount: () => listeners.size,
    setHidden(value: boolean) {
      hidden = value
      for (const listener of [...listeners]) listener()
    },
  }
}

function eventMessage(data: unknown): string {
  return JSON.stringify({ type: 'event', data })
}

describe('stream owner', () => {
  beforeEach(() => {
    vi.useFakeTimers({
      toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'],
    })
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('opens one connection and does not report the first open as a reopen', () => {
    const t = setup()
    expect(t.owner.state()).toBe('idle')
    t.owner.start()
    t.owner.start()
    expect(t.connections).toHaveLength(1)
    expect(t.owner.state()).toBe('connecting')
    t.latest().handlers.open()
    expect(t.owner.state()).toBe('open')
    expect(t.reopens()).toBe(0)
  })

  it('reads only the count of event messages, as count ?? 1', () => {
    const t = setup()
    t.owner.start()
    t.latest().handlers.open()
    t.latest().handlers.message(eventMessage({ count: 3, ids: [1, 2, 3] }))
    t.latest().handlers.message(eventMessage({ id: 7, source_computer: 'HOST-A' }))
    t.latest().handlers.message(eventMessage({ count: 0, ids: [] }))
    t.latest().handlers.message(JSON.stringify({ type: 'ping', data: { ts: 1 } }))
    t.latest().handlers.message('not json')
    expect(t.data).toEqual([3, 1])
  })

  it('closes after the hidden grace period and reopens at once when visible', () => {
    const t = setup()
    t.owner.start()
    t.latest().handlers.open()
    t.setHidden(true)
    vi.advanceTimersByTime(44_000)
    expect(t.latest().closed).toBe(false)
    vi.advanceTimersByTime(1_000)
    expect(t.latest().closed).toBe(true)
    expect(t.owner.state()).toBe('paused')

    t.setHidden(false)
    expect(t.connections).toHaveLength(2)
    t.latest().handlers.open()
    expect(t.reopens()).toBe(1)
    expect(t.owner.state()).toBe('open')
  })

  it('keeps the connection through a short hide', () => {
    const t = setup()
    t.owner.start()
    t.latest().handlers.open()
    t.setHidden(true)
    vi.advanceTimersByTime(10_000)
    t.setHidden(false)
    vi.advanceTimersByTime(120_000)
    expect(t.connections).toHaveLength(1)
    expect(t.latest().closed).toBe(false)
  })

  it('closes after the grace period when started in a hidden tab', () => {
    const t = setup({ hidden: true })
    t.owner.start()
    expect(t.connections).toHaveLength(1)
    vi.advanceTimersByTime(45_000)
    expect(t.owner.state()).toBe('paused')
  })

  it('retries an error with backoff and reports the reopen', async () => {
    const t = setup()
    t.owner.start()
    t.latest().handlers.open()
    t.latest().handlers.error()
    expect(t.latest().closed).toBe(true)
    await vi.advanceTimersByTimeAsync(0)
    expect(t.owner.state()).toBe('reconnecting')
    // First retry after 1000 ms x 1.8, with the jitter fixed at 1.0.
    await vi.advanceTimersByTimeAsync(1_700)
    expect(t.connections).toHaveLength(1)
    await vi.advanceTimersByTimeAsync(200)
    expect(t.connections).toHaveLength(2)
    t.latest().handlers.open()
    expect(t.owner.state()).toBe('open')
    expect(t.reopens()).toBe(1)
  })

  it('stays closed after a 401, whatever the visibility does', async () => {
    const t = setup({ authorized: async () => false })
    t.owner.start()
    t.latest().handlers.open()
    t.latest().handlers.error()
    await vi.advanceTimersByTimeAsync(0)
    expect(t.owner.state()).toBe('unauthorized')

    t.setHidden(true)
    await vi.advanceTimersByTimeAsync(60_000)
    t.setHidden(false)
    await vi.advanceTimersByTimeAsync(120_000)
    expect(t.connections).toHaveLength(1)
    expect(t.owner.state()).toBe('unauthorized')
    expect(t.listenerCount()).toBe(0)
  })

  it('keeps retrying when the probe itself fails', async () => {
    const t = setup({ authorized: async () => Promise.reject(new Error('network down')) })
    t.owner.start()
    t.latest().handlers.error()
    await vi.advanceTimersByTimeAsync(0)
    expect(t.owner.state()).toBe('reconnecting')
    await vi.advanceTimersByTimeAsync(2_000)
    expect(t.connections).toHaveLength(2)
  })

  it('ignores late callbacks from a dropped connection', () => {
    const t = setup()
    t.owner.start()
    const first = t.latest()
    first.handlers.open()
    t.setHidden(true)
    vi.advanceTimersByTime(45_000)
    first.handlers.message(eventMessage({ count: 5 }))
    first.handlers.error()
    expect(t.data).toEqual([])
    expect(t.owner.state()).toBe('paused')
    expect(t.connections).toHaveLength(1)
  })

  it('stop closes the connection and releases the visibility listener', () => {
    const t = setup()
    t.owner.start()
    expect(t.listenerCount()).toBe(1)
    t.owner.stop()
    expect(t.latest().closed).toBe(true)
    expect(t.listenerCount()).toBe(0)
    expect(t.owner.state()).toBe('stopped')
  })
})

describe('signalCount', () => {
  it('reads count ?? 1', () => {
    expect(signalCount({ count: 4 })).toBe(4)
    expect(signalCount({ count: 2.7 })).toBe(2)
    expect(signalCount({ count: 0 })).toBe(0)
    expect(signalCount({ count: -2 })).toBe(0)
    expect(signalCount({})).toBe(1)
    expect(signalCount({ count: '3' })).toBe(1)
    expect(signalCount(null)).toBe(1)
  })
})

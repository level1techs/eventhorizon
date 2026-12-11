import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createRefresher } from '@/utils/refresh'

describe('createRefresher', () => {
  beforeEach(() => {
    vi.useFakeTimers({
      toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'],
    })
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('runs the first request at once', () => {
    const run = vi.fn(async () => {})
    const refresher = createRefresher(run, 5000)
    refresher.request()
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('folds requests within the interval into one trailing run', async () => {
    const run = vi.fn(async () => {})
    const refresher = createRefresher(run, 5000)
    refresher.request()
    await vi.advanceTimersByTimeAsync(1000)
    refresher.request()
    refresher.request()
    refresher.request()
    expect(run).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(3900)
    expect(run).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(200)
    expect(run).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(30000)
    expect(run).toHaveBeenCalledTimes(2)
  })

  it('keeps refreshing under a steady stream of requests', async () => {
    const run = vi.fn(async () => {})
    const refresher = createRefresher(run, 5000)
    // One request every second for 20 seconds: a debounce would never fire.
    for (let second = 0; second < 20; second += 1) {
      refresher.request()
      await vi.advanceTimersByTimeAsync(1000)
    }
    expect(run.mock.calls.length).toBeGreaterThanOrEqual(4)
    expect(run.mock.calls.length).toBeLessThanOrEqual(5)
  })

  it('never overlaps runs, and runs once more after a run that was asked for again', async () => {
    let finish: () => void = () => {}
    const run = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          finish = resolve
        }),
    )
    const refresher = createRefresher(run, 5000)
    refresher.request()
    refresher.request()
    await vi.advanceTimersByTimeAsync(10000)
    expect(run).toHaveBeenCalledTimes(1)
    finish()
    await vi.advanceTimersByTimeAsync(0)
    expect(run).toHaveBeenCalledTimes(2)
  })

  it('keeps the interval for the run after a quick one', async () => {
    let finish: () => void = () => {}
    const run = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          finish = resolve
        }),
    )
    const refresher = createRefresher(run, 5000)
    refresher.request()
    refresher.request()
    await vi.advanceTimersByTimeAsync(1000)
    finish()
    await vi.advanceTimersByTimeAsync(0)
    expect(run).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(4100)
    expect(run).toHaveBeenCalledTimes(2)
  })

  it('drops pending runs after cancel and ignores later requests', async () => {
    const run = vi.fn(async () => {})
    const refresher = createRefresher(run, 5000)
    refresher.request()
    refresher.request()
    refresher.cancel()
    await vi.advanceTimersByTimeAsync(10000)
    refresher.request()
    await vi.advanceTimersByTimeAsync(10000)
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('carries on after a failing run', async () => {
    const run = vi.fn(async () => {
      throw new Error('boom')
    })
    const refresher = createRefresher(run, 5000)
    refresher.request()
    await vi.advanceTimersByTimeAsync(5000)
    refresher.request()
    await vi.advanceTimersByTimeAsync(0)
    expect(run).toHaveBeenCalledTimes(2)
  })
})

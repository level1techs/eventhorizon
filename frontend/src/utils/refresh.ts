/**
 * Coalescing refresh scheduler for automatic reloads (stream signals, timers,
 * the tab becoming visible).
 *
 * - A request while idle runs at once (leading edge), unless the previous run
 *   started less than `minIntervalMs` ago.
 * - Requests that arrive meanwhile are folded into one trailing run, so a
 *   steady stream of signals still refreshes every `minIntervalMs` instead
 *   of never (which a restarting debounce would do).
 * - Runs never overlap: a request during a run schedules one more run after
 *   it, still at least `minIntervalMs` after the previous start.
 *
 * User-triggered loads should not go through this: they run at once, and a
 * shared sequence token decides which response is shown.
 */
export interface Refresher {
  /** Ask for a refresh; it runs now or as soon as the interval allows. */
  request(): void
  /** Drop pending runs and refuse new ones (call on unmount). */
  cancel(): void
}

export function createRefresher(
  run: () => Promise<void> | void,
  minIntervalMs = 5000,
): Refresher {
  let running = false
  let pending = false
  let cancelled = false
  let lastStart = Number.NEGATIVE_INFINITY
  let timer: ReturnType<typeof setTimeout> | null = null

  function schedule(): void {
    if (cancelled || running || timer !== null) return
    const wait = lastStart + minIntervalMs - Date.now()
    if (wait <= 0) {
      void execute()
      return
    }
    timer = setTimeout(() => {
      timer = null
      void execute()
    }, wait)
  }

  async function execute(): Promise<void> {
    if (cancelled) return
    pending = false
    running = true
    lastStart = Date.now()
    try {
      await run()
    } catch {
      // The run reports its own failures; the schedule carries on.
    } finally {
      running = false
      if (pending) schedule()
    }
  }

  return {
    request() {
      if (cancelled) return
      if (running) {
        pending = true
        return
      }
      schedule()
    },
    cancel() {
      cancelled = true
      pending = false
      if (timer !== null) {
        clearTimeout(timer)
        timer = null
      }
    },
  }
}

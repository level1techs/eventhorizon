/**
 * Run `tick` every `intervalMs` while the page is visible.
 *
 * Hidden tabs stop polling. When the tab becomes visible again, `tick` runs
 * once at once and the interval restarts. The first load is the caller's
 * own (on mount); this only schedules the repeats. Route `tick` through the
 * view's coalescing refresh so it merges with stream signals.
 */
import { onBeforeUnmount, onMounted } from 'vue'

export function usePollWhileVisible(tick: () => void, intervalMs: number): void {
  let timer: ReturnType<typeof setInterval> | null = null

  function startTimer(): void {
    if (timer === null) timer = setInterval(tick, intervalMs)
  }

  function stopTimer(): void {
    if (timer !== null) {
      clearInterval(timer)
      timer = null
    }
  }

  function onVisibilityChange(): void {
    if (document.hidden) {
      stopTimer()
      return
    }
    tick()
    startTimer()
  }

  onMounted(() => {
    document.addEventListener('visibilitychange', onVisibilityChange)
    if (!document.hidden) startTimer()
  })

  onBeforeUnmount(() => {
    document.removeEventListener('visibilitychange', onVisibilityChange)
    stopTimer()
  })
}

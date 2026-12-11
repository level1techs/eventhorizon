/**
 * Collector base-URL resolution.
 *
 * The UI may be served by the collector itself (the normal case), by a reverse
 * proxy in front of it, or from a separate static host pointed at a remote
 * collector. `eh_collector_url` is an explicit, user-set override; everything
 * else derives from the current page origin at runtime. Nothing is compiled in.
 */

export const COLLECTOR_URL_KEY = 'eh_collector_url'

/** Explicit override, or null when the page origin should be used. */
export function collectorOverride(): string | null {
  try {
    const value = localStorage.getItem(COLLECTOR_URL_KEY)
    const trimmed = value?.trim().replace(/\/+$/, '')
    return trimmed || null
  } catch {
    return null
  }
}

/** Base URL of the collector, without a trailing slash. */
export function collectorBaseUrl(): string {
  return collectorOverride() ?? `${window.location.protocol}//${window.location.host}`
}

/** Persist (or clear, with an empty string) the override. Returns the effective value. */
export function setCollectorOverride(value: string): string {
  const trimmed = value.trim().replace(/\/+$/, '')
  try {
    if (trimmed) {
      localStorage.setItem(COLLECTOR_URL_KEY, trimmed)
    } else {
      localStorage.removeItem(COLLECTOR_URL_KEY)
    }
  } catch {
    /* storage unavailable: fall back to the page origin */
  }
  return collectorBaseUrl()
}

/** True when an explicit override is stored. */
export function hasCollectorOverride(): boolean {
  return collectorOverride() !== null
}

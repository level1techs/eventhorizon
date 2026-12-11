/**
 * Timezone support for Event Horizon.
 *
 * The collector can be configured (env WELC_TIMEZONE or via the Config page,
 * persisted in app_settings) with a display timezone. This composable loads
 * it once and exposes:
 *   - timezone: Ref<string>          — e.g. "America/New_York"
 *   - fmtTime(ts)                    — render an ISO-8601 UTC timestamp in that tz
 *   - fmtTimeOnly(ts)                — short HH:mm form
 *   - loadTimezone()                 — (re)fetch from /api/v1/config
 *
 * All views render their timestamps through these helpers so the whole
 * dashboard honors the configured timezone regardless of the viewer's browser.
 */
import { ref } from 'vue'
import { getConfig } from '@/api'

const timezone = ref<string>('UTC')
let loaded = false

async function loadTimezone(): Promise<string> {
  try {
    const c = await getConfig()
    const tz = c.timezone || 'UTC'
    timezone.value = tz
    loaded = true
    return tz
  } catch {
    timezone.value = 'UTC'
    loaded = true
    return 'UTC'
  }
}

function tz(): string {
  return timezone.value
}

function fmtTime(ts?: string | null): string {
  if (!ts) return '—'
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz(),
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(d)
  } catch {
    return d.toLocaleString()
  }
}

function fmtTimeOnly(ts?: string | null): string {
  if (!ts) return '—'
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz(),
      hour: '2-digit',
      minute: '2-digit',
    }).format(d)
  } catch {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  }
}

/** Compact table form: "12/10 16:15" (no year, no seconds). */
function fmtShortDateTime(ts?: string | null): string {
  if (!ts) return '—'
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz(),
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(d).replace(',', '')
  } catch {
    return d.toLocaleString()
  }
}

/** Compact table form: "Mar 10, 2027". */
function fmtShortDate(ts?: string | null): string {
  if (!ts) return '—'
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz(),
      month: 'short',
      day: 'numeric',
      year: 'numeric',
    }).format(d)
  } catch {
    return d.toLocaleDateString()
  }
}

export {
  timezone,
  loaded,
  loadTimezone,
  tz,
  fmtTime,
  fmtTimeOnly,
  fmtShortDateTime,
  fmtShortDate,
}

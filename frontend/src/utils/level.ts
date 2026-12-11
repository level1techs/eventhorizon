/**
 * How an event's level is shown.
 *
 * The collector stores `level` as the sender wrote it, lower-cased: the
 * canonical words from the bridge and the Linux shipper, localized display
 * names from the PowerShell forwarder ("information", "fehler"), syslog-style
 * words, or Windows level numbers as text ("2"). Next to it the API returns a
 * normalized `severity`, which falls back to "info" for anything it does not
 * recognise.
 *
 * Rules:
 * - A level recognised by the collector's own rules (the substrings "crit",
 *   "error" or "fail", "warn", "verb", "info", or a Windows level number
 *   1-5) is shown as its canonical word and coloured by it.
 * - Any other level is shown exactly as stored, with neutral colouring: it is
 *   never relabelled "Information". Only a more severe `severity` from the
 *   collector colours it, since "info" is merely the collector's fallback.
 * - Without a level, the collector's `severity` is used as it is.
 */

export type EventSeverityName = 'critical' | 'error' | 'warning' | 'info' | 'verbose'

export interface LevelDisplay {
  /** Severity used for colouring; null means neutral. */
  severity: EventSeverityName | null
  /** Text to show: the canonical word, or the level exactly as stored. */
  label: string
}

const SEVERITIES: readonly string[] = ['critical', 'error', 'warning', 'info', 'verbose']

const LABELS: Record<EventSeverityName, string> = {
  critical: 'Critical',
  error: 'Error',
  warning: 'Warning',
  info: 'Information',
  verbose: 'Verbose',
}

/** A canonical severity word, or null for anything else. */
export function canonicalSeverity(value: unknown): EventSeverityName | null {
  if (typeof value !== 'string') return null
  const text = value.trim().toLowerCase()
  return SEVERITIES.includes(text) ? (text as EventSeverityName) : null
}

/** The severity a level text stands for, or null when it is not recognised. */
export function severityFromLevel(level: unknown): EventSeverityName | null {
  if (level === null || level === undefined) return null
  const text = String(level).trim().toLowerCase()
  switch (text) {
    case '':
      return null
    case '1':
      return 'critical'
    case '2':
      return 'error'
    case '3':
      return 'warning'
    case '4':
      return 'info'
    case '5':
      return 'verbose'
  }
  if (text.includes('crit')) return 'critical'
  if (text.includes('error') || text.includes('fail')) return 'error'
  if (text.includes('warn')) return 'warning'
  if (text.includes('verb')) return 'verbose'
  if (text.includes('info')) return 'info'
  return null
}

/** Label and colouring for an event row (list, detail, context or evidence). */
export function eventLevel(row: { level?: unknown; severity?: unknown }): LevelDisplay {
  const raw = row.level === null || row.level === undefined ? '' : String(row.level).trim()
  const recognised = severityFromLevel(raw)
  if (recognised) return { severity: recognised, label: LABELS[recognised] }

  const reported = canonicalSeverity(row.severity)
  if (raw) {
    return { severity: reported && reported !== 'info' ? reported : null, label: raw }
  }
  if (reported) return { severity: reported, label: LABELS[reported] }
  return { severity: null, label: 'Unknown' }
}

/** The StatusPill status for a severity: err, warn, info, or neutral. */
export function severityPillStatus(severity: EventSeverityName | null): string {
  switch (severity) {
    case 'critical':
    case 'error':
      return 'err'
    case 'warning':
      return 'warn'
    case 'info':
    case 'verbose':
      return 'info'
    default:
      return 'neutral'
  }
}

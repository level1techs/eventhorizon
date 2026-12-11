/**
 * A finding's history as a plain list: time, change, from and to status,
 * note and actor.
 *
 * Every row records the status before (`from_status`) and after
 * (`to_status`, null once deleted). When a row's `from_status` differs from
 * the previous row's `to_status`, the status changed without a row: by an
 * older release after a rollback, or directly in the database. That line is
 * marked `gapBefore`.
 */
import type { FindingHistoryEntry } from '@/types'

export interface HistoryLine {
  id: number
  at: string
  label: string
  from: string | null
  to: string | null
  note: string | null
  actor: string
  gapBefore: boolean
}

const ACTION_LABELS: Record<string, string> = {
  status: 'Status changed',
  note: 'Note changed',
  deleted: 'Deleted',
  purged: 'Purged',
  deleted_with_computer: 'Deleted with its computer',
  evidence_released: 'Anchor event removed by retention',
  benign_tagged: 'Tagged by a benign rule',
  analysis_replaced: 'Analysis replaced',
}

export function historyLabel(action: string): string {
  return ACTION_LABELS[action] ?? action
}

export function historyLines(entries: FindingHistoryEntry[]): HistoryLine[] {
  return entries.map((entry, index) => {
    const previous = index > 0 ? entries[index - 1] : undefined
    return {
      id: entry.id,
      at: entry.at,
      label: historyLabel(entry.action),
      from: entry.from_status,
      to: entry.to_status,
      note: entry.note,
      actor: entry.actor_address ? `${entry.actor} · ${entry.actor_address}` : entry.actor,
      gapBefore:
        previous !== undefined &&
        previous.to_status !== null &&
        entry.from_status !== previous.to_status,
    }
  })
}

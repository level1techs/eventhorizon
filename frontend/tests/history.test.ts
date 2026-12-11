import { describe, expect, it } from 'vitest'
import { historyLabel, historyLines } from '@/utils/history'
import type { FindingHistoryEntry } from '@/types'

let nextId = 1

function entry(over: Partial<FindingHistoryEntry>): FindingHistoryEntry {
  const id = nextId++
  return {
    id,
    finding_id: 7,
    at: '2026-12-11T09:00:00.000000Z',
    actor: 'bearer',
    actor_address: '192.0.2.7',
    action: 'status',
    from_status: 'open',
    to_status: 'acknowledged',
    note: null,
    detail: null,
    detail_json: null,
    hash_v: 1,
    prev_hash: '0'.repeat(96),
    row_hash: '1'.repeat(96),
    ...over,
  }
}

describe('historyLines', () => {
  it('lists time, change, statuses, note and actor', () => {
    const [line] = historyLines([entry({ note: 'first look' })])
    expect(line).toMatchObject({
      at: '2026-12-11T09:00:00.000000Z',
      label: 'Status changed',
      from: 'open',
      to: 'acknowledged',
      note: 'first look',
      actor: 'bearer · 192.0.2.7',
      gapBefore: false,
    })
  })

  it('shows a system actor without an address', () => {
    const [line] = historyLines([
      entry({ actor: 'system:retention', actor_address: null, action: 'evidence_released' }),
    ])
    expect(line?.actor).toBe('system:retention')
    expect(line?.label).toBe('Anchor event removed by retention')
  })

  it('marks a status change that left no row', () => {
    const lines = historyLines([
      entry({ from_status: 'open', to_status: 'acknowledged' }),
      // An older release resolved it; this row starts from "resolved".
      entry({ from_status: 'resolved', to_status: 'open' }),
      entry({ action: 'note', from_status: 'open', to_status: 'open' }),
    ])
    expect(lines.map((line) => line.gapBefore)).toEqual([false, true, false])
  })

  it('does not mark the row after a tombstone', () => {
    const lines = historyLines([
      entry({ action: 'deleted', from_status: 'open', to_status: null }),
      entry({ from_status: 'open', to_status: 'resolved' }),
    ])
    expect(lines.map((line) => line.gapBefore)).toEqual([false, false])
  })
})

describe('historyLabel', () => {
  it('names every action and passes an unknown one through', () => {
    expect(historyLabel('purged')).toBe('Purged')
    expect(historyLabel('deleted_with_computer')).toBe('Deleted with its computer')
    expect(historyLabel('benign_tagged')).toBe('Tagged by a benign rule')
    expect(historyLabel('analysis_replaced')).toBe('Analysis replaced')
    expect(historyLabel('something_new')).toBe('something_new')
  })
})

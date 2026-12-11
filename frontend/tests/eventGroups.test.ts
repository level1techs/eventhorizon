// The grouped view's helpers: the remembered toggle, a line's identity and
// count, the filters that list a group's members, and the lines under the
// search box.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  GROUPED_KEY,
  countLabel,
  groupId,
  loadGroupedPreference,
  memberFilters,
  saveGroupedPreference,
  searchStatus,
  spanLabel,
  totalLabel,
  windowText,
} from '@/utils/eventGroups'
import type { EventGroup, EventResponse, EventWindow, SearchInfo } from '@/types'

const TIMES = String.fromCharCode(0xd7)

function memoryStorage() {
  const data = new Map<string, string>()
  return {
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => {
      data.set(key, String(value))
    },
    removeItem: (key: string) => {
      data.delete(key)
    },
    clear: () => data.clear(),
  }
}

function event(id: number): EventResponse {
  return {
    id: String(id),
    receipt_id: '',
    content_hash: '',
    source_computer: 'HOST-A',
    channel: 'Security',
    event_id: 4624,
    provider_name: 'Microsoft-Windows-Security-Auditing',
    timestamp: '2026-12-10T10:00:00Z',
    received_at: '',
    message: 'An account was successfully logged on.',
  }
}

function group(extra: Partial<EventGroup> = {}): EventGroup {
  return {
    group_key: 'k1',
    benign_rule_id: null,
    grouped: true,
    count: 3,
    first_seen: '2026-12-10T08:00:00.000000Z',
    last_seen: '2026-12-10T10:00:00.000000Z',
    newest_id: 42,
    flagged: 0,
    flagged_ids: [],
    event: event(42),
    ...extra,
  }
}

const WINDOW: EventWindow = {
  from: '2026-12-09T10:00:00.000000Z',
  to: null,
  clamped: false,
  default_hours: 24,
  max_hours: 168,
}

function info(extra: Partial<SearchInfo> = {}): SearchInfo {
  return { mode: 'words', query: 'x', notes: [], total_capped: false, ...extra }
}

describe('grouped preference', () => {
  beforeEach(() => {
    vi.stubGlobal('localStorage', memoryStorage())
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('is off by default and remembered per browser', () => {
    expect(loadGroupedPreference()).toBe(false)
    saveGroupedPreference(true)
    expect(localStorage.getItem(GROUPED_KEY)).toBe('1')
    expect(loadGroupedPreference()).toBe(true)
    saveGroupedPreference(false)
    expect(localStorage.getItem(GROUPED_KEY)).toBeNull()
    expect(loadGroupedPreference()).toBe(false)
  })
})

describe('group lines', () => {
  it('are identified by key and benign rule, a single row by its id', () => {
    expect(groupId(group())).toBe('k1|')
    expect(groupId(group({ benign_rule_id: 7 }))).toBe('k1|7')
    expect(groupId(group({ newest_id: 50, event: event(50) }))).toBe('k1|')
    expect(groupId(group({ group_key: null, grouped: false, count: 1 }))).toBe('id:42')
  })

  it('show the count with a times sign', () => {
    expect(countLabel(3)).toBe(TIMES + '3')
    expect(countLabel(1234)).toBe(TIMES + (1234).toLocaleString())
  })

  it('say when the total stopped counting', () => {
    expect(totalLabel(120, null)).toBe((120).toLocaleString())
    expect(totalLabel(10000, info({ total_capped: true }))).toBe((10000).toLocaleString() + '+')
  })
})

describe('memberFilters', () => {
  it('lists a group with its key, rule, window and id bound', () => {
    const filters = memberFilters(
      group(),
      { search: 'logon', channel: 'Security', benign: 'no', from: 'ignored', to: 'ignored' },
      WINDOW,
      99,
      null,
    )
    expect(filters).toMatchObject({
      search: 'logon',
      channel: 'Security',
      benign: 'no',
      group_key: 'k1',
      benign_rule_id: 0,
      from: WINDOW.from,
      to: undefined,
      max_id: 99,
      min_id: undefined,
      limit: 25,
      offset: 0,
    })
  })

  it('keeps a tagged group to its rule and a capped search inside its hits', () => {
    const filters = memberFilters(
      group({ benign_rule_id: 7 }),
      {},
      { ...WINDOW, to: '2026-12-10T12:00:00.000000Z' },
      99,
      info({ total_capped: true, capped_min_id: 12 }),
      3,
    )
    expect(filters.benign_rule_id).toBe(7)
    expect(filters.to).toBe('2026-12-10T12:00:00.000000Z')
    expect(filters.min_id).toBe(12)
    expect(filters.offset).toBe(50)
  })
})

describe('window and search lines', () => {
  const fmt = (ts: string) => `<${ts.slice(0, 10)}>`

  it('names the window, open or closed, and a cut', () => {
    expect(windowText(WINDOW, fmt)).toBe('event time <2026-12-09> to now')
    expect(windowText({ ...WINDOW, to: '2026-12-10T00:00:00Z', clamped: true }, fmt)).toBe(
      'event time <2026-12-09> to <2026-12-10>, cut to the 7 days maximum',
    )
    expect(spanLabel(24)).toBe('24 hours')
    expect(spanLabel(168)).toBe('7 days')
  })

  it('reports ignored terms, index progress and a capped count', () => {
    expect(searchStatus(null, false)).toBe('')
    expect(searchStatus(info(), false)).toBe('')
    const line = searchStatus(
      info({
        notes: ["ignored '--': no letter or digit"],
        index_complete: false,
        indexed_pct: 37.5,
        total_capped: true,
      }),
      false,
    )
    expect(line).toContain("Ignored '--': no letter or digit.")
    expect(line).toContain('37.5% indexed')
    expect(line).toContain('More than 10,000 matches')
    expect(searchStatus(info({ total_capped: true }), true)).toBe('Grouped over the newest 10,000 matches.')
  })

  it('passes the hint on when nothing was searched, and names the substring fallback', () => {
    expect(searchStatus(info({ hint: 'Nothing to search for.' }), false)).toBe('Nothing to search for.')
    expect(searchStatus(info({ mode: 'substring' }), false)).toContain('cannot build a search index')
    expect(searchStatus(info({ mode: 'words', index_complete: true, indexed_pct: 99.9 }), false)).toBe('')
  })
})

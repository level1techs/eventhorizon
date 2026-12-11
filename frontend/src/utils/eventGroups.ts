/**
 * The Event Log's grouped view and search line: the parts that are plain
 * functions of their input, so they can be tested without a browser.
 *
 * - "Group identical events" is off by default and remembered per browser.
 * - A group line shows its count ("×N") and expands into its members: the
 *   event list with the page's filters and search, the group's key and
 *   benign rule (0 = untagged), the window the collector grouped over, and
 *   the id bounds that keep the page stable (and, for a capped search,
 *   inside its hits). Their total is the group's count.
 * - Expanded state is keyed by group key and benign rule, not by an event
 *   id: the newest member changes as events arrive.
 */
import type { EventFilters, EventGroup, EventWindow, SearchInfo } from '@/types'

export const GROUPED_KEY = 'eh_events_grouped'
export const MEMBERS_PAGE_SIZE = 25

/** One help line under the search box, per mode. */
export const WORDS_HELP =
  'Whole words and numbers; add * after 3 or more characters for a prefix; put a phrase in "quotes".'
export const CONTAINS_HELP =
  'Contains: any part of the message or the raw event, over the last 24 hours at most.'

export function loadGroupedPreference(): boolean {
  try {
    return localStorage.getItem(GROUPED_KEY) === '1'
  } catch {
    return false
  }
}

export function saveGroupedPreference(on: boolean): void {
  try {
    if (on) localStorage.setItem(GROUPED_KEY, '1')
    else localStorage.removeItem(GROUPED_KEY)
  } catch {
    /* storage unavailable: the toggle still works for this page */
  }
}

/** A line's identity on the page: key and benign rule, or the id of a single row. */
export function groupId(group: EventGroup): string {
  return group.group_key ? `${group.group_key}|${group.benign_rule_id ?? ''}` : `id:${group.newest_id}`
}

/** The count on a group line, e.g. "×1,234". */
export function countLabel(count: number): string {
  return `×${count.toLocaleString()}`
}

/** The page's total, with "+" when the collector stopped counting. */
export function totalLabel(total: number, search: SearchInfo | null | undefined): string {
  return search?.total_capped ? `${total.toLocaleString()}+` : total.toLocaleString()
}

/** The filters that list one group's members (see the module comment). */
export function memberFilters(
  group: EventGroup,
  base: EventFilters,
  scope: EventWindow | null,
  maxId: number | null,
  search: SearchInfo | null | undefined,
  page = 1,
  pageSize = MEMBERS_PAGE_SIZE,
): EventFilters {
  return {
    ...base,
    group_key: group.group_key ?? undefined,
    benign_rule_id: group.benign_rule_id ?? 0,
    from: scope ? scope.from : base.from,
    to: scope ? (scope.to ?? undefined) : base.to,
    max_id: maxId ?? undefined,
    min_id: search?.capped_min_id ?? undefined,
    limit: pageSize,
    offset: (Math.max(1, page) - 1) * pageSize,
  }
}

/** "7 days" or "24 hours" for a window's maximum. */
export function spanLabel(hours: number): string {
  return hours >= 48 && hours % 24 === 0 ? `${hours / 24} days` : `${hours} hours`
}

/** What the collector grouped or searched over, in the display time zone. */
export function windowText(scope: EventWindow, fmt: (ts: string) => string): string {
  const end = scope.to ? fmt(scope.to) : 'now'
  const cut = scope.clamped ? `, cut to the ${spanLabel(scope.max_hours)} maximum` : ''
  return `event time ${fmt(scope.from)} to ${end}${cut}`
}

function sentence(text: string): string {
  const trimmed = text.trim()
  if (!trimmed) return ''
  const first = trimmed.charAt(0).toUpperCase() + trimmed.slice(1)
  return /[.!?]$/.test(first) ? first : `${first}.`
}

/**
 * The line under the search box after a search: what the search ignored or
 * changed, and how complete its answer is. Empty when there is nothing to say.
 */
export function searchStatus(search: SearchInfo | null | undefined, grouped: boolean): string {
  if (!search) return ''
  const parts: string[] = []
  if (search.hint) parts.push(sentence(search.hint))
  for (const note of search.notes ?? []) {
    const line = sentence(note)
    if (line) parts.push(line)
  }
  if (search.mode === 'substring') {
    parts.push('This collector cannot build a search index, so search matches any part of the text.')
  }
  if (search.mode === 'words' && search.index_complete === false && typeof search.indexed_pct === 'number') {
    parts.push(`Search index: ${search.indexed_pct}% indexed; results may be incomplete.`)
  }
  if (search.total_capped) {
    parts.push(grouped ? 'Grouped over the newest 10,000 matches.' : 'More than 10,000 matches; the count stops there.')
  }
  return parts.join(' ')
}

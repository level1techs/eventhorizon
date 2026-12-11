/**
 * How a benign tag is shown.
 *
 * A tag carries the mode it was written in (`mode_at_tag`: shadow or active)
 * next to the rule's mode today (`effective_mode`). The badge follows the
 * mode at tag time: an event tagged during the shadow period stays SHADOW
 * after the rule is promoted, and one tagged while the rule was active stays
 * ACTIVE after it is disabled, expired or revoked. The tooltip names the
 * rule's mode today. A tag written before the stamp existed has no
 * `mode_at_tag` and is shown by the rule's mode today, as before.
 */
import type { BenignTag } from '@/types'

export interface BenignBadge {
  /** The mode the badge shows. */
  mode: string
  label: string
  cls: string
  title: string
}

export function benignBadgeClass(mode: string): string {
  switch (mode) {
    case 'shadow':
      return 'badge-benign badge-benign-shadow'
    case 'active':
      return 'badge-benign badge-benign-active'
    default:
      return 'badge-benign badge-benign-expired'
  }
}

export function benignBadge(tag: BenignTag): BenignBadge {
  const mode = tag.mode_at_tag ?? tag.effective_mode
  const rule = tag.name || String(tag.rule_id)
  const version = tag.rule_version != null ? ` v${tag.rule_version}` : ''
  const title = tag.mode_at_tag
    ? `Tagged by benign rule ${rule}${version} in ${tag.mode_at_tag} mode; the rule is ${tag.effective_mode} now`
    : `Tagged by benign rule ${rule}${version} (${tag.effective_mode})`
  return { mode, label: `BENIGN · ${mode.toUpperCase()}`, cls: benignBadgeClass(mode), title }
}

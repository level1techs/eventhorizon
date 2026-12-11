import { describe, expect, it } from 'vitest'
import { benignBadge, benignBadgeClass } from '@/utils/benign'
import type { BenignTag } from '@/types'

function tag(over: Partial<BenignTag> = {}): BenignTag {
  return { rule_id: 3, name: 'Updater', effective_mode: 'active', ...over }
}

describe('benignBadge', () => {
  it('follows the mode the tag was written in, not the rule today', () => {
    const badge = benignBadge(tag({ mode_at_tag: 'shadow', rule_version: 2, effective_mode: 'active' }))
    expect(badge.mode).toBe('shadow')
    expect(badge.label).toBe('BENIGN · SHADOW')
    expect(badge.cls).toBe('badge-benign badge-benign-shadow')
    expect(badge.title).toBe('Tagged by benign rule Updater v2 in shadow mode; the rule is active now')
  })

  it('keeps an active tag active after its rule was revoked', () => {
    const badge = benignBadge(tag({ mode_at_tag: 'active', rule_version: 1, effective_mode: 'revoked' }))
    expect(badge.label).toBe('BENIGN · ACTIVE')
    expect(badge.cls).toBe('badge-benign badge-benign-active')
    expect(badge.title).toContain('the rule is revoked now')
  })

  it('shows a tag without a stamp by the rule mode today, as before', () => {
    for (const mode of ['shadow', 'active', 'expired', 'disabled', 'revoked'] as const) {
      const badge = benignBadge(tag({ effective_mode: mode, mode_at_tag: null, rule_version: null }))
      expect(badge.label).toBe(`BENIGN · ${mode.toUpperCase()}`)
      expect(badge.cls).toBe(benignBadgeClass(mode))
      expect(badge.title).toBe(`Tagged by benign rule Updater (${mode})`)
    }
  })

  it('names a rule without a name by its id', () => {
    expect(benignBadge(tag({ name: null })).title).toBe('Tagged by benign rule 3 (active)')
  })
})

describe('benignBadgeClass', () => {
  it('dims every mode that is not shadow or active', () => {
    expect(benignBadgeClass('expired')).toBe('badge-benign badge-benign-expired')
    expect(benignBadgeClass('revoked')).toBe('badge-benign badge-benign-expired')
  })
})

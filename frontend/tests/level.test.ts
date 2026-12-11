import { describe, expect, it } from 'vitest'
import {
  canonicalSeverity,
  eventLevel,
  severityFromLevel,
  severityPillStatus,
} from '@/utils/level'

describe('eventLevel', () => {
  // Level spellings stored by real senders, each with the severity the
  // collector answered for it before numeric levels were normalized.
  it.each([
    ['information', 'info', 'info', 'Information'],
    ['4', 'info', 'info', 'Information'],
    ['2', 'info', 'error', 'Error'],
    ['warning', 'warning', 'warning', 'Warning'],
    ['error', 'error', 'error', 'Error'],
    ['CRITICAL', 'critical', 'critical', 'Critical'],
    ['verbose', 'verbose', 'verbose', 'Verbose'],
  ])('recognises the level %s', (level, reported, severity, label) => {
    expect(eventLevel({ level, severity: reported })).toEqual({ severity, label })
  })

  it.each(['fehler', 'err', 'debug'])(
    'shows the unrecognised level %s exactly as stored, with neutral colouring',
    (level) => {
      // "info" is only the collector's fallback for levels it does not know.
      expect(eventLevel({ level, severity: 'info' })).toEqual({ severity: null, label: level })
    },
  )

  it('colours an unrecognised level by a more severe collector severity', () => {
    expect(eventLevel({ level: 'fehler', severity: 'error' })).toEqual({
      severity: 'error',
      label: 'fehler',
    })
  })

  it('maps every Windows level number', () => {
    expect(eventLevel({ level: '1' }).severity).toBe('critical')
    expect(eventLevel({ level: '3' }).severity).toBe('warning')
    expect(eventLevel({ level: '5' }).severity).toBe('verbose')
    expect(eventLevel({ level: '0' })).toEqual({ severity: null, label: '0' })
  })

  it('reads evidence rows that carry no severity', () => {
    expect(eventLevel({ level: 'error' })).toEqual({ severity: 'error', label: 'Error' })
  })

  it('falls back to the collector severity when there is no level', () => {
    expect(eventLevel({ severity: 'warning' })).toEqual({ severity: 'warning', label: 'Warning' })
    expect(eventLevel({ level: '', severity: 'info' })).toEqual({
      severity: 'info',
      label: 'Information',
    })
    expect(eventLevel({ level: null })).toEqual({ severity: null, label: 'Unknown' })
  })
})

describe('helpers', () => {
  it('accepts only canonical severity words', () => {
    expect(canonicalSeverity('Warning')).toBe('warning')
    expect(canonicalSeverity('high')).toBeNull()
    expect(canonicalSeverity(3)).toBeNull()
  })

  it('applies the collector substring rules', () => {
    expect(severityFromLevel('Audit Failure')).toBe('error')
    expect(severityFromLevel('warn')).toBe('warning')
    expect(severityFromLevel('informational')).toBe('info')
    expect(severityFromLevel('notice')).toBeNull()
    expect(severityFromLevel(undefined)).toBeNull()
  })

  it('maps severities to pill colours', () => {
    expect(severityPillStatus('critical')).toBe('err')
    expect(severityPillStatus('error')).toBe('err')
    expect(severityPillStatus('warning')).toBe('warn')
    expect(severityPillStatus('info')).toBe('info')
    expect(severityPillStatus('verbose')).toBe('info')
    expect(severityPillStatus(null)).toBe('neutral')
  })
})

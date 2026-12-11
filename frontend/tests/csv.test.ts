import { describe, expect, it } from 'vitest'
import { CSV_BOM, CSV_EOL, csvCell, toCsv } from '@/utils/csv'

// Control characters are built from their codes, never typed as escapes.
const CR = String.fromCharCode(0x0d)
const LF = String.fromCharCode(0x0a)
const QUOTE = String.fromCharCode(0x22)

function quoted(text: string): string {
  return QUOTE + text + QUOTE
}

describe('csvCell', () => {
  it('prefixes every formula trigger with one apostrophe', () => {
    // = + - @ TAB CR
    for (const code of [0x3d, 0x2b, 0x2d, 0x40, 0x09, 0x0d]) {
      const value = String.fromCharCode(code) + 'cmd|calc'
      expect(csvCell(value)).toBe(quoted("'" + value))
    }
  })

  it('leaves text that does not start with a trigger alone', () => {
    expect(csvCell('hello')).toBe(quoted('hello'))
    expect(csvCell(' =1+1')).toBe(quoted(' =1+1'))
    expect(csvCell('a=b')).toBe(quoted('a=b'))
    expect(csvCell('')).toBe(quoted(''))
  })

  it('writes numbers and booleans as they are', () => {
    expect(csvCell(-5)).toBe(quoted('-5'))
    expect(csvCell(4624)).toBe(quoted('4624'))
    expect(csvCell(true)).toBe(quoted('true'))
    expect(csvCell(false)).toBe(quoted('false'))
  })

  it('writes strings that are entirely a signed decimal number as they are', () => {
    expect(csvCell('-5')).toBe(quoted('-5'))
    expect(csvCell('+1')).toBe(quoted('+1'))
    expect(csvCell('-0.25')).toBe(quoted('-0.25'))
    expect(csvCell('+12.5')).toBe(quoted('+12.5'))
  })

  it('neutralizes strings that only start like a number', () => {
    expect(csvCell('-1+1')).toBe(quoted("'-1+1"))
    expect(csvCell('-')).toBe(quoted("'-"))
    expect(csvCell('+1.')).toBe(quoted("'+1."))
    expect(csvCell('-1e5')).toBe(quoted("'-1e5"))
    expect(csvCell('-5' + CR)).toBe(quoted("'-5" + CR))
  })

  it('doubles embedded quotes, after the prefix', () => {
    expect(csvCell('say ' + QUOTE + 'hi' + QUOTE)).toBe(
      quoted('say ' + QUOTE + QUOTE + 'hi' + QUOTE + QUOTE),
    )
    expect(csvCell('=' + QUOTE)).toBe(quoted("'=" + QUOTE + QUOTE))
  })

  it('writes null and undefined as empty cells', () => {
    expect(csvCell(null)).toBe(quoted(''))
    expect(csvCell(undefined)).toBe(quoted(''))
  })
})

describe('toCsv', () => {
  it('starts with a byte order mark and ends every record with CR LF', () => {
    const rows = [
      { id: 1, message: '=HYPERLINK("http://example.invalid")' },
      { id: 2, message: 'plain' },
    ]
    const csv = toCsv(rows, ['id', 'message'], (row, column) => row[column as 'id' | 'message'])

    expect(csv.charCodeAt(0)).toBe(0xfeff)
    expect(csv.startsWith(CSV_BOM)).toBe(true)
    expect(csv.slice(1).split(CSV_EOL)).toEqual([
      quoted('id') + ',' + quoted('message'),
      quoted('1') +
        ',' +
        quoted("'=HYPERLINK(" + QUOTE + QUOTE + 'http://example.invalid' + QUOTE + QUOTE + ')'),
      quoted('2') + ',' + quoted('plain'),
      '',
    ])
  })

  it('uses CR LF as the record separator', () => {
    expect(CSV_EOL).toBe(CR + LF)
    expect(CSV_BOM.length).toBe(1)
  })
})

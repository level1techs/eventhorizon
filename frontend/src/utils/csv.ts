/**
 * CSV export.
 *
 * Spreadsheet applications evaluate a cell whose text starts with = + - or @
 * (or a TAB or CR) as a formula, even inside quotes, and event text comes
 * from monitored hosts. Such cells get one leading apostrophe. Values that
 * cannot be formulas are written as they are: numbers, booleans, and strings
 * that are entirely a signed decimal number ("-5", "+1.25").
 *
 * The apostrophe changes the cell text, so the export is disclosed as made
 * for spreadsheets. Control characters (the byte order mark, CR LF, TAB, CR)
 * are written as character codes on purpose: escape sequences in source
 * literals are easy to corrupt in transit and hard to review.
 */

/** First characters that make a spreadsheet treat a cell as a formula. */
const FORMULA_TRIGGERS = new Set([
  0x3d, // =
  0x2b, // +
  0x2d, // -
  0x40, // @
  0x09, // TAB
  0x0d, // CR
])

/** Optional sign, digits, optional fraction: cannot be a formula. */
const SIGNED_DECIMAL = /^[+-]?[0-9]+([.][0-9]+)?$/

const QUOTE = String.fromCharCode(0x22)

/** Byte order mark, so localized (non-ASCII) text opens correctly. */
export const CSV_BOM = String.fromCharCode(0xfeff)

/** Record separator: CR LF. */
export const CSV_EOL = String.fromCharCode(0x0d, 0x0a)

function quoted(text: string): string {
  return QUOTE + text.split(QUOTE).join(QUOTE + QUOTE) + QUOTE
}

/** One quoted CSV cell, neutralized against formula evaluation. */
export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return quoted('')
  if (typeof value === 'number' || typeof value === 'boolean') return quoted(String(value))
  const text = String(value)
  if (text.length > 0 && FORMULA_TRIGGERS.has(text.charCodeAt(0)) && !SIGNED_DECIMAL.test(text)) {
    return quoted(`'${text}`)
  }
  return quoted(text)
}

/** A whole CSV document: byte order mark, header row, one row per item, CR LF endings. */
export function toCsv<T>(
  rows: readonly T[],
  columns: readonly string[],
  cell: (row: T, column: string) => unknown,
): string {
  const lines = [columns.map((column) => csvCell(column)).join(',')]
  for (const row of rows) {
    lines.push(columns.map((column) => csvCell(cell(row, column))).join(','))
  }
  return CSV_BOM + lines.join(CSV_EOL) + CSV_EOL
}

import type { AnalyzeAnalysis } from '@/types'

/**
 * Normalize a stored/returned analysis value into the structured shape.
 *
 * The backend stores `ai_analysis` as JSON text and returns it verbatim from
 * the findings API; the /analyze endpoint returns an object.  Older rows may
 * also contain plain text.  Rendering code should never have to care which of
 * those it received.
 */
export function normalizeAnalysis(value: unknown): AnalyzeAnalysis | null {
  if (value === null || value === undefined || value === '') return null

  let parsed: unknown = value
  if (typeof value === 'string') {
    const text = value.trim()
    if (!text) return null
    try {
      parsed = JSON.parse(text)
    } catch {
      return { raw: value }
    }
    if (typeof parsed === 'string') return { raw: parsed }
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return { raw: String(parsed) }
  }
  return parsed as AnalyzeAnalysis
}

/** Event IDs cited by an analysis, in first-seen order and de-duplicated. */
export function analysisCitations(value: AnalyzeAnalysis | null | undefined): string[] {
  if (!value) return []
  const out: string[] = []
  for (const finding of value.findings ?? []) {
    if (finding.event_id === undefined || finding.event_id === null) continue
    const id = String(finding.event_id)
    if (!out.includes(id)) out.push(id)
  }
  return out
}

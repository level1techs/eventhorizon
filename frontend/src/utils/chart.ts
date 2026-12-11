/**
 * Chart gap detection for the "Events over time" bar charts.
 *
 * A bucket series ({bucket, count}[]) is treated as hourly in most cases. When
 * consecutive buckets are more than GAP_THRESHOLD_HOURS apart the machine was
 * effectively offline between them.
 *
 * Each bucket reports `gapBefore` = hours of silence immediately BEFORE this
 * bucket. A gap divider is rendered ahead of the bucket that re-opens the
 * active stretch, so the marker reads as "offline until this bar" (leading
 * into the FIRST of the next segment) rather than appearing to cut off the
 * previous one.
 *
 * Returns an annotated list ready for the template:
 *   { bucket, count, isZero, gapBefore: boolean, gapHours }
 *   -> gapBefore=true means an offline gap of ~gapHours precedes this bucket.
 */
export interface ChartBucket {
  bucket: string
  count: number
  isZero: boolean
  gapBefore: boolean
  gapHours: number
}

const GAP_THRESHOLD_HOURS = 2

export function annotateBuckets(
  buckets: Array<{ bucket: string; count: number }>,
): ChartBucket[] {
  const out: ChartBucket[] = []
  for (let i = 0; i < buckets.length; i++) {
    const b = buckets[i]
    const cur = new Date(b.bucket).getTime()
    const prev = i - 1 >= 0 ? new Date(buckets[i - 1].bucket).getTime() : NaN
    let gapBefore = false
    let gapHours = 0
    if (!Number.isNaN(cur) && !Number.isNaN(prev)) {
      gapHours = Math.round((cur - prev) / 3600_000)
      gapBefore = gapHours > GAP_THRESHOLD_HOURS
    }
    out.push({
      bucket: b.bucket,
      count: b.count,
      isZero: (b.count ?? 0) <= 0,
      gapBefore,
      gapHours,
    })
  }
  return out
}

/** Human text for a gap: "≈ 18h offline" / "≈ 3h gap" */
export function gapLabel(gapHours: number): string {
  if (gapHours >= 48) return `${Math.round(gapHours / 24)}d gap`
  if (gapHours >= 24) return `${Math.round(gapHours / 24)}d gap`
  return `≈ ${gapHours}h offline before this`
}

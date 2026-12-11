<script setup lang="ts">
import { computed } from 'vue'
import type { AnalyzeAnalysis, AnalyzeContext } from '@/types'

const props = withDefaults(
  defineProps<{
    analysis: AnalyzeAnalysis | null
    findingsCreated?: Array<string | number>
    skippedDuplicates?: number
    context?: AnalyzeContext | null
  }>(),
  {
    findingsCreated: () => [],
    skippedDuplicates: 0,
    context: null,
  },
)

const findings = computed(() => props.analysis?.findings ?? [])
const patterns = computed(() => props.analysis?.patterns ?? [])
const rawText = computed(() => props.analysis?.raw || props.analysis?.text || '')
const assessment = computed(() => props.analysis?.overall_assessment || '')

function severityClass(severity: string): string {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
      return 'badge-critical'
    case 'high':
    case 'error':
      return 'badge-high'
    case 'medium':
    case 'warning':
    case 'warn':
      return 'badge-warning'
    default:
      return 'badge-info'
  }
}

const contextNote = computed(() => {
  const c = props.context
  if (!c) return ''
  const parts: string[] = []
  if (c.events_total > c.events_included) {
    parts.push(`analyzed ${c.events_included} of ${c.events_total} evidence events`)
  } else {
    parts.push(`analyzed ${c.events_included} evidence event(s)`)
  }
  if (c.messages_truncated > 0) {
    parts.push(`${c.messages_truncated} message(s) truncated to fit the context`)
  }
  if (c.prompt_tokens != null) parts.push(`${c.prompt_tokens} prompt tokens`)
  if (c.completion_tokens != null) parts.push(`${c.completion_tokens} output tokens`)
  return parts.join(' · ')
})
</script>

<template>
  <div class="stack" style="gap: 14px">
    <div v-if="analysis?.status === 'failed'" class="alert alert-error" style="margin: 0">
      Analysis failed: {{ analysis.error || 'unknown error' }}
    </div>
    <div
      v-else-if="analysis?.status === 'pending' || analysis?.status === 'running'"
      class="loading-state"
    >
      <span class="spinner"></span><span>Analysis in progress…</span>
    </div>

    <template v-else>
      <div v-if="assessment">
        <span class="eyebrow-label">Overall assessment</span>
        <p style="margin: 6px 0 0; font-size: 0.93rem; white-space: pre-wrap">{{ assessment }}</p>
      </div>

      <pre v-if="rawText" class="code-block" style="white-space: pre-wrap; margin: 0">{{ rawText }}</pre>

      <div v-if="findings.length > 0">
        <span class="eyebrow-label">Findings ({{ findings.length }})</span>
        <div class="stack" style="gap: 10px; margin-top: 8px">
          <div
            v-for="(finding, index) in findings"
            :key="`${finding.event_id ?? 'na'}-${index}`"
            style="border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px"
          >
            <div class="row" style="gap: 8px; align-items: center; margin-bottom: 6px">
              <span class="badge" :class="severityClass(finding.severity)">{{ finding.severity }}</span>
              <span class="badge badge-info">{{ finding.type }}</span>
              <strong class="grow">{{ finding.title }}</strong>
            </div>
            <p v-if="finding.description" style="margin: 0; white-space: pre-wrap; font-size: 0.88rem">
              {{ finding.description }}
            </p>
            <div v-if="finding.mitre_techniques && finding.mitre_techniques.length > 0" class="row" style="gap: 6px; margin-top: 8px; flex-wrap: wrap">
              <span class="badge badge-info" v-for="technique in finding.mitre_techniques" :key="technique">
                {{ technique }}
              </span>
            </div>
            <div v-if="finding.recommended_action" style="margin-top: 8px">
              <span class="eyebrow-label">Recommended action</span>
              <p class="muted" style="margin: 3px 0 0; font-size: 0.82rem; white-space: pre-wrap">
                {{ finding.recommended_action }}
              </p>
            </div>
            <div v-if="finding.event_id !== undefined && finding.event_id !== null" style="margin-top: 8px">
              <RouterLink :to="`/events/${finding.event_id}`" class="muted" style="font-size: 0.76rem">
                Open event {{ finding.event_id }} →
              </RouterLink>
            </div>
          </div>
        </div>
      </div>

      <div v-if="patterns.length > 0">
        <span class="eyebrow-label">Patterns</span>
        <ul style="margin: 6px 0 0; padding-left: 18px">
          <li v-for="(pattern, index) in patterns" :key="index" style="margin-bottom: 4px">{{ pattern }}</li>
        </ul>
      </div>

      <div v-if="findingsCreated.length > 0" class="alert alert-info" style="margin: 0">
        Created finding{{ findingsCreated.length > 1 ? 's' : '' }}
        <strong>{{ findingsCreated.map((id) => `#${id}`).join(', ') }}</strong>.
      </div>
      <div v-else-if="skippedDuplicates > 0" class="alert alert-info" style="margin: 0">
        No new finding was created — {{ skippedDuplicates }} duplicate finding(s) already cover this evidence.
      </div>

      <p v-if="contextNote" class="muted" style="margin: 0; font-size: 0.74rem">{{ contextNote }}</p>
    </template>
  </div>
</template>

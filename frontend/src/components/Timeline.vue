<script setup lang="ts">
import type { EventResponse } from '@/types'
import { fmtTime } from '@/composables/useTimezone'
import { eventLevel } from '@/utils/level'

withDefaults(
  defineProps<{
    events?: EventResponse[]
    max?: number
  }>(),
  {
    events: () => [],
    max: 50,
  },
)

const emit = defineEmits<{
  (e: 'select', event: EventResponse): void
}>()

/**
 * Marker colour. Event rows use the level rules in utils/level.ts (critical
 * and error red, warning amber, information and verbose cyan, an unknown
 * level neutral); the finding words high, medium and low keep their colours.
 */
function sevClass(ev: EventResponse): string {
  const reported = String(ev.severity ?? '').toLowerCase()
  if (reported === 'high') return 'sev-critical'
  if (reported === 'medium') return 'sev-medium'
  if (reported === 'low') return 'sev-info'
  switch (eventLevel(ev).severity) {
    case 'critical':
    case 'error':
      return 'sev-critical'
    case 'warning':
      return 'sev-medium'
    case 'info':
    case 'verbose':
      return 'sev-info'
    default:
      return ''
  }
}

function title(ev: EventResponse): string {
  return (
    ev.summary ||
    ev.message ||
    (typeof ev.fields?.message === 'string' ? (ev.fields.message as string) : '') ||
    `${ev.provider_name || 'unknown'} / ${ev.event_id}`
  )
}

// Why an event is in the context list. Rendered as a small pill so a same-host
// neighbour is never mistaken for a correlation match.
const RELATION_LABELS: Record<string, string> = {
  same_correlation: 'same correlation',
  same_signature: 'same signature',
  same_host: 'same machine',
  other_host: 'other machine',
}

function relationLabel(ev: EventResponse): string {
  return ev.relation ? RELATION_LABELS[ev.relation] ?? ev.relation : ''
}
</script>

<template>
  <div class="timeline">
    <div
      v-for="ev in events.slice(0, max)"
      :key="ev.id"
      class="timeline-item"
      :class="sevClass(ev)"
      role="button"
      tabindex="0"
      @click="emit('select', ev)"
      @keydown.enter="emit('select', ev)"
    >
      <div class="tl-time mono">{{ fmtTime(ev.timestamp) }} · {{ ev.source_computer }}</div>
      <div class="tl-title truncate">{{ title(ev) }}</div>
      <div class="tl-meta mono">
        {{ ev.channel }} · #{{ ev.event_id }}
        <span v-if="ev.relation" class="tl-relation">{{ relationLabel(ev) }}</span>
      </div>
    </div>
    <div v-if="events.length === 0" class="empty-state" style="padding: 20px">
      <span class="empty-title">No events</span>
    </div>
  </div>
</template>

<style scoped>
.timeline-item {
  cursor: pointer;
  border-radius: 4px;
  padding: 4px 8px;
  margin: 0 -8px;
}
.timeline-item:hover {
  background: color-mix(in srgb, var(--cyan) 5%, transparent);
}
.tl-meta {
  font-size: 0.68rem;
  color: var(--dim);
}
.tl-relation {
  display: inline-block;
  margin-left: 6px;
  padding: 0 6px;
  border-radius: 999px;
  border: 1px solid color-mix(in srgb, var(--cyan) 35%, transparent);
  color: var(--cyan);
  font-size: 0.62rem;
  letter-spacing: 0.02em;
}
</style>

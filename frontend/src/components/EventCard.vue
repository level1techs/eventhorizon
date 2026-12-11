<script setup lang="ts">
import { computed } from 'vue'
import type { EventResponse } from '@/types'
import StatusPill from './StatusPill.vue'
import { fmtTime } from '@/composables/useTimezone'
import { eventLevel, severityPillStatus } from '@/utils/level'
import { benignBadge } from '@/utils/benign'

const props = defineProps<{
  event: EventResponse
  expanded?: boolean
}>()

const emit = defineEmits<{
  (e: 'toggle'): void
  (e: 'open'): void
}>()

// The API sends the level as text (see utils/level.ts for the rules).
const level = computed(() => eventLevel(props.event))
const levelCls = computed(() => severityPillStatus(level.value.severity))

const summary = computed(() => {
  return (
    props.event.summary ||
    props.event.message ||
    (typeof props.event.fields?.message === 'string' ? (props.event.fields.message as string) : '') ||
    `${props.event.provider_name || 'Unknown provider'} event ${props.event.event_id}`
  )
})

// Labelled by the mode the tag was written in (see utils/benign.ts).
const badge = computed(() => (props.event.benign ? benignBadge(props.event.benign) : null))
</script>

<template>
  <div class="event-card">
    <div class="event-card-head" @click="emit('toggle')">
      <span class="chev" :class="{ open: expanded }" aria-hidden="true">▸</span>
      <StatusPill :status="levelCls" :label="level.label" :dot="false" />
      <span class="ev-id mono">#{{ event.event_id }}</span>
      <span v-if="badge" class="badge" :class="badge.cls" :title="badge.title">
        {{ badge.label }}
      </span>
      <slot name="badges" />
      <span class="ev-channel truncate">{{ event.channel }}</span>
      <span class="ev-comp truncate">{{ event.source_computer }}</span>
      <span class="ev-time mono">{{ fmtTime(event.timestamp) }}</span>
      <button class="btn btn-sm btn-ghost" @click.stop="emit('open')">Open →</button>
    </div>
    <div v-if="expanded" class="event-card-body">
      <p class="ev-summary">{{ summary }}</p>
      <slot />
    </div>
  </div>
</template>

<style scoped>
.chev {
  display: inline-block;
  transition: transform var(--dur-fast) var(--ease);
  color: var(--dim);
  font-size: 0.7rem;
}
.chev.open {
  transform: rotate(90deg);
  color: var(--cyan);
}
.ev-id {
  color: var(--cyan);
  font-size: 0.78rem;
}
.ev-channel {
  color: var(--fg);
  font-size: 0.8rem;
  max-width: 220px;
}
.ev-comp {
  color: var(--dim);
  font-size: 0.78rem;
  max-width: 160px;
}
.ev-time {
  color: var(--dim);
  font-size: 0.74rem;
  margin-left: auto;
}
.ev-summary {
  margin: 0 0 10px;
  font-size: 0.85rem;
  color: var(--fg);
}
.event-card-head {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  cursor: pointer;
  user-select: none;
}
.event-card-head:hover {
  background: color-mix(in srgb, var(--cyan) 3%, transparent);
}
.event-card-body {
  border-top: 1px solid var(--border);
  padding: 14px;
}
</style>

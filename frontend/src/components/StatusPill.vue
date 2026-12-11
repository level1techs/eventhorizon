<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    status?: string
    label?: string
    dot?: boolean
  }>(),
  {
    status: 'unknown',
    label: '',
    dot: true,
  },
)

const cls = computed(() => {
  const s = props.status.toLowerCase()
  // No colour class: the base pill style (muted), for values the UI cannot
  // classify, such as an event level it does not recognise.
  if (s === 'neutral') return ''
  if (['ok', 'online', 'healthy', 'enrolled', 'up', 'live', 'complete', 'success', 'verified'].includes(s)) return 'ok'
  if (['err', 'error', 'offline', 'down', 'revoked', 'failed', 'critical'].includes(s)) return 'err'
  if (['warn', 'warning', 'degraded', 'stale', 'recent', 'reconnecting', 'pending', 'medium', 'partial'].includes(s)) return 'warn'
  if (['info', 'low', 'connecting', 'running', 'queued', 'unknown'].includes(s)) return 'info'
  return 'info'
})

const display = computed(() => props.label || props.status)
</script>

<template>
  <span class="status-pill" :class="cls" :data-status="status.toLowerCase()">
    <span v-if="dot" class="pill-dot" aria-hidden="true"></span>
    {{ display }}
  </span>
</template>

<style scoped>
.pill-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}
</style>

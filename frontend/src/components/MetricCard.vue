<script setup lang="ts">
withDefaults(
  defineProps<{
    label: string
    value: string | number
    sub?: string
    accent?: 'cyan' | 'green' | 'amber' | 'red' | 'dim'
  }>(),
  {
    sub: '',
    accent: 'cyan',
  },
)
</script>

<template>
  <div class="metric-card" :style="{ '--accent': `var(--${accent})` }">
    <span class="metric-label">{{ label }}</span>
    <span class="metric-value">{{ value }}</span>
    <span v-if="sub" class="metric-sub">{{ sub }}</span>
  </div>
</template>

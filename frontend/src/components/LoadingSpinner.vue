<script setup lang="ts">
withDefaults(
  defineProps<{
    size?: 'sm' | 'md' | 'lg'
    label?: string
  }>(),
  {
    size: 'md',
    label: 'Loading…',
  },
)
</script>

<template>
  <div class="loading-state">
    <span class="spinner" :class="size" aria-hidden="true"></span>
    <span>{{ label }}</span>
  </div>
</template>

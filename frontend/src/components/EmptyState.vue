<script setup lang="ts">
withDefaults(
  defineProps<{
    title?: string
    body?: string
    icon?: string
  }>(),
  {
    title: 'Nothing here',
    body: '',
    icon: 'M12 3l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V7l7-4z',
  },
)
</script>

<template>
  <div class="empty-state">
    <svg class="empty-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path :d="icon" />
    </svg>
    <span class="empty-title">{{ title }}</span>
    <span v-if="body" class="empty-body">{{ body }}</span>
    <div v-if="$slots.default" class="empty-actions">
      <slot />
    </div>
  </div>
</template>

<style scoped>
.empty-actions {
  display: flex;
  gap: 10px;
  margin-top: 6px;
}
</style>

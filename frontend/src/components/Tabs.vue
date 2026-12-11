<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    tabs: Array<{ key: string; label: string; count?: number | null }>
    modelValue: string
  }>(),
  {
    tabs: () => [],
  },
)

const emit = defineEmits<{
  (e: 'update:modelValue', v: string): void
}>()

const active = computed({
  get: () => props.modelValue,
  set: (v: string) => emit('update:modelValue', v),
})
</script>

<template>
  <div class="tabs" role="tablist">
    <button
      v-for="t in tabs"
      :key="t.key"
      class="tab"
      :class="{ active: active === t.key }"
      role="tab"
      :aria-selected="active === t.key"
      @click="active = t.key"
    >
      {{ t.label }}
      <span v-if="t.count !== undefined && t.count !== null" class="tab-count">{{ t.count }}</span>
    </button>
  </div>
</template>

<style scoped>
.tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 18px;
  height: 18px;
  padding: 0 5px;
  margin-left: 6px;
  border-radius: 999px;
  background: var(--panel-inner);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.62rem;
  color: var(--dim);
}
.tab.active .tab-count {
  color: var(--cyan);
  border-color: color-mix(in srgb, var(--cyan) 40%, transparent);
}
</style>

<script setup lang="ts">
withDefaults(
  defineProps<{
    title?: string
    subtitle?: string
    pad?: boolean
  }>(),
  {
    title: '',
    subtitle: '',
    pad: true,
  },
)
</script>

<template>
  <section class="panel">
    <header v-if="title || $slots.head" class="panel-head">
      <slot name="head">
        <div>
          <h2>{{ title }}</h2>
          <p v-if="subtitle" class="muted" style="margin: 2px 0 0; font-size: 0.78rem">{{ subtitle }}</p>
        </div>
      </slot>
      <div class="spacer"></div>
      <slot name="actions" />
    </header>
    <div class="panel-body" :class="{ 'no-pad': !pad }">
      <slot />
    </div>
    <footer v-if="$slots.foot" class="panel-foot">
      <slot name="foot" />
    </footer>
  </section>
</template>

<style scoped>
.no-pad {
  padding: 0;
}
</style>

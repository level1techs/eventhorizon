<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

const props = withDefaults(
  defineProps<{
    open: boolean
    title?: string
    width?: string
    closeOnEsc?: boolean
    closeOnOverlay?: boolean
  }>(),
  {
    title: '',
    width: '640px',
    closeOnEsc: true,
    closeOnOverlay: true,
  },
)

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'update:open', v: boolean): void
}>()

// What Tab can reach inside the dialog.
const FOCUSABLE = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',')

const dialog = ref<HTMLElement | null>(null)
// The element that had focus when the dialog opened; it gets focus back.
let returnFocus: HTMLElement | null = null

function close() {
  emit('close')
  emit('update:open', false)
}

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape' && props.closeOnEsc && props.open) {
    close()
  }
}

/**
 * Focus the dialog itself, or the one element its content marks with
 * data-autofocus. Never "the first focusable element": that is the header's
 * close button, and in some dialogs the next one is a destructive action.
 */
async function focusOnOpen() {
  const active = document.activeElement
  returnFocus = active instanceof HTMLElement ? active : null
  await nextTick()
  const el = dialog.value
  if (!el) return
  const marked = el.querySelector<HTMLElement>('[data-autofocus]')
  ;(marked ?? el).focus()
}

/** Give focus back to where it was, if that element is still on the page. */
function restoreFocus() {
  const el = returnFocus
  returnFocus = null
  if (el && el.isConnected) el.focus()
}

/**
 * Tab and Shift+Tab wrap around inside the dialog. The handler sits on the
 * dialog element, not the document, and keeps no global state, so stacked
 * dialogs cannot fight over focus and nothing outlives the dialog.
 */
function onDialogKeydown(e: KeyboardEvent) {
  if (e.key !== 'Tab') return
  const el = dialog.value
  if (!el) return
  const items = Array.from(el.querySelectorAll<HTMLElement>(FOCUSABLE))
  if (items.length === 0) {
    e.preventDefault()
    el.focus()
    return
  }
  const first = items[0]
  const last = items[items.length - 1]
  const active = document.activeElement
  if (e.shiftKey && (active === first || active === el)) {
    e.preventDefault()
    last.focus()
  } else if (!e.shiftKey && active === last) {
    e.preventDefault()
    first.focus()
  }
}

watch(
  () => props.open,
  (v) => {
    if (v) {
      document.addEventListener('keydown', onKeydown)
      void focusOnOpen()
    } else {
      document.removeEventListener('keydown', onKeydown)
      restoreFocus()
    }
  },
)

onMounted(() => {
  if (props.open) {
    document.addEventListener('keydown', onKeydown)
    void focusOnOpen()
  }
})

onBeforeUnmount(() => {
  document.removeEventListener('keydown', onKeydown)
  // Unmounted while open (for example by a route change): the old focus
  // target is usually gone too, which restoreFocus checks.
  if (props.open) restoreFocus()
})
</script>

<template>
  <Teleport to="body">
    <Transition name="modal">
      <div
        v-if="open"
        class="modal-overlay"
        @click.self="closeOnOverlay && close()"
      >
        <div
          ref="dialog"
          class="modal"
          :style="{ maxWidth: width }"
          role="dialog"
          aria-modal="true"
          :aria-label="title || 'Dialog'"
          tabindex="-1"
          @keydown="onDialogKeydown"
        >
          <header class="modal-head">
            <h3>{{ title }}</h3>
            <button class="modal-close" aria-label="Close" @click="close">✕</button>
          </header>
          <div class="modal-body">
            <slot />
          </div>
          <footer v-if="$slots.footer" class="modal-foot">
            <slot name="footer" />
          </footer>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
/* The dialog container takes focus on open; its own outline adds nothing. */
.modal:focus {
  outline: none;
}
.modal-enter-active, .modal-leave-active {
  transition: opacity var(--dur-fast) var(--ease);
}
.modal-enter-from, .modal-leave-to {
  opacity: 0;
}
.modal-enter-active .modal, .modal-leave-active .modal {
  transition: transform var(--dur-fast) var(--ease);
}
.modal-enter-from .modal, .modal-leave-to .modal {
  transform: translateY(8px) scale(0.99);
}
</style>

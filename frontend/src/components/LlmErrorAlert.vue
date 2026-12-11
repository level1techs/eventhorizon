<script setup lang="ts">
/**
 * Actionable LLM failure alert.
 *
 * The analysis endpoints return a flat `code` (llm_not_configured,
 * llm_unreachable, llm_timeout, llm_http_error, llm_bad_response,
 * llm_empty_response, llm_truncated_response, llm_prompt_too_large).
 * Rendering the raw `detail` alone left users at a dead end, so map each known
 * code to a short explanation plus a link to the Configuration page.
 */
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    message?: string
    code?: string
    detail?: string
    upstreamStatus?: number
  }>(),
  {
    message: '',
    code: '',
    detail: '',
    upstreamStatus: undefined,
  },
)

const emit = defineEmits<{ (e: 'close'): void }>()

const kind = computed(() => {
  switch (props.code) {
    case 'llm_not_configured':
    case 'llm_unreachable':
    case 'llm_timeout':
    case 'llm_http_error':
    case 'llm_bad_response':
    case 'llm_empty_response':
    case 'llm_truncated_response':
    case 'llm_prompt_too_large':
      return props.code
    default:
      return 'other'
  }
})

const text = computed(() => {
  switch (kind.value) {
    case 'llm_not_configured':
      return "LLM analysis isn't configured yet."
    case 'llm_unreachable':
      return 'Could not reach the LLM endpoint. Check that the model server is running and the URL is correct.'
    case 'llm_timeout':
      return 'The LLM took too long to respond.'
    case 'llm_http_error':
      return props.upstreamStatus
        ? `The LLM endpoint returned an error (HTTP ${props.upstreamStatus}).`
        : 'The LLM endpoint returned an error.'
    case 'llm_bad_response':
      return "The LLM returned a response we couldn't parse."
    case 'llm_empty_response':
      return 'The model spent its whole output budget on reasoning and returned no answer. Increase WELC_LLM_MAX_TOKENS or disable thinking on the model server.'
    case 'llm_truncated_response':
      return 'The model ran out of output tokens before finishing. Increase WELC_LLM_MAX_TOKENS or analyze fewer events.'
    case 'llm_prompt_too_large':
      return "The evidence is too large for the model's context window. Analyze fewer events or a shorter time range."
    default:
      return props.message || props.detail || 'LLM analysis failed.'
  }
})

const linkLabel = computed(() =>
  kind.value === 'llm_not_configured'
    ? 'Configure the LLM endpoint →'
    : kind.value === 'llm_unreachable'
      ? 'Check the endpoint →'
      : 'Check the LLM configuration →',
)

function onLinkClick() {
  // The alert lives inside the handoff modal; close it so the Configuration
  // page is not hidden behind a still-open dialog after navigation.
  emit('close')
}
</script>

<template>
  <div class="alert alert-error" role="alert" style="margin: 0">
    <template v-if="kind === 'other'">{{ text }}</template>
    <template v-else>
      <template v-if="kind === 'llm_not_configured'">
        <strong>{{ text }}</strong>
        <strong style="margin-left: 6px">
          <RouterLink to="/config" @click="onLinkClick">{{ linkLabel }}</RouterLink>
        </strong>
        <div class="muted" style="margin-top: 6px; font-size: 0.76rem">
          Set an OpenAI-compatible endpoint in Configuration, or preset one in the collector's .env.
        </div>
      </template>
      <template v-else>
        {{ text }}
        <RouterLink to="/config" style="margin-left: 6px" @click="onLinkClick">{{ linkLabel }}</RouterLink>
      </template>
    </template>
  </div>
</template>

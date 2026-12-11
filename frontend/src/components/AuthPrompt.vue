<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import Modal from '@/components/Modal.vue'
import Tabs from '@/components/Tabs.vue'
import { UnauthorizedError, validateCredential } from '@/api'
import { basicHeader, bearerHeader, credentialKind, storeBasic, storeToken } from '@/utils/auth'

const props = withDefaults(
  defineProps<{
    open: boolean
    /** Accepted schemes from the collector's 401 body; null when unknown. */
    schemes?: string[] | null
    /** True when the collector rejected the credential stored in this browser. */
    rejected?: boolean
  }>(),
  {
    schemes: null,
    rejected: false,
  },
)

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'saved'): void
}>()

const ALL_TABS = [
  { key: 'token', label: 'Token' },
  { key: 'basic', label: 'User / Password' },
]

// With exactly one accepted scheme only that tab is offered. A missing or
// unrecognised list (older collector, a proxy's own 401) shows both.
const tabs = computed(() => {
  const schemes = props.schemes ?? []
  const allowed = ALL_TABS.filter(
    (tab) => schemes.includes(tab.key === 'token' ? 'bearer' : 'basic'),
  )
  return allowed.length > 0 ? allowed : ALL_TABS
})

const mode = ref('token')
const token = ref('')
const user = ref('')
const password = ref('')
const error = ref('')
const verifying = ref(false)

// Bumped on every open and submit, so a check that finishes after the dialog
// was closed or reopened stores nothing.
let attempt = 0

function preferredMode(): string {
  const keys = tabs.value.map((tab) => tab.key)
  if (keys.length === 1) return keys[0]
  return credentialKind.value === 'basic' ? 'basic' : 'token'
}

watch(
  () => props.open,
  (open) => {
    attempt += 1
    verifying.value = false
    if (open) {
      error.value = ''
      token.value = ''
      password.value = ''
      mode.value = preferredMode()
    }
  },
)

watch(tabs, (list) => {
  if (!list.some((tab) => tab.key === mode.value)) mode.value = list[0].key
})

async function submit() {
  if (verifying.value) return
  error.value = ''
  // Check and store exactly the same values, even if the form changes while
  // the check is running.
  const submitted = {
    mode: mode.value,
    token: token.value,
    user: user.value,
    password: password.value,
  }
  const header =
    submitted.mode === 'basic'
      ? basicHeader(submitted.user, submitted.password)
      : bearerHeader(submitted.token)
  if (!header) {
    error.value = submitted.mode === 'basic' ? 'Enter the admin username.' : 'Enter the admin token.'
    return
  }

  const current = ++attempt
  verifying.value = true
  try {
    await validateCredential(header)
    if (current !== attempt || !props.open) return
    if (submitted.mode === 'basic') storeBasic(submitted.user, submitted.password)
    else storeToken(submitted.token)
    emit('saved')
  } catch (err) {
    if (current !== attempt) return
    if (err instanceof UnauthorizedError) {
      error.value = 'The collector rejected this credential. Nothing was saved.'
    } else {
      const reason = err instanceof Error ? err.message : String(err)
      error.value = `Could not check the credential with the collector, so nothing was saved: ${reason}`
    }
  } finally {
    if (current === attempt) verifying.value = false
  }
}
</script>

<template>
  <Modal :open="open" title="Administrator sign-in" width="560px" @close="$emit('close')">
    <div v-if="rejected" class="alert alert-warn" style="margin: 0 0 12px">
      The collector rejected the credential stored in this browser. Enter the current one.
    </div>

    <p v-if="mode === 'token'" style="margin-top: 0">
      Use the token in the <code class="mono">admin_token</code> file in the collector's data
      directory (<code class="mono">/data/admin_token</code> in the container image):
      <code class="mono">docker compose exec eventhorizon cat /data/admin_token</code>. If you set
      <code class="mono">WELC_ADMIN_TOKEN</code> yourself, use that value instead.
    </p>
    <p v-else style="margin-top: 0">
      Use the <code class="mono">WELC_ADMIN_USER</code> and
      <code class="mono">WELC_ADMIN_PASSWORD</code> values configured on the collector.
    </p>
    <p class="muted" style="font-size: 0.78rem">
      The credential is checked with the collector before it is saved. It is stored only in this
      browser (localStorage) and sent as an <code class="mono">Authorization</code> header. The live
      event feed is the one exception: the browser's <code class="mono">EventSource</code> API cannot
      set headers, so the credential is passed in that request's URL (and stripped from the
      collector's logs). Public endpoints (ingest, health, helper scripts, TLS info, CA download)
      keep working without it.
    </p>

    <Tabs v-if="tabs.length > 1" v-model="mode" :tabs="tabs" />

    <form class="stack" style="gap: 12px" @submit.prevent="submit">
      <div v-if="mode === 'token'" class="field">
        <label for="auth-token">Admin token</label>
        <input
          id="auth-token"
          v-model="token"
          type="password"
          autocomplete="off"
          placeholder="Admin token"
          data-autofocus
        />
      </div>

      <div v-else class="form-grid">
        <div class="field">
          <label for="auth-user">Username</label>
          <input
            id="auth-user"
            v-model="user"
            type="text"
            autocomplete="username"
            placeholder="admin"
            data-autofocus
          />
        </div>
        <div class="field">
          <label for="auth-password">Password</label>
          <input
            id="auth-password"
            v-model="password"
            type="password"
            autocomplete="current-password"
            placeholder="WELC_ADMIN_PASSWORD value"
          />
        </div>
      </div>

      <div v-if="error" class="alert alert-error" role="alert" style="margin: 0">{{ error }}</div>

      <div class="form-actions" style="margin-top: 4px">
        <button type="submit" class="btn btn-primary" :disabled="verifying">
          <span v-if="verifying" class="spinner sm"></span>
          {{ verifying ? 'Checking…' : 'Sign in' }}
        </button>
        <button type="button" class="btn btn-ghost" @click="$emit('close')">Cancel</button>
      </div>
    </form>
  </Modal>
</template>

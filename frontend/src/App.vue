<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiClientError, getConfig, getPublicHealth, UnauthorizedError } from '@/api'
import type { PublicHealthResponse } from '@/types'
import { usePollWhileVisible } from '@/composables/usePollWhileVisible'
import { useEventStream } from '@/composables/useSse'
import { timezone } from '@/composables/useTimezone'
import AuthPrompt from '@/components/AuthPrompt.vue'
import { clearCredentials, credentialKind } from '@/utils/auth'

const route = useRoute()

/**
 * Where this tab stands with the collector's admin API:
 * - unknown: the bootstrap config request has not succeeded yet;
 * - signed-in: admin requests work (a valid credential, or auth is off);
 * - signed-out: an admin request got a 401; the sign-in prompt is open;
 * - dismissed: the prompt was cancelled; a banner offers Sign in, and later
 *   401s from background requests no longer reopen the prompt.
 */
type Session = 'unknown' | 'signed-in' | 'signed-out' | 'dismissed'

const health = ref<PublicHealthResponse | null>(null)
// Why the last health check failed: 'unreachable' (no answer from the
// collector) or 'degraded' (it answered with an error status).
const healthFailure = ref<'' | 'unreachable' | 'degraded'>('')
const healthDetail = ref('')
const bootError = ref('')
const bootFailed = ref(false)
const session = ref<Session>('unknown')
const sidebarOpen = ref(false)
const showAuthPrompt = ref(false)
const authSchemes = ref<string[] | null>(null)
const credentialRejected = ref(false)
// /docs is off by default; without it the link fell through to the SPA and
// opened another Dashboard tab. Shown only when the collector says it serves it.
const apiDocsEnabled = ref(false)

const stream = useEventStream()

const navItems = [
  { to: '/', label: 'Dashboard', icon: 'M3 12l9-9 9 9M5 10v10a1 1 0 001 1h4v-6h4v6h4a1 1 0 001-1V10' },
  { to: '/events', label: 'Event Log', icon: 'M4 6h16M4 12h16M4 18h10' },
  { to: '/computers', label: 'Computers', icon: 'M3 7a2 2 0 012-2h14a2 2 0 012 2v10a2 2 0 01-2 2H5a2 2 0 01-2-2V7zm4 1v2m4-2v2' },
  { to: '/findings', label: 'Findings', icon: 'M12 3l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V7l7-4zm-3.5 8l2.5 2.5 4.5-4.5' },
  { to: '/benign', label: 'Baselines', icon: 'M12 3l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V7l7-4zm0 5v5m0 3h.01' },
  { to: '/iocs', label: 'IOC', icon: 'M12 2l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-4zm0 5a2 2 0 100 4 2 2 0 000-4z' },
  { to: '/config', label: 'Configuration', icon: 'M12 15a3 3 0 100-6 3 3 0 000 6zm8-3a8 8 0 01-1.1 4l1.6 1.2-2 3.4-1.9-.8a8 8 0 01-3.4 2l-.3 2h-4l-.3-2a8 8 0 01-3.4-2l-1.9.8-2-3.4L4.1 16A8 8 0 013 12a8 8 0 011.1-4l-1.6-1.2 2-3.4 1.9.8a8 8 0 013.4-2L10 0h4l.3 2a8 8 0 013.4 2l1.9-.8 2 3.4L19.9 8a8 8 0 011.1 4z' },
]

const signedOut = computed(() => session.value === 'signed-out' || session.value === 'dismissed')

// "Sign out" only while the session works. A stored credential that the
// collector rejected is offered as "Forget" in the signed-out banner.
const canSignOut = computed(() => credentialKind.value !== null && !signedOut.value)

const feedBadge = computed(() => {
  // A signed-out tab has no feed by design; that is not a fault.
  if (signedOut.value || stream.state.value === 'unauthorized') {
    return { cls: 'warn', text: 'SIGN IN' }
  }
  switch (stream.state.value) {
    case 'open':
      return { cls: 'ok', text: 'LIVE' }
    case 'connecting':
      return { cls: 'info', text: 'CONNECTING' }
    case 'reconnecting':
      return { cls: 'warn', text: 'RECONNECTING' }
    case 'paused':
      return { cls: 'info', text: 'PAUSED' }
    case 'idle':
      return bootFailed.value ? { cls: 'err', text: 'OFFLINE' } : { cls: 'info', text: 'CHECKING…' }
    default:
      return { cls: 'err', text: 'OFFLINE' }
  }
})

const healthText = computed(() => {
  if (healthFailure.value === 'unreachable') return 'API UNREACHABLE'
  if (healthFailure.value === 'degraded') return 'DEGRADED'
  if (!health.value) return 'CHECKING…'
  return String(health.value.status || 'unknown').toUpperCase()
})
const healthCls = computed(() => {
  if (healthFailure.value === 'unreachable') return 'err'
  if (healthFailure.value === 'degraded') return 'warn'
  if (!health.value) return 'info'
  return health.value.status === 'ok' ? 'ok' : 'warn'
})
const healthTitle = computed(() => healthDetail.value || health.value?.status || '')

let bootstrapping = false

function promptSignIn(schemes?: string[] | null) {
  if (schemes && schemes.length > 0) authSchemes.value = schemes
  credentialRejected.value = credentialKind.value !== null
  session.value = 'signed-out'
  showAuthPrompt.value = true
}

/** Any 401 from an admin request; api/index.ts announces each one. */
function onUnauthorized(event: Event) {
  // After Cancel the banner is enough: background requests that keep
  // getting 401s must not reopen the prompt again and again.
  if (session.value === 'dismissed') return
  const detail = (event as CustomEvent<{ schemes?: string[] } | null>).detail
  promptSignIn(detail?.schemes)
}

/** An explicit request: the banner, or "Update credential" on Configuration. */
function openSignIn() {
  if (signedOut.value) session.value = 'signed-out'
  showAuthPrompt.value = true
}

/** Cancel, Escape or a click outside the dialog. */
function onAuthClosed() {
  showAuthPrompt.value = false
  if (session.value === 'signed-out') session.value = 'dismissed'
}

function onAuthSaved() {
  showAuthPrompt.value = false
  // Reload config and re-run every view's initial fetch with the new credential.
  window.location.reload()
}

function signOut() {
  clearCredentials()
  window.location.reload()
}

/**
 * The COLLECTOR pill reads the anonymous health check: a cheap database
 * probe, where the authenticated one would also probe the LLM endpoint.
 */
async function refreshHealth() {
  try {
    health.value = await getPublicHealth()
    healthFailure.value = ''
    healthDetail.value = ''
  } catch (err) {
    health.value = null
    // Only a missing answer means unreachable. A 503 from the collector
    // (database failure) is degraded; a 502 or 504 from a proxy in front
    // of it means the collector itself did not answer.
    const status = err instanceof ApiClientError ? err.status : 0
    healthFailure.value = status === 0 || status === 502 || status === 504 ? 'unreachable' : 'degraded'
    healthDetail.value = status ? `HTTP ${status}` : err instanceof Error ? err.message : String(err)
  }
}

function onHealthTick() {
  void refreshHealth()
  // A bootstrap that failed for any reason but a 401 (collector restarting,
  // network blip) is retried, so the live feed still starts without a reload.
  if (session.value === 'unknown' && bootFailed.value) void bootstrapConfig()
}

/**
 * Load the shell's config (display timezone) and work out the auth state.
 *
 * This runs after the shell is already on screen. A 401 opens the sign-in
 * prompt; any other failure leaves the shell usable and surfaces a dismissible
 * banner. It must never gate rendering: a first-time visitor with no stored
 * credential is expected to get a 401 here.
 *
 * The live feed opens only after this succeeds. A signed-out tab therefore
 * never sends an unauthenticated stream request, which on a basic-only
 * collector would draw a Basic challenge (EventSource cannot opt out of the
 * browser's own credential dialog).
 */
async function bootstrapConfig() {
  if (bootstrapping) return
  bootstrapping = true
  try {
    const config = await getConfig()
    timezone.value = config.timezone || 'UTC'
    apiDocsEnabled.value = config.api_docs_enabled === true
    bootError.value = ''
    bootFailed.value = false
    session.value = 'signed-in'
    stream.start()
  } catch (err) {
    if (err instanceof UnauthorizedError) {
      bootFailed.value = false
      promptSignIn(err.schemes)
      return
    }
    bootFailed.value = true
    const detail = err instanceof Error ? err.message : String(err)
    bootError.value = `Could not load collector configuration: ${detail}`
  } finally {
    bootstrapping = false
  }
}

onMounted(() => {
  window.addEventListener('eh:unauthorized', onUnauthorized)
  window.addEventListener('eh:show-auth', openSignIn)
  // The shell is rendered unconditionally. Auth/config detection and health
  // polling run in the background so neither a 401 nor a down API can blank
  // the page; a no-credential visitor gets the sign-in prompt over the shell.
  void bootstrapConfig()
  void refreshHealth()
})

// Every 30 s while the tab is visible, and once when it becomes visible.
usePollWhileVisible(onHealthTick, 30000)

onBeforeUnmount(() => {
  window.removeEventListener('eh:unauthorized', onUnauthorized)
  window.removeEventListener('eh:show-auth', openSignIn)
})
</script>

<template>
  <div class="app-shell">
    <aside class="sidebar" :class="{ open: sidebarOpen }">
      <div class="sidebar-brand">
        <img class="brand-logo" src="/brand/logo-mark.svg" alt="" width="32" height="32" aria-hidden="true" />
        <div class="brand-text">
          <span class="brand-name"><span class="brand-event">EVENT</span> <span class="brand-horizon">HORIZON</span><span class="brand-dot">.</span></span>
          <span class="brand-sub">LEVEL1TECHS</span>
        </div>
      </div>

      <nav class="sidebar-nav" aria-label="Primary">
        <RouterLink
          v-for="item in navItems"
          :key="item.to"
          :to="item.to"
          class="nav-item"
          :class="{ active: route.path === item.to || (item.to !== '/' && route.path.startsWith(item.to)) }"
          @click="sidebarOpen = false"
        >
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path :d="item.icon" />
          </svg>
          <span>{{ item.label }}</span>
        </RouterLink>
      </nav>

      <div class="sidebar-foot">
        <div class="foot-row">
          <span class="foot-label">COLLECTOR</span>
          <span class="status-pill" :class="healthCls">{{ healthText }}</span>
        </div>
        <div class="foot-row">
          <span class="foot-label">FEED</span>
          <span class="status-pill" :class="feedBadge.cls">{{ feedBadge.text }}</span>
        </div>
        <p class="foot-note">Observation-only.</p>
        <div class="sidebar-foot-actions">
          <button v-if="canSignOut" class="btn btn-ghost btn-sm" @click="signOut">Sign out</button>
          <a v-if="apiDocsEnabled" class="btn btn-ghost btn-sm" href="/docs" target="_blank" rel="noopener">API Docs</a>
        </div>
      </div>
    </aside>

    <div v-if="sidebarOpen" class="sidebar-scrim" @click="sidebarOpen = false"></div>

    <div class="main-col">
      <header class="topbar">
        <button class="btn btn-ghost menu-toggle" aria-label="Toggle navigation" @click="sidebarOpen = !sidebarOpen">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <path d="M4 6h16M4 12h16M4 18h16" />
          </svg>
        </button>

        <div class="topbar-title">
          <span class="eyebrow">LEVEL1TECHS</span>
          <h1 class="page-title">{{ route.meta.title ?? 'Event Horizon' }}</h1>
        </div>

        <div class="topbar-right">
          <button v-if="canSignOut" class="btn btn-ghost" title="Clear the stored admin credential" @click="signOut">
            Sign out
          </button>
          <a v-if="apiDocsEnabled" class="btn btn-ghost" href="/docs" target="_blank" rel="noopener">API Docs</a>
          <span class="status-pill" :class="healthCls" :title="healthTitle">
            {{ healthText }}
          </span>
        </div>
      </header>

      <main class="main-content">
        <div v-if="session === 'dismissed'" class="alert alert-warn row" role="status">
          <span class="grow">
            {{ credentialRejected ? 'The collector rejected the credential stored in this browser.' : 'You are not signed in.' }}
            Admin pages stay empty until you sign in.
          </span>
          <button type="button" class="btn btn-primary btn-sm" @click="openSignIn">Sign in</button>
          <button v-if="credentialKind" type="button" class="btn btn-ghost btn-sm" @click="signOut">
            Forget stored credential
          </button>
        </div>

        <div v-if="bootError" class="alert alert-warn row" role="status">
          <span class="grow">{{ bootError }}</span>
          <button type="button" class="btn btn-ghost btn-sm" @click="bootError = ''">Dismiss</button>
        </div>

        <!-- Keyed by path, not by full path: a different record
             (/events/1 -> /events/2) gets a fresh page instance, so nothing
             of the previous record survives, while a query-only change on
             the same page keeps the instance and its state. -->
        <RouterView v-slot="{ Component, route: viewRoute }">
          <Transition name="fade" mode="out-in">
            <component :is="Component" :key="viewRoute.path" />
          </Transition>
        </RouterView>
      </main>

      <footer class="app-footer">
        <span class="foot-brand">EVENT HORIZON</span>
        <span class="foot-sep">·</span>
        <a href="https://www.level1techs.com" target="_blank" rel="noopener">Level1Techs</a>
        <span class="foot-sep">·</span>
        <a href="https://github.com/level1techs" target="_blank" rel="noopener">GitHub</a>
        <span class="foot-spacer"></span>
        <span class="foot-note">Observation-only.</span>
      </footer>
    </div>

    <AuthPrompt
      :open="showAuthPrompt"
      :schemes="authSchemes"
      :rejected="credentialRejected"
      @close="onAuthClosed"
      @saved="onAuthSaved"
    />
  </div>
</template>

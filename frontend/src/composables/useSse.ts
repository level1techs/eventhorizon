/**
 * The tab's live event feed (/api/v1/events/stream).
 *
 * App.vue owns the one connection (useEventStream) and opens it only once the
 * session is known to work. Views never open a stream of their own: they
 * subscribe to its two signals with useLiveFeed, "new data (count)" and
 * "stream reopened", and refetch what they show. See utils/stream.ts for the
 * connection rules (hidden tabs, backoff, 401).
 */
import { onBeforeUnmount, ref } from 'vue'
import { apiBaseUrl, getConfig, UnauthorizedError } from '@/api'
import { storedBasic, storedToken } from '@/utils/auth'
import {
  createStreamOwner,
  type PageVisibility,
  type StreamConnection,
  type StreamHandlers,
  type StreamState,
} from '@/utils/stream'

type DataListener = (count: number) => void
type ReopenListener = () => void

const dataListeners = new Set<DataListener>()
const reopenListeners = new Set<ReopenListener>()

function sseUrl(): string {
  // EventSource cannot carry an Authorization header, so when an admin
  // credential is stored the collector accepts it on this one route as a
  // query parameter (?token= for bearer, ?basic= for base64 user:pass).
  // URLSearchParams performs the required URL-encoding; the URL is built at
  // connect time so an explicit collector override is honored.
  const params = new URLSearchParams()
  const token = storedToken()
  const basic = storedBasic()
  if (token) {
    params.set('token', token)
  } else if (basic) {
    params.set('basic', basic)
  }
  const query = params.toString()
  return `${apiBaseUrl()}/events/stream${query ? `?${query}` : ''}`
}

function openEventSource(url: string, handlers: StreamHandlers): StreamConnection {
  const source = new EventSource(url)
  source.onopen = () => handlers.open()
  source.onmessage = (event: MessageEvent) => {
    handlers.message(typeof event.data === 'string' ? event.data : '')
  }
  source.onerror = () => handlers.error()
  return { close: () => source.close() }
}

const pageVisibility: PageVisibility = {
  hidden: () => document.hidden,
  subscribe(listener) {
    document.addEventListener('visibilitychange', listener)
    return () => document.removeEventListener('visibilitychange', listener)
  },
}

/**
 * Probe the cheap config endpoint after a stream error. Its 401 also reaches
 * App.vue (the app-wide unauthorized event), which offers the sign-in prompt.
 * Network or server failures count as authorized, so the stream keeps
 * retrying through an outage.
 */
async function sessionAuthorized(): Promise<boolean> {
  try {
    await getConfig()
    return true
  } catch (err) {
    return !(err instanceof UnauthorizedError)
  }
}

/** For App.vue: the tab's one stream connection. */
export function useEventStream() {
  const state = ref<StreamState>('idle')
  const owner = createStreamOwner({
    url: sseUrl,
    connect: openEventSource,
    visibility: pageVisibility,
    authorized: sessionAuthorized,
    onStateChange: (next) => {
      state.value = next
    },
    onData: (count) => {
      for (const listener of [...dataListeners]) listener(count)
    },
    onReopen: () => {
      for (const listener of [...reopenListeners]) listener()
    },
  })
  onBeforeUnmount(() => owner.stop())
  return {
    state,
    /** Open the stream once the session is known to work. */
    start: () => owner.start(),
  }
}

export interface LiveFeedHandlers {
  /**
   * New rows were stored, `count` of them. They may not match the view's
   * filters: refetch instead of adding the count to anything.
   */
  onData?: DataListener
  /** The stream reopened after a gap; rows may have arrived meanwhile. */
  onReopen?: ReopenListener
}

/** For views: receive live-feed signals until the component unmounts. */
export function useLiveFeed(handlers: LiveFeedHandlers): void {
  const { onData, onReopen } = handlers
  if (onData) dataListeners.add(onData)
  if (onReopen) reopenListeners.add(onReopen)
  onBeforeUnmount(() => {
    if (onData) dataListeners.delete(onData)
    if (onReopen) reopenListeners.delete(onReopen)
  })
}

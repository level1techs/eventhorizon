/**
 * Owner of a tab's single live-event connection (GET /api/v1/events/stream).
 *
 * The collector speaks HTTP/1.1, where a browser allows about six
 * connections per host across all of its tabs, so each tab holds exactly one
 * stream and gives it up while nobody is looking:
 * - hidden for longer than `hiddenGraceMs`: the connection closes and a
 *   pending retry is dropped; visible again: it reopens at once, with the
 *   backoff reset. The grace period keeps a quick tab switch from
 *   reconnecting (every reconnect puts the credential in a URL that a
 *   reverse proxy may log);
 * - an error is retried with exponential backoff and jitter, unless the
 *   collector says the session is no longer authorized; then the stream
 *   stays closed until the page reloads, whatever the visibility does;
 * - every open after the first connection attempt (a reconnect, or a reopen
 *   after a hidden pause) is reported through `onReopen`, so views can catch
 *   up on what arrived while the stream was down. The first open is not
 *   reported: the views have just loaded.
 *
 * Messages are refetch signals. Only `count` (rows stored) is read, as
 * `count ?? 1` for collectors that do not send it; descriptive fields and
 * ids are ignored.
 *
 * Everything the owner touches (the EventSource, page visibility, the
 * authorization probe, timers through the globals) is passed in or faked
 * easily, so it can be tested without a browser.
 */

export type StreamState =
  /** Not started yet. */
  | 'idle'
  | 'connecting'
  | 'open'
  /** Waiting to retry after an error. */
  | 'reconnecting'
  /** Closed because the tab is hidden; reopens when it is visible. */
  | 'paused'
  /** Closed for good: the collector rejected the session. */
  | 'unauthorized'
  | 'stopped'

/** Callbacks the owner gives each connection it opens. */
export interface StreamHandlers {
  open(): void
  message(data: string): void
  error(): void
}

export interface StreamConnection {
  close(): void
}

export interface PageVisibility {
  hidden(): boolean
  /** Call `listener` on every visibility change; returns an unsubscribe function. */
  subscribe(listener: () => void): () => void
}

export interface StreamOwnerOptions {
  /** The stream URL, built at connect time so a new credential is picked up. */
  url: () => string
  /** Open a connection (an EventSource in the browser). */
  connect: (url: string, handlers: StreamHandlers) => StreamConnection
  visibility: PageVisibility
  /**
   * Resolves to false when the collector rejects the session (a 401). An
   * EventSource reports a 401 and a dropped connection the same way, so this
   * is asked after every error before retrying.
   */
  authorized: () => Promise<boolean>
  onStateChange?: (state: StreamState) => void
  /** New rows were stored: the count from an `event` message. */
  onData?: (count: number) => void
  /** The stream opened again after a gap; data may have been missed. */
  onReopen?: () => void
  initialDelayMs?: number
  maxDelayMs?: number
  hiddenGraceMs?: number
  random?: () => number
}

export interface StreamOwner {
  /** Open the stream. Call once, after the session is known to work. */
  start(): void
  /** Close the stream for good and release every timer and listener. */
  stop(): void
  state(): StreamState
}

/** Rows stored according to an `event` message's data: `count ?? 1`. */
export function signalCount(data: unknown): number {
  const count =
    data !== null && typeof data === 'object' ? (data as { count?: unknown }).count : undefined
  if (typeof count === 'number' && Number.isFinite(count)) return Math.max(0, Math.floor(count))
  return 1
}

export function createStreamOwner(options: StreamOwnerOptions): StreamOwner {
  const initialDelay = options.initialDelayMs ?? 1000
  const maxDelay = options.maxDelayMs ?? 30000
  const hiddenGrace = options.hiddenGraceMs ?? 45000
  const random = options.random ?? Math.random

  let current: StreamState = 'idle'
  let connection: StreamConnection | null = null
  // Bumped whenever a connection is dropped, so late callbacks from it, or
  // from the authorization probe that followed its error, are ignored.
  let generation = 0
  let connects = 0
  let delay = initialDelay
  let retryTimer: ReturnType<typeof setTimeout> | null = null
  let graceTimer: ReturnType<typeof setTimeout> | null = null
  let unsubscribe: (() => void) | null = null

  function setState(next: StreamState): void {
    if (current === next) return
    current = next
    options.onStateChange?.(next)
  }

  function running(): boolean {
    return current !== 'idle' && current !== 'stopped' && current !== 'unauthorized'
  }

  function clearRetry(): void {
    if (retryTimer !== null) {
      clearTimeout(retryTimer)
      retryTimer = null
    }
  }

  function clearGrace(): void {
    if (graceTimer !== null) {
      clearTimeout(graceTimer)
      graceTimer = null
    }
  }

  function dropConnection(): void {
    generation += 1
    const old = connection
    connection = null
    old?.close()
  }

  function connect(): void {
    clearRetry()
    dropConnection()
    const gen = generation
    connects += 1
    setState('connecting')
    try {
      connection = options.connect(options.url(), {
        open: () => {
          if (gen === generation) handleOpen()
        },
        message: (data) => {
          if (gen === generation) handleMessage(data)
        },
        error: () => {
          if (gen === generation) handleError()
        },
      })
    } catch {
      connection = null
      scheduleRetry()
    }
  }

  function handleOpen(): void {
    delay = initialDelay
    setState('open')
    if (connects > 1) options.onReopen?.()
  }

  function handleMessage(raw: string): void {
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      return
    }
    if (parsed === null || typeof parsed !== 'object') return
    const message = parsed as { type?: unknown; data?: unknown }
    if (message.type !== 'event') return
    // Collectors before this release also published batches that stored
    // nothing (count 0); those are not news.
    const count = signalCount(message.data)
    if (count > 0) options.onData?.(count)
  }

  function handleError(): void {
    dropConnection()
    setState('reconnecting')
    const gen = generation
    void options.authorized().then(
      (ok) => {
        if (gen !== generation || current !== 'reconnecting') return
        if (ok) scheduleRetry()
        else becomeUnauthorized()
      },
      () => {
        if (gen === generation && current === 'reconnecting') scheduleRetry()
      },
    )
  }

  function scheduleRetry(): void {
    clearRetry()
    setState('reconnecting')
    delay = Math.min(delay * 1.8, maxDelay)
    const wait = delay * (0.85 + random() * 0.3)
    retryTimer = setTimeout(() => {
      retryTimer = null
      connect()
    }, wait)
  }

  function becomeUnauthorized(): void {
    clearRetry()
    clearGrace()
    dropConnection()
    unsubscribe?.()
    unsubscribe = null
    setState('unauthorized')
  }

  function pauseWhileHidden(): void {
    graceTimer = null
    if (!running() || current === 'paused' || !options.visibility.hidden()) return
    clearRetry()
    dropConnection()
    setState('paused')
  }

  function onVisibilityChange(): void {
    if (!running()) return
    if (options.visibility.hidden()) {
      if (graceTimer === null && current !== 'paused') {
        graceTimer = setTimeout(pauseWhileHidden, hiddenGrace)
      }
      return
    }
    clearGrace()
    if (current === 'paused') {
      delay = initialDelay
      connect()
    }
  }

  return {
    start() {
      if (current !== 'idle') return
      unsubscribe = options.visibility.subscribe(onVisibilityChange)
      connect()
      if (options.visibility.hidden()) {
        graceTimer = setTimeout(pauseWhileHidden, hiddenGrace)
      }
    },
    stop() {
      clearRetry()
      clearGrace()
      dropConnection()
      unsubscribe?.()
      unsubscribe = null
      setState('stopped')
    },
    state: () => current,
  }
}

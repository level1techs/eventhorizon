/**
 * Admin credential storage for the Event Horizon UI.
 *
 * Two forms are supported, matching the backend's auth modes:
 *   - `eh_admin_token`  — a bearer token (WELC_ADMIN_TOKEN)
 *   - `eh_basic`        — base64("user:password") (WELC_ADMIN_USER/PASSWORD)
 *
 * The credential is only ever stored in localStorage. API requests send it as
 * an Authorization header; the one exception is the live event feed
 * (/api/v1/events/stream), where the browser EventSource API cannot set
 * headers, so useSse appends the credential to the URL instead. The backend
 * accepts it on that route only and strips it before writing access logs.
 * Clearing the credential is always an explicit user action.
 */
import { ref } from 'vue'

export const ADMIN_TOKEN_KEY = 'eh_admin_token'
export const BASIC_KEY = 'eh_basic'

export type CredentialKind = 'token' | 'basic'

function read(key: string): string {
  try {
    return localStorage.getItem(key) ?? ''
  } catch {
    return ''
  }
}

function write(key: string, value: string): void {
  try {
    if (value) localStorage.setItem(key, value)
    else localStorage.removeItem(key)
  } catch {
    /* storage unavailable */
  }
}

function remove(key: string): void {
  try {
    localStorage.removeItem(key)
  } catch {
    /* storage unavailable */
  }
}

function toBase64(value: string): string {
  const bytes = new TextEncoder().encode(value)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

export function storedToken(): string {
  return read(ADMIN_TOKEN_KEY).trim()
}

export function storedBasic(): string {
  return read(BASIC_KEY).trim()
}

/** Which credential form is present. Token wins if both somehow exist. */
export function storedCredentialKind(): CredentialKind | null {
  if (storedToken()) return 'token'
  if (storedBasic()) return 'basic'
  return null
}

/** Reactive view of the stored credential (updated by the helpers below). */
export const credentialKind = ref<CredentialKind | null>(storedCredentialKind())

// One builder per scheme. Sign-in validation and storage both go through
// these, so the credential that was checked is exactly the one that is
// stored: the token and the user name are trimmed, the password is not.

/** The token as it is stored, or '' when it is blank. */
function normalizedToken(token: string): string {
  return token.trim()
}

/** base64("user:password") as it is stored, or '' without a user name. */
function encodedBasic(user: string, password: string): string {
  const username = user.trim()
  return username ? toBase64(`${username}:${password}`) : ''
}

/** Authorization header for a bearer token, or null when it is blank. */
export function bearerHeader(token: string): string | null {
  const value = normalizedToken(token)
  return value ? `Bearer ${value}` : null
}

/** Authorization header for a user and password, or null without a user name. */
export function basicHeader(user: string, password: string): string | null {
  const value = encodedBasic(user, password)
  return value ? `Basic ${value}` : null
}

/** Authorization header value, or null when no credential is stored. */
export function authorizationHeader(): string | null {
  const token = storedToken()
  if (token) return bearerHeader(token)
  const basic = storedBasic()
  if (basic) return `Basic ${basic}`
  return null
}

export function storeToken(token: string): void {
  const value = normalizedToken(token)
  if (!value) return
  remove(BASIC_KEY)
  write(ADMIN_TOKEN_KEY, value)
  credentialKind.value = 'token'
}

export function storeBasic(user: string, password: string): void {
  const value = encodedBasic(user, password)
  if (!value) return
  write(ADMIN_TOKEN_KEY, '')
  write(BASIC_KEY, value)
  credentialKind.value = 'basic'
}

export function clearCredentials(): void {
  remove(ADMIN_TOKEN_KEY)
  remove(BASIC_KEY)
  credentialKind.value = null
}

export function credentialLabel(): string {
  switch (storedCredentialKind()) {
    case 'token':
      return 'bearer token'
    case 'basic':
      return 'user / password'
    default:
      return 'none'
  }
}

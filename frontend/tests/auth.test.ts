import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  authorizationHeader,
  basicHeader,
  bearerHeader,
  clearCredentials,
  storeBasic,
  storeToken,
} from '@/utils/auth'

function base64Utf8(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64')
}

function memoryStorage() {
  const data = new Map<string, string>()
  return {
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => {
      data.set(key, String(value))
    },
    removeItem: (key: string) => {
      data.delete(key)
    },
    clear: () => data.clear(),
  }
}

describe('header builders', () => {
  it('trims a bearer token and rejects a blank one', () => {
    expect(bearerHeader('  abc123  ')).toBe('Bearer abc123')
    expect(bearerHeader('   ')).toBeNull()
  })

  it('keeps a colon in the password', () => {
    expect(basicHeader('admin', 'pa:ss:word')).toBe('Basic ' + base64Utf8('admin:pa:ss:word'))
  })

  it('encodes non-ASCII user names and passwords as UTF-8', () => {
    expect(basicHeader('jürgen', 'pässwört ✓')).toBe('Basic ' + base64Utf8('jürgen:pässwört ✓'))
  })

  it('trims the user name but not the password', () => {
    expect(basicHeader('  admin  ', ' secret ')).toBe('Basic ' + base64Utf8('admin: secret '))
    expect(basicHeader('   ', 'x')).toBeNull()
  })
})

describe('stored credentials', () => {
  beforeEach(() => {
    vi.stubGlobal('localStorage', memoryStorage())
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('stores exactly the bearer credential that was checked', () => {
    storeToken('  tok-123  ')
    expect(authorizationHeader()).toBe(bearerHeader('  tok-123  '))
  })

  it('stores exactly the basic credential that was checked', () => {
    storeBasic(' admin ', ' p:ss ')
    expect(authorizationHeader()).toBe(basicHeader(' admin ', ' p:ss '))
  })

  it('replaces one form with the other and clears both', () => {
    storeToken('tok')
    storeBasic('admin', 'pw')
    expect(authorizationHeader()).toBe(basicHeader('admin', 'pw'))
    clearCredentials()
    expect(authorizationHeader()).toBeNull()
  })
})

// @vitest-environment jsdom
//
// The API client sends channel_family on the event list and the grouped
// view, and reads channel families from the channel list (none from an
// older collector).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { getEventChannels, getEventGroups, getEvents } from '@/api'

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

function answer(body: unknown) {
  const urls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      urls.push(String(url))
      return { ok: true, status: 200, json: async () => body }
    }),
  )
  return urls
}

describe('channel families in the API client', () => {
  beforeEach(() => {
    vi.stubGlobal('localStorage', memoryStorage())
    vi.stubGlobal('sessionStorage', memoryStorage())
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('sends channel_family on the event list and the grouped view', async () => {
    const urls = answer({ items: [], total: 0, groups: [] })
    await getEvents({ source_computer: 'test-host', channel_family: 'session-*.scope' })
    await getEventGroups({ channel_family: 'session-*.scope' })
    expect(urls).toHaveLength(2)
    for (const url of urls) {
      const params = new URL(url, 'http://collector.test').searchParams
      expect(params.get('channel_family')).toBe('session-*.scope')
      expect(params.has('channel')).toBe(false)
    }
  })

  it('reads families and their members from the channel list', async () => {
    answer({
      channels: [{ name: 'kernel', count: 3 }],
      truncated: false,
      families: [
        {
          key: 'session-*.scope',
          label: 'session-*.scope',
          count: 3,
          name_count: 2,
          members: ['session-3.scope', 'session-7.scope'],
        },
      ],
    })
    expect(await getEventChannels()).toEqual({
      names: ['kernel'],
      families: [
        {
          key: 'session-*.scope',
          label: 'session-*.scope',
          count: 3,
          name_count: 2,
          members: ['session-3.scope', 'session-7.scope'],
        },
      ],
    })
  })

  it('reads a channel list without families from an older collector', async () => {
    answer({ channels: [{ name: 'Security', count: 3 }], truncated: false })
    expect(await getEventChannels()).toEqual({ names: ['Security'], families: [] })
  })
})

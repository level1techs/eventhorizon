// @vitest-environment jsdom
//
// CA scope (name constraints) on the Configuration page: readout, reissue
// gating (auto mode, zero enrolled computers, unconstrained CA) and the
// confirm-then-reload flow.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getCaCertUrl: vi.fn(),
  getConfig: vi.fn(),
  getHealth: vi.fn(),
  getStats: vi.fn(),
  getTlsInfo: vi.fn(),
  setTlsCaScope: vi.fn(),
  testLlm: vi.fn(),
  updateConfig: vi.fn(),
}))

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, ...api }
})

import Configuration from '@/views/Configuration.vue'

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

function configResponse() {
  return {
    version: '0.1.15',
    timezone: 'UTC',
    llm: {
      provider: 'openai_compatible',
      endpoint_url: '',
      model_name: '',
      api_key_set: false,
      enabled: false,
      source: 'unset',
      defaults: { endpoint: '', model: '', enabled: false },
    },
    auth: { enabled: false, mode: 'none' },
    retention: { raw_days: 90, important_days: 90 },
    ingest: { token_set: false, max_event_bytes: 1048576, max_batch_bytes: 8388608 },
    component: { version: '0.1.15', uptime_seconds: 120, db_size_bytes: 4096, db_path: '/data/events.db' },
  }
}

function healthResponse() {
  return {
    status: 'ok',
    llm_reachable: null,
    version: '0.1.15',
    uptime_seconds: 120,
    db_size_bytes: 4096,
    checks: [],
  }
}

function tlsResponse(overrides: {
  mode?: string
  enabled?: boolean
  constraints?: string[] | null
  split?: boolean
  sans?: string[]
} = {}) {
  const constraints = overrides.constraints === undefined ? null : overrides.constraints
  return {
    enabled: overrides.enabled ?? true,
    mode: overrides.mode ?? 'auto',
    server: {
      subject: 'CN=collector.example.lan',
      sans:
        overrides.sans ?? [
          'DNS:collector.example.lan',
          'DNS:eventhorizon',
          'DNS:localhost',
          'IP:127.0.0.1',
        ],
      not_after: '2027-12-22T00:00:00Z',
      days_remaining: 365,
      fingerprint: 'AA:'.repeat(31) + 'AA',
      constrained: constraints !== null,
    },
    ca: {
      subject: 'CN=Event Horizon Collector CA',
      sans: [],
      not_after: '2036-12-22T00:00:00Z',
      days_remaining: 3650,
      fingerprint: 'BB:'.repeat(31) + 'BB',
      constraints,
      split: overrides.split ?? true,
      client_sha1: 'CC'.repeat(20),
      client_sha256: 'DD:'.repeat(31) + 'DD',
      pem_url: '/api/v1/config/ca-cert',
    },
  }
}

let wrapper: ReturnType<typeof mount> | null = null

async function mountPage() {
  wrapper = mount(Configuration, {
    global: {
      stubs: {
        RouterLink: { template: '<a><slot /></a>' },
      },
    },
  })
  await flushPromises()
  return wrapper
}

function scopeButton(w: ReturnType<typeof mount>) {
  return w.findAll('button').find((b) => b.text().includes('Set CA scope'))
}

describe('Configuration CA scope', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal('localStorage', memoryStorage())
    api.getCaCertUrl.mockReturnValue('/api/v1/config/ca-cert')
    api.getConfig.mockResolvedValue(configResponse())
    api.getHealth.mockResolvedValue(healthResponse())
    api.getStats.mockResolvedValue({ total_computers: 0, computers: 0 })
    api.getTlsInfo.mockResolvedValue(tlsResponse())
    api.setTlsCaScope.mockResolvedValue({
      status: 'ok',
      restart_required: false,
      ca: tlsResponse({ constraints: ['collector.example.lan', 'eventhorizon', 'localhost'] }).ca,
    })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = null
    vi.restoreAllMocks()
  })

  it('shows an unconstrained readout and a prefilled DNS-only field at zero devices', async () => {
    const w = await mountPage()
    expect(api.getStats).toHaveBeenCalledTimes(1)
    expect(w.text()).toContain('Unconstrained')
    const input = w.find('#ca-scope-domains').element as HTMLInputElement
    expect(input.value).toBe('collector.example.lan, eventhorizon, localhost')
    expect(scopeButton(w)).toBeTruthy()
  })

  it('is read-only with an explanation when computers are enrolled', async () => {
    api.getStats.mockResolvedValue({ total_computers: 3, computers: 3 })
    const w = await mountPage()
    expect(w.find('#ca-scope-domains').exists()).toBe(false)
    expect(scopeButton(w)).toBeUndefined()
    expect(w.text()).toContain('reissue is only possible with no devices enrolled')
    expect(w.text()).toContain('(3 enrolled)')
  })

  it('shows the constraint list read-only when the CA is already constrained', async () => {
    api.getTlsInfo.mockResolvedValue(
      tlsResponse({ constraints: ['collector.example.lan', 'eventhorizon', 'localhost'] }),
    )
    const w = await mountPage()
    expect(w.text()).toContain('Constrained to: collector.example.lan, eventhorizon, localhost')
    expect(w.find('#ca-scope-domains').exists()).toBe(false)
    expect(scopeButton(w)).toBeUndefined()
  })

  it('does not offer reissue outside auto mode', async () => {
    api.getTlsInfo.mockResolvedValue(tlsResponse({ mode: 'provided' }))
    const w = await mountPage()
    expect(scopeButton(w)).toBeUndefined()
    expect(w.text()).toContain('WELC_TLS_MODE=auto')
  })

  it('does nothing when the confirmation is cancelled', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false)
    const w = await mountPage()
    await scopeButton(w)!.trigger('click')
    await flushPromises()
    expect(api.setTlsCaScope).not.toHaveBeenCalled()
  })

  it('sends the domains, reloads TLS and reports restart_required', async () => {
    const constrained = tlsResponse({
      constraints: ['collector.example.lan', 'eventhorizon', 'localhost'],
    })
    api.getTlsInfo.mockResolvedValueOnce(tlsResponse()).mockResolvedValue(constrained)
    api.setTlsCaScope.mockResolvedValue({
      status: 'ok',
      restart_required: true,
      ca: constrained.ca,
    })
    const w = await mountPage()
    await scopeButton(w)!.trigger('click')
    await flushPromises()
    expect(window.confirm).toHaveBeenCalledTimes(1)
    expect(api.setTlsCaScope).toHaveBeenCalledWith([
      'collector.example.lan',
      'eventhorizon',
      'localhost',
    ])
    expect(api.getTlsInfo).toHaveBeenCalledTimes(2)
    expect(w.text()).toContain(
      'Constrained to: collector.example.lan, eventhorizon, localhost',
    )
    expect(w.text()).toContain('Restart the collector')
  })
})

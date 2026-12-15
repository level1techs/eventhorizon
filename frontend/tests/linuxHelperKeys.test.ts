// @vitest-environment jsdom
//
// Per-machine ingest keys on the Linux Helper page: list, reveal toggle,
// machine column, delete confirmation, and the mint-then-embed generate flow.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const api = vi.hoisted(() => ({
  getComputers: vi.fn(),
  getIngestKeys: vi.fn(),
  getLinuxHelper: vi.fn(),
  getSetupVerification: vi.fn(),
  createIngestKey: vi.fn(),
  deleteIngestKey: vi.fn(),
}))

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, ...api }
})

import { UnauthorizedError } from '@/api'
import LinuxHelper from '@/views/LinuxHelper.vue'

const KEY_ONE = {
  id: 1,
  key: 'ehk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  computer: 'laptop-01',
  created_at: '2026-12-15 15:00:00',
  last_used_at: '2026-12-15 15:02:00',
}

const KEY_TWO = {
  id: 2,
  key: 'ehk_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
  computer: null,
  created_at: '2026-12-15 15:05:00',
  last_used_at: null,
}

const KEY_NEW = {
  id: 7,
  key: 'ehk_NEWNEWNEWNEWNEWNEWNEWNEWNEWNEWNEWNEWNEWNEW',
  computer: null,
  created_at: '2026-12-15 15:10:00',
  last_used_at: null,
}

function listResponse(items: typeof KEY_ONE[], envTokenSet = true) {
  return { items, total: items.length, env_token_set: envTokenSet }
}

function linuxResponse(overrides: Record<string, unknown> = {}) {
  return {
    script: '#!/bin/bash\necho configured\n',
    filename: 'event-horizon-configure-linux.sh',
    computer: '',
    profile: 'baseline',
    ingest_url: 'http://localhost:8000/api/v1/events/ingest',
    token: KEY_NEW.key,
    token_required: true,
    token_delivery: 'embedded',
    instructions: [],
    key_id: KEY_NEW.id,
    ...overrides,
  }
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

let wrapper: ReturnType<typeof mount> | null = null

async function mountPage() {
  wrapper = mount(LinuxHelper)
  await flushPromises()
  return wrapper
}

function keyInputs(w: ReturnType<typeof mount>) {
  return w.findAll('input.ingest-key-input')
}

function panelByTitle(w: ReturnType<typeof mount>, title: string) {
  const panel = w.findAll('section.panel').find((p) => p.find('h2').text() === title)
  if (!panel) throw new Error(`panel ${title} not found`)
  return panel
}

function buttonIn(row: ReturnType<typeof mount>, text: string) {
  const button = row.findAll('button').find((b) => b.text() === text)
  if (!button) throw new Error(`button ${text} not found`)
  return button
}

describe('Linux Helper ingest keys', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal('localStorage', memoryStorage())
    api.getComputers.mockResolvedValue({ items: [], total: 0 })
    api.getSetupVerification.mockResolvedValue({ computer: '', found: false, steps: [] })
    api.getIngestKeys.mockResolvedValue(listResponse([KEY_ONE, KEY_TWO]))
    api.getLinuxHelper.mockResolvedValue(linuxResponse())
    api.createIngestKey.mockResolvedValue({ status: 'ok', ...KEY_NEW })
    api.deleteIngestKey.mockResolvedValue({ status: 'ok' })
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = null
    vi.restoreAllMocks()
  })

  it('renders the key list with machine, unused state and a masked key input', async () => {
    const w = await mountPage()
    expect(api.getIngestKeys).toHaveBeenCalledTimes(1)
    const rows = w.findAll('tbody tr')
    expect(rows).toHaveLength(2)
    expect(rows[0].text()).toContain('laptop-01')
    expect(rows[0].text()).not.toContain('Not used yet')
    expect(rows[1].text()).toContain('Not used yet')
    expect(rows[1].text()).toContain('—')

    const inputs = keyInputs(w)
    expect(inputs).toHaveLength(2)
    const first = inputs[0].element as HTMLInputElement
    expect(first.type).toBe('password')
    expect(first.readOnly).toBe(true)
    expect(first.value).toBe(KEY_ONE.key)
    expect(first.getAttribute('autocomplete')).toBe('off')
    expect(first.getAttribute('spellcheck')).toBe('false')
  })

  it('shows the shared-token warning when keys exist and WELC_INGEST_TOKEN is unset', async () => {
    api.getIngestKeys.mockResolvedValue(listResponse([KEY_ONE], false))
    const w = await mountPage()
    expect(w.find('.alert-warn').exists()).toBe(true)
    expect(w.text()).toContain('WELC_INGEST_TOKEN')
    expect(w.text()).toContain('requires a token for every forwarder')
  })

  it('warns when keys exist and a Linux computer has no matching key', async () => {
    api.getComputers.mockResolvedValue({
      items: [
        { id: 1, hostname: 'laptop-01', os: 'linux' },
        { id: 2, hostname: 'server-01', os: 'linux' },
        { id: 3, hostname: 'WIN-01', os: 'windows' },
      ],
      total: 3,
    })
    api.getIngestKeys.mockResolvedValue(listResponse([KEY_ONE]))
    const w = await mountPage()
    const panel = panelByTitle(w, 'Ingest keys')
    const warning = panel
      .findAll('.alert-warn')
      .find((node) => node.text().includes('Pre-existing computers'))
    expect(warning).toBeTruthy()
    const text = warning!.text().replace(/\s+/g, ' ')
    expect(text).toContain(
      "Pre-existing computers don't have a key configured. They will also need to have their script re-generated to use a key.",
    )
    expect(text).toContain('1 Linux computer(s) with no per-machine key recorded: server-01')
    expect(text).toContain(
      'A newly generated script shows here as unkeyed until the host sends its first event.',
    )
    expect(text).toContain('Windows/WEF machines need no per-machine key')
    expect(text).toContain('WELC_INGEST_TOKEN')
    expect(text).not.toContain('laptop-01')
    expect(text).not.toContain('WIN-01')
  })

  it('does not show the unkeyed warning when every Linux computer has a matching key', async () => {
    api.getComputers.mockResolvedValue({
      items: [{ id: 1, hostname: 'laptop-01', os: 'linux' }],
      total: 1,
    })
    api.getIngestKeys.mockResolvedValue(listResponse([KEY_ONE]))
    const w = await mountPage()
    expect(w.text()).not.toContain("Pre-existing computers don't have a key configured.")
  })

  it('does not show the unkeyed warning when there are no keys', async () => {
    api.getComputers.mockResolvedValue({
      items: [{ id: 2, hostname: 'server-01', os: 'linux' }],
      total: 1,
    })
    api.getIngestKeys.mockResolvedValue(listResponse([]))
    const w = await mountPage()
    expect(w.text()).not.toContain("Pre-existing computers don't have a key configured.")
  })

  it('refreshes the computer list on the 30 s poll so the warning clears', async () => {
    const intervalSpy = vi.spyOn(globalThis, 'setInterval')
    api.getComputers.mockResolvedValue({
      items: [{ id: 2, hostname: 'server-01', os: 'linux' }],
      total: 1,
    })
    api.getIngestKeys.mockResolvedValue(listResponse([KEY_ONE]))
    const w = await mountPage()
    expect(w.text()).toContain("Pre-existing computers don't have a key configured.")
    expect(api.getComputers).toHaveBeenCalledTimes(1)

    const poll = intervalSpy.mock.calls.find(([, ms]) => ms === 30000)
    expect(poll).toBeTruthy()
    api.getIngestKeys.mockResolvedValue(
      listResponse([{ ...KEY_ONE, computer: 'server-01' }]),
    )
    ;(poll![0] as () => void)()
    await flushPromises()

    expect(api.getComputers).toHaveBeenCalledTimes(2)
    expect(w.text()).not.toContain("Pre-existing computers don't have a key configured.")
  })

  it('toggles a key between hidden and shown with Show / Hide', async () => {
    const w = await mountPage()
    const row = w.find('[data-key-id="1"]')
    const input = () => row.find('input.ingest-key-input').element as HTMLInputElement
    expect(input().type).toBe('password')
    await buttonIn(row, 'Show').trigger('click')
    expect(input().type).toBe('text')
    expect(row.findAll('button').some((b) => b.text() === 'Hide')).toBe(true)
    await buttonIn(row, 'Hide').trigger('click')
    expect(input().type).toBe('password')
  })

  it('deletes only after confirmation, then reloads and clears the row reveal state', async () => {
    const w = await mountPage()
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    let row = w.find('[data-key-id="1"]')
    await buttonIn(row, 'Show').trigger('click')
    expect((row.find('input.ingest-key-input').element as HTMLInputElement).type).toBe('text')

    await buttonIn(row, 'Delete').trigger('click')
    await flushPromises()
    expect(confirm).toHaveBeenCalledTimes(1)
    expect(confirm.mock.calls[0][0]).toContain('laptop-01')
    expect(api.deleteIngestKey).not.toHaveBeenCalled()

    confirm.mockReturnValue(true)
    api.getIngestKeys.mockResolvedValue(listResponse([KEY_ONE, KEY_TWO]))
    row = w.find('[data-key-id="1"]')
    await buttonIn(row, 'Delete').trigger('click')
    await flushPromises()
    expect(api.deleteIngestKey).toHaveBeenCalledWith(1)
    expect(api.getIngestKeys).toHaveBeenCalledTimes(2)
    expect((w.find('[data-key-id="1"] input.ingest-key-input').element as HTMLInputElement).type)
      .toBe('password')
  })

  it('generates by creating a key, requesting it embedded, and reloading the list', async () => {
    const w = await mountPage()
    await w.findAll('button').find((b) => b.text().includes('Generate Script'))!.trigger('click')
    await flushPromises()

    expect(api.createIngestKey).toHaveBeenCalledWith({ quietUnauthorized: true })
    expect(api.getLinuxHelper).toHaveBeenCalledWith({
      computer: undefined,
      profile: 'baseline',
      key_id: KEY_NEW.id,
    })
    expect(api.deleteIngestKey).not.toHaveBeenCalled()
    expect(api.getIngestKeys).toHaveBeenCalledTimes(2)
    expect(w.text()).toContain('Included in the generated script')
  })

  it('falls back to the plain public GET when not signed in', async () => {
    api.createIngestKey.mockRejectedValue(new UnauthorizedError('Authentication required'))
    api.getLinuxHelper.mockResolvedValue(
      linuxResponse({ token: '', token_required: true, key_id: null }),
    )
    const w = await mountPage()
    await w.findAll('button').find((b) => b.text().includes('Generate Script'))!.trigger('click')
    await flushPromises()

    expect(api.createIngestKey).toHaveBeenCalledWith({ quietUnauthorized: true })
    expect(api.getLinuxHelper).toHaveBeenCalledTimes(1)
    expect(api.getLinuxHelper.mock.calls[0][0]).toEqual({
      computer: undefined,
      profile: 'baseline',
    })
    expect(api.getLinuxHelper.mock.calls[0][0]).not.toHaveProperty('key_id')
    expect(api.deleteIngestKey).not.toHaveBeenCalled()
    expect(api.getIngestKeys).toHaveBeenCalledTimes(2)
  })

  it('deletes the newly minted key when the helper request fails', async () => {
    api.getLinuxHelper.mockRejectedValue(new Error('collector unavailable'))
    const w = await mountPage()
    await w.findAll('button').find((b) => b.text().includes('Generate Script'))!.trigger('click')
    await flushPromises()

    expect(api.deleteIngestKey).toHaveBeenCalledWith(KEY_NEW.id)
    expect(api.getIngestKeys).toHaveBeenCalledTimes(2)
    expect(w.text()).toContain('Could not generate the script: collector unavailable')
  })

  it('adds a larger Generate Script CTA at the end of the Steps panel with the same handler', async () => {
    const w = await mountPage()
    const generateButtons = w
      .findAll('button')
      .filter((b) => b.text().includes('Generate Script'))
    expect(generateButtons).toHaveLength(2)
    expect(generateButtons[0].classes()).not.toContain('btn-lg')

    const steps = panelByTitle(w, 'Steps')
    const cta = steps.find('button.btn-primary.btn-lg')
    expect(cta.exists()).toBe(true)
    expect(cta.text()).toContain('Generate Script')
    expect(steps.findAll('button.btn-primary.btn-lg')).toHaveLength(1)
    // The CTA is the last control in the Steps panel, after the step content.
    const stepButtons = steps.findAll('button')
    expect(stepButtons[stepButtons.length - 1].element).toBe(cta.element)

    await cta.trigger('click')
    await flushPromises()

    expect(api.createIngestKey).toHaveBeenCalledWith({ quietUnauthorized: true })
    expect(api.getLinuxHelper).toHaveBeenCalledWith({
      computer: undefined,
      profile: 'baseline',
      key_id: KEY_NEW.id,
    })
    expect(w.text()).toContain('Included in the generated script')
  })

  it('removes script copy buttons while keeping explanations, script text and key copy', async () => {
    const w = await mountPage()
    const steps = panelByTitle(w, 'Steps')
    expect(steps.text()).toContain('journald is systemd')
    expect(steps.findAll('pre.code-block').length).toBeGreaterThanOrEqual(2)
    expect(steps.findAll('button').some((b) => /^(Copy|Copied!)$/.test(b.text()))).toBe(false)

    await w.findAll('button').find((b) => b.text().includes('Generate Script'))!.trigger('click')
    await flushPromises()

    const generatedPanel = panelByTitle(w, 'Generated script')
    expect(generatedPanel.find('pre.code-block').text()).toContain('echo configured')
    expect(generatedPanel.text()).toContain('Deterministic per input')
    expect(
      generatedPanel.findAll('button').some((b) => /^(Copy|Copied!)$/.test(b.text())),
    ).toBe(false)

    const uninstallPanel = panelByTitle(w, 'Uninstall')
    expect(uninstallPanel.find('pre.code-block').text()).toBe(
      'sudo bash event-horizon-configure-linux.sh --uninstall',
    )
    expect(uninstallPanel.findAll('button').some((b) => /^(Copy|Copied!)$/.test(b.text()))).toBe(
      false,
    )

    // The key value copy in Ingest keys is not a script copy and stays.
    const keyRow = panelByTitle(w, 'Ingest keys').find('[data-key-id="1"]')
    expect(keyRow.findAll('button').some((b) => b.text() === 'Copy')).toBe(true)
  })
})

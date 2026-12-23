/**
 * Event Horizon API client.
 * All endpoints live under /api/v1. In dev, Vite proxies /api to
 * the FastAPI backend (see vite.config.ts); in production the SPA is served
 * by FastAPI itself so requests are same-origin.
 */
import { authorizationHeader } from '@/utils/auth'
import { collectorBaseUrl } from '@/utils/collector'
import type {
  AnalyzeRequest,
  AnalyzeResponse,
  BenignPreviewResponse,
  BenignRule,
  BenignRuleCreatePayload,
  BenignRuleCreateResult,
  BenignRuleListResponse,
  BenignRuleUpdatePayload,
  BenignSuggestion,
  BenignMatch,
  ComputerEventsResponse,
  ComputerListResponse,
  ComputerResponse,
  ConfigResponse,
  ConfigUpdate,
  EventContext,
  ChannelFamily,
  EventChannelList,
  EventFilters,
  EventGroupsResponse,
  EventListResponse,
  EventResponse,
  FindingFilters,
  FindingHistoryResponse,
  FindingListResponse,
  FindingResponse,
  FindingStatus,
  HealthResponse,
  IngestKey,
  IngestKeyListResponse,
  IocDisclaimer,
  IocListResponse,
  IocMatchListResponse,
  LaptopScriptResponse,
  PublicHealthResponse,
  LinuxConfigResponse,
  LlmTestResponse,
  SetupVerificationResponse,
  StatsResponse,
  TlsCaInfo,
  TlsCaScopeResponse,
  TlsCertInfo,
  TlsInfoResponse,
  WefClientCertResponse,
  WindowsConfigResponse,
  WindowsForwarder,
} from '@/types'

/**
 * API root. Derived at call time so an explicit collector override (or a
 * reverse proxy / separate static host) targets the right server.
 */
export function apiBaseUrl(): string {
  return `${collectorBaseUrl()}/api/v1`
}

export class ApiClientError extends Error {
  code: string
  status: number
  detail?: string
  /** Upstream HTTP status for LLM gateway failures (`llm_http_error`). */
  upstreamStatus?: number

  constructor(message: string, code = 'api_error', status = 0, detail?: string, upstreamStatus?: number) {
    super(message)
    this.name = 'ApiClientError'
    this.code = code
    this.status = status
    this.detail = detail
    this.upstreamStatus = upstreamStatus
  }
}

/** A 401 from an admin endpoint: the UI should offer the sign-in prompt. */
export class UnauthorizedError extends ApiClientError {
  /**
   * Schemes the collector accepts (`bearer`, `basic`), from the `auth` list
   * in its 401 body. Undefined when the body has no usable list (an older
   * collector, or a proxy's own 401).
   */
  schemes?: string[]

  constructor(
    message = 'Authentication required',
    code = 'unauthorized',
    detail?: string,
    schemes?: string[],
  ) {
    super(message, code, 401, detail)
    this.name = 'UnauthorizedError'
    this.schemes = schemes
  }
}

/** The accepted-scheme list of a 401 body, or undefined when it is missing or malformed. */
function authSchemes(body: unknown): string[] | undefined {
  if (!body || typeof body !== 'object') return undefined
  const raw = (body as Record<string, unknown>).auth
  if (!Array.isArray(raw) || raw.length === 0) return undefined
  if (!raw.every((entry) => typeof entry === 'string')) return undefined
  return raw.map((entry) => String(entry).toLowerCase())
}

interface ParsedError {
  message: string
  code: string
  detail?: string
  upstreamStatus?: number
}

function parseErrorBody(body: unknown, status: number): ParsedError {
  const fallback = `Request failed with status ${status}`
  if (!body || typeof body !== 'object') {
    return { message: fallback, code: 'http_error' }
  }
  const record = body as Record<string, unknown>

  // Preferred envelope: {"error": {"code", "message", "detail"}}
  if (record.error && typeof record.error === 'object') {
    const e = record.error as Record<string, unknown>
    const detail = typeof e.detail === 'string' ? e.detail : undefined
    const rawMessage = typeof e.message === 'string' ? e.message : ''
    // For gateway errors the envelope's message can be generic; the detail
    // carries the actionable LLM/TLS failure text.
    const message =
      (status === 502 || status === 504) && detail ? detail : rawMessage || detail || fallback
    return {
      message,
      code: typeof e.code === 'string' ? e.code : 'http_error',
      detail,
    }
  }

  // FastAPI HTTPException: {"detail": "..."} or a validation array. Some
  // handlers add a flat `code` (e.g. the LLM router's `llm_not_configured`)
  // and `upstream_status`; carry both so the UI can offer an actionable link
  // instead of a dead-end message.
  const detail = record.detail
  if (typeof detail === 'string') {
    const upstreamStatus =
      typeof record.upstream_status === 'number' && Number.isFinite(record.upstream_status)
        ? record.upstream_status
        : undefined
    return {
      message: detail,
      code: status === 401
        ? 'unauthorized'
        : typeof record.code === 'string' && record.code
          ? record.code
          : 'http_error',
      detail,
      upstreamStatus,
    }
  }
  if (Array.isArray(detail)) {
    const parts = detail
      .map((item) =>
        item && typeof item === 'object' && typeof (item as Record<string, unknown>).msg === 'string'
          ? String((item as Record<string, unknown>).msg)
          : null,
      )
      .filter((part): part is string => part !== null)
    if (parts.length) {
      const message = parts.join('; ')
      return { message, code: 'validation_error', detail: message }
    }
  }
  if (detail && typeof detail === 'object') {
    const message = JSON.stringify(detail)
    return { message, code: 'http_error', detail: message }
  }
  return { message: fallback, code: status === 401 ? 'unauthorized' : 'http_error' }
}

/** Build a query string from an object, dropping undefined/empty values. */
export function buildQuery(params: Record<string, unknown>): string {
  const qs = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    qs.set(key, String(value))
  }
  const s = qs.toString()
  return s ? `?${s}` : ''
}

export interface FetchApiOptions extends RequestInit {
  /**
   * Do not announce a 401 through the app-wide `eh:unauthorized` event. Used
   * to check a candidate credential, whose rejection is reported in place.
   */
  quietUnauthorized?: boolean
  /** Send no stored credential: the anonymous view of a public route. */
  anonymous?: boolean
}

export async function fetchApi<T>(
  endpoint: string,
  options: FetchApiOptions = {},
): Promise<T> {
  const { quietUnauthorized = false, anonymous = false, ...init } = options
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(init.headers as Record<string, string> | undefined),
  }
  if (init.body !== undefined && !(init.body instanceof FormData)) {
    headers['Content-Type'] = headers['Content-Type'] ?? 'application/json'
  }
  // Attach the stored admin credential unless the caller supplied one or
  // asked for an anonymous request.
  const auth = anonymous ? null : authorizationHeader()
  const callerSetAuth = Object.keys(headers).some((key) => key.toLowerCase() === 'authorization')
  if (auth && !callerSetAuth) {
    headers['Authorization'] = auth
  }

  let res: Response
  try {
    res = await fetch(`${apiBaseUrl()}${endpoint}`, {
      // The collector answers unauthenticated admin requests with a 401 and a
      // WWW-Authenticate challenge. With the browser's default same-origin
      // credentials mode Chromium holds the fetch open on the native auth
      // dialog, so the 401 never reaches this code and a first-time visitor
      // gets a permanently pending config request. This API authenticates
      // with an explicit Authorization header (never cookies), so omit
      // browser credentials and let the 401 resolve normally.
      credentials: 'omit',
      ...init,
      headers,
    })
  } catch (err) {
    throw new ApiClientError(
      `Network error reaching the collector: ${err instanceof Error ? err.message : String(err)}`,
      'network_error',
      0,
    )
  }

  if (!res.ok) {
    let body: unknown = null
    try {
      body = await res.json()
    } catch {
      /* non-JSON error body */
    }
    const parsed = parseErrorBody(body, res.status)

    if (res.status === 401) {
      // Surface a typed error, but never clear the stored credential here:
      // only the user decides that. App.vue listens for this event to show
      // the sign-in prompt. The detail carries the accepted schemes, never a
      // credential.
      const schemes = authSchemes(body)
      if (!quietUnauthorized && typeof window !== 'undefined') {
        window.dispatchEvent(
          new CustomEvent('eh:unauthorized', { detail: { endpoint, status: 401, schemes } }),
        )
      }
      throw new UnauthorizedError(parsed.message, parsed.code, parsed.detail, schemes)
    }

    throw new ApiClientError(parsed.message, parsed.code, res.status, parsed.detail, parsed.upstreamStatus)
  }

  if (res.status === 204) {
    return undefined as T
  }
  return (await res.json()) as T
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

export function getEvents(filters: EventFilters = {}): Promise<EventListResponse> {
  const q = buildQuery({
    source_computer: filters.source_computer,
    channel: filters.channel,
    channel_family: filters.channel_family,
    event_id: filters.event_id,
    provider_name: filters.provider_name,
    from: filters.from,
    to: filters.to,
    level: filters.level,
    severity: filters.severity,
    search: filters.search,
    benign: filters.benign,
    limit: filters.limit,
    offset: filters.offset,
    cursor: filters.cursor,
    search_mode: filters.search_mode,
    group_key: filters.group_key,
    benign_rule_id: filters.benign_rule_id,
    min_id: filters.min_id,
    max_id: filters.max_id,
  })
  return fetchApi<EventListResponse>(`/events${q}`)
}

/**
 * Identical events once, with a count (GET /events/groups). The collector
 * groups inside an event-time window: the last 24 hours unless `from` is
 * set, 7 days at most; the answer says which window it used. There is no
 * total: `has_more`, and `max_id` to send back for later pages.
 */
export function getEventGroups(filters: EventFilters = {}): Promise<EventGroupsResponse> {
  const q = buildQuery({
    source_computer: filters.source_computer,
    channel: filters.channel,
    channel_family: filters.channel_family,
    event_id: filters.event_id,
    from: filters.from,
    to: filters.to,
    level: filters.level,
    search: filters.search,
    search_mode: filters.search_mode,
    benign: filters.benign,
    limit: filters.limit,
    offset: filters.offset,
    max_id: filters.max_id,
  })
  return fetchApi<EventGroupsResponse>(`/events/groups${q}`)
}

/**
 * Channels that have stored events (GET /events/channels). Read leniently:
 * a list of names, or an object holding one under `channels` or `items`,
 * whose entries are names or objects with a `channel` or `name`; and the
 * channel families under `families` (an older collector sends none).
 */
export async function getEventChannels(): Promise<EventChannelList> {
  const raw = await fetchApi<unknown>('/events/channels')
  const record =
    raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null
  const list = Array.isArray(raw) ? raw : record ? (record.channels ?? record.items) : undefined
  if (!Array.isArray(list)) {
    throw new ApiClientError('Unexpected channel list from the collector', 'bad_response', 0)
  }
  const names: string[] = []
  for (const entry of list) {
    if (typeof entry === 'string') {
      if (entry) names.push(entry)
    } else if (entry && typeof entry === 'object') {
      const item = entry as Record<string, unknown>
      const name = item.channel ?? item.name
      if (typeof name === 'string' && name) names.push(name)
    }
  }
  const families: ChannelFamily[] = []
  const rawFamilies = record?.families
  if (Array.isArray(rawFamilies)) {
    for (const entry of rawFamilies) {
      if (!entry || typeof entry !== 'object') continue
      const item = entry as Record<string, unknown>
      if (typeof item.key !== 'string' || !item.key) continue
      const members = Array.isArray(item.members)
        ? item.members.filter((name): name is string => typeof name === 'string' && name !== '')
        : []
      families.push({
        key: item.key,
        label: typeof item.label === 'string' && item.label ? item.label : item.key,
        count: Number(item.count) || 0,
        name_count: Number(item.name_count) || members.length,
        members,
      })
    }
  }
  return { names, families }
}

export function getEvent(id: string): Promise<EventResponse> {
  return fetchApi<EventResponse>(`/events/${encodeURIComponent(id)}`)
}

export interface EventContextOptions {
  window_minutes?: number
  include_other_hosts?: boolean
}

export function getEventContext(
  id: string,
  options: EventContextOptions = {},
): Promise<EventContext> {
  // Include the flag only when set: the backend defaults to same-host context,
  // and the separate cross-host bucket is an explicit opt-in.
  const q = buildQuery({
    window_minutes: options.window_minutes,
    include_other_hosts: options.include_other_hosts ? 'true' : undefined,
  })
  return fetchApi<EventContext>(`/events/${encodeURIComponent(id)}/context${q}`)
}

// ---------------------------------------------------------------------------
// Computers
// ---------------------------------------------------------------------------

export function getComputers(): Promise<ComputerListResponse> {
  return fetchApi<ComputerListResponse>('/computers')
}

export function getComputer(id: number | string): Promise<ComputerResponse> {
  return fetchApi<ComputerResponse>(`/computers/${encodeURIComponent(String(id))}`)
}

export function getComputerEvents(id: number | string, limit = 50): Promise<ComputerEventsResponse> {
  return fetchApi<ComputerEventsResponse>(
    `/computers/${encodeURIComponent(String(id))}/events${buildQuery({ limit })}`,
  )
}

/** Delete a computer and every event/finding/IOC match collected from it. */
export function deleteComputer(
  id: number | string,
): Promise<{
  status: string
  deleted_computer: string
  deleted_events: number
  deleted_findings: number
  deleted_ioc_matches: number
}> {
  return fetchApi(`/computers/${encodeURIComponent(String(id))}`, { method: 'DELETE' })
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

export function getFindings(filters: FindingFilters = {}): Promise<FindingListResponse> {
  const q = buildQuery({
    severity: filters.severity,
    type: filters.type,
    status: filters.status,
    computer: filters.computer,
    from: filters.from,
    to: filters.to,
    search: filters.search,
    event_id: filters.event_id,
    limit: filters.limit,
    offset: filters.offset,
  })
  return fetchApi<FindingListResponse>(`/findings${q}`)
}

export function getFinding(id: string): Promise<FindingResponse> {
  return fetchApi<FindingResponse>(`/findings/${encodeURIComponent(id)}`)
}

/** The finding's append-only history, oldest first; answers for deleted findings too. */
export function getFindingHistory(id: string | number): Promise<FindingHistoryResponse> {
  return fetchApi<FindingHistoryResponse>(`/findings/${encodeURIComponent(String(id))}/history`)
}

/** Move one finding through its lifecycle. Returns the updated finding. */
export function updateFinding(
  id: string | number,
  payload: { status: FindingStatus; note?: string },
): Promise<FindingResponse> {
  return fetchApi<FindingResponse>(`/findings/${encodeURIComponent(String(id))}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export type FindingBulkAction =
  | 'acknowledge'
  | 'resolve'
  | 'false_positive'
  | 'reopen'
  | 'delete'

/** Apply one lifecycle action to up to 1000 findings. */
export function bulkFindings(payload: {
  ids: number[]
  action: FindingBulkAction
  note?: string
}): Promise<{ updated?: number; deleted?: number }> {
  return fetchApi('/findings/bulk', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export interface PurgeFindingsResult {
  deleted: number
  matched: number
  dry_run: boolean
  older_than_days: number
  status: FindingStatus[]
}

/**
 * Delete findings older than a number of days. `dry_run` returns the match
 * count without deleting; events are never touched.
 */
export function purgeFindings(payload: {
  older_than_days: number
  status: FindingStatus[]
  dry_run?: boolean
}): Promise<PurgeFindingsResult> {
  return fetchApi<PurgeFindingsResult>('/findings/purge', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

export function triggerAnalysis(req: AnalyzeRequest): Promise<AnalyzeResponse> {
  return fetchApi<AnalyzeResponse>('/analyze', {
    method: 'POST',
    body: JSON.stringify(req),
  })
}

// ---------------------------------------------------------------------------
// Config / ops
// ---------------------------------------------------------------------------

export function getConfig(): Promise<ConfigResponse> {
  return fetchApi<ConfigResponse>('/config')
}

/**
 * Check a candidate admin credential before it is stored: one admin request
 * (GET /config) with the candidate as an explicit Authorization header.
 *
 * Resolves when the collector accepts it. A rejection throws
 * UnauthorizedError without the app-wide 401 event; any other failure throws
 * ApiClientError and says nothing about the credential. Public routes
 * (health, helpers) and the stream URL never answer 401, so they cannot be
 * used for this.
 */
export function validateCredential(authorization: string): Promise<ConfigResponse> {
  return fetchApi<ConfigResponse>('/config', {
    headers: { Authorization: authorization },
    quietUnauthorized: true,
  })
}

export function updateConfig(config: ConfigUpdate): Promise<ConfigResponse> {
  return fetchApi<ConfigResponse>('/config', {
    method: 'PUT',
    body: JSON.stringify(config),
  })
}

/** Result of a probe: the legacy shape plus the enumerated model list. */
export interface LlmProbeResult extends LlmTestResponse {
  endpoint?: string
  model?: string
  models?: string[]
  /** True when GET {endpoint}/models answered with a usable list. */
  model_list_available?: boolean
  /** Upstream HTTP status when the chat probe failed. */
  upstream_status?: number
}

/** Unsaved values the Configuration form supplies for a probe. */
export interface LlmTestPayload {
  endpoint?: string
  model?: string
  api_key?: string
  enabled?: boolean
  /** Legacy aliases accepted by older collector builds. */
  endpoint_url?: string
  model_name?: string
}

/** Test the currently-saved (or supplied) LLM endpoint. */
export function testLlm(payload: LlmTestPayload = {}): Promise<LlmProbeResult> {
  return fetchApi<LlmProbeResult>('/llm/test', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

function stringField(record: Record<string, unknown>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const value = record[key]
    if (typeof value === 'string' && value) return value
  }
  return undefined
}

function numberField(record: Record<string, unknown>, ...keys: string[]): number | undefined {
  for (const key of keys) {
    const value = record[key]
    if (typeof value === 'number' && Number.isFinite(value)) return value
  }
  return undefined
}

function certificateInfo(value: unknown): TlsCertInfo | null {
  if (!value || typeof value !== 'object') return null
  const record = value as Record<string, unknown>
  const sansRaw = record.sans ?? record.san ?? record.dns_names
  const sans = Array.isArray(sansRaw)
    ? sansRaw.filter((entry): entry is string => typeof entry === 'string')
    : []
  const fingerprint = stringField(
    record,
    'fingerprint_sha256',
    'sha256_fingerprint',
    'sha256',
    'fingerprint',
  )
  return {
    subject: stringField(record, 'subject', 'subject_dn', 'common_name'),
    sans,
    not_after: stringField(record, 'not_after', 'expires_at', 'notAfter'),
    days_remaining: numberField(
      record,
      'days_remaining',
      'days_left',
      'days_until_expiry',
    ),
    fingerprint,
    constrained: record.constrained === true,
  }
}

function caInfo(value: unknown): TlsCaInfo | null {
  const base = certificateInfo(value)
  if (!base) return null
  const record = value as Record<string, unknown>
  const constraintsRaw = record.constraints
  const constraints = Array.isArray(constraintsRaw)
    ? constraintsRaw.filter((entry): entry is string => typeof entry === 'string')
    : null
  return {
    ...base,
    constraints,
    split: record.split === true,
    client_sha1: stringField(record, 'client_sha1'),
    client_sha256: stringField(record, 'client_sha256'),
    pem_url: stringField(record, 'pem_url'),
  }
}

/**
 * TLS facts for the Configuration panel. The endpoint is public. The response
 * shape is normalized here so the view does not depend on naming variants
 * between collector builds.
 */
export async function getTlsInfo(): Promise<TlsInfoResponse> {
  const raw = await fetchApi<Record<string, unknown>>('/config/tls')
  return {
    enabled: raw.enabled === true,
    mode: typeof raw.mode === 'string' ? raw.mode : 'off',
    error: typeof raw.error === 'string' && raw.error ? raw.error : undefined,
    server: certificateInfo(raw.server_cert ?? raw.server ?? raw.cert ?? raw.certificate),
    ca: caInfo(raw.ca ?? raw.ca_cert),
  }
}

/**
 * Reissue the auto-mode CA pair with DNS name constraints (admin-only).
 * The collector enforces confirm=true, WELC_TLS_MODE=auto and no enrolled
 * computers; 409 otherwise.
 */
export function setTlsCaScope(domains: string[]): Promise<TlsCaScopeResponse> {
  return fetchApi<TlsCaScopeResponse>('/config/tls/ca-scope', {
    method: 'POST',
    body: JSON.stringify({ domains, confirm: true }),
  })
}

/** Public CA certificate download (used directly as an <a href>). */
export function getCaCertUrl(): string {
  return `${apiBaseUrl()}/config/ca-cert`
}

export function getWindowsHelper(params: {
  computer?: string
  profile?: 'standard' | 'hardened'
  forwarder?: WindowsForwarder
} = {}): Promise<WindowsConfigResponse> {
  const q = buildQuery({
    computer: params.computer,
    profile: params.profile,
    forwarder: params.forwarder,
  })
  return fetchApi<WindowsConfigResponse>(`/helper/windows${q}`)
}

/**
 * On-demand laptop forwarder (admin-only). The script installs nothing: it
 * forwards each channel since the last acknowledged cursor and exits without
 * touching state when the collector is unreachable.
 */
export function getLaptopScript(params: {
  profile?: 'standard' | 'hardened'
} = {}): Promise<LaptopScriptResponse> {
  const q = buildQuery({ profile: params.profile })
  return fetchApi<LaptopScriptResponse>(`/config/laptop-script${q}`)
}

/**
 * Issue a per-machine WEF client certificate (admin-only). The response is the
 * only copy: it carries the base64 PFX and its one-time password. Never store
 * either outside component state.
 */
export function issueWefClientCert(hostname: string): Promise<WefClientCertResponse> {
  return fetchApi<WefClientCertResponse>('/config/wef-client-cert', {
    method: 'POST',
    body: JSON.stringify({ hostname }),
  })
}

export function getLinuxHelper(params: {
  computer?: string
  profile?: 'baseline' | 'investigate'
  key_id?: number | null
} = {}): Promise<LinuxConfigResponse> {
  const q = buildQuery({
    computer: params.computer,
    profile: params.profile,
    key_id: params.key_id,
  })
  return fetchApi<LinuxConfigResponse>(`/helper/linux${q}`)
}

/** Per-machine ingest keys (admin-only). */
export function getIngestKeys(): Promise<IngestKeyListResponse> {
  return fetchApi<IngestKeyListResponse>('/config/ingest-keys')
}

export function createIngestKey(
  options: { quietUnauthorized?: boolean } = {},
): Promise<IngestKey & { status: string }> {
  return fetchApi<IngestKey & { status: string }>('/config/ingest-keys', {
    method: 'POST',
    body: JSON.stringify({}),
    quietUnauthorized: options.quietUnauthorized,
  })
}

export function deleteIngestKey(id: number): Promise<{ status: string }> {
  return fetchApi<{ status: string }>(`/config/ingest-keys/${id}`, { method: 'DELETE' })
}

export function getStats(): Promise<StatsResponse> {
  return fetchApi<StatsResponse>('/stats')
}

/** Authenticated health, with details (Configuration page). */
export function getHealth(): Promise<HealthResponse> {
  return fetchApi<HealthResponse>('/health')
}

/**
 * Anonymous health for the shell's COLLECTOR pill: 200 with `ok` or `busy`,
 * or 503 when the database fails. Sent without the stored credential, so
 * the collector answers from a cheap check instead of the detailed one.
 */
export function getPublicHealth(): Promise<PublicHealthResponse> {
  return fetchApi<PublicHealthResponse>('/health', { anonymous: true })
}

export function getSetupVerification(computer?: string): Promise<SetupVerificationResponse> {
  const q = buildQuery({ computer })
  return fetchApi<SetupVerificationResponse>(`/verify/setup${q}`)
}

export function getIocDisclaimer(): Promise<IocDisclaimer> {
  return fetchApi<IocDisclaimer>('/iocs/disclaimer')
}

export function getIocs(): Promise<IocListResponse> {
  return fetchApi<IocListResponse>('/iocs')
}

export function createIoc(payload: {
  value: string
  type: string
  description?: string
  source?: string
  severity?: string
}): Promise<{ status: string; id: number }> {
  return fetchApi('/iocs', { method: 'POST', body: JSON.stringify(payload) })
}

export function updateIoc(
  id: number,
  payload: Partial<{ value: string; type: string; description: string; source: string; severity: string; active: boolean }>,
): Promise<{ status: string }> {
  return fetchApi(`/iocs/${id}`, { method: 'PUT', body: JSON.stringify(payload) })
}

export function deleteIoc(id: number): Promise<{ status: string }> {
  return fetchApi(`/iocs/${id}`, { method: 'DELETE' })
}

export function getIocMatches(): Promise<IocMatchListResponse> {
  return fetchApi<IocMatchListResponse>('/iocs/matches')
}

// ---------------------------------------------------------------------------
// Benign baseline rules
// ---------------------------------------------------------------------------

export function getBenignRules(): Promise<BenignRuleListResponse> {
  return fetchApi<BenignRuleListResponse>('/benign-rules')
}

/** Create a tag-only baseline; optionally tag the reviewed event/finding now. */
export function createBenignRule(
  payload: BenignRuleCreatePayload,
): Promise<BenignRuleCreateResult> {
  return fetchApi<BenignRuleCreateResult>('/benign-rules', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function updateBenignRule(
  id: number,
  payload: BenignRuleUpdatePayload,
): Promise<BenignRule> {
  return fetchApi<BenignRule>(`/benign-rules/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

/** Revoke a rule. Historical event/finding tags are preserved server-side. */
export function deleteBenignRule(
  id: number,
): Promise<{ status: string; deleted: number; historical_tags_kept: boolean }> {
  return fetchApi(`/benign-rules/${id}`, { method: 'DELETE' })
}

/** Count (and sample) the events a proposed match would have tagged. */
export function previewBenignRule(payload: {
  match: BenignMatch
  scope: 'computer' | 'all'
  computer?: string | null
  lookback_days?: number
}): Promise<BenignPreviewResponse> {
  return fetchApi<BenignPreviewResponse>('/benign-rules/preview', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

/** Pre-fill match fields from an anchor event. */
export function suggestBenignMatch(eventId: number | string): Promise<BenignSuggestion> {
  return fetchApi<BenignSuggestion>(
    `/benign-rules/suggest${buildQuery({ event_id: eventId })}`,
  )
}

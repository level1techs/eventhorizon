/**
 * Event Horizon - Event Log Collector
 * Shared TypeScript contracts mirroring the backend data model and API.
 * All timestamps are ISO-8601 UTC strings unless noted.
 */

// ---------------------------------------------------------------------------
// Envelope / event types
// ---------------------------------------------------------------------------

/** Normalized event severity returned by the events API (see utils/level.ts). */
export type EventSeverity = 'critical' | 'error' | 'warning' | 'info' | 'verbose'
export type ComputerStatus = 'online' | 'recent' | 'offline' | 'pending' | 'enrolled' | 'revoked' | 'unknown'
export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical' | 'warning'
export type FindingType = 'security' | 'reliability' | 'pattern' | string
export type FindingStatus = 'open' | 'acknowledged' | 'resolved' | 'false_positive'
export type ForwardingMethod = 'http_json' | 'wef_openwec' | string
export type SourceType = 'windows_wef' | 'windows_forwarder' | string

/** Effective display mode of a benign baseline rule. */
export type BenignEffectiveMode = 'shadow' | 'active' | 'expired' | 'disabled' | 'revoked'

/** The match fields a benign baseline rule can carry. */
export interface BenignMatch {
  image_path?: string
  channel?: string
  event_id?: number
  destination?: string
  computer?: string
}

/** Mode a tag was written in: the rule's mode at that moment. */
export type BenignTagMode = 'shadow' | 'active'

/** Nested tag returned with a tagged event or finding. */
export interface BenignTag {
  rule_id: number
  name?: string | null
  mode?: string | null
  /** The rule's mode today; `revoked` once the rule was deleted. */
  effective_mode: BenignEffectiveMode
  shadow_until?: string | null
  expires_at?: string | null
  enabled?: boolean
  /** Version of the rule that wrote the tag; null for tags written before the stamp existed. */
  rule_version?: number | null
  /** Mode the tag was written in; null for tags written before the stamp existed. */
  mode_at_tag?: BenignTagMode | null
  /** For a revoked rule: the match of its last version. */
  match?: BenignMatch | null
}

/** A benign baseline rule as returned by /api/v1/benign-rules. */
export interface BenignRule {
  id: number
  name: string
  note?: string | null
  match: BenignMatch
  scope: 'computer' | 'all'
  computer?: string | null
  mode: 'shadow' | 'tag'
  effective_mode: BenignEffectiveMode
  shadow_until?: string | null
  expires_at?: string | null
  enabled: boolean
  created_at?: string | null
  created_by?: string | null
  match_count: number
  last_matched_at?: string | null
  tagged_events: number
  /** Set by the collector when a stored rule is broader than new rules may be. */
  needs_review?: boolean
  review_reasons?: string[]
}

export interface BenignRuleListResponse {
  items: BenignRule[]
  total: number
}

export interface BenignRuleCreateResult extends BenignRule {
  tagged?: { event_ids: number[]; findings: number }
}

export interface BenignRuleCreatePayload {
  name: string
  note: string
  match: BenignMatch
  scope: 'computer' | 'all'
  computer?: string | null
  /** True when the operator typed the scope=all computer pattern themselves. */
  computer_match_explicit?: boolean
  /** Omitted = 30 days, null = never. */
  expires_in_days?: number | null
  shadow_days?: number
  tag_event_id?: number | null
  tag_finding_id?: number | null
}

export interface BenignRuleUpdatePayload {
  enabled?: boolean
  mode?: 'shadow' | 'tag'
  expires_in_days?: number | null
  shadow_days?: number
  note?: string
  match?: BenignMatch
}

export interface BenignPreviewSample {
  id: number
  source_computer: string
  channel?: string | null
  event_id?: number | null
  timestamp?: string | null
  level?: string | null
}

export interface BenignPreviewResponse {
  matched: number
  scanned: number
  truncated: boolean
  lookback_days: number
  match: BenignMatch
  samples: BenignPreviewSample[]
}

export interface BenignSuggestion {
  event_id: number
  computer?: string | null
  match: BenignMatch
  benign_rule_id?: number | null
  benign_rule_name?: string | null
}

/** Single normalized Windows event (envelope + parsed fields). */
export interface EventResponse {
  id: string
  receipt_id: string
  content_hash: string
  source_computer: string
  channel: string
  event_id: number
  provider_name: string
  timestamp: string
  received_at: string
  /** The level as the sender wrote it, lower-cased: words or numbers as text. */
  level?: string | null
  /** Normalized by the collector; older collectors omit it on evidence rows. */
  severity?: EventSeverity
  keywords?: string
  computer?: string
  user_sid?: string
  process_id?: number
  thread_id?: number
  correlation_id?: string
  message?: string
  summary?: string
  category?: string
  observation_type?: string
  parser_name?: string
  parser_version?: string
  source_type?: SourceType
  raw_reference?: string
  raw_xml?: string
  raw_json?: string
  parsed_json?: Record<string, unknown>
  fields?: Record<string, unknown>
  correlation?: { ids?: string[] }
  provenance?: { immutable_raw?: boolean; normalization_revision?: string }
  entity_refs?: string[]
  benign_rule_id?: number | null
  benign?: BenignTag | null
  created_at?: string
  /** Why the event is in the Investigate context (set by the context API). */
  relation?: EventRelation
}

/** Relation of a context event to the anchor event. */
export type EventRelation =
  | 'same_correlation'
  | 'same_signature'
  | 'same_host'
  | 'other_host'

/** Paginated event list response. */
export interface EventListResponse {
  items: EventResponse[]
  total: number
  limit: number
  offset: number
  next_cursor?: string | null
  has_more: boolean
  /** How a search ran; null or absent without one (or from an older collector). */
  search?: SearchInfo | null
}

/** Related-events context for a thread investigation. */
export interface EventContext {
  event_id: string
  source_computer: string
  window: {
    from: string
    to: string
    minutes?: number
    anchor_field?: 'timestamp' | 'created_at' | ''
    note?: string
  }
  related_events?: EventResponse[]
  total_related?: number
  same_computer: EventResponse[]
  same_process: EventResponse[]
  same_correlation: EventResponse[]
  same_provider: EventResponse[]
  timeline: EventResponse[]
  /** Only present when the request opted into include_other_hosts. */
  other_hosts?: EventResponse[]
  other_hosts_note?: string
  total?: number
}

// ---------------------------------------------------------------------------
// Computers
// ---------------------------------------------------------------------------

export interface ComputerResponse {
  id: number
  hostname: string
  ip_address?: string
  last_seen?: string
  os_version?: string
  os?: string
  sysmon_version?: string
  forwarding_method?: ForwardingMethod
  enrollment_status?: 'pending' | 'enrolled' | 'revoked'
  status?: ComputerStatus
  event_count?: number
  events_24h?: number
  clock_skew_seconds?: number
  health?: {
    status: ComputerStatus
    channels?: Record<string, number>
    last_error?: string
    indicators?: string[]
  }
  created_at?: string
  updated_at?: string
}

export interface ComputerListResponse {
  items: ComputerResponse[]
  total: number
}

/**
 * One bar of a computer's "Events by channel" chart. A bar that links carries
 * the event list's filter for exactly the events it counts: `channel`, or
 * `channel_family` for names that differ only in numbers or generated ids
 * (session-*.scope; the `*` is a placeholder, not a wildcard). The merged
 * "Other (N channels)" bar has neither.
 */
export interface ChannelBar {
  label: string
  count: number
  /** Channel names the bar counts (case aside). */
  name_count: number
  channel?: string
  channel_family?: string
}

export interface ComputerEventsResponse {
  computer: string
  items: EventResponse[]
  total: number
  channel_bars: ChannelBar[]
  over_time: Array<{ bucket: string; count: number }>
}

/** Channel names that differ only in numbers or ids (GET /events/channels). */
export interface ChannelFamily {
  /** The family's shape, lower-cased: the `channel_family` filter value. */
  key: string
  label: string
  count: number
  name_count: number
  /** The most frequent members, each usable as a `channel` filter. */
  members: string[]
}

/** The event filter's channel choices: plain names, and families. */
export interface EventChannelList {
  names: string[]
  families: ChannelFamily[]
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

export interface AiAnalysis {
  text: string
  model: string
  prompt_template_version?: string
  citations?: string[]
  created_at?: string
  status?: 'pending' | 'running' | 'complete' | 'failed'
  error?: string
}

export interface FindingResponse {
  id: string
  event_id?: string
  type: FindingType
  severity: FindingSeverity
  title: string
  description?: string
  evidence_ids: string[]
  /**
   * The backend returns the stored JSON as text.  Views normalize it with
   * `normalizeAnalysis()` before rendering.
   */
  ai_analysis?: AiAnalysis | AnalyzeAnalysis | string | null
  model_used?: string
  created_at: string
  status: FindingStatus
  acknowledged_at?: string | null
  acknowledged_note?: string | null
  updated_at?: string | null
  computer?: string
  anchor_event?: EventResponse | null
  evidence?: EventResponse[]
  /** Evidence ids that no longer exist (retention, computer deletion, older collapse). */
  missing_evidence_ids?: string[]
  related?: FindingResponse[]
  benign_rule_id?: number | null
  benign?: BenignTag | null
}

/** What a finding history row records. */
export type FindingHistoryAction =
  | 'status'
  | 'note'
  | 'deleted'
  | 'purged'
  | 'deleted_with_computer'
  | 'evidence_released'
  | 'benign_tagged'
  | 'analysis_replaced'

/** One append-only history row of a finding (GET /findings/{id}/history). */
export interface FindingHistoryEntry {
  id: number
  finding_id: number
  /** UTC, YYYY-MM-DDTHH:MM:SS.ffffffZ. */
  at: string
  /** The verified sign-in method (bearer, basic, none) or a system actor. */
  actor: string
  actor_address: string | null
  action: FindingHistoryAction | string
  from_status: FindingStatus | string | null
  /** null once the finding was deleted. */
  to_status: FindingStatus | string | null
  note: string | null
  detail: Record<string, unknown> | null
  detail_json: string | null
  hash_v: number
  prev_hash: string
  row_hash: string
}

export interface FindingHistoryResponse {
  finding_id: number
  items: FindingHistoryEntry[]
  total: number
}

export interface FindingStatusCounts {
  open: number
  acknowledged: number
  resolved: number
  false_positive: number
}

export interface FindingListResponse {
  findings?: FindingResponse[]
  items: FindingResponse[]
  total: number
  status_counts: FindingStatusCounts
  /**
   * Findings per severity for the status and type filters (not the severity
   * filter). Older collectors omit it.
   */
  severity_counts?: Record<string, number>
  // Legacy pagination aliases (the collector also returns page/page_size).
  page?: number
  page_size?: number
  limit?: number
  offset?: number
  has_more?: boolean
}

// ---------------------------------------------------------------------------
// Stats / health / config
// ---------------------------------------------------------------------------

export interface StatsResponse {
  total_events: number
  events_today: number
  events_24h: number
  total_computers?: number
  active_computers?: number
  computers: number
  computers_online: number
  findings_open: number
  findings_critical: number
  ingest_rate: number
  storage_bytes: number
  storage_used_pct: number
  retention_status?: {
    raw_days: number
    normalized_days: number
    findings_days: number
    high_watermark_pct: number
  }
  by_channel: Record<string, number>
  by_severity: Record<string, number>
  timeline: Array<{ bucket: string; count: number }>
}

/** Authenticated health (GET /health with a credential). */
/** One history table's head: its last row (id 0 and the genesis value while empty). */
export interface HistoryHead {
  head_id: number | null
  head_hash: string | null
  /** Set when the stored head does not have its expected shape. */
  malformed?: boolean
}

/** The published heads of the triage history chains. */
export interface HistoryHeads {
  chain_id: string | null
  finding_history: HistoryHead
  benign_rule_versions: HistoryHead
}

export interface HealthResponse {
  status: string
  /** null when no LLM endpoint is configured. */
  llm_reachable: boolean | null
  version: string
  uptime_seconds: number
  db_size_bytes: number
  checks: Array<{
    name: string
    status: 'ok' | 'warn' | 'err'
    detail?: string
  }>
  /** Read from the database on every request; null when it could not be read. */
  history?: HistoryHeads | null
}

/**
 * Anonymous health: 200 with `ok` or `busy` (the database stayed locked past
 * a short timeout), or 503 with `error`, which the API client turns into an
 * error carrying the status.
 */
export interface PublicHealthResponse {
  status: string
}

export interface RetentionConfig {
  /** Days of info/verbose events kept (WELC_INFO_RETENTION_DAYS). */
  raw_days: number
  /** Days of warning-and-above events kept (WELC_IMPORTANT_RETENTION_DAYS). */
  important_days: number
}

export interface LlmDefaults {
  endpoint?: string
  model?: string
  enabled?: boolean
  /** True when the .env sets an endpoint / model (it may still be blank). */
  endpoint_set?: boolean
  model_set?: boolean
}

export interface ConfigResponse {
  version: string
  timezone?: string
  /** True when the collector serves its API docs at /docs. */
  api_docs_enabled?: boolean
  llm: {
    provider: string
    endpoint_url: string
    model_name: string
    api_key_set: boolean
    enabled: boolean
    /**
     * Where the effective LLM settings come from:
     * - `gui`   — saved from this Configuration page
     * - `env`   — the deployment's .env / environment defaults
     * - `unset` — nothing configured yet
     */
    source?: 'gui' | 'env' | 'unset'
    defaults?: LlmDefaults
  }
  auth?: {
    enabled: boolean
    mode: string
  }
  retention: RetentionConfig
  ingest: {
    token_set: boolean
    max_event_bytes: number
    max_batch_bytes: number
  }
  component: {
    version: string
    uptime_seconds: number
    db_size_bytes: number
    db_path?: string
  }
  display?: {
    timezone?: string
  }
  subscriptions?: Array<{
    id: number
    name: string
    query: string
    computers: string[]
    enabled: boolean
  }>
}

export interface ConfigUpdate {
  llm?: Partial<ConfigResponse['llm']> & { api_key?: string }
  retention?: Partial<RetentionConfig>
  ingest?: Partial<ConfigResponse['ingest']>
  timezone?: string
}

export type WindowsForwarder = 'powershell' | 'winlogbeat' | 'nxlog' | 'fluentbit' | 'wef'

export interface WindowsHelperStep {
  key: string
  title: string
  explanation: string
  command: string
  verify: string
  note?: string
  warning?: string
  available?: boolean
}

export interface WindowsConfigResponse {
  script: string
  filename: string
  computer: string
  profile: string
  sysmon_profile?: string
  forwarder: string
  forwarder_name?: string
  forwarder_step?: WindowsHelperStep
  verify_step?: WindowsHelperStep
  instructions?: string[]
  ingest_url: string
  /** Host the WEF scripts use on port 5986 (WELC_WEF_HOSTNAME or the host of WELC_PUBLIC_URL). */
  wef_host?: string
  token?: string
  token_required?: boolean
  /** "file" (ingest.token next to the script) or "embedded"; see utils/ingestToken.ts. */
  token_delivery?: string
  steps?: WindowsHelperStep[]
}

/** Result of GET /api/v1/config/laptop-script (admin-only). */
export interface LaptopScriptResponse {
  script: string
  filename: string
  instructions: string[]
  collector_url: string
  profile: string
  token_required: boolean
  token?: string
  token_delivery?: string
}

/** Result of POST /api/v1/config/wef-client-cert (admin-only). */
export interface WefClientCertResponse {
  /** Base64 PKCS#12 containing the client key, leaf certificate and CA chain. */
  pfx_b64: string
  /** One-time PFX password. Keep in component state; never persist. */
  password: string
  thumbprint_sha1: string
  subject: string
  not_after: string
  ca_sha1: string
  ca_sha256: string
  hostname: string
}

export interface LinuxConfigResponse {
  script: string
  filename: string
  computer: string
  profile: string
  ingest_url: string
  token?: string
  token_required?: boolean
  token_delivery?: string
  instructions: string[]
  /** Per-machine key embedded in the script, or null (shared/preview). */
  key_id?: number | null
}

/** One accepted per-machine ingest key (GET /api/v1/config/ingest-keys). */
export interface IngestKey {
  id: number
  key: string
  /** First machine that used the key; null until used. */
  computer: string | null
  created_at: string
  last_used_at: string | null
}

export interface IngestKeyListResponse {
  items: IngestKey[]
  total: number
  /** Whether the shared WELC_INGEST_TOKEN is also accepted. */
  env_token_set: boolean
}

/** Result of POST /api/v1/llm/test. */
export interface LlmTestResponse {
  ok: boolean
  code?: string
  detail?: string
  latency_ms?: number
  /** Upstream HTTP status when the endpoint answered with an error. */
  status?: number
}

/** Certificate facts exposed by GET /api/v1/config/tls (normalized). */
export interface TlsCertInfo {
  subject?: string
  sans: string[]
  not_after?: string
  days_remaining?: number
  fingerprint?: string
  /** True when the server certificate is issued under a name-constrained CA. */
  constrained?: boolean
}

/** The server trust CA and, when split, the separate client issuer CA. */
export interface TlsCaInfo extends TlsCertInfo {
  /** Permitted DNS name constraints on the server CA; null when unconstrained. */
  constraints: string[] | null
  /** True when a separate client CA signs WEF client certificates. */
  split: boolean
  client_sha1?: string | null
  client_sha256?: string | null
  pem_url?: string
}

export interface TlsInfoResponse {
  enabled: boolean
  mode: 'auto' | 'provided' | 'off' | string
  error?: string
  server: TlsCertInfo | null
  ca: TlsCaInfo | null
}

/** Result of POST /api/v1/config/tls/ca-scope (admin-only). */
export interface TlsCaScopeResponse {
  status: string
  restart_required: boolean
  ca: TlsCaInfo | null
}

export interface SetupVerificationResponse {
  computer?: string
  found: boolean
  online?: boolean
  last_seen?: string
  total_events?: number
  channels?: Record<string, number>
  steps: Array<{
    key: string
    title: string
    status: 'verified' | 'partial' | 'pending'
    detail?: string
  }>
}

export interface AnalyzeFinding {
  event_id?: number | string
  type: string
  severity: string
  title: string
  description?: string
  mitre_techniques?: string[]
  recommended_action?: string
}

/**
 * Shape of `analysis` in an /analyze response and of a stored finding's
 * `ai_analysis`.  The backend stores parsed model JSON; older rows may be a
 * raw string, which `normalizeAnalysis()` wraps as `{ raw }`.
 */
export interface AnalyzeAnalysis {
  findings?: AnalyzeFinding[]
  patterns?: string[]
  overall_assessment?: string
  /** Raw model text when the response was not valid JSON. */
  raw?: string
  /** Legacy / async status fields used by FindingDetail's AI panel. */
  text?: string
  status?: 'pending' | 'running' | 'complete' | 'failed'
  model?: string
  error?: string
  citations?: string[]
}

export interface AnalyzeContext {
  events_total: number
  events_included: number
  messages_truncated: number
  prompt_chars: number
  prompt_tokens?: number | null
  completion_tokens?: number | null
  reasoning_tokens?: number
  finish_reason?: string | null
}

export interface AnalyzeRequest {
  mode: 'explain' | 'pattern' | 'thread_summary'
  event_id?: string
  /** Explicit event set (e.g. the Investigate cluster for `pattern`). */
  event_ids?: Array<string | number>
  finding_id?: string
  computer?: string
  window?: { from?: string; to?: string }
}

export interface AnalyzeResponse {
  status: string
  job_id: string
  mode: 'explain' | 'pattern' | 'thread_summary'
  /** Inline result. Absent only if a future backend returns a queued job. */
  analysis?: AnalyzeAnalysis | null
  findings_created?: Array<string | number>
  skipped_duplicates?: number
  updated_finding_id?: number | null
  context?: AnalyzeContext
}

export interface EventFilters {
  source_computer?: string
  channel?: string
  /** A channel family's shape (session-*.scope): every channel of that shape. */
  channel_family?: string
  event_id?: number | string
  provider_name?: string
  from?: string
  to?: string
  level?: number | string
  severity?: string
  search?: string
  benign?: 'yes' | 'no' | 'only'
  limit?: number
  offset?: number
  cursor?: string
  /** `words` (default: the full-text index) or `contains` (substring, 24 h at most). */
  search_mode?: 'words' | 'contains'
  /** Members of one group of GET /events/groups: its key, rule (0 = untagged) and id bounds. */
  group_key?: string
  benign_rule_id?: number
  min_id?: number
  max_id?: number
}

export interface FindingFilters {
  severity?: string
  type?: string
  status?: FindingStatus
  computer?: string
  from?: string
  to?: string
  search?: string
  /** Only findings that reference this event (anchor or evidence chain). */
  event_id?: number
  limit?: number
  offset?: number
}

// ---------------------------------------------------------------------------
// IOC (Indicators of Compromise)
// ---------------------------------------------------------------------------

export type IocType =
  | 'domain'
  | 'ipv4'
  | 'ipv6'
  | 'filehash'
  | 'sha256'
  | 'md5'
  | 'sha1'
  | 'url'
  | 'registry'
  | 'process'
  | 'substring'

export interface Ioc {
  id: number
  value: string
  type: IocType
  description?: string
  source?: string
  severity?: string
  active: number
  created_at?: string
  matches?: number
}

export interface IocListResponse {
  items: Ioc[]
  total: number
}

export interface IocDisclaimer {
  disclaimer: string
  interval_seconds: number
  interval_human: string
}

export interface IocMatch {
  id: number
  ioc_id: number
  value?: string
  type?: string
  source_computer?: string
  observed_at?: string
  created_at?: string
  /** The indicator was deleted; its match history is kept. */
  ioc_deleted?: boolean
}

export interface IocMatchListResponse {
  items: IocMatch[]
  total: number
}

// ---------------------------------------------------------------------------
// Search and the grouped event view
// ---------------------------------------------------------------------------

/** An event-time window the collector answered for. */
export interface EventWindow {
  from: string
  /** null: open-ended (up to now, and events whose clock runs ahead). */
  to: string | null
  /** True when the requested window was longer than `max_hours` and was cut. */
  clamped: boolean
  default_hours: number
  max_hours: number
}

/** How a search ran (GET /events and GET /events/groups with `search`). */
export interface SearchInfo {
  /**
   * `words`: the full-text index; `contains`: any substring, 24 h at most;
   * `substring`: this collector cannot build the index, so substrings.
   */
  mode: 'words' | 'contains' | 'substring'
  query: string
  /** The full-text query the collector ran (words mode). */
  expression?: string | null
  /** What the search ignored or changed, in order. */
  notes: string[]
  /** Set when nothing was searched: no usable term. */
  hint?: string | null
  /** The total stops at 10,000. */
  total_capped: boolean
  /** Grouped view: the oldest hit kept when the cap cut the hits. */
  capped_min_id?: number | null
  /** Words mode: how much of the store the index covers. */
  indexed_pct?: number | null
  index_complete?: boolean | null
  /** Contains mode in the list: the effective window. */
  window?: EventWindow | null
}

/** One line of the grouped view: identical events, or a single row. */
export interface EventGroup {
  /** null for a single row (no key yet, or never grouped). */
  group_key: string | null
  benign_rule_id: number | null
  /** False for a single row, which has no members to list. */
  grouped: boolean
  count: number
  /** Event time of the oldest and the newest member in the window. */
  first_seen?: string | null
  last_seen?: string | null
  newest_id: number
  /** Members a finding or an IOC match references, and the newest of their ids. */
  flagged: number
  flagged_ids: number[]
  /** The newest member. */
  event: EventResponse
}

/** GET /events/groups. */
export interface EventGroupsResponse {
  groups: EventGroup[]
  page: number
  page_size: number
  has_more: boolean
  /** Upper id bound: sent back for later pages and member lists. */
  max_id: number
  window: EventWindow
  search?: SearchInfo | null
}

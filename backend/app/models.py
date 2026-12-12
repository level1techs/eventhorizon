from pydantic import BaseModel, Field
from typing import Optional

class EventResponse(BaseModel):
    id: int
    source_computer: str
    channel: Optional[str]
    event_id: Optional[int]
    provider_name: Optional[str]
    timestamp: Optional[str]
    level: Optional[str]
    message: Optional[str]
    computer_name: Optional[str]
    user_sid: Optional[str]
    process_id: Optional[int]
    thread_id: Optional[int]
    correlation_id: Optional[str]
    keywords: Optional[str]
    severity: Optional[str] = None
    source_type: Optional[str] = None
    os: Optional[str] = None
    category: Optional[str] = None
    observation_type: Optional[str] = None
    event_type: Optional[str] = None
    benign_rule_id: Optional[int] = None
    benign: Optional[dict] = None
    created_at: str
    # The sender's event time in UTC, fixed-width ISO-8601 with a Z.
    ts_utc: Optional[str] = None

class EventDetailResponse(EventResponse):
    raw_json: Optional[str]
    parsed_json: Optional[str]

class EventListResponse(BaseModel):
    events: list[EventResponse]
    total: int
    page: int
    page_size: int
    items: Optional[list[EventResponse]] = None
    limit: Optional[int] = None
    offset: Optional[int] = None
    has_more: Optional[bool] = None
    # How a search ran (mode, notes, capped total, index progress); null without one.
    search: Optional[dict] = None

class ComputerResponse(BaseModel):
    id: int
    hostname: str
    ip_address: Optional[str]
    last_seen: Optional[str]
    os_version: Optional[str]
    forwarding_method: Optional[str]
    sysmon_version: Optional[str]
    os: Optional[str] = None
    created_at: str
    updated_at: str
    event_count: Optional[int] = 0
    is_online: Optional[bool] = False
    status: Optional[str] = None

class ComputerDetailResponse(ComputerResponse):
    events_by_channel: Optional[dict] = None
    events_by_level: Optional[dict] = None
    events_24h: Optional[int] = 0
    enrollment_status: Optional[str] = None
    clock_skew_seconds: Optional[float] = None
    first_event_seen: Optional[str] = None
    last_event_seen: Optional[str] = None

class FindingCreate(BaseModel):
    event_id: int
    finding_type: str = "security"
    severity: str = "info"
    title: str
    description: Optional[str] = None

class FindingStatusUpdate(BaseModel):
    status: str
    note: Optional[str] = None

class FindingBulkUpdate(BaseModel):
    ids: list[int]
    action: str
    note: Optional[str] = None

class FindingPurgeRequest(BaseModel):
    older_than_days: int = 30
    status: list[str] = Field(default_factory=lambda: ["resolved", "false_positive"])
    # The UI uses a dry run to show how many findings the confirmation will
    # remove before the irreversible call.
    dry_run: bool = False


class EventPurgeRequest(BaseModel):
    """A targeted event purge, for noise that is already stored.

    ``event_id`` alone is a filter; ``source_computer`` and ``before`` may
    narrow it.  Without ``event_id`` both are required, so a call can never
    match the whole table.  ``before`` is an ISO-8601 event-time bound.
    Default is a dry run: the destructive call has to say ``"dry_run": false``.
    """
    event_id: Optional[int] = Field(default=None, ge=1)
    source_computer: Optional[str] = None
    before: Optional[str] = None
    dry_run: bool = True


# --- Benign baseline rules --------------------------------------------------

class BenignRuleCreate(BaseModel):
    name: str
    note: Optional[str] = None
    match: dict
    scope: str = "computer"
    computer: Optional[str] = None
    # The modal seeds `match.computer` from the anchor event.  With scope=all
    # that seed would silently narrow the rule back to the anchor host, so the
    # API drops it unless the operator typed the pattern deliberately.
    computer_match_explicit: bool = False
    # Pydantic applies 30 only when the field is omitted; an explicit null
    # means "never expires".
    expires_in_days: Optional[int] = 30
    shadow_days: int = 7
    # Optional immediate tagging of the item the operator reviewed.  The API
    # sets the tag on the anchor event/finding in the same transaction.
    tag_event_id: Optional[int] = None
    tag_finding_id: Optional[int] = None


class BenignRuleUpdate(BaseModel):
    enabled: Optional[bool] = None
    mode: Optional[str] = None
    expires_in_days: Optional[int] = None
    shadow_days: Optional[int] = None
    note: Optional[str] = None
    # Replace the match fields.  Re-validated with the same safety rules as
    # creation (strong identity, no bare filename, no wildcard-only patterns).
    match: Optional[dict] = None


class BenignRulePreviewRequest(BaseModel):
    match: dict
    scope: str = "computer"
    computer: Optional[str] = None
    lookback_days: int = 7

class StatsResponse(BaseModel):
    total_events: int = 0
    events_today: int = 0
    total_computers: int = 0
    active_computers: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    storage_mb: float = 0
    # Frontend-compat fields (Dashboard reads these)
    computers: int = 0
    computers_online: int = 0
    findings_open: int = 0
    findings_critical: int = 0
    events_24h: int = 0
    ingest_rate: float = 0
    storage_bytes: int = 0
    storage_used_pct: float = 0
    by_channel: dict = {}
    by_severity: dict = {}
    timeline: list = []


# --- Grouped event view (GET /events/groups) --------------------------------
class EventGroup(BaseModel):
    # None for a single row: no key yet, or never grouped.
    group_key: Optional[str] = None
    benign_rule_id: Optional[int] = None
    grouped: bool
    count: int
    # Event time (ts_utc) of the oldest and the newest member in the window.
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    newest_id: int
    # Members a finding or an IOC match references, and the newest of their ids.
    flagged: int = 0
    flagged_ids: list[int] = Field(default_factory=list)
    # The newest member.
    event: EventResponse


class EventGroupsResponse(BaseModel):
    groups: list[EventGroup]
    page: int
    page_size: int
    has_more: bool
    # Upper id bound: send it back for later pages and member lists.
    max_id: int
    # The effective window: from, to (None = open), clamped, default_hours, max_hours.
    window: dict
    search: Optional[dict] = None

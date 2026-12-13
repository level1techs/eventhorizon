import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from fastapi import APIRouter, Query, HTTPException
from app.channel_families import FAMILY_MEMBERS_LISTED, fold as fold_channels, members as family_members
from app.database import get_db
from app import history, search as search_index
from app.event_filters import benign_mode as parse_benign, effective_window, filter_clauses, time_bound
from app.eventtime import ts_expr
from app.grouping import WINDOW_MAX as GROUP_WINDOW_MAX
from app.models import EventResponse, EventDetailResponse, EventListResponse, EventPurgeRequest
from app.timeutil import iso_utc
from app.benign import load_rule_map, row_stamp, tag_payload
from app.housekeeping import purge_old, _refresh_holds
from app.levels import severity_from_level as _severity_from_level

logger = logging.getLogger(__name__)
router = APIRouter()

# A targeted purge is capped so one call cannot hold the writer for minutes.
# The caller repeats the call while ``truncated`` is true.
PURGE_EVENT_CAP = 500_000
PURGE_EVENT_CHUNK = 1000
PURGE_EVENT_PAUSE_SECONDS = 0.05

def _category_from_parsed(parsed_json):
    """Extract {category, observation_type, event_type} from a stored
    parsed_json payload (produced by the Linux normalizer), with graceful
    fallbacks for events that predate it."""
    if not parsed_json:
        return {}
    try:
        p = json.loads(parsed_json)
    except (TypeError, ValueError):
        return {}
    if not isinstance(p, dict):
        return {}
    return {
        "category": p.get("category") or "",
        "observation_type": p.get("category") or "",
        "event_type": p.get("event_type") or "",
    }


def _meaningful_correlation(value):
    """Return a correlation id only when it identifies a real activity.

    Windows writes an ActivityID only when one exists, but flattened
    producers send '' or '-', and some agents send the all-zero GUID.  The
    Linux/journald normalizer always leaves the field empty.  Treating any of
    those as an identifier would match every other event that shares the same
    empty value, so the value is validated before it is allowed to widen a
    query.
    """
    if value is None:
        return ""
    corr = str(value).strip()
    if not corr or corr == "-":
        return ""
    core = corr.strip("{}*").replace("-", "")
    if core and set(core) == {"0"}:
        return ""
    return corr


def _julian_expr(column):
    """SQLite expression that parses every timestamp shape we store.

    julianday() keeps sub-second precision (datetime() truncates to whole
    seconds) and accepts a trailing 'Z'; stripping the UTC suffixes also makes
    the space-separated created_at fallback parse.  Unparseable values yield
    NULL, which callers handle explicitly instead of silently matching an
    empty window.
    """
    return "julianday(replace(replace({}, 'Z', ''), '+00:00', ''))".format(column)


def _iso_from_julian(jd):
    """Convert a SQLite Julian day to an ISO-8601 UTC string."""
    if jd is None:
        return ""
    return (
        datetime.fromtimestamp((jd - 2440587.5) * 86400.0, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


@router.get(
    "/events/ingest",
    summary="Ingest Help",
    description="Returns usage instructions. The ingest endpoint only accepts POST.",
)
async def ingest_help():
    """Helpful error when someone accidentally GETs the ingest endpoint."""
    from fastapi.responses import JSONResponse
    return JSONResponse(
        status_code=400,
        content={
            "detail": "This endpoint accepts POST requests only. Use: curl -X POST ...",
            "usage": {
                "method": "POST",
                "url": "/api/v1/events/ingest",
                "content_type": "application/json",
                "auth": "Authorization: Bearer <ingest_token>",
                "example": {
                    "source_computer": "WIN-PC-01",
                    "channel": "Security",
                    "event_id": 4625,
                    "level": "warning",
                    "message": "Test event"
                }
            }
        }
    )


@router.get(
    "/events",
    response_model=EventListResponse,
    summary="List Events",
    description="""
Query normalized Windows events with filters and pagination.

Filters: `source_computer`, `channel` (exact name, any case; no wildcards),
`channel_family` (channels whose names differ only in numbers or generated
ids, given by their shape such as `session-*.scope`, where `*` stands for
those parts and is not a wildcard, or by any member's name; `GET
/events/channels` lists the families), `event_id`, `level` (accepts both the
numeric Windows codes 1-5 and string values like `info`/`warning`),
`search`/`q`, and a `from`/`to` event-time window. `computer` is an alias for
`source_computer` (the Event Log's deep links and bookmarks use it); when
both are given, `source_computer` wins. The bounds accept any ISO-8601 form
(with `Z`, an offset, or none, which means UTC) and are compared with the
normalized `ts_utc`; a bound that is not a time is a 400.

Search: whole words and numbers from the message's full-text index; `*`
after 3 or more letters or digits for a prefix; quotes for a phrase; terms
are combined with AND. Results come newest first (sorting by another column
is a 400), the total stops at 10,000 (`search.total_capped`), a search that
takes too long is a 400 asking to narrow it, and `search.indexed_pct` says
how far the index is while it catches up. `search_mode=contains` matches any
substring of the message or the raw payload instead, over 24 hours at most
(`search.window`). Without full-text support in SQLite, `search` matches
substrings as `contains` does, without the window.

Pagination: `limit`/`offset` (frontend style) or `page`/`page_size`.

Sorting: `sort_by` (created_at, timestamp or ts_utc (event time), event_id,
level, source_computer, channel) and `sort_order` (asc/desc). The default is
ingest order (`created_at` descending).

Members of a group from `GET /events/groups`: `group_key` with the group's
`benign_rule_id` (0 for untagged), the same filters, the window it returned
(`from`/`to`, compared with `ts_utc` itself) and its `max_id`. In contains
mode a group's members keep that window, up to the grouped view's 7 days.
""",
)
async def list_events(
    source_computer: str = Query(None, description="Filter by source computer"),
    computer: str = Query(
        None,
        description=(
            "Filter by source computer (alias for source_computer; the Event "
            "Log's deep links use this spelling). source_computer wins when "
            "both are given."
        ),
    ),
    channel: str = Query(None, description="Filter by channel"),
    channel_family: str = Query(None, description="Filter by a channel family: a shape such as session-*.scope"),
    event_id: int = Query(None, description="Filter by event ID"),
    level: str = Query(None, description="Filter by level (info, warning, error, critical)"),
    source_type: str = Query(None, description="Filter by source type (windows, linux_journald, linux_snoopy)"),
    os_filter: str = Query(None, alias="os", description="Filter by OS (windows, linux)"),
    benign: str = Query(
        "yes",
        description=(
            "Benign tag filter: `yes` (default, show everything), `no` (hide "
            "tagged events), `only` (tagged events only)."
        ),
    ),
    q: str = Query(None, description="Search in message text"),
    search_mode: str = Query(
        "words",
        description="`words` (default: the full-text index) or `contains` (substring, 24 h at most)",
    ),
    start_time: str = Query(None, description="Start time (ISO format)"),
    end_time: str = Query(None, description="End time (ISO format)"),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=1, le=200, description="Items per page"),
    sort_by: str = Query("created_at", description="Sort field"),
    sort_order: str = Query("desc", description="Sort order (asc/desc)"),
    # --- Frontend-compat aliases (the deployed Vue UI sends these) ---
    search: str = Query(None, description="Search in message text (alias for q)"),
    from_: str = Query(None, alias="from", description="Start time (alias for start_time)"),
    to: str = Query(None, description="End time (alias for end_time)"),
    limit: int = Query(None, ge=1, le=500, description="Items per page (alias for page_size)"),
    offset: int = Query(None, ge=0, description="Offset (alias for page)"),
    cursor: str = Query(None, description="Cursor (unused, accepted for compat)"),
    # --- Members of a group (GET /events/groups) ---
    group_key: str = Query(None, description="Only events with this grouping key"),
    benign_rule_id: int = Query(None, ge=0, description="Only events tagged by this benign rule; 0 = untagged"),
    min_id: int = Query(None, ge=0, description="Only events with an id at or above this"),
    max_id: int = Query(None, ge=0, description="Only events with an id at or below this"),
):
    db = await get_db()
    try:
        # Resolve frontend-compat aliases into canonical params.
        if q is None:
            q = search
        if start_time is None:
            start_time = from_
        if end_time is None:
            end_time = to
        if source_computer is None:
            source_computer = computer
        if page_size == 50 and limit is not None:
            page_size = limit
        if page == 1 and offset is not None:
            page = (offset // page_size) + 1

        benign_mode = parse_benign(benign)
        channel_in = (await family_members(db, channel_family)
                      if channel_family and channel_family.strip() else None)
        where_clauses, params = filter_clauses(
            source_computer=source_computer, channel=channel,
            channel_in=channel_in, source_type=source_type,
            os_filter=os_filter, event_id=event_id, level=level, benign=benign_mode,
            benign_rule_id=benign_rule_id, group_key=group_key, min_id=min_id, max_id=max_id,
        )
        # Search (app.search): words from the full-text index; a substring
        # match in contains mode (24 h at most) or without FTS5.
        plan = search_index.plan(q, search_mode) if q else None
        window = None
        if plan is not None and plan.mode == "contains":
            # A group's members keep the window the group was counted in,
            # which may by now reach back more than 24 hours; the scan is
            # one group's rows, and the grouped view's own limit applies.
            maximum = GROUP_WINDOW_MAX if group_key is not None else search_index.CONTAINS_WINDOW
            window = effective_window(start_time, end_time, default=search_index.CONTAINS_WINDOW,
                                      maximum=maximum)
            start_time, end_time = window.start_text, window.end_text
        if plan is not None and plan.mode != "words":
            like_sql, like_params = plan.like_clause()
            where_clauses.append(like_sql)
            params.extend(like_params)
        # Event-time window on the normalized column; the bounds go through
        # the same parser as ingest, so every sender's format compares right.
        # A group's members compare ts_utc itself, as the grouped view does.
        time_column = "ts_utc" if group_key is not None else ts_expr()
        for bound_name, raw_bound, operator in (
            ("from", start_time, ">="), ("to", end_time, "<="),
        ):
            bound = time_bound(bound_name, raw_bound)
            if bound is None:
                continue
            where_clauses.append(f"{time_column} {operator} ?")
            params.append(bound)

        where_sql = " AND ".join(where_clauses) if where_clauses else "1=1"
        
        # Validate sort.  Event time sorts on the normalized column, never on
        # the raw timestamp text, whose formats differ between senders.
        sort_columns = {
            "created_at": "created_at",
            "timestamp": ts_expr(),
            "ts_utc": ts_expr(),
            "event_id": "event_id",
            "level": "level",
            "source_computer": "source_computer",
            "channel": "channel",
        }
        sort_sql = sort_columns.get(sort_by, "created_at")
        if sort_order not in ("asc", "desc"):
            sort_order = "desc"
        if plan is not None and plan.mode == "words" and sort_sql != "created_at":
            # Sorting every hit by another column is what a search must not do.
            raise HTTPException(status_code=400, detail=search_index.SORT_REFUSED.format(sort_by=sort_by))
        
        # A group's members are read through the grouped view's index, so
        # the window bounds the work whatever the other filters.
        from_sql = "events INDEXED BY idx_events_ts_group" if group_key is not None else "events"

        search_info = None
        if plan is not None and plan.mode == "words":
            # A word search pages from the index; the fetch below reads
            # exactly the rows of that page, in id order.
            total, page_ids, search_info = await search_index.list_page(
                db, plan, where_sql, params, ascending=sort_order == "asc",
                limit=page_size, offset=(page - 1) * page_size,
            )
            from_sql, sort_sql, offset = "events", "id", 0
            where_sql, params = search_index.id_scope(page_ids)
        else:
            if plan is not None:
                search_info = plan.info(window.as_dict() if window else None)
            # Count
            cursor = await db.execute(f"SELECT COUNT(*) FROM {from_sql} WHERE {where_sql}", params)
            row = await cursor.fetchone()
            total = row[0] if row else 0
            offset = (page - 1) * page_size

        # Fetch
        cursor = await db.execute(
            f"""SELECT id, source_computer, channel, event_id, provider_name, timestamp, level,
                       message, computer_name, user_sid, process_id, thread_id, correlation_id,
                       keywords, source_type, os, parsed_json, benign_rule_id, created_at, ts_utc,
                       benign_rule_version, benign_mode
                FROM {from_sql} WHERE {where_sql}
                ORDER BY {sort_sql} {sort_order}, id {sort_order}
                LIMIT ? OFFSET ?""",
            params + [page_size, offset]
        )
        rows = await cursor.fetchall()
        rule_map = await load_rule_map(
            db, [row["benign_rule_id"] for row in rows if row["benign_rule_id"]]
        )
        
        events = []
        for row in rows:
            _cat = _category_from_parsed(row["parsed_json"])
            events.append(EventResponse(
                id=row["id"], source_computer=row["source_computer"],
                channel=row["channel"], event_id=row["event_id"],
                provider_name=row["provider_name"], timestamp=row["timestamp"],
                level=row["level"], message=row["message"],
                computer_name=row["computer_name"], user_sid=row["user_sid"],
                process_id=row["process_id"], thread_id=row["thread_id"],
                correlation_id=row["correlation_id"], keywords=row["keywords"],
                source_type=row["source_type"], os=row["os"],
                category=_cat.get("category") or None,
                observation_type=_cat.get("observation_type") or None,
                event_type=_cat.get("event_type") or None,
                benign_rule_id=row["benign_rule_id"],
                benign=tag_payload(
                    row["benign_rule_id"], rule_map.get(row["benign_rule_id"]), *row_stamp(row)
                ),
                severity=_severity_from_level(row["level"]),
                created_at=iso_utc(row["created_at"]),
                ts_utc=row["ts_utc"],
            ))
        
        # Return both the canonical shape and the frontend-compat shape.
        has_more = (page * page_size) < total
        return EventListResponse(
            events=events,
            items=events,
            total=total,
            page=page,
            page_size=page_size,
            limit=page_size,
            offset=(page - 1) * page_size,
            has_more=has_more,
            search=search_info,
        )
    finally:
        await db.close()

# Channel list for the event filter: capped (Linux units make it unbounded)
# and cached briefly, for at most CHANNELS_CACHE_MAX hosts at a time.
CHANNELS_LIMIT = 200
# The most frequent names folded per answer: the work a sender's made-up
# names can cause stays bounded.
CHANNEL_NAMES_READ = 10_000
CHANNELS_CACHE_SECONDS = 30.0
CHANNELS_CACHE_MAX = 256
_channels_cache: dict = {}


@router.get(
    "/events/channels",
    summary="List Channels",
    description=(
        "The event filter's channel choices: `{channels: [{name, count}], "
        "truncated, families: [{key, label, count, name_count, members}]}`, most "
        "frequent first. Names that differ only in numbers or generated ids "
        "(session-2320.scope, session-2491.scope) are one family, filtered with "
        "`channel_family=<key>`; its members are listed with it (`members`, the "
        "50 most frequent, each usable as `channel`), not in `channels`. "
        "Names that differ only in case are one channel, as the filter matches "
        "them. Optional exact, case-insensitive `source_computer`. At most 200 "
        "channels and 200 families, from the 10,000 most frequent names "
        "(`truncated` when any limit cut the answer); cached for 30 seconds. "
        "Declared before `/events/{event_id}`."
    ),
)
async def list_channels(
    source_computer: str = Query(None, description="Only this host (exact, case-insensitive)"),
):
    cache_key = (source_computer or "").lower()
    cached = _channels_cache.get(cache_key)
    if cached and time.monotonic() - cached[0] < CHANNELS_CACHE_SECONDS:
        return cached[1]
    where = "channel IS NOT NULL AND channel != ''"
    params: list = []
    if source_computer:
        where += " AND source_computer = ? COLLATE NOCASE"
        params.append(source_computer)
    db = await get_db()
    try:
        rows = await (await db.execute(
            f"""SELECT channel, COUNT(*) AS count FROM events WHERE {where}
                GROUP BY channel ORDER BY count DESC, channel LIMIT ?""",
            params + [CHANNEL_NAMES_READ + 1],
        )).fetchall()
    finally:
        await db.close()
    entries = fold_channels((row["channel"], row["count"]) for row in rows[:CHANNEL_NAMES_READ])
    plain = [entry for entry in entries if entry.channel is not None]
    families = [entry for entry in entries if entry.channel_family]
    result = {
        "channels": [{"name": entry.channel, "count": entry.count} for entry in plain[:CHANNELS_LIMIT]],
        "truncated": (len(rows) > CHANNEL_NAMES_READ or len(plain) > CHANNELS_LIMIT
                      or len(families) > CHANNELS_LIMIT),
        "families": [{"key": entry.channel_family, "label": entry.label, "count": entry.count,
                      "name_count": entry.name_count,
                      "members": [name for name, _ in entry.members[:FAMILY_MEMBERS_LISTED]]}
                     for entry in families[:CHANNELS_LIMIT]],
    }
    if len(_channels_cache) >= CHANNELS_CACHE_MAX:
        _channels_cache.clear()
    _channels_cache[cache_key] = (time.monotonic(), result)
    return result


@router.get(
    "/events/{event_id}",
    response_model=EventDetailResponse,
    summary="Get Event",
    description="Fetch a single event by ID, including its raw and parsed JSON payloads.",
)
async def get_event(event_id: int):
    db = await get_db()
    try:
        cursor = await db.execute(
            """SELECT * FROM events WHERE id = ?""", (event_id,)
        )
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Event not found")
        
        _cat = _category_from_parsed(row["parsed_json"])
        rule_map = await load_rule_map(
            db, [row["benign_rule_id"]] if row["benign_rule_id"] else []
        )
        return EventDetailResponse(
            id=row["id"], source_computer=row["source_computer"],
            channel=row["channel"], event_id=row["event_id"],
            provider_name=row["provider_name"], timestamp=row["timestamp"],
            level=row["level"], message=row["message"],
            computer_name=row["computer_name"], user_sid=row["user_sid"],
            process_id=row["process_id"], thread_id=row["thread_id"],
            correlation_id=row["correlation_id"], keywords=row["keywords"],
            source_type=row["source_type"], os=row["os"],
            category=_cat.get("category") or None,
            observation_type=_cat.get("observation_type") or None,
            event_type=_cat.get("event_type") or None,
            benign_rule_id=row["benign_rule_id"],
            benign=tag_payload(
                row["benign_rule_id"], rule_map.get(row["benign_rule_id"]), *row_stamp(row)
            ),
            severity=_severity_from_level(row["level"]),
            raw_json=row["raw_json"], parsed_json=row["parsed_json"],
            created_at=iso_utc(row["created_at"]),
            ts_utc=row["ts_utc"],
        )
    finally:
        await db.close()

@router.get(
    "/events/{event_id}/context",
    summary="Get Event Context",
    description="Return the events surrounding a given event (same computer, within a time window) for investigation context.",
)
async def get_event_context(
    event_id: int,
    window_minutes: int = Query(30, ge=1, le=1440, description="Context window in minutes (1-1440)"),
    include_other_hosts: bool = Query(
        False,
        description="Also return same-signature events from other hosts, in a separate bucket",
    ),
):
    db = await get_db()
    try:
        # Get the event first
        cursor = await db.execute("SELECT * FROM events WHERE id = ?", (event_id,))
        event = await cursor.fetchone()
        if not event:
            raise HTTPException(status_code=404, detail="Event not found")

        source = event["source_computer"]
        correlation = _meaningful_correlation(event["correlation_id"])
        channel = event["channel"] or ""
        provider = event["provider_name"] or ""
        event_code = event["event_id"]
        # A signature only says something when it is more than "some event".
        has_signature = event_code is not None and bool(
            channel.strip() or provider.strip()
        )

        # Resolve the anchor time with the same SQLite parser used for the
        # window, falling back to created_at when the event has no usable
        # timestamp (11 live rows have none).
        jd_cursor = await db.execute(
            "SELECT {} AS ts_jd, {} AS created_jd".format(
                _julian_expr("?"), _julian_expr("?")
            ),
            (event["timestamp"] or "", event["created_at"] or ""),
        )
        jd_row = await jd_cursor.fetchone()
        if jd_row["ts_jd"] is not None:
            anchor_jd, anchor_field = jd_row["ts_jd"], "timestamp"
            window_note = ""
        elif jd_row["created_jd"] is not None:
            anchor_jd, anchor_field = jd_row["created_jd"], "created_at"
            window_note = (
                "Event timestamp is missing or unparseable; the window is "
                "anchored on created_at."
            )
        else:
            anchor_jd, anchor_field = None, ""
            window_note = (
                "Event timestamp and created_at are both unusable; showing "
                "the most recent events from this host without a time window."
            )

        margin = window_minutes / 1440.0

        # Rank in SQL so LIMIT keeps the strongest relations rather than
        # merely the nearest ones: correlation matches first, then same
        # signature, then the rest of the host's events inside the window.
        rank_clauses, rank_params = [], []
        if correlation:
            rank_clauses.append("WHEN TRIM(correlation_id) = ? THEN 0")
            rank_params.append(correlation)
        if has_signature:
            rank_clauses.append(
                "WHEN IFNULL(channel,'') = IFNULL(?,'') "
                "AND IFNULL(event_id,-1) = IFNULL(?,-1) "
                "AND IFNULL(provider_name,'') = IFNULL(?,'') THEN 1"
            )
            rank_params.extend([channel, event_code, provider])
        rank_sql = (
            "CASE " + " ".join(rank_clauses) + " ELSE 2 END"
            if rank_clauses else "2"
        )

        # Related events are always scoped to the anchor's machine.  The old
        # query OR'ed in correlation_id, which matched every empty-correlation
        # event on every host when the anchor was a Linux event.
        where = ["source_computer = ?", "id != ?"]
        where_params = [source, event_id]
        if anchor_jd is not None:
            where.append("{} BETWEEN ? AND ?".format(_julian_expr("timestamp")))
            where_params.extend([anchor_jd - margin, anchor_jd + margin])

        if anchor_jd is not None:
            order_sql = "rel_rank ASC, ABS({} - ?) ASC, id ASC".format(
                _julian_expr("timestamp")
            )
            order_params = [anchor_jd]
        else:
            # No usable anchor: fall back to the host's most recent events.
            order_sql = "(ts_jd IS NULL), ts_jd DESC, id DESC"
            order_params = []

        cursor = await db.execute(
            """SELECT id, source_computer, channel, event_id, provider_name,
                      timestamp, level, message, created_at, correlation_id,
                      process_id, {jd} AS ts_jd, {rank} AS rel_rank
               FROM events
               WHERE {where}
               ORDER BY {order}
               LIMIT 50""".format(
                jd=_julian_expr("timestamp"),
                rank=rank_sql,
                where=" AND ".join(where),
                order=order_sql,
            ),
            tuple(rank_params) + tuple(where_params) + tuple(order_params),
        )
        rows = await cursor.fetchall()

        def _relation(row):
            if correlation and (row["correlation_id"] or "").strip() == correlation:
                return "same_correlation"
            if (
                has_signature
                and (row["channel"] or "") == channel
                and (row["event_id"] if row["event_id"] is not None else -1) == event_code
                and (row["provider_name"] or "") == provider
            ):
                return "same_signature"
            return "same_host"

        def _ev_dict(row, relation):
            return {
                "id": row["id"], "source_computer": row["source_computer"],
                "channel": row["channel"], "event_id": row["event_id"],
                "provider_name": row["provider_name"], "timestamp": row["timestamp"],
                "level": row["level"], "message": row["message"],
                "created_at": iso_utc(row["created_at"]),
                "correlation_id": row["correlation_id"],
                "process_id": row["process_id"],
                "relation": relation,
            }

        related = [_ev_dict(row, _relation(row)) for row in rows]

        # Frontend-compat buckets.  They are all subsets of the same-host,
        # same-window related list, so no bucket can leak another machine.
        same_computer = [r for r in related if r["source_computer"] == source]
        same_correlation = [
            r for r in related if r["relation"] == "same_correlation"
        ]
        same_provider = [
            r for r in related if (r["provider_name"] or "") == provider
        ]
        same_process = (
            [r for r in related if r["process_id"] == event["process_id"]]
            if event["process_id"] else []
        )

        # Opt-in cross-host bucket: same signature, clearly separated from
        # same-host context and never mixed into related_events.
        other_hosts = []
        other_hosts_note = ""
        if include_other_hosts:
            if not has_signature:
                other_hosts_note = (
                    "Event has no channel/event-id/provider signature to match "
                    "on other machines."
                )
            elif anchor_jd is None:
                other_hosts_note = "No usable anchor time for a cross-host window."
            else:
                cursor = await db.execute(
                    """SELECT id, source_computer, channel, event_id, provider_name,
                              timestamp, level, message, created_at, correlation_id,
                              process_id, {jd} AS ts_jd
                       FROM events
                       WHERE source_computer != ? AND id != ?
                         AND IFNULL(channel,'') = IFNULL(?,'')
                         AND IFNULL(event_id,-1) = IFNULL(?,-1)
                         AND IFNULL(provider_name,'') = IFNULL(?,'')
                         AND {jd} BETWEEN ? AND ?
                       ORDER BY ABS({jd} - ?) ASC, id ASC
                       LIMIT 50""".format(jd=_julian_expr("timestamp")),
                    (
                        source, event_id, channel, event_code, provider,
                        anchor_jd - margin, anchor_jd + margin, anchor_jd,
                    ),
                )
                other_hosts = [
                    _ev_dict(row, "other_host")
                    for row in await cursor.fetchall()
                ]

        win_from = _iso_from_julian(anchor_jd - margin) if anchor_jd is not None else ""
        win_to = _iso_from_julian(anchor_jd + margin) if anchor_jd is not None else ""

        rule_map = await load_rule_map(
            db, [event["benign_rule_id"]] if event["benign_rule_id"] else []
        )

        result = {
            "event": EventDetailResponse(
                id=event["id"], source_computer=event["source_computer"],
                channel=event["channel"], event_id=event["event_id"],
                provider_name=event["provider_name"], timestamp=event["timestamp"],
                level=event["level"], message=event["message"],
                computer_name=event["computer_name"], user_sid=event["user_sid"],
                process_id=event["process_id"], thread_id=event["thread_id"],
                correlation_id=event["correlation_id"], keywords=event["keywords"],
                benign_rule_id=event["benign_rule_id"],
                benign=tag_payload(
                    event["benign_rule_id"], rule_map.get(event["benign_rule_id"]), *row_stamp(event)
                ),
                severity=_severity_from_level(event["level"]),
                raw_json=event["raw_json"], parsed_json=event["parsed_json"],
                created_at=iso_utc(event["created_at"]),
                ts_utc=event["ts_utc"],
            ),
            "related_events": related,
            "total_related": len(related),
            # Frontend-compat fields.
            "event_id": str(event_id),
            "source_computer": source,
            "window": {
                "from": win_from,
                "to": win_to,
                "minutes": window_minutes,
                "anchor_field": anchor_field,
                "note": window_note,
            },
            "same_computer": same_computer,
            "same_process": same_process,
            "same_correlation": same_correlation,
            "same_provider": same_provider,
            "timeline": related,
        }
        if include_other_hosts:
            result["other_hosts"] = other_hosts
            result["other_hosts_note"] = other_hosts_note
        return result
    finally:
        await db.close()

@router.delete(
    "/events",
    summary="Purge Events",
    description=(
        "Delete events older than `older_than_days` (1 to 36500), optionally "
        "scoped to one computer. Events behind open or acknowledged findings "
        "are held and never deleted. Returns the number of deleted rows and "
        "of held rows."
    ),
)
async def purge_events(
    # 36500 is the longest retention the configuration accepts; a longer
    # window would put the cutoff outside the representable date range.
    older_than_days: int = Query(90, ge=1, le=36500, description="Delete events older than N days"),
    source_computer: str = Query(None, description="Delete events for specific computer only")
):
    # The same chunked, hold-aware purge as housekeeping, with one window for
    # both tiers.
    counts = await purge_old(older_than_days, older_than_days, source_computer)
    return {
        "status": "ok",
        "deleted": counts["info"] + counts["important"],
        "held_events": counts["held_events"],
    }


@router.post(
    "/events/purge",
    summary="Purge Events by Filter",
    description=(
        "Delete events matching `event_id`, optionally narrowed by "
        "`source_computer` and `before` (ISO-8601 event time). An empty "
        "filter is refused: give `event_id`, or give `source_computer` "
        "together with `before`. `dry_run` defaults to true; pass false to "
        "delete. Events behind open or acknowledged findings are held. At "
        "most 500,000 rows are deleted per call and `truncated` says more "
        "matches remain. Returns matched, deleted, dry_run, held and "
        "truncated."
    ),
)
async def purge_events_by_filter(payload: EventPurgeRequest):
    event_id = payload.event_id
    source = (payload.source_computer or "").strip()
    before_text = (payload.before or "").strip()
    if event_id is None and not (source and before_text):
        raise HTTPException(
            status_code=400,
            detail=(
                "Refusing an empty purge filter: give event_id, or "
                "source_computer together with before."
            ),
        )

    clauses: list[str] = []
    params: list = []
    if event_id is not None:
        clauses.append("event_id = ?")
        params.append(event_id)
    if source:
        clauses.append("source_computer = ? COLLATE NOCASE")
        params.append(source)
    if before_text:
        clauses.append(f"{ts_expr()} < ?")
        params.append(time_bound("before", before_text))
    where_sql = " AND ".join(clauses)

    db = await get_db()
    try:
        # The same hold definition as retention: open and acknowledged findings
        # keep their anchor and evidence events. Resolved findings do not.
        await _refresh_holds(db)
        await db.commit()

        matched = (await (await db.execute(
            f"SELECT COUNT(*) FROM events WHERE {where_sql}", params
        )).fetchone())[0]
        held = (await (await db.execute(
            f"SELECT COUNT(*) FROM events WHERE {where_sql} "
            "AND id IN (SELECT id FROM purge_hold)", params
        )).fetchone())[0]
        deletable = matched - held

        if payload.dry_run:
            return {
                "matched": matched,
                "deleted": 0,
                "dry_run": True,
                "held": held,
                "truncated": deletable > PURGE_EVENT_CAP,
            }

        deleted = 0
        last_id = 0
        while deleted < PURGE_EVENT_CAP:
            limit = min(PURGE_EVENT_CHUNK, PURGE_EVENT_CAP - deleted)
            rows = await (await db.execute(
                f"SELECT id FROM events WHERE {where_sql} AND id > ? "
                "AND id NOT IN (SELECT id FROM purge_hold) "
                "ORDER BY id LIMIT ?",
                [*params, last_id, limit],
            )).fetchall()
            if not rows:
                break
            last_id = rows[-1]["id"]
            ids = [row["id"] for row in rows]
            placeholders = ",".join("?" * len(ids))
            actual: list[int] = []
            async with history.transaction(db) as tx:
                # Holds again under the write lock: a finding opened since the
                # scan protects its events from this very delete.
                await _refresh_holds(db)
                actual = [row["id"] for row in await (await db.execute(
                    f"SELECT id FROM events WHERE id IN ({placeholders}) "
                    "AND id NOT IN (SELECT id FROM purge_hold)",
                    ids,
                )).fetchall()]
                if actual:
                    marks = ",".join("?" * len(actual))
                    released = await (await db.execute(
                        f"SELECT id, status, event_id FROM findings "
                        f"WHERE event_id IN ({marks})",
                        actual,
                    )).fetchall()
                    released.sort(key=lambda row: row["id"])
                    # A finding never loses its anchor without a history row.
                    await tx.append(
                        "finding_history",
                        [history.evidence_released_row(row) for row in released],
                    )
                    await db.execute(
                        f"UPDATE findings SET event_id = NULL "
                        f"WHERE event_id IN ({marks})",
                        actual,
                    )
                    await db.execute(
                        f"DELETE FROM events WHERE id IN ({marks})", actual
                    )
            if actual:
                deleted += len(actual)
                await search_index.forget(db, actual)
            elif len(rows) < limit:
                break
            if PURGE_EVENT_PAUSE_SECONDS:
                await asyncio.sleep(PURGE_EVENT_PAUSE_SECONDS)

        await _refresh_holds(db)
        await db.commit()
        remaining = (await (await db.execute(
            f"SELECT COUNT(*) FROM events WHERE {where_sql} "
            "AND id NOT IN (SELECT id FROM purge_hold)", params
        )).fetchone())[0]
        return {
            "matched": matched,
            "deleted": deleted,
            "dry_run": False,
            "held": held,
            "truncated": remaining > 0,
        }
    finally:
        await db.close()

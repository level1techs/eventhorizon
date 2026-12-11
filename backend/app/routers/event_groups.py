"""GET /events/groups: identical events once, with a count (app.grouping).

Declared on its own router, included before the events router, so
``/events/groups`` is never read as ``/events/{event_id}``.
"""
from fastapi import APIRouter, Query

from app import grouping
from app import search as search_index
from app.benign import load_rule_map, tag_payload
from app.channel_families import members as family_members
from app.database import get_db
from app.event_filters import benign_mode as parse_benign, effective_window, filter_clauses
from app.levels import severity_from_level
from app.models import EventGroup, EventGroupsResponse, EventResponse
from app.routers.events import _category_from_parsed
from app.timeutil import iso_utc

router = APIRouter()

_EVENT_COLUMNS = """id, source_computer, channel, event_id, provider_name, timestamp, level,
    message, computer_name, user_sid, process_id, thread_id, correlation_id,
    keywords, source_type, os, parsed_json, benign_rule_id, created_at, ts_utc"""


def _event(row, rule_map) -> EventResponse:
    """A stored row as the event list shows it."""
    category = _category_from_parsed(row["parsed_json"])
    return EventResponse(
        id=row["id"], source_computer=row["source_computer"],
        channel=row["channel"], event_id=row["event_id"],
        provider_name=row["provider_name"], timestamp=row["timestamp"],
        level=row["level"], message=row["message"],
        computer_name=row["computer_name"], user_sid=row["user_sid"],
        process_id=row["process_id"], thread_id=row["thread_id"],
        correlation_id=row["correlation_id"], keywords=row["keywords"],
        source_type=row["source_type"], os=row["os"],
        category=category.get("category") or None,
        observation_type=category.get("observation_type") or None,
        event_type=category.get("event_type") or None,
        benign_rule_id=row["benign_rule_id"],
        benign=tag_payload(row["benign_rule_id"], rule_map.get(row["benign_rule_id"])),
        severity=severity_from_level(row["level"]),
        created_at=iso_utc(row["created_at"]),
        ts_utc=row["ts_utc"],
    )


@router.get(
    "/events/groups",
    response_model=EventGroupsResponse,
    summary="List Event Groups",
    description="""
Identical events once, with a count: display only, nothing is merged or
hidden. Events share a group when their `group_key` (header, message and the
event's structured data, without record ids and times) and their benign rule
are the same.

The event-time window is mandatory: `from`/`to` (ISO-8601), 24 hours back
from `to` (or now) by default, at most 7 days (a longer window keeps its end
and is cut; `window.clamped` says so). The effective window is returned.
Filters are the event list's: `source_computer`, `channel`, `channel_family`,
`event_id`, `level`, `source_type`, `os`, `benign`, and `search`/`q` with
`search_mode`.
A search groups only its newest 10,000 hits in the window (`search` says
whether the cap cut them, and `capped_min_id` is the oldest hit kept: pass it
as `min_id` to a group's member list); `search_mode=contains` keeps the
window to 24 hours.

Groups come newest member first, with `count`, `first_seen`/`last_seen`
(event time), the newest member as `event`, and `flagged`: how many members
a finding or an IOC match references (`flagged_ids`: the newest of them).
Rows without a key (not computed yet, or never grouped: no content, or an
event that was shortened, decode-replaced or redacted) are single rows
(`grouped: false`) and never part of a group.

No total: `has_more` says whether another page follows. Send the returned
`max_id` back with later pages so they stay stable while events arrive. A
group's members are `GET /events` with `group_key`, `benign_rule_id` (0 for
untagged), the same filters, `from`/`to` of the returned window and `max_id`.
""",
)
async def list_event_groups(
    source_computer: str = Query(None, description="Filter by source computer (exact, case-insensitive)"),
    channel: str = Query(None, description="Filter by channel"),
    channel_family: str = Query(None, description="Filter by a channel family: a shape such as session-*.scope"),
    event_id: int = Query(None, description="Filter by event ID"),
    level: str = Query(None, description="Filter by level (1-5 or info, warning, error, critical)"),
    source_type: str = Query(None, description="Filter by source type"),
    os_filter: str = Query(None, alias="os", description="Filter by OS (windows, linux)"),
    benign: str = Query("yes", description="Benign tag filter: yes (default), no, only"),
    q: str = Query(None, description="Search in message text"),
    search: str = Query(None, description="Search in message text (alias for q)"),
    search_mode: str = Query("words", description="words (default) or contains (substring, 24 h at most)"),
    start_time: str = Query(None, description="Window start (alias: from)"),
    end_time: str = Query(None, description="Window end (alias: to)"),
    from_: str = Query(None, alias="from", description="Window start, event time (ISO-8601)"),
    to: str = Query(None, description="Window end, event time (ISO-8601); open when omitted"),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=1, le=200, description="Groups per page"),
    limit: int = Query(None, ge=1, le=200, description="Groups per page (alias for page_size)"),
    offset: int = Query(None, ge=0, description="Offset (alias for page)"),
    max_id: int = Query(None, ge=0, description="Upper id bound from the first page"),
):
    if q is None:
        q = search
    start = start_time if start_time is not None else from_
    end = end_time if end_time is not None else to
    if page_size == 50 and limit is not None:
        page_size = limit
    if page == 1 and offset is not None:
        page = (offset // page_size) + 1
    benign_value = parse_benign(benign)
    plan = search_index.plan(q, search_mode) if q else None
    if plan is not None and plan.mode == "contains":
        window = effective_window(start, end, default=search_index.CONTAINS_WINDOW,
                                  maximum=search_index.CONTAINS_WINDOW)
    else:
        window = effective_window(start, end, default=grouping.WINDOW_DEFAULT,
                                  maximum=grouping.WINDOW_MAX)
    db = await get_db()
    try:
        if max_id is None:
            row = await (await db.execute("SELECT COALESCE(MAX(id), 0) FROM events")).fetchone()
            max_id = row[0]
        # Resolve a family after the id bound: a name stored later only has
        # rows above it, so a member list, resolved again, never outgrows its
        # group's count.
        channel_in = (await family_members(db, channel_family)
                      if channel_family and channel_family.strip() else None)
        clauses, params = filter_clauses(
            source_computer=source_computer, channel=channel, channel_in=channel_in,
            source_type=source_type, os_filter=os_filter, event_id=event_id, level=level,
            benign=benign_value,
        )
        scope_sql, scope_params = grouping.window_scope(window.start_text, window.end_text, max_id)
        where_sql = " AND ".join([scope_sql, *clauses])
        where_params = [*scope_params, *params]
        indexed, search_info = True, None
        if plan is not None:
            # Group only the newest capped hits of the search.
            hit_ids, search_info = await search_index.capped_hits(
                db, plan, where_sql, where_params, like_source=grouping.source(indexed=True),
            )
            where_sql, where_params = search_index.id_scope(hit_ids)
            indexed = False
        rows, has_more = await grouping.page_groups(
            db, where_sql, where_params, indexed=indexed,
            limit=page_size, offset=(page - 1) * page_size,
        )
        flagged = await grouping.flagged_members(db, where_sql, where_params, rows, indexed=indexed)
        newest = [row["newest_id"] for row in rows]
        events = {}
        if newest:
            marks = ",".join("?" * len(newest))
            event_rows = await (await db.execute(
                f"SELECT {_EVENT_COLUMNS} FROM events WHERE id IN ({marks})", newest
            )).fetchall()
            rule_map = await load_rule_map(
                db, [r["benign_rule_id"] for r in event_rows if r["benign_rule_id"]]
            )
            events = {r["id"]: _event(r, rule_map) for r in event_rows}
    finally:
        await db.close()

    groups = []
    for row in rows:
        event = events.get(row["newest_id"])
        if event is None:  # purged between the two reads
            continue
        keyed = bool(row["group_key"])
        ident = grouping.group_ident(row["group_key"], row["benign_rule_id"], row["newest_id"])
        flagged_count, flagged_ids = flagged.get(ident, (0, []))
        groups.append(EventGroup(
            group_key=row["group_key"] if keyed else None,
            benign_rule_id=row["benign_rule_id"],
            grouped=keyed,
            count=row["member_count"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            newest_id=row["newest_id"],
            flagged=flagged_count,
            flagged_ids=flagged_ids,
            event=event,
        ))
    return EventGroupsResponse(
        groups=groups, page=page, page_size=page_size, has_more=has_more,
        max_id=max_id, window=window.as_dict(), search=search_info,
    )

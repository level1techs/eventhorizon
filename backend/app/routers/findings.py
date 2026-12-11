import asyncio
import json
import logging
from fastapi import APIRouter, Depends, Query, HTTPException
from app import history
from app.database import get_db
from app.history import Actor, request_actor
from app.models import (
    FindingBulkUpdate,
    FindingCreate,
    FindingPurgeRequest,
    FindingStatusUpdate,
)
from app.timeutil import iso_utc
from app.benign import load_rule_map, row_stamp, tag_payload
from app.ioc import IOC_FINDING_TYPE
from app.levels import severity_from_level

logger = logging.getLogger(__name__)
router = APIRouter()

FINDING_STATUSES = ("open", "acknowledged", "resolved", "false_positive")
BULK_ACTIONS = {
    "acknowledge": "acknowledged",
    "resolve": "resolved",
    "false_positive": "false_positive",
    "reopen": "open",
}
MAX_BULK_IDS = 1000
_BULK_CHUNK = 500
# A note is copied into the history, which is never pruned.
MAX_NOTE_CHARS = 2000
# The status column a history row needs, read under the write lock.
_STATE_COLUMNS = "id, status, acknowledged_at, acknowledged_note"


def _checked_note(note: str | None) -> str | None:
    """Refuse a note the history should not keep (a 400, not a 422)."""
    if note is None:
        return None
    if len(note) > MAX_NOTE_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"note is longer than {MAX_NOTE_CHARS} characters ({len(note)})",
        )
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in note):
        raise HTTPException(status_code=400, detail="note contains an unpaired surrogate")
    return note


def _normalize_status(value: str) -> str:
    """Validate a client-supplied status, raising a 400 (not a 422)."""
    status = (value or "").strip().lower()
    if status not in FINDING_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid status {value!r}; expected one of: "
                + ", ".join(FINDING_STATUSES)
            ),
        )
    return status


def _status_transition(status: str, note: str | None) -> tuple[str, list]:
    """Build the SET clause for a lifecycle transition.

    Moving to a non-open state stamps acknowledged_at the first time (a later
    resolve keeps the original acknowledgement time) and stores the note when
    one is supplied. Reopening clears both acknowledgement fields so the row
    is indistinguishable from a never-triaged finding.
    """
    assignments = ["status = ?", "updated_at = datetime('now')"]
    params: list = [status]
    if status == "open":
        assignments.extend(["acknowledged_at = NULL", "acknowledged_note = NULL"])
    else:
        assignments.append(
            "acknowledged_at = COALESCE(acknowledged_at, datetime('now'))"
        )
        if note is not None:
            assignments.append("acknowledged_note = ?")
            params.append(note)
    return ", ".join(assignments), params


def _chunks(values: list, size: int = _BULK_CHUNK):
    for start in range(0, len(values), size):
        yield values[start:start + size]


async def _serialize_finding(row, db, benign_map=None):
    """Serialize a findings row to the frontend shape: evidence_ids as an
    array, plus the actual evidence event objects and the anchor event."""
    import json as _json

    raw_benign_id = row["benign_rule_id"]
    if benign_map is None:
        benign_map = await load_rule_map(
            db, [raw_benign_id] if raw_benign_id else []
        )

    # Parse evidence_ids (stored as JSON array text, may be NULL).
    evidence_ids = []
    raw_eid = row["evidence_ids"]
    if raw_eid:
        try:
            parsed = _json.loads(raw_eid)
            if isinstance(parsed, list):
                evidence_ids = [str(x) for x in parsed]
        except (ValueError, TypeError):
            evidence_ids = []

    # If no evidence_ids stored, fall back to the single event_id.
    if not evidence_ids and row["event_id"] is not None:
        evidence_ids = [str(row["event_id"])]

    finding = {
        "id": row["id"],
        "event_id": row["event_id"],
        "finding_type": row["finding_type"],
        "type": row["finding_type"],
        "severity": row["severity"],
        "title": row["title"],
        "description": row["description"],
        "evidence_ids": evidence_ids,
        "ai_analysis": row["ai_analysis"],
        "model_used": row["model_used"],
        "created_at": iso_utc(row["created_at"]),
        "status": row["status"] or "open",
        "acknowledged_at": iso_utc(row["acknowledged_at"]),
        "acknowledged_note": row["acknowledged_note"],
        "updated_at": iso_utc(row["updated_at"]),
        "benign_rule_id": raw_benign_id,
        "benign": tag_payload(raw_benign_id, benign_map.get(raw_benign_id), *row_stamp(row)),
        "evidence": [],
        "missing_evidence_ids": [],
        "anchor_event": None,
        "computer": None,
    }

    # Fetch the evidence events and the anchor.  The anchor is the finding's
    # own event_id, never simply the lowest evidence id.  Evidence ids whose
    # events no longer exist (deleted by retention or with their computer)
    # are listed in missing_evidence_ids instead of vanishing silently.
    id_list = sorted({int(x) for x in evidence_ids if str(x).isdigit()})
    anchor_id = row["event_id"]
    wanted = set(id_list)
    if anchor_id is not None:
        wanted.add(int(anchor_id))
    by_id: dict = {}
    if wanted:
        fetch = sorted(wanted)
        placeholders = ",".join("?" * len(fetch))
        cur = await db.execute(
            f"""SELECT id, source_computer, channel, event_id, provider_name, timestamp,
                       level, message, computer_name, user_sid, process_id, thread_id,
                       correlation_id, keywords, created_at, ts_utc
                FROM events WHERE id IN ({placeholders})""",
            fetch,
        )
        for ev_row in await cur.fetchall():
            event = dict(ev_row)
            event["severity"] = severity_from_level(event["level"])
            if event.get("created_at"):
                event["created_at"] = iso_utc(event["created_at"])
            by_id[event["id"]] = event
    finding["evidence"] = [by_id[i] for i in id_list if i in by_id]
    finding["missing_evidence_ids"] = [str(i) for i in id_list if i not in by_id]
    anchor = by_id.get(int(anchor_id)) if anchor_id is not None else None
    finding["anchor_event"] = anchor
    if anchor is not None:
        finding["computer"] = anchor["source_computer"]
    elif finding["evidence"]:
        finding["computer"] = finding["evidence"][0]["source_computer"]

    return finding

@router.get(
    "/findings",
    summary="List Findings",
    description=(
        "List findings, optionally filtered by `severity`, `type` "
        "(`security` | `reliability` | `pattern`) and `status` (`open` | "
        "`acknowledged` | `resolved` | `false_positive`). `event_id` limits "
        "the list to findings that reference that event (anchor or evidence). "
        "Each finding "
        "includes its evidence chain and anchor event. `status_counts` reports "
        "the totals for every lifecycle state so the UI tabs stay accurate "
        "while a status filter is applied; `severity_counts` reports the "
        "totals per severity under the status and type filters (not the "
        "severity filter), so the breakdown stays whole while a severity is "
        "selected."
    ),
)
async def list_findings(
    severity: str = Query(None, description="Filter by severity"),
    finding_type: str = Query(None, description="Filter by type"),
    status: str = Query(None, description="Filter by lifecycle status"),
    event_id: int = Query(
        None,
        ge=1,
        description=(
            "Only findings that reference this event id: either its anchor "
            "event or an entry in its evidence chain"
        ),
    ),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    # Frontend-compat aliases
    type: str = Query(None, description="Filter by type (alias for finding_type)"),
    limit: int = Query(None, ge=1, le=500, description="Items per page (alias for page_size)"),
    offset: int = Query(None, ge=0, description="Offset (alias for page)")
):
    db = await get_db()
    try:
        # Resolve frontend-compat aliases.
        if finding_type is None:
            finding_type = type
        if page_size == 50 and limit is not None:
            page_size = limit
        if page == 1 and offset is not None:
            page = (offset // page_size) + 1

        # Base filters (severity/type) also scope the per-status counts; the
        # status filter itself deliberately does not, so moving between tabs
        # does not make the counts collapse to the selected tab.
        base_clauses = []
        base_params = []

        if severity:
            base_clauses.append("severity = ?")
            base_params.append(severity)
        if finding_type:
            base_clauses.append("finding_type = ?")
            base_params.append(finding_type)
        if event_id is not None:
            # evidence_ids is a JSON array of event ids.  json_each gives an
            # exact membership test (a LIKE '%1%' would also match 10, 21...);
            # the json_valid guard keeps legacy/non-JSON rows from erroring.
            base_clauses.append(
                "(event_id = ? OR EXISTS ("
                "SELECT 1 FROM json_each("
                "CASE WHEN json_valid(evidence_ids) THEN evidence_ids ELSE '[]' END"
                ") AS evidence WHERE evidence.value = ?))"
            )
            base_params.extend([event_id, event_id])

        base_sql = " AND ".join(base_clauses) if base_clauses else "1=1"

        status_counts = {value: 0 for value in FINDING_STATUSES}
        cursor = await db.execute(
            f"""SELECT COALESCE(status, 'open') AS state, COUNT(*) AS count
                FROM findings WHERE {base_sql}
                GROUP BY state""",
            base_params,
        )
        for row in await cursor.fetchall():
            if row["state"] in status_counts:
                status_counts[row["state"]] = row["count"]

        where_clauses = list(base_clauses)
        params = list(base_params)
        status_clause = None
        status_params: list = []
        if status:
            wanted = [
                part.strip().lower()
                for part in status.split(",")
                if part.strip() and part.strip().lower() != "all"
            ]
            for value in wanted:
                if value not in FINDING_STATUSES:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            f"Invalid status {value!r}; expected one of: "
                            + ", ".join(FINDING_STATUSES)
                        ),
                    )
            if wanted:
                placeholders = ",".join("?" * len(wanted))
                status_clause = f"COALESCE(status, 'open') IN ({placeholders})"
                status_params = wanted
                where_clauses.append(status_clause)
                params.extend(wanted)

        # Per-severity totals: status, type and event filters apply, the
        # severity filter does not.
        severity_clauses = [c for c in base_clauses if c != "severity = ?"]
        severity_params = list(base_params[1:] if severity else base_params)
        if status_clause:
            severity_clauses.append(status_clause)
            severity_params.extend(status_params)
        severity_sql = " AND ".join(severity_clauses) if severity_clauses else "1=1"
        severity_counts: dict[str, int] = {}
        cursor = await db.execute(
            f"""SELECT LOWER(COALESCE(severity, 'info')) AS level, COUNT(*) AS count
                FROM findings WHERE {severity_sql} GROUP BY level""",
            severity_params,
        )
        for row in await cursor.fetchall():
            severity_counts[row["level"]] = row["count"]

        where_sql = " AND ".join(where_clauses) if where_clauses else "1=1"
        
        cursor = await db.execute(f"SELECT COUNT(*) FROM findings WHERE {where_sql}", params)
        total = (await cursor.fetchone())[0]
        
        offset = (page - 1) * page_size
        # When looking up "the finding for this event", prefer a finding whose
        # anchor *is* the event over one that merely lists it in evidence, then
        # fall back to the newest row.  Generic listing keeps the plain order.
        if event_id is not None:
            order_sql = "CASE WHEN event_id = ? THEN 0 ELSE 1 END, created_at DESC"
            order_params = [event_id]
        else:
            order_sql = "created_at DESC"
            order_params = []
        cursor = await db.execute(
            f"""SELECT * FROM findings WHERE {where_sql}
                ORDER BY {order_sql} LIMIT ? OFFSET ?""",
            params + order_params + [page_size, offset]
        )
        rows = await cursor.fetchall()

        benign_map = await load_rule_map(
            db,
            [row["benign_rule_id"] for row in rows if row["benign_rule_id"]],
        )
        items = [await _serialize_finding(r, db, benign_map) for r in rows]
        return {
            "findings": items,
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "status_counts": status_counts,
            "severity_counts": severity_counts,
        }
    finally:
        await db.close()


@router.post(
    "/findings/bulk",
    summary="Bulk Update Findings",
    description=(
        "Apply one lifecycle action to up to 1000 findings. Actions: "
        "`acknowledge`, `resolve`, `false_positive`, `reopen`, `delete`. "
        "Deleting findings never deletes their linked events. Each changed "
        "finding gets one history row (a deleted one a tombstone); `updated` "
        "counts only findings that changed. A `note` is at most 2000 "
        "characters."
    ),
)
async def bulk_update_findings(payload: FindingBulkUpdate, actor: Actor = Depends(request_actor)):
    action = (payload.action or "").strip().lower()
    if action not in BULK_ACTIONS and action != "delete":
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid action {payload.action!r}; expected one of: "
                + ", ".join([*BULK_ACTIONS, "delete"])
            ),
        )
    if len(payload.ids) > MAX_BULK_IDS:
        raise HTTPException(
            status_code=400,
            detail=f"Too many ids ({len(payload.ids)}); the limit is {MAX_BULK_IDS}",
        )

    note = _checked_note(payload.note)
    ids = list(dict.fromkeys(payload.ids))  # de-duplicate while keeping order
    if not ids:
        return {"deleted": 0} if action == "delete" else {"updated": 0}

    db = await get_db()
    try:
        # One transaction for every chunk: each finding's old state is read,
        # its history row appended and the change made under one write lock.
        async with history.transaction(db) as tx:
            if action == "delete":
                deleted = 0
                for chunk in _chunks(ids):
                    placeholders = ",".join("?" * len(chunk))
                    rows = await (await db.execute(
                        f"SELECT {history.TOMBSTONE_COLUMNS} FROM findings "
                        f"WHERE id IN ({placeholders}) ORDER BY id", chunk,
                    )).fetchall()
                    if not rows:
                        continue
                    await tx.append("finding_history",
                                    [history.tombstone_row(row, "deleted", actor) for row in rows])
                    found = [row["id"] for row in rows]
                    await db.execute(
                        f"DELETE FROM findings WHERE id IN ({','.join('?' * len(found))})", found
                    )
                    deleted += len(found)
            else:
                status = BULK_ACTIONS[action]
                assignments, set_params = _status_transition(status, note)
                updated = 0
                for chunk in _chunks(ids):
                    placeholders = ",".join("?" * len(chunk))
                    rows = await (await db.execute(
                        f"SELECT {_STATE_COLUMNS} FROM findings WHERE id IN ({placeholders}) ORDER BY id",
                        chunk,
                    )).fetchall()
                    changes = [(row["id"], history.finding_change_row(row, status, note, actor))
                               for row in rows]
                    changes = [(finding_id, row) for finding_id, row in changes if row is not None]
                    if not changes:
                        continue
                    await tx.append("finding_history", [row for _, row in changes])
                    changed = [finding_id for finding_id, _ in changes]
                    await db.execute(
                        f"UPDATE findings SET {assignments} "
                        f"WHERE id IN ({','.join('?' * len(changed))})",
                        set_params + changed,
                    )
                    updated += len(changed)
        # Findings reference events; the reverse is never true, so no event
        # rows are touched here.
        return {"deleted": deleted} if action == "delete" else {"updated": updated}
    finally:
        await db.close()


@router.post(
    "/findings/purge",
    summary="Purge Findings",
    description=(
        "Delete findings older than `older_than_days` (minimum 1) whose status "
        "is in the supplied list. `dry_run` returns the match count without "
        "deleting. Events are never deleted by this endpoint. Each deleted "
        "finding leaves a tombstone in its history (action `purged`); the "
        "findings go in chunks, each its own transaction."
    ),
)
async def purge_findings(payload: FindingPurgeRequest, actor: Actor = Depends(request_actor)):
    if payload.older_than_days < 1:
        raise HTTPException(
            status_code=400, detail="older_than_days must be at least 1"
        )
    if not payload.status:
        raise HTTPException(
            status_code=400, detail="At least one status is required"
        )

    statuses = [value.strip().lower() for value in payload.status if value.strip()]
    for value in statuses:
        if value not in FINDING_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Invalid status {value!r}; expected one of: "
                    + ", ".join(FINDING_STATUSES)
                ),
            )
    if not statuses:
        raise HTTPException(
            status_code=400, detail="At least one status is required"
        )

    placeholders = ",".join("?" * len(statuses))
    where_sql = (
        f"COALESCE(status, 'open') IN ({placeholders}) "
        "AND datetime(created_at) < datetime('now', ?)"
    )
    params = statuses + [f"-{payload.older_than_days} days"]

    db = await get_db()
    try:
        cursor = await db.execute(
            f"SELECT COUNT(*) FROM findings WHERE {where_sql}", params
        )
        matched = (await cursor.fetchone())[0]

        if payload.dry_run:
            return {
                "deleted": 0,
                "matched": matched,
                "dry_run": True,
                "older_than_days": payload.older_than_days,
                "status": statuses,
            }

        # Bounded transactions: a purge interrupted half way is consistent,
        # since every deleted finding has its tombstone.
        deleted = 0
        while True:
            async with history.transaction(db) as tx:
                rows = await (await db.execute(
                    f"SELECT {history.TOMBSTONE_COLUMNS} FROM findings WHERE {where_sql} "
                    "ORDER BY id LIMIT ?", params + [history.CHUNK_ROWS],
                )).fetchall()
                if rows:
                    await tx.append("finding_history",
                                    [history.tombstone_row(row, "purged", actor) for row in rows])
                    await db.executemany("DELETE FROM findings WHERE id = ?",
                                         [(row["id"],) for row in rows])
            deleted += len(rows)
            if len(rows) < history.CHUNK_ROWS:
                break
            await asyncio.sleep(0)
        return {
            "deleted": deleted,
            "matched": matched,
            "dry_run": False,
            "older_than_days": payload.older_than_days,
            "status": statuses,
        }
    finally:
        await db.close()


def _history_item(row) -> dict:
    try:
        parsed = json.loads(row["detail_json"]) if row["detail_json"] else None
    except ValueError:
        parsed = None
    return {
        "id": row["id"],
        "finding_id": row["finding_id"],
        "at": row["at"],
        "actor": row["actor"],
        "actor_address": row["actor_address"],
        "action": row["action"],
        "from_status": row["from_status"],
        "to_status": row["to_status"],
        "note": row["note"],
        "detail": parsed,
        "detail_json": row["detail_json"],
        "hash_v": row["hash_v"],
        "prev_hash": row["prev_hash"],
        "row_hash": row["row_hash"],
    }


# Declared before /findings/{finding_id}, which would otherwise take "history".
@router.get(
    "/findings/history",
    summary="List Finding History",
    description=(
        "History rows of every finding, newest first. `action` filters by one "
        "or more comma-separated actions; `deleted` stands for every tombstone "
        "(`deleted`, `purged`, `deleted_with_computer`), which is how deleted "
        "findings stay reachable. Rows are append-only and hash-chained; see "
        "`POST /api/v1/history/verify`."
    ),
)
async def list_finding_history(
    action: str = Query(None, description="Comma-separated actions; deleted = every tombstone"),
    limit: int = Query(100, ge=1, le=1000),
):
    actions: list[str] = []
    for name in [part.strip() for part in (action or "").split(",") if part.strip()]:
        if name not in history.FINDING_ACTIONS:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid action {name!r}; expected one of: " + ", ".join(history.FINDING_ACTIONS),
            )
        actions.extend(history.TOMBSTONE_ACTIONS if name == "deleted" else [name])
    where_sql, params = "1=1", []
    if actions:
        unique = list(dict.fromkeys(actions))
        where_sql, params = f"action IN ({','.join('?' * len(unique))})", unique
    db = await get_db()
    try:
        rows = await (await db.execute(
            f"SELECT * FROM finding_history WHERE {where_sql} ORDER BY id DESC LIMIT ?",
            params + [limit],
        )).fetchall()
        items = [_history_item(row) for row in rows]
        return {"items": items, "total": len(items), "limit": limit}
    finally:
        await db.close()


@router.get(
    "/findings/{finding_id}/history",
    summary="Get Finding History",
    description=(
        "The finding's history rows, oldest first: status and note changes, "
        "released evidence, benign tags, replaced analyses and, for a deleted "
        "finding, its tombstone. Answers for deleted findings too. The "
        "finding's creation is its own created_at; it has no history row."
    ),
)
async def get_finding_history(finding_id: int):
    db = await get_db()
    try:
        rows = await (await db.execute(
            "SELECT * FROM finding_history WHERE finding_id = ? ORDER BY id", (finding_id,)
        )).fetchall()
        if not rows and not await (await db.execute(
            "SELECT 1 FROM findings WHERE id = ?", (finding_id,)
        )).fetchone():
            raise HTTPException(status_code=404, detail="Finding not found")
        items = [_history_item(row) for row in rows]
        return {"finding_id": finding_id, "items": items, "total": len(items)}
    finally:
        await db.close()


@router.get(
    "/findings/{finding_id}",
    summary="Get Finding",
    description="Fetch a single finding with its evidence events, anchor event, related findings, and any stored AI analysis.",
)
async def get_finding(finding_id: int):
    db = await get_db()
    try:
        cursor = await db.execute("SELECT * FROM findings WHERE id = ?", (finding_id,))
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found")
        
        return await _serialize_finding(row, db)
    finally:
        await db.close()


@router.patch(
    "/findings/{finding_id}",
    summary="Update Finding Status",
    description=(
        "Move a finding through its lifecycle. `status` must be one of "
        "`open`, `acknowledged`, `resolved`, `false_positive`. A supplied "
        "`note` (at most 2000 characters) is stored with the acknowledgement. "
        "Reopening clears the acknowledgement timestamp and note on the "
        "finding; its history keeps them, and the reopen note. A change of "
        "status, or a note that differs from the stored one, writes one "
        "history row; anything else changes nothing. Evidence events are "
        "untouched."
    ),
)
async def update_finding_status(finding_id: int, payload: FindingStatusUpdate,
                                actor: Actor = Depends(request_actor)):
    status = _normalize_status(payload.status)
    note = _checked_note(payload.note)

    db = await get_db()
    try:
        async with history.transaction(db) as tx:
            row = await (await db.execute(
                f"SELECT {_STATE_COLUMNS} FROM findings WHERE id = ?", (finding_id,)
            )).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Finding not found")
            change = history.finding_change_row(row, status, note, actor)
            if change is not None:
                await tx.append("finding_history", [change])
                assignments, params = _status_transition(status, note)
                await db.execute(
                    f"UPDATE findings SET {assignments} WHERE id = ?",
                    params + [finding_id],
                )

        cursor = await db.execute("SELECT * FROM findings WHERE id = ?", (finding_id,))
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found")
        return await _serialize_finding(row, db)
    finally:
        await db.close()


@router.post(
    "/findings",
    status_code=201,
    summary="Create Finding",
    description="Manually create a finding anchored to an event (e.g. a human-curated note).",
)
async def create_finding(finding: FindingCreate):
    db = await get_db()
    try:
        # Verify event exists
        cursor = await db.execute("SELECT id FROM events WHERE id = ?", (finding.event_id,))
        if not await cursor.fetchone():
            raise HTTPException(status_code=404, detail="Event not found")
        
        # The finding inherits its event's benign tag and its stamp, unless
        # it is an IOC finding: a baseline must not put a benign badge on a
        # known-bad indicator (see app.ioc).
        cursor = await db.execute(
            """INSERT INTO findings
                   (event_id, finding_type, severity, title, description,
                    status, updated_at, benign_rule_id, benign_rule_version, benign_mode)
               VALUES (?, ?, ?, ?, ?, 'open', datetime('now'),
                       CASE WHEN ? = ? THEN NULL
                            ELSE (SELECT benign_rule_id FROM events WHERE id = ?) END,
                       CASE WHEN ? = ? THEN NULL
                            ELSE (SELECT benign_rule_version FROM events WHERE id = ?) END,
                       CASE WHEN ? = ? THEN NULL
                            ELSE (SELECT benign_mode FROM events WHERE id = ?) END)""",
            (finding.event_id, finding.finding_type, finding.severity,
             finding.title, finding.description,
             *(finding.finding_type, IOC_FINDING_TYPE, finding.event_id) * 3)
        )
        await db.commit()
        finding_id = cursor.lastrowid
        
        return {"status": "ok", "id": finding_id}
    finally:
        await db.close()

@router.delete(
    "/findings/{finding_id}",
    summary="Delete Finding",
    description=(
        "Delete a finding by ID. Its history keeps a tombstone: title, "
        "severity, type, status, anchor event, creation time and evidence ids."
    ),
)
async def delete_finding(finding_id: int, actor: Actor = Depends(request_actor)):
    db = await get_db()
    try:
        async with history.transaction(db) as tx:
            row = await (await db.execute(
                f"SELECT {history.TOMBSTONE_COLUMNS} FROM findings WHERE id = ?", (finding_id,)
            )).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Finding not found")
            await tx.append("finding_history", [history.tombstone_row(row, "deleted", actor)])
            await db.execute("DELETE FROM findings WHERE id = ?", (finding_id,))
        return {"status": "ok", "deleted": finding_id}
    finally:
        await db.close()


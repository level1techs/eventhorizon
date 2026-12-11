"""IOC (Indicators of Compromise) admin API.

Manage the IOC library and view match history. Matching itself runs inside the
ingest pipeline (app/ioc.match_event and record_hits), throttled to one finding per IOC per
computer per 15 minutes.
"""
import logging

from fastapi import APIRouter, HTTPException, Query

from app.database import get_db
from app.ioc import ACTIVE_SQL

logger = logging.getLogger(__name__)
router = APIRouter()

IOC_TYPES = ("domain", "ipv4", "ipv6", "filehash", "sha256", "md5", "sha1",
             "url", "registry", "process", "substring")


@router.get(
    "/iocs/disclaimer",
    summary="IOC Disclaimer",
    description="Return the required disclaimer: IOC checks are heuristic and not a substitute for a dedicated EDR (e.g. Huntress) or network IDS (e.g. Suricata).",
)
async def ioc_disclaimer():
    return {
        "disclaimer": (
            "Event Horizon IOC checks are a lightweight heuristic layer only. "
            "They are NOT a substitute for a dedicated endpoint detection and "
            "response product (e.g. Huntress) or a network intrusion detection "
            "system (e.g. Suricata). Use them as additional context alongside "
            "a full security stack, never instead of one."
        ),
        "interval_seconds": 900,
        "interval_human": "15 minutes",
    }


@router.get(
    "/iocs",
    summary="List IOCs",
    description="Indicators that are not deleted; `active` filters on enabled (1) or disabled (0).",
)
async def list_iocs(active: int | None = Query(None, description="1 = active only, 0 = inactive")):
    db = await get_db()
    try:
        if active == 1:
            rows = await (await db.execute(
                f"SELECT * FROM iocs WHERE {ACTIVE_SQL} ORDER BY created_at DESC"
            )).fetchall()
        elif active is not None:
            rows = await (await db.execute(
                "SELECT * FROM iocs WHERE active = ? AND deleted_at IS NULL ORDER BY created_at DESC",
                (active,),
            )).fetchall()
        else:
            rows = await (await db.execute(
                "SELECT * FROM iocs WHERE deleted_at IS NULL ORDER BY created_at DESC"
            )).fetchall()
        iocs = [dict(r) for r in rows]
        for i in iocs:
            i["matches"] = (await (await db.execute(
                "SELECT COUNT(*) FROM ioc_matches WHERE ioc_id = ?", (i["id"],)
            )).fetchone())[0]
        return {"items": iocs, "total": len(iocs)}
    finally:
        await db.close()


@router.post(
    "/iocs",
    status_code=201,
    summary="Create IOC",
    description=(
        "Add an indicator. A value and type that exist as a deleted indicator "
        "restore that indicator (same id, so its match history and the "
        "15-minute throttle carry on) with the new description, source and "
        "severity; `restored` says so."
    ),
)
async def create_ioc(payload: dict):
    value = str(payload.get("value") or "").strip()
    ioc_type = str(payload.get("type") or "domain").strip()
    if not value:
        raise HTTPException(status_code=400, detail="value is required")
    if ioc_type not in IOC_TYPES:
        raise HTTPException(status_code=400, detail=f"type must be one of {IOC_TYPES}")
    fields = (str(payload.get("description") or ""),
              str(payload.get("source") or "manual"),
              str(payload.get("severity") or "high"),
              1 if payload.get("active", True) else 0)
    db = await get_db()
    try:
        existing = await (await db.execute(
            "SELECT id, deleted_at FROM iocs WHERE value = ? AND type = ?", (value, ioc_type)
        )).fetchone()
        if existing and existing["deleted_at"] is None:
            raise HTTPException(status_code=409, detail="IOC with this value+type already exists")
        if existing:
            await db.execute(
                """UPDATE iocs SET deleted_at = NULL, description = ?, source = ?, severity = ?,
                                   active = ?
                   WHERE id = ?""",
                (*fields, existing["id"]),
            )
            await db.commit()
            return {"status": "ok", "id": existing["id"], "restored": True}
        cursor = await db.execute(
            """INSERT INTO iocs (value, type, description, source, severity, active)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (value, ioc_type, *fields)
        )
        await db.commit()
        return {"status": "ok", "id": cursor.lastrowid}
    finally:
        await db.close()


@router.put(
    "/iocs/{ioc_id}",
    summary="Update IOC",
    description=(
        "Change an indicator's description, source, severity or active flag. "
        "`value` and `type` cannot change (delete the indicator and add the "
        "new one), so its match history always names what matched. A deleted "
        "indicator is 404."
    ),
)
async def update_ioc(ioc_id: int, payload: dict):
    db = await get_db()
    try:
        row = await (await db.execute(
            "SELECT id, value, type FROM iocs WHERE id = ? AND deleted_at IS NULL", (ioc_id,)
        )).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="IOC not found")
        for key in ("value", "type"):
            if key in payload and str(payload[key] or "").strip() != row[key]:
                raise HTTPException(
                    status_code=400,
                    detail=f"{key} cannot be changed; delete the indicator and add the new one",
                )
        fields = []
        params = []
        for key in ("description", "source", "severity", "active"):
            if key in payload:
                fields.append(f"{key} = ?")
                if key == "active":
                    params.append(1 if payload[key] else 0)
                else:
                    params.append(str(payload[key]))
        params.append(ioc_id)
        if fields:
            await db.execute(
                f"UPDATE iocs SET {', '.join(fields)} WHERE id = ?", params
            )
            await db.commit()
        return {"status": "ok"}
    finally:
        await db.close()


@router.delete(
    "/iocs/{ioc_id}",
    summary="Delete IOC",
    description=(
        "Delete an indicator: it stops matching and leaves the list, and its "
        "match history is kept (marked ioc_deleted). Adding the same value "
        "and type again restores it."
    ),
)
async def delete_ioc(ioc_id: int):
    db = await get_db()
    try:
        # active = 0 too: an older build, after a rollback, reads only active.
        cursor = await db.execute(
            """UPDATE iocs SET active = 0, deleted_at = datetime('now')
               WHERE id = ? AND deleted_at IS NULL""",
            (ioc_id,),
        )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="IOC not found")
        await db.commit()
        return {"status": "ok"}
    finally:
        await db.close()


@router.get("/iocs/matches", summary="IOC match history")
async def list_matches(limit: int = Query(50, ge=1, le=500)):
    db = await get_db()
    try:
        rows = await (await db.execute(
            """SELECT m.id, m.ioc_id, i.value, i.type, m.source_computer,
                      m.observed_at, m.created_at, i.deleted_at IS NOT NULL AS ioc_deleted
               FROM ioc_matches m LEFT JOIN iocs i ON i.id = m.ioc_id
               ORDER BY m.id DESC LIMIT ?""",
            (limit,)
        )).fetchall()
        items = [{**dict(r), "ioc_deleted": bool(r["ioc_deleted"])} for r in rows]
        return {"items": items, "total": len(items)}
    finally:
        await db.close()

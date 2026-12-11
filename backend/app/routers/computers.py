import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Query, HTTPException
from app import history
from app.channel_families import fold as fold_channels
from app.database import get_db
from app.eventtime import FUTURE_TOLERANCE, format_utc, ts_expr
from app.levels import severity_from_level as _severity_from_level
from app.history import Actor, request_actor
from app.models import ComputerResponse, ComputerDetailResponse
from app.timeutil import iso_utc

logger = logging.getLogger(__name__)
router = APIRouter()


# Max named bars on the per-channel chart; everything after the top-N is
# merged into a single "Other (N channels)" bar so the chart stays readable
# even on machines with hundreds of distinct channel names.
CHART_MAX_BARS = 12
# Channels excluded from the chart regardless of count — these are collector
# self-chatter / pure housekeeping (same set the ingest filter drops). They can
# still appear in the raw events list, just not as chart bars.
from app.noise_filter import LINUX_DROP_UNITS_EXACT as _DROP_UNITS  # noqa: E402
CHART_EXCLUDE_CHANNELS = _DROP_UNITS


def _housekeeping(name: str) -> bool:
    """A collector or housekeeping channel the chart leaves out."""
    return name in CHART_EXCLUDE_CHANNELS or name.startswith("snapd.")


def _chart_bars(channels: dict) -> list[dict]:
    """The computer page's "Events by channel" bars, biggest first.

    - Channels fold as the event list filters them (app.channel_families):
      names that share a shape, such as session-2320.scope and
      session-2491.scope, are one family bar, counted before the cut; case
      variants of a name are one bar.
    - Collector and housekeeping channels (eventhorizon-ship-journal,
      init.scope, apt-daily*, secureboot-db, man-db, snapd.*, ...) are left
      out, even when legacy rows exist.
    - After CHART_MAX_BARS bars, the rest merge into one "Other (N channels)"
      bar, N counting channel names (case aside).

    Each bar but Other carries the event-list filter for exactly the events
    it counts: ``channel`` or ``channel_family``. A label is never a filter.
    """
    entries = fold_channels(channels.items(), skip=_housekeeping)
    bars = [entry.bar() for entry in entries[:CHART_MAX_BARS]]
    rest = entries[CHART_MAX_BARS:]
    if rest:
        bars.append({
            "label": f"Other ({sum(entry.name_count for entry in rest)} channels)",
            "count": sum(entry.count for entry in rest),
            "name_count": sum(entry.name_count for entry in rest),
        })
    return bars


def _parse_event_ts(value):
    """Parse an event timestamp (PC clock) to epoch seconds, or None.

    Handles the formats the forwarder produces: ISO-8601 with 'Z' suffix,
    with a numeric UTC offset, or naive local time.
    """
    if not value:
        return None
    s = str(value).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            return datetime.fromisoformat(s[:-1] + "+00:00").timestamp()
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


async def _compute_clock_skew(db, hostname, sample=2000):
    """Robust median (event_timestamp - ingest_created_at) in seconds.

    event_timestamp is the PC's clock, created_at is the collector's clock at
    ingest, so a positive value means the PC clock is ahead of the collector.
    Returns None when there is no usable data.

    Robust against historical replays: only fresh events (created within the
    last 10 minutes) are considered, and any |skew| > 1 hour is treated as a
    replayed/out-of-band entry and ignored. Medians are computed over the
    surviving offsets.
    """
    cursor = await db.execute(
        """SELECT timestamp, created_at FROM events
           WHERE source_computer = ? AND timestamp IS NOT NULL AND created_at IS NOT NULL
             AND created_at >= datetime('now', '-10 minutes')
           ORDER BY id DESC LIMIT ?""",
        (hostname, sample),
    )
    rows = await cursor.fetchall()
    offsets = []
    for row in rows:
        ev = _parse_event_ts(row["timestamp"])
        if ev is None:
            continue
        try:
            # created_at is SQLite's datetime('now'): UTC without a marker.
            ing = datetime.fromisoformat(row["created_at"]).replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, TypeError):
            continue
        skew = ev - ing
        # Ignore replayed/historical entries (a live clock may be NTP-set and
        # differ by seconds/minutes, but not by hours).
        if abs(skew) > 3600:
            continue
        offsets.append(skew)
    if not offsets:
        return None
    offsets.sort()
    return offsets[len(offsets) // 2]

@router.get(
    "/computers",
    summary="List Computers",
    description="List enrolled computers with event counts, online status, and optional hostname search (`q`).",
)
async def list_computers(q: str = Query(None, description="Search by hostname")):
    db = await get_db()
    try:
        if q:
            cursor = await db.execute(
                """SELECT c.*, (SELECT COUNT(*) FROM events e WHERE e.source_computer = c.hostname) as event_count
                   FROM computers c WHERE LOWER(c.hostname) LIKE LOWER(?)
                   ORDER BY c.last_seen DESC""",
                (f"%{q}%",)
            )
        else:
            cursor = await db.execute(
                """SELECT c.*, (SELECT COUNT(*) FROM events e WHERE e.source_computer = c.hostname) as event_count
                   FROM computers c ORDER BY c.last_seen DESC"""
            )
        rows = await cursor.fetchall()
        
        computers = []
        for row in rows:
            last_seen = row["last_seen"]
            is_online = False
            if last_seen:
                # Simple check - last_seen within 5 minutes
                cursor2 = await db.execute(
                    "SELECT strftime('%s','now') - strftime('%s',?) < 300 as is_online",
                    (last_seen,)
                )
                online_row = await cursor2.fetchone()
                is_online = bool(online_row and online_row[0])
            
            computers.append(ComputerResponse(
                id=row["id"], hostname=row["hostname"],
                ip_address=row["ip_address"],
                last_seen=iso_utc(row["last_seen"]),
                os_version=row["os_version"], forwarding_method=row["forwarding_method"],
                sysmon_version=row["sysmon_version"], os=row["os"] if "os" in row.keys() else None,
                created_at=iso_utc(row["created_at"]), updated_at=iso_utc(row["updated_at"]),
                event_count=row["event_count"], is_online=is_online,
                status="online" if is_online else "offline"
            ))
        
        return {"items": computers, "total": len(computers)}
    finally:
        await db.close()

@router.get(
    "/computers/{computer_id}",
    response_model=ComputerDetailResponse,
    summary="Get Computer",
    description="Fetch a computer's detail: identity, online status, event counts by channel/level, 24h event count, enrollment status, and clock skew (median offset between the PC clock and the collector clock).",
)
async def get_computer(computer_id: int):
    db = await get_db()
    try:
        cursor = await db.execute(
            """SELECT c.*, (SELECT COUNT(*) FROM events e WHERE e.source_computer = c.hostname) as event_count
               FROM computers c WHERE c.id = ?""",
            (computer_id,)
        )
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Computer not found")
        
        # Events by channel
        cursor = await db.execute(
            "SELECT channel, COUNT(*) as cnt FROM events WHERE source_computer = ? GROUP BY channel ORDER BY cnt DESC",
            (row["hostname"],)
        )
        channels = {r["channel"]: r["cnt"] for r in await cursor.fetchall()}
        
        # Events by level
        cursor = await db.execute(
            "SELECT level, COUNT(*) as cnt FROM events WHERE source_computer = ? GROUP BY level ORDER BY cnt DESC",
            (row["hostname"],)
        )
        levels = {r["level"]: r["cnt"] for r in await cursor.fetchall()}
        
        # First/last event, by normalized event time.
        cursor = await db.execute(
            f"SELECT MIN({ts_expr()}) as first_ev, MAX({ts_expr()}) as last_ev "
            "FROM events WHERE source_computer = ?",
            (row["hostname"],)
        )
        ev_range = await cursor.fetchone()
        
        last_seen = row["last_seen"]
        is_online = False
        if last_seen:
            cursor2 = await db.execute(
                "SELECT strftime('%s','now') - strftime('%s',?) < 300 as is_online",
                (last_seen,)
            )
            online_row = await cursor2.fetchone()
            is_online = bool(online_row and online_row[0])
        
        # Events in the last 24h.
        cursor = await db.execute(
            "SELECT COUNT(*) FROM events WHERE source_computer = ? AND created_at >= datetime('now', '-1 day')",
            (row["hostname"],)
        )
        events_24h = (await cursor.fetchone())[0]

        # Enrollment status: enrolled once we have events, else pending.
        enrollment_status = "enrolled" if (row["event_count"] or 0) > 0 else "pending"

        # Clock skew: median offset between the PC clock and the collector clock.
        clock_skew_seconds = await _compute_clock_skew(db, row["hostname"])

        return ComputerDetailResponse(
            id=row["id"], hostname=row["hostname"],
            ip_address=row["ip_address"], last_seen=iso_utc(row["last_seen"]),
            os_version=row["os_version"], forwarding_method=row["forwarding_method"],
            sysmon_version=row["sysmon_version"], os=row["os"] if "os" in row.keys() else None,
            created_at=iso_utc(row["created_at"]), updated_at=iso_utc(row["updated_at"]),
            event_count=row["event_count"], is_online=is_online,
            status="online" if is_online else "offline",
            events_24h=events_24h,
            enrollment_status=enrollment_status,
            clock_skew_seconds=clock_skew_seconds,
            events_by_channel=channels, events_by_level=levels,
            first_event_seen=ev_range["first_ev"] if ev_range else None,
            last_event_seen=ev_range["last_ev"] if ev_range else None
        )
    finally:
        await db.close()

async def _delete_host(db, tx, computer_id: int, actor: Actor) -> dict:
    """The cascade of delete_computer, inside its history transaction."""
    cursor = await db.execute("SELECT hostname FROM computers WHERE id = ?", (computer_id,))
    row = await cursor.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Computer not found")

    hostname = row["hostname"]

    # findings.event_id REFERENCES events(id) has no ON DELETE, so dependent
    # rows must go first or SQLite raises FOREIGN KEY constraint failed.
    # ioc_matches has no FK on event_id, but leaving them behind would make
    # IOC history point at events that no longer exist.
    cursor = await db.execute(
        "SELECT id FROM events WHERE source_computer = ?", (hostname,)
    )
    event_ids = [r["id"] for r in await cursor.fetchall()]

    def changed(cur) -> int:
        return cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0

    deleted_findings = 0
    deleted_ioc_matches = 0

    # Matches attributed to the host, regardless of event linkage.
    deleted_ioc_matches += changed(
        await db.execute(
            "DELETE FROM ioc_matches WHERE source_computer = ?", (hostname,)
        )
    )

    # 1000 ids per statement keeps the placeholder count below SQLite's
    # historical 999-variable limit; current builds allow far more, but
    # chunking keeps this safe on every build.
    chunk_size = 1000
    for start in range(0, len(event_ids), chunk_size):
        chunk = event_ids[start:start + chunk_size]
        placeholders = ",".join("?" * len(chunk))
        # Each finding about to go leaves a tombstone, in this transaction.
        findings = await (await db.execute(
            f"SELECT {history.TOMBSTONE_COLUMNS} FROM findings "
            f"WHERE event_id IN ({placeholders}) ORDER BY id", chunk,
        )).fetchall()
        await tx.append("finding_history", [
            history.tombstone_row(finding, "deleted_with_computer", actor, hostname)
            for finding in findings
        ])
        deleted_findings += changed(
            await db.execute(
                f"DELETE FROM findings WHERE event_id IN ({placeholders})", chunk
            )
        )
        deleted_ioc_matches += changed(
            await db.execute(
                f"DELETE FROM ioc_matches WHERE event_id IN ({placeholders})", chunk
            )
        )

    deleted_events = changed(
        await db.execute(
            "DELETE FROM events WHERE source_computer = ?", (hostname,)
        )
    )
    deleted_computers = changed(
        await db.execute("DELETE FROM computers WHERE id = ?", (computer_id,))
    )
    if deleted_computers == 0:
        # Concurrently removed between the lookup and this statement.
        raise HTTPException(status_code=404, detail="Computer not found")
    return {
        "deleted_computer": hostname,
        "deleted_events": deleted_events,
        "deleted_findings": deleted_findings,
        "deleted_ioc_matches": deleted_ioc_matches,
    }


@router.delete(
    "/computers/{computer_id}",
    summary="Delete Computer",
    description=(
        "Delete a computer and all of its events, dependent findings and IOC matches, in one "
        "transaction. Returns the deleted hostname and real row counts. The triage history of "
        "the deleted findings is kept: each gets a tombstone (action `deleted_with_computer`)."
    ),
)
async def delete_computer(computer_id: int, actor: Actor = Depends(request_actor)):
    db = await get_db()
    try:
        try:
            async with history.transaction(db) as tx:
                counts = await _delete_host(db, tx, computer_id, actor)
        except sqlite3.IntegrityError as exc:
            logger.warning("delete_computer(%s) blocked: %s", computer_id, exc)
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot remove this computer because related records still "
                    f"reference its events ({exc}). No data was deleted."
                ),
            )
        return {"status": "ok", **counts}
    finally:
        await db.close()

@router.get(
    "/computers/{computer_id}/events",
    summary="Get Computer Events",
    description=(
        "Paginated events for a computer, newest first, plus a channel breakdown "
        "(`channel_bars`) and a time-bucket series (`over_time`: hourly for the "
        "last 24h, daily otherwise). Each bar is `{label, count, name_count}` "
        "with the event list's filter for exactly those events: `channel`, or "
        "`channel_family` for names that differ only in numbers or generated ids "
        "(session-*.scope: the `*` is a placeholder, not a wildcard); the merged "
        "\"Other (N channels)\" bar has neither."
    ),
)
async def get_computer_events(
    computer_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    limit: int = Query(None, ge=1, le=500, description="Items per page (alias for page_size)"),
    offset: int = Query(None, ge=0, description="Offset (alias for page)")
):
    db = await get_db()
    try:
        cursor = await db.execute("SELECT hostname FROM computers WHERE id = ?", (computer_id,))
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Computer not found")
        
        hostname = row["hostname"]
        if page_size == 50 and limit is not None:
            page_size = limit
        if page == 1 and offset is not None:
            page = (offset // page_size) + 1
        offset = (page - 1) * page_size

        cursor = await db.execute(
            "SELECT COUNT(*) FROM events WHERE source_computer = ?", (hostname,)
        )
        total = (await cursor.fetchone())[0]

        # Ingest order: a sender's (possibly forged or skewed) event time
        # must not decide what is shown first.
        cursor = await db.execute(
            """SELECT id, source_computer, channel, event_id, provider_name, timestamp, level,
                      message, created_at, ts_utc
               FROM events WHERE source_computer = ?
               ORDER BY id DESC LIMIT ? OFFSET ?""",
            (hostname, page_size, offset)
        )
        rows = await cursor.fetchall()

        # Derive severity from level (same mapping as the events router) so the
        # ComputerDetail events table shows real severity instead of "unknown".
        items = []
        for r in rows:
            item = dict(r)
            item["severity"] = _severity_from_level(item.get("level"))
            items.append(item)

        # Channel breakdown for the detail page (_chart_bars): groups, no
        # housekeeping, and the low-count tail collapsed into one bar.
        cursor = await db.execute(
            "SELECT channel, COUNT(*) as cnt FROM events WHERE source_computer = ? GROUP BY channel ORDER BY cnt DESC",
            (hostname,)
        )
        raw_channels = {r["channel"]: r["cnt"] for r in await cursor.fetchall()}
        channel_bars = _chart_bars(raw_channels)

        # Simple time-bucket series (by hour for the last 24h, else by day),
        # on the normalized event time so every sender's format counts.
        # Times in the future (a skewed or forged clock) are not "last 24 h".
        ts = ts_expr()
        now = datetime.now(timezone.utc)
        since = format_utc(now - timedelta(hours=24))
        until = format_utc(now + FUTURE_TOLERANCE)
        cursor = await db.execute(
            f"""SELECT substr({ts}, 1, 13) || ':00:00Z' as bucket, COUNT(*) as cnt
               FROM events WHERE source_computer = ? AND {ts} >= ? AND {ts} <= ?
               GROUP BY bucket ORDER BY bucket""",
            (hostname, since, until)
        )
        over_time = [{"bucket": r["bucket"], "count": r["cnt"]} for r in await cursor.fetchall()]
        if not over_time:
            cursor = await db.execute(
                f"""SELECT substr({ts}, 1, 10) as bucket, COUNT(*) as cnt
                   FROM events WHERE source_computer = ?
                   GROUP BY bucket ORDER BY bucket""",
                (hostname,)
            )
            over_time = [{"bucket": iso_utc(r["bucket"]), "count": r["cnt"]} for r in await cursor.fetchall()]

        return {
            "computer": hostname,
            "items": items,
            "events": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "channel_bars": channel_bars,
            "over_time": over_time
        }
    finally:
        await db.close()





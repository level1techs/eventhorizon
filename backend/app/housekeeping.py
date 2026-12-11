"""
Periodic housekeeping for Event Horizon: time-based retention.

- purge_old(): drop informational events older than the retention window,
  and drop warning+ events only after a much longer window (they are useful).
- run_pass(): one pass of the hourly housekeeping loop.
- backfill_event_time(): give rows without ts_utc their normalized event time
  and evidence class (startup, in the background).

There is deliberately no repetition collapse here.  The hourly collapse that
used to run in this module grouped rows by a signature that ignored their
content and deleted all but one per hour, which destroyed distinct evidence
(failed logons, process creations, suspicious script blocks) and the anchors
of open findings.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone

import aiosqlite

from app import eventtime, history, search
from app.config import settings
from app.database import get_db, get_db_path, storage_unavailable
from app.noise_filter import evidence_class

logger = logging.getLogger(__name__)

# Defaults (overridable via WELC_ settings eventually).
INFO_RETENTION_DAYS = 14      # info/verbose noise retained for 2 weeks
IMPORTANT_RETENTION_DAYS = 90  # warning+ retained for 3 months
MAX_LOCK_RETRIES = 5


async def _maintenance_db():
    """Dedicated connection for bulk maintenance work: long busy timeout so
    writes do not immediately fail while the live forwarders are ingesting.
    It opens the same file as the app (database.get_db_path)."""
    path = await get_db_path()
    db = await aiosqlite.connect(path)
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA busy_timeout = 30000")
    await db.execute("PRAGMA foreign_keys=ON")
    # WAL so readers never block the long maintenance writer.
    try:
        await db.execute("PRAGMA journal_mode=WAL")
    except Exception:
        pass
    return db


# --- Retention -------------------------------------------------------------------
# Two tiers.  The short (info) tier holds only rows that are both classed
# "standard" and informational by HEAD's level rule; everything else, including
# rows not yet classified (evidence_class NULL) and any level spelling that is
# not exactly info/verbose/information, gets the long (important) tier, which
# is never shorter than the short one.  Events that open or acknowledged
# findings reference are held: retention never deletes them.
_SHORT_TIER_SQL = (
    "(evidence_class = 'standard' AND "
    "LOWER(COALESCE(level,'info')) IN ('info','verbose','information'))"
)
_HOLDING_STATUSES = "('open','acknowledged')"
PURGE_CHUNK = 1000
PURGE_PAUSE_SECONDS = 0.05


def _cutoff(days: int) -> str:
    """created_at text for ``days`` ago (created_at is UTC 'YYYY-MM-DD HH:MM:SS')."""
    moment = datetime.now(timezone.utc) - timedelta(days=days)
    return moment.strftime("%Y-%m-%d %H:%M:%S")


async def _refresh_holds(db) -> None:
    """Fill the connection's TEMP purge_hold table with held event ids.

    Held: the anchor and every evidence id of each open or acknowledged
    finding.  evidence_ids that are not valid JSON are skipped instead of
    aborting the pass.
    """
    await db.execute("CREATE TEMP TABLE IF NOT EXISTS purge_hold (id INTEGER PRIMARY KEY)")
    await db.execute("DELETE FROM purge_hold")
    await db.execute(
        f"""INSERT OR IGNORE INTO purge_hold (id)
            SELECT event_id FROM findings
             WHERE event_id IS NOT NULL
               AND COALESCE(status, 'open') IN {_HOLDING_STATUSES}
            UNION
            SELECT CAST(evidence.value AS INTEGER)
              FROM findings,
                   json_each(CASE WHEN json_valid(findings.evidence_ids)
                                  THEN findings.evidence_ids ELSE '[]' END) AS evidence
             WHERE COALESCE(findings.status, 'open') IN {_HOLDING_STATUSES}
               AND evidence.type IN ('integer', 'text')"""
    )


async def purge_old(info_days: int = INFO_RETENTION_DAYS,
                    important_days: int = IMPORTANT_RETENTION_DAYS,
                    source_computer: str | None = None,
                    dry_run: bool = False,
                    chunk: int = PURGE_CHUNK,
                    pause: float = PURGE_PAUSE_SECONDS) -> dict:
    """Delete events past their retention tier, in short chunks.

    Rows are found by a read-only keyset scan (``id > last``), so a long run
    of held or long-tier rows can never stall the pass.  Each chunk is
    deleted by id in its own short write transaction that recomputes the
    holds and rechecks eligibility under the write lock, with a pause between
    chunks so ingest keeps getting the lock.  Findings lose their event_id
    only for rows that are actually deleted.

    Returns ``{"info": n, "important": n, "held_events": n}``: rows deleted
    from the short and the long tier (or, with ``dry_run``, rows that would
    be), and rows past their tier's age that holds kept.
    """
    info_days = int(info_days)
    important_days = max(int(important_days), info_days)
    info_cutoff, important_cutoff = _cutoff(info_days), _cutoff(important_days)
    scope_sql = " AND source_computer = ?" if source_computer else ""
    scope = [source_computer] if source_computer else []
    eligible_sql = (
        f"created_at < ? AND ({_SHORT_TIER_SQL} OR created_at < ?){scope_sql}"
    )
    eligible_params = [info_cutoff, important_cutoff, *scope]

    counts = {"info": 0, "important": 0, "held_events": 0}
    db = await _maintenance_db()
    try:
        await _refresh_holds(db)
        # The TEMP-table writes opened a transaction; end it so the scan
        # below holds no snapshot between chunks.
        await db.commit()
        last_id = 0
        while True:
            rows = await (await db.execute(
                f"""SELECT id, id IN (SELECT id FROM purge_hold) AS held,
                           {_SHORT_TIER_SQL} AS short
                      FROM events
                     WHERE id > ? AND {eligible_sql}
                     ORDER BY id LIMIT ?""",
                [last_id, *eligible_params, chunk],
            )).fetchall()
            if not rows:
                break
            last_id = rows[-1]["id"]
            ids = [row["id"] for row in rows if not row["held"]]
            if dry_run:
                counts["held_events"] += len(rows) - len(ids)
                counts["info"] += sum(1 for row in rows if not row["held"] and row["short"])
                counts["important"] += sum(1 for row in rows if not row["held"] and not row["short"])
                continue
            if ids:
                deleted = await _delete_chunk(db, ids, info_cutoff, important_cutoff, scope_sql, scope)
                counts["info"] += deleted[0]
                counts["important"] += deleted[1]
                # Deleted rows leave the search index, best effort (app.search).
                await search.forget(db, ids)
            counts["held_events"] += len(rows) - len(ids)
            if pause:
                await asyncio.sleep(pause)
    finally:
        await db.close()
    return counts


async def _delete_chunk(db, ids: list[int], info_cutoff: str, important_cutoff: str,
                        scope_sql: str, scope: list) -> tuple[int, int]:
    """Delete one chunk by id; returns (short-tier rows, long-tier rows)."""
    placeholders = ",".join("?" * len(ids))
    short_sql = (
        f"id IN ({placeholders}) AND id NOT IN (SELECT id FROM purge_hold) "
        f"AND created_at < ? AND {_SHORT_TIER_SQL}{scope_sql}"
    )
    long_sql = (
        f"id IN ({placeholders}) AND id NOT IN (SELECT id FROM purge_hold) "
        f"AND created_at < ? AND NOT {_SHORT_TIER_SQL}{scope_sql}"
    )
    short_params = [*ids, info_cutoff, *scope]
    long_params = [*ids, important_cutoff, *scope]
    for attempt in range(MAX_LOCK_RETRIES):
        try:
            # history.transaction is BEGIN IMMEDIATE; each attempt reads the
            # chain head again.
            async with history.transaction(db) as tx:
                # Holds again under the write lock: a finding opened since the
                # scan protects its events from this very delete.
                await _refresh_holds(db)
                # A finding never loses its anchor without a history row
                # (evidence_released); if that row cannot be written, nothing
                # is released or deleted.
                released = []
                for where, params in ((short_sql, short_params), (long_sql, long_params)):
                    released += await (await db.execute(
                        f"SELECT id, status, event_id FROM findings "
                        f"WHERE event_id IN (SELECT id FROM events WHERE {where})",
                        params,
                    )).fetchall()
                released.sort(key=lambda row: row["id"])
                await tx.append("finding_history", [history.evidence_released_row(row) for row in released])
                for where, params in ((short_sql, short_params), (long_sql, long_params)):
                    await db.execute(
                        f"UPDATE findings SET event_id = NULL "
                        f"WHERE event_id IN (SELECT id FROM events WHERE {where})",
                        params,
                    )
                short = (await db.execute(f"DELETE FROM events WHERE {short_sql}", short_params)).rowcount
                long_ = (await db.execute(f"DELETE FROM events WHERE {long_sql}", long_params)).rowcount
            return short, long_
        except Exception as exc:
            if storage_unavailable(exc) is None or attempt == MAX_LOCK_RETRIES - 1:
                raise
            await asyncio.sleep(2 + attempt * 2)
    return 0, 0


async def run_pass(info_days: int = INFO_RETENTION_DAYS,
                   important_days: int = IMPORTANT_RETENTION_DAYS) -> dict:
    """One pass of the housekeeping loop.

    Each step runs in its own try, so a failure is logged and reported
    without stopping the loop or the steps after it.
    """
    result: dict = {}
    try:
        result["purge"] = await purge_old(
            info_days=info_days, important_days=important_days
        )
    except Exception as exc:  # noqa: BLE001 - logged and reported, loop continues
        logger.warning("housekeeping purge failed: %s", exc)
        result["purge_error"] = str(exc)
    # The hourly history-head lines, and the daily full verify.
    try:
        result["history"] = await history.housekeeping_step()
    except Exception as exc:  # noqa: BLE001 - logged and reported, loop continues
        logger.warning("housekeeping history step failed: %s", exc)
        result["history_error"] = str(exc)
    return result


# --- Event time / evidence class backfill ------------------------------------
BACKFILL_CHUNK = 500
BACKFILL_PAUSE_SECONDS = 0.05


def _backfill_values(row) -> tuple[str, str | None, str | None]:
    """(ts_utc, evidence_class, parsed_json) for one legacy row.

    Never raises: whatever a row holds, it gets a ts_utc, so one bad row
    can never stop the backfill.  If the event time cannot be worked out,
    the row falls back to its created_at (ts_source "ingest"); if the class
    cannot, it stays NULL, which retention treats as the long tier.
    """
    created = eventtime.parse_created_at(row["created_at"]) or datetime.now(timezone.utc)
    try:
        ts_utc, flags = eventtime.event_time(row["timestamp"], created)
    except Exception as exc:  # noqa: BLE001 - one row must not stop the backfill
        logger.warning("Backfill: event time of row %s unusable (%s); using created_at",
                       row["id"], exc)
        ts_utc, flags = eventtime.format_utc(created), {"ts_source": "ingest"}

    parsed_json = row["parsed_json"]
    category = row["category"] or ""
    try:
        parsed = json.loads(parsed_json) if parsed_json else None
    except (TypeError, ValueError):
        parsed = None
    if isinstance(parsed, dict):
        category = category or str(parsed.get("category") or "")
        parsed.update(flags)
        try:
            parsed_json = json.dumps(parsed, ensure_ascii=False)
        except (TypeError, ValueError):
            parsed_json = row["parsed_json"]

    try:
        klass = evidence_class(
            source_type=row["source_type"] or "",
            channel=row["channel"] or "",
            event_id=row["event_id"],
            category=category,
            message=row["message"] or "",
        )
    except Exception as exc:  # noqa: BLE001 - NULL is the long retention tier
        logger.warning("Backfill: could not classify row %s (%s)", row["id"], exc)
        klass = None
    return ts_utc, klass, parsed_json


async def backfill_event_time(chunk: int = BACKFILL_CHUNK,
                              pause: float = BACKFILL_PAUSE_SECONDS) -> int:
    """Give every row without ts_utc its event time and evidence class.

    Runs at startup in id-ordered chunks, one short write transaction per
    chunk with a pause between chunks, so ingest keeps getting the write
    lock.  Rows an older build wrote after a rollback have NULL ts_utc too,
    so a later start picks them up.  Until it finishes, event-time queries
    fall back to created_at (eventtime.ts_expr).  Returns the rows updated.
    """
    eventtime.backfill_state["complete"] = False
    updated = 0
    last_id = 0
    db = await get_db()
    try:
        while True:
            rows = await (await db.execute(
                """SELECT id, timestamp, created_at, source_type, channel, event_id,
                          category, message, parsed_json
                   FROM events WHERE ts_utc IS NULL AND id > ?
                   ORDER BY id LIMIT ?""",
                (last_id, chunk),
            )).fetchall()
            if not rows:
                break
            values = [(*_backfill_values(row), row["id"]) for row in rows]
            try:
                await db.execute("BEGIN IMMEDIATE")
                await db.executemany(
                    """UPDATE events
                       SET ts_utc = ?, evidence_class = COALESCE(evidence_class, ?),
                           parsed_json = ?
                       WHERE id = ? AND ts_utc IS NULL""",
                    values,
                )
                await db.commit()
            except Exception as exc:
                await db.rollback()
                if storage_unavailable(exc) is None:
                    raise
                # Busy: give the writers room and retry the same chunk.
                await asyncio.sleep(1.0)
                continue
            last_id = rows[-1]["id"]
            updated += len(rows)
            await asyncio.sleep(pause)
    finally:
        await db.close()
    eventtime.backfill_state["complete"] = True
    if updated:
        logger.info("Event time backfill: %d rows updated", updated)
    return updated

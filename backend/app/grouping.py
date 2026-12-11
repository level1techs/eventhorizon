"""Grouping identical events: the key.

``events.group_key`` lets the Event Log show identical events once, with a
count.  It is display only: grouping never hides, merges or deletes a row.

The key is one pure function of what a row stores, so ingest (which feeds it
exactly the values it inserts) and the background pass over older rows
cannot disagree.  It is the first 16 bytes, as hex, of the SHA-256 of
canonical JSON over:

- the header: host, channel, provider and level lower-cased, the event id,
  and keywords, user SID and source type as stored;
- the message;
- a data extract chosen per ingest path, by allowlist (never "everything but
  a list of per-delivery fields", which would miss one and make every event
  unique):

  - bridge (WEF through OpenWEC): EventData and UserData of the OpenWEC event
    carried in the flat event's ``raw_json`` string;
  - bulk (Winlogbeat): ``winlog.event_data`` and ``winlog.user_data``;
  - Linux shipper: ``fields`` without boot id, address and version fields;
  - everything else (the PowerShell forwarder, the laptop script, nxlog,
    Fluent Bit, other senders): nothing, so header and message only, until
    their shapes are verified.

Record ids, times, process and thread ids and the transport envelope are not
part of the key, so the same event delivered twice, or repeated, shares it.

``''`` marks a row that is never grouped: no message and no data, or an event
that a forwarder shortened (``truncated``) or ingest changed
(``decode_replaced``, ``redacted``).  NULL means "not computed yet".
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from datetime import timedelta
from typing import Any, Mapping

from app.database import get_db, storage_unavailable

logger = logging.getLogger(__name__)

KEY_BYTES = 16

# The columns the key reads, for callers that select them.
KEY_COLUMNS = (
    "source_computer", "channel", "event_id", "provider_name", "level", "keywords",
    "user_sid", "source_type", "message", "raw_json", "parsed_json",
)

# The source types ingest runs through the Linux normalizer.
_LINUX_SOURCE_TYPES = frozenset({"linux_journald", "linux_snoopy", "journald", "linux"})
# Host facts the Linux shipper repeats on every event: a reboot, a new
# address or an upgrade must not start new groups.
_LINUX_HOST_FIELDS = frozenset({"boot_id", "ip_address", "os_version", "agent_version"})
# parsed_json markers of an event ingest had to change.
_CHANGED_MARKERS = ("decode_replaced", "redacted")


def _loads(text: Any) -> Any:
    """Parsed JSON text, or None when it is not readable JSON."""
    if not isinstance(text, str) or not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _has_content(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return any(_has_content(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_content(item) for item in value)
    return True


def data_extract(row: Mapping[str, Any], raw: Any, parsed: Any) -> dict:
    """The allowlisted structured data of a row (see the module docstring)."""
    raw = raw if isinstance(raw, dict) else {}
    if isinstance(parsed, dict) and "winlogbeat" in parsed:
        winlog = raw.get("winlog") if isinstance(raw.get("winlog"), dict) else {}
        return {"event_data": winlog.get("event_data"), "user_data": winlog.get("user_data")}
    if _text(row["source_type"]).lower() in _LINUX_SOURCE_TYPES:
        fields = raw.get("fields")
        if not isinstance(fields, dict):
            return {}
        return {name: value for name, value in fields.items() if name not in _LINUX_HOST_FIELDS}
    inner = _loads(raw.get("raw_json"))
    if isinstance(inner, dict) and isinstance(inner.get("System"), dict):
        return {"EventData": inner.get("EventData"), "UserData": inner.get("UserData")}
    return {}


def _key(row: Mapping[str, Any]) -> str:
    raw = _loads(row["raw_json"])
    parsed = _loads(row["parsed_json"])
    if isinstance(raw, dict) and raw.get("truncated"):
        return ""
    if isinstance(parsed, dict) and any(parsed.get(marker) for marker in _CHANGED_MARKERS):
        return ""
    message = _text(row["message"])
    extract = data_extract(row, raw, parsed)
    if not message.strip() and not _has_content(extract):
        return ""
    header = [
        _text(row["source_computer"]).lower(),
        _text(row["channel"]).lower(),
        row["event_id"],
        _text(row["provider_name"]).lower(),
        _text(row["level"]).lower(),
        _text(row["keywords"]),
        _text(row["user_sid"]),
        _text(row["source_type"]),
    ]
    # ASCII-only JSON: encoding can never fail, whatever the text holds.
    canonical = json.dumps([header, message, extract], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).digest()[:KEY_BYTES].hex()


def group_key(row: Mapping[str, Any]) -> str:
    """The grouping key of a stored row: 32 hex characters, or '' (never grouped).

    ``row`` maps every name in KEY_COLUMNS to the stored value.  Never
    raises: a row the function cannot read is never grouped, and an event
    is never rejected because of its key.
    """
    try:
        return _key(row)
    except Exception as exc:  # noqa: BLE001 - '' is the safe answer: shown on its own
        logger.warning("Group key: row %s not keyed (%s)", _text(row.get("id") if hasattr(row, "get") else ""), exc)
        return ""


# --- Background pass ------------------------------------------------------------
BACKFILL_CHUNK = 500
BACKFILL_PAUSE_SECONDS = 0.05


async def backfill_group_keys(chunk: int = BACKFILL_CHUNK,
                              pause: float = BACKFILL_PAUSE_SECONDS) -> int:
    """Give every row without a grouping key its key; returns the rows keyed.

    Rows from before schema 3, and rows an older build wrote after a
    rollback, have group_key NULL; nothing else does.  They are visited in
    id order (group_key IS NULL AND id > the last row done), one short write
    transaction per chunk with a pause between chunks, so ingest keeps
    getting the write lock; a busy database retries the same chunk.  Rows
    that are never grouped get '' and are not visited again.
    """
    updated = 0
    last_id = 0
    columns = ", ".join(("id",) + KEY_COLUMNS)
    db = await get_db()
    try:
        while True:
            rows = await (await db.execute(
                f"SELECT {columns} FROM events WHERE group_key IS NULL AND id > ? "
                "ORDER BY id LIMIT ?",
                (last_id, chunk),
            )).fetchall()
            if not rows:
                break
            # Parsing payloads is CPU work: keep it off the event loop.
            values = await asyncio.to_thread(
                lambda: [(group_key(row), row["id"]) for row in rows]
            )
            try:
                await db.execute("BEGIN IMMEDIATE")
                await db.executemany(
                    "UPDATE events SET group_key = ? WHERE id = ? AND group_key IS NULL",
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
            if pause:
                await asyncio.sleep(pause)
    finally:
        await db.close()
    if updated:
        logger.info("Group key backfill: %d rows keyed", updated)
    return updated


# --- Grouped view queries ---------------------------------------------------------
# Groups are counted at query time, so nothing can drift: purge, a rollback
# and the backfill need no bookkeeping.  The work follows the rows in the
# window, which is therefore mandatory and bounded.
WINDOW_DEFAULT = timedelta(hours=24)
WINDOW_MAX = timedelta(days=7)
# Flagged member ids returned per group (the count covers them all).
FLAGGED_IDS_SHOWN = 20
INDEX_NAME = "idx_events_ts_group"

# Event ids referenced by a finding (its anchor or its evidence chain) or by
# an IOC match.
FLAGGED_IDS_SQL = """SELECT event_id FROM findings WHERE event_id IS NOT NULL
    UNION
    SELECT CAST(evidence.value AS INTEGER)
      FROM findings,
           json_each(CASE WHEN json_valid(findings.evidence_ids)
                          THEN findings.evidence_ids ELSE '[]' END) AS evidence
     WHERE evidence.type IN ('integer', 'text')
    UNION
    SELECT event_id FROM ioc_matches WHERE event_id IS NOT NULL"""


def window_scope(start: str, end: str | None, max_id: int) -> tuple[str, list]:
    """WHERE clause for the window on ts_utc and the upper id bound."""
    clauses = ["ts_utc >= ?"]
    params: list = [start]
    if end is not None:
        clauses.append("ts_utc <= ?")
        params.append(end)
    clauses.append("id <= ?")
    params.append(max_id)
    return " AND ".join(clauses), params


def source(indexed: bool) -> str:
    """FROM for grouped-view queries; ``indexed`` pins the window's index.

    Without statistics the planner would trade the window for another index
    (all untagged rows, or every id below the bound); pinning the index keeps
    the work bounded by the window.  A scope of explicit ids needs no pin.
    """
    return f"events INDEXED BY {INDEX_NAME}" if indexed else "events"


def groups_sql(where_sql: str, indexed: bool = True) -> str:
    """One page of groups, newest member first; LIMIT and OFFSET come last.

    Rows without a key (NULL: not computed yet; '': never grouped) group by
    their own id, so they come back as single rows and are never part of a
    group.  Tagged and untagged copies, and copies tagged by different
    rules, are separate groups.
    """
    return f"""SELECT group_key, benign_rule_id, COUNT(*) AS member_count,
                      MIN(ts_utc) AS first_seen, MAX(ts_utc) AS last_seen,
                      MAX(id) AS newest_id
                 FROM {source(indexed)}
                WHERE {where_sql}
                GROUP BY COALESCE(NULLIF(group_key, ''), 'id:' || id), benign_rule_id
                ORDER BY newest_id DESC
                LIMIT ? OFFSET ?"""


async def page_groups(db, where_sql: str, params: list, *, indexed: bool,
                      limit: int, offset: int) -> tuple[list, bool]:
    """(groups on the page, whether more follow); one row more tells."""
    rows = await (await db.execute(
        groups_sql(where_sql, indexed), [*params, limit + 1, offset]
    )).fetchall()
    return list(rows[:limit]), len(rows) > limit


def group_ident(group_key: str | None, benign_rule_id: int | None, newest_id: int) -> tuple:
    """A group's identity on a page: key and rule, or the id of a single row."""
    if group_key:
        return ("key", group_key, benign_rule_id)
    return ("id", newest_id)


async def flagged_members(db, where_sql: str, params: list, groups: list, *,
                          indexed: bool) -> dict[tuple, tuple[int, list[int]]]:
    """Per group on the page: (members a finding or IOC match references, their ids).

    Counted only for the groups on the page, inside the same scope, after
    the page is chosen; ids are the newest FLAGGED_IDS_SHOWN.
    """
    keyed = {(g["group_key"], g["benign_rule_id"]) for g in groups if g["group_key"]}
    singles = {g["newest_id"] for g in groups if not g["group_key"]}
    if not keyed and not singles:
        return {}
    alternatives, member_params = [], []
    keys = sorted({key for key, _rule in keyed})
    if keys:
        alternatives.append(f"group_key IN ({','.join('?' * len(keys))})")
        member_params.extend(keys)
    if singles:
        alternatives.append(f"id IN ({','.join('?' * len(singles))})")
        member_params.extend(sorted(singles))
    rows = await (await db.execute(
        f"""SELECT id, group_key, benign_rule_id FROM {source(indexed)}
             WHERE {where_sql} AND ({' OR '.join(alternatives)})
               AND id IN ({FLAGGED_IDS_SQL})
             ORDER BY id DESC""",
        [*params, *member_params],
    )).fetchall()
    found: dict[tuple, tuple[int, list[int]]] = {}
    for row in rows:
        if row["group_key"] and (row["group_key"], row["benign_rule_id"]) in keyed:
            ident = group_ident(row["group_key"], row["benign_rule_id"], row["id"])
        elif not row["group_key"] and row["id"] in singles:
            ident = group_ident(None, None, row["id"])
        else:
            continue
        count, ids = found.get(ident, (0, []))
        if len(ids) < FLAGGED_IDS_SHOWN:
            ids = [*ids, row["id"]]
        found[ident] = (count + 1, ids)
    return found

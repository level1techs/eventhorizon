"""Minimal Elasticsearch-compatible ingest for Winlogbeat.

Winlogbeat has no generic HTTP output: it speaks the Elasticsearch ``_bulk``
protocol and probes the cluster root before it starts shipping.  This module
implements just enough of that protocol for Winlogbeat to work against Event
Horizon:

* ``GET /`` / ``HEAD /`` return an Elasticsearch 7.17 style version body when
  the caller looks like an Elastic client (Winlogbeat's ping).  Browsers still
  get the SPA shell from the same route.
* ``POST /api/v1/events/_bulk`` (and the root ``/_bulk`` alias) accept NDJSON
  action/document pairs, ignore the action metadata, map each Winlogbeat event
  document onto the Event Horizon schema, and answer with the ES bulk response
  shape.

The normal ingest-token rule applies: public while ``WELC_INGEST_TOKEN`` is
unset, bearer-token required otherwise.  Admin authentication deliberately
does not apply: Winlogbeat cannot participate in the collector's admin auth.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import zlib
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, JSONResponse

from app import auth, ingest_keys
from app.bodylimit import BodyTooLarge, gunzip, read_body
from app.config import settings
from app.database import get_db
from app.eventtime import event_time
from app.ingest_common import (
    REPLACEMENT_CHAR,
    decode_body,
    may_contain_surrogates,
    parse_redacted,
    rejection,
    scrub_surrogates,
    secrets_to_redact,
    sqlite_int,
    storage_unavailable_response,
)
from app.ioc import load_active_iocs, match_event as match_iocs, record_hits
from app.levels import severity_from_level
from app.sse_manager import sse_manager
from app.benign import evaluate_event, load_rules, record_rule_matches, tag_stamp
from app.grouping import group_key as compute_group_key
from app.noise_filter import evidence_class

logger = logging.getLogger(__name__)

# Included under /api/v1 (so the documented endpoint is
# /api/v1/events/_bulk) and at the root for clients that ignore `path`.
api_router = APIRouter()
root_router = APIRouter()

_ES_INFO = {
    "name": "eventhorizon",
    "cluster_name": "eventhorizon",
    "cluster_uuid": "eventhorizon-standalone",
    "version": {
        "number": "7.17.0",
        "build_flavor": "default",
        "build_type": "tar",
        "build_hash": "0000000000000000000000000000000000000000",
        "build_date": "2026-01-01T00:00:00.000000Z",
        "build_snapshot": False,
        "lucene_version": "8.11.1",
        "minimum_wire_compatibility_version": "6.8.0",
        "minimum_index_compatibility_version": "6.0.0-beta1",
    },
    "tagline": "You Know, for Search",
}

_LEVEL_MAP = {
    "critical": "critical",
    "fatal": "critical",
    "crit": "critical",
    "error": "error",
    "err": "error",
    "warning": "warning",
    "warn": "warning",
    "information": "info",
    "informational": "info",
    "info": "info",
    "debug": "info",
    "trace": "info",
    "verbose": "info",
}


def _norm_path(path: str) -> str:
    if not path:
        return "/"
    return path.rstrip("/") or "/"


def _is_es_client(request: Request) -> bool:
    """True for Winlogbeat/Elastic clients, false for a browser."""
    ua = (request.headers.get("user-agent") or "").lower()
    accept = (request.headers.get("accept") or "").lower()
    return (
        "winlogbeat" in ua
        or "go-elasticsearch" in ua
        or "elastic" in accept
        or "application/vnd.elasticsearch" in accept
    )


def _token_ok(request: Request) -> tuple[bool, int | None]:
    """Same rule as POST /api/v1/events/ingest: open when no credential exists.

    Returns ``(accepted, matched_key_id)``; the key id is None for the shared
    WELC_INGEST_TOKEN, matching auth._ingest_credential.
    """
    if not auth.ingest_auth_required():
        return True, None
    return auth._ingest_credential(request)


def _unauthorized() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={
            "error": {
                "type": "security_exception",
                "reason": (
                    "Invalid or missing ingest token. Include header: "
                    "Authorization: Bearer <token>"
                ),
            },
            "status": 401,
        },
        headers={"Cache-Control": "no-store"},
    )


def _static_index_path() -> str:
    return os.path.join(os.path.dirname(__file__), "..", "..", "static", "index.html")


@root_router.get("/", include_in_schema=False)
@root_router.head("/", include_in_schema=False)
async def es_root(request: Request):
    """Elasticsearch ping for Winlogbeat; the SPA shell for browsers."""
    if _is_es_client(request):
        return JSONResponse(_ES_INFO, headers={"Cache-Control": "no-store"})
    index = os.path.abspath(_static_index_path())
    if os.path.exists(index):
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
    return JSONResponse(
        {
            "service": "Event Horizon - Event Log Collector",
            "version": settings.version,
            "docs": "/docs",
        }
    )


@root_router.get("/_license", include_in_schema=False)
@root_router.get("/_xpack", include_in_schema=False)
async def es_license():
    """Small compatibility shims for Beats' optional capability probes."""
    return JSONResponse(
        {
            "license": {
                "status": "active",
                "type": "basic",
                "uid": "eventhorizon",
                "issue_date": "2026-01-01T00:00:00.000Z",
            },
            "features": {},
        },
        headers={"Cache-Control": "no-store"},
    )


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        try:
            return json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            return default
    return str(value)


def _as_int(value: Any, default: int | None = None) -> int | None:
    number, _out_of_range = sqlite_int(value)
    return default if number is None else number


def _map_level(doc: dict, winlog: dict, event: dict) -> str:
    raw = (
        _as_dict(doc.get("log")).get("level")
        or winlog.get("level")
        or _as_dict(event).get("severity")
        or ""
    )
    return _LEVEL_MAP.get(_as_str(raw).strip().lower(), "info")


def _map_document(doc: dict, flags: dict | None = None, received: datetime | None = None) -> dict | None:
    """Map one Winlogbeat event document onto the Event Horizon flat schema.

    ``flags`` are ingest markers (for example ``decode_replaced``) recorded in
    ``parsed_json`` so the stored event says what ingest had to change.
    """
    if not isinstance(doc, dict):
        return None

    host = _as_dict(doc.get("host"))
    winlog = _as_dict(doc.get("winlog"))
    event = _as_dict(doc.get("event"))
    agent = _as_dict(doc.get("agent"))

    source = (
        _as_str(host.get("name"))
        or _as_str(host.get("hostname"))
        or _as_str(agent.get("name"))
        or "unknown"
    )
    channel = _as_str(winlog.get("channel")) or _as_str(event.get("module")) or "ForwardedEvents"
    out_of_range = []
    event_id, too_large = sqlite_int(winlog.get("event_id"))
    if too_large:
        out_of_range.append("event_id")
    if event_id is None:
        event_id, too_large = sqlite_int(event.get("code"))
        if too_large:
            out_of_range.append("event_id")
    provider = _as_str(winlog.get("provider_name")) or _as_str(event.get("provider"))
    timestamp = (
        _as_str(doc.get("@timestamp"))
        or _as_str(event.get("created"))
        or _as_str(winlog.get("time_created"))
    )
    message = _as_str(doc.get("message")) or _as_str(winlog.get("message"))
    event_data = _as_dict(winlog.get("event_data"))
    level = _map_level(doc, winlog, event)
    ts_utc, time_flags = event_time(timestamp, received or datetime.now(timezone.utc))

    parsed = {
        "source_type": "windows",
        "fields": event_data,
        "winlogbeat": {
            "channel": channel,
            "event_id": event_id,
            "provider_name": provider,
            "record_id": winlog.get("record_id"),
            "level": winlog.get("level"),
        },
    }
    parsed.update(time_flags)
    if out_of_range:
        parsed["out_of_range"] = sorted(set(out_of_range))
    if flags:
        parsed.update(flags)

    return {
        "source_computer": source,
        "channel": channel,
        "event_id": event_id,
        "provider_name": provider,
        "timestamp": timestamp,
        "level": level,
        "message": message,
        "computer_name": source,
        "user_sid": _as_str(_as_dict(winlog.get("user")).get("identifier")),
        "source_type": "windows",
        "os": "windows",
        "fields": event_data,
        "raw_json": json.dumps(doc, ensure_ascii=False),
        "parsed_json": json.dumps(parsed, ensure_ascii=False),
        "ts_utc": ts_utc,
        "evidence_class": evidence_class(
            source_type="windows", channel=channel, event_id=event_id, message=message,
        ),
    }


def _parse_ndjson(text: str, text_replaced: bool = False) -> tuple[list[dict], list[dict]]:
    """Split NDJSON into ordered operations.

    Returns ``(ops, items)`` where ``ops`` contains only insertable documents
    and ``items`` is the response array in request order.  A malformed action
    or document produces a per-item error instead of failing the whole batch.
    Items for insertable documents get their status only after the batch is
    stored (see ``_store``).
    """
    scrub = may_contain_surrogates(text)
    secrets = secrets_to_redact()
    received = datetime.now(timezone.utc)
    # NDJSON ends each line with "\n" (optionally "\r\n").  str.splitlines()
    # would also split at U+2028, U+2029, U+0085 and other separators that a
    # JSON string may hold verbatim, cutting a document in two.
    lines = text.split("\n")
    if lines and not lines[-1]:
        lines.pop()  # the newline that ends the last line
    ops: list[dict] = []
    items: list[dict] = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            i += 1
            continue

        try:
            action = json.loads(line)
        except json.JSONDecodeError as exc:
            items.append(
                {"index": {"status": 400, "error": {"type": "parse_exception", "reason": f"invalid action line: {exc}"}}}
            )
            i += 1
            continue

        if not isinstance(action, dict):
            items.append(
                {"index": {"status": 400, "error": {"type": "parse_exception", "reason": "action line is not a JSON object"}}}
            )
            i += 1
            continue

        operation = next(
            (key for key in ("index", "create", "update", "delete") if key in action),
            None,
        )
        if operation is None:
            items.append(
                {"index": {"status": 400, "error": {"type": "parse_exception", "reason": "unrecognised bulk action"}}}
            )
            i += 1
            continue

        if operation == "delete":
            # No document follows a delete action.  Nothing to store, but the
            # client expects a successful item.
            items.append({"delete": {"status": 200}})
            i += 1
            continue

        if i + 1 >= len(lines):
            items.append(
                {"index": {"status": 400, "error": {"type": "parse_exception", "reason": "missing document line"}}}
            )
            i += 1
            continue

        try:
            # The collector's own tokens are replaced before the document is
            # stored, matched or forwarded.
            doc, redacted = parse_redacted(lines[i + 1], secrets)
        except json.JSONDecodeError as exc:
            items.append(
                {"index": {"status": 400, "error": {"type": "parse_exception", "reason": f"invalid document line: {exc}"}}}
            )
            i += 2
            continue

        replaced = text_replaced and REPLACEMENT_CHAR in lines[i + 1]
        if scrub:
            # A JSON-escaped lone surrogate cannot be stored by SQLite.
            doc, scrubbed = scrub_surrogates(doc)
            replaced = replaced or scrubbed
        flags = {}
        if replaced:
            flags["decode_replaced"] = True
        if redacted:
            flags["redacted"] = True
        mapped = _map_document(doc, flags or None, received)
        if mapped is None:
            items.append(
                {"index": {"status": 400, "error": {"type": "parse_exception", "reason": "document is not a JSON object"}}}
            )
            i += 2
            continue

        ops.append({"mapped": mapped, "item_index": len(items)})
        items.append({"index": {"_index": "winlogbeat"}})
        i += 2

    return ops, items


async def _store(ops: list[dict], items: list[dict]) -> None:
    """Insert mapped operations, then fill in each item's status.

    One transaction for the batch and one savepoint per document: a document
    that cannot be stored gets a 400 item and the rest are kept.  Storage
    failures (busy, full, I/O) propagate, and the caller answers 503 for the
    whole request.  Item statuses are written only after the commit, so a
    client never sees "created" for a document that was not stored.
    """
    if not ops:
        return

    db = await get_db()
    try:
        benign_rules = await load_rules(db)
        iocs = await load_active_iocs(db)
        benign_hits: dict[int, int] = {}
        stored: list[dict] = []
        rejected: list[tuple[dict, dict]] = []
        await db.execute("BEGIN IMMEDIATE")
        for position, op in enumerate(ops):
            await db.execute("SAVEPOINT bulk_event")
            try:
                event = op["mapped"]
                # A document that matches an indicator is evidence.
                ioc_hits = match_iocs(event, iocs) if iocs else []
                if ioc_hits:
                    event["evidence_class"] = "evidence"
                benign_rule_id = evaluate_event(
                    event, event["source_computer"], benign_rules
                )
                # The grouping key of exactly the values stored below
                # (app.grouping); keywords are stored empty on this route.
                group_key = compute_group_key({**event, "keywords": ""})
                # The tagging rule's version and mode now, from the same read
                # as its criteria.
                benign_rule_version, benign_mode = tag_stamp(benign_rules, benign_rule_id)
                cursor = await db.execute(
                    """INSERT INTO events
                       (source_computer, channel, event_id, provider_name, timestamp, level,
                        message, raw_json, parsed_json, computer_name, user_sid, process_id,
                        thread_id, correlation_id, keywords, source_type, os,
                        observer, subject, category, event_type, benign_rule_id,
                        ts_utc, evidence_class,
                        group_key, benign_rule_version, benign_mode)  -- key (schema 3), tag stamp (history)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                               ?, ?, ?)""",
                    (
                        event["source_computer"],
                        event["channel"],
                        event["event_id"],
                        event["provider_name"],
                        event["timestamp"],
                        event["level"],
                        event["message"],
                        event["raw_json"],
                        event["parsed_json"],
                        event["computer_name"],
                        event["user_sid"],
                        None,
                        None,
                        "",
                        "",
                        event["source_type"],
                        event["os"],
                        event["source_computer"],
                        event["source_computer"],
                        "",
                        "",
                        benign_rule_id,
                        event["ts_utc"],
                        event["evidence_class"],
                        group_key,  # schema 3
                        benign_rule_version,  # tag stamp (history)
                        benign_mode,
                    ),
                )
                row_id = cursor.lastrowid
                await db.execute(
                    """INSERT INTO computers
                       (hostname, last_seen, forwarding_method, os)
                       VALUES (?, datetime('now'), 'winlogbeat', 'windows')
                       ON CONFLICT(hostname) DO UPDATE SET
                           last_seen = datetime('now'),
                           os = COALESCE(NULLIF('windows', ''), os),
                           updated_at = datetime('now')""",
                    (event["source_computer"],),
                )
                # IOC findings in the same savepoint as their document.
                if ioc_hits:
                    await record_hits(db, ioc_hits, row_id, event["source_computer"],
                                      event["timestamp"] or None)
            except Exception as exc:
                if storage_unavailable_response(exc) is not None:
                    raise
                await db.execute("ROLLBACK TO SAVEPOINT bulk_event")
                await db.execute("RELEASE SAVEPOINT bulk_event")
                rejected.append((op, rejection(position, exc)))
                logger.warning("Bulk ingest rejected a document: %s", exc)
                continue
            await db.execute("RELEASE SAVEPOINT bulk_event")
            event["id"] = row_id
            event["benign_rule_id"] = benign_rule_id
            if benign_rule_id is not None:
                benign_hits[benign_rule_id] = benign_hits.get(benign_rule_id, 0) + 1
            stored.append(op)
        await db.commit()

        # Statuses only now that the rows are durable.
        for op in stored:
            item = items[op["item_index"]]["index"]
            item["_id"] = str(op["mapped"]["id"])
            item["status"] = 201
            item["result"] = "created"
        for op, entry in rejected:
            items[op["item_index"]]["index"].update({
                "status": 400,
                "error": {"type": "mapper_parsing_exception", "reason": entry["reason"]},
            })

        if benign_hits:
            try:
                await record_rule_matches(db, benign_hits)
                await db.commit()
            except Exception as e:
                logger.warning("Benign rule counter update failed: %s", e)

        # Live stream: after the commit, only when rows were stored, with
        # count = rows stored and the first stored event's fields.
        first_for_sse = stored[0]["mapped"] if stored else None
        if first_for_sse is not None:
            await sse_manager.publish(
                "new_event",
                {
                    "id": first_for_sse["id"],
                    "source_computer": first_for_sse["source_computer"],
                    "channel": first_for_sse["channel"],
                    "event_id": first_for_sse["event_id"],
                    "provider_name": first_for_sse["provider_name"],
                    "timestamp": first_for_sse["timestamp"],
                    "ts_utc": first_for_sse["ts_utc"],
                    "level": first_for_sse["level"],
                    "severity": severity_from_level(first_for_sse["level"]),
                    "message": first_for_sse["message"][:1000],
                    "source_type": "windows",
                    "os": "windows",
                    "count": len(stored),
                    "ids": [op["mapped"]["id"] for op in stored[:50]],
                },
            )
    except Exception:
        try:
            await db.rollback()
        except Exception:  # noqa: BLE001 - the connection may already be unusable
            pass
        raise
    finally:
        await db.close()


async def _handle_bulk(request: Request) -> JSONResponse:
    started = time.monotonic()
    accepted, key_id = _token_ok(request)
    if not accepted:
        return _unauthorized()
    request.state.ingest_key_id = key_id

    try:
        raw = await read_body(request)
        if (request.headers.get("content-encoding") or "").lower() == "gzip":
            raw = await asyncio.to_thread(gunzip, raw)  # CPU-bound: off the event loop
    except BodyTooLarge as exc:
        # Elasticsearch-style 413: bulk clients split the batch and retry.
        return JSONResponse(
            status_code=413,
            content={"error": {"type": "content_too_long", "reason": str(exc)}, "status": 413},
        )
    except (ValueError, zlib.error) as exc:
        return JSONResponse(
            status_code=400,
            content={
                "error": {"type": "parse_exception", "reason": f"invalid gzip body: {exc}"},
                "status": 400,
            },
        )

    text, text_replaced = decode_body(raw)
    ops, items = _parse_ndjson(text, text_replaced)

    try:
        await _store(ops, items)
    except Exception as exc:  # noqa: BLE001 - nothing was stored; tell the client to retry
        # The whole request failed and was rolled back.  Answer with a status
        # that bulk clients retry as a whole (503 for an unavailable store,
        # 500 otherwise); never with per-item statuses, which a client would
        # read as "stored".
        unavailable = storage_unavailable_response(exc)
        if unavailable is not None:
            logger.warning("Winlogbeat bulk deferred, storage unavailable: %s", exc)
            return unavailable
        logger.error("Winlogbeat bulk store failed: %s", exc, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={
                "error": {"type": "internal_error", "reason": "bulk store failed; retry the request"},
                "status": 500,
            },
        )

    if ops:
        await ingest_keys.record_use(
            getattr(request.state, "ingest_key_id", None),
            str(ops[0]["mapped"].get("source_computer") or ""),
        )

    had_errors = any(
        isinstance(item.get("index"), dict) and int(item["index"].get("status", 200)) >= 400
        for item in items
    )
    return JSONResponse(
        status_code=200,
        content={
            "took": int((time.monotonic() - started) * 1000),
            "errors": had_errors,
            "items": items,
        },
    )


@api_router.post("/events/_bulk", include_in_schema=False)
async def bulk_ingest(request: Request):
    return await _handle_bulk(request)


@root_router.post("/_bulk", include_in_schema=False)
async def bulk_ingest_root(request: Request):
    return await _handle_bulk(request)

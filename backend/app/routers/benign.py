"""Admin API for benign baseline rules.

All routes live under ``/api/v1/benign-rules`` and are protected by the normal
admin-auth middleware (only the explicit public allow-list bypasses it).

A rule can tag events; it can never delete, hide, or suppress one.  Deleting a
rule stops future matching and removes it from this API, but historical
``events.benign_rule_id`` / ``findings.benign_rule_id`` values are deliberately
left in place.
"""
from __future__ import annotations

import json
import logging
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query

from app import history
from app.benign import (
    RuleValidationError,
    effective_mode,
    event_matches_rule,
    iso_utc,
    review_reasons,
    stamp_mode,
    suggest_match,
    utcnow,
    validate_expiry_days,
    validate_match,
    validate_scope,
    validate_shadow_days,
)
from app.database import get_db
from app.history import Actor, request_actor
from app.ioc import IOC_FINDING_TYPE
from app.models import (
    BenignRuleCreate,
    BenignRulePreviewRequest,
    BenignRuleUpdate,
)
from app.timeutil import iso_utc as normalize_iso

logger = logging.getLogger(__name__)
router = APIRouter()

PREVIEW_SAMPLE_LIMIT = 5
PREVIEW_SCAN_LIMIT = 100_000
PREVIEW_MAX_LOOKBACK_DAYS = 90


def _parse_match_json(value):
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _serialize_rule(row, tagged_events: int = 0) -> dict:
    rule = dict(row)
    match = _parse_match_json(rule.get("match_json"))
    reasons = review_reasons(match)
    return {
        "id": int(rule["id"]),
        "name": rule.get("name"),
        "note": rule.get("note"),
        "match": match,
        # Stored rules are loaded leniently; these say why one deserves a
        # second look (too broad a directory, a user-writable location).
        "needs_review": bool(reasons),
        "review_reasons": reasons,
        "scope": rule.get("scope") or "computer",
        "computer": rule.get("computer"),
        "mode": rule.get("mode") or "shadow",
        "effective_mode": effective_mode(rule),
        "shadow_until": normalize_iso(rule.get("shadow_until")),
        "expires_at": normalize_iso(rule.get("expires_at")),
        "enabled": bool(rule.get("enabled")),
        "created_at": normalize_iso(rule.get("created_at")),
        "created_by": rule.get("created_by"),
        "match_count": int(rule.get("match_count") or 0),
        "last_matched_at": normalize_iso(rule.get("last_matched_at")),
        "tagged_events": int(tagged_events or 0),
    }


def _bad_request(message: str) -> HTTPException:
    return HTTPException(status_code=400, detail=message)


async def _fetch_rule(db, rule_id: int):
    row = await (await db.execute(
        "SELECT * FROM benign_rules WHERE id = ?", (rule_id,)
    )).fetchone()
    return row


async def _tagged_counts(db) -> dict[int, int]:
    rows = await (await db.execute(
        """SELECT benign_rule_id, COUNT(*) AS count FROM events
           WHERE benign_rule_id IS NOT NULL
           GROUP BY benign_rule_id"""
    )).fetchall()
    return {int(row["benign_rule_id"]): int(row["count"]) for row in rows}


@router.get(
    "/benign-rules",
    summary="List Benign Rules",
    description=(
        "List benign baseline rules with their effective mode "
        "(`shadow` | `active` | `expired` | `disabled`), ingest match count, "
        "last match time, expiry, and the number of events currently tagged."
    ),
)
async def list_benign_rules():
    db = await get_db()
    try:
        rows = await (await db.execute(
            "SELECT * FROM benign_rules ORDER BY id DESC"
        )).fetchall()
        counts = await _tagged_counts(db)
        items = [
            _serialize_rule(row, counts.get(int(row["id"]), 0))
            for row in rows
        ]
        return {"items": items, "total": len(items)}
    finally:
        await db.close()


@router.post(
    "/benign-rules",
    status_code=201,
    summary="Create Benign Rule",
    description=(
        "Create a scoped, tag-only benign baseline. The match must carry at "
        "least one strong identity field (image_path, destination, or "
        "channel+event_id). Defaults: 30-day expiry, shadow mode for 7 days. "
        "Supplying `tag_event_id` / `tag_finding_id` also tags the item the "
        "operator reviewed. An IOC finding is never tagged."
    ),
)
async def create_benign_rule(payload: BenignRuleCreate, actor: Actor = Depends(request_actor)):
    name = (payload.name or "").strip()
    if not name:
        raise _bad_request("name is required")
    note = (payload.note or "").strip()
    if not note:
        raise _bad_request("note is required: record why this baseline exists")

    try:
        match = validate_match(payload.match)
        scope, scope_computer = validate_scope(payload.scope, payload.computer)
        expiry_days = validate_expiry_days(payload.expires_in_days)
        shadow_days = validate_shadow_days(payload.shadow_days)
    except RuleValidationError as exc:
        raise _bad_request(str(exc)) from None

    now = utcnow()
    expires_at = (
        iso_utc(now + timedelta(days=expiry_days))
        if expiry_days is not None
        else None
    )
    if shadow_days > 0:
        mode = "shadow"
        shadow_until = iso_utc(now + timedelta(days=shadow_days))
    else:
        mode = "tag"
        shadow_until = None

    db = await get_db()
    try:
        # One transaction: the anchors are checked, and the rule, its first
        # version, the tags and the tagged findings' history rows written,
        # under one write lock, so a 404 cannot leave a half-applied request.
        async with history.transaction(db) as tx:
            anchor_event = None
            if payload.tag_event_id is not None:
                anchor_event = await (await db.execute(
                    "SELECT id, source_computer FROM events WHERE id = ?",
                    (payload.tag_event_id,),
                )).fetchone()
                if anchor_event is None:
                    raise HTTPException(status_code=404, detail="Anchor event not found")

            anchor_finding = None
            if payload.tag_finding_id is not None:
                anchor_finding = await (await db.execute(
                    """SELECT f.id, f.event_id, f.benign_rule_id, f.finding_type, f.status,
                              e.source_computer
                       FROM findings f LEFT JOIN events e ON e.id = f.event_id
                       WHERE f.id = ?""",
                    (payload.tag_finding_id,),
                )).fetchone()
                if anchor_finding is None:
                    raise HTTPException(status_code=404, detail="Anchor finding not found")

            # Scope=all means every host.  The modal pre-fills match.computer from
            # the anchor event, which would silently keep the rule scoped to that
            # one host.  Drop the seed unless the operator explicitly supplied a
            # pattern (computer_match_explicit).
            anchor_host = None
            if anchor_event is not None:
                anchor_host = anchor_event["source_computer"]
            elif anchor_finding is not None:
                anchor_host = anchor_finding["source_computer"]
            if (
                scope == "all"
                and not payload.computer_match_explicit
                and anchor_host
                and str(match.get("computer") or "").strip().lower()
                == str(anchor_host).strip().lower()
            ):
                match.pop("computer", None)

            cursor = await db.execute(
                """INSERT INTO benign_rules
                   (name, note, match_json, scope, computer, mode, shadow_until,
                    expires_at, enabled, created_at, created_by)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now'), ?)""",
                (
                    name,
                    note,
                    json.dumps(match, ensure_ascii=False),
                    scope,
                    scope_computer,
                    mode,
                    shadow_until,
                    expires_at,
                    actor.actor,
                ),
            )
            rule_id = cursor.lastrowid
            rule = await _fetch_rule(db, rule_id)
            version = history.live_version(rule)
            await tx.append("benign_rule_versions", [
                history.rule_version_row(rule_id, version, "created", actor, history.snapshot_of(rule))])
            # The tag stamp: this rule's version, and its mode now.
            stamp = (version, stamp_mode(dict(rule)))

            tagged_event_ids: list[int] = []
            to_tag: dict = {}

            async def tag_event(event_id):
                await db.execute(
                    """UPDATE events SET benign_rule_id = ?, benign_rule_version = ?, benign_mode = ?
                       WHERE id = ? AND benign_rule_id IS NULL""",
                    (rule_id, *stamp, event_id),
                )
                if int(event_id) not in tagged_event_ids:
                    tagged_event_ids.append(int(event_id))

            if anchor_event is not None:
                await tag_event(anchor_event["id"])
                # Findings that already exist for this anchor inherit the tag now;
                # findings created later inherit it at insert time.  IOC findings
                # never get it (see app.ioc): a baseline must not put a benign
                # badge on a known-bad indicator.
                rows = await (await db.execute(
                    """SELECT id, status FROM findings
                       WHERE event_id = ? AND benign_rule_id IS NULL
                         AND finding_type IS NOT ?""",
                    (anchor_event["id"], IOC_FINDING_TYPE),
                )).fetchall()
                to_tag.update((int(row["id"]), row) for row in rows)

            if anchor_finding is not None:
                # An IOC finding opened the modal: its event is tagged below, the
                # IOC finding itself never is.
                if (anchor_finding["finding_type"] != IOC_FINDING_TYPE
                        and anchor_finding["benign_rule_id"] is None):
                    to_tag[int(anchor_finding["id"])] = anchor_finding
                if anchor_finding["event_id"] is not None:
                    await tag_event(anchor_finding["event_id"])

            # Each finding this tags gets a history row, then the tag.
            findings = [to_tag[finding_id] for finding_id in sorted(to_tag)]
            await tx.append("finding_history", [
                history.benign_tagged_row(finding, rule_id, *stamp, actor) for finding in findings])
            if findings:
                await db.execute(
                    f"""UPDATE findings SET benign_rule_id = ?, benign_rule_version = ?, benign_mode = ?
                        WHERE id IN ({','.join('?' * len(findings))}) AND benign_rule_id IS NULL""",
                    (rule_id, *stamp, *sorted(to_tag)),
                )

        row = await _fetch_rule(db, rule_id)
        result = _serialize_rule(row)
        result["tagged"] = {
            "event_ids": tagged_event_ids,
            "findings": len(findings),
        }
        return result
    finally:
        await db.close()


@router.post(
    "/benign-rules/preview",
    summary="Preview Benign Rule",
    description=(
        "Count events in the lookback window that the proposed match would "
        "have tagged, with a small sample. Preview is read-only and ignores "
        "the rule's future expiry; it is a safety check, not a dry run of "
        "writes."
    ),
)
async def preview_benign_rule(payload: BenignRulePreviewRequest):
    try:
        match = validate_match(payload.match)
        scope, scope_computer = validate_scope(payload.scope, payload.computer)
    except RuleValidationError as exc:
        raise _bad_request(str(exc)) from None

    lookback_days = payload.lookback_days
    if isinstance(lookback_days, bool) or not isinstance(lookback_days, int):
        raise _bad_request("lookback_days must be an integer")
    if lookback_days < 1 or lookback_days > PREVIEW_MAX_LOOKBACK_DAYS:
        raise _bad_request(
            f"lookback_days must be between 1 and {PREVIEW_MAX_LOOKBACK_DAYS}"
        )

    clauses = ["datetime(created_at) >= datetime('now', ?)"]
    params: list = [f"-{lookback_days} days"]
    if scope == "computer":
        clauses.append("LOWER(source_computer) = LOWER(?)")
        params.append(scope_computer)
    if match.get("channel") is not None:
        clauses.append("LOWER(channel) = LOWER(?)")
        params.append(match["channel"])
    if match.get("event_id") is not None:
        clauses.append("event_id = ?")
        params.append(int(match["event_id"]))

    where_sql = " AND ".join(clauses)
    db = await get_db()
    try:
        cursor = await db.execute(
            f"""SELECT id, source_computer, channel, event_id, timestamp, level,
                       message, raw_json, parsed_json, created_at
                FROM events WHERE {where_sql}
                ORDER BY id DESC""",
            params,
        )
        matched = 0
        scanned = 0
        truncated = False
        samples: list[dict] = []
        while True:
            rows = await cursor.fetchmany(1000)
            if not rows:
                break
            for row in rows:
                scanned += 1
                if scanned > PREVIEW_SCAN_LIMIT:
                    truncated = True
                    break
                event = dict(row)
                if event_matches_rule(
                    event, row["source_computer"], match, scope, scope_computer
                ):
                    matched += 1
                    if len(samples) < PREVIEW_SAMPLE_LIMIT:
                        samples.append({
                            "id": row["id"],
                            "source_computer": row["source_computer"],
                            "channel": row["channel"],
                            "event_id": row["event_id"],
                            "timestamp": normalize_iso(row["timestamp"]),
                            "level": row["level"],
                        })
            if truncated:
                break

        return {
            "matched": matched,
            "scanned": scanned,
            "truncated": truncated,
            "lookback_days": lookback_days,
            "match": match,
            "samples": samples,
        }
    finally:
        await db.close()


@router.get(
    "/benign-rules/suggest",
    summary="Suggest Match Fields",
    description=(
        "Derive editable match fields (image path, channel, event id, "
        "destination, computer) from an event, for the UI's mark-as-benign "
        "modal."
    ),
)
async def suggest_benign_match(event_id: int = Query(..., ge=1)):
    db = await get_db()
    try:
        row = await (await db.execute(
            "SELECT * FROM events WHERE id = ?", (event_id,)
        )).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Event not found")
        event = dict(row)
        rule_id = event.get("benign_rule_id")
        rule_name = None
        if rule_id is not None:
            rule_row = await (await db.execute(
                "SELECT name FROM benign_rules WHERE id = ?", (rule_id,)
            )).fetchone()
            rule_name = rule_row["name"] if rule_row else None
        return {
            "event_id": event_id,
            "computer": event.get("source_computer"),
            "match": suggest_match(event),
            "benign_rule_id": rule_id,
            "benign_rule_name": rule_name,
        }
    finally:
        await db.close()


@router.patch(
    "/benign-rules/{rule_id}",
    summary="Update Benign Rule",
    description=(
        "Enable/disable a rule, change its expiry (30/90/180 days or null), "
        "re-shadow it, promote it from shadow to tag immediately, or replace "
        "its match with a re-validated match object. Every change appends a "
        "version with a full snapshot; the version number rises only when "
        "the match changes."
    ),
)
async def update_benign_rule(rule_id: int, payload: BenignRuleUpdate,
                             actor: Actor = Depends(request_actor)):
    db = await get_db()
    try:
        async with history.transaction(db) as tx:
            row = await _fetch_rule(db, rule_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Benign rule not found")

            assignments: list[str] = []
            params: list = []
            fields_set = payload.model_fields_set
            new_match_json = None

            if "enabled" in fields_set and payload.enabled is not None:
                assignments.append("enabled = ?")
                params.append(1 if payload.enabled else 0)

            if "note" in fields_set:
                note = (payload.note or "").strip()
                if not note:
                    raise _bad_request("note cannot be empty")
                assignments.append("note = ?")
                params.append(note)

            if "match" in fields_set:
                if not isinstance(payload.match, dict):
                    raise _bad_request("match must be a JSON object")
                try:
                    match = validate_match(payload.match)
                except RuleValidationError as exc:
                    raise _bad_request(str(exc)) from None
                new_match_json = json.dumps(match, ensure_ascii=False)
                assignments.append("match_json = ?")
                params.append(new_match_json)

            if "expires_in_days" in fields_set:
                try:
                    expiry_days = validate_expiry_days(payload.expires_in_days)
                except RuleValidationError as exc:
                    raise _bad_request(str(exc)) from None
                expires_at = (
                    iso_utc(utcnow() + timedelta(days=expiry_days))
                    if expiry_days is not None
                    else None
                )
                assignments.append("expires_at = ?")
                params.append(expires_at)

            if "mode" in fields_set and payload.mode is not None:
                mode = str(payload.mode).strip().lower()
                if mode not in ("shadow", "tag"):
                    raise _bad_request("mode must be 'shadow' or 'tag'")
                if mode == "tag":
                    assignments.extend(["mode = ?", "shadow_until = NULL"])
                    params.append("tag")
                else:
                    try:
                        days = validate_shadow_days(payload.shadow_days)
                    except RuleValidationError as exc:
                        raise _bad_request(str(exc)) from None
                    if days == 0:
                        assignments.extend(["mode = ?", "shadow_until = NULL"])
                        params.append("tag")
                    else:
                        assignments.extend(["mode = ?", "shadow_until = ?"])
                        params.extend([
                            "shadow",
                            iso_utc(utcnow() + timedelta(days=days)),
                        ])
            elif "shadow_days" in fields_set:
                try:
                    days = validate_shadow_days(payload.shadow_days)
                except RuleValidationError as exc:
                    raise _bad_request(str(exc)) from None
                if str(row["mode"] or "shadow") == "shadow":
                    if days == 0:
                        assignments.extend(["mode = ?", "shadow_until = NULL"])
                        params.append("tag")
                    else:
                        assignments.append("shadow_until = ?")
                        params.append(iso_utc(utcnow() + timedelta(days=days)))

            if not assignments:
                return _serialize_rule(row)

            # A change made outside this build is recorded first, then this one.
            row = await history.reconcile_rule(tx, row)
            if new_match_json is not None and new_match_json != row["match_json"]:
                assignments.append("version = ?")
                params.append(history.live_version(row) + 1)
            assignments.append("id = id")  # keep the SET clause valid if only id
            await db.execute(
                f"UPDATE benign_rules SET {', '.join(assignments)} WHERE id = ?",
                params + [rule_id],
            )
            updated = await _fetch_rule(db, rule_id)
            after = history.snapshot_of(updated)
            kinds = history.change_kinds(history.snapshot_of(row), after)
            if kinds:
                await tx.append("benign_rule_versions", [history.rule_version_row(
                    rule_id, history.live_version(updated), kinds, actor, after)])
        counts = await _tagged_counts(db)
        return _serialize_rule(updated, counts.get(rule_id, 0))
    finally:
        await db.close()


@router.delete(
    "/benign-rules/{rule_id}",
    summary="Revoke Benign Rule",
    description=(
        "Revoke a rule by deleting it. Future events stop matching. "
        "Historical tags on events and findings are deliberately preserved; "
        "this endpoint never deletes events or findings. The rule's last "
        "version (change `deleted`) keeps its name and match."
    ),
)
async def delete_benign_rule(rule_id: int, actor: Actor = Depends(request_actor)):
    db = await get_db()
    try:
        async with history.transaction(db) as tx:
            row = await _fetch_rule(db, rule_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Benign rule not found")
            row = await history.reconcile_rule(tx, row)
            await tx.append("benign_rule_versions", [history.rule_version_row(
                rule_id, history.live_version(row), "deleted", actor, history.snapshot_of(row))])
            await db.execute("DELETE FROM benign_rules WHERE id = ?", (rule_id,))
        return {
            "status": "ok",
            "deleted": rule_id,
            "historical_tags_kept": True,
        }
    finally:
        await db.close()


def _serialize_version(row) -> dict:
    return {
        "id": row["id"],
        "rule_id": row["rule_id"],
        "version": row["version"],
        "at": row["at"],
        "actor": row["actor"],
        "actor_address": row["actor_address"],
        "change": row["change"],
        "name": row["name"],
        "note": row["note"],
        "match": _parse_match_json(row["match_json"]),
        "match_json": row["match_json"],
        "scope": row["scope"],
        "computer": row["computer"],
        "mode": row["mode"],
        "shadow_until": row["shadow_until"],
        "expires_at": row["expires_at"],
        "enabled": row["enabled"],
        "hash_v": row["hash_v"],
        "prev_hash": row["prev_hash"],
        "row_hash": row["row_hash"],
    }


@router.get(
    "/benign-rules/{rule_id}/versions",
    summary="List Benign Rule Versions",
    description=(
        "Every version of a rule, oldest first: a full snapshot per change "
        "with its kind (`created`, `baseline`, `match`, `enabled`, `disabled`, "
        "`promoted`, `shadowed`, `expiry`, `note`, `reconciled`, `deleted`). "
        "Answers for a deleted rule too. Rows are append-only and "
        "hash-chained; see `POST /api/v1/history/verify`."
    ),
)
async def list_benign_rule_versions(rule_id: int):
    db = await get_db()
    try:
        rows = await (await db.execute(
            "SELECT * FROM benign_rule_versions WHERE rule_id = ? ORDER BY id", (rule_id,)
        )).fetchall()
        if not rows and await _fetch_rule(db, rule_id) is None:
            raise HTTPException(status_code=404, detail="Benign rule not found")
        items = [_serialize_version(row) for row in rows]
        return {"rule_id": rule_id, "items": items, "total": len(items)}
    finally:
        await db.close()

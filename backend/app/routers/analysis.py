import json
import logging
import re
import time

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from app import history
from app.analysis_prompt import (
    MODES,
    build_prompt,
    prepare_events,
)
from app.config import settings
from app.database import get_db
from app.history import Actor, request_actor
from app.ingest_common import redact_text, secrets_to_redact

logger = logging.getLogger(__name__)
router = APIRouter()

# One retry is allowed when the model exhausts its output budget.  The retry
# doubles the configured budget but never exceeds this ceiling.
_RETRY_TOKEN_CAP = 16000


def _looks_like_context_error(status: int, body: str) -> bool:
    """True when an upstream 4xx is about prompt/context size, not syntax."""
    if status == 413:
        return True
    if status not in (400, 422):
        return False
    lowered = (body or "").lower()
    needles = (
        "context length",
        "context window",
        "maximum context",
        "max context",
        "prompt is too long",
        "prompt too long",
        "too many tokens",
        "exceeds the maximum",
        "input is too large",
        "request too large",
    )
    return any(needle in lowered for needle in needles)


def _llm_failure(status: int, detail: str, code: str, **extra) -> JSONResponse:
    """Structured LLM failure response (matches the frontend contract)."""
    payload = {"detail": detail, "code": code, "endpoint": settings.llm_endpoint}
    payload.update(extra)
    return JSONResponse(status_code=status, content=payload)


_CODE_FENCE_RE = re.compile(r"^```[A-Za-z0-9_.-]*\s*\n?(.*?)\n?```$", re.DOTALL)


def _strip_code_fences(text: str) -> str:
    """Remove a surrounding Markdown code fence from an LLM answer.

    Reasoning models frequently wrap their JSON in ```json ... ``` even when
    asked for a bare object.  Without this the strict JSON parse fails and the
    useful structured result is demoted to the opaque ``{"raw": ...}``
    fallback.
    """
    stripped = text.strip()
    match = _CODE_FENCE_RE.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def _completion_parts(result: dict) -> tuple[str, str | None, int]:
    """Extract ``content``, ``finish_reason`` and reasoning tokens.

    The completion shape is OpenAI-compatible.  ``content`` may be ``None`` or
    a non-string when the model spent the whole budget on ``reasoning_content``
    and emitted nothing.
    """
    choices = result["choices"]
    if not isinstance(choices, list) or not choices:
        raise ValueError("response has no choices")

    choice = choices[0] if isinstance(choices[0], dict) else {}
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    content = message.get("content")
    if not isinstance(content, str):
        content = ""

    finish_reason = choice.get("finish_reason")

    usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
    details = (
        usage.get("completion_tokens_details")
        if isinstance(usage.get("completion_tokens_details"), dict)
        else {}
    )
    reasoning = details.get("reasoning_tokens", usage.get("reasoning_tokens", 0))
    try:
        reasoning_tokens = int(reasoning)
    except (TypeError, ValueError):
        reasoning_tokens = 0

    return content, finish_reason, reasoning_tokens


def _usage_tokens(result: dict) -> tuple[int | None, int | None]:
    """Return ``(prompt_tokens, completion_tokens)`` from an OpenAI response."""
    usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}

    def _as_int(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    return _as_int(usage.get("prompt_tokens")), _as_int(usage.get("completion_tokens"))


def _coerce_event_ids(value) -> list[int]:
    """Normalize an event-id list from a request body.

    Accepts ints or numeric strings, drops anything else, preserves request
    order and de-duplicates.  The frontend sends the Investigate cluster here
    (anchor + related same-host events), so a bad row must not 500 the whole
    request.
    """
    if not isinstance(value, (list, tuple)):
        return []
    ids: list[int] = []
    for raw in value:
        try:
            parsed = int(raw)
        except (TypeError, ValueError):
            continue
        if parsed > 0 and parsed not in ids:
            ids.append(parsed)
    return ids


def _source_label(source_types) -> str:
    """Human phrase for the set of event source types being analyzed."""
    labels = set()
    for raw in source_types:
        source = str(raw or "windows").strip().lower()
        if source.startswith("linux") or source in (
            "journald", "snoopy", "syslog", "auditd"
        ):
            labels.add("Linux")
        elif source.startswith("network") or source in (
            "netflow", "snmp", "firewall", "ids", "dns"
        ):
            labels.add("network")
        elif source.startswith("windows") or source in (
            "winlogbeat", "wef", "wineventlog", "windows_event_log"
        ):
            labels.add("Windows")
        else:
            labels.add("system")
    if not labels:
        return "system"
    if len(labels) == 1:
        return labels.pop()
    return "mixed Windows/Linux/network"


@router.post(
    "/analyze",
    summary="Analyze Events",
    description="""
Send events to the configured LLM endpoint for analysis.

Accepts either the simple form (a JSON array of event IDs) or the frontend
form (`{mode, event_id, event_ids, finding_id, computer, window}`).

Modes: `explain` (single event), `pattern` (event set / time window),
`thread_summary` (a finding's evidence chain).

Each LLM finding is classified as `security` | `reliability` | `pattern` and
stored as a finding (deduplicated on event + type + evidence set). Returns
`{status, job_id, mode, analysis, findings_created, skipped_duplicates}`.

Transport failures return structured 502/504 responses with a `code` of
`llm_unreachable`, `llm_timeout`, `llm_http_error`, or `llm_bad_response`.
""",
)
async def analyze_events(request: Request, actor: Actor = Depends(request_actor)):
    """Send events to LLM for analysis.

    Accepts either the simple form (a JSON array of event IDs) or the
    frontend form ({mode, event_id, event_ids, finding_id, computer, window}).
    """
    if not settings.llm_enabled or not settings.llm_endpoint:
        return JSONResponse(
            status_code=400,
            content={
                "detail": "LLM integration not configured",
                "code": "llm_not_configured",
            },
        )

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    # Opened only now, and closed by the finally below on every path.
    db = await get_db()
    try:
        return await _analyze(db, body, actor)
    finally:
        await db.close()


async def _analyze(db, body, actor: Actor):
    # Resolve the event IDs to analyze from either request shape.
    event_ids: list[int] = []
    mode = "explain"
    parent_finding_id: int | None = None
    if isinstance(body, list):
        event_ids = [int(x) for x in body if str(x).isdigit()]
    elif isinstance(body, dict):
        mode = str(body.get("mode") or "explain")
        if mode not in MODES:
            mode = "explain"
        if body.get("finding_id") is not None:
            try:
                parent_finding_id = int(body["finding_id"])
            except (TypeError, ValueError):
                parent_finding_id = None
        if body.get("event_id") is not None:
            event_ids = _coerce_event_ids([body["event_id"]])
        elif body.get("event_ids") is not None:
            # Explicit event set: `pattern` uses the Investigate cluster
            # (anchor + related same-host events); other modes can use it too.
            event_ids = _coerce_event_ids(body["event_ids"])
        elif parent_finding_id is not None:
            # Look up the finding's evidence chain.
            row = await (await db.execute(
                "SELECT evidence_ids, event_id FROM findings WHERE id = ?", (parent_finding_id,)
            )).fetchone()
            if row:
                raw = row["evidence_ids"]
                if raw:
                    try:
                        parsed = json.loads(raw)
                        if isinstance(parsed, list):
                            event_ids = [int(x) for x in parsed if str(x).isdigit()]
                    except (ValueError, TypeError):
                        pass
                if not event_ids and row["event_id"] is not None:
                    event_ids = [int(row["event_id"])]
        elif body.get("computer"):
            # Recent events from the given computer (last 50).
            cur = await db.execute(
                """SELECT id FROM events WHERE source_computer = ?
                   ORDER BY created_at DESC LIMIT 50""",
                (body["computer"],)
            )
            event_ids = [r["id"] for r in await cur.fetchall()]

    if not event_ids:
        raise HTTPException(status_code=404, detail="No events found to analyze")

    placeholders = ",".join("?" * len(event_ids))
    cursor = await db.execute(
        f"SELECT id, source_computer, channel, event_id, provider_name, timestamp, "
        f"level, message, source_type FROM events WHERE id IN ({placeholders})",
        event_ids
    )
    events = await cursor.fetchall()

    if not events:
        raise HTTPException(status_code=404, detail="No events found")

    # Build a source-aware prompt.  Event sources can be Windows, Linux
    # (journald/snoopy/auditd) or a future network sensor; the JSON output
    # contract stays identical regardless.  The evidence block is bounded
    # (event count and per-message characters) so a large thread cannot
    # produce an unbounded prompt that times out or overruns the model
    # context.
    source_label = _source_label(e["source_type"] for e in events)
    prompt_cap = max(1, int(settings.llm_max_prompt_chars))
    prepared = prepare_events(
        events,
        mode,
        max_events=max(1, int(settings.llm_max_events)),
        max_message_chars=max(1, int(settings.llm_max_message_chars)),
    )
    # Events stored before redaction existed may still hold the
    # collector's own tokens; never send them to the model endpoint.
    prompt, _ = redact_text(build_prompt(source_label, prepared, mode), secrets_to_redact())

    if len(prompt) > prompt_cap:
        logger.warning(
            "Analysis prompt too large: %s chars (mode=%s, events=%s)",
            len(prompt),
            mode,
            len(events),
        )
        return _llm_failure(
            413,
            "The analysis prompt is larger than the collector's safety "
            "limit. Reduce the number of evidence events or message length.",
            "llm_prompt_too_large",
            prompt_chars=len(prompt),
            max_prompt_chars=prompt_cap,
        )

    budget = max(1, int(settings.llm_max_tokens))
    analysis_text = ""
    finish_reason = None
    reasoning_tokens = 0
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    call_seconds = 0.0

    async def _call(request_budget: int) -> tuple[dict, float]:
        started = time.monotonic()
        async with httpx.AsyncClient(timeout=settings.llm_timeout) as client:
            response = await client.post(
                settings.llm_endpoint.rstrip("/") + "/chat/completions",
                json={
                    "model": settings.llm_model,
                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "You are a security analyst specializing in "
                                f"{source_label} event analysis."
                            ),
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": request_budget,
                },
                headers={"Authorization": f"Bearer {settings.llm_api_key}"} if settings.llm_api_key else {},
            )
            response.raise_for_status()
            return response.json(), time.monotonic() - started

    def _log_call(request_budget: int) -> None:
        logger.info(
            "LLM analysis mode=%s events=%s/%s prompt_chars=%s prompt_tokens=%s "
            "completion_tokens=%s reasoning_tokens=%s finish_reason=%s "
            "max_tokens=%s elapsed=%.1fs",
            mode,
            prepared.events_included,
            prepared.events_total,
            len(prompt),
            prompt_tokens,
            completion_tokens,
            reasoning_tokens,
            finish_reason,
            request_budget,
            call_seconds,
        )

    try:
        result, call_seconds = await _call(budget)
        analysis_text, finish_reason, reasoning_tokens = _completion_parts(result)
        prompt_tokens, completion_tokens = _usage_tokens(result)
        _log_call(budget)

        # Reasoning models bill thinking tokens against max_tokens.  An
        # undersized budget either produces no content (all thinking) or
        # truncates the JSON mid-object (finish_reason=length).  Retry once
        # with a doubled budget before declaring failure.  If the model
        # already returned parseable JSON, keep it even when it stopped at
        # the token cap.
        retry_needed = finish_reason == "length" or (
            not analysis_text.strip() and reasoning_tokens >= 0.9 * budget
        )
        if retry_needed and analysis_text.strip():
            try:
                json.loads(_strip_code_fences(analysis_text))
                retry_needed = False
            except json.JSONDecodeError:
                pass
        if retry_needed:
            retry_budget = min(budget * 2, _RETRY_TOKEN_CAP)
            if retry_budget > budget:
                logger.info(
                    "LLM output budget exhausted (finish_reason=%s, "
                    "reasoning_tokens=%s of %s); retrying with max_tokens=%s",
                    finish_reason,
                    reasoning_tokens,
                    budget,
                    retry_budget,
                )
                result, call_seconds = await _call(retry_budget)
                analysis_text, finish_reason, reasoning_tokens = _completion_parts(result)
                prompt_tokens, completion_tokens = _usage_tokens(result)
                budget = retry_budget
                _log_call(budget)
    except httpx.TimeoutException as exc:
        logger.warning("LLM request timed out: %s", exc)
        return _llm_failure(
            504,
            "LLM request timed out",
            "llm_timeout",
            error=str(exc),
        )
    except httpx.HTTPStatusError as exc:
        upstream = exc.response
        upstream_text = upstream.text or ""
        logger.warning("LLM returned HTTP %s: %s", upstream.status_code, upstream_text[:200])
        if _looks_like_context_error(upstream.status_code, upstream_text):
            return _llm_failure(
                413,
                "The model rejected the prompt as too large for its context "
                "window. Reduce the number of evidence events or message length.",
                "llm_prompt_too_large",
                upstream_status=upstream.status_code,
                error=upstream_text[:500],
            )
        return _llm_failure(
            502,
            "LLM returned an error",
            "llm_http_error",
            upstream_status=upstream.status_code,
            error=upstream_text[:500],
        )
    except httpx.RequestError as exc:
        logger.warning("LLM endpoint unreachable: %s", exc)
        return _llm_failure(
            502,
            "LLM endpoint unreachable",
            "llm_unreachable",
            error=str(exc),
        )
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        logger.warning("LLM returned a malformed response: %s", exc)
        return _llm_failure(
            502,
            "LLM returned a malformed response",
            "llm_bad_response",
            error=str(exc)[:500],
        )

    # An empty completion after the retry is a real failure, not a benign
    # "no findings" result.  Returning it as success stores
    # {"raw": ""} and silently loses the analysis.
    if not analysis_text.strip():
        logger.warning(
            "LLM analysis returned no content (finish_reason=%s, "
            "reasoning_tokens=%s of %s); returning llm_empty_response",
            finish_reason,
            reasoning_tokens,
            budget,
        )
        return _llm_failure(
            502,
            "The model returned no content — it spent the entire token "
            "budget on reasoning. Increase WELC_LLM_MAX_TOKENS or disable "
            "thinking on the model server.",
            "llm_empty_response",
        )

    # Parse the analysis JSON.  Models often wrap the object in a Markdown
    # code fence; peel that off before parsing.  A genuinely non-JSON body
    # is preserved verbatim under "raw" (this has always been tolerated and
    # is not a transport error), but log it so the failure is diagnosable.
    try:
        analysis = json.loads(_strip_code_fences(analysis_text))
    except json.JSONDecodeError:
        if finish_reason == "length":
            logger.warning(
                "LLM analysis was truncated at the output budget "
                "(completion_tokens=%s, reasoning_tokens=%s of %s); "
                "returning llm_truncated_response",
                completion_tokens,
                reasoning_tokens,
                budget,
            )
            return _llm_failure(
                502,
                "The model ran out of output tokens before finishing its "
                "JSON response. Increase WELC_LLM_MAX_TOKENS or analyze "
                "fewer events.",
                "llm_truncated_response",
                finish_reason=finish_reason,
                completion_tokens=completion_tokens,
            )
        logger.warning(
            "LLM analysis was not valid JSON; storing raw text "
            "(first 500 chars): %s",
            analysis_text[:500],
        )
        analysis = {"raw": analysis_text}

    # Store findings (deduplicated: skip if an identical finding
    # already exists for the same event + evidence set).  The write lock is
    # taken only now, after the model call returned.
    async with history.transaction(db) as tx:
        findings_created = []
        skipped = 0
        findings = analysis.get("findings") if isinstance(analysis, dict) else None
        if isinstance(findings, list):
            # The evidence chain is the set of events that were analyzed.
            evidence_ids_json = json.dumps(event_ids)
            # Model output is untrusted: text inside the analyzed events can
            # steer it.  Keep only values the app understands, and anchor a
            # finding only to an event that was actually analyzed, so injected
            # text cannot attach findings to unrelated events.
            # Finding type taxonomy: security | reliability | pattern; anything
            # unexpected falls back to "security" so the filter list stays
            # meaningful.
            valid_types = {"security", "reliability", "pattern"}
            valid_severities = {"critical", "high", "medium", "low", "warning", "info"}
            analyzed_ids = set(event_ids)
            for f in findings:
                if not isinstance(f, dict):
                    skipped += 1
                    continue
                ev_id = f.get("event_id")
                if isinstance(ev_id, str) and ev_id.strip().isdigit():
                    ev_id = int(ev_id)
                if not isinstance(ev_id, int) or isinstance(ev_id, bool) or ev_id not in analyzed_ids:
                    ev_id = None
                ftype = str(f.get("type", "security")).strip().lower()
                if ftype not in valid_types:
                    ftype = "security"
                severity = str(f.get("severity") or "info").strip().lower()
                severity = {"warn": "warning"}.get(severity, severity)
                if severity not in valid_severities:
                    severity = "info"
                title = str(f.get("title") or "LLM Analysis")[:200]
                description = str(f.get("description") or "")[:4000]
                dup = await (await db.execute(
                    """SELECT id FROM findings
                       WHERE event_id IS ? AND finding_type = ?
                         AND evidence_ids = ?""",
                    (ev_id, ftype, evidence_ids_json)
                )).fetchone()
                if dup:
                    skipped += 1
                    continue
                # The finding copies its event's benign tag and its stamp.
                cursor = await db.execute(
                    """INSERT INTO findings (event_id, finding_type, severity, title, description,
                       evidence_ids, ai_analysis, model_used, benign_rule_id,
                       benign_rule_version, benign_mode)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?,
                               (SELECT benign_rule_id FROM events WHERE id = ?),
                               (SELECT benign_rule_version FROM events WHERE id = ?),
                               (SELECT benign_mode FROM events WHERE id = ?))""",
                    (ev_id, ftype, severity, title, description,
                     evidence_ids_json, json.dumps(analysis), settings.llm_model,
                     ev_id, ev_id, ev_id)
                )
                findings_created.append(cursor.lastrowid)

        # thread_summary is a durable update to the finding it was run on,
        # even when the model's findings are duplicates and no new row is
        # created.  Without this the summary would exist only in the HTTP
        # response and disappear when the modal closes.
        updated_finding_id = None
        if mode == "thread_summary" and parent_finding_id is not None:
            row = await (await db.execute(
                "SELECT id, status, ai_analysis, model_used FROM findings WHERE id = ?",
                (parent_finding_id,),
            )).fetchone()
            if row is not None:
                text = json.dumps(analysis)
                # The history keeps that the analysis was replaced, and by which
                # model; never the text.
                if (row["ai_analysis"], row["model_used"]) != (text, settings.llm_model):
                    await tx.append("finding_history",
                                    [history.analysis_replaced_row(row, settings.llm_model, actor)])
                    await db.execute(
                        "UPDATE findings SET ai_analysis = ?, model_used = ? WHERE id = ?",
                        (text, settings.llm_model, parent_finding_id),
                    )
                updated_finding_id = parent_finding_id

    return {
        "status": "ok",
        "job_id": "job_" + str(int(time.time() * 1000)),
        "mode": mode,
        "analysis": analysis,
        "findings_created": findings_created,
        "skipped_duplicates": skipped,
        "updated_finding_id": updated_finding_id,
        "context": {
            "events_total": prepared.events_total,
            "events_included": prepared.events_included,
            "messages_truncated": prepared.messages_truncated,
            "prompt_chars": len(prompt),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "reasoning_tokens": reasoning_tokens,
            "finish_reason": finish_reason,
        },
    }

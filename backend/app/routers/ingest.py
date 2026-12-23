import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import APIRouter, Request, HTTPException
from app import ingest_keys
from app.bodylimit import BodyTooLarge, read_body
from app.config import settings
from app.database import get_db
from app.eventtime import event_time
from app.ingest_common import (
    REDACTED,
    REPLACEMENT_CHAR,
    EventRejected,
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
from app.noise_filter import WINDOWS_SOURCE_TYPES, evidence_class, should_store
from app.benign import evaluate_event, load_rules, record_rule_matches, tag_stamp
from app.grouping import group_key as compute_group_key

logger = logging.getLogger(__name__)
router = APIRouter()

# Live-stream notification bounds: ids of the first stored rows, and the
# first event's message cut to this many characters.
SSE_MAX_IDS = 50
SSE_MESSAGE_CHARS = 1000

# The Linux helper writes and then verifies its own onboarding probes.  Probe
# IDs are UUID-shaped; reject anything else so they cannot turn into SQL LIKE
# wildcards.
_PROBE_ID_RE = re.compile(r"^[0-9a-fA-F-]{8,64}$")


def _now_iso() -> str:
    """Current UTC time as an ISO-8601 string with a trailing Z."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


async def _touch_last_seen(db, source, source_type):
    """Mark a computer as seen even when its event was filtered.

    Otherwise a machine whose traffic is entirely routine noise would flip to
    "offline" because the filter skipped the upsert that refreshes
    last_seen. Registers the computer if it is not known yet.
    """
    method = "journald" if str(source_type).lower() in (
        "linux_journald", "journald", "linux_snoopy", "linux"
    ) else "http"
    await db.execute(
        """INSERT INTO computers (hostname, last_seen, forwarding_method, os)
           VALUES (?, datetime('now'), ?, ?)
           ON CONFLICT(hostname) DO UPDATE SET
               last_seen = datetime('now'),
               updated_at = datetime('now')""",
        (source, method, "linux" if method == "journald" else None)
    )


def _machine_text(value) -> str:
    """A payload field as a machine name, or '' for non-scalar values."""
    if value is None or isinstance(value, (dict, list)):
        return ""
    return str(value).strip()


def _first_machine(body) -> str:
    """First machine name in an ingest body, for per-key use tracking.

    Mirrors how the handler reads the sender: heartbeat uses
    ``source_computer`` or ``computer``; probe lookup uses
    ``source_computer``; event shapes use ``source_computer`` (falling back to
    ``computer``) on the first event that names one.
    """
    if isinstance(body, dict):
        if body.get("heartbeat") or body.get("type") == "heartbeat":
            return _machine_text(body.get("source_computer") or body.get("computer"))
        if body.get("probe_lookup"):
            return _machine_text(body.get("source_computer"))
        events = body.get("events") if isinstance(body.get("events"), list) else [body]
    elif isinstance(body, list):
        events = body
    else:
        return ""
    for event in events:
        if not isinstance(event, dict):
            continue
        name = event.get("source_computer")
        if name is None and "source_computer" not in event:
            name = event.get("computer")
        text = _machine_text(name)
        if text:
            return text
    return ""

@router.post(
    "/events/ingest",
    summary="Ingest Events",
    description="""
Receive forwarded events from any source type (Windows, Linux/journald, or a
future network sensor). Requires `Authorization: Bearer <ingest_token>`.

Accepts a single event object, an array of events, or `{"events": [...]}`.
Fields are flattened from either the flat schema (`source_computer`, `channel`,
`event_id`, `provider_name`, `timestamp`, `level`, `message`, ...) or common
aliases (`computer`, `EventID`, `Provider`, `TimeCreated`, ...).

Sensors may also send `observer` (the observing sensor/collector), `subject`
(the observed entity), and `category` / `event_type` for filtering. See
`docs/SENSOR-CONTRACT.md`.

Auto-registers/updates the source computer and broadcasts the batch over SSE.
""",
)
async def ingest_events(request: Request):
    """Receive forwarded Windows events."""
    try:
        raw = await read_body(request)
    except BodyTooLarge as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from None
    # Decode leniently: a forwarder may send bytes that are not valid UTF-8.
    # Invalid sequences become U+FFFD instead of failing the batch, and the
    # affected events are marked decode_replaced.
    text, text_replaced = decode_body(raw)
    # The collector's own tokens are replaced before anything parses,
    # stores, matches or forwards the text (endpoints may have logged them).
    try:
        body, redacted = parse_redacted(text, secrets_to_redact())
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"invalid JSON: {exc}")
    if may_contain_surrogates(text):
        # A JSON-escaped lone surrogate cannot be stored by SQLite.
        body, scrubbed = scrub_surrogates(body)
        text_replaced = text_replaced or scrubbed

    # Record which machine used a per-machine key.  One call after parsing
    # covers every shape below; the shared env token has no key id.
    await ingest_keys.record_use(
        getattr(request.state, "ingest_key_id", None), _first_machine(body)
    )

    # --- Heartbeat support --------------------------------------------------
    # A shipper that is alive but has no new events to send (quiet journal)
    # posts a heartbeat so the computer stays marked online. No event rows are
    # stored — only last_seen is refreshed.
    if isinstance(body, dict) and (body.get("heartbeat") or body.get("type") == "heartbeat"):
        src = body.get("source_computer") or body.get("computer") or ""
        db = await get_db()
        try:
            if src:
                await _touch_last_seen(db, str(src), body.get("source_type", ""))
                await db.commit()
        except Exception as exc:
            unavailable = storage_unavailable_response(exc)
            if unavailable is not None:
                return unavailable
            raise
        finally:
            await db.close()
        return {
            "status": "ok",
            "heartbeat": True,
            "source_computer": src,
            "inserted": 0, "filtered": 0, "deduped": 0,
        }

    # --- Onboarding probe read-back ---------------------------------------
    # The Linux helper only carries the ingest token (a write credential); it
    # cannot call the admin-protected event list API.  To let the helper prove
    # that a `logger` probe completed the real journald -> shipper -> collector
    # path, allow a narrowly scoped lookup for the helper's own probe events.
    # This is POST (so the normal ingest-token gate applies), looks only at
    # onboarding events from the given source computer whose message holds
    # the probe id, and returns only the newest of them: its id, source
    # computer, level, timestamp, event id and message (the probe line) --
    # never any other event.
    if isinstance(body, dict) and body.get("probe_lookup"):
        probe = str(body.get("probe_lookup") or "").strip()
        source_computer = str(body.get("source_computer") or "").strip()
        if not _PROBE_ID_RE.match(probe) or not source_computer:
            raise HTTPException(status_code=400, detail="invalid probe lookup")
        db = await get_db()
        try:
            cursor = await db.execute(
                """SELECT id, source_computer, level, timestamp, event_id, message
                   FROM events
                   WHERE source_computer = ?
                     AND message LIKE ?
                     AND (provider_name IN ('eventhorizon-onboarding', 'eventhorizon-setup')
                          OR channel IN ('eventhorizon-onboarding', 'event-horizon-onboarding'))
                   ORDER BY id DESC LIMIT 1""",
                (source_computer, f"%{probe}%"),
            )
            row = await cursor.fetchone()
        finally:
            await db.close()
        if not row:
            return {"status": "ok", "found": False, "probe": probe}
        return {
            "status": "ok",
            "found": True,
            "probe": probe,
            "id": row["id"],
            "source_computer": row["source_computer"],
            "level": row["level"],
            "timestamp": row["timestamp"],
            "event_id": row["event_id"],
            "message": row["message"],
        }

    # Accept three shapes: a single event object, a bare array of events, or
    # {"events": [...]} (the documented wrapper used by shippers like the
    # Linux journald shipper).
    if isinstance(body, dict) and "events" in body and isinstance(body["events"], list):
        events = body["events"]
    else:
        events = body if isinstance(body, list) else [body]

    db = await get_db()
    try:
        benign_rules = await load_rules(db)
        batch = _Batch(text_replaced=text_replaced, redacted=redacted,
                       iocs=await load_active_iocs(db))
        # One transaction for the batch, one savepoint per event: an event
        # that cannot be stored is rolled back alone and reported in
        # `rejected`, and the rest of the batch is kept.  Storage failures
        # (busy, full, I/O) abort the whole batch with a 503 instead.
        await db.execute("BEGIN IMMEDIATE")
        for index, event in enumerate(events):
            await db.execute("SAVEPOINT ingest_event")
            try:
                await _ingest_one(db, index, event, batch, benign_rules)
            except Exception as exc:
                if storage_unavailable_response(exc) is not None:
                    raise
                await db.execute("ROLLBACK TO SAVEPOINT ingest_event")
                batch.rejected.append(rejection(index, exc))
                logger.warning("Ingest rejected event %d: %s", index, exc)
            await db.execute("RELEASE SAVEPOINT ingest_event")

        await db.commit()
        inserted_ids = batch.inserted_ids

        # --- Benign rule counters -------------------------------------------
        # One UPDATE per distinct rule per request, after the event rows are
        # committed.  A counter failure must never fail the ingest itself.
        if batch.benign_hits:
            try:
                await record_rule_matches(db, batch.benign_hits)
                await db.commit()
            except Exception as e:
                logger.warning("Benign rule counter update failed: %s", e)

        # IOC findings were created with their events, in the same
        # transaction (see _ingest_one).
        ioc_finding_ids = batch.ioc_finding_ids
        if ioc_finding_ids:
            logger.info("IOC hits found: %d", len(ioc_finding_ids))

        # Live stream: after the commit, and only when rows were stored.
        # count is the number of rows stored by this request; the descriptive
        # fields are those of the first stored event.
        if inserted_ids:
            await sse_manager.publish("new_event", {
                **batch.first_stored,
                "count": len(inserted_ids),
                "ids": inserted_ids[:SSE_MAX_IDS],
            })

        return {"status": "ok", "inserted": len(inserted_ids), "ids": inserted_ids,
                # deduped stays in the response, always 0, for clients that
                # read it: nothing is deduplicated.
                "filtered": batch.filtered, "deduped": 0,
                "rejected": batch.rejected,
                "benign_tagged": sum(batch.benign_hits.values()),
                "ioc_findings": len(ioc_finding_ids),
                "observer": batch.first_observer, "subject": batch.first_subject}
    except Exception as e:
        try:
            await db.rollback()
        except Exception:  # noqa: BLE001 - the connection may already be unusable
            pass
        unavailable = storage_unavailable_response(e)
        if unavailable is not None:
            logger.warning("Ingest deferred, storage unavailable: %s", e)
            return unavailable
        logger.error(f"Ingest error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Ingest failed: {str(e)}")
    finally:
        await db.close()


def _safe_str(val, default=""):
    if val is None:
        return default
    if isinstance(val, dict):
        return json.dumps(val)
    return str(val)


# Sysmon's Event ID 4 ("Sysmon service state changed") carries the service's
# own version as EventData.Version (for example 15.30.0.0), next to
# SchemaVersion (the configuration schema, for example 4.91).  Event ID 16
# (config state changed) carries only Configuration / ConfigurationFileHash,
# and System.Version is the event format version, never the Sysmon version.
_SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"
_SYSMON_PROVIDER = "microsoft-windows-sysmon"
_SYSMON_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")


def _sysmon_version_value(value) -> str:
    """One EventData Version value as a Sysmon version, or ''."""
    if value is None or isinstance(value, (dict, list, bool)):
        return ""
    text = str(value).strip()
    if len(text) > 32 or not _SYSMON_VERSION_RE.match(text):
        return ""
    return text


def _sysmon_version_from_event(event, channel, provider, event_id, message) -> str:
    """The Sysmon service version a WEF/bridge Sysmon Event ID 4 reports.

    The bridge flattens OpenWEC events without EventData: the original event
    (with EventData) is the raw_json string and the rendered message carries
    "Version: x" on its own line.  The on-demand Windows helper sends
    event_data directly.  Only Event ID 4 is examined: it is the only Sysmon
    event that reports the service version, and it is rare (service start or
    stop), so this stays cheap on the per-event ingest path.
    """
    if event_id != 4:
        return ""
    if (str(channel or "").strip().lower() != _SYSMON_CHANNEL
            and str(provider or "").strip().lower() != _SYSMON_PROVIDER):
        return ""
    for key in ("event_data", "EventData", "fields"):
        data = event.get(key)
        if isinstance(data, dict):
            version = _sysmon_version_value(data.get("Version"))
            if version:
                return version
    inner = event.get("raw_json")
    if isinstance(inner, str):
        try:
            inner = json.loads(inner)
        except (TypeError, ValueError):
            inner = None
    if isinstance(inner, dict):
        data = inner.get("EventData")
        if isinstance(data, dict):
            version = _sysmon_version_value(data.get("Version"))
            if version:
                return version
    # Rendered-message fallback for events that carry no structured payload.
    if isinstance(message, str):
        for line in message.splitlines():
            label, sep, value = line.partition(":")
            if sep and label.strip() == "Version":
                version = _sysmon_version_value(value)
                if version:
                    return version
    return ""


@dataclass
class _Batch:
    """Counters and results of one ingest request."""

    text_replaced: bool = False
    redacted: bool = False
    iocs: list = field(default_factory=list)
    ioc_finding_ids: list = field(default_factory=list)
    received: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    inserted_ids: list = field(default_factory=list)
    filtered: int = 0
    rejected: list = field(default_factory=list)
    benign_hits: dict = field(default_factory=dict)
    # Normalized fields of the first stored event, for the live stream.
    first_stored: dict | None = None
    first_observer: str = ""
    first_subject: str = ""


async def _ingest_one(db, index: int, event, batch: _Batch, benign_rules) -> None:
    """Normalize, filter and store one event inside the caller's savepoint.

    Raises EventRejected (or any other exception) when the event cannot be
    stored; the caller rolls back to the savepoint and reports it.
    """
    if not isinstance(event, dict):
        raise EventRejected("event is not a JSON object")

    safe_str = _safe_str
    out_of_range: list[str] = []

    def safe_int(val, default=None, name=None):
        number, too_large = sqlite_int(val)
        if too_large and name:
            out_of_range.append(name)
        return default if number is None else number

    source = safe_str(event.get("source_computer", event.get("computer", "unknown")))
    channel = safe_str(event.get("channel", "ForwardedEvents"))
    event_id = safe_int(event.get("event_id", event.get("EventID", 0)), name="event_id")
    provider = safe_str(event.get("provider_name", event.get("Provider", "")))
    ts = safe_str(event.get("timestamp", event.get("TimeCreated", event.get("time_created", ""))))
    level = safe_str(event.get("level", event.get("Level", "info"))).lower()
    message = safe_str(event.get("message", event.get("Message", "")))
    computer_name = safe_str(event.get("computer_name", event.get("Computer", source)))
    user_sid = safe_str(event.get("user_sid", event.get("UserID", "")))
    pid = safe_int(event.get("process_id", event.get("ProcessID", None)), name="process_id")
    tid = safe_int(event.get("thread_id", event.get("ThreadID", None)), name="thread_id")
    corr_id = safe_str(event.get("correlation_id", event.get("CorrelationID", "")))
    keywords = safe_str(event.get("keywords", event.get("Keywords", "")))
    # The sender's time, normalized; the original text stays in `timestamp`.
    ts_utc, time_flags = event_time(ts, batch.received)

    # Observer/subject reservation (docs/SENSOR-CONTRACT.md).
    # `observer` is the sensor/collector that saw the event; `subject`
    # is the entity it observed. Legacy clients send neither, so both
    # default to source_computer (preserves old identity behaviour).
    observer = safe_str(
        event.get("observer", event.get("Observer", ""))
    ) or source
    subject = safe_str(
        event.get("subject", event.get("Subject", ""))
    ) or source
    if index == 0:
        batch.first_observer, batch.first_subject = observer, subject

    # Linux / systemd / snoopy awareness -----------------------------
    # A forwarded Windows event is a "Windows" source by default.
    # Linux shippers (journald, snoopy) set source_type/os explicitly.
    source_type = safe_str(
        event.get("source_type", event.get("SourceType", "windows"))
    ).lower()
    os_name = safe_str(event.get("os", event.get("OS", ""))).lower()
    if not os_name and source_type in WINDOWS_SOURCE_TYPES:
        # The WEF/bridge path sends flat Windows events with no os field.
        # Label them the way the Winlogbeat route labels its hosts.
        os_name = "windows"
    sysmon_version = ""
    if source_type in WINDOWS_SOURCE_TYPES:
        sysmon_version = _sysmon_version_from_event(
            event, channel, provider, event_id, message
        )
    # Linux senders do not always carry a timestamp.  Store the ingest
    # time rather than an empty string so the event is still sortable
    # and the UI has something to render.  Windows behaviour (empty
    # timestamp stays empty) is deliberately unchanged.
    if not ts and source_type.startswith("linux"):
        ts = _now_iso()
    fields = event.get("fields")
    if isinstance(fields, dict):
        unit = safe_str(fields.get("unit", ""))
        syslog_id = safe_str(fields.get("syslog_identifier", ""))
        comm = safe_str(fields.get("comm", ""))
        exe = safe_str(fields.get("exe", ""))
        uid = safe_str(fields.get("uid", ""))
        gid = safe_str(fields.get("gid", ""))
        cwd = safe_str(fields.get("cwd", ""))
        prio = safe_str(fields.get("priority", ""))
    else:
        unit = safe_str(event.get("unit", ""))
        syslog_id = safe_str(event.get("syslog_identifier", ""))
        comm = safe_str(event.get("comm", ""))
        exe = safe_str(event.get("exe", ""))
        uid = safe_str(event.get("uid", ""))
        gid = safe_str(event.get("gid", ""))
        cwd = safe_str(event.get("cwd", ""))
        prio = safe_str(event.get("priority", ""))

    # For Linux sources, run the Linux normalizer so events get the
    # same semantic shape Windows gets from channel/event-ID mapping:
    # a stable category, a meaningful event_type / event_id, and a
    # severity derived from both priority AND meaning. This also
    # repairs events that arrived from the older shipper (which put
    # syslog priority straight into event_id and only info/warning).
    parsed = {
        "source_type": source_type,
        "os": os_name,
        "unit": unit,
        "syslog_identifier": syslog_id,
        "comm": comm,
        "exe": exe,
        "uid": uid,
        "gid": gid,
        "cwd": cwd,
    }
    category = safe_str(event.get("category", ""))
    event_type = safe_str(event.get("event_type", ""))
    if source_type in ("linux_journald", "linux_snoopy", "journald", "linux"):
        from app.linux_normalizer import normalize as ln_normalize

        # Syslog priority is meaningful only when the sender provides
        # it (fields.priority or top-level priority).  Do NOT infer it
        # from event_id: the old shipper used 0-7 there, but any other
        # sender's small event_id (e.g. an onboarding test event with
        # event_id 1) would otherwise be misread as PRIORITY=1 and
        # stored as critical.  Missing priority defaults to 6 (info).
        _prio = 6
        try:
            if str(prio).strip().isdigit():
                _prio = int(str(prio).strip())
        except (TypeError, ValueError):
            _prio = 6
        nr = ln_normalize(
            source,
            unit=unit,
            syslog_id=syslog_id,
            comm=comm,
            message=message,
            prio=_prio,
            extra={"exe": exe, "uid": uid, "gid": gid, "cwd": cwd},
        )
        if not category:
            category = nr["category"]
        if not event_type:
            event_type = nr["event_type"]
        event_id = safe_int(nr["event_id"], event_id)
        level = nr["level"]
        parsed.update(nr["parsed"])
        if nr["fields"].get("priority"):
            parsed["priority"] = nr["fields"]["priority"]

    # Mirror the promoted fields into parsed_json so the existing
    # read path (which decodes category/event_type from parsed_json)
    # surfaces sensor events without a reader change.
    if category:
        parsed["category"] = category
    if event_type:
        parsed["event_type"] = event_type

    raw = json.dumps(event, ensure_ascii=False)
    parsed.update(time_flags)
    # Record what ingest had to change, so stored evidence never silently
    # differs from what the sender wrote.
    if batch.redacted and REDACTED in raw:
        parsed["redacted"] = True
    # A sender's own record id is kept as data (it is not a key: delivery is
    # at-least-once and every received event is stored).
    record_id = event.get("record_id")
    if isinstance(record_id, (str, int, float)) and not isinstance(record_id, bool):
        parsed["record_id"] = record_id
    if out_of_range:
        parsed["out_of_range"] = sorted(set(out_of_range))
    if batch.text_replaced and REPLACEMENT_CHAR in raw:
        parsed["decode_replaced"] = True
    parsed_json = json.dumps(parsed, ensure_ascii=False)

    # --- Noise filter -------------------------------------------
    # Drop known housekeeping junk before storing
    # (WELC_NOISE_FILTER_ENABLED).  Every event that passes is stored:
    # there is no deduplication, so identical events are separate
    # rows.  Onboarding probes are one-off diagnostics created by the
    # Linux helper and are always stored.
    onboarding_probe = (
        str(channel).lower() in ("eventhorizon-onboarding", "event-horizon-onboarding")
        or str(provider).lower().startswith(
            ("eventhorizon-onboarding", "eventhorizon-setup")
        )
    )
    # Indicators of compromise are matched on every received event, before
    # the drop decision: a hit is always stored, as evidence.
    ioc_hits = []
    if batch.iocs:
        ioc_hits = match_iocs({
            "message": message, "provider_name": provider, "channel": channel,
            "computer_name": computer_name, "raw_json": event.get("raw_json"),
            "fields": fields, "event_data": event.get("event_data"),
            "event_json": raw,
        }, batch.iocs)
    if ioc_hits:
        store = True
    elif onboarding_probe:
        # Do not let the housekeeping-unit rules eat the probe: the
        # logger line's channel is the user session scope
        # (session-*.scope), which is otherwise treated as routine
        # session noise.
        store = True
    elif not settings.noise_filter_enabled:
        store = True
    else:
        store, _reason = should_store(
            source_type=source_type,
            channel=channel,
            provider=provider,
            event_id=event_id,
            level=level,
            category=category,
            event_type=event_type,
            message=message,
        )
    if not store:
        # Still mark the computer as seen: a live-but-quiet shipper
        # whose events are all noise should not flip to "offline".
        await _touch_last_seen(db, source, source_type)
        batch.filtered += 1
        return

    # --- Benign baseline tagging ----------------------------------
    # Evaluated once per event, after normalization and after the
    # noise filter, immediately before insert.  This never
    # drops or hides an event; it only sets a tag column.
    benign_rule_id = None
    if benign_rules:
        match_event = dict(event)
        match_event.update({
            "source_computer": source,
            "computer_name": computer_name,
            "channel": channel,
            "event_id": event_id,
            "message": message,
            "parsed_json": parsed_json,
        })
        if isinstance(fields, dict):
            match_event["fields"] = fields
        benign_rule_id = evaluate_event(match_event, source, benign_rules)
    # The tagging rule's version and mode now, from the same read as its criteria.
    benign_rule_version, benign_mode = tag_stamp(benign_rules, benign_rule_id)

    ev_class = evidence_class(
        source_type=source_type,
        channel=channel,
        event_id=event_id,
        category=category,
        message=message,
        ioc_hit=bool(ioc_hits),
    )

    # The grouping key of exactly the values stored below (app.grouping).
    group_key = compute_group_key({
        "source_computer": source, "channel": channel, "event_id": event_id,
        "provider_name": provider, "level": level, "keywords": keywords,
        "user_sid": user_sid, "source_type": source_type, "message": message,
        "raw_json": raw, "parsed_json": parsed_json,
    })

    cursor = await db.execute(
        """INSERT INTO events
           (source_computer, channel, event_id, provider_name, timestamp, level,
            message, raw_json, parsed_json, computer_name, user_sid, process_id, thread_id,
            correlation_id, keywords, source_type, os,
            observer, subject, category, event_type, benign_rule_id,
            ts_utc, evidence_class,
            group_key, benign_rule_version, benign_mode)  -- key (schema 3), tag stamp (history)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                   ?, ?, ?)""",
        (source, channel, event_id, provider, ts, level,
         message, raw, parsed_json, computer_name, user_sid, pid, tid,
         corr_id, keywords, source_type, os_name,
         observer, subject, category, event_type,
         benign_rule_id, ts_utc, ev_class,
         group_key, benign_rule_version, benign_mode)  # key (schema 3), tag stamp (history)
    )
    row_id = cursor.lastrowid

    # Update computer registration
    ip = safe_str(event.get("ip_address", ""))
    # Linux shippers report identity metadata on each event envelope:
    # primary IP, OS version string, and the endpoint stack version
    # (shipper + snoopy) — the Linux equivalent of Windows' Sysmon
    # version. Read them from fields (or top-level aliases).  A WEF/bridge
    # Sysmon Event ID 4 reports the Windows Sysmon version instead.
    if isinstance(fields, dict):
        ip_meta = safe_str(fields.get("ip_address", event.get("ip_address", ip)))
        osv_meta = safe_str(fields.get("os_version", ""))
        agent_ver = safe_str(fields.get("agent_version", ""))
    else:
        ip_meta = safe_str(event.get("ip_address", ip))
        osv_meta = safe_str(event.get("os_version", ""))
        agent_ver = safe_str(event.get("agent_version", ""))
    sysmon_meta = agent_ver or sysmon_version
    await db.execute(
        """INSERT INTO computers (hostname, ip_address, last_seen, forwarding_method, os,
                                 os_version, sysmon_version)
           VALUES (?, ?, datetime('now'), ?, ?, ?, ?)
           ON CONFLICT(hostname) DO UPDATE SET 
               ip_address = COALESCE(NULLIF(?, ''), ip_address),
               os = COALESCE(NULLIF(?, ''), os),
               os_version = COALESCE(NULLIF(?, ''), os_version),
               sysmon_version = COALESCE(NULLIF(?, ''), sysmon_version),
               last_seen = datetime('now'),
               updated_at = datetime('now')""",
        (source, ip_meta,
         "journald" if source_type in ("linux_journald", "journald") else "http",
         os_name or None,
         osv_meta or None, sysmon_meta or None,
         ip_meta, os_name or None, osv_meta or None, sysmon_meta or None)
    )

    # IOC findings in the same transaction (and savepoint) as the event, so
    # a finding exists exactly when its event does and anchors on its row.
    finding_ids = []
    if ioc_hits:
        finding_ids = await record_hits(db, ioc_hits, row_id, source, ts or None)

    # Batch bookkeeping only after every write of this event succeeded, so a
    # rejected event leaves nothing behind.
    batch.ioc_finding_ids.extend(finding_ids)
    if batch.first_stored is None:
        batch.first_stored = {
            "id": row_id, "source_computer": source, "channel": channel,
            "event_id": event_id, "provider_name": provider, "timestamp": ts,
            "ts_utc": ts_utc, "level": level, "severity": severity_from_level(level),
            "message": message[:SSE_MESSAGE_CHARS], "source_type": source_type,
            "os": os_name,
        }
    batch.inserted_ids.append(row_id)
    if benign_rule_id is not None:
        batch.benign_hits[benign_rule_id] = batch.benign_hits.get(benign_rule_id, 0) + 1

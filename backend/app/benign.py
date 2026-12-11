"""Benign baseline rules: scoped, tag-only pattern matching.

A benign rule is an operator-reviewed statement that a *pattern* of events is
expected and can be tagged ``benign``.  It is deliberately **tag-only**: the
matcher never drops, hides, suppresses, or deletes an event.  Every tagged
event remains in the events table, visible in the UI and API, and searchable.

Safety model
------------
* A rule must carry at least one strong identity field: an ``image_path``, a
  ``destination``, or the combination of ``channel`` **and** ``event_id``.
* ``image_path`` must contain a path separator, so bare filenames such as
  ``Discord.exe`` are rejected.  The last path segment must also name
  something; a pattern like ``C:\\*`` is rejected.  On create and update the
  directory part must also name something beyond a drive (``*\\x.exe`` and
  ``C:\\**\\x.exe`` are rejected); stored rules are loaded leniently and
  flagged ``needs_review`` instead.
* In ``image_path``, ``*`` matches within one path segment and ``**`` across
  segments.  In ``destination`` and ``computer``, ``*`` matches anything.
  No other character is special: ``?`` matches a question mark, and the
  validation counts it as a literal too.
* ``destination`` must contain at least one literal character (``*`` alone is
  rejected), and is compared with the event type's primary destination field
  only.
* Message ``Label: value`` lines count only for event types whose rendered
  layout is fixed (Sysmon 1, 3, 22; Security 4688, 5156), and only when the
  event carries no structured value.
* Matching is case-insensitive.  All supplied fields must match (logical AND).
* Rules are evaluated before insert.  A match sets ``events.benign_rule_id``;
  counter updates are batched to one UPDATE per distinct rule per request.

This module intentionally has no LLM or network dependency.  Matching is cheap
enough to run once per ingested event.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

logger = logging.getLogger(__name__)

MATCH_FIELDS = ("image_path", "channel", "event_id", "destination", "computer")
ALLOWED_EXPIRY_DAYS = (30, 90, 180, None)
ALLOWED_SHADOW_DAYS = (0, 7, 14)
# Windows EventIDs are unsigned 16-bit (0..65535), but the Linux normalizer
# assigns stable synthetic per-type codes >= 1,000,000 (EVENT_TYPE_CODES in
# linux_normalizer.py).  The events.event_id column is a SQLite INTEGER, so
# accept the full signed 32-bit range and keep rejecting negatives.
EVENT_ID_MAX = 2_147_483_647
MAX_PATTERN_LENGTH = 1024

# Keys that carry the acting executable across Windows/Sysmon/Linux shapes.
_IMAGE_KEYS = (
    "image",
    "image_path",
    "exe",
    "newprocessname",
    "imagepath",
    "process_path",
)

# Keys that can carry a network destination.  Order is preference order for
# suggestions; matching considers every value found in every shape.
_DESTINATION_KEYS = (
    "destinationhostname",
    "destination_hostname",
    "queryname",
    "query_name",
    "domain",
    "destinationdomain",
    "destination_ip",
    "destinationip",
    "dst_ip",
    "dest_ip",
    "destip",
    "destination",
    "dest",
    "dst",
    "url",
    "uri",
)

_SYSMON = "microsoft-windows-sysmon/operational"

# Message "Label: value" lines are trusted only for these (channel, event id)
# pairs: their rendered layout is fixed and puts each genuine label before any
# free text, so the first occurrence of each expected label is the real one.
# Script blocks, command lines and unknown event types can carry any text,
# including lines that look like labels, so they never contribute fields.
# Labels are compared lower-cased without spaces, underscores or hyphens.
_MESSAGE_LAYOUTS = {
    (_SYSMON, 1): {"image": "image"},
    (_SYSMON, 3): {"image": "image", "destination": "destinationip"},
    (_SYSMON, 22): {"image": "image", "destination": "queryname"},
    ("security", 4688): {"image": "newprocessname"},
    ("security", 5156): {"image": "applicationname", "destination": "destinationaddress"},
}

# The one destination a rule is compared with, per event type: the primary
# destination field, under the names different senders give it.  Sysmon 3
# uses the IP: its DestinationHostname comes from reverse DNS, which whoever
# controls the remote address controls.  Other event types use the first
# destination-like field present (_DESTINATION_KEYS order).
_DESTINATION_FIELDS = {
    (_SYSMON, 3): ("DestinationIp", "destination_ip", "dst_ip"),
    (_SYSMON, 22): ("QueryName", "query_name"),
    ("security", 5156): ("DestAddress", "destination_ip", "dst_ip"),
}

_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 _-]{0,40}):\s*(.*?)\s*$")
_URL_RE = re.compile(r"https?://([^\s/\"'<>]+)", re.IGNORECASE)


class RuleValidationError(ValueError):
    """Raised when a proposed rule is too broad or malformed."""


# ---------------------------------------------------------------------------
# Time helpers (stored timestamps are ISO-8601 strings)
# ---------------------------------------------------------------------------

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (
        value.astimezone(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def parse_utc(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        try:
            parsed = datetime.fromisoformat(text.replace("z", "+00:00").replace("Z", "+00:00"))
        except ValueError:
            try:
                parsed = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def effective_mode(rule: dict, now: datetime | None = None) -> str:
    """Return the rule's effective display mode.

    ``shadow``  — tags events but the UI de-emphasises the label; findings keep
                  their original severity.
    ``active``  — the tag is shown as a normal benign baseline.
    ``expired`` — the rule no longer matches (also reported for exhausted
                  rules); historical tags remain.
    ``disabled`` — switched off by an operator; historical tags remain.
    """
    now = now or utcnow()
    if not bool(rule.get("enabled")):
        return "disabled"

    expires = parse_utc(rule.get("expires_at"))
    if expires is not None and now >= expires:
        return "expired"

    if str(rule.get("mode") or "shadow").lower() == "shadow":
        until = parse_utc(rule.get("shadow_until"))
        # A shadow rule with no end date stays in shadow until promoted.
        if until is None or now < until:
            return "shadow"

    return "active"


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def _clean_string(value: Any, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, (str, int, float)):
        raise RuleValidationError(f"{field} must be a string")
    text = str(value).strip()
    if not text:
        return None
    if len(text) > MAX_PATTERN_LENGTH:
        raise RuleValidationError(
            f"{field} is longer than {MAX_PATTERN_LENGTH} characters"
        )
    if field == "channel":
        # Channel names contain single spaces ("Windows PowerShell"), but
        # never tabs, line breaks or runs of spaces.  Those come from an
        # accidental paste, and silently matching them would create a rule
        # that never fires.
        if "  " in text or any(ch.isspace() and ch != " " for ch in text):
            raise RuleValidationError(
                f"{field} may contain single spaces, but no tabs, line breaks "
                "or repeated spaces"
            )
    elif field != "image_path" and any(ch.isspace() for ch in text):
        # Domains, IPs and hostnames never contain whitespace.  A stray space
        # is almost always an accidental paste, and silently matching it
        # would create a rule that never fires.
        raise RuleValidationError(f"{field} must not contain whitespace")
    return text


_DRIVE_RE = re.compile(r"^[a-z]:$", re.IGNORECASE)
# Path segments any local user can usually write to.
_USER_WRITABLE_SEGMENTS = (
    "/users/", "/appdata/", "/temp/", "/tmp/", "/home/", "/var/tmp/", "/dev/shm/",
    "/downloads/", "/programdata/",
)


def _broad_directory(image: str) -> bool:
    """True when the directory part names nothing beyond a drive."""
    segments = _normalize_path(image).split("/")[:-1]
    return not any(
        segment and not _DRIVE_RE.match(segment) and segment.strip("*")
        for segment in segments
    )


def review_reasons(match: Any) -> list[str]:
    """Why a stored rule deserves another look (empty when it does not)."""
    reasons: list[str] = []
    image = match.get("image_path") if isinstance(match, dict) else None
    if isinstance(image, str) and image.strip():
        if _broad_directory(image):
            reasons.append("image_path directory is only wildcards")
        normalized = "/" + _normalize_path(image).lstrip("/")
        if any(segment in normalized for segment in _USER_WRITABLE_SEGMENTS):
            reasons.append("image_path is in a location ordinary users can write to")
    return reasons


def validate_match(match: Any, strict: bool = True) -> dict:
    """Validate and normalize a ``match_json`` object.

    ``strict`` (create, update, preview) also rejects an ``image_path`` whose
    directory part names nothing beyond a drive.  Loading stored rules uses
    ``strict=False``, so a rule created before that check keeps matching and
    is reported through :func:`review_reasons` instead of silently skipped.

    Raises :class:`RuleValidationError` with an operator-readable message.
    """
    if not isinstance(match, dict):
        raise RuleValidationError("match must be a JSON object")

    unknown = sorted(set(match) - set(MATCH_FIELDS))
    if unknown:
        raise RuleValidationError(
            "unknown match field(s): "
            + ", ".join(unknown)
            + "; allowed fields are "
            + ", ".join(MATCH_FIELDS)
        )

    clean: dict[str, Any] = {}
    for field in MATCH_FIELDS:
        raw = match.get(field)
        if raw is None:
            continue
        if field == "event_id":
            if isinstance(raw, bool):
                raise RuleValidationError("event_id must be an integer")
            if isinstance(raw, float) and not raw.is_integer():
                raise RuleValidationError("event_id must be an integer")
            try:
                event_id = int(raw)
            except (TypeError, ValueError):
                raise RuleValidationError("event_id must be an integer") from None
            if event_id < 0 or event_id > EVENT_ID_MAX:
                raise RuleValidationError(
                    f"event_id must be an integer between 0 and {EVENT_ID_MAX}"
                )
            clean[field] = event_id
            continue
        value = _clean_string(raw, field)
        if value is not None:
            clean[field] = value

    image = clean.get("image_path")
    if image is not None:
        if "\\" not in image and "/" not in image:
            raise RuleValidationError(
                "image_path must contain a path separator (backslash or slash); "
                "bare filenames like 'Discord.exe' are too broad"
            )
        last_segment = re.split(r"[\\/]", image)[-1]
        if not last_segment.strip("*"):
            raise RuleValidationError(
                "image_path must name a file; the last path segment cannot be "
                "made only of wildcards"
            )
        if strict and _broad_directory(image):
            raise RuleValidationError(
                "image_path is too broad: its directory part must name a folder "
                "beyond the drive (for example C:\\Program Files\\Vendor\\**\\app.exe); "
                "a pattern like *\\app.exe matches that file name anywhere"
            )

    destination = clean.get("destination")
    if destination is not None and not destination.strip("*"):
        raise RuleValidationError(
            "destination must contain at least one literal character; '*' alone "
            "is too broad"
        )

    channel = clean.get("channel")
    event_id = clean.get("event_id")
    if image is None and destination is None and not (
        channel is not None and event_id is not None
    ):
        raise RuleValidationError(
            "rule too broad: provide image_path, destination, or both channel "
            "and event_id"
        )

    if not clean:
        raise RuleValidationError("rule too broad: match has no usable fields")

    return clean


def validate_scope(scope: Any, computer: Any) -> tuple[str, str | None]:
    value = str(scope or "computer").strip().lower()
    if value not in ("computer", "all"):
        raise RuleValidationError("scope must be 'computer' or 'all'")
    if value == "computer":
        host = str(computer or "").strip()
        if not host:
            raise RuleValidationError("computer is required when scope=computer")
        return value, host
    return value, None


def validate_expiry_days(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise RuleValidationError("expires_in_days must be 30, 90, 180, or null")
    try:
        days = int(value)
    except (TypeError, ValueError):
        raise RuleValidationError(
            "expires_in_days must be 30, 90, 180, or null"
        ) from None
    if days not in ALLOWED_EXPIRY_DAYS:
        raise RuleValidationError("expires_in_days must be 30, 90, 180, or null")
    return days


def validate_shadow_days(value: Any) -> int:
    if value is None:
        return 7
    if isinstance(value, bool):
        raise RuleValidationError("shadow_days must be 0, 7, or 14")
    try:
        days = int(value)
    except (TypeError, ValueError):
        raise RuleValidationError("shadow_days must be 0, 7, or 14") from None
    if days not in ALLOWED_SHADOW_DAYS:
        raise RuleValidationError("shadow_days must be 0, 7, or 14")
    return days


# ---------------------------------------------------------------------------
# Glob matching
# ---------------------------------------------------------------------------

def _glob_regex(pattern: str, path: bool = False) -> re.Pattern:
    """Compile a case-insensitive glob.

    For paths (normalized to "/"), ``*`` matches within one segment and
    ``**`` across segments.  Otherwise ``*`` matches anything.  Every other
    character, ``?`` included, matches itself.
    """
    text = str(pattern)
    if path:
        body = ".*".join(
            "[^/]*".join(re.escape(chunk) for chunk in part.split("*"))
            for part in text.split("**")
        )
    else:
        body = ".*".join(re.escape(chunk) for chunk in text.split("*"))
    return re.compile("^" + body + "$", re.IGNORECASE)


def _normalize_path(value: str) -> str:
    return str(value).replace("\\", "/").strip().lower()


def _normalize(value: Any) -> str:
    return str(value or "").strip().lower()


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Event field extraction
# ---------------------------------------------------------------------------

def _mapping_sources(event: dict) -> list[dict]:
    """Collect the dict shapes that can carry event fields.

    Handles the collector's normalized envelope (``fields``, ``event_data``),
    the Windows EventData payload embedded in ``raw_json``, and Winlogbeat's
    ``winlog.event_data``.  Depth is bounded and cycles are ignored.
    """
    sources: list[dict] = []
    seen: set[int] = set()

    def visit(value: Any, depth: int) -> None:
        if depth > 3:
            return
        if isinstance(value, str):
            text = value.strip()
            if not text.startswith("{"):
                return
            try:
                value = json.loads(text)
            except (TypeError, ValueError):
                return
        if not isinstance(value, dict) or id(value) in seen:
            return
        seen.add(id(value))
        sources.append(value)
        for key in ("fields", "event_data", "EventData", "parsed_json", "raw_json"):
            if key in value:
                visit(value.get(key), depth + 1)
        winlog = value.get("winlog")
        if isinstance(winlog, dict):
            visit(winlog.get("event_data"), depth + 1)
            visit(winlog, depth + 1)

    if isinstance(event, dict):
        visit(event, 0)
    return sources


def _get_ci(mapping: dict, key: str) -> Any:
    if key in mapping:
        return mapping[key]
    lowered = key.lower()
    for candidate, value in mapping.items():
        if isinstance(candidate, str) and candidate.lower() == lowered:
            return value
    return None


def _first_value(sources: Iterable[dict], keys: Iterable[str]) -> str | None:
    for key in keys:
        for source in sources:
            value = _get_ci(source, key)
            if isinstance(value, (str, int, float)) and str(value).strip():
                return str(value).strip()
    return None


def _label_key(label: str) -> str:
    return re.sub(r"[\s_-]+", "", label).lower()


def _layout_fields(message: Any, layout: dict[str, str]) -> dict[str, str]:
    """The expected labels of a fixed-layout message, first occurrence each."""
    wanted = {label: field for field, label in layout.items()}
    found: dict[str, str] = {}
    for line in str(message or "").splitlines():
        match = _LINE_RE.match(line)
        if not match:
            continue
        field = wanted.get(_label_key(match.group(1)))
        value = match.group(2).strip()
        if field and value and field not in found:
            found[field] = value
    return found


def _url_host(value: str) -> str | None:
    match = _URL_RE.search(value or "")
    if not match:
        return None
    host = match.group(1).strip()
    if host.startswith("["):  # [IPv6]:port
        end = host.find("]")
        return host[1:end] if end > 0 else host
    return host.split(":")[0]


class _EventContext:
    """The fields a rule can match on, extracted once per event."""

    __slots__ = ("host", "channel", "event_id", "image", "image_display",
                 "destinations")

    def __init__(self, event: dict, computer: str | None):
        event = event if isinstance(event, dict) else {}
        sources = _mapping_sources(event)

        host = (
            computer
            or event.get("source_computer")
            or event.get("computer_name")
            or event.get("computer")
        )
        self.host = _normalize(host)

        self.channel = _normalize(
            event.get("channel") or _first_value(sources, ("channel",))
        )
        self.event_id = _to_int(
            event.get("event_id")
            if event.get("event_id") is not None
            else _first_value(sources, ("event_id", "eventid", "EventID"))
        )
        event_type = (self.channel, self.event_id)

        # Structured fields win; message lines only fill in for fixed layouts.
        layout = _MESSAGE_LAYOUTS.get(event_type)
        from_message = _layout_fields(event.get("message"), layout) if layout else {}

        image = _first_value(sources, _IMAGE_KEYS) or from_message.get("image")
        self.image_display = image or ""
        self.image = _normalize_path(image) if image else ""

        destination_keys = _DESTINATION_FIELDS.get(event_type, _DESTINATION_KEYS)
        destination = (
            _first_value(sources, destination_keys) or from_message.get("destination")
        )
        destinations: list[str] = []
        if destination:
            # URLs carry the host inside a larger string.
            url_host = _url_host(destination)
            if url_host:
                destinations.append(url_host)
            destinations.append(destination)
        self.destinations = tuple(
            dict.fromkeys(text.lower() for text in destinations if text)
        )


# ---------------------------------------------------------------------------
# Compiled rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CompiledRule:
    id: int
    scope: str
    computer: str | None
    match: dict
    image_re: re.Pattern | None
    channel: str | None
    event_id: int | None
    destination_re: re.Pattern | None
    computer_re: re.Pattern | None
    # Read with the criteria (load_rules), for the tag stamp.
    version: int | None = None
    mode: str | None = None
    shadow_until: str | None = None


def compile_rule(rule: dict) -> CompiledRule:
    raw_match = rule.get("match_json")
    if isinstance(raw_match, str):
        try:
            raw_match = json.loads(raw_match)
        except (TypeError, ValueError):
            raw_match = None
    match = validate_match(raw_match, strict=False)

    image_re = None
    if match.get("image_path"):
        image_re = _glob_regex(_normalize_path(match["image_path"]), path=True)

    destination_re = None
    if match.get("destination"):
        destination_re = _glob_regex(str(match["destination"]).lower())

    computer_re = None
    if match.get("computer"):
        computer_re = _glob_regex(str(match["computer"]).lower())

    return CompiledRule(
        id=int(rule["id"]),
        scope=str(rule.get("scope") or "computer").lower(),
        computer=_normalize(rule.get("computer")) or None,
        match=match,
        image_re=image_re,
        channel=_normalize(match.get("channel")) or None,
        event_id=_to_int(match.get("event_id")),
        destination_re=destination_re,
        computer_re=computer_re,
        version=_to_int(rule.get("version")),
        mode=rule.get("mode"),
        shadow_until=rule.get("shadow_until"),
    )


def stamp_mode(rule: dict, now: datetime | None = None) -> str:
    """The mode a tag records: "shadow" or "active", at tag time.

    The rule matched, so it was enabled and unexpired when loaded; only the
    shadow period decides.  A shadow rule leaves shadow by the clock, with
    no write, so the mode belongs on the tag, not on a rule version.
    """
    probe = {"enabled": 1, "mode": rule.get("mode"), "shadow_until": rule.get("shadow_until")}
    return "shadow" if effective_mode(probe, now) == "shadow" else "active"


def tag_stamp(rules: Iterable[CompiledRule] | None, rule_id: int | None,
              now: datetime | None = None) -> tuple[int | None, str | None]:
    """(version, mode) of the rule that tagged an event; (None, None) if none."""
    if rule_id is None:
        return None, None
    for rule in rules or ():
        if rule.id == rule_id:
            return rule.version, stamp_mode({"mode": rule.mode, "shadow_until": rule.shadow_until}, now)
    return None, None


def rule_applies_to_host(rule: CompiledRule, host: str) -> bool:
    host = _normalize(host)
    if rule.scope == "computer":
        return bool(rule.computer) and host == rule.computer
    if rule.scope == "all":
        if rule.computer_re is None:
            return True
        return bool(host) and rule.computer_re.match(host) is not None
    return False


def rule_matches_context(rule: CompiledRule, ctx: _EventContext) -> bool:
    if not rule_applies_to_host(rule, ctx.host):
        return False
    if rule.channel is not None and ctx.channel != rule.channel:
        return False
    if rule.event_id is not None and ctx.event_id != rule.event_id:
        return False
    if rule.image_re is not None:
        if not ctx.image or rule.image_re.match(ctx.image) is None:
            return False
    if rule.destination_re is not None:
        if not any(
            rule.destination_re.match(value) is not None
            for value in ctx.destinations
        ):
            return False
    return True


def evaluate_event(
    event_fields: dict,
    computer: str | None,
    rules: Iterable[CompiledRule] | None = None,
) -> int | None:
    """Return the id of the first matching rule, or ``None``.

    ``rules`` is the compiled, enabled-rule list loaded once per request by
    :func:`load_rules`.  Matching is case-insensitive and never raises for a
    malformed event; a rule that cannot be compiled is skipped at load time.
    """
    if not rules:
        return None
    ctx = _EventContext(event_fields, computer)
    if not ctx.host:
        return None
    for rule in rules:
        if rule_matches_context(rule, ctx):
            return rule.id
    return None


def event_matches_rule(
    event: dict,
    computer: str | None,
    match: dict,
    scope: str,
    scope_computer: str | None,
) -> bool:
    """Evaluate one proposed match against an event (used by preview/suggest)."""
    rule = compile_rule(
        {
            "id": 0,
            "scope": scope,
            "computer": scope_computer,
            "match_json": match,
        }
    )
    return rule_matches_context(rule, _EventContext(event, computer))


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

async def load_rules(db) -> list[CompiledRule]:
    """Load and compile enabled, unexpired rules (one query per request).

    Ordered by id, so the first matching rule is always the oldest one.
    """
    rows = await (await db.execute(
        """SELECT id, scope, computer, match_json, version, mode, shadow_until
           FROM benign_rules
           WHERE enabled = 1
             AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))
           ORDER BY id"""
    )).fetchall()
    rules: list[CompiledRule] = []
    for row in rows:
        try:
            rules.append(compile_rule(dict(row)))
        except RuleValidationError as exc:
            logger.warning("Skipping invalid benign rule %s: %s", row["id"], exc)
    return rules


async def record_rule_matches(db, counts: dict[int, int]) -> None:
    """Apply one batched UPDATE per distinct rule."""
    if not counts:
        return
    now = iso_utc(utcnow())
    for rule_id, count in counts.items():
        if count <= 0:
            continue
        await db.execute(
            """UPDATE benign_rules
               SET match_count = COALESCE(match_count, 0) + ?,
                   last_matched_at = ?
               WHERE id = ?""",
            (count, now, rule_id),
        )


async def load_rule_map(db, rule_ids: Iterable[int]) -> dict[int, dict]:
    """Fetch rule rows by id for response decoration.

    A rule that was revoked (deleted) resolves through its last version in
    benign_rule_versions, marked ``revoked``, so its tags keep a name and a
    match.
    """
    ids = sorted({int(rule_id) for rule_id in rule_ids if rule_id})
    if not ids:
        return {}
    placeholders = ",".join("?" * len(ids))
    rows = await (await db.execute(
        f"SELECT * FROM benign_rules WHERE id IN ({placeholders})", ids
    )).fetchall()
    rules = {int(row["id"]): dict(row) for row in rows}
    gone = [rule_id for rule_id in ids if rule_id not in rules]
    if gone:
        marks = ",".join("?" * len(gone))
        rows = await (await db.execute(
            f"""SELECT * FROM benign_rule_versions WHERE id IN (
                    SELECT MAX(id) FROM benign_rule_versions
                    WHERE rule_id IN ({marks}) GROUP BY rule_id)""", gone
        )).fetchall()
        for row in rows:
            rules[int(row["rule_id"])] = {**dict(row), "id": int(row["rule_id"]), "revoked": True}
    return rules


def row_stamp(row) -> tuple[Any, Any]:
    """(benign_rule_version, benign_mode) of an event or finding row."""
    keys = row.keys()
    return (row["benign_rule_version"] if "benign_rule_version" in keys else None,
            row["benign_mode"] if "benign_mode" in keys else None)


def _match_of(text: Any) -> dict | None:
    try:
        match = json.loads(text) if text else None
    except (TypeError, ValueError):
        return None
    return match if isinstance(match, dict) else None


def tag_payload(rule_id: Any, rule: dict | None, rule_version: Any = None,
                mode_at_tag: Any = None) -> dict | None:
    """Build the nested benign tag object returned with events/findings.

    ``rule_version`` and ``mode_at_tag`` are the stamp written when the row
    was tagged (NULL for tags made before the upgrade or by an older build);
    the other fields describe the rule as it is now.
    """
    if rule_id is None:
        return None
    stamp = {"rule_version": rule_version, "mode_at_tag": mode_at_tag}
    if rule is None or rule.get("revoked"):
        # The rule was revoked (deleted).  The historical tag survives; its
        # name and match come from the rule's last version, when one exists.
        last = rule or {}
        return {
            "rule_id": int(rule_id),
            "name": last.get("name"),
            "match": _match_of(last.get("match_json")),
            "mode": None,
            "effective_mode": "revoked",
            "shadow_until": None,
            "expires_at": None,
            "enabled": False,
            **stamp,
        }
    return {
        "rule_id": int(rule["id"]),
        "name": rule.get("name"),
        "mode": rule.get("mode"),
        "effective_mode": effective_mode(rule),
        "shadow_until": iso_utc(parse_utc(rule.get("shadow_until"))),
        "expires_at": iso_utc(parse_utc(rule.get("expires_at"))),
        "enabled": bool(rule.get("enabled")),
        **stamp,
    }


# ---------------------------------------------------------------------------
# Suggestions
# ---------------------------------------------------------------------------

def suggest_match(event: dict) -> dict:
    """Derive editable match fields from an anchor event.

    The UI uses this to pre-fill the "Mark as benign" form.  It returns raw
    values (not yet wildcarded) and omits fields that are absent or unusable.
    """
    event = event if isinstance(event, dict) else {}
    ctx = _EventContext(event, None)
    sources = _mapping_sources(event)

    suggestion: dict[str, Any] = {}
    if ctx.image and ("\\" in ctx.image or "/" in ctx.image):
        suggestion["image_path"] = ctx.image_display or ctx.image
    channel = event.get("channel") or _first_value(sources, ("channel",))
    if channel:
        suggestion["channel"] = str(channel).strip()
    if ctx.event_id is not None:
        suggestion["event_id"] = ctx.event_id
    if ctx.destinations:
        suggestion["destination"] = ctx.destinations[0]
    host = (
        event.get("source_computer")
        or event.get("computer_name")
        or _first_value(sources, ("computer_name", "computer", "hostname"))
    )
    if host:
        suggestion["computer"] = str(host).strip()
    return suggestion

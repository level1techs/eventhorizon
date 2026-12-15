"""Shared input handling for the two ingest routes.

Both routes take whatever a forwarder sends, so one malformed event must
never fail a whole batch, and a storage outage must never look like bad
input.  The helpers here split those cases:

* decoding and value checks turn hostile or broken input into storable
  values, and record that they did so;
* :class:`EventRejected` marks one event as unstorable, so the caller can
  reject it alone and keep the rest of the batch;
* :func:`storage_unavailable_response` turns a busy, full or failing
  database into a 503 with ``Retry-After``, so clients retry instead of
  treating the batch as poison.
"""
from __future__ import annotations

import json
import re
from typing import Any

from fastapi.responses import JSONResponse

from app.database import storage_unavailable

# SQLite stores INTEGER as a signed 64-bit value.
SQLITE_INT_MIN = -(2 ** 63)
SQLITE_INT_MAX = 2 ** 63 - 1

REPLACEMENT_CHAR = chr(0xFFFD)
_SURROGATES = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
# A JSON escape for a UTF-16 surrogate (backslash, "u", then D800-DFFF).
# Lone surrogates can only reach a decoded body through such an escape.
_SURROGATE_ESCAPE = re.compile(re.escape(chr(92)) + "u[dD][89abAB]")


class EventRejected(Exception):
    """One event cannot be stored; the rest of the batch can."""


def decode_body(raw: bytes) -> tuple[str, bool]:
    """Decode a request body as UTF-8, replacing invalid bytes.

    Returns ``(text, replaced)``; ``replaced`` is True when any byte was not
    valid UTF-8 and became U+FFFD.
    """
    try:
        return raw.decode("utf-8"), False
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace"), True


def may_contain_surrogates(text: str) -> bool:
    return _SURROGATE_ESCAPE.search(text) is not None


def scrub_surrogates(value: Any) -> tuple[Any, bool]:
    """Replace lone UTF-16 surrogates in every string of a parsed JSON value.

    SQLite cannot store them (the UTF-8 encoder refuses), so they become
    U+FFFD.  Returns ``(value, changed)``.
    """
    if isinstance(value, str):
        cleaned = _SURROGATES.sub(REPLACEMENT_CHAR, value)
        return cleaned, cleaned != value
    if isinstance(value, list):
        changed = False
        items = []
        for item in value:
            item, item_changed = scrub_surrogates(item)
            changed = changed or item_changed
            items.append(item)
        return items, changed
    if isinstance(value, dict):
        changed = False
        result = {}
        for key, item in value.items():
            new_key, key_changed = scrub_surrogates(key)
            item, item_changed = scrub_surrogates(item)
            changed = changed or key_changed or item_changed
            result[new_key] = item
        return result, changed
    return value, False


def sqlite_int(value: Any) -> tuple[int | None, bool]:
    """Coerce a sender value to an integer SQLite can store.

    Returns ``(number, out_of_range)``.  Values that are not integers become
    None, as before; integers outside the signed 64-bit range (and infinite
    floats) become None with ``out_of_range`` set, so the caller can flag the
    event instead of failing the insert.
    """
    if value is None or isinstance(value, bool):
        return None, False
    if isinstance(value, dict):
        value = value.get("Value", value.get("value"))
        if value is None or isinstance(value, bool):
            return None, False
    try:
        number = int(value)
    except OverflowError:
        return None, True
    except (TypeError, ValueError):
        return None, False
    if number < SQLITE_INT_MIN or number > SQLITE_INT_MAX:
        return None, True
    return number, False


def storage_unavailable_response(exc: BaseException) -> JSONResponse | None:
    """A 503 for an infrastructure error, or None for anything else."""
    reason = storage_unavailable(exc)
    if reason is None:
        return None
    code, retry_after = reason
    return JSONResponse(
        status_code=503,
        content={
            "detail": "The event store is temporarily unavailable; retry the batch.",
            "code": code,
        },
        headers={"Retry-After": str(retry_after)},
    )


def rejection(index: int, exc: BaseException) -> dict:
    """The response entry for one rejected event."""
    if isinstance(exc, EventRejected):
        reason = str(exc)
    else:
        reason = f"{type(exc).__name__}: {exc}"
    return {"index": index, "reason": reason[:300]}


# --- Redaction of the collector's own secrets -------------------------------
# Endpoints sometimes log the collector's tokens (a command line, a script
# block), and those logs come back as events.  The tokens are replaced before
# anything stores, matches or forwards the text.  Short values are left
# alone: replacing a short or empty string would corrupt unrelated text.
REDACTED = "[redacted]"
MIN_TOKEN_LENGTH = 16
MIN_PASSWORD_LENGTH = 12


def secrets_to_redact() -> list[str]:
    """The configured ingest token, accepted keys, admin token and password."""
    from app import ingest_keys
    from app.config import settings

    found = set()
    for value, minimum in (
        (settings.ingest_token, MIN_TOKEN_LENGTH),
        (settings.admin_token, MIN_TOKEN_LENGTH),
        (settings.admin_password, MIN_PASSWORD_LENGTH),
    ):
        if value and len(value) >= minimum:
            found.add(value)
    for value in ingest_keys.tokens():
        if value and len(value) >= MIN_TOKEN_LENGTH:
            found.add(value)
    # Longest first, so a secret that contains another is replaced whole.
    return sorted(found, key=len, reverse=True)


def _escaped(secret: str) -> str:
    """The secret as it appears inside a JSON string."""
    return json.dumps(secret, ensure_ascii=False)[1:-1]


def needs_field_redaction(secret: str) -> bool:
    """True when JSON would escape some character of the secret.

    Such a secret is not found verbatim in the request text, and replacing it
    there could change the JSON structure, so it is replaced in the decoded
    values instead.
    """
    return _escaped(secret) != secret


def redact_text(text: str, secrets: list[str]) -> tuple[str, bool]:
    """Replace each secret (and its JSON-escaped form) in plain text."""
    changed = False
    for secret in secrets:
        for form in dict.fromkeys((secret, _escaped(secret))):
            if form in text:
                text = text.replace(form, REDACTED)
                changed = True
    return text, changed


def redact_value(value: Any, secrets: list[str]) -> tuple[Any, bool]:
    """Replace secrets in every string (keys included) of a parsed JSON value."""
    if not secrets:
        return value, False
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, list):
        changed = False
        items = []
        for item in value:
            item, item_changed = redact_value(item, secrets)
            changed = changed or item_changed
            items.append(item)
        return items, changed
    if isinstance(value, dict):
        changed = False
        result = {}
        for key, item in value.items():
            new_key, key_changed = redact_value(key, secrets)
            item, item_changed = redact_value(item, secrets)
            changed = changed or key_changed or item_changed
            result[new_key] = item
        return result, changed
    return value, False


def parse_redacted(text: str, secrets: list[str]) -> tuple[Any, bool]:
    """``json.loads`` of request text with the collector's secrets replaced.

    Secrets JSON would not escape are replaced in the text before parsing,
    which also covers JSON nested inside string fields (``raw_json``).  If
    that replacement made the text unparseable, or a secret has characters
    JSON escapes, the decoded values are redacted instead.  Raises
    ``json.JSONDecodeError`` for text that is not JSON to begin with.
    """
    plain = [s for s in secrets if not needs_field_redaction(s)]
    escaped = [s for s in secrets if needs_field_redaction(s)]
    redacted_text, changed = redact_text(text, plain)
    try:
        body = json.loads(redacted_text)
    except json.JSONDecodeError:
        if not changed:
            raise
        body = json.loads(text)
        body, changed = redact_value(body, plain)
    body, more = redact_value(body, escaped)
    return body, changed or more

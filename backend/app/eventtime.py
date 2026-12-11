"""Event time: parse what senders write into one sortable UTC column.

Senders write event times in many shapes (ISO-8601 with ``Z``, a numeric
offset, seven fractional digits, a space instead of ``T``, no zone at all,
epoch numbers, ``/Date(ms)/``).  Compared as text, those shapes misorder and
fall outside time filters.  Ingest therefore stores ``events.ts_utc`` in one
fixed-width format, ``YYYY-MM-DDTHH:MM:SS.ffffffZ``, which sorts and compares
correctly as text, and keeps the sender's original text in ``timestamp``.

When the sender's time cannot be parsed, ``ts_utc`` is the ingest time and
the event records ``ts_source = "ingest"`` in ``parsed_json``.  Zone-less
times are assumed to be UTC and flagged; times far from the ingest time are
flagged as skewed.  Lists keep ingest order by default, so a forged future
timestamp cannot pin an event to the top.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

# Flag times more than this far in the future, or this far in the past.
FUTURE_TOLERANCE = timedelta(minutes=5)
PAST_TOLERANCE = timedelta(hours=24)

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?"
    r"\s*(Z|z|UTC|GMT|[+-]\d{2}(?::?\d{2})?)?$"
)
_DOTNET_DATE_RE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
# Epoch values outside this window are not plausible event times.
_EPOCH_MIN = datetime(1990, 1, 1, tzinfo=timezone.utc).timestamp()
_EPOCH_MAX = datetime(2200, 1, 1, tzinfo=timezone.utc).timestamp()


def format_utc(moment: datetime) -> str:
    """The canonical ts_utc text for an aware datetime.

    Built field by field rather than with strftime, whose %Y does not
    zero-pad years below 1000 on every platform; the width must not vary.
    """
    m = moment.astimezone(timezone.utc)
    return (
        f"{m.year:04d}-{m.month:02d}-{m.day:02d}T"
        f"{m.hour:02d}:{m.minute:02d}:{m.second:02d}.{m.microsecond:06d}Z"
    )


def _from_epoch(number: float) -> datetime | None:
    seconds = number / 1000.0 if abs(number) >= 1e11 else number
    if not (_EPOCH_MIN <= seconds <= _EPOCH_MAX):
        return None
    return datetime.fromtimestamp(seconds, tz=timezone.utc)


def parse_event_time(value: Any) -> tuple[datetime | None, bool]:
    """Parse a sender's event time.

    Returns ``(moment, assumed_utc)``: an aware UTC datetime, and whether the
    text carried no zone so UTC was assumed.  ``(None, False)`` when the value
    is empty or not a recognizable time.
    """
    if value is None or isinstance(value, bool):
        return None, False
    if isinstance(value, (int, float)):
        try:
            return _from_epoch(float(value)), False
        except (OverflowError, ValueError, OSError):
            return None, False
    text = str(value).strip()
    if not text:
        return None, False
    match = _ISO_RE.match(text)
    if match:
        year, month, day, hour, minute, second, fraction, zone = match.groups()
        micro = int((fraction or "0")[:6].ljust(6, "0"))
        try:
            moment = datetime(int(year), int(month), int(day), int(hour), int(minute),
                              int(second or 0), micro)
        except ValueError:
            return None, False
        if zone is None:
            return moment.replace(tzinfo=timezone.utc), True
        if zone in ("Z", "z", "UTC", "GMT"):
            return moment.replace(tzinfo=timezone.utc), False
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        hours = int(digits[:2])
        minutes = int(digits[2:4] or 0)
        if hours > 23 or minutes > 59:
            return None, False
        offset = timedelta(hours=hours, minutes=minutes) * sign
        try:
            # At the calendar's edges (year 1, year 9999) the shift to UTC
            # leaves the representable range.
            return (moment - offset).replace(tzinfo=timezone.utc), False
        except (OverflowError, ValueError):
            return None, False
    match = _DOTNET_DATE_RE.match(text)
    if match:
        try:
            return _from_epoch(float(match.group(1))), False
        except (OverflowError, ValueError, OSError):
            return None, False
    if re.fullmatch(r"\d{9,13}(\.\d+)?", text):
        try:
            return _from_epoch(float(text)), False
        except (OverflowError, ValueError, OSError):
            return None, False
    return None, False


def event_time(value: Any, received: datetime) -> tuple[str, dict]:
    """``(ts_utc, flags)`` for a sender's time received at ``received``.

    ``flags`` go into ``parsed_json``: ``ts_source`` ("event" or "ingest"),
    and, when they apply, ``ts_assumed_utc`` and ``ts_skew`` ("future" or
    "past").
    """
    moment, assumed_utc = parse_event_time(value)
    if moment is None:
        return format_utc(received), {"ts_source": "ingest"}
    flags: dict = {"ts_source": "event"}
    if assumed_utc:
        flags["ts_assumed_utc"] = True
    try:
        if moment > received + FUTURE_TOLERANCE:
            flags["ts_skew"] = "future"
        elif moment < received - PAST_TOLERANCE:
            flags["ts_skew"] = "past"
    except OverflowError:
        # A reference time at the calendar's edge; the comparison bounds do
        # not exist, so there is nothing to flag against.
        pass
    return format_utc(moment), flags


def parse_created_at(value: Any) -> datetime | None:
    """The collector's own created_at (``YYYY-MM-DD HH:MM:SS``, UTC)."""
    moment, _assumed = parse_event_time(value)
    return moment


# Until the startup backfill has given every row a ts_utc, event-time
# queries fall back to the row's created_at, normalized to the same
# fixed-width format so text comparison stays correct.
backfill_state = {"complete": False}

_CREATED_AT_AS_TS = "strftime('%Y-%m-%dT%H:%M:%f', created_at) || '000Z'"


def ts_expr(alias: str = "") -> str:
    """SQL for a row's event time in ts_utc format (constant text, no input)."""
    prefix = f"{alias}." if alias else ""
    if backfill_state["complete"]:
        return f"{prefix}ts_utc"
    return f"COALESCE({prefix}ts_utc, {_CREATED_AT_AS_TS.replace('created_at', prefix + 'created_at')})"

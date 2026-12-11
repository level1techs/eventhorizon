"""Small time helpers for API output normalization.

SQLite stores timestamps as naive "YYYY-MM-DD HH:MM:SS" (via datetime('now'))
or "YYYY-MM-DDTHH:MM:SS". When those are handed to a browser and parsed with
`new Date(...)`, the absence of a timezone marker makes the browser interpret
them as LOCAL time instead of UTC — which shifts every rendered time by the
browser's UTC offset.

The events pipeline already stores UTC-correct ISO strings with a `Z` suffix
(e.g. from the Linux shipper), which parse correctly. This module normalizes
the SQLite-native strings to "YYYY-MM-DDTHH:MM:SSZ" before they leave the API,
so the whole dashboard renders in the configured display timezone.
"""
from __future__ import annotations

import re

_NAIVE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)$"
)


def iso_utc(value: str | None) -> str | None:
    """Convert a SQLite-naive timestamp to UTC ISO-8601 with a trailing Z.

    Returns the input unchanged if it is None, already timezone-annotated, or
    not parseable.
    """
    if not value:
        return value
    s = str(value)
    # Already has an explicit offset/Z — leave it.
    if s.endswith(("Z", "z")) or re.search(r"[+-]\d{2}:?\d{2}$", s):
        return s
    m = _NAIVE_RE.match(s)
    if not m:
        return s
    date, time = m.group(1), m.group(2)
    if time.endswith("."):
        time = time[:-1]  # trailing dot in fractional second
    return f"{date}T{time}Z"

"""One normalizer for event levels.

Senders spell levels many ways: the five canonical words, Windows display
names ("Information"), syslog-style words ("err", "debug"), and the numeric
Windows levels (1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose,
0 LogAlways) as numbers or digit strings.  Every API response that reports a
``severity`` derives it here, so the event list, event detail, finding
evidence and the live stream agree.
"""
from __future__ import annotations

from typing import Any, Optional

_NUMERIC = {0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose"}


def canonical_level(level: Any) -> Optional[str]:
    """critical/error/warning/info/verbose for a level spelling, else None.

    An absent or empty level is info (the ingest default).
    """
    if level is None:
        return "info"
    if isinstance(level, bool):
        return None
    if isinstance(level, int):
        return _NUMERIC.get(level)
    text = str(level).strip().lower()
    if not text:
        return "info"
    if text.isdigit():
        return _NUMERIC.get(int(text))
    if "crit" in text or "fatal" in text or "emerg" in text or "alert" in text:
        return "critical"
    if "err" in text or "fail" in text:
        return "error"
    if "warn" in text:
        return "warning"
    if "verb" in text or "debug" in text or "trace" in text:
        return "verbose"
    if "info" in text:
        return "info"
    return None


def severity_from_level(level: Any) -> str:
    """The API's severity word for a stored level; unknown spellings are info."""
    return canonical_level(level) or "info"

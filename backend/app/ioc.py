"""
Indicators of Compromise (IOC) matching for Event Horizon.

IOCs are simple strings (domains, IPs, file hashes, registry keys, process
names, or substrings). When an incoming event contains an active IOC value, the
matcher raises a finding titled "IOC hit: <value>".

Throttling: to keep any single IOC from spamming findings, an IOC fires at
most once per source computer per IOC_CHECK_INTERVAL (default 15 minutes).
The window is tracked both in memory and durably in ioc_matches so restarts
don't reset it.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

IOC_CHECK_INTERVAL_SECONDS = 15 * 60  # boss requirement: no faster than 15 min
IOC_FINDING_TYPE = "ioc"


def _targets(event: dict) -> list[str]:
    """Collect searchable lower-cased text from an event for matching."""
    texts: list[str] = []
    for key in ("message", "raw_json", "provider_name", "channel", "computer_name",
                "event_json"):
        v = event.get(key)
        if isinstance(v, str) and v:
            texts.append(v)
    try:
        import json as _json
        for fk in ("fields", "parsed_json", "event_data"):
            f = event.get(fk)
            if isinstance(f, dict):
                texts.append(_json.dumps(f))
    except Exception:
        pass
    return texts


_HASH_TYPES = frozenset({"filehash", "sha256", "md5", "sha1"})


def _continues(ioc_type: str, ch: str, beyond: str, after: bool) -> bool:
    """True when ``ch``, next to a match, makes it part of a longer value.

    ``beyond`` is the character on the far side of ``ch`` (or ""), and
    ``after`` says whether ``ch`` follows the match.
    """
    if not ch:
        return False
    if ch.isalnum():
        return True
    if ioc_type == "ipv4":
        # 10.0.0.1 inside 1.10.0.0.1 or 10.0.0.1.5; a sentence's full stop
        # after the address is not a continuation.
        return ch == "." and (not after or beyond.isdigit())
    if ioc_type == "ipv6":
        return ch == ":"
    if ioc_type == "domain":
        # A label character continues the name; a dot does not, so a
        # subdomain of the indicator still matches.
        return ch in "-_"
    return False


def _bounded_in(haystack: str, value: str, ioc_type: str) -> bool:
    """Whether ``value`` occurs in ``haystack`` as a whole value of its type."""
    size = len(value)
    start = haystack.find(value)
    while start >= 0:
        end = start + size
        before = haystack[start - 1] if start else ""
        before2 = haystack[start - 2] if start > 1 else ""
        after = haystack[end] if end < len(haystack) else ""
        after2 = haystack[end + 1] if end + 1 < len(haystack) else ""
        if not _continues(ioc_type, before, before2, after=False) and \
                not _continues(ioc_type, after, after2, after=True):
            return True
        start = haystack.find(value, start + 1)
    return False


def match_event(event: dict, iocs: list[dict]) -> list[dict]:
    """Return the list of active IOCs (as dicts) found in `event`.

    A value matches if it appears, case-insensitively, in any of the event's
    searchable fields. Hashes, IP addresses and domains must also stand as a
    whole value: 10.0.0.1 does not match 10.0.0.15, a hash does not match a
    longer hex string, and evil.example does not match notevil.example (but
    does match cdn.evil.example).
    """
    haystack = " ".join(_targets(event)).lower()
    if not haystack:
        return []
    hits = []
    for ioc in iocs:
        value = str(ioc.get("value") or "").strip().lower()
        if not value or value not in haystack:
            continue
        ioc_type = str(ioc.get("type") or "domain").lower()
        if ioc_type in _HASH_TYPES or ioc_type in ("ipv4", "ipv6", "domain"):
            if _bounded_in(haystack, value, "hash" if ioc_type in _HASH_TYPES else ioc_type):
                hits.append(ioc)
        else:
            hits.append(ioc)
    return hits


# The one test of a live indicator, used by the matcher and the admin API.
ACTIVE_SQL = "active = 1 AND deleted_at IS NULL"


async def load_active_iocs(db) -> list[dict]:
    """The active indicators, loaded once per ingest request."""
    rows = await (await db.execute(
        f"SELECT id, value, type, severity, description FROM iocs WHERE {ACTIVE_SQL}"
    )).fetchall()
    return [dict(r) for r in rows]


async def record_hits(db, hits: list[dict], event_id: int | None, source: str,
                      observed_at: str | None) -> list[int]:
    """Record IOC hits on one stored event and raise findings.

    Runs inside the caller's transaction and never commits, so a finding is
    stored exactly when its event is.  Each (ioc, source_computer) pair is
    throttled to one finding per IOC_CHECK_INTERVAL; hits earlier in the same
    uncommitted batch count toward the throttle.  Returns the finding ids.
    """
    finding_ids: list[int] = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    for ioc in hits:
        prev = await (await db.execute(
            """SELECT COUNT(*) FROM ioc_matches
               WHERE ioc_id = ? AND source_computer = ?
                 AND datetime(created_at) >= datetime('now', '-' || ? || ' seconds')""",
            (ioc["id"], source, IOC_CHECK_INTERVAL_SECONDS)
        )).fetchone()
        if prev and prev[0] > 0:
            continue
        await db.execute(
            """INSERT INTO ioc_matches (ioc_id, event_id, source_computer, observed_at)
               VALUES (?, ?, ?, ?)""",
            (ioc["id"], event_id, source, observed_at or now_iso)
        )
        title = f"IOC hit: {ioc['value']}"
        desc = (
            f"Indicator of compromise '{ioc['value']}' ({ioc.get('type')})"
            f" observed on {source}."
            + (f" {ioc.get('description')}" if ioc.get("description") else "")
            + (" This is a heuristic check and NOT a substitute for a dedicated "
               "EDR (e.g. Huntress) or network IDS (e.g. Suricata).")
        )
        # An IOC finding never inherits the event's benign tag: a benign
        # baseline must not put a "benign" badge on a known-bad indicator.
        cursor = await db.execute(
            """INSERT INTO findings
                   (event_id, finding_type, severity, title, description)
               VALUES (?, ?, ?, ?, ?)""",
            (event_id, IOC_FINDING_TYPE, ioc.get("severity") or "high", title, desc)
        )
        finding_ids.append(cursor.lastrowid)
    return finding_ids


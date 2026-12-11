"""Event filters shared by the event list and the grouped view.

Both read the same query parameters and must select the same rows: a
group's count is only right if its members, listed with the same filters,
add up to it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from app.eventtime import format_utc, parse_event_time

# Windows event level numeric codes (as sent by the EventLog filter dropdown)
# -> the string values stored in the DB. "information" is the raw Windows
# level name; the collector also normalizes to "info" in places, so match both.
LEVEL_CODE_MAP = {
    "1": ["critical"],
    "2": ["error"],
    "3": ["warning"],
    "4": ["info", "information"],
    "5": ["verbose"],
}

BENIGN_MODES = ("yes", "no", "only")


def benign_mode(value: str | None) -> str:
    """The benign filter (yes/no/only), or a 400."""
    mode = (value or "yes").strip().lower()
    if mode not in BENIGN_MODES:
        raise HTTPException(status_code=400, detail="benign must be one of: yes, no, only")
    return mode


def time_moment(name: str, value: str | None) -> datetime | None:
    """A from/to bound as an aware UTC datetime, None when absent, or a 400.

    Bounds go through the same parser as ingest, so every sender's format
    compares right.
    """
    if not value:
        return None
    moment, _assumed_utc = parse_event_time(value)
    if moment is None:
        raise HTTPException(
            status_code=400,
            detail=f"{name} must be an ISO-8601 time, got {value!r}",
        )
    return moment


def time_bound(name: str, value: str | None) -> str | None:
    """A from/to bound in ts_utc format, None when absent, or a 400."""
    moment = time_moment(name, value)
    return format_utc(moment) if moment is not None else None


def filter_clauses(
    *,
    source_computer: str | None = None,
    channel: str | None = None,
    channel_in: list[str] | None = None,
    source_type: str | None = None,
    os_filter: str | None = None,
    event_id: int | None = None,
    level: str | None = None,
    benign: str = "yes",
    benign_rule_id: int | None = None,
    group_key: str | None = None,
    min_id: int | None = None,
    max_id: int | None = None,
) -> tuple[list[str], list]:
    """WHERE clauses (unqualified column names) and their parameters.

    ``benign`` must already be validated (benign_mode).  ``channel_in``
    holds exact stored names, a channel family's members
    (channel_families.members); an empty list selects nothing.  ``channel``
    and ``channel_in`` together both apply.  ``benign_rule_id`` 0 means
    untagged.  The time window is the caller's: the list compares event time
    with eventtime.ts_expr(), the grouped view with ts_utc.
    """
    clauses: list[str] = []
    params: list = []
    if source_computer:
        # Exact host, case-insensitive (senders disagree on case).  A
        # substring match returned other hosts' events too.
        clauses.append("source_computer = ? COLLATE NOCASE")
        params.append(source_computer)
    if channel:
        clauses.append("LOWER(channel) = LOWER(?)")
        params.append(channel)
    if channel_in is not None:
        # "+channel": the list must keep walking created_at newest first and
        # stop at a page, not sort a whole family off the channel index.
        clauses.append("+channel IN (SELECT value FROM json_each(?))")
        params.append(json.dumps(channel_in))
    if source_type:
        clauses.append("LOWER(source_type) = LOWER(?)")
        params.append(source_type)
    if os_filter:
        clauses.append("LOWER(os) = LOWER(?)")
        params.append(os_filter)
    if event_id:
        clauses.append("event_id = ?")
        params.append(event_id)
    if level:
        # Accept both the numeric Windows codes the frontend sends (1-5)
        # and the raw string values (info, warning, ...). Codes expand to
        # the stored string(s); a plain string matches as-is.
        lv = str(level).strip().lower()
        if lv in LEVEL_CODE_MAP:
            level_terms = LEVEL_CODE_MAP[lv]
        else:
            level_terms = [lv]
        if len(level_terms) == 1:
            clauses.append("LOWER(level) = LOWER(?)")
            params.append(level_terms[0])
        else:
            clauses.append("LOWER(level) IN (" + ",".join("?" * len(level_terms)) + ")")
            params.extend(level_terms)
    if benign == "no":
        clauses.append("benign_rule_id IS NULL")
    elif benign == "only":
        clauses.append("benign_rule_id IS NOT NULL")
    if benign_rule_id is not None:
        if benign_rule_id == 0:
            clauses.append("benign_rule_id IS NULL")
        else:
            clauses.append("benign_rule_id = ?")
            params.append(benign_rule_id)
    if group_key is not None:
        clauses.append("group_key = ?")
        params.append(group_key)
    if min_id is not None:
        clauses.append("id >= ?")
        params.append(min_id)
    if max_id is not None:
        clauses.append("id <= ?")
        params.append(max_id)
    return clauses, params


@dataclass
class Window:
    """An event-time window that a query must stay inside; ``end`` None is open."""

    start: datetime
    end: datetime | None
    clamped: bool
    default: timedelta
    maximum: timedelta

    @property
    def start_text(self) -> str:
        return format_utc(self.start)

    @property
    def end_text(self) -> str | None:
        return format_utc(self.end) if self.end is not None else None

    def as_dict(self) -> dict:
        return {
            "from": self.start_text,
            "to": self.end_text,
            "clamped": self.clamped,
            "default_hours": int(self.default / timedelta(hours=1)),
            "max_hours": int(self.maximum / timedelta(hours=1)),
        }


def effective_window(start: str | None, end: str | None, *,
                     default: timedelta, maximum: timedelta,
                     now: datetime | None = None) -> Window:
    """The requested window, cut to ``maximum`` (the grouped view, contains search).

    Without ``from`` it starts ``default`` before ``to`` (or now).  Without
    ``to`` it stays open, so an event a few minutes ahead of the collector's
    clock is not left out.  A longer window keeps its end and moves its
    start; ``clamped`` says so.  Bounds that are not times are a 400.
    """
    begin = time_moment("from", start)
    finish = time_moment("to", end)
    reference = finish or now or datetime.now(timezone.utc)
    if begin is None:
        begin = reference - default
    clamped = False
    if reference - begin > maximum:
        begin = reference - maximum
        clamped = True
    return Window(begin, finish, clamped, default, maximum)

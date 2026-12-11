"""Channel families: channel names that differ only in numbers or generated
ids, counted and filtered as one.

Linux hosts name a channel after the systemd unit that logged it, so names
multiply: session-2320.scope and session-2491.scope (one per login),
user@1000.service (one per user), container-<id>.scope (one per container). A
name's *shape* replaces those variable parts with ``*``:

- a UUID, or a run of 8 or more hex characters with a digit in it;
- a run of digits: ``session-2320.scope`` -> ``session-*.scope``.

Names that share a shape form a *family* once there are two or more of them;
a name alone stays itself. The ``*`` in a shape is a placeholder, not a
wildcard: session-c1.scope has the shape session-c*.scope, another family.
Names an operator chose, such as vpn@client.service and vpn@server.service,
keep apart.

The computer page's chart and the event log's channel choices count families
(fold), and the event list filters on one with ``channel_family=<shape>``
(members). One function decides both, so a bar and the list it links to
agree. There is no list of known names: any naming scheme with numbered or
generated parts folds the same way.

Shapes work on the name lowered in ASCII only, as SQLite's LOWER() lowers it,
because the event list matches a channel without regard to case. Names come
from senders, so the work they can cause stays bounded: shaping is linear and
cached, a name longer than SHAPE_MAX_LENGTH stands alone (filter it with
``channel``), and members() reads names from an index of at most
NAME_INDEX_MAX names, kept current instead of rebuilt per request.
"""
from __future__ import annotations

import re
import string
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import lru_cache

from fastapi import HTTPException

from app import database

_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

SHAPE_MAX_LENGTH = 256
# Distinct channel names members() keeps; past it a family filter is refused.
NAME_INDEX_MAX = 200_000
# The index is rebuilt from the stored names this often, so names whose rows
# were purged leave it, and a full index tries again.
NAME_INDEX_REBUILD_SECONDS = 3600.0
# Members listed with a family in the event log's channel choices.
FAMILY_MEMBERS_LISTED = 50

_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{8,}")
_DIGITS = re.compile(r"[0-9]+")


def _hex_id(match: re.Match) -> str:
    """A long hex run is an id when it holds a digit (not a word like deadbeef)."""
    run = match.group()
    return "*" if any("0" <= char <= "9" for char in run) else run


def ascii_lower(value: str) -> str:
    """Lower-case A-Z only, as SQLite's LOWER() does without ICU."""
    return value.translate(_ASCII_LOWER)


def shape(name: str) -> str:
    """The name with its numbers and generated ids replaced by ``*`` (case kept).

    Every rule writes ``*``, which no rule matches, so a shape is its own
    shape. A name longer than SHAPE_MAX_LENGTH is its own shape, and is
    never cached.
    """
    if len(name) > SHAPE_MAX_LENGTH:
        return name
    return _shape(name)


@lru_cache(maxsize=8192)
def _shape(name: str) -> str:
    name = _UUID.sub("*", name)
    name = _HEX_RUN.sub(_hex_id, name)
    return _DIGITS.sub("*", name)


def family_key(name: str) -> str:
    """The key of the family a name belongs to: its lowered shape."""
    return shape(ascii_lower(name))


@dataclass(frozen=True)
class Folded:
    """Stored channels that the event list selects with one filter."""
    label: str
    count: int
    # Names it covers, ignoring case, each by its most frequent spelling with
    # its events, biggest first.
    members: tuple[tuple[str, int], ...]
    channel: str | None = None
    channel_family: str | None = None

    @property
    def name_count(self) -> int:
        return len(self.members)

    def bar(self) -> dict:
        """``{label, count, name_count}`` and its filter: ``channel`` or ``channel_family``."""
        out = {"label": self.label, "count": self.count, "name_count": self.name_count}
        if self.channel_family:
            out["channel_family"] = self.channel_family
        else:
            out["channel"] = self.channel
        return out


def fold(counts: Iterable[tuple[str | None, int]],
         skip: Callable[[str], bool] | None = None) -> list[Folded]:
    """Stored channel counts as the event list filters them, biggest first.

    Spellings of one name that differ only in case are one entry, shown by
    the most frequent spelling. Names that share a shape, two or more of
    them, are one entry with ``channel_family``, labelled by the shape. A
    lone name is an entry with ``channel``. ``skip`` (given a lowered name)
    leaves an entry out only when it holds every member, so a family's count
    always matches what its filter selects. Empty names and zero counts are
    left out.
    """
    spellings_of: dict[str, dict[str, int]] = {}  # lowered name -> {spelling: events}
    for name, count in counts:
        count = int(count or 0)
        if not name or count <= 0:
            continue
        spellings = spellings_of.setdefault(ascii_lower(name), {})
        spellings[name] = spellings.get(name, 0) + count
    names_of: dict[str, list[str]] = {}  # family key -> lowered names
    for lowered in spellings_of:
        names_of.setdefault(shape(lowered), []).append(lowered)
    out: list[Folded] = []
    for key, lowered_names in names_of.items():
        if skip is not None and all(skip(lowered) for lowered in lowered_names):
            continue
        members = []
        for lowered in lowered_names:
            spellings = spellings_of[lowered]
            shown = min(spellings.items(), key=lambda item: (-item[1], item[0]))[0]
            members.append((shown, sum(spellings.values())))
        members.sort(key=lambda member: (-member[1], member[0]))
        total = sum(count for _, count in members)
        if len(members) >= 2:
            out.append(Folded(shape(members[0][0]), total, tuple(members), channel_family=key))
        else:
            out.append(Folded(members[0][0], total, tuple(members), channel=members[0][0]))
    out.sort(key=lambda entry: (-entry.count, entry.label))
    return out


# Every distinct stored channel name, one index seek each (a loose scan of
# idx_events_channel) instead of reading the whole index.
_DISTINCT_NAMES = """
    WITH RECURSIVE names(name) AS (
        SELECT MIN(channel) FROM events
        UNION ALL
        SELECT (SELECT MIN(channel) FROM events WHERE channel > names.name)
        FROM names WHERE names.name IS NOT NULL
    )
    SELECT name FROM names WHERE name IS NOT NULL AND name != ''
"""


class _NameIndex:
    """The stored channel names by family key, as of event id ``high``.

    Built with a loose scan, then kept current from the rows stored since:
    ids only grow (AUTOINCREMENT), so those are the rows above ``high``. A
    name whose rows were purged selects nothing until the next rebuild drops
    it (NAME_INDEX_REBUILD_SECONDS).
    """

    def __init__(self, path):
        self.path = path
        self.built = time.monotonic()
        self.high = 0
        self.by_key: dict[str, set[str]] = {}
        self.size = 0
        self.overflow = False

    def add(self, name: str | None) -> None:
        if not name or len(name) > SHAPE_MAX_LENGTH or self.overflow:
            return
        names = self.by_key.setdefault(family_key(name), set())
        if name in names:
            return
        if self.size >= NAME_INDEX_MAX:
            self.overflow = True
            return
        names.add(name)
        self.size += 1


_index: _NameIndex | None = None


async def _current_index(db) -> _NameIndex:
    """The name index, brought up to the newest stored event.

    No lock: a rebuild fills a new index and swaps it in whole, and an update
    only adds names, so a concurrent request sees an index that is complete
    up to its own ``high``.
    """
    global _index
    top = (await (await db.execute("SELECT COALESCE(MAX(id), 0) FROM events")).fetchone())[0]
    index = _index
    if (index is None or index.path != database.DB_PATH or top < index.high
            or time.monotonic() - index.built > NAME_INDEX_REBUILD_SECONDS):
        fresh = _NameIndex(database.DB_PATH)
        for (name,) in await (await db.execute(_DISTINCT_NAMES)).fetchall():
            fresh.add(name)
        fresh.high = top
        _index = fresh
        return fresh
    if top > index.high and not index.overflow:
        rows = await (await db.execute(
            "SELECT DISTINCT channel FROM events WHERE id > ? AND id <= ?", (index.high, top),
        )).fetchall()
        for (name,) in rows:
            index.add(name)
        index.high = max(index.high, top)
    return index


async def members(db, key: str) -> list[str]:
    """Every stored channel name, in every spelling, whose family is ``key``.

    ``key`` may be a shape or any member's name, in any case. The list's
    filter matches the names exactly: ``channel IN (...)``. A key longer
    than SHAPE_MAX_LENGTH names no family. More than NAME_INDEX_MAX stored
    names is a 400: the filter would not be exact.
    """
    key = key.strip()
    if not key or len(key) > SHAPE_MAX_LENGTH:
        return []
    index = await _current_index(db)
    if index.overflow:
        raise HTTPException(
            status_code=400,
            detail=(f"more than {NAME_INDEX_MAX:,} channel names are stored, too many to resolve "
                    "channel_family; filter by channel instead"),
        )
    return sorted(index.by_key.get(family_key(key), ()))

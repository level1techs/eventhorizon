"""Full-text search over event messages.

The search box's text becomes an SQLite full-text (FTS5) query here, and
nothing the user types reaches MATCH as query syntax: every term is a quoted
string.

- A double-quoted run is one term (an unterminated quote runs to the end of
  the input); otherwise terms are separated by whitespace.
- A trailing ``*`` makes a prefix term.  It needs at least three letters or
  digits in the term; a shorter one is searched as a whole word, and the
  notes say so.
- A term without a letter or digit matches nothing in the index (the
  tokenizer keeps only letters and digits), so it is dropped and reported.
- At most ``MAX_TERMS`` terms from the first ``MAX_CHARS`` characters, joined
  with AND.  No term left means no search, never the unfiltered list.

The tokenizer splits on everything that is not a letter or digit, so a quoted
term is an adjacency phrase: ``C:\\Windows\\System32`` matches as the phrase
``c windows system32`` and ``192.168.1.10`` does not match ``192.168.1.100``.

The index (``events_fts``) is derived data the application maintains, never
the database: a contentless FTS5 table over the message, with no trigger on
``events``, so ingest and purge never depend on it.  It is created only when
a startup probe proves this SQLite can build it; otherwise search keeps
substring matching.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from app.database import get_db, storage_unavailable

logger = logging.getLogger(__name__)

INDEX_TABLE = "events_fts"
# detail=full keeps token positions, which phrases need; unicode61 splits on
# every character that is not a letter or digit.
_INDEX_OPTIONS = (
    "content='', contentless_delete=1, "
    "tokenize='unicode61 remove_diacritics 2', detail=full"
)
PROBE_SQL = f"CREATE VIRTUAL TABLE temp.eh_search_probe USING fts5(message, {_INDEX_OPTIONS})"
CREATE_SQL = f"CREATE VIRTUAL TABLE IF NOT EXISTS {INDEX_TABLE} USING fts5(message, {_INDEX_OPTIONS})"

# What this process found at startup, and what the indexer last reported.
state: dict = {
    "available": False,
    "sqlite_version": sqlite3.sqlite_version,
    "reason": "not checked yet",
    "indexer_error": "",
    "indexer_error_at": "",
}


async def prepare(db) -> bool:
    """Probe for FTS5 by doing, then create the index if it is missing.

    The probe creates and drops a temporary contentless table with the
    index's options (compile options alone do not prove the module works).
    On failure nothing is created: search keeps substring matching, and an
    index another build left in the database stays as it is.  Never raises.
    """
    try:
        await db.execute(PROBE_SQL)
        await db.execute("DROP TABLE temp.eh_search_probe")
    except sqlite3.Error as exc:
        state.update(available=False, reason=f"this SQLite cannot build the index: {exc}")
        logger.warning(
            "SQLite %s: full-text search unavailable (%s); search uses substring matching "
            "and no search index is created", sqlite3.sqlite_version, exc,
        )
        return False
    try:
        await db.execute(CREATE_SQL)
        await db.commit()
    except sqlite3.Error as exc:
        state.update(available=False, reason=f"the search index could not be created: {exc}")
        logger.error(
            "SQLite %s: could not create the search index (%s); search uses substring "
            "matching", sqlite3.sqlite_version, exc,
        )
        return False
    state.update(available=True, reason="")
    logger.info("SQLite %s: full-text search available", sqlite3.sqlite_version)
    return True


# --- The indexer ------------------------------------------------------------------
# One background task indexes the rows above a mark kept in app_settings, in
# id order.  Ids are assigned under the write lock, so committed ids only
# grow and the mark never skips a row.  The same path covers rows from
# before the upgrade, the steady state, and rows an older build wrote after
# a rollback.  INSERT OR REPLACE makes a repeated chunk harmless.
MARK_KEY = "search.index_mark"
INDEX_CHUNK = 2000
INDEX_PAUSE_SECONDS = 0.05
INDEXER_INTERVAL_SECONDS = 5.0
INDEXER_RETRY_SECONDS = 60.0
# Within this many rows of the newest event the index counts as current: the
# indexer runs every few seconds, so a live index always trails a little.
INDEX_LAG_TOLERANCE = 1000
# A failure that repeats unchanged is logged again at most this often.
FAILURE_LOG_SECONDS = 3600.0

_insert_sql = f"INSERT OR REPLACE INTO {INDEX_TABLE} (rowid, message) VALUES (?, ?)"
_forget_sql = f"DELETE FROM {INDEX_TABLE} WHERE rowid = ?"
_MARK_UPSERT = (
    "INSERT INTO app_settings (key, value) VALUES (?, ?) "
    "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
)
_last_failure_log = {"at": float("-inf")}


async def _read_mark(db) -> int:
    row = await (await db.execute(
        "SELECT value FROM app_settings WHERE key = ?", (MARK_KEY,)
    )).fetchone()
    try:
        return int(row[0]) if row else 0
    except (TypeError, ValueError):
        return 0


async def index_pending(chunk: int = INDEX_CHUNK, pause: float = INDEX_PAUSE_SECONDS) -> int:
    """Index every row above the mark; returns the rows the mark passed.

    One short write transaction per chunk holds the index rows and the new
    mark together; a busy database retries the chunk.  Rows without a
    message move the mark and add nothing.  Raises on any other failure.
    """
    if not state["available"]:
        return 0
    passed = 0
    db = await get_db()
    try:
        mark = await _read_mark(db)
        while True:
            rows = await (await db.execute(
                "SELECT id, message FROM events WHERE id > ? ORDER BY id LIMIT ?",
                (mark, chunk),
            )).fetchall()
            if not rows:
                break
            values = [(row["id"], row["message"]) for row in rows if row["message"]]
            last = rows[-1]["id"]
            try:
                await db.execute("BEGIN IMMEDIATE")
                if values:
                    await db.executemany(_insert_sql, values)
                await db.execute(_MARK_UPSERT, (MARK_KEY, str(last)))
                await db.commit()
            except Exception as exc:
                await db.rollback()
                if storage_unavailable(exc) is None:
                    raise
                # Busy: give the writers room and retry the same chunk.
                await asyncio.sleep(1.0)
                continue
            mark = last
            passed += len(rows)
            if pause:
                await asyncio.sleep(pause)
    finally:
        await db.close()
    return passed


def _indexer_failed(exc: BaseException) -> None:
    message = str(exc) or type(exc).__name__
    repeat = message == state["indexer_error"]
    state.update(
        indexer_error=message,
        indexer_error_at=datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    )
    now = time.monotonic()
    if not repeat or now - _last_failure_log["at"] >= FAILURE_LOG_SECONDS:
        _last_failure_log["at"] = now
        logger.warning(
            "Search index: the indexer failed (%s); new events are not searchable until it "
            "works again. Ingest and purge are not affected.", message,
        )


async def run_indexer_once() -> bool:
    """One indexer pass.  A failure is logged and kept for health, never raised."""
    try:
        await index_pending()
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - search degrades, nothing else does
        _indexer_failed(exc)
        return False
    if state["indexer_error"]:
        logger.info("Search index: the indexer works again")
    state.update(indexer_error="", indexer_error_at="")
    return True


async def run_indexer(interval: float = INDEXER_INTERVAL_SECONDS,
                      retry: float = INDEXER_RETRY_SECONDS) -> None:
    """The background indexer, for the life of the process."""
    while True:
        ok = await run_indexer_once()
        await asyncio.sleep(interval if ok else retry)


async def forget(db, ids) -> None:
    """Remove the index rows of events purge deleted; best effort, after its commit.

    Only ids no longer in events lose their index row: a row the purge held
    back keeps it.  A failure is logged and swallowed.  The index rows that
    stay are harmless: results are joined back to events, and ids are never
    reused.
    """
    if not state["available"] or not ids:
        return
    try:
        marks = ",".join("?" * len(ids))
        rows = await (await db.execute(
            f"SELECT id FROM events WHERE id IN ({marks})", list(ids)
        )).fetchall()
        remaining = {row[0] for row in rows}
        gone = [(event_id,) for event_id in ids if event_id not in remaining]
        if gone:
            await db.executemany(_forget_sql, gone)
            await db.commit()
    except Exception as exc:  # noqa: BLE001 - never fails the purge
        try:
            await db.rollback()
        except Exception:  # noqa: BLE001 - the connection may be unusable
            pass
        logger.warning(
            "Search index: could not remove %d purged events (%s); their index rows "
            "stay, which is harmless", len(ids), exc,
        )


def _progress(mark: int, max_id: int) -> dict:
    complete = max_id - mark <= INDEX_LAG_TOLERANCE
    if mark >= max_id:
        pct = 100.0
    else:
        # Rounded down: 100% only when the mark is at the top.
        pct = math.floor(1000.0 * mark / max_id) / 10.0
    return {"mark": mark, "max_id": max_id, "indexed_pct": pct, "complete": complete}


async def progress(db=None) -> dict:
    """How far the index is: mark, newest id, indexed_pct, complete."""
    own = db is None
    if own:
        db = await get_db()
    try:
        mark = await _read_mark(db)
        row = await (await db.execute("SELECT COALESCE(MAX(id), 0) FROM events")).fetchone()
    finally:
        if own:
            await db.close()
    return _progress(mark, row[0])


async def health() -> tuple[dict, dict]:
    """(entry for health's checks, details for authenticated health)."""
    details = {
        "mode": "index" if state["available"] else "substring",
        "sqlite_version": state["sqlite_version"],
        "indexed_pct": None,
        "indexer_error": state["indexer_error"] or None,
        "indexer_error_at": state["indexer_error_at"] or None,
    }
    if not state["available"]:
        return {
            "name": "search_index", "status": "warn",
            "detail": f"full-text search unavailable ({state['reason']}); search matches "
                      f"substrings (SQLite {state['sqlite_version']})",
        }, details
    try:
        current = await progress()
    except Exception as exc:  # noqa: BLE001 - health reports, never fails
        return {"name": "search_index", "status": "warn",
                "detail": f"progress unknown: {exc}"}, details
    details["indexed_pct"] = current["indexed_pct"]
    pct = f"{current['indexed_pct']:g}% indexed"
    if state["indexer_error"]:
        return {
            "name": "search_index", "status": "warn",
            "detail": f"the indexer failed at {state['indexer_error_at']}: "
                      f"{state['indexer_error']}; search results may be incomplete ({pct})",
        }, details
    if not current["complete"]:
        return {"name": "search_index", "status": "ok",
                "detail": f"catching up: {pct}; search results may be incomplete"}, details
    return {"name": "search_index", "status": "ok",
            "detail": f"up to date (SQLite {state['sqlite_version']})"}, details


# --- The query builder --------------------------------------------------------------
MAX_TERMS = 16
MAX_CHARS = 512
MIN_PREFIX = 3

# A quoted run (optionally followed by a star), or a run of non-space text.
_TERM = re.compile(r'"([^"]*)"?(\*?)|(\S+)')
# A letter or digit: the only characters the unicode61 tokenizer keeps.
_HAS_TOKEN = re.compile(r"[^\W_]")
_TOKENS = re.compile(r"[^\W_]+")


def build_match(text: str | None) -> tuple[str | None, list[str]]:
    """The MATCH expression for the user's text (None: no search) and notes.

    The notes tell the user what was ignored or changed, in order.
    """
    terms: list[str] = []
    notes: list[str] = []
    for match in _TERM.finditer((text or "")[:MAX_CHARS]):
        phrase, star, word = match.group(1), match.group(2), match.group(3)
        prefix = False
        if word is not None:
            if word.endswith("*") and len(word) > 1:
                word, prefix = word[:-1], True
            phrase = word
        else:
            prefix = bool(star)
        phrase = phrase.replace('"', " ").replace(chr(0), " ").strip()
        if not _HAS_TOKEN.search(phrase):
            if phrase:
                notes.append("ignored %r: no letter or digit" % phrase)
            continue
        if prefix and sum(len(token) for token in _TOKENS.findall(phrase)) < MIN_PREFIX:
            prefix = False
            notes.append(
                "prefix on %r needs %d characters; searched as a whole word" % (phrase, MIN_PREFIX)
            )
        terms.append('"%s"%s' % (phrase, " *" if prefix else ""))
        if len(terms) >= MAX_TERMS:
            notes.append("only the first %d terms are used" % MAX_TERMS)
            break
    return (" AND ".join(terms) or None), notes


# --- Running a search ---------------------------------------------------------------
# A word search reads the index in id order, newest first, and stops as soon
# as the page is full; its total stops at COUNT_CAP.  A statement time limit
# bounds what is left (a common word with a filter that matches few of its
# hits), answered as "too broad".
SEARCH_MODES = ("words", "contains")
COUNT_CAP = 10000
TIME_LIMIT_SECONDS = 3.0
# How many SQLite virtual-machine steps pass between two clock checks.
PROGRESS_STEPS = 1000
# Substring search (search_mode=contains) scans payloads: at most this window.
CONTAINS_WINDOW = timedelta(hours=24)

NOTHING_TO_SEARCH = (
    "Nothing to search for. Search matches whole words and numbers; add * after "
    "3 or more letters or digits for a prefix; put a phrase in quotes."
)
SORT_REFUSED = (
    "While a search is set, results come newest first (sort_by=created_at); "
    "sorting by {sort_by} is not available."
)


@dataclass
class SearchPlan:
    """How one search runs.

    mode: ``words`` (the index), ``contains`` (substring match over message
    and payload, at most CONTAINS_WINDOW) or ``substring`` (this SQLite has
    no FTS5: the substring match as before, without a window).
    """

    text: str
    mode: str
    expression: str | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def nothing_to_search(self) -> bool:
        return self.mode == "words" and self.expression is None

    def like_clause(self) -> tuple[str, list]:
        """The substring match over the message and the stored payload."""
        pattern = f"%{self.text}%"
        return "(LOWER(message) LIKE LOWER(?) OR LOWER(raw_json) LIKE LOWER(?))", [pattern, pattern]

    def info(self, window: dict | None = None) -> dict:
        """The response's ``search`` object; callers fill in counts and progress."""
        return {
            "mode": self.mode,
            "query": self.text,
            "expression": self.expression,
            "notes": list(self.notes),
            "hint": NOTHING_TO_SEARCH if self.nothing_to_search else None,
            "total_capped": False,
            "capped_min_id": None,
            "indexed_pct": None,
            "index_complete": None,
            "window": window,
        }


def plan(text: str, mode: str | None = None) -> SearchPlan:
    """The plan for the search box's text and ``search_mode``; a 400 for a bad mode."""
    chosen = (mode or "words").strip().lower()
    if chosen not in SEARCH_MODES:
        raise HTTPException(status_code=400, detail="search_mode must be one of: words, contains")
    if chosen == "contains":
        return SearchPlan(text, "contains")
    if not state["available"]:
        return SearchPlan(text, "substring")
    expression, notes = build_match(text)
    return SearchPlan(text, "words", expression, notes)


@contextlib.asynccontextmanager
async def time_limit(db):
    """Abort the statements run inside after TIME_LIMIT_SECONDS.

    An interrupted statement is a 400 that asks for a narrower search.  Any
    other SQLite error from a MATCH is a 400 as well, so a builder bug is
    never a 500; a busy or failing database still propagates.
    """
    limit = TIME_LIMIT_SECONDS
    deadline = time.monotonic() + limit
    await db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, PROGRESS_STEPS)
    try:
        yield
    except sqlite3.OperationalError as exc:
        if storage_unavailable(exc) is not None:
            raise
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
            raise HTTPException(
                status_code=400,
                detail=f"Search too broad: no answer within {limit:g} seconds. Narrow the "
                       "search: more words, a filter or a shorter time range.",
            ) from None
        raise HTTPException(status_code=400, detail=f"The search could not be run: {exc}") from None
    finally:
        await db.set_progress_handler(None, 0)


# The index drives the join (CROSS JOIN fixes the order): it yields hits in
# id order, and a LIMIT stops the scan as soon as it is reached.
_MATCH_FROM = f"{INDEX_TABLE} f CROSS JOIN events e ON e.id = f.rowid"
_MATCH_WHERE = f"f.{INDEX_TABLE} MATCH ?"


def page_sql(where_sql: str, ascending: bool = False) -> str:
    """Ids of one page of hits; parameters: expression, filters, LIMIT, OFFSET."""
    order = "ASC" if ascending else "DESC"
    return (f"SELECT f.rowid FROM {_MATCH_FROM} WHERE {_MATCH_WHERE} AND {where_sql} "
            f"ORDER BY f.rowid {order} LIMIT ? OFFSET ?")


def count_sql(where_sql: str) -> str:
    """Hits counted newest first up to a cap; parameters: expression, filters, cap.

    Without the ORDER BY the count walks the hits oldest first and takes
    far longer under a time window.
    """
    return (f"SELECT COUNT(*) FROM (SELECT 1 FROM {_MATCH_FROM} WHERE {_MATCH_WHERE} "
            f"AND {where_sql} ORDER BY f.rowid DESC LIMIT ?)")


def id_scope(ids: list[int]) -> tuple[str, list]:
    """WHERE clause for exactly these event ids."""
    return "id IN (SELECT value FROM json_each(?))", [json.dumps(ids)]


async def _with_progress(db, info: dict) -> dict:
    current = await progress(db)
    info.update(indexed_pct=current["indexed_pct"], index_complete=current["complete"])
    return info


async def list_page(db, search_plan: SearchPlan, where_sql: str, params: list, *,
                    ascending: bool, limit: int, offset: int) -> tuple[int, list[int], dict]:
    """(total, ids on the page, search info) for a word search of the event list.

    ``where_sql`` holds the list's filters with unqualified column names (the
    message is not among them).  The total stops at COUNT_CAP, counted newest
    first; ``total_capped`` says so.
    """
    info = search_plan.info()
    if search_plan.nothing_to_search:
        return 0, [], info
    async with time_limit(db):
        rows = await (await db.execute(
            page_sql(where_sql, ascending), [search_plan.expression, *params, limit, offset],
        )).fetchall()
        counted = (await (await db.execute(
            count_sql(where_sql), [search_plan.expression, *params, COUNT_CAP + 1],
        )).fetchone())[0]
    info["total_capped"] = counted > COUNT_CAP
    await _with_progress(db, info)
    return min(counted, COUNT_CAP), [row[0] for row in rows], info


async def capped_hits(db, search_plan: SearchPlan, where_sql: str, params: list, *,
                      like_source: str = "events") -> tuple[list[int], dict]:
    """The newest hits (at most COUNT_CAP ids, newest first) and the search info.

    For the grouped view, which groups only these.  Runs under the time
    limit; ``like_source`` is the FROM of a substring search (the caller
    pins the window's index).  ``capped_min_id`` is the oldest id kept when
    the cap cut the hits, so a group's member list can stay inside them.
    """
    info = search_plan.info()
    if search_plan.nothing_to_search:
        return [], info
    async with time_limit(db):
        if search_plan.mode == "words":
            sql = page_sql(where_sql)
            args = [search_plan.expression, *params, COUNT_CAP + 1, 0]
        else:
            clause, clause_params = search_plan.like_clause()
            sql = (f"SELECT id FROM {like_source} WHERE {where_sql} AND {clause} "
                   "ORDER BY id DESC LIMIT ?")
            args = [*params, *clause_params, COUNT_CAP + 1]
        ids = [row[0] for row in await (await db.execute(sql, args)).fetchall()]
    if len(ids) > COUNT_CAP:
        ids = ids[:COUNT_CAP]
        info.update(total_capped=True, capped_min_id=ids[-1])
    if search_plan.mode == "words":
        await _with_progress(db, info)
    return ids, info

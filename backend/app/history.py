"""Append-only triage history with a hash chain.

Two tables record what happens to findings and benign rules, and neither is
ever updated or pruned:

* ``finding_history``: status and note changes, tombstones of deleted
  findings, released evidence, benign tags and replaced analyses.
* ``benign_rule_versions``: a full snapshot of a rule at every change.

Each table is a hash chain (format and verifier: app.history_verify).  Rows
are appended only through a transaction object::

    async with history.transaction(db) as tx:
        row = ...                      # read the old state under the lock
        await tx.append("finding_history", [...])
        await db.execute("UPDATE ...") # then make the change

``transaction`` issues BEGIN IMMEDIATE, so the old state, the chain head and
the change are read and written under one write lock: two requests cannot
record the same old state, and two appends cannot fork the chain.  The
helper assigns the ids (head + 1, gapless) and ``at`` (one value per
transaction), checks every value's type, hashes the rows, inserts them with
a plain INSERT, reads them back and verifies them before the commit.  A
failed history write fails the change: nothing here swallows an error.
After a commit that appended, the new heads are read from the database and
logged as ``history-head`` lines.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import time
import weakref
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Request

from app.eventtime import format_utc
from app.history_verify import (
    CHAIN_ID_KEY,
    TABLES,
    TRIGGER_SUFFIXES,
    V1_COLUMNS,
    column_names,
    genesis,
    open_database,
    row_hash,
    safe_text,
    select_sql,
    valid_chain_id,
    valid_hash,
    verify_connection,
    walk,
)

logger = logging.getLogger(__name__)

# The guidance for one transaction: purge appends tombstones in chunks of
# this many findings, each chunk its own transaction.
CHUNK_ROWS = 5000

# --- Schema --------------------------------------------------------------------
# Typed columns only, with no DEFAULT: the helper writes every value,
# including id and at, so what is stored is exactly what was hashed.
#
# No FOREIGN KEY to findings or benign_rules, on purpose: a history row
# outlives the row it describes (a tombstone is written just before its
# finding is deleted), and every connection runs with foreign_keys=ON, so a
# reference would make deleting a finding, a rule or a computer fail, under
# this build and under the previous one after a rollback.  The previous
# build never reads or writes these tables.
#
# Three triggers per table make them append-only for every statement the
# application can issue: UPDATE, DELETE, and an INSERT on an existing id,
# which is what REPLACE INTO, INSERT OR REPLACE and INSERT OR IGNORE do.
_TABLE_SQL = {
    "finding_history": """
CREATE TABLE IF NOT EXISTS finding_history (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_address TEXT,
    action TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    note TEXT,
    detail_json TEXT,
    hash_v INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finding_history_finding ON finding_history(finding_id, id);
""",
    "benign_rule_versions": """
CREATE TABLE IF NOT EXISTS benign_rule_versions (
    id INTEGER PRIMARY KEY,
    rule_id INTEGER NOT NULL,
    version INTEGER NOT NULL,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_address TEXT,
    change TEXT NOT NULL,
    name TEXT,
    note TEXT,
    match_json TEXT,
    scope TEXT,
    computer TEXT,
    mode TEXT,
    shadow_until TEXT,
    expires_at TEXT,
    enabled INTEGER,
    hash_v INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_benign_rule_versions_rule ON benign_rule_versions(rule_id, id);
""",
}


def _guard_sql(table: str) -> str:
    when = {"no_replace": f"\n    WHEN EXISTS (SELECT 1 FROM {table} WHERE id = NEW.id)"}
    event = {"no_update": "UPDATE", "no_delete": "DELETE", "no_replace": "INSERT"}
    return "\n".join(
        f"CREATE TRIGGER IF NOT EXISTS {table}_{suffix} BEFORE {event[suffix]} ON {table}"
        f"{when.get(suffix, '')}\n    BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;"
        for suffix in TRIGGER_SUFFIXES
    )


SCHEMA_SQL = "\n".join(_TABLE_SQL[table] + _guard_sql(table) for table in TABLES)

_INSERT_SQL = {
    table: (f"INSERT INTO {table} (id, {', '.join(column_names(table))}, hash_v, prev_hash, row_hash) "
            f"VALUES ({', '.join('?' * (len(column_names(table)) + 4))})")
    for table in TABLES
}


async def create_schema(db) -> None:
    """Create both tables, their indexes and guards (idempotent)."""
    await db.executescript(SCHEMA_SQL)


# --- Actor ---------------------------------------------------------------------------
# There is one shared admin credential, so "who" is the sign-in method the
# auth middleware verified (bearer, basic, or none when admin auth is off)
# and the client address, never a person.  Nothing read from the
# Authorization header, the token, the password or a request body is ever
# stored.  Changes made without a request have a system actor; "unknown"
# marks a change detected afterwards (made by an older build or directly in
# the database).
SCHEMES = ("bearer", "basic", "none")
# An address is stored only when it looks like one (IPv4, IPv6 with an
# optional zone, or a host name); anything else is "unknown".
_ADDRESS = re.compile(r"[0-9A-Za-z.:%_\[\]-]{1,64}")


@dataclass(frozen=True)
class Actor:
    actor: str
    address: str | None = None


RETENTION = Actor("system:retention")
MIGRATION = Actor("system:migration")
UNKNOWN = Actor("unknown")


def request_actor(request: Request) -> Actor:
    """FastAPI dependency for every route that writes history."""
    scheme = getattr(request.state, "auth_scheme", None)
    host = request.client.host if request.client is not None else None
    address = host if isinstance(host, str) and _ADDRESS.fullmatch(host) else "unknown"
    return Actor(scheme if scheme in SCHEMES else "unknown", address)


# --- State shown in health ---------------------------------------------------------
_STATE: dict = {
    "write_failures": 0,
    "last_write_failure_at": None,
    "last_write_failure": None,
    "chain_problem": None,
    "startup_problem": None,
    "last_verify": None,
}


class HistoryError(RuntimeError):
    """A history row could not be written as specified; the change fails."""


def _record_write_failure(table: str, exc: Exception) -> None:
    _STATE["write_failures"] += 1
    _STATE["last_write_failure_at"] = format_utc(datetime.now(timezone.utc))
    _STATE["last_write_failure"] = f"{table}: {type(exc).__name__}: {exc}"
    logger.error("history: could not append to %s, so the change was refused: %s", table, exc)


# --- Chain id ----------------------------------------------------------------------

async def read_chain_id(db) -> str | None:
    row = await (await db.execute(
        "SELECT value FROM app_settings WHERE key = ?", (CHAIN_ID_KEY,))).fetchone()
    value = row[0] if row else None
    return value if valid_chain_id(value) else None


async def _has_rows(db) -> bool:
    for table in TABLES:
        if await (await db.execute(f"SELECT 1 FROM {table} LIMIT 1")).fetchone():
            return True
    return False


async def ensure_chain_id(db) -> str | None:
    """The chain id, created once while no history row exists.

    Never regenerated while any history row exists: a new id would make
    every later verify fail at the first row.  A missing or malformed id is
    then reported (health, logs) and appends to a non-empty table go on.
    """
    row = await (await db.execute(
        "SELECT value FROM app_settings WHERE key = ?", (CHAIN_ID_KEY,))).fetchone()
    value = row[0] if row else None
    if valid_chain_id(value):
        _STATE["chain_problem"] = None
        return value
    if await _has_rows(db):
        _STATE["chain_problem"] = (
            f"{CHAIN_ID_KEY} is {'missing' if row is None else 'malformed'} while history rows "
            "exist; it is not regenerated, and verify reports genesis_mismatch at row 1"
        )
        logger.error("history: %s", _STATE["chain_problem"])
        return None
    if row is not None:
        logger.warning("history: replacing a malformed %s (no history rows exist yet)", CHAIN_ID_KEY)
        await db.execute("DELETE FROM app_settings WHERE key = ?", (CHAIN_ID_KEY,))
    await db.execute("INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
                     (CHAIN_ID_KEY, secrets.token_hex(16)))
    _STATE["chain_problem"] = None
    return await read_chain_id(db)


# --- The writer --------------------------------------------------------------------

class Transaction:
    """One BEGIN IMMEDIATE transaction; the only way to append history."""

    def __init__(self, db, at: str):
        self.db = db
        self.at = at
        self.grown: set[str] = set()

    async def append(self, table: str, rows: list[dict]) -> None:
        """Append rows (dicts of the format 1 columns except ``at``)."""
        if not rows:
            return
        try:
            await self._append(table, list(rows))
        except Exception as exc:
            _record_write_failure(table, exc)
            raise

    async def _append(self, table: str, rows: list[dict]) -> None:
        if table not in V1_COLUMNS:
            raise HistoryError(f"unknown history table {table!r}")
        names = column_names(table)
        wanted = set(names) - {"at"}
        head = await (await self.db.execute(
            f"SELECT id, row_hash FROM {table} ORDER BY id DESC LIMIT 1")).fetchone()
        if head is None:
            chain_id = await read_chain_id(self.db)
            if chain_id is None:
                raise HistoryError(f"{CHAIN_ID_KEY} is missing or malformed; cannot start {table}")
            start_id, start_prev = 0, genesis(table, chain_id)
        else:
            start_id, start_prev = head[0], head[1]
        row_id, prev, values = start_id, start_prev, []
        for row in rows:
            if set(row) != wanted:
                raise TypeError(f"{table}: a row must carry exactly {sorted(wanted)}; "
                                f"differs in {sorted(set(row) ^ wanted)}")
            full = {**row, "at": self.at}
            row_id += 1
            digest = row_hash(prev, table, row_id, full)
            values.append((row_id, *[full[name] for name in names], 1, prev, digest))
            prev = digest
        await self.db.executemany(_INSERT_SQL[table], values)
        # Read back what SQLite stored and check it with the verifier's walk.
        stored = await (await self.db.execute(select_sql(table), (start_id,))).fetchall()
        result = walk(table, stored, start_id, start_prev)
        if (result["breaks_total"] or result["unverified"] or result["rows"] != len(rows)
                or result["head_id"] != row_id or result["head_hash"] != prev):
            raise HistoryError(f"{table}: the stored rows do not verify: {result['breaks'][:3]}")
        self.grown.add(table)


async def _rollback(db) -> None:
    try:
        await db.rollback()
    except Exception as exc:  # noqa: BLE001 - the original error is what matters
        logger.warning("history: rollback failed: %s", exc)


@asynccontextmanager
async def transaction(db):
    """BEGIN IMMEDIATE; commit on success, roll back on any error.

    The caller reads the old state and makes its change inside the block.
    Never hold it across a slow call (a model request): it holds the write
    lock that ingest needs.
    """
    if db.in_transaction:
        raise HistoryError("history.transaction needs a connection with no open transaction")
    await db.execute("BEGIN IMMEDIATE")
    tx = Transaction(db, format_utc(datetime.now(timezone.utc)))
    try:
        yield tx
        await db.commit()
    except BaseException:
        await _rollback(db)
        raise
    if tx.grown:
        await log_heads(db, sorted(tx.grown))


# --- Published head ------------------------------------------------------------------

async def read_heads(db) -> dict:
    """``{chain_id, <table>: {head_id, head_hash}}``, read from the database.

    The head of an empty table is id 0 with the genesis value.  A stored
    head without its expected shape (an integer id, 96 hex digits) is never
    published as a head: it reads ``{"head_id": null, "head_hash": null,
    "malformed": true}``, and the log line says ``malformed``.
    """
    chain_id = await read_chain_id(db)
    heads: dict = {"chain_id": chain_id}
    for table in TABLES:
        row = await (await db.execute(
            f"SELECT id, row_hash FROM {table} ORDER BY id DESC LIMIT 1")).fetchone()
        if row is None:
            heads[table] = {"head_id": 0, "head_hash": genesis(table, chain_id) if chain_id else None}
        elif type(row[0]) is int and valid_hash(row[1]):
            heads[table] = {"head_id": row[0], "head_hash": row[1]}
        else:
            heads[table] = {"head_id": None, "head_hash": None, "malformed": True}
    return heads


def head_line(heads: dict, table: str) -> str:
    head = heads[table]
    if head.get("malformed"):
        head_id = head_hash = "malformed"
    else:
        head_id, head_hash = head["head_id"], head["head_hash"] or "unknown"
    return (f"history-head chain={heads['chain_id'] or 'missing'} table={table} "
            f"id={head_id} hash={head_hash}")


async def log_heads(db, tables=TABLES) -> None:
    """Log one ``history-head`` line per table, read after the commit."""
    try:
        heads = await read_heads(db)
    except Exception as exc:  # noqa: BLE001 - the change itself is committed
        logger.warning("history: could not read the heads to publish them: %s", exc)
        return
    for table in tables:
        logger.info("%s", head_line(heads, table))


# --- Finding history rows ----------------------------------------------------------
# Every row records the finding's status at the time in from_status and the
# status after in to_status (NULL once the finding is deleted), so a gap in
# the sequence shows where a change left no row (an older build, or a
# direct database edit).  detail_json is built here, in Python, with a fixed
# set of keys per action; it never holds a request body, headers or URL,
# and never a finding's description or analysis text.
FINDING_ACTIONS = ("status", "note", "deleted", "purged", "deleted_with_computer",
                   "evidence_released", "benign_tagged", "analysis_replaced")
TOMBSTONE_ACTIONS = ("deleted", "purged", "deleted_with_computer")
TOMBSTONE_EVIDENCE_IDS = 50
# Columns a tombstone reads from the finding.
TOMBSTONE_COLUMNS = "id, title, severity, finding_type, status, event_id, created_at, evidence_ids"


def detail(values: dict | None) -> str | None:
    """detail_json text: sorted keys, compact, UTF-8 kept (never built in SQL)."""
    if values is None:
        return None
    return json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _row(finding_id, actor: Actor, action: str, from_status, to_status, note=None, details=None) -> dict:
    return {"finding_id": finding_id, "actor": actor.actor, "actor_address": actor.address,
            "action": action, "from_status": from_status, "to_status": to_status, "note": note,
            "detail_json": detail(details)}


def finding_change_row(finding, status: str, note: str | None, actor: Actor) -> dict | None:
    """The row for moving ``finding`` to ``status`` with an optional note.

    None for a no-op: a row needs a change of status, or a supplied note
    that differs from the stored one.  A reopen keeps what it clears (the
    acknowledgement time and the note) in detail_json; any other change
    that replaces a stored note keeps the old one.
    """
    old_status = finding["status"] or "open"
    old_note = finding["acknowledged_note"]
    if status != old_status:
        action = "status"
    elif note is not None and note != old_note:
        action = "note"
    else:
        return None
    details = None
    if status == "open" and old_status != "open":
        details = {"previous_acknowledged_at": finding["acknowledged_at"], "previous_note": old_note}
    elif status != "open" and note is not None and old_note is not None and note != old_note:
        details = {"previous_note": old_note}
    return _row(finding["id"], actor, action, old_status, status, note, details)


def _evidence_ids(raw) -> list[int]:
    try:
        parsed = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [int(item) for item in parsed if str(item).isdigit()]


def tombstone_row(finding, action: str, actor: Actor, computer: str | None = None) -> dict:
    """The last row of a deleted finding: what it was, never its text."""
    status = finding["status"] or "open"
    evidence = _evidence_ids(finding["evidence_ids"])
    details = {
        "title": finding["title"], "severity": finding["severity"],
        "finding_type": finding["finding_type"], "status": status,
        "event_id": finding["event_id"], "created_at": finding["created_at"],
        "evidence_count": len(evidence), "evidence_ids": evidence[:TOMBSTONE_EVIDENCE_IDS],
    }
    if action == "deleted_with_computer":
        details["computer"] = computer
    return _row(finding["id"], actor, action, status, None, details=details)


def evidence_released_row(finding) -> dict:
    """Retention deleted the finding's anchor event and cleared event_id."""
    status = finding["status"] or "open"
    return _row(finding["id"], RETENTION, "evidence_released", status, status,
                details={"event_id": finding["event_id"]})


def analysis_replaced_row(finding, model: str, actor: Actor) -> dict:
    """A thread summary replaced the stored analysis (the model, not the text)."""
    status = finding["status"] or "open"
    return _row(finding["id"], actor, "analysis_replaced", status, status,
                details={"model": model, "previous_model": finding["model_used"]})


def benign_tagged_row(finding, rule_id: int, version: int, mode: str, actor: Actor) -> dict:
    """A rule created now tagged this existing finding."""
    status = finding["status"] or "open"
    return _row(finding["id"], actor, "benign_tagged", status, status,
                details={"rule_id": rule_id, "rule_version": version, "benign_mode": mode})


# --- Benign rule versions ------------------------------------------------------------
# Every change to a rule appends a full snapshot with the kind of change.
# The version number rises only when what the rule matches may have
# changed: on creation (1), a new match, and a reconciled difference.
# Toggles, promotion, re-shadowing, expiry and note changes keep it, so
# events tagged by the same criteria carry the same version.
SNAPSHOT_COLUMNS = ("name", "note", "match_json", "scope", "computer", "mode",
                    "shadow_until", "expires_at", "enabled")


def snapshot_of(rule) -> dict:
    """The rule's stored values as a snapshot: text, the integer enabled flag.

    Values are copied as stored (match_json is never re-serialised), so a
    snapshot of an unchanged rule always equals its stored snapshot.
    """
    snap = {}
    for name in SNAPSHOT_COLUMNS[:-1]:
        value = rule[name]
        snap[name] = value if value is None or type(value) is str else str(value)
    enabled = rule["enabled"]
    snap["enabled"] = enabled if enabled is None or type(enabled) is int else int(bool(enabled))
    return snap


def live_version(rule) -> int:
    value = rule["version"]
    return value if type(value) is int and value > 0 else 1


def rule_version_row(rule_id: int, version: int, change: str, actor: Actor, snapshot: dict) -> dict:
    return {"rule_id": rule_id, "version": version, "change": change,
            "actor": actor.actor, "actor_address": actor.address, **snapshot}


def change_kinds(before: dict, after: dict) -> str | None:
    """What a change did, as a comma list; None when nothing changed."""
    kinds = []
    if before["match_json"] != after["match_json"]:
        kinds.append("match")
    if before["enabled"] != after["enabled"]:
        kinds.append("enabled" if after["enabled"] else "disabled")
    if (before["mode"], before["shadow_until"]) != (after["mode"], after["shadow_until"]):
        kinds.append("shadowed" if after["mode"] == "shadow" else "promoted")
    if before["expires_at"] != after["expires_at"]:
        kinds.append("expiry")
    if before["note"] != after["note"]:
        kinds.append("note")
    kinds.extend(name for name in ("name", "scope", "computer") if before[name] != after[name])
    return ",".join(kinds) or None


async def _fetch_rule(db, rule_id: int):
    return await (await db.execute("SELECT * FROM benign_rules WHERE id = ?", (rule_id,))).fetchone()


async def reconcile_rule(tx: Transaction, rule):
    """Record what changed a rule outside this build, before a new version.

    A rule with no version yet (from before the history, or created by an
    older build after a rollback) gets a ``baseline`` row.  A rule that
    differs from its latest snapshot (an older build or a direct edit
    changed it) gets ``reconciled``, actor unknown, and a new version
    number.  Stored values are compared with stored values, so an unchanged
    rule appends nothing.  Returns the rule row as it now stands.
    """
    latest = await (await tx.db.execute(
        "SELECT * FROM benign_rule_versions WHERE rule_id = ? ORDER BY id DESC LIMIT 1", (rule["id"],)
    )).fetchone()
    version = live_version(rule)
    if latest is None:
        await tx.append("benign_rule_versions",
                        [rule_version_row(rule["id"], version, "baseline", MIGRATION, snapshot_of(rule))])
        return rule
    stored = {name: latest[name] for name in SNAPSHOT_COLUMNS}
    if snapshot_of(rule) == stored and version == latest["version"]:
        return rule
    version = max(version, latest["version"]) + 1
    await tx.db.execute("UPDATE benign_rules SET version = ? WHERE id = ?", (version, rule["id"]))
    rule = await _fetch_rule(tx.db, rule["id"])
    await tx.append("benign_rule_versions",
                    [rule_version_row(rule["id"], version, "reconciled", UNKNOWN, snapshot_of(rule))])
    return rule


async def reconcile_rules(tx: Transaction) -> None:
    """At startup: baseline or reconcile every rule, and record rules an
    older build deleted (``deleted``, actor unknown, last known snapshot)."""
    rules = await (await tx.db.execute("SELECT * FROM benign_rules ORDER BY id")).fetchall()
    for rule in rules:
        await reconcile_rule(tx, rule)
    gone = await (await tx.db.execute(
        """SELECT * FROM benign_rule_versions WHERE id IN (
               SELECT MAX(id) FROM benign_rule_versions GROUP BY rule_id)
             AND change != 'deleted'
             AND rule_id NOT IN (SELECT id FROM benign_rules)
           ORDER BY rule_id""")).fetchall()
    await tx.append("benign_rule_versions", [
        rule_version_row(row["rule_id"], row["version"], "deleted", UNKNOWN,
                         {name: row[name] for name in SNAPSHOT_COLUMNS})
        for row in gone
    ])


# --- Verify ------------------------------------------------------------------------
# The endpoint and the daily check walk both chains with the offline
# command's own function, on a read-only (mode=ro) connection in a worker
# thread, so the event loop keeps serving.  One walk runs at a time; a
# caller asking for the same walk while it runs shares its result.
VERIFY_INTERVAL_SECONDS = 86400
MAX_ANCHORS = 100
_LOCKS: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_IN_FLIGHT: dict = {}


def verify_live(path: str, anchors: list[dict]) -> dict:
    conn, _mode = open_database(path, live=True)
    try:
        return verify_connection(conn, anchors)
    finally:
        conn.close()


async def _walk(path: str, anchors: list[dict]) -> dict:
    loop = asyncio.get_running_loop()
    lock = _LOCKS.get(loop)
    if lock is None:
        lock = _LOCKS[loop] = asyncio.Lock()
    async with lock:
        return await asyncio.to_thread(verify_live, path, anchors)


async def run_verify(path: str, anchors: list[dict] | None = None) -> dict:
    """Verify both chains from genesis; writes nothing."""
    anchors = list(anchors or [])
    key = (id(asyncio.get_running_loop()),
           tuple(sorted((a["table"], a["id"], a["hash"], a.get("chain") or "") for a in anchors)))
    task = _IN_FLIGHT.get(key)
    if task is None:
        task = asyncio.ensure_future(_walk(path, anchors))
        _IN_FLIGHT[key] = task
        task.add_done_callback(lambda _done: _IN_FLIGHT.pop(key, None))
    return await asyncio.shield(task)


def _first_break(report: dict) -> str | None:
    for table, data in report["tables"].items():
        if data["breaks"]:
            item = data["breaks"][0]
            return f"row {safe_text(item['id'])} ({item['reason']}) of {table}"
    return None


async def daily_verify(path: str) -> str:
    """Run the full walk and keep its outcome for health."""
    started = datetime.now(timezone.utc)
    try:
        report = await run_verify(path)
    except Exception as exc:  # noqa: BLE001 - reported in health and the log
        _STATE["last_verify"] = {"at": format_utc(started), "monotonic": time.monotonic(),
                                 "result": "error", "detail": f"{type(exc).__name__}: {exc}"}
        logger.error("history: the daily verify could not run: %s", exc)
        return "error"
    rows = sum(data["rows"] for data in report["tables"].values())
    _STATE["last_verify"] = {"at": format_utc(started), "monotonic": time.monotonic(),
                             "result": report["result"], "rows": rows, "first_break": _first_break(report)}
    if report["result"] == "broken":
        logger.error("history: the daily verify found that the history does not verify at %s",
                     _STATE["last_verify"]["first_break"])
    else:
        logger.info("history: daily verify from genesis: %s (%d rows)", report["result"], rows)
    return report["result"]


async def housekeeping_step() -> dict:
    """Hourly: publish the heads, changed or not.  Daily: the full walk."""
    from app.database import get_db, get_db_path

    db = await get_db()
    try:
        await log_heads(db)
    finally:
        await db.close()
    out: dict = {"heads_logged": True}
    last = _STATE["last_verify"]
    if last is None or time.monotonic() - last["monotonic"] >= VERIFY_INTERVAL_SECONDS:
        out["verify"] = await daily_verify(await get_db_path())
    return out


def health_check() -> dict:
    """The ``history`` entry of health's checks."""
    def check(status: str, detail: str) -> dict:
        return {"name": "history", "status": status, "detail": detail}

    if _STATE["write_failures"]:
        return check("err", (
            f"{_STATE['write_failures']} history write(s) failed since start, so those changes "
            f"were refused; last at {_STATE['last_write_failure_at']}: {_STATE['last_write_failure']}"))
    for problem in (_STATE["chain_problem"], _STATE["startup_problem"]):
        if problem:
            return check("err", problem)
    last = _STATE["last_verify"]
    if last is None:
        return check("ok", "not verified since start; a full verify runs daily")
    if last["result"] == "error":
        return check("warn", f"the daily verify at {last['at']} could not run: {last['detail']}")
    if last["result"] == "broken":
        return check("err", f"the history does not verify at {last['first_break']} (daily verify at {last['at']})")
    if last["result"] == "unverified":
        return check("warn", f"rows in a format this build does not know were not checked (daily verify at "
                             f"{last['at']})")
    return check("ok", f"rows are consistent from genesis ({last['rows']} rows, daily verify at {last['at']}); "
                       "compare the heads with recorded ones")


class HeadsReader:
    """Reads the published heads on health's own guarded connection."""

    def __init__(self):
        self.value: dict | None = None

    async def read(self, db) -> None:
        try:
            self.value = await read_heads(db)
        except Exception as exc:  # noqa: BLE001 - health reports null, a monitor "no observation"
            logger.debug("history: heads not readable for health: %s", exc)
            self.value = None


# --- Startup -----------------------------------------------------------------------

async def startup(db) -> None:
    """After the migrations: the chain id, rule baselines and reconcile, in
    one transaction, then the published heads.

    A failure here is logged as an error and reported in health, and the
    collector still starts: collection must not stop because the history
    could not be written.  Every later rule change runs the reconcile
    again and fails, loudly, while the problem lasts.
    """
    try:
        async with transaction(db) as tx:
            await ensure_chain_id(db)
            await reconcile_rules(tx)
        _STATE["startup_problem"] = None
    except Exception as exc:  # noqa: BLE001 - reported; the start goes on
        _STATE["startup_problem"] = f"{type(exc).__name__}: {exc}"
        logger.error("history: the startup reconcile failed: %s", exc)
    await log_heads(db)

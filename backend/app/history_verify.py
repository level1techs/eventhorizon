"""Verify the triage history hash chain.

Standard library only, so an examiner can run it without installing the
collector:

    python history_verify.py <database> [--anchor table:id:hash]...
                             [--anchors-file FILE] [--json] [--live]
    python -m app.history_verify <database> ...

The collector imports the format and the walk from here: the writer's
read-back, the verify endpoint, the daily check and this command share one
code path.

Format 1 (frozen; a later format gets its own version and column list)
------------------------------------------------------------------------
canonical = RFC 8785 JSON, restricted to strings, 64-bit integers and null, of
            {"v": 1, "table": <table>, "id": <id>, <every column of
            V1_COLUMNS[table]>}; in Python json.dumps(obj, sort_keys=True,
            separators=(",", ":"), ensure_ascii=False), encoded as UTF-8
row_hash  = SHA-384(bytes.fromhex(prev_hash) + canonical), lower-case hex
genesis   = SHA-384(ascii("eh-history-v1:" + table + ":" + chain_id)), the
            prev_hash of a table's first row; chain_id is the random
            history_chain_id in app_settings

Ids run 1, 2, 3, ... without gaps and are inside the hash, so a recorded
(id, hash) pair pins a position.  Text is hashed exactly as stored: nothing
normalises Unicode, trims, or re-serialises detail_json or match_json.

Exit codes: 0 clean and every anchor on the chain; 1 a break; 2 an anchor
not on the chain or beyond the head; 3 cannot read (including rows in a
format this tool does not know, and anchors only such rows could
confirm), or refused.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping

TOOL = "eh-history-verify"
FORMAT_VERSIONS = (1,)
TABLES = ("finding_history", "benign_rule_versions")
CHAIN_ID_KEY = "history_chain_id"
GENESIS_PREFIX = "eh-history-v1:"
TRIGGER_SUFFIXES = ("no_update", "no_delete", "no_replace")
MAX_BREAKS_LISTED = 100
INT64_MIN, INT64_MAX = -(2 ** 63), 2 ** 63 - 1

# Shapes are checked with fullmatch: "$" would also accept a trailing line
# break.
_HEX96 = re.compile(r"[0-9a-f]{96}")
_CHAIN_ID = re.compile(r"[0-9a-f]{32}")
_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")
_HEAD_LINE = re.compile(
    r"history-head chain=([0-9a-f]{32}|missing) table=([a-z_]+) id=(\d+) "
    r"hash=([0-9A-Fa-f]{96})(?![0-9A-Za-z])"
)

# Characters that could act on the terminal of whoever reads a report:
# move the cursor, recolour, start a new line or reorder the text.  C0 and
# C1 controls, DEL, the line and paragraph separators, and the bidi
# embedding, override, isolate and mark characters.
_UNSAFE = frozenset([
    *range(0x00, 0x20), 0x7F, *range(0x80, 0xA0), 0x061C, 0x200E, 0x200F,
    0x2028, 0x2029, *range(0x202A, 0x202F), *range(0x2066, 0x206A),
])
_BACKSLASH = chr(92)

# The content columns of format 1: (name, type, null allowed).  Frozen: a
# column added later is written by rows of a later format with their own
# list, so rows of this format keep verifying.  id, hash_v, prev_hash and
# row_hash are not content columns (id is hashed as a key of its own).
V1_COLUMNS = {
    "finding_history": (
        ("finding_id", int, False),
        ("at", str, False),
        ("actor", str, False),
        ("actor_address", str, True),
        ("action", str, False),
        ("from_status", str, True),
        ("to_status", str, True),
        ("note", str, True),
        ("detail_json", str, True),
    ),
    "benign_rule_versions": (
        ("rule_id", int, False),
        ("version", int, False),
        ("at", str, False),
        ("actor", str, False),
        ("actor_address", str, True),
        ("change", str, False),
        ("name", str, True),
        ("note", str, True),
        ("match_json", str, True),
        ("scope", str, True),
        ("computer", str, True),
        ("mode", str, True),
        ("shadow_until", str, True),
        ("expires_at", str, True),
        ("enabled", int, True),
    ),
}

# Shown with every result, so a result cannot be quoted without its limits.
CLAIMS = (
    "Every triage history row stores a SHA-384 hash of its own content and of "
    "the hash of the row before it. \"Verify\" recomputes these hashes.\n\n"
    "On its own, a clean verify shows that the rows are consistent with each "
    "other. It detects accidental damage, and edits or deletions made in the "
    "database by someone who did not also recompute every later hash. It does "
    "not detect a person who can write the database file and recomputes the "
    "chain; the method is public and needs no secret.\n\n"
    "Together with a head (row number and hash) that was recorded on a system "
    "that person cannot change, a verify that finds that head on the chain "
    "shows that every row up to it is unchanged since the moment it was "
    "recorded there. It shows nothing about rows added after the last recorded "
    "head.\n\n"
    "In no case does it show that a row was true when it was written, or that "
    "every action produced a row: changes made by an older build, or directly "
    "in the database, leave none. Events are not covered. There is one shared "
    "admin credential, so \"actor\" names the sign-in method and the client "
    "address, not a person.\n\n"
    "A restore from a backup removes rows honestly and looks the same as a "
    "truncation. Record restores where the heads are recorded."
)


class Refused(Exception):
    """The database cannot be read as asked (exit code 3)."""


# --- Format 1 -------------------------------------------------------------------

def column_names(table: str) -> tuple[str, ...]:
    return tuple(name for name, _kind, _nullable in V1_COLUMNS[table])


def valid_chain_id(value) -> bool:
    return isinstance(value, str) and _CHAIN_ID.fullmatch(value) is not None


def valid_hash(value) -> bool:
    return isinstance(value, str) and _HEX96.fullmatch(value) is not None


def _escape(text: str, backslash: bool) -> str:
    out = []
    for ch in text:
        code = ord(ch)
        if code in _UNSAFE or 0xD800 <= code <= 0xDFFF:
            out.append(_BACKSLASH + "u%04x" % code)
        elif backslash and ch == _BACKSLASH:
            out.append(_BACKSLASH + _BACKSLASH)
        else:
            out.append(ch)
    return "".join(out)


def safe_text(value) -> str:
    """A stored value made safe to print and to put in JSON.

    Every character that could act on a terminal (see _UNSAFE), and any
    lone surrogate, is written as a backslash, "u" and four hex digits, and
    a backslash is doubled, so the text stays on one line and reads back
    unambiguously.
    """
    return _escape(value if isinstance(value, str) else str(value), True)


def _printable(value) -> str:
    """Last line of defence for anything printed: escapes, keeps backslashes."""
    return _escape(value if isinstance(value, str) else str(value), False)


def genesis(table: str, chain_id: str) -> str:
    """The prev_hash of a table's first row."""
    return hashlib.sha384((GENESIS_PREFIX + table + ":" + chain_id).encode("ascii")).hexdigest()


def _check_int(table: str, name: str, value) -> None:
    if type(value) is not int:  # bool is not int here
        raise TypeError(f"{table}.{name} must be int, got {type(value).__name__}")
    if not INT64_MIN <= value <= INT64_MAX:
        raise TypeError(f"{table}.{name} is outside the 64-bit range")


def canonical(table: str, row_id: int, row: Mapping) -> bytes:
    """The bytes hashed for one row.  Refuses, never converts, a wrong type."""
    if table not in V1_COLUMNS:
        raise TypeError(f"unknown history table {table!r}")
    _check_int(table, "id", row_id)
    body: dict = {"v": 1, "table": table, "id": row_id}
    for name, kind, nullable in V1_COLUMNS[table]:
        value = row[name]
        if value is None:
            if not nullable:
                raise TypeError(f"{table}.{name} must not be null")
        elif kind is int:
            _check_int(table, name, value)
        elif type(value) is not str:
            raise TypeError(f"{table}.{name} must be str, got {type(value).__name__}")
        body[name] = value
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def row_hash(prev_hash: str, table: str, row_id: int, row: Mapping) -> str:
    return hashlib.sha384(bytes.fromhex(prev_hash) + canonical(table, row_id, row)).hexdigest()


def select_sql(table: str) -> str:
    """Every stored column of format 1 by name, in walk order (never SELECT *)."""
    return (f"SELECT id, {', '.join(column_names(table))}, hash_v, prev_hash, row_hash "
            f"FROM {table} WHERE id > ? ORDER BY id")


# --- The walk -----------------------------------------------------------------------

def _hashes_as_v1(table: str, rid, values: dict, prev_hash, stored) -> bool:
    try:
        return type(rid) is int and row_hash(prev_hash, table, rid, values) == stored
    except (TypeError, ValueError):
        return False


def walk(table: str, records: Iterable, start_id: int = 0, start_prev: str | None = None,
         wanted: Iterable[int] = (), max_breaks: int = MAX_BREAKS_LISTED) -> dict:
    """Check stored rows in id order, from (start_id, start_prev).

    ``records`` are tuples in select_sql order.  Each row is checked for the
    next id, the link to the row before, and its own hash; a row breaks for
    one reason: id_gap, genesis_mismatch, prev_hash_mismatch,
    row_hash_mismatch, hash_v_mismatch or known_format_after_unverified.
    After a break the walk continues from the stored row_hash of that row,
    so one edited row is one break.  start_prev is None when the genesis
    value is unknown (no chain id); the first row then breaks with
    genesis_mismatch.

    A row of an unknown format (a newer build's) cannot be checked, so it
    is counted as unverified, and it is acceptable only as part of a tail:
    every known-format row after it breaks with
    known_format_after_unverified, and anchors at or after it are never on
    the chain.  The format is inside the hashed bytes ("v"), so a format 1
    row whose hash_v was changed still hashes as format 1 and breaks with
    hash_v_mismatch instead of passing as unverified.
    """
    names = column_names(table)
    width = len(names)
    wanted = set(wanted)
    expect, prev = start_id, start_prev
    out = {"rows": 0, "first_at": None, "last_at": None, "head_id": start_id, "head_pos": start_id,
           "head_hash": start_prev, "breaks": [], "breaks_total": 0, "unverified": 0,
           "first_unverified_id": None, "genesis_link": None, "found": {}}
    for record in records:
        rid = record[0]
        values = dict(zip(names, record[1:1 + width]))
        hash_v, prev_hash, stored = record[1 + width], record[2 + width], record[3 + width]
        out["rows"] += 1
        if out["first_at"] is None:
            out["first_at"] = values.get("at")
        out["last_at"] = values.get("at")
        expect += 1
        reason = None
        if type(rid) is not int or rid != expect:
            reason = "id_gap"
            if type(rid) is int:
                expect = rid
        if out["rows"] == 1 and start_id == 0:
            out["genesis_link"] = rid == 1 and prev is not None and prev_hash == prev
        known = type(hash_v) is int and hash_v in FORMAT_VERSIONS
        if not known and _hashes_as_v1(table, rid, values, prev_hash, stored):
            reason = reason or "hash_v_mismatch"
        elif not known:
            out["unverified"] += 1
            if out["first_unverified_id"] is None:
                out["first_unverified_id"] = expect
        elif out["first_unverified_id"] is not None:
            reason = reason or "known_format_after_unverified"
        elif reason is None:
            if prev_hash != prev:
                reason = "genesis_mismatch" if rid == 1 else "prev_hash_mismatch"
            else:
                try:
                    good = row_hash(prev_hash, table, rid, values) == stored
                except (TypeError, ValueError):
                    good = False
                if not good:
                    reason = "row_hash_mismatch"
        if reason is not None:
            out["breaks_total"] += 1
            if len(out["breaks"]) < max_breaks:
                out["breaks"].append({"id": rid, "reason": reason})
        prev = stored
        out["head_id"], out["head_pos"], out["head_hash"] = rid, expect, stored
        if rid in wanted:
            out["found"][rid] = stored
    return out


def table_state(result: dict) -> str:
    if result["breaks_total"]:
        return "broken"
    if result["unverified"]:
        return "unverified"
    return "ok"


# --- Anchors ----------------------------------------------------------------------

def make_anchor(table, row_id, digest, chain=None) -> dict:
    """Validate one recorded head; raises ValueError with the reason."""
    if table not in TABLES:
        raise ValueError(f"unknown table {table!r}; expected one of {', '.join(TABLES)}")
    if isinstance(row_id, bool):
        raise ValueError("id must be an integer")
    try:
        number = int(row_id)
    except (TypeError, ValueError):
        raise ValueError(f"id {row_id!r} is not an integer") from None
    if number < 0 or number > INT64_MAX:
        raise ValueError(f"id {row_id!r} is out of range")
    text = str(digest or "").strip().lower()
    if not valid_hash(text):
        raise ValueError("hash must be 96 hexadecimal characters (SHA-384)")
    if chain is not None:
        chain = str(chain).strip().lower()
        if not valid_chain_id(chain):
            raise ValueError("chain must be 32 hexadecimal characters")
    return {"table": table, "id": number, "hash": text, "chain": chain}


def parse_anchor(text: str) -> dict:
    """``table:id:hash``."""
    parts = str(text).strip().split(":")
    if len(parts) != 3:
        raise ValueError(f"anchor {text!r} is not table:id:hash")
    return make_anchor(*parts)


def parse_anchor_lines(lines: Iterable[str]) -> list[dict]:
    """Anchors from saved ``history-head`` log lines or ``table:id:hash`` lines."""
    anchors = []
    for line in lines:
        match = _HEAD_LINE.search(line)
        if match:
            chain, table, row_id, digest = match.groups()
            anchors.append(make_anchor(table, row_id, digest, None if chain == "missing" else chain))
        elif line.strip() and line.count(":") == 2 and " " not in line.strip():
            anchors.append(parse_anchor(line))
    return anchors


def dedupe_anchors(anchors: Iterable[dict]) -> list[dict]:
    seen, out = set(), []
    for anchor in anchors:
        key = (anchor["table"], anchor["id"], anchor["hash"], anchor.get("chain"))
        if key not in seen:
            seen.add(key)
            out.append(anchor)
    return out


def _anchor_result(anchor: dict, result: dict, chain_id: str | None) -> dict:
    out = {"table": anchor["table"], "id": anchor["id"], "hash": anchor["hash"]}
    if anchor.get("chain"):
        out["chain"] = anchor["chain"]
    if anchor.get("chain") and chain_id and anchor["chain"] != chain_id:
        out.update(result="not_on_chain", reason="other_chain")
    elif anchor["id"] == 0:
        on = chain_id is not None and anchor["hash"] == genesis(anchor["table"], chain_id)
        out["result"] = "on_chain" if on else "not_on_chain"
    elif anchor["id"] > result["head_pos"]:
        out["result"] = "beyond_head"
    elif result["found"].get(anchor["id"]) != anchor["hash"]:
        out["result"] = "not_on_chain"
    elif result["first_unverified_id"] is not None and anchor["id"] >= result["first_unverified_id"]:
        # The stored hash matches, but the rows up to it cannot be checked.
        out["result"] = "unverifiable"
    else:
        out["result"] = "on_chain"
    return out


# --- Verify a connection ------------------------------------------------------------

def read_chain_id(conn) -> str | None:
    try:
        row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (CHAIN_ID_KEY,)).fetchone()
    except sqlite3.Error:
        return None
    value = row[0] if row else None
    return value if valid_chain_id(value) else None


def _triggers(conn, table: str) -> dict:
    names = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?", (table,))}
    return {suffix: f"{table}_{suffix}" in names for suffix in TRIGGER_SUFFIXES}


def _shaped(value, pattern) -> tuple:
    """(value, True) when it has its expected shape, else (escaped text, False)."""
    if value is None or (isinstance(value, str) and pattern.fullmatch(value)):
        return value, True
    return safe_text(value), False


def _an_id(value) -> tuple:
    if type(value) is int:
        return value, True
    return safe_text(value), False


def _table_report(table: str, result: dict, start, triggers: dict) -> dict:
    """One table's part of the report.  Stored values that do not have their
    expected shape are escaped and named in ``malformed``."""
    first_at, first_ok = _shaped(result["first_at"], _AT)
    last_at, last_ok = _shaped(result["last_at"], _AT)
    head_id, id_ok = _an_id(result["head_id"])
    head_hash, hash_ok = _shaped(result["head_hash"], _HEX96)
    hash_ok = hash_ok and not (result["rows"] and result["head_hash"] is None)
    breaks, breaks_ok = [], True
    for item in result["breaks"]:
        break_id, ok = _an_id(item["id"])
        breaks_ok = breaks_ok and ok
        breaks.append({"id": break_id, "reason": item["reason"]})
    checks = (("head_id", id_ok), ("head_hash", hash_ok), ("first_at", first_ok),
              ("last_at", last_ok), ("break_id", breaks_ok))
    return {
        "state": table_state(result),
        "rows": result["rows"],
        "first_at": first_at,
        "last_at": last_at,
        "head": {"head_id": head_id, "head_hash": head_hash},
        "genesis": start,
        "genesis_link": result["genesis_link"],
        "breaks": breaks,
        "breaks_total": result["breaks_total"],
        "unverified": result["unverified"],
        "first_unverified_id": result["first_unverified_id"],
        "triggers": triggers,
        "malformed": [name for name, ok in checks if not ok],
    }


def _decode_text(data: bytes) -> str:
    # Text that is not valid UTF-8 cannot have been written by the
    # collector; decoded this way it fails its hash instead of stopping the
    # walk, and its odd bytes are escaped wherever it is shown.
    return data.decode("utf-8", "surrogateescape")


def verify_connection(conn, anchors: Iterable[dict] = (), max_breaks: int = MAX_BREAKS_LISTED) -> dict:
    """Walk both chains from genesis inside one read transaction.

    Returns the result structure shared by the command's JSON and the
    endpoint.  Raises Refused when a history table is missing.
    """
    anchors = dedupe_anchors(anchors)
    present = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'")}
    missing = [table for table in TABLES if table not in present]
    if missing:
        raise Refused("no triage history in this database (missing tables: "
                      + ", ".join(missing) + ")")
    text_factory = conn.text_factory
    conn.text_factory = _decode_text
    try:
        conn.execute("BEGIN")  # one snapshot for both tables
        raw_chain = conn.execute("SELECT value FROM app_settings WHERE key = ?",
                                 (CHAIN_ID_KEY,)).fetchone() if "app_settings" in present else None
        chain_id = read_chain_id(conn)
        tables, results = {}, []
        for table in TABLES:
            table_anchors = [a for a in anchors if a["table"] == table]
            start = genesis(table, chain_id) if chain_id else None
            cursor = conn.execute(select_sql(table), (0,))
            result = walk(table, cursor, 0, start, wanted=[a["id"] for a in table_anchors],
                          max_breaks=max_breaks)
            results.extend(_anchor_result(a, result, chain_id) for a in table_anchors)
            tables[table] = _table_report(table, result, start, _triggers(conn, table))
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        conn.text_factory = text_factory
    outcomes = {a["result"] for a in results}
    if any(t["state"] == "broken" for t in tables.values()):
        result_word = "broken"
    elif outcomes & {"not_on_chain", "beyond_head"}:
        result_word = "anchor_not_on_chain"
    elif any(t["unverified"] for t in tables.values()) or "unverifiable" in outcomes:
        result_word = "unverified"
    else:
        result_word = "ok"
    return {
        "ok": result_word == "ok",
        "result": result_word,
        "verified_from": "genesis",
        "format_versions": list(FORMAT_VERSIONS),
        "chain_id": chain_id,
        "chain_id_valid": chain_id is not None,
        "chain_id_stored": _shaped(raw_chain[0], _CHAIN_ID)[0] if raw_chain else None,
        "tables": tables,
        "anchors": results,
        "claims": CLAIMS,
    }


def exit_code(report: dict) -> int:
    return {"ok": 0, "broken": 1, "anchor_not_on_chain": 2}.get(report["result"], 3)


# --- The command ----------------------------------------------------------------------

def _digest(path: Path) -> str:
    sha = hashlib.sha384()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def _side_files(path: Path) -> dict:
    out = {}
    for suffix in ("-wal", "-shm"):
        side = Path(str(path) + suffix)
        out[suffix[1:]] = side.stat().st_size if side.exists() else None
    return out


def open_database(path: str, live: bool = False):
    """Open read-only: immutable=1 for a copy, mode=ro with --live.

    A copy is opened as immutable so nothing is created beside it.  SQLite
    then ignores a write-ahead log, so a non-empty ``-wal`` beside the file
    is refused: its newest rows would be silently missing.
    """
    target = Path(path)
    if not target.is_file():
        raise Refused(f"{path}: no such file")
    wal = Path(str(target) + "-wal")
    if not live and wal.exists() and wal.stat().st_size > 0:
        raise Refused(
            f"{wal} is not empty: this is a live database, or a copy taken together "
            "with its write-ahead log. Opened as a read-only copy, SQLite would ignore "
            "the log and its newest rows. Take a consistent copy from the running "
            "database with VACUUM INTO '<copy>' (or the sqlite3 shell's .backup), or "
            "stop the collector and copy the .db file after it has shut down; or run "
            "this command with --live against the running database."
        )
    mode = "mode=ro" if live else "immutable=1"
    uri = target.resolve().as_uri() + "?" + mode
    try:
        conn = sqlite3.connect(uri, uri=True, isolation_level=None)
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.Error as exc:
        raise Refused(f"{path}: cannot open as a SQLite database ({exc})") from None
    return conn, mode


def verify_file(path: str, anchors: Iterable[dict] = (), live: bool = False) -> dict:
    """The command's report: file facts around verify_connection's result."""
    target = Path(path)
    side = _side_files(target) if target.exists() else {"wal": None, "shm": None}
    size = target.stat().st_size if target.is_file() else None
    before = _digest(target) if target.is_file() and not live else None
    conn, mode = open_database(path, live=live)
    try:
        report = verify_connection(conn, anchors)
    except sqlite3.Error as exc:
        raise Refused(f"{path}: cannot read the history ({exc})") from None
    finally:
        conn.close()
    after = _digest(target) if before is not None else None
    report["tool"] = {
        "name": TOOL,
        "format_versions": list(FORMAT_VERSIONS),
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        "run_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }
    report["file"] = {
        "path": path,
        "size": size,
        "sha384_before": before,
        "sha384_after": after,
        "unchanged": None if before is None else before == after,
        "open_mode": mode,
        "wal_present": side["wal"] is not None,
        "wal_bytes": side["wal"],
        "shm_present": side["shm"] is not None,
    }
    return report


def _shown(value, malformed: bool = False) -> str:
    """A report value as text: escaped, and flagged when malformed."""
    text = "none" if value is None else _printable(value)
    return f"{text} (malformed)" if malformed else text


def format_text(report: dict) -> str:
    """The report as text for a terminal.

    Every value read from the database or given on the command line passes
    through _printable, and stored values without their expected shape are
    flagged, so no row can act on the reader's terminal or add a line to the
    report.
    """
    lines = []
    tool = report.get("tool") or {}
    if tool:
        lines.append(f"{tool['name']} (knows format versions: "
                     f"{', '.join(str(v) for v in tool['format_versions'])})")
        lines.append(f"Python {_printable(tool['python'])}, SQLite {_printable(tool['sqlite'])}, "
                     f"run at {tool['run_at']}")
        lines.append("")
    info = report.get("file") or {}
    if info:
        lines.append(f"Database  {_printable(info['path'])}")
        lines.append(f"Size      {info['size']} bytes")
        if info["sha384_before"]:
            lines.append(f"SHA-384   {info['sha384_before']} (before the run)")
            state = "unchanged" if info["unchanged"] else "CHANGED"
            lines.append(f"SHA-384   {info['sha384_after']} (after the run, {state})")
        else:
            lines.append("SHA-384   not taken (live database)")
        sides = [name for name in ("wal", "shm") if info[f"{name}_present"]]
        lines.append(f"Opened    {info['open_mode']}; beside the file: "
                     + (", ".join("-" + name for name in sides) if sides else "no -wal, no -shm"))
        lines.append("")
    if report["chain_id"]:
        lines.append(f"Chain id  {report['chain_id']}")
    else:
        stored = report["chain_id_stored"]
        lines.append("Chain id  MISSING OR MALFORMED (stored: "
                     + ("nothing" if stored is None else '"' + _printable(stored) + '"')
                     + "); the first row of each table cannot be checked against its genesis value")
    for table, data in report["tables"].items():
        bad = set(data.get("malformed") or ())
        head = data["head"]
        lines.append("")
        lines.append(f"{table}: {data['state']}")
        lines.append(f"  rows {data['rows']}, first at {_shown(data['first_at'], 'first_at' in bad)}, "
                     f"last at {_shown(data['last_at'], 'last_at' in bad)}")
        lines.append(f"  head id {_shown(head['head_id'], 'head_id' in bad)}, "
                     f"hash {_shown(head['head_hash'], 'head_hash' in bad)}")
        link = data["genesis_link"]
        lines.append("  first row links to the genesis value: "
                     + ("n/a (no rows)" if link is None else "yes" if link else "NO"))
        triggers = data["triggers"]
        lines.append("  append-only triggers: " + ", ".join(
            f"{name} {'present' if there else 'MISSING'}" for name, there in triggers.items()))
        lines.append(f"  breaks: {data['breaks_total']}; rows in an unknown format: {data['unverified']}")
        if data["first_unverified_id"] is not None:
            lines.append(f"  rows from id {data['first_unverified_id']} on use a format this tool "
                         "does not know and were not checked")
        for item in data["breaks"]:
            lines.append(f"    row {_shown(item['id'], type(item['id']) is not int)}: {item['reason']}")
        if data["breaks_total"] > len(data["breaks"]):
            lines.append(f"    ... and {data['breaks_total'] - len(data['breaks'])} more")
    if report["anchors"]:
        lines.append("")
        lines.append("Anchors")
        for item in report["anchors"]:
            extra = f" ({item['reason']})" if item.get("reason") else ""
            lines.append(f"  {_printable(item['table'])}:{item['id']}:{_printable(item['hash'])}  "
                         f"{item['result']}{extra}")
    lines.append("")
    lines.append(f"Result: {report['result']}")
    lines.append("")
    lines.append("What this shows")
    lines.append("")
    lines.append(report["claims"])
    return "\n".join(lines) + "\n"


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # usage errors are "refused" (3), not "anchor" (2)
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(3)


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="history_verify.py", description=(
        "Verify the triage history hash chain of an Event Horizon database, from genesis."))
    parser.add_argument("database", help="the database file (a copy made with VACUUM INTO)")
    parser.add_argument("--anchor", action="append", default=[], metavar="TABLE:ID:HASH",
                        help="a recorded head to find on the chain (repeatable)")
    parser.add_argument("--anchors-file", metavar="FILE",
                        help="saved history-head log lines, or table:id:hash lines")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--live", action="store_true",
                        help="open the running database read-only (mode=ro) instead of as a copy")
    args = parser.parse_args(argv)
    try:
        anchors = [parse_anchor(text) for text in args.anchor]
        if args.anchors_file:
            with open(args.anchors_file, encoding="utf-8", errors="replace") as handle:
                anchors += parse_anchor_lines(handle)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"{TOOL}: {_printable(exc)}\n")
        return 3
    try:
        report = verify_file(args.database, anchors, live=args.live)
    except Refused as exc:
        sys.stderr.write(f"{TOOL}: refused: {_printable(exc)}\n")
        return 3
    if args.json:
        # ASCII only: nothing in it can act on a terminal.
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=True) + "\n")
    else:
        sys.stdout.write(format_text(report))
    return exit_code(report)


if __name__ == "__main__":
    raise SystemExit(main())

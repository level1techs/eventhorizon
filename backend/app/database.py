import asyncio
import json
import logging
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path

import aiosqlite

logger = logging.getLogger(__name__)

DB_PATH = None

# --- Schema version ---------------------------------------------------------
# PRAGMA user_version records the newest schema this collector has applied.
# Every migration in this module is additive and guarded, so an older build
# still starts and inserts on a database a newer build touched.  The version
# therefore never refuses a start: it decides when to take a backup before
# migrating, and it is logged.
SCHEMA_VERSION = 3

# Bound the write-ahead log after checkpoints.  The pragma is per connection,
# so every connection sets it.
JOURNAL_SIZE_LIMIT_BYTES = 64 * 1024 * 1024

# Errors that mean "the database cannot take writes right now", not "this
# input is bad": (primary result code) -> (response code, Retry-After seconds).
_UNAVAILABLE = {
    sqlite3.SQLITE_BUSY: ("storage_busy", 5),
    sqlite3.SQLITE_LOCKED: ("storage_busy", 5),
    sqlite3.SQLITE_FULL: ("storage_full", 60),
    sqlite3.SQLITE_IOERR: ("storage_io_error", 30),
    sqlite3.SQLITE_CANTOPEN: ("storage_io_error", 30),
    sqlite3.SQLITE_READONLY: ("storage_read_only", 60),
    sqlite3.SQLITE_NOMEM: ("storage_io_error", 30),
}


def storage_unavailable(exc: BaseException) -> tuple[str, int] | None:
    """Classify an exception as a transient storage failure.

    Uses the SQLite result code carried by the exception (extended codes
    reduce to their primary code), never the message text.  Returns
    ``(code, retry_after_seconds)`` or None when the error is anything else.
    """
    code = getattr(exc, "sqlite_errorcode", None)
    if not isinstance(code, int):
        return None
    return _UNAVAILABLE.get(code & 0xFF)

_URL_PREFIXES = ("sqlite+aiosqlite:///", "sqlite:///")


def db_path_from_url(url: str) -> str:
    """The SQLite file path of WELC_DATABASE_URL.

    The one parser for the app and housekeeping.  Accepts
    ``sqlite+aiosqlite:///path`` and ``sqlite:///path`` (four slashes for an
    absolute path); anything else raises ValueError, so a typo stops the start
    instead of silently using another file.
    """
    text = (url or "").strip()
    for prefix in _URL_PREFIXES:
        if text.startswith(prefix) and len(text) > len(prefix):
            return text[len(prefix):]
    raise ValueError(
        f"WELC_DATABASE_URL {url!r} is not a SQLite URL; use "
        "sqlite+aiosqlite:///relative/path.db or sqlite+aiosqlite:////absolute/path.db"
    )


async def get_db_path():
    global DB_PATH
    if DB_PATH:
        return DB_PATH
    from app.config import settings
    path = db_path_from_url(settings.database_url)
    # Ensure directory exists
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    DB_PATH = path
    return path

async def get_db():
    from app.config import settings
    path = await get_db_path()
    # The busy timeout bounds how long a request waits for another writer.
    # It stays below the shortest client timeout (the Linux shipper waits
    # 10 s), so a busy database answers 503 before the client gives up.
    db = await aiosqlite.connect(path, timeout=settings.db_busy_timeout)
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA journal_mode=WAL")
    await db.execute("PRAGMA foreign_keys=ON")
    await db.execute(f"PRAGMA journal_size_limit={JOURNAL_SIZE_LIMIT_BYTES}")
    return db

def _prepare_upgrade(path: str) -> int:
    """Read the stored schema version and back up before a migration.

    Returns the version found (0 for a new or never-stamped database).  When
    an existing database is older than SCHEMA_VERSION, a compact copy is
    written to ``<db>.pre-<SCHEMA_VERSION>`` first (skipped when that file
    already exists).  A failed backup is logged and does not stop the start:
    the migrations are additive, and refusing to start would stop collection.
    """
    if not os.path.exists(path):
        return 0
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        has_events = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'events'"
        ).fetchone() is not None
        if has_events and version < SCHEMA_VERSION:
            target = f"{path}.pre-{SCHEMA_VERSION}"
            if os.path.exists(target):
                logger.info("Database backup %s already exists; not replacing it", target)
            else:
                try:
                    conn.execute("VACUUM INTO ?", (target,))
                    logger.warning(
                        "Database schema %s -> %s: wrote a backup of the database to %s "
                        "before migrating. Delete it once the upgrade is confirmed.",
                        version, SCHEMA_VERSION, target,
                    )
                except sqlite3.Error as exc:
                    logger.error(
                        "Could not back up the database to %s before migrating: %s",
                        target, exc,
                    )
        return version
    finally:
        conn.close()


async def init_db():
    path = await get_db_path()
    found_version = await asyncio.to_thread(_prepare_upgrade, path)
    if found_version > SCHEMA_VERSION:
        logger.warning(
            "Database schema version %s is newer than this build's %s (a newer "
            "build has run on it); continuing, since all migrations are additive.",
            found_version, SCHEMA_VERSION,
        )
    db = await get_db()
    try:
        await db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_computer TEXT NOT NULL,
                channel TEXT,
                event_id INTEGER,
                provider_name TEXT,
                timestamp TEXT,
                raw_json TEXT,
                parsed_json TEXT,
                level TEXT,
                keywords TEXT,
                computer_name TEXT,
                user_sid TEXT,
                process_id INTEGER,
                thread_id INTEGER,
                correlation_id TEXT,
                message TEXT,
                source_type TEXT DEFAULT 'windows',
                os TEXT,
                created_at TEXT DEFAULT (datetime('now'))
            );

            CREATE INDEX IF NOT EXISTS idx_events_source_computer ON events(source_computer);
            CREATE INDEX IF NOT EXISTS idx_events_channel ON events(channel);
            CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);
            CREATE INDEX IF NOT EXISTS idx_events_level ON events(level);
            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);

            CREATE TABLE IF NOT EXISTS computers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname TEXT UNIQUE NOT NULL,
                ip_address TEXT,
                last_seen TEXT,
                os_version TEXT,
                forwarding_method TEXT DEFAULT 'http',
                sysmon_version TEXT,
                os TEXT,
                created_at TEXT DEFAULT (datetime('now')),
                updated_at TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS subscriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                query TEXT,
                computers TEXT,
                enabled INTEGER DEFAULT 1,
                created_at TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER REFERENCES events(id),
                finding_type TEXT,
                severity TEXT DEFAULT 'info',
                title TEXT,
                description TEXT,
                evidence_ids TEXT,
                ai_analysis TEXT,
                model_used TEXT,
                created_at TEXT DEFAULT (datetime('now')),
                status TEXT DEFAULT 'open',
                acknowledged_at TEXT,
                acknowledged_note TEXT,
                updated_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_findings_event_id ON findings(event_id);

            CREATE TABLE IF NOT EXISTS llm_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider TEXT DEFAULT 'openai',
                endpoint_url TEXT,
                api_key_encrypted TEXT,
                model_name TEXT DEFAULT 'gpt-4o-mini',
                enabled INTEGER DEFAULT 0,
                created_at TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                value TEXT NOT NULL,
                type TEXT NOT NULL DEFAULT 'domain',
                description TEXT,
                source TEXT DEFAULT 'manual',
                severity TEXT DEFAULT 'high',
                active INTEGER DEFAULT 1,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value, type);
            CREATE INDEX IF NOT EXISTS idx_iocs_active ON iocs(active);

            -- One row per (ioc, source_computer, window) hit so the matcher can
            -- throttle: a single IOC firing on one box at most once per
            -- IOC_CHECK_INTERVAL window.
            CREATE TABLE IF NOT EXISTS ioc_matches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_id INTEGER NOT NULL REFERENCES iocs(id),
                event_id INTEGER,
                source_computer TEXT,
                observed_at TEXT,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE INDEX IF NOT EXISTS idx_ioc_matches_ioc ON ioc_matches(ioc_id);
            CREATE INDEX IF NOT EXISTS idx_ioc_matches_created ON ioc_matches(created_at);
        """)

        # --- Idempotent migrations for existing databases -------------------
        # Add source_type/os to events for Linux (journald/snoopy) sources.
        # SQLite's ADD COLUMN is cheap and safe; guard with a pragma check.
        events_cols = {row["name"] for row in (await (await db.execute("PRAGMA table_info(events)")).fetchall())}
        if "source_type" not in events_cols:
            await db.execute("ALTER TABLE events ADD COLUMN source_type TEXT DEFAULT 'windows'")
        if "os" not in events_cols:
            await db.execute("ALTER TABLE events ADD COLUMN os TEXT")
        # Always ensure the index exists (fresh DBs get the column in the CREATE
        # TABLE above; migrated DBs get it here, after the ALTER above).
        await db.execute("CREATE INDEX IF NOT EXISTS idx_events_source_type ON events(source_type)")

        computers_cols = {row["name"] for row in (await (await db.execute("PRAGMA table_info(computers)")).fetchall())}
        if "os" not in computers_cols:
            await db.execute("ALTER TABLE computers ADD COLUMN os TEXT")

        # Finding lifecycle (status, acknowledgement, audit timestamp).
        await apply_finding_migrations(db)

        # Reserve the sensor data model (observer/subject) and promote
        # category/event_type out of parsed_json into filterable columns.
        await apply_sensor_migrations(db)

        # Benign baseline rules + the historical tag columns.  Tag-only: the
        # rule engine never drops, hides, or deletes events.
        await apply_benign_migrations(db)
        await apply_benign_glob_migration(db)

        # Normalized event time and evidence class (backfilled in the
        # background after startup, see housekeeping.backfill_event_time).
        await apply_event_time_migrations(db)

        # Grouping key for the grouped view, and the search index (schema 3).
        await apply_group_search_migrations(db)
        # Append-only triage history with its hash chain (app.history).
        await apply_history_migrations(db)
        await apply_ioc_soft_delete(db)
        # Per-machine ingest keys (the ingest accept list).
        await apply_ingest_key_migrations(db)

        await db.commit()
        if found_version < SCHEMA_VERSION:
            await db.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)}")
            logger.info("Database schema version set to %s (was %s)", SCHEMA_VERSION, found_version)

        # Load the ingest-key snapshot for authentication and redaction.
        from app import ingest_keys

        await ingest_keys.refresh(db)

        # Appends history rows in its own transaction, so it runs after every
        # migration above has committed.
        await apply_history_startup(db)
    finally:
        await db.close()


# --- Finding lifecycle ------------------------------------------------------
# status is one of open / acknowledged / resolved / false_positive. The
# acknowledgement columns are populated for the three non-open states; open
# rows keep them NULL so reopening is a clean transition. updated_at is a
# general "last touched" marker for API consumers.
_FINDING_COLUMNS = (
    ("status", "TEXT DEFAULT 'open'"),
    ("acknowledged_at", "TEXT"),
    ("acknowledged_note", "TEXT"),
    ("updated_at", "TEXT"),
)


async def apply_finding_migrations(db):
    """Idempotently add the finding lifecycle columns and status index.

    SQLite cannot add a column that already exists, so each ALTER is guarded
    by PRAGMA table_info. ADD COLUMN with a constant DEFAULT populates legacy
    rows, and the guarded UPDATE catches rows that were inserted as NULL
    before the constraint existed. The whole function is safe to run on every
    startup (and repeatedly in one process).
    """
    rows = await (await db.execute("PRAGMA table_info(findings)")).fetchall()
    existing = {row[1] for row in rows}  # row[1] is the column name
    for name, decl in _FINDING_COLUMNS:
        if name not in existing:
            await db.execute(f"ALTER TABLE findings ADD COLUMN {name} {decl}")

    await db.execute("CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)")

    # One-time backfill; steady-state startups are read-only.
    row = await (await db.execute(
        "SELECT COUNT(*) FROM findings WHERE status IS NULL"
    )).fetchone()
    if row and row[0]:
        await db.execute("UPDATE findings SET status = 'open' WHERE status IS NULL")

    await db.commit()


# --- Sensor-ready reservations ---------------------------------------------
# See docs/SENSOR-CONTRACT.md. All four columns are nullable on purpose: a
# sensor observes many subjects, and legacy rows predate the fields.
# source_computer stays NOT NULL for backward compatibility; sensors put their
# own identity there by convention and also set observer explicitly.
_SENSOR_EVENT_COLUMNS = (
    ("observer", "TEXT"),      # identity of the observing sensor/collector
    ("subject", "TEXT"),       # observed entity (host, subnet, endpoint)
    ("category", "TEXT"),      # promoted from parsed_json for filtering
    ("event_type", "TEXT"),    # promoted from parsed_json for filtering
)

_SENSOR_EVENT_INDEXES = (
    ("idx_events_observer", "observer"),
    ("idx_events_subject", "subject"),
    ("idx_events_category", "category"),
    ("idx_events_event_type", "event_type"),
    ("idx_events_source_type", "source_type"),
)


async def apply_sensor_migrations(db):
    """Idempotently reserve observer/subject and promote category/event_type.

    Runs on every startup, on fresh and existing databases alike. Each
    ALTER TABLE is guarded by PRAGMA table_info because SQLite fails on a
    duplicate ADD COLUMN; indexes use IF NOT EXISTS. The legacy backfill only
    runs while NULL rows exist, so steady-state startups are read-only.

    Called from init_db() after the base tables are created. Commits its own
    work so it is also safe to call standalone.
    """
    rows = await (await db.execute("PRAGMA table_info(events)")).fetchall()
    existing = {row[1] for row in rows}  # row[1] is the column name
    for name, decl in _SENSOR_EVENT_COLUMNS:
        if name not in existing:
            await db.execute(f"ALTER TABLE events ADD COLUMN {name} {decl}")

    for index_name, column in _SENSOR_EVENT_INDEXES:
        await db.execute(
            f"CREATE INDEX IF NOT EXISTS {index_name} ON events({column})"
        )

    # One-time backfill for rows written before the reservation. Guarded so a
    # normal restart does not rewrite the entire table.
    row = await (await db.execute(
        "SELECT COUNT(*) FROM events WHERE observer IS NULL OR subject IS NULL"
    )).fetchone()
    if row and row[0]:
        await db.execute(
            "UPDATE events SET observer = source_computer WHERE observer IS NULL"
        )
        await db.execute(
            "UPDATE events SET subject = source_computer WHERE subject IS NULL"
        )

    await db.commit()


# --- Benign baseline rules --------------------------------------------------
# A rule is an operator-reviewed pattern.  Matching tags events/findings with
# benign_rule_id; nothing here deletes or suppresses a row.  The tag columns
# deliberately have no FOREIGN KEY so deleting (revoking) a rule leaves the
# historical tags intact, as documented in docs/BENIGN-RULES.md.
_BENIGN_RULE_SQL = """
CREATE TABLE IF NOT EXISTS benign_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    note TEXT,
    match_json TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'computer',
    computer TEXT,
    mode TEXT NOT NULL DEFAULT 'shadow',
    shadow_until TEXT,
    expires_at TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now')),
    created_by TEXT,
    match_count INTEGER NOT NULL DEFAULT 0,
    last_matched_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_benign_rules_enabled ON benign_rules(enabled);
CREATE INDEX IF NOT EXISTS idx_benign_rules_scope ON benign_rules(scope);
CREATE INDEX IF NOT EXISTS idx_benign_rules_mode ON benign_rules(mode);
"""

_BENIGN_TAG_TABLES = ("events", "findings")


async def apply_benign_migrations(db):
    """Idempotently create benign_rules and add the tag columns/indexes.

    Safe to run on every startup and repeatedly in one process.  Existing
    rows keep NULL benign_rule_id (``ALTER TABLE ... ADD COLUMN`` with no
    default), which is the required "not tagged" state.
    """
    await db.executescript(_BENIGN_RULE_SQL)

    for table in _BENIGN_TAG_TABLES:
        rows = await (await db.execute(f"PRAGMA table_info({table})")).fetchall()
        existing = {row[1] for row in rows}  # row[1] is the column name
        if "benign_rule_id" not in existing:
            await db.execute(
                f"ALTER TABLE {table} ADD COLUMN benign_rule_id INTEGER"
            )
        await db.execute(
            f"CREATE INDEX IF NOT EXISTS idx_{table}_benign_rule_id "
            f"ON {table}(benign_rule_id)"
        )

    await db.commit()


# --- Event time and evidence class --------------------------------------------
# ts_utc: the sender's event time in one fixed-width UTC format (see
# app.eventtime), so it sorts and compares correctly as text.
# evidence_class: "evidence" or "standard" (see noise_filter.evidence_class),
# which decides the retention tier together with the level.
# Rows written before this migration, or by an older build after a rollback,
# keep NULL until the startup backfill reaches them; retention treats NULL
# as the long tier.
_EVENT_TIME_COLUMNS = (
    ("ts_utc", "TEXT"),
    ("evidence_class", "TEXT"),
)

_EVENT_TIME_INDEXES = (
    ("idx_events_ts_utc", "ts_utc"),
    ("idx_events_host_ts", "source_computer, ts_utc"),
    ("idx_events_host_created", "source_computer, created_at"),
)


async def apply_event_time_migrations(db):
    """Idempotently add ts_utc / evidence_class and their indexes."""
    rows = await (await db.execute("PRAGMA table_info(events)")).fetchall()
    existing = {row[1] for row in rows}
    for name, decl in _EVENT_TIME_COLUMNS:
        if name not in existing:
            await db.execute(f"ALTER TABLE events ADD COLUMN {name} {decl}")
    for index_name, columns in _EVENT_TIME_INDEXES:
        await db.execute(f"CREATE INDEX IF NOT EXISTS {index_name} ON events({columns})")
    await db.commit()


# --- Benign image_path globs: "*" became one path segment --------------------
# Before, "*" in image_path matched across path separators.  Now "*" stays
# within one segment and "**" crosses segments.  A one-time rewrite of every
# run of "*" in stored image_path patterns to "**" keeps each existing rule
# matching exactly the same paths; an older build reads "**" the same way.
# A marker in app_settings makes it run once.
_BENIGN_GLOB_MARKER = "migration.benign_image_path_globstar"


async def apply_benign_glob_migration(db):
    """Rewrite "*" to "**" in stored benign image_path patterns, once."""
    done = await (await db.execute(
        "SELECT 1 FROM app_settings WHERE key = ?", (_BENIGN_GLOB_MARKER,)
    )).fetchone()
    if done:
        return
    rows = await (await db.execute("SELECT id, match_json FROM benign_rules ORDER BY id")).fetchall()
    for row in rows:
        try:
            match = json.loads(row[1])
        except (TypeError, ValueError):
            continue
        image = match.get("image_path") if isinstance(match, dict) else None
        if not isinstance(image, str):
            continue
        rewritten = re.sub(r"\*+", "**", image)
        if rewritten == image:
            continue
        match["image_path"] = rewritten
        await db.execute(
            "UPDATE benign_rules SET match_json = ? WHERE id = ?",
            (json.dumps(match, ensure_ascii=False), row[0]),
        )
        logger.warning(
            "Benign rule %s: image_path %r rewritten as %r so it keeps matching the "
            "same paths ('*' now stays within one path segment, '**' crosses them)",
            row[0], image, rewritten,
        )
    await db.execute(
        "INSERT INTO app_settings (key, value) VALUES (?, '1') "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (_BENIGN_GLOB_MARKER,),
    )
    await db.commit()


# --- Grouped view and search index (schema 3) ---------------------------------
# group_key: app.grouping.group_key of the row.  '' marks a row that is never
# grouped, NULL one the background pass has not reached yet (rows from before
# this schema, or written by an older build after a rollback).  The index is
# time-first, so inserts and purges append to it, and it covers the grouped
# aggregate (window, key, benign rule).  The search index is created by
# app.search after its startup probe; nothing in the database maintains it.
async def apply_group_search_migrations(db):
    """Idempotently add group_key, its index and the search index."""
    rows = await (await db.execute("PRAGMA table_info(events)")).fetchall()
    if "group_key" not in {row[1] for row in rows}:
        await db.execute("ALTER TABLE events ADD COLUMN group_key TEXT")
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_ts_group "
        "ON events(ts_utc, group_key, benign_rule_id)"
    )
    await db.commit()
    from app import search

    await search.prepare(db)


# --- Triage history ----------------------------------------------------------
# finding_history and benign_rule_versions, append-only and hash-chained.
# Their schema and guards live in app.history (the reason they have no
# foreign keys is written there).  The previous build ignores them, and the
# columns below.  benign_rules.version is the rule's current version number;
# the tag stamp on events and findings records the version and the mode
# ("shadow" or "active") of the rule that tagged the row, at tag time.  The
# stamp columns are nullable with no backfill and no index: NULL means
# tagged before the upgrade, or by an older build.
_HISTORY_COLUMNS = (
    ("benign_rules", "version", "INTEGER NOT NULL DEFAULT 1"),
    ("events", "benign_rule_version", "INTEGER"),
    ("events", "benign_mode", "TEXT"),
    ("findings", "benign_rule_version", "INTEGER"),
    ("findings", "benign_mode", "TEXT"),
)


async def apply_history_migrations(db):
    """Idempotently create the history tables, their guards and columns."""
    from app import history

    for table, name, decl in _HISTORY_COLUMNS:
        rows = await (await db.execute(f"PRAGMA table_info({table})")).fetchall()
        if name not in {row[1] for row in rows}:
            await db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    await history.create_schema(db)
    await db.commit()


async def apply_history_startup(db):
    """Chain id and published heads, after the migrations committed."""
    from app import history

    await history.startup(db)


# --- IOC soft delete -----------------------------------------------------------
# Deleting an indicator sets active = 0 and deleted_at together, and keeps
# its ioc_matches (ioc_matches.ioc_id references iocs, so a hard delete
# would have to drop them).  active = 0 is what keeps a deleted indicator
# from matching under the previous build after a rollback, which reads only
# active.  That build shows it as a disabled indicator and can enable it
# again: a row with deleted_at set and active = 1 is therefore taken as the
# operator's last word and restored at startup.

async def apply_ioc_soft_delete(db):
    """Add iocs.deleted_at, and restore indicators an older build re-enabled."""
    rows = await (await db.execute("PRAGMA table_info(iocs)")).fetchall()
    if "deleted_at" not in {row[1] for row in rows}:
        await db.execute("ALTER TABLE iocs ADD COLUMN deleted_at TEXT")
    revived = await (await db.execute(
        "SELECT id, value, type FROM iocs WHERE deleted_at IS NOT NULL AND active = 1"
    )).fetchall()
    for row in revived:
        logger.warning(
            "IOC %s (%r, %s) was deleted, then enabled again by an older build; "
            "it is restored as an active indicator", row[0], row[1], row[2],
        )
    if revived:
        await db.execute("UPDATE iocs SET deleted_at = NULL WHERE deleted_at IS NOT NULL AND active = 1")
    await db.commit()


# --- Per-machine ingest keys ---------------------------------------------------
# One row per accepted ingest key.  The key is stored in clear because the
# admin UI lists keys and reveals them on demand, and ingest compares the
# presented bearer token directly.  computer is filled on first use (NULL
# until then); created_at / last_used_at are SQLite UTC text like the other
# tables.  No foreign keys, so deleting a key revokes it without touching
# events or computers.
_INGEST_KEY_SQL = """
CREATE TABLE IF NOT EXISTS ingest_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL UNIQUE,
    computer TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    last_used_at TEXT
);
"""


async def apply_ingest_key_migrations(db):
    """Idempotently create the per-machine ingest-key accept list."""
    await db.executescript(_INGEST_KEY_SQL)
    await db.commit()

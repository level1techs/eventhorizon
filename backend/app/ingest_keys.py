"""Per-machine ingest keys (the ingest accept list).

Rows live in the ``ingest_keys`` table.  This module keeps an in-process
snapshot of ``id -> token`` so ingest authentication does not open a database
connection on every request and secret redaction can include the keys
synchronously.  The snapshot is loaded by ``init_db()`` and updated after each
create/delete through the admin API; the collector runs a single uvicorn
worker, so there is no cross-process cache to coordinate.  Editing the table
directly while the collector runs requires a restart to take effect.
"""
from __future__ import annotations

import logging
import secrets

logger = logging.getLogger(__name__)

TOKEN_PREFIX = "ehk_"
TOKEN_BYTES = 32

# id -> token for every accepted key.  Replaced as a whole by refresh().
_TOKENS: dict[int, str] = {}


def generate_token() -> str:
    """A new key value: ``ehk_`` plus URL-safe random.

    The characters (letters, digits, ``-``, ``_``) are accepted by
    app.helper_inputs.require_embeddable_token, so a key can be embedded in
    the generated Linux script and written to the shipper env file.
    """
    return TOKEN_PREFIX + secrets.token_urlsafe(TOKEN_BYTES)


def _safe_eq(left: str, right: str) -> bool:
    try:
        return secrets.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
    except UnicodeEncodeError:
        return False


async def refresh(db) -> None:
    """Reload the snapshot from ``ingest_keys`` (called after migrations)."""
    rows = await (await db.execute("SELECT id, token FROM ingest_keys")).fetchall()
    loaded = {int(row[0]): str(row[1]) for row in rows}
    _TOKENS.clear()
    _TOKENS.update(loaded)


def any_keys() -> bool:
    """True when at least one accepted key exists."""
    return bool(_TOKENS)


def match(value: str) -> int | None:
    """Return the id of the key equal to ``value``, or None.

    Every accepted key is compared in constant time, mirroring
    auth._secure_eq.  The table is small; there is no index-based shortcut
    that would vary the comparison.
    """
    if not value:
        return None
    for key_id, token in list(_TOKENS.items()):
        if _safe_eq(value, token):
            return key_id
    return None


def tokens() -> list[str]:
    """Every accepted key value, for secret redaction."""
    return list(_TOKENS.values())


def _record(row) -> dict:
    return {
        "id": int(row["id"]),
        "key": str(row["token"]),
        "computer": row["computer"],
        "created_at": row["created_at"],
        "last_used_at": row["last_used_at"],
    }


async def list_keys(db) -> list[dict]:
    """All accepted keys, newest first, with their plaintext value."""
    rows = await (await db.execute(
        """SELECT id, token, computer, created_at, last_used_at
           FROM ingest_keys ORDER BY id DESC"""
    )).fetchall()
    return [_record(row) for row in rows]


async def create(db) -> dict:
    """Mint and store a new accepted key; returns its API record."""
    token = generate_token()
    cursor = await db.execute(
        "INSERT INTO ingest_keys (token) VALUES (?)", (token,)
    )
    await db.commit()
    key_id = int(cursor.lastrowid)
    _TOKENS[key_id] = token
    row = await (await db.execute(
        """SELECT id, token, computer, created_at, last_used_at
           FROM ingest_keys WHERE id = ?""",
        (key_id,),
    )).fetchone()
    return _record(row)


async def delete(db, key_id: int) -> bool:
    """Remove a key immediately; True when a row was deleted."""
    cursor = await db.execute("DELETE FROM ingest_keys WHERE id = ?", (key_id,))
    await db.commit()
    if cursor.rowcount == 0:
        return False
    _TOKENS.pop(key_id, None)
    return True


async def record_use(key_id: int | None, computer: str) -> None:
    """Record which machine used a key and a throttled last-used time.

    First use wins: ``computer`` is set only while it is NULL.  The write is
    skipped while ``last_used_at`` is newer than one minute, so a busy
    shipper does not turn every batch into an extra key-row write.  Best
    effort: a failure here is logged and never fails ingest.
    """
    if not key_id or not computer:
        return
    from app.database import get_db

    try:
        db = await get_db()
        try:
            await db.execute(
                """UPDATE ingest_keys
                      SET computer = COALESCE(computer, ?),
                          last_used_at = datetime('now')
                    WHERE id = ?
                      AND (computer IS NULL OR last_used_at IS NULL
                           OR last_used_at < datetime('now', '-1 minute'))""",
                (computer, key_id),
            )
            await db.commit()
        finally:
            await db.close()
    except Exception:  # noqa: BLE001 - key accounting must not fail ingest
        logger.warning("Could not record ingest key %s use", key_id, exc_info=True)

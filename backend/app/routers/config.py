import asyncio
import hashlib
import logging
import os
import re
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

import aiosqlite
import httpx
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse

from app import auth, history, ingest_keys, search, tlsutil, wefcert
from app.config import env_llm_api_key, env_llm_defaults, env_retention_defaults, settings
from app.database import db_path_from_url, get_db
from app.bodylimit import MAX_BATCH_BYTES
from app.endpoint import configured_address
from app.helper_inputs import require_embeddable_token
from app.linux_helper import generate_linux_script, get_instructions as get_linux_instructions
from app.laptop_helper import (
    generate_laptop_script,
    get_instructions as get_laptop_instructions,
)
from app.models import StatsResponse
from app.timeutil import iso_utc
from app.windows_helper import (
    DEFAULT_FORWARDER,
    FORWARDER_NAMES,
    generate_windows_script,
    get_capture_step,
    get_forwarder_step,
    get_instructions as get_windows_instructions,
    get_verify_step,
    normalize_forwarder,
    normalize_profile,
)

logger = logging.getLogger(__name__)
router = APIRouter()
_start_time = time.time()

# Labels in a hostname: alphanumeric, with hyphens only in the middle. A
# trailing dot (DNS root) and empty labels are intentionally rejected: this
# value becomes the certificate CN and OpenWEC's machine identity.
_HOSTNAME_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _valid_dns_hostname(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    return all(_HOSTNAME_LABEL.match(label) for label in value.split("."))


def _db_size_bytes() -> int:
    """Total size of the SQLite database on disk: the main file plus its
    write-ahead log and shared-memory files (SQLite appends -wal and -shm)."""
    try:
        path = db_path_from_url(settings.database_url)
    except ValueError:
        return 0
    total = 0
    for candidate in (path, path + "-wal", path + "-shm"):
        try:
            total += Path(candidate).stat().st_size
        except OSError:
            continue
    return total


async def _get_setting(db, key: str, default: str = "") -> str:
    row = await (await db.execute(
        "SELECT value FROM app_settings WHERE key = ?", (key,)
    )).fetchone()
    return row["value"] if row else default


async def _set_setting(db, key: str, value: str) -> None:
    await db.execute(
        """INSERT INTO app_settings (key, value) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
        (key, value),
    )


def _normalize_timezone(value: str) -> str:
    """Validate a tz name against the platform's zoneinfo; fallback UTC."""
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(value)
        return value
    except Exception:
        return "UTC"


# ---------------------------------------------------------------------------
# LLM overrides: the DB row is a set of overrides on top of the .env defaults.
# An empty/NULL column means "no override"; the effective value falls back to
# the immutable environment defaults captured at import time.
# ---------------------------------------------------------------------------

_UNSET = object()


async def _read_llm_override(db) -> dict | None:
    """Read the GUI override row; return None when it does not exist."""
    try:
        row = await (await db.execute(
            "SELECT endpoint_url, api_key_encrypted, model_name, enabled "
            "FROM llm_config WHERE id = 1"
        )).fetchone()
    except Exception as exc:
        logger.warning("Could not read llm_config: %s", exc)
        return None
    if row is None:
        return None
    return {
        "endpoint": row["endpoint_url"] or "",
        "model": row["model_name"] or "",
        "api_key": row["api_key_encrypted"] or "",
        "enabled": None if row["enabled"] is None else bool(row["enabled"]),
    }


def _resolve_llm(override: dict | None) -> dict:
    """Compute the effective LLM configuration from overrides + env defaults."""
    defaults = env_llm_defaults()
    override = override or {}
    enabled_override = override.get("enabled")

    endpoint = (override.get("endpoint") or defaults["endpoint"] or "").strip()
    model = (override.get("model") or defaults["model"] or "").strip()
    api_key = override.get("api_key") or env_llm_api_key()
    enabled = bool(enabled_override) if enabled_override is not None else defaults["enabled"]

    has_override = bool(
        override.get("endpoint")
        or override.get("model")
        or override.get("api_key")
        or enabled_override is not None
    )
    if has_override:
        source = "gui"
    elif defaults["endpoint_set"] or defaults["model_set"] or defaults["enabled"]:
        source = "env"
    else:
        source = "unset"

    return {
        "endpoint": endpoint,
        "model": model,
        "api_key": api_key,
        "enabled": enabled,
        "source": source,
        "defaults": defaults,
    }


def _apply_llm(state: dict) -> None:
    """Publish the effective values for the rest of the app (analysis, etc.)."""
    settings.llm_endpoint = state["endpoint"]
    settings.llm_model = state["model"]
    settings.llm_api_key = state["api_key"]
    settings.llm_enabled = state["enabled"]


def _llm_public(state: dict) -> dict:
    return {
        # Contract shape.
        "endpoint": state["endpoint"],
        "model": state["model"],
        "enabled": state["enabled"],
        "source": state["source"],
        "defaults": state["defaults"],
        "api_key_set": bool(state["api_key"]),
        # Legacy aliases kept for older UI builds.
        "provider": "openai_compatible",
        "endpoint_url": state["endpoint"],
        "model_name": state["model"],
    }


async def load_llm_overrides() -> dict:
    """Load the DB override row and apply the effective config to settings.

    Called at startup by ``main.lifespan`` and before config reads/writes.
    """
    db = await get_db()
    try:
        override = await _read_llm_override(db)
    finally:
        await db.close()
    state = _resolve_llm(override)
    _apply_llm(state)
    return state


# ---------------------------------------------------------------------------
# Retention: GUI values persist in app_settings and override the environment
# defaults (WELC_INFO_RETENTION_DAYS / WELC_IMPORTANT_RETENTION_DAYS) until
# they are cleared with an empty string.
# ---------------------------------------------------------------------------
_RETENTION_KEYS = {
    "raw_days": "retention.raw_days",
    "important_days": "retention.important_days",
}
_MAX_RETENTION_DAYS = 36500


async def _read_retention_overrides(db) -> dict:
    overrides = {}
    for name, key in _RETENTION_KEYS.items():
        value = await _get_setting(db, key, "")
        try:
            days = int(value)
        except (TypeError, ValueError):
            continue
        if 0 < days <= _MAX_RETENTION_DAYS:
            overrides[name] = days
    return overrides


def _apply_retention(overrides: dict) -> dict:
    """Publish the effective retention windows; returns the public view."""
    defaults = env_retention_defaults()
    raw_days = overrides.get("raw_days", defaults["raw_days"])
    important_days = overrides.get("important_days", defaults["important_days"])
    settings.info_retention_days = raw_days
    settings.important_retention_days = important_days
    return {
        "raw_days": raw_days,
        "important_days": important_days,
        "source": "gui" if overrides else "env",
        "defaults": defaults,
    }


async def load_retention_overrides() -> dict:
    """Apply GUI retention from app_settings; called at startup."""
    db = await get_db()
    try:
        overrides = await _read_retention_overrides(db)
    finally:
        await db.close()
    return _apply_retention(overrides)


def _present(container: dict, *keys):
    """Return the first present key's value, or _UNSET."""
    for key in keys:
        if key in container:
            return container[key]
    return _UNSET


def _coerce_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _checked_llm_endpoint(value: str) -> str:
    """An LLM base URL to store: empty (clears it) or an http(s) URL with a host.

    Credentials do not belong in the URL (use the API key field), so a URL
    with a user name or password is refused too.
    """
    text = (value or "").strip()
    if not text:
        return ""
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        raise HTTPException(
            status_code=400,
            detail="The LLM endpoint must be an http(s) URL such as http://192.0.2.10:8080/v1",
        )
    return text


def _public_url(request: Request) -> str:  # noqa: ARG001 - call sites pass the request
    """The configured WELC_PUBLIC_URL, or '' when unset; never derived from the request."""
    return (settings.public_url or "").strip().rstrip("/")


@router.get(
    "/config",
    summary="Get Config",
    description=(
        "Return the effective configuration. LLM values are the result of DB "
        "overrides layered on the .env defaults; `llm.source` is `gui` when a "
        "DB override is active, `env` when the value comes from the "
        "environment, and `unset` when no LLM endpoint is configured. Secrets "
        "are reported as boolean `*_set` flags only."
    ),
)
async def get_config(request: Request):
    db = await get_db()
    try:
        # Restore the display timezone from app_settings (UI-changeable),
        # falling back to the env default.
        try:
            tz = await _get_setting(db, "timezone", settings.timezone)
            settings.timezone = _normalize_timezone(tz)
        except Exception as exc:
            logger.warning("Could not restore timezone from DB: %s", exc)

        override = await _read_llm_override(db)
        retention = _apply_retention(await _read_retention_overrides(db))
    finally:
        await db.close()

    state = _resolve_llm(override)
    _apply_llm(state)

    return {
        "version": settings.version,
        "hostname": settings.hostname,
        "public_url": _public_url(request),
        "auth": auth.state(),
        "llm": _llm_public(state),
        # Retention contract: housekeeping honours exactly these two windows.
        # raw_days is the short tier (routine informational events);
        # important_days the long tier (evidence-class and warning-or-higher
        # events), never shorter than raw_days.  Events behind open or
        # acknowledged findings are held.  There is no retention for findings
        # or AI analyses.  `source` is "gui" while a GUI value overrides the
        # environment defaults in `defaults`.
        "retention": retention,
        "timezone": settings.timezone,
        "ingest_token_set": bool(settings.ingest_token),
        # The UI links to /docs only when it is served (WELC_API_DOCS).
        "api_docs_enabled": bool(settings.api_docs),
        "tls": await asyncio.to_thread(tlsutil.tls_status),
        # ---- Legacy flat aliases (non-secret) -----------------------------
        "llm_endpoint": state["endpoint"],
        "llm_model": state["model"],
        "llm_enabled": state["enabled"],
        "event_retention_days": settings.info_retention_days,
        "ingest": {
            "token_set": bool(settings.ingest_token),
            "max_event_bytes": 1048576,
            "max_batch_bytes": MAX_BATCH_BYTES,
        },
        "component": {
            "version": settings.version,
            "uptime_seconds": round(time.time() - _start_time, 1),
            "db_size_bytes": _db_size_bytes(),
            "db_path": settings.database_url,
        },
    }


@router.put(
    "/config",
    summary="Update Config",
    description=(
        "Update configuration. Accepts both flat (`llm_endpoint`, ...) and "
        "nested (`llm`, `retention`) shapes. LLM override semantics: a missing "
        "key or null leaves the value unchanged; an empty string deletes the "
        "DB override so the value reverts to the .env default; any other value "
        "is stored as a DB override. `llm.enabled` follows the same rule: "
        "`true`/`false` store a boolean override and `\"\"` clears it."
    ),
)
async def update_config(payload: dict):
    llm_nested = payload.get("llm") if isinstance(payload.get("llm"), dict) else {}
    retention = payload.get("retention") if isinstance(payload.get("retention"), dict) else {}

    # Resolve LLM fields. Nested wins over flat when both are supplied.
    updates: dict = {}

    endpoint = _present(llm_nested, "endpoint", "endpoint_url")
    if endpoint is _UNSET:
        endpoint = _present(payload, "llm_endpoint")
    if endpoint is not _UNSET and endpoint is not None:
        updates["endpoint"] = _checked_llm_endpoint(str(endpoint))

    model = _present(llm_nested, "model", "model_name")
    if model is _UNSET:
        model = _present(payload, "llm_model")
    if model is not _UNSET and model is not None:
        updates["model"] = str(model).strip()

    api_key = _present(llm_nested, "api_key")
    if api_key is _UNSET:
        api_key = _present(payload, "llm_api_key")
    if api_key is not _UNSET and api_key is not None:
        updates["api_key"] = str(api_key)

    enabled = _present(llm_nested, "enabled")
    if enabled is _UNSET:
        enabled = _present(payload, "llm_enabled")
    if enabled is not _UNSET and enabled is not None:
        if isinstance(enabled, str) and not enabled.strip():
            # An empty string clears the boolean override, matching the string
            # fields: the effective value falls back to the environment
            # default instead of being stuck at the last GUI value.
            updates["enabled"] = None
        else:
            updates["enabled"] = _coerce_bool(enabled)

    # Retention: a number stores a GUI override (persisted, it survives
    # restarts), "" clears it (back to the environment default), a missing
    # key or null leaves it unchanged.  Invalid values are ignored.
    retention_updates: dict = {}
    raw_days = _present(retention, "raw_days")
    if raw_days is _UNSET:
        raw_days = _present(payload, "event_retention_days")
    important_days = _present(retention, "important_days")
    for name, value in (("raw_days", raw_days), ("important_days", important_days)):
        if value is _UNSET or value is None:
            continue
        if isinstance(value, str) and not value.strip():
            retention_updates[name] = None
            continue
        try:
            days = int(value)
        except (TypeError, ValueError):
            logger.warning("Ignoring invalid retention.%s=%r", name, value)
            continue
        if 0 < days <= _MAX_RETENTION_DAYS:
            retention_updates[name] = days
        else:
            logger.warning("Ignoring out-of-range retention.%s=%r", name, value)

    # Timezone (UI-changeable, persisted in app_settings).
    tz_provided = payload.get("timezone") is not None
    if not tz_provided and isinstance(payload.get("display"), dict):
        tz_provided = bool(payload["display"].get("timezone"))
    if payload.get("timezone") is not None:
        settings.timezone = _normalize_timezone(str(payload["timezone"]))
    if isinstance(payload.get("display"), dict) and payload["display"].get("timezone"):
        settings.timezone = _normalize_timezone(str(payload["display"]["timezone"]))

    # Merge the updates into the override row and persist. Empty strings mean
    # "delete this override" and are stored as NULL.
    merged = {"endpoint": "", "model": "", "api_key": "", "enabled": None}
    db = await get_db()
    try:
        current = await _read_llm_override(db)
        if current:
            merged.update(current)
        for key, value in updates.items():
            merged[key] = value

        try:
            existing = await (await db.execute(
                "SELECT id FROM llm_config WHERE id = 1"
            )).fetchone()
            values = (
                merged["endpoint"] or None,
                merged["api_key"] or None,
                merged["model"] or None,
                None if merged["enabled"] is None else (1 if merged["enabled"] else 0),
            )
            if existing is None:
                await db.execute(
                    """INSERT INTO llm_config
                       (id, provider, endpoint_url, api_key_encrypted, model_name, enabled)
                       VALUES (1, 'openai_compatible', ?, ?, ?, ?)""",
                    values,
                )
            else:
                await db.execute(
                    """UPDATE llm_config SET
                       endpoint_url = ?, api_key_encrypted = ?, model_name = ?, enabled = ?
                       WHERE id = 1""",
                    values,
                )
            await db.commit()
        except Exception as exc:
            logger.warning("Could not persist LLM config: %s", exc)

        if tz_provided:
            try:
                await _set_setting(db, "timezone", settings.timezone)
                await db.commit()
            except Exception as exc:
                logger.warning("Could not persist timezone: %s", exc)

        if retention_updates:
            for name, days in retention_updates.items():
                key = _RETENTION_KEYS[name]
                if days is None:
                    await db.execute("DELETE FROM app_settings WHERE key = ?", (key,))
                else:
                    await _set_setting(db, key, str(days))
            await db.commit()
        retention_state = _apply_retention(await _read_retention_overrides(db))
    finally:
        await db.close()

    state = _resolve_llm(merged)
    _apply_llm(state)
    return {
        "status": "ok",
        "message": "Configuration updated and persisted",
        "llm": _llm_public(state),
        "retention": retention_state,
    }


@router.get(
    "/config/tls",
    summary="Get TLS Status",
    description=(
        "Public TLS status: mode, server certificate details and the collector "
        "CA fingerprint. Fingerprints are uppercase colon-separated SHA-256 "
        "hex, matching `openssl x509 -fingerprint -sha256`. Always returns "
        "HTTP 200; `enabled` is false (with an `error` when relevant) when TLS "
        "material is unavailable."
    ),
)
async def get_tls_status():
    return await asyncio.to_thread(tlsutil.tls_status)


@router.post(
    "/llm/test",
    summary="Test LLM Connection",
    description=(
        "Probe an LLM endpoint with a one-token chat completion and list its "
        "models. Optional JSON fields (endpoint, model, api_key, enabled) "
        "override the saved configuration for this probe only; nothing is "
        "persisted. Always returns HTTP 200; inspect `ok` and `code`."
    ),
)
async def test_llm(request: Request):
    # Refresh from the DB so a test immediately after a PUT uses the new values.
    try:
        await load_llm_overrides()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not refresh LLM config before test: %s", exc)

    endpoint = (settings.llm_endpoint or "").strip()
    model = (settings.llm_model or "").strip()
    api_key = settings.llm_api_key or ""

    # Optional unsaved overrides, so the Configuration form can test what the
    # operator just typed without saving it first.  The frontend historically
    # sent `endpoint_url` / `model_name`; accept both those and the canonical
    # names.  Empty strings and null mean "no override".
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - empty/invalid body is fine
        body = {}
    key_overridden = False
    if isinstance(body, dict):
        nested = body.get("llm") if isinstance(body.get("llm"), dict) else {}
        override_endpoint = _present(nested, "endpoint", "endpoint_url")
        if override_endpoint is _UNSET:
            override_endpoint = _present(body, "endpoint", "endpoint_url", "llm_endpoint")
        if override_endpoint not in (_UNSET, None, ""):
            endpoint = str(override_endpoint).strip()

        override_model = _present(nested, "model", "model_name")
        if override_model is _UNSET:
            override_model = _present(body, "model", "model_name", "llm_model")
        if override_model not in (_UNSET, None, ""):
            model = str(override_model).strip()

        override_key = _present(nested, "api_key")
        if override_key is _UNSET:
            override_key = _present(body, "api_key", "llm_api_key")
        if override_key is not _UNSET and override_key is not None:
            api_key = str(override_key)
            key_overridden = True

        # `enabled` is accepted for parity with the form; the probe runs
        # regardless so an operator can verify connectivity before enabling.
        override_enabled = _present(nested, "enabled")
        if override_enabled is _UNSET:
            override_enabled = _present(body, "enabled", "llm_enabled")
        if override_enabled not in (_UNSET, None):
            _coerce_bool(override_enabled)

    if not endpoint:
        return {
            "ok": False,
            "code": "llm_not_configured",
            "detail": "No LLM endpoint is configured (set WELC_LLM_ENDPOINT or use the GUI).",
            "endpoint": "",
            "models": [],
            "model_list_available": False,
        }

    # The stored key only ever goes to the stored endpoint.  To test another
    # endpoint with a key, the caller sends that key in this request; the
    # probe can never deliver the saved key to a URL the caller chose.
    key_withheld = False
    if endpoint.rstrip("/") != (settings.llm_endpoint or "").strip().rstrip("/") and not key_overridden:
        key_withheld = bool(api_key)
        api_key = ""

    url = endpoint.rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                url,
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 1,
                },
                headers=headers,
            )
    except httpx.TimeoutException as exc:
        return await _probe_failure(
            endpoint,
            api_key,
            {
                "ok": False,
                "code": "llm_timeout",
                "detail": "LLM request timed out after 10s",
                "endpoint": endpoint,
                "error": str(exc),
            },
        )
    except httpx.RequestError as exc:
        return await _probe_failure(
            endpoint,
            api_key,
            {
                "ok": False,
                "code": "llm_unreachable",
                "detail": "Could not connect to the LLM endpoint",
                "endpoint": endpoint,
                "error": str(exc),
            },
        )

    latency_ms = int(round((time.perf_counter() - started) * 1000))

    if response.status_code >= 400:
        # The upstream body goes to the log, not back to the caller, so the
        # probe cannot be used to read responses from arbitrary URLs.
        logger.warning(
            "LLM test: %s returned HTTP %s: %s", url, response.status_code, response.text[:500]
        )
        detail = f"LLM returned HTTP {response.status_code}"
        if key_withheld and response.status_code in (401, 403):
            detail += (
                "; the saved API key is only sent to the saved endpoint, so enter the key "
                "to test a different endpoint"
            )
        return await _probe_failure(
            endpoint,
            api_key,
            {
                "ok": False,
                "code": "llm_http_error",
                "detail": detail,
                "endpoint": endpoint,
                "upstream_status": response.status_code,
                "error": "see the collector log for the response body",
            },
        )

    try:
        data = response.json()
        choices = data["choices"]
        if not isinstance(choices, list) or not choices:
            raise ValueError("response has no choices")
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return await _probe_failure(
            endpoint,
            api_key,
            {
                "ok": False,
                "code": "llm_bad_response",
                "detail": "LLM returned a response that is not OpenAI-compatible",
                "endpoint": endpoint,
                "error": str(exc)[:500],
            },
        )

    models, model_list_available = await _fetch_models(endpoint, api_key)
    return {
        "ok": True,
        "endpoint": endpoint,
        "model": model,
        "latency_ms": latency_ms,
        "models": models,
        "model_list_available": model_list_available,
    }


async def _fetch_models(endpoint: str, api_key: str) -> tuple[list[str], bool]:
    """Best-effort ``GET {endpoint}/models``; never raises.

    Returns ``(model_ids, available)`` where ``available`` reports whether the
    server answered with a usable model list (an empty list is still a valid
    answer for a server that exposes the endpoint but has no models).
    """
    url = endpoint.rstrip("/") + "/models"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(url, headers=headers)
    except Exception as exc:  # noqa: BLE001 - listing is advisory only
        logger.info("Could not list LLM models from %s: %s", url, exc)
        return [], False

    if response.status_code >= 400:
        logger.info("LLM /models returned HTTP %s", response.status_code)
        return [], False

    try:
        payload = response.json()
    except ValueError:
        return [], False

    raw = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(raw, list):
        return [], False

    models: list[str] = []
    for item in raw:
        if isinstance(item, str):
            name = item
        elif isinstance(item, dict):
            name = item.get("id") or item.get("name")
        else:
            name = None
        if isinstance(name, str) and name and name not in models:
            models.append(name)
    return models, True


async def _probe_failure(endpoint: str, api_key: str, result: dict) -> dict:
    """Attach the model list to a failed chat probe (the endpoint may still
    be reachable and able to enumerate models)."""
    models, available = await _fetch_models(endpoint, api_key)
    result["models"] = models
    result["model_list_available"] = available
    return result


def _collector_address():
    """The configured collector address, or a 409 that says what to set.

    Helper scripts embed exactly what WELC_PUBLIC_URL (and WELC_WEF_HOSTNAME)
    say. The request Host header is never used, so a script can only point at
    an address the operator chose.
    """
    try:
        address = configured_address()
    except ValueError as exc:
        raise HTTPException(
            status_code=409, detail=f"Cannot generate the helper script: {exc}"
        ) from None
    if address is None:
        raise HTTPException(
            status_code=409,
            detail=(
                "No collector address is configured. Set WELC_PUBLIC_URL to the URL agents "
                "should use to reach this collector (often the address in your browser's "
                "address bar), then restart the collector."
            ),
        )
    return address


def _refuse_collector_ip(request: Request) -> None:
    """``?collector_ip=`` was removed: an address taken from a link could point
    agents, and the ingest token, at any host."""
    if "collector_ip" in request.query_params:
        raise HTTPException(
            status_code=400,
            detail="collector_ip is no longer accepted; set WELC_PUBLIC_URL on the collector instead.",
        )


def _render_or_409(render, /, *args, **kwargs):
    """Run a script generator, reporting values it refuses to embed as a 409."""
    try:
        return render(*args, **kwargs)
    except ValueError as exc:
        raise HTTPException(
            status_code=409, detail=f"Cannot generate the helper script: {exc}"
        ) from None


def _helper_token(request: Request) -> tuple[str, bool]:
    """The ingest token for this caller, and whether the collector requires one.

    The shared token is revealed only to an authenticated (or open-mode)
    caller.  ``token_required`` is the collector's state (the shared env token
    or any accepted per-machine key) and is reported to every caller: a script
    generated without a required token must say so instead of failing later.
    """
    required = auth.ingest_auth_required()
    token = settings.ingest_token or ""
    if getattr(request.state, "authenticated", False):
        return token, required
    return "", required


# ---- Sysmon configuration profiles ----------------------------------------
# The XML files are vendored under backend/app/data/ and served from here so
# Windows endpoints download them from the collector (LAN-local, pinned) rather
# than from GitHub. Provenance and sha256 are recorded in
# backend/app/data/SYSMON-PROVENANCE.md.
SYSMON_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
SYSMON_PROFILES = {
    "standard": "sysmonconfig-export.xml",
    "hardened": "sysmonconfig-hardened.xml",
}

# (mtime_ns, size) -> metadata; avoids re-hashing 120 KB on every request.
_sysmon_meta_cache: dict[str, tuple[tuple[int, int], dict]] = {}


def _sysmon_config_path(profile: str) -> Path:
    name = SYSMON_PROFILES.get((profile or "").strip().lower())
    if not name:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown Sysmon profile '{profile}'. Valid profiles: {sorted(SYSMON_PROFILES)}",
        )
    path = SYSMON_DATA_DIR / name
    if not path.is_file():
        raise HTTPException(
            status_code=404,
            detail=f"Sysmon config for profile '{profile}' is not installed on this collector ({name})",
        )
    return path


def _sysmon_metadata(profile: str, path: Path) -> dict:
    """sha256 plus the upstream header's version/schema, cached by file identity."""
    stat = path.stat()
    cache_key = (stat.st_mtime_ns, stat.st_size)
    cached = _sysmon_meta_cache.get(profile)
    if cached and cached[0] == cache_key:
        return cached[1]

    data = path.read_bytes()
    text = data.decode("utf-8", "replace")
    version_match = re.search(r"Source version:\s*([0-9]+(?:\.[0-9]+)*)", text)
    schema_match = re.search(r'<Sysmon\s+schemaversion="([0-9.]+)"', text)
    meta = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "version": version_match.group(1) if version_match else "unknown",
        "schema": schema_match.group(1) if schema_match else "unknown",
        "profile": profile,
        "bytes": len(data),
        "file": path.name,
    }
    _sysmon_meta_cache[profile] = (cache_key, meta)
    return meta


def _ca_pins() -> tuple[str, str, str]:
    """Pins for the helper scripts: server CA SHA-1/SHA-256 and client CA SHA-1.

    The server CA is trusted in LocalMachine\\Root and downloaded from
    /config/ca-cert; the client CA SHA-1 selects the client certificate as
    IssuerCA. Without a CA (TLS off) all three stay empty and the script says
    so; the UI already marks WEF unavailable in that mode.
    """
    try:
        fingerprints = wefcert.ca_fingerprints()
    except Exception as exc:  # noqa: BLE001 - the helper must still render
        logger.warning("CA fingerprints unavailable for the helper script: %s", exc)
        return "", "", ""
    return (
        fingerprints["sha1"],
        fingerprints["sha256"],
        fingerprints["client_sha1"],
    )


def _sysmon_sha256(profile: str) -> str:
    """SHA-256 of a vendored Sysmon profile, embedded in the generated scripts.

    The scripts compare the config they download with this value, so a config
    served by anyone else on the way cannot pass. '' when the collector lacks
    the file: the script then refuses the Sysmon config step and says so.
    """
    try:
        return _sysmon_metadata(profile, _sysmon_config_path(profile))["sha256"]
    except HTTPException as exc:
        logger.warning("Sysmon profile %s unavailable for the helper script: %s", profile, exc.detail)
        return ""


@router.get(
    "/config/sysmon-config",
    summary="Get Sysmon Config",
    description=(
        "Serve a pinned Sysmon configuration profile for the Windows onboarding script. "
        "profile=standard is the byte-exact vendored SwiftOnSecurity config; "
        "profile=hardened adds LSASS process-access (event 10) and raw-disk-read (event 9) rules. "
        "With hash=1 returns JSON metadata (sha256, version, schema, profile); scripts generated by "
        "earlier versions fetch it, current scripts carry the expected sha256 from the moment they "
        "are generated. Intentionally unauthenticated: endpoints "
        "fetch it during setup, before any credentials exist."
    ),
)
async def get_sysmon_config(
    profile: str = Query("standard", description="Sysmon profile: standard or hardened"),
    hash: bool = Query(False, description="Return JSON metadata instead of the XML"),
):
    key = (profile or "").strip().lower()
    path = _sysmon_config_path(key)
    meta = _sysmon_metadata(key, path)
    if hash:
        return meta

    return FileResponse(
        str(path),
        media_type="application/xml",
        filename=path.name,
        headers={
            "X-Sysmon-Sha256": meta["sha256"],
            "X-Sysmon-Version": str(meta["version"]),
            "X-Sysmon-Profile": key,
        },
    )


@router.get(
    "/config/windows-helper",
    summary="Get Windows Helper",
    description="Generate the PowerShell configuration script for onboarding a Windows machine (Sysmon, audit policies, PowerShell logging, forwarding). Deterministic per input.",
)
@router.get(
    "/helper/windows",
    summary="Get Windows Helper",
    description="Generate the PowerShell configuration script for onboarding a Windows machine (Sysmon, audit policies, PowerShell logging, forwarding). Deterministic per input.",
)
async def get_windows_helper(
    request: Request,
    computer: str = Query(None, description="Target computer hostname"),
    profile: str = Query("baseline", description="Sysmon profile: hardened selects the hardened overlay; anything else uses the byte-exact standard config"),
    forwarder: str = Query(DEFAULT_FORWARDER, description="Forwarder: wef (default, Windows agentless (native WEF)), powershell, winlogbeat, nxlog, or fluentbit"),
):
    _refuse_collector_ip(request)
    address = _collector_address()
    ip, port, scheme = address.http.host, address.http.port, address.http.scheme
    sysmon_profile = normalize_profile(profile)
    effective_forwarder = normalize_forwarder(forwarder)
    token, token_required = _helper_token(request)
    if effective_forwarder == "wef":
        # Nothing on a WEF endpoint posts to the ingest endpoint: the OpenWEC
        # bridge has its own token. Never hand the token to a WEF script.
        token, token_required = "", False
    elif token_required:
        # The script never embeds the token, but checks the ingest.token file
        # against the same character set: report an unusable token now.
        _render_or_409(require_embeddable_token, settings.ingest_token)
    collector_base = address.http.base_url

    # The WEF block trusts the server CA whose fingerprints it carries and
    # uses the client CA SHA-1 as IssuerCA. Without a CA (TLS off) all pins
    # stay empty and the script says so; the UI already marks WEF unavailable
    # in that mode.
    ca_sha1, ca_sha256, client_ca_sha1 = ("", "", "")
    if effective_forwarder == "wef":
        ca_sha1, ca_sha256, client_ca_sha1 = _ca_pins()

    script = _render_or_409(
        generate_windows_script,
        collector_ip=ip,
        collector_port=port,
        profile=sysmon_profile,
        forwarder=effective_forwarder,
        ca_sha1=ca_sha1,
        scheme=scheme,
        wef_host=address.wef_host,
        token_required=token_required,
        sysmon_sha256=_sysmon_sha256(sysmon_profile),
        ca_sha256=ca_sha256,
        client_ca_sha1=client_ca_sha1,
    )
    instructions = get_windows_instructions(effective_forwarder, token_required=token_required)
    forwarder_step = _render_or_409(
        get_forwarder_step,
        effective_forwarder,
        collector_base=collector_base,
        host=ip,
        port=port,
        token_required=token_required,
        tls_mode=settings.tls_mode,
        ca_sha1=ca_sha1,
        wef_host=address.wef_host,
        ca_sha256=ca_sha256,
        client_ca_sha1=client_ca_sha1,
    )
    verify_step = get_verify_step(effective_forwarder)
    return {
        "script": script,
        "instructions": instructions,
        # Structured steps let the UI re-render the forwarding and verification
        # steps when the selector changes without duplicating backend copy.
        "forwarder_step": forwarder_step,
        "verify_step": verify_step,
        # The read-only capture the setup script runs before its first
        # change, on its own: a lab runs it before and after setup.
        "capture_step": get_capture_step(),
        # Frontend-compat fields.
        "filename": "event-horizon-configure-windows.ps1",
        "computer": computer or "",
        "profile": profile,
        "sysmon_profile": sysmon_profile,
        "forwarder": effective_forwarder,
        "forwarder_name": FORWARDER_NAMES[effective_forwarder],
        "ingest_url": f"{collector_base}/api/v1/events/ingest",
        # The host WEF scripts point the SubscriptionManager at (port 5986):
        # WELC_WEF_HOSTNAME, or the host of WELC_PUBLIC_URL. The page's WEF
        # diagnostics use it instead of the address the page is served from.
        "wef_host": address.wef_host,
        # The script never carries the token: signed-in (or open-mode) callers
        # get it here to save as ingest.token next to the script. token_required
        # is the collector's state for this forwarder, whoever asks; without a
        # usable token the script stops with exit code 3 before changing anything.
        "token": token,
        "token_required": token_required,
        "token_delivery": "file",
    }


@router.get(
    "/config/laptop-script",
    summary="Get Laptop Script",
    description=(
        "Generate the on-demand PowerShell forwarder for laptops and portable computers. "
        "Admin-only: the response includes the ingest token for an authenticated caller. "
        "The script installs no service or task; it forwards each channel since the last "
        "acknowledged cursor and exits without changing state when the collector is unreachable."
    ),
)
async def get_laptop_script(
    request: Request,
    profile: str = Query("standard", description="Sysmon profile: standard or hardened"),
):
    # Deliberately not in auth.PUBLIC_EXACT: unlike /helper/windows this route
    # is admin-only because its response reveals the ingest token.
    _refuse_collector_ip(request)
    address = _collector_address()
    ip, port, scheme = address.http.host, address.http.port, address.http.scheme
    sysmon_profile = normalize_profile(profile)
    token, token_required = _helper_token(request)
    if token_required:
        # The script never embeds the token, but refuses an ingest.token file
        # outside the same character set: report an unusable token now.
        _render_or_409(require_embeddable_token, settings.ingest_token)
    collector_url = f"{scheme}://{ip}:{port}"
    # An https laptop script trusts only the server CA it carries.
    ca_sha1, ca_sha256, _client_sha1 = _ca_pins() if scheme == "https" else ("", "", "")
    script = _render_or_409(
        generate_laptop_script,
        collector_ip=ip,
        collector_port=port,
        token_required=token_required,
        profile=sysmon_profile,
        scheme=scheme,
        sysmon_sha256=_sysmon_sha256(sysmon_profile),
        ca_sha1=ca_sha1,
        ca_sha256=ca_sha256,
    )
    return {
        "script": script,
        "filename": "event-horizon-laptop.ps1",
        "instructions": get_laptop_instructions(token_required=token_required),
        "collector_url": collector_url,
        "profile": sysmon_profile,
        "token_required": token_required,
        # The script never embeds the token: it reads ingest.token at run time.
        "token_delivery": "file",
        "token": token,
    }


@router.get(
    "/config/linux-helper",
    summary="Get Linux Helper",
    description="Generate the bash configuration script for onboarding a Linux machine. The script detects Debian/Ubuntu vs Arch/CachyOS/Fedora at run time: Debian-family hosts get persistent journald + snoopy command logging + the journald shipper; other systemd distros automatically use journald-only mode. Deterministic per input.",
)
@router.get(
    "/helper/linux",
    summary="Get Linux Helper",
    description="Generate the bash configuration script for onboarding a Linux machine. The script detects Debian/Ubuntu vs Arch/CachyOS/Fedora at run time: Debian-family hosts get persistent journald + snoopy command logging + the journald shipper; other systemd distros automatically use journald-only mode. Deterministic per input.",
)
async def get_linux_helper(
    request: Request,
    computer: str = Query(None, description="Target computer hostname"),
    profile: str = Query("baseline", description="Profile: baseline or investigate"),
    key_id: int | None = Query(
        None, description="Per-machine ingest key id to embed (authenticated callers only)"
    ),
):
    _refuse_collector_ip(request)
    address = _collector_address()
    ip, port, scheme = address.http.host, address.http.port, address.http.scheme
    token, token_required = _helper_token(request)
    embedded_key_id: int | None = None
    if key_id is not None and getattr(request.state, "authenticated", False):
        db = await get_db()
        try:
            row = await (await db.execute(
                "SELECT id, token FROM ingest_keys WHERE id = ?", (key_id,)
            )).fetchone()
        finally:
            await db.close()
        if row is None:
            raise HTTPException(status_code=404, detail="Ingest key not found")
        token = str(row["token"])
        token_required = True
        embedded_key_id = int(row["id"])
    script = _render_or_409(
        generate_linux_script,
        collector_ip=ip,
        collector_port=port,
        token=token,
        profile=profile,
        collector_hostname=ip,
        scheme=scheme,
        token_required=token_required,
    )
    instructions = get_linux_instructions()
    return {
        "script": script,
        "instructions": instructions,
        # Frontend-compat fields (same shape as the Windows helper).
        "filename": "event-horizon-configure-linux.sh",
        "computer": computer or "",
        "profile": profile,
        "ingest_url": f"{scheme}://{ip}:{port}/api/v1/events/ingest",
        "token": token,
        "token_required": token_required,
        # The bash script carries the token for authenticated callers and
        # writes it to a 0600 env file; signed-out copies exit 3.
        "token_delivery": "embedded",
        # The per-machine key embedded in this script, or null (shared/preview).
        "key_id": embedded_key_id,
    }


@router.get(
    "/config/ingest-keys",
    summary="List Ingest Keys",
    description=(
        "List the per-machine ingest keys accepted by the collector. `computer` is the "
        "first machine that used the key (null until used); `last_used_at` is updated at "
        "most once a minute. Admin-only; the list includes the key values so the UI can "
        "show them on demand. `env_token_set` says whether the shared WELC_INGEST_TOKEN "
        "is also accepted."
    ),
)
async def list_ingest_keys():
    db = await get_db()
    try:
        items = await ingest_keys.list_keys(db)
    finally:
        await db.close()
    return {
        "items": items,
        "total": len(items),
        "env_token_set": bool(settings.ingest_token),
    }


@router.post(
    "/config/ingest-keys",
    status_code=201,
    summary="Create Ingest Key",
    description=(
        "Mint a new per-machine ingest key and add it to the accept list. The key is "
        "returned here and in the list; forwarders send it as "
        "`Authorization: Bearer <key>`. Admin-only. The Linux Helper calls this before "
        "generating a script with the new key embedded."
    ),
)
async def create_ingest_key():
    db = await get_db()
    try:
        record = await ingest_keys.create(db)
    finally:
        await db.close()
    logger.info("Ingest key %s created", record["id"])
    return {"status": "ok", **record}


@router.delete(
    "/config/ingest-keys/{key_id}",
    summary="Delete Ingest Key",
    description=(
        "Revoke a per-machine ingest key. Any machine still sending it is rejected "
        "with 401 on its next ingest. Admin-only; immediate, no undo."
    ),
)
async def delete_ingest_key(key_id: int):
    db = await get_db()
    try:
        deleted = await ingest_keys.delete(db, key_id)
    finally:
        await db.close()
    if not deleted:
        raise HTTPException(status_code=404, detail="Ingest key not found")
    logger.info("Ingest key %s deleted", key_id)
    return {"status": "ok"}


# /stats is polled by every open dashboard; it counts the whole events table,
# so the result is shared for STATS_TTL seconds.
STATS_TTL = 30.0
_STATS_CACHE: dict = {"at": 0.0, "value": None}
# Compares the stored text directly so idx_events_created_at applies;
# created_at is always SQLite's datetime('now') format.
EVENTS_24H_SQL = "SELECT COUNT(*) FROM events WHERE created_at >= datetime('now', '-1 day')"


def _database_bytes(path: str) -> int:
    """Size on disk of the database and its WAL and shared-memory files."""
    total = 0
    for name in (path, path + "-wal", path + "-shm"):
        try:
            total += os.path.getsize(name)
        except OSError:
            pass
    return total


@router.get(
    "/stats",
    response_model=StatsResponse,
    summary="Get Stats",
    description=(
        "Dashboard statistics: total and last-24h events, computer counts, findings, "
        "database size on disk, channel/severity breakdowns, and an hourly 24h "
        f"timeline. Computed at most every {int(STATS_TTL)} s; callers within that "
        "window share one result."
    ),
)
async def get_stats():
    now = time.monotonic()
    cached = _STATS_CACHE["value"]
    if cached is not None and now - _STATS_CACHE["at"] < STATS_TTL:
        return cached
    db = await get_db()
    try:
        cursor = await db.execute("SELECT COUNT(*) FROM events")
        total_events = (await cursor.fetchone())[0]

        cursor = await db.execute(EVENTS_24H_SQL)
        events_24h = (await cursor.fetchone())[0]

        cursor = await db.execute("SELECT COUNT(*) FROM computers")
        total_computers = (await cursor.fetchone())[0]

        cursor = await db.execute(
            "SELECT COUNT(*) FROM computers WHERE datetime(last_seen) >= datetime('now', '-5 minutes')"
        )
        active_computers = (await cursor.fetchone())[0]

        cursor = await db.execute("SELECT COUNT(*) FROM findings")
        total_findings = (await cursor.fetchone())[0]

        cursor = await db.execute(
            "SELECT COUNT(*) FROM findings WHERE COALESCE(status, 'open') = 'open'"
        )
        open_findings = (await cursor.fetchone())[0]

        cursor = await db.execute("SELECT COUNT(*) FROM findings WHERE severity = 'critical'")
        critical_findings = (await cursor.fetchone())[0]

        # Channel breakdown.
        cursor = await db.execute(
            "SELECT channel, COUNT(*) as cnt FROM events GROUP BY channel ORDER BY cnt DESC"
        )
        by_channel = {r["channel"]: r["cnt"] for r in await cursor.fetchall()}

        # Severity breakdown.
        cursor = await db.execute(
            "SELECT level, COUNT(*) as cnt FROM events GROUP BY level ORDER BY cnt DESC"
        )
        by_severity = {r["level"]: r["cnt"] for r in await cursor.fetchall()}

        # Simple timeline (hourly buckets, last 24h).
        cursor = await db.execute(
            """SELECT strftime('%Y-%m-%dT%H:00:00', created_at) as bucket, COUNT(*) as cnt
               FROM events WHERE created_at >= datetime('now', '-24 hours')
               GROUP BY bucket ORDER BY bucket"""
        )
        timeline = [{"bucket": iso_utc(r["bucket"]), "count": r["cnt"]} for r in await cursor.fetchall()]
    finally:
        await db.close()

    # The database files on disk; no page shows a per-row byte sum, and
    # computing one read every stored event.
    storage_bytes = _database_bytes(await _get_db_path())
    result = StatsResponse(
        total_events=total_events,
        # Both are the last 24 hours (the field name predates the label).
        events_today=events_24h,
        total_computers=total_computers,
        active_computers=active_computers,
        total_findings=total_findings,
        critical_findings=critical_findings,
        storage_mb=round(storage_bytes / (1024 * 1024), 2),
        # Frontend-compat aliases.
        computers=total_computers,
        computers_online=active_computers,
        findings_open=open_findings,
        findings_critical=critical_findings,
        events_24h=events_24h,
        ingest_rate=round(events_24h / 86400.0, 3) if events_24h else 0,
        storage_bytes=storage_bytes,
        storage_used_pct=0.0,
        by_channel=by_channel,
        by_severity=by_severity,
        timeline=timeline
    )
    _STATS_CACHE.update(at=time.monotonic(), value=result)
    return result


async def _probe_llm() -> bool | None:
    """Best-effort LLM reachability. None means "not configured"."""
    if not (settings.llm_enabled and settings.llm_endpoint):
        return None
    headers = {"Authorization": f"Bearer {settings.llm_api_key}"} if settings.llm_api_key else {}
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await asyncio.wait_for(
                client.get(settings.llm_endpoint.rstrip("/") + "/models", headers=headers),
                timeout=4.0,
            )
        return 200 <= response.status_code < 300
    except Exception:  # noqa: BLE001 - reachability probe never raises
        return False


# Health is polled by the UI and the container healthcheck; an outbound LLM
# probe on every poll would load the model server for nothing.
LLM_PROBE_TTL = 60.0
_LLM_CACHE: dict = {"key": None, "at": 0.0, "value": None}


async def _llm_reachable() -> bool | None:
    key = (settings.llm_enabled, settings.llm_endpoint, settings.llm_api_key)
    now = time.monotonic()
    if _LLM_CACHE["key"] == key and now - _LLM_CACHE["at"] < LLM_PROBE_TTL:
        return _LLM_CACHE["value"]
    value = await _probe_llm()
    _LLM_CACHE.update(key=key, at=time.monotonic(), value=value)
    return value


# How long health waits for a locked database before it reports "busy".  The
# container healthcheck gives up after 4 s.
HEALTH_DB_TIMEOUT = 2.0


def _sqlite_busy(exc: Exception) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code is not None:
        return code & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
    return "locked" in str(exc).lower()


async def _database_state(on_read=None) -> tuple[str, str]:
    """("ok" | "busy" | "error", detail) from one read of the events table.

    Uses its own connection with a short busy timeout: "database is locked"
    past HEALTH_DB_TIMEOUT means busy (the API still serves), anything else is
    an error.  Free disk space is deliberately not part of it.  ``on_read``
    reads more on the same connection inside the same limit (the history
    heads).
    """
    async def read():
        path = await _get_db_path()
        db = await aiosqlite.connect(path, timeout=HEALTH_DB_TIMEOUT)
        try:
            await (await db.execute("SELECT 1 FROM events LIMIT 1")).fetchone()
            if on_read is not None:
                await on_read(db)
        finally:
            await db.close()

    try:
        await asyncio.wait_for(read(), HEALTH_DB_TIMEOUT + 1.0)
    except asyncio.TimeoutError:
        return "busy", f"no answer within {HEALTH_DB_TIMEOUT + 1.0:.0f} s"
    except Exception as exc:  # noqa: BLE001 - classified and reported
        if _sqlite_busy(exc):
            return "busy", f"locked for more than {HEALTH_DB_TIMEOUT:.0f} s"
        return "error", str(exc) or type(exc).__name__
    return "ok", ""


def _health_response(body: dict, state: str) -> JSONResponse:
    return JSONResponse(body, status_code=503 if state == "error" else 200)


def _tls_check(expiry: dict) -> dict:
    server, ca = expiry["server_days_left"], expiry["ca_days_left"]
    if server is None:
        return {"name": "tls", "status": "warn", "detail": "no server certificate"}
    worst = min(server, ca) if ca is not None else server
    detail = f"server certificate {server} days left" + (f", CA {ca} days left" if ca is not None else "")
    status = "err" if worst < 0 else "warn" if worst <= tlsutil.RENEW_BEFORE_DAYS else "ok"
    return {"name": "tls", "status": status, "detail": detail}


def _ingest_auth_check(rejections: dict) -> dict:
    if not auth.ingest_auth_required():
        return {"name": "ingest_auth", "status": "ok", "detail": "no ingest token required"}
    if rejections["count"]:
        detail = (
            f"{rejections['count']} rejected ingest tokens since start, last at "
            f"{rejections['last_at']}; check WELC_INGEST_TOKEN, accepted keys, and the bridge"
        )
        return {"name": "ingest_auth", "status": "warn", "detail": detail}
    return {"name": "ingest_auth", "status": "ok", "detail": "no rejected tokens since start"}


@router.get(
    "/health",
    summary="Health",
    description=(
        "Liveness and readiness. Anonymous callers get only `status`: `ok`, `busy` "
        "(the database stayed locked for about 2 s; still HTTP 200), or `error` with "
        "HTTP 503 for any other database failure. Authenticated callers also get "
        "uptime, database size, TLS days left for the server certificate and the CA, "
        "rejected ingest tokens since start, auth posture, and LLM reachability "
        "(probed at most once a minute; null when no LLM is configured), and "
        "`history`: the chain id and each history table's head (`head_id`, "
        "`head_hash`; 0 and the genesis value while empty), read from the "
        "database on every request, null when it cannot be read."
    ),
)
async def health(request: Request):
    authenticated = getattr(request.state, "authenticated", False)
    # The history heads, read from the database on every request.
    heads = history.HeadsReader()
    state, detail = await _database_state(heads.read if authenticated else None)
    if not authenticated:
        # Reveals nothing else: no version, auth posture or TLS details, and no
        # outbound LLM probe an anonymous caller could trigger.
        return _health_response({"status": state}, state)

    uptime = time.time() - _start_time
    tls = await asyncio.to_thread(tlsutil.tls_status)
    expiry = await asyncio.to_thread(tlsutil.expiry_summary)
    server_fp = (tls.get("server") or {}).get("sha256", "") if tls.get("enabled") else ""
    fingerprint_short = ":".join(server_fp.split(":")[:8]) if server_fp else ""
    auth_state = auth.state()
    rejections = auth.ingest_rejections()

    db_size_bytes = 0
    try:
        db_size_bytes = os.path.getsize(await _get_db_path())
    except OSError:
        pass
    llm_reachable = await _llm_reachable()

    checks = [{
        "name": "database",
        "status": {"ok": "ok", "busy": "warn"}.get(state, "err"),
        "detail": detail or f"{db_size_bytes} bytes",
    }, {
        "name": "llm",
        "status": "ok" if llm_reachable else "warn",
        "detail": (
            "not configured" if llm_reachable is None
            else "reachable" if llm_reachable
            else "not reachable"
        ),
    }]
    if tls.get("mode") != "off":
        checks.append(_tls_check(expiry))
    checks.append(_ingest_auth_check(rejections))
    search_check, search_details = await search.health()
    checks.append(search_check)
    checks.append(history.health_check())

    return _health_response({
        "status": state,
        "version": settings.version,
        "uptime": round(uptime, 1),
        "db_size": round(db_size_bytes / (1024 * 1024), 2),
        # Frontend-compat fields.
        "uptime_seconds": round(uptime, 1),
        "db_size_bytes": db_size_bytes,
        "llm_reachable": llm_reachable,
        "tls": {
            "enabled": bool(tls.get("enabled")),
            "mode": tls.get("mode"),
            "fingerprint_short": fingerprint_short,
            **expiry,
        },
        "auth": {"mode": auth_state["mode"], "enabled": auth_state["enabled"]},
        "ingest_auth": {
            "token_set": auth.ingest_auth_required(),
            "rejected": rejections["count"],
            "last_rejected_at": rejections["last_at"],
        },
        "search": search_details,
        "checks": checks,
        # {chain_id, finding_history: {head_id, head_hash}, benign_rule_versions:
        # {...}}; null when the database could not be read in time.
        "history": heads.value,
    }, state)


async def _get_db_path() -> str:
    from app.database import get_db_path
    return await get_db_path()


@router.get(
    "/config/ca-cert",
    summary="Get CA Certificate",
    description=(
        "Download the collector CA certificate so Windows machines can trust "
        "the collector (WEF mutual TLS and optionally the web UI)."
    ),
)
async def get_ca_cert():
    ca_path = tlsutil.cert_paths()["ca"]
    if not ca_path.is_file():
        # Legacy layout used by releases before the cert_dir setting existed.
        legacy = Path("openwec/certs/ca.pem")
        if legacy.is_file():
            ca_path = legacy
        else:
            raise HTTPException(
                status_code=404,
                detail="CA certificate not found. Set WELC_CERT_DIR or run with WELC_TLS_MODE=auto.",
            )

    return FileResponse(
        str(ca_path),
        media_type="application/x-pem-file",
        filename="eventhorizon-ca.pem",
    )


@router.get(
    "/config/ca-info",
    summary="Get CA Fingerprints",
    description=(
        "Public fingerprints of the collector's CAs. sha1/sha256 identify the "
        "server CA served by /config/ca-cert and trusted in LocalMachine\\Root; "
        "client_sha1 is the client CA SHA-1 Microsoft requires in the WEF "
        "SubscriptionManager IssuerCA field (in legacy single-CA mode it equals "
        "sha1). Public by design: a WEF client needs the fingerprints before it "
        "has a client certificate."
    ),
)
async def get_ca_info():
    try:
        fingerprints = wefcert.ca_fingerprints()
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail="CA certificate not found. Set WELC_CERT_DIR or run with WELC_TLS_MODE=auto.",
        ) from exc
    except Exception as exc:  # noqa: BLE001 - corrupt CA is a server problem
        logger.error("Could not read the collector CA: %s", exc)
        raise HTTPException(status_code=500, detail="Could not read the collector CA") from exc

    return {
        "sha1": fingerprints["sha1"],
        "sha256": fingerprints["sha256"],
        "client_sha1": fingerprints["client_sha1"],
        "client_sha256": fingerprints["client_sha256"],
        "pem_url": "/api/v1/config/ca-cert",
    }


@router.post(
    "/config/tls/ca-scope",
    summary="Reissue CA with DNS Name Constraints",
    description=(
        "Replace the auto-mode server CA, client CA and server certificate so "
        "the server CA permits only the listed DNS names (name constraints, "
        "DNS-only). Requires WELC_TLS_MODE=auto, confirm=true and no enrolled "
        "computers, because guests must be re-trusted with the new server CA. "
        "Returns the new CA readout and restart_required when the HTTPS "
        "listener could not be reloaded."
    ),
)
async def set_ca_scope(payload: dict):
    if tlsutil.tls_mode() != "auto":
        raise HTTPException(
            status_code=409,
            detail=(
                "CA scope can only be changed in WELC_TLS_MODE=auto; this collector uses "
                f"WELC_TLS_MODE={tlsutil.tls_mode()}"
            ),
        )
    if not isinstance(payload, dict) or payload.get("confirm") is not True:
        raise HTTPException(
            status_code=409,
            detail=(
                "confirm: true is required to replace the collector CA, client CA and "
                "server certificate"
            ),
        )

    db = await get_db()
    try:
        row = await (await db.execute("SELECT COUNT(*) FROM computers")).fetchone()
        enrolled = int(row[0]) if row else 0
    finally:
        await db.close()
    if enrolled:
        raise HTTPException(
            status_code=409,
            detail=(
                f"CA scope cannot be changed while {enrolled} computer(s) are enrolled; "
                "reissue is only possible with no devices enrolled"
            ),
        )

    raw_domains = payload.get("domains")
    if not isinstance(raw_domains, list) or not all(isinstance(entry, str) for entry in raw_domains):
        raise HTTPException(
            status_code=400,
            detail="domains must be a list of DNS names",
        )
    try:
        domains = tlsutil.validate_ca_scope(raw_domains)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        result = await asyncio.to_thread(tlsutil.reissue_ca_scope, domains)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        logger.exception("CA scope reissue failed")
        raise HTTPException(status_code=500, detail="Could not reissue the collector CA") from exc

    logger.info(
        "CA scope set to %s (restart_required=%s)",
        ", ".join(domains),
        result["restart_required"],
    )
    return {
        "status": "ok",
        "restart_required": result["restart_required"],
        "ca": result["ca"],
    }


@router.post(
    "/config/wef-client-cert",
    summary="Issue a WEF Client Certificate",
    description=(
        "Issue a per-machine client certificate signed by the collector CA "
        "and return it as a password-protected PFX. OpenWEC authenticates WEF "
        "clients with mutual TLS, so each Windows machine needs its own "
        "certificate. The PFX and password are returned once and are never "
        "written to disk. Admin-only."
    ),
)
async def issue_wef_client_cert(payload: dict):
    hostname = payload.get("hostname") if isinstance(payload, dict) else None
    if not isinstance(hostname, str) or not hostname.strip():
        raise HTTPException(status_code=400, detail="hostname is required")

    hostname = hostname.strip()
    if not _valid_dns_hostname(hostname):
        raise HTTPException(
            status_code=400,
            detail=(
                "hostname must be a DNS name of 1-253 characters using letters, "
                "digits, hyphens and dots; each label must be 1-63 characters "
                "and must not start or end with a hyphen"
            ),
        )

    try:
        result = await asyncio.to_thread(wefcert.issue_client_cert, hostname)
    except FileNotFoundError as exc:
        logger.error("WEF client certificate issuance unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail=(
                "CA material is not available on this collector; cannot issue "
                "a WEF client certificate."
            ),
        ) from exc
    except Exception as exc:  # noqa: BLE001
        logger.exception("WEF client certificate issuance failed for %s", hostname)
        raise HTTPException(
            status_code=500, detail="Could not issue the WEF client certificate"
        ) from exc

    # Log the audit facts only. The PFX and its password must never reach the
    # logs: the response is the only copy.
    logger.info(
        "WEF client certificate issued: hostname=%s thumbprint_sha1=%s not_after=%s",
        result["hostname"],
        result["thumbprint_sha1"],
        result["not_after"],
    )
    return result

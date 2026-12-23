"""Application settings.

All settings are populated from ``WELC_*`` environment variables (and an
optional local ``.env`` file for development).  Settings that can also be
overridden from the GUI are applied from the ``llm_config`` table at startup;
``env_llm_defaults()`` captures the immutable environment-provided values so a
cleared GUI override can revert to them without restarting.
"""
import logging
import os
import secrets

from pydantic import Field
from pydantic_settings import BaseSettings

logger = logging.getLogger(__name__)


class Settings(BaseSettings):
    # --- Storage / database -------------------------------------------------
    database_url: str = "sqlite+aiosqlite:///data/events.db"
    storage_dir: str = "/data"

    # --- LLM (these values are DEFAULTS; GUI overrides live in the DB) ------
    llm_endpoint: str = ""
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_enabled: bool = False
    # Transport timeout for one analysis request.  Reasoning models routinely
    # spend 20-60 s thinking before emitting any content, and a bounded
    # 50-event thread can take longer than the old 60 s default.  Keep this
    # generous enough that the raised output budget is actually usable.
    llm_timeout: float = 120.0
    # Output budget for analysis requests.  Reasoning models spend this budget
    # on thinking tokens before they emit any content, so an undersized value
    # produces either an empty completion or a JSON body truncated mid-object.
    # analysis.py retries once with double this value (capped at 16000) when
    # the budget is exhausted, and returns a structured error if the response
    # is still empty or truncated.
    llm_max_tokens: int = 8000
    # Prompt-size caps for analysis.  The defaults keep a 50-event thread well
    # inside a large-context model; a small-GPU installation lowers them to
    # match the served context window.  Values are validated at startup.
    llm_max_events: int = Field(default=50, ge=1)
    llm_max_message_chars: int = Field(default=4000, ge=1)
    llm_max_prompt_chars: int = Field(default=400_000, ge=1)

    # --- Retention ----------------------------------------------------------
    info_retention_days: int = 14
    important_retention_days: int = 90

    # Seconds a request waits for another writer before the database counts
    # as busy (ingest then answers 503 with Retry-After).
    db_busy_timeout: float = 6.0

    # --- Noise handling at ingest ------------------------------------------
    # Drop rules for known housekeeping noise (Linux housekeeping units, the
    # shipper's own chatter).  Every event that passes them is stored.
    noise_filter_enabled: bool = True

    # --- Misc ---------------------------------------------------------------
    timezone: str = "UTC"
    # Comma-separated origins allowed to call the API from another site.
    # Empty (the default) means same-origin only; "*" is an explicit opt-in.
    cors_origins: str = ""
    # Serve the interactive API docs (/docs, /redoc, /openapi.json).  Off by
    # default: they are public when enabled and map every admin endpoint.
    api_docs: bool = False
    # Peers whose X-Forwarded-* headers uvicorn trusts (comma-separated, "*"
    # for any).  Loopback by default: a reverse proxy on the same host.
    forwarded_allow_ips: str = "127.0.0.1"
    version: str = "0.1.16"

    # --- Identity -----------------------------------------------------------
    hostname: str = "eventhorizon"
    # The URL agents use to reach the collector (scheme://host[:port]); the one
    # source of truth for helper scripts, certificate names and OpenWEC.
    public_url: str = ""
    # Host Windows forwarders use for native WEF on port 5986.  Empty means the
    # host of public_url.
    wef_hostname: str = ""

    # --- Admin authentication ----------------------------------------------
    admin_token: str = ""
    admin_user: str = ""
    admin_password: str = ""
    auth_mode: str = "auto"  # auto|bearer|basic|any|none

    # --- Ingest authentication (optional) ----------------------------------
    # Empty means ingest auth is disabled.  Only the environment sets it; the
    # <storage_dir>/ingest_token file of older releases is refused (see
    # load_or_generate_token).
    ingest_token: str = ""

    # --- TLS ----------------------------------------------------------------
    tls_mode: str = "auto"  # auto|provided|off
    cert_dir: str = "/certs"
    tls_cert_file: str = "server-cert.pem"
    tls_key_file: str = "server-key.pem"
    tls_ca_file: str = "ca.pem"
    # Extra SANs for the auto-generated server certificate: comma-separated
    # DNS names and/or IP addresses (each value is auto-detected).
    tls_extra_sans: str = ""
    # Permitted DNS name subtrees for the auto-generated server CA, comma-
    # separated. Empty means unconstrained. Applied only when the CA is first
    # created; an existing CA is never rotated.
    tls_ca_name_constraints: str = ""
    # Group that owns server-key.pem / ca-key.pem (mode 0640).  OpenWEC runs
    # as uid/gid 1000 and must be able to read the server key.
    tls_key_gid: int = 1000
    web_tls: bool = False

    model_config = {"env_prefix": "WELC_", "env_file": ".env"}


settings = Settings()


# Capture the environment-provided values at import time.  ``settings`` is
# mutated at runtime (DB overrides, GUI writes); these snapshots are what the
# GUI reverts to when a field is cleared, and what /config reports as defaults.
_ENV_LLM_DEFAULTS = {
    "endpoint": settings.llm_endpoint,
    "model": settings.llm_model,
    "enabled": bool(settings.llm_enabled),
    "endpoint_set": bool(settings.llm_endpoint),
    # The model has a built-in default ("gpt-4o-mini"), so presence in
    # ``model_fields_set`` (env or .env) or os.environ is the only way to tell
    # whether WELC_LLM_MODEL was actually supplied.
    "model_set": (
        "llm_model" in settings.model_fields_set or "WELC_LLM_MODEL" in os.environ
    ),
}
_ENV_LLM_API_KEY = settings.llm_api_key
# Retention from the environment; a GUI value stored in app_settings
# overrides it until cleared.
_ENV_RETENTION_DEFAULTS = {
    "raw_days": settings.info_retention_days,
    "important_days": settings.important_retention_days,
}
_ENV_INGEST_TOKEN = settings.ingest_token


def env_llm_defaults() -> dict:
    """Return an immutable copy of the environment-provided LLM defaults.

    The router reports these as ``llm.defaults`` and uses them to restore the
    effective configuration when a GUI override is cleared.
    """
    return dict(_ENV_LLM_DEFAULTS)


def env_retention_defaults() -> dict:
    """The environment-provided retention windows (days)."""
    return dict(_ENV_RETENTION_DEFAULTS)


def env_llm_api_key() -> str:
    """Return the environment-provided LLM API key (never sent to clients)."""
    return _ENV_LLM_API_KEY


INGEST_TOKEN_FILE = "ingest_token"


def load_or_generate_token() -> None:
    """Resolve the ingest token: ``WELC_INGEST_TOKEN``, or none.

    Older releases kept the token in ``<storage_dir>/ingest_token``.  That file
    is no longer read: the native WEF bridge only ever gets the token from the
    environment, so a token only the collector knew rejected every WEF event.
    If the file holds a token while ``WELC_INGEST_TOKEN`` is unset, startup is
    refused with the fix, rather than silently enforcing a token the bridge
    lacks or silently opening ingest.  Raises RuntimeError in that case.

    We deliberately do not generate a token by default.  Windows endpoints
    forward events over an unauthenticated HTTP POST; minting a token on first
    boot would silently start rejecting those endpoints on every fresh install
    and on every upgrade from a release that never wrote the file.
    """
    token_file = os.path.join(settings.storage_dir, INGEST_TOKEN_FILE)
    try:
        legacy = _read_secret_file(token_file)
    except OSError as exc:
        raise RuntimeError(
            f"Cannot read {token_file} ({exc}), which may hold the ingest token of an earlier "
            "release. Set WELC_INGEST_TOKEN, or remove the file."
        ) from exc

    if _ENV_INGEST_TOKEN:
        settings.ingest_token = _ENV_INGEST_TOKEN
        if legacy:
            logger.warning(
                "INGEST AUTH: WELC_INGEST_TOKEN is set; %s from an earlier release is "
                "ignored and can be deleted.",
                token_file,
            )
        return

    if legacy:
        raise RuntimeError(
            f"WELC_INGEST_TOKEN is not set, but {token_file} holds the ingest token of an "
            "earlier release. This release reads the token from the environment only, so the "
            "native WEF bridge and the collector always share it. Either copy the token into "
            ".env as WELC_INGEST_TOKEN=<value> (forwarders using it keep working), or delete "
            f"the file to run with unauthenticated ingest; then start again. Under docker "
            f"compose: docker compose run --rm --no-deps --entrypoint cat eventhorizon "
            f"{token_file}  (or --entrypoint rm to delete it)."
        )

    settings.ingest_token = ""
    logger.warning(
        "INGEST AUTH DISABLED: WELC_INGEST_TOKEN is unset. Windows-forwarded "
        "events are accepted without credentials."
    )


ADMIN_TOKEN_FILE = "admin_token"


def _read_secret_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""


def ensure_admin_credential() -> str | None:
    """Turn admin authentication on unless the operator explicitly opts out.

    When no admin credential is configured (``WELC_ADMIN_TOKEN``, or
    ``WELC_ADMIN_USER`` + ``WELC_ADMIN_PASSWORD``) and ``WELC_AUTH_MODE`` is
    not ``none``, the token comes from ``<storage_dir>/admin_token``. On first
    start that file is created with a random token, readable by its owner only.
    The token is never logged; the log names the file instead.

    Returns the file's path when it supplied the token, otherwise None. Raises
    RuntimeError when the token cannot be stored, so the collector never starts
    with an admin API nobody can sign in to, or one that is silently open.
    """
    mode = (settings.auth_mode or "auto").strip().lower()
    if mode == "none":
        return None
    has_token = bool(settings.admin_token)
    has_basic = bool(settings.admin_user and settings.admin_password)
    # A mode that names one scheme needs that scheme's credential; otherwise
    # the API would start with nobody able to sign in.
    if mode == "basic":
        if has_basic:
            return None
        raise RuntimeError(
            "WELC_AUTH_MODE=basic needs WELC_ADMIN_USER and WELC_ADMIN_PASSWORD; without "
            "them nobody could sign in. Set both, or use WELC_AUTH_MODE=bearer or auto to "
            "sign in with a token."
        )
    if mode == "bearer":
        if has_token:
            return None
    elif has_token or has_basic:
        return None

    path = os.path.join(settings.storage_dir, ADMIN_TOKEN_FILE)
    try:
        token = _read_secret_file(path)
        if token:
            if os.stat(path).st_mode & 0o077:
                os.chmod(path, 0o600)
                logger.warning("AUTH: %s was readable by other users; restricted it to its owner", path)
            logger.info("AUTH: using the admin token stored in %s", path)
        else:
            token = secrets.token_urlsafe(32)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(token + "\n")
            os.chmod(path, 0o600)
            logger.warning(
                "AUTH: generated an admin token and stored it in %s (owner-only). "
                "Sign in to the web UI with it; for example: "
                "docker compose exec eventhorizon cat %s",
                path,
                path,
            )
    except OSError as exc:
        raise RuntimeError(
            f"Admin authentication is on by default, but the generated token cannot be "
            f"stored in {path}: {exc}. Set WELC_ADMIN_TOKEN, point WELC_STORAGE_DIR at a "
            f"writable directory, or set WELC_AUTH_MODE=none to run without admin auth."
        ) from exc

    settings.admin_token = token
    return path

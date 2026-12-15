"""Authentication and authorization for the Event Horizon API.

Two independent mechanisms live here:

* **Admin authentication** protects every ``/api/v1/*`` endpoint except the
  explicit public allow-list.  It supports a bearer token, HTTP Basic, or
  either (``WELC_AUTH_MODE``), and is enabled automatically as soon as at
  least one credential is configured.
* **Ingest authentication** is optional and applies to
  ``POST /api/v1/events/ingest`` and the bulk routes.  Windows endpoints
  forward events without credentials by default; setting ``WELC_INGEST_TOKEN``
  or adding a per-machine ingest key turns the check on.  A request may
  present the shared environment token or any accepted key.

The middleware is registered in ``main.py``.  Keeping the allow-list and the
credential checks here (rather than in each router) means new routers are
locked down by default.
"""
import base64
import binascii
import logging
import secrets
import urllib.parse
from datetime import datetime, timezone

from fastapi import Request
from fastapi.responses import JSONResponse

from app import ingest_keys
from app.config import settings

logger = logging.getLogger(__name__)

# Endpoints that never require admin credentials.  Everything here is either
# needed during endpoint onboarding (which happens before credentials exist),
# needed by the SPA shell, or is a public diagnostic.
PUBLIC_EXACT = {
    "/api/v1/health",
    "/api/v1/config/ca-cert",
    # CA fingerprints are needed by a WEF client before it has credentials.
    "/api/v1/config/ca-info",
    "/api/v1/config/tls",
    "/api/v1/config/sysmon-config",
    "/api/v1/events/ingest",
    # Winlogbeat speaks the Elasticsearch _bulk protocol and cannot carry the
    # collector's admin credentials.  The route enforces the ingest token
    # itself (see routers/ingest_es.py), exactly like /events/ingest.
    "/api/v1/events/_bulk",
    "/api/v1",
    "/api/v1/helper/windows",
    "/api/v1/helper/linux",
    "/api/v1/config/windows-helper",
    "/api/v1/config/linux-helper",
    "/docs",
    "/openapi.json",
    "/redoc",
}

PUBLIC_PREFIXES = ("/assets/", "/favicon")

INGEST_PATH = "/api/v1/events/ingest"
# The bulk ingest endpoints check the ingest token in their route
# (routers/ingest_es.py); their 401s are counted here as well.
BULK_INGEST_PATHS = frozenset({"/api/v1/events/_bulk", "/_bulk"})

# Rejected ingest authentications since start, for authenticated health: a
# forwarder or the WEF bridge with the wrong token shows up there.
_INGEST_REJECTIONS = {"count": 0, "last_at": None}

# The live event feed is consumed by the browser EventSource API, which cannot
# attach an Authorization header.  This route (and only this route) therefore
# accepts its credential in the query string -- see authorized() for why the
# exception must stay narrow.
SSE_PATH = "/api/v1/events/stream"

_MODE_AUTO = "auto"
_MODE_BEARER = "bearer"
_MODE_BASIC = "basic"
_MODE_ANY = "any"
_MODE_NONE = "none"
_VALID_MODES = {_MODE_AUTO, _MODE_BEARER, _MODE_BASIC, _MODE_ANY, _MODE_NONE}


def _norm_path(path: str) -> str:
    """Normalize trailing slashes so /docs/ and /docs are the same endpoint."""
    if not path:
        return "/"
    if path != "/":
        path = path.rstrip("/")
    return path or "/"


def _configured_mode() -> str:
    mode = (settings.auth_mode or _MODE_AUTO).strip().lower()
    if mode not in _VALID_MODES:
        logger.warning("Unknown WELC_AUTH_MODE=%r; falling back to 'auto'", settings.auth_mode)
        return _MODE_AUTO
    return mode


def has_credentials() -> bool:
    """True when at least one usable admin credential is configured."""
    return bool(settings.admin_token) or bool(settings.admin_user and settings.admin_password)


def effective_mode() -> str:
    """The auth mode actually in force (``auto`` resolves to ``any``/``none``)."""
    mode = _configured_mode()
    if mode == _MODE_NONE:
        return _MODE_NONE
    if not has_credentials():
        return _MODE_NONE
    if mode == _MODE_AUTO:
        return _MODE_ANY
    return mode


def auth_enabled() -> bool:
    return effective_mode() != _MODE_NONE


def accepted_schemes() -> list[str]:
    """Schemes a client may use, in the order advertised in 401 responses."""
    mode = effective_mode()
    if mode == _MODE_NONE:
        return []
    if mode == _MODE_BEARER:
        return ["bearer"]
    if mode == _MODE_BASIC:
        return ["basic"]
    schemes = []
    if settings.admin_token:
        schemes.append("bearer")
    if settings.admin_user and settings.admin_password:
        schemes.append("basic")
    return schemes


def _secure_eq(left: str, right: str) -> bool:
    """Constant-time string comparison that tolerates non-ASCII input."""
    return secrets.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _authorization_value(request: Request) -> tuple[str, str]:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    return scheme.strip().lower(), value.strip()


def _check_bearer(request: Request) -> bool:
    if not settings.admin_token:
        return False
    scheme, value = _authorization_value(request)
    if scheme != "bearer" or not value:
        return False
    return _secure_eq(value, settings.admin_token)


def _check_basic(request: Request) -> bool:
    if not (settings.admin_user and settings.admin_password):
        return False
    scheme, value = _authorization_value(request)
    if scheme != "basic" or not value:
        return False
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    user, sep, password = decoded.partition(":")
    if not sep:
        return False
    return _secure_eq(user, settings.admin_user) and _secure_eq(password, settings.admin_password)


def _query_credential(request: Request, name: str) -> str:
    """Read a query-string credential.  Callers must gate on the SSE route."""
    return (request.query_params.get(name) or "").strip()


def _check_bearer_query(request: Request) -> bool:
    """Bearer credential supplied as ``?token=<admin_token>`` (SSE only)."""
    if not settings.admin_token:
        return False
    value = _query_credential(request, "token")
    if not value:
        return False
    return _secure_eq(value, settings.admin_token)


def _check_basic_query(request: Request) -> bool:
    """Basic credential supplied as ``?basic=<base64(user:pass)>`` (SSE only)."""
    if not (settings.admin_user and settings.admin_password):
        return False
    value = _query_credential(request, "basic")
    if not value:
        return False
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    user, sep, password = decoded.partition(":")
    if not sep:
        return False
    return _secure_eq(user, settings.admin_user) and _secure_eq(password, settings.admin_password)


def _is_sse_get(request: Request) -> bool:
    """True only for GET /api/v1/events/stream (the EventSource endpoint)."""
    return request.method == "GET" and _norm_path(request.url.path) == SSE_PATH


_QUERY_CREDENTIAL_KEYS = ("token", "basic")


def _scrub_query_credentials(request: Request) -> None:
    """Remove credential-shaped query parameters from the ASGI scope.

    Credentials are header-only everywhere except the SSE exchange, so if
    ``token`` or ``basic`` appears in a query string it is a secret.  Uvicorn's
    access log renders the raw query string, so caching the parsed params here
    (authentication reads that cache) and stripping the keys from the scope
    keeps the credential out of the log.  All other parameters are preserved.
    """
    params = request.query_params  # parse + cache before mutating the scope
    if not any(key in params for key in _QUERY_CREDENTIAL_KEYS):
        return
    kept = [(k, v) for k, v in params.multi_items() if k not in _QUERY_CREDENTIAL_KEYS]
    request.scope["query_string"] = urllib.parse.urlencode(kept).encode("latin-1")


def verified_scheme(request: Request) -> str | None:
    """The sign-in method this request proved, after verification.

    ``bearer`` or ``basic`` for an accepted credential, ``none`` when admin
    auth is off, and None when the request carries no accepted credential.
    Only this verified result is ever recorded (as the history actor),
    never anything read from the Authorization header itself.
    """
    mode = effective_mode()
    if mode == _MODE_NONE:
        return "none"
    if mode in (_MODE_BEARER, _MODE_ANY) and _check_bearer(request):
        return "bearer"
    if mode in (_MODE_BASIC, _MODE_ANY) and _check_basic(request):
        return "basic"

    # --- The one query-credential exception: the SSE route, GET only ------
    # The browser EventSource API cannot attach an Authorization header, so
    # the live feed would always 401 once admin auth is enabled.  For exactly
    # this route we accept the same credential in the query string:
    # ``?token=<admin_token>`` or ``?basic=<base64(user:pass)>``.  This must
    # NOT become a general mechanism: URLs leak into access logs, browser
    # history, and Referer headers, so every other path stays header-only.
    # Credentials are compared in constant time and are never logged here.
    if not _is_sse_get(request):
        return None
    if mode in (_MODE_BEARER, _MODE_ANY) and _check_bearer_query(request):
        return "bearer"
    if mode in (_MODE_BASIC, _MODE_ANY) and _check_basic_query(request):
        return "basic"
    return None


def is_public(path: str, method: str = "GET") -> bool:  # noqa: ARG001 - method kept for API shape
    """Public endpoints and all non-API paths (SPA shell + static assets)."""
    path = _norm_path(path)
    if not (path == "/api" or path.startswith("/api/")):
        return True
    if path in PUBLIC_EXACT:
        return True
    return any(path.startswith(prefix) for prefix in PUBLIC_PREFIXES)


def ingest_auth_required() -> bool:
    """True when ingest needs a credential: the shared token or any key."""
    return bool(settings.ingest_token) or ingest_keys.any_keys()


def _ingest_credential(request: Request) -> tuple[bool, int | None]:
    """Match a bearer credential to the shared token or an accepted key.

    Returns ``(accepted, key_id)``.  ``key_id`` is the matched row in
    ``ingest_keys``, or None for the shared ``WELC_INGEST_TOKEN`` (and when
    the credential is rejected), so the handler can record the machine that
    used a per-machine key.
    """
    scheme, value = _authorization_value(request)
    if scheme != "bearer" or not value:
        return False, None
    if settings.ingest_token and _secure_eq(value, settings.ingest_token):
        return True, None
    key_id = ingest_keys.match(value)
    return (key_id is not None), key_id


def _valid_ingest_token(request: Request) -> bool:
    return _ingest_credential(request)[0]


def record_ingest_rejection() -> None:
    _INGEST_REJECTIONS["count"] += 1
    _INGEST_REJECTIONS["last_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ingest_rejections() -> dict:
    """``count`` and ``last_at`` (UTC, or None) of rejected ingest tokens since start."""
    return dict(_INGEST_REJECTIONS)


def _unauthorized(schemes: list[str]) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if schemes:
        # Advertise a challenge for a scheme this deployment actually accepts.
        # Chromium turns a Basic challenge into a native credential dialog,
        # which sits in front of the SPA's own sign-in modal and blocks page
        # input (fetch() calls can also stay pending until that dialog is
        # dismissed). Bearer challenges never open browser UI, so prefer
        # Bearer whenever it is accepted; basic-only deployments still get
        # Basic. The response body keeps the full accepted-scheme list.
        scheme = "Bearer" if "bearer" in schemes else "Basic"
        headers["WWW-Authenticate"] = f'{scheme} realm="Event Horizon"'
    return JSONResponse(
        status_code=401,
        content={"detail": "Authentication required", "auth": schemes},
        headers=headers,
    )


async def auth_middleware(request: Request, call_next):
    """Enforce admin auth on /api/v1/* and the optional ingest token.

    ``request.state.authenticated`` is set on every request so public handlers
    (notably the onboarding helper scripts) can decide whether they are allowed
    to reveal the ingest token.  ``request.state.auth_scheme`` is set only
    after verification (see verified_scheme); history.request_actor reads it.
    """
    path = _norm_path(request.url.path)

    # Credentials are header-only everywhere except the SSE exchange; if
    # either credential key appears in a query string it is a secret and must
    # not reach the access log.  Parse + cache first (authorized() reads the
    # cache), then strip the keys from the ASGI scope before any response is
    # produced.  Other query parameters are preserved.
    _scrub_query_credentials(request)

    # Ingest token gate.  This is independent of admin auth: the endpoint is
    # public, but when WELC_INGEST_TOKEN is set or any per-machine key is
    # accepted the forwarder must present a credential.  The matched key id is
    # passed to the handler so it can record which machine used that key.
    if path == INGEST_PATH and request.method == "POST" and ingest_auth_required():
        accepted, key_id = _ingest_credential(request)
        if not accepted:
            record_ingest_rejection()
            return JSONResponse(
                status_code=401,
                content={
                    "detail": (
                        "Invalid or missing ingest token. Include header: "
                        "Authorization: Bearer <token>"
                    )
                },
                headers={"Cache-Control": "no-store"},
            )
        request.state.ingest_key_id = key_id

    scheme = verified_scheme(request)
    if scheme is not None:
        request.state.auth_scheme = scheme
    if is_public(path, request.method):
        request.state.authenticated = scheme is not None
        response = await call_next(request)
        if path in BULK_INGEST_PATHS and request.method == "POST" and response.status_code == 401:
            record_ingest_rejection()
    elif scheme is not None:
        request.state.authenticated = True
        response = await call_next(request)
    else:
        request.state.authenticated = False
        return _unauthorized(accepted_schemes())

    if path.startswith("/api/v1/config"):
        response.headers["Cache-Control"] = "no-store"
    return response


def state() -> dict:
    """Auth summary for /config and /health."""
    return {
        "mode": effective_mode(),
        "admin_token_set": bool(settings.admin_token),
        "admin_user_set": bool(settings.admin_user),
        "enabled": auth_enabled(),
    }


def log_auth_state() -> None:
    """Emit one unambiguous startup line describing the auth posture."""
    mode = effective_mode()
    if mode == _MODE_NONE:
        if _configured_mode() == _MODE_NONE:
            logger.warning("AUTH: DISABLED -- WELC_AUTH_MODE=none")
        else:
            logger.warning(
                "AUTH: DISABLED -- no credentials configured "
                "(set WELC_ADMIN_TOKEN or WELC_ADMIN_USER/WELC_ADMIN_PASSWORD)"
            )
        return
    schemes = accepted_schemes()
    label = "+".join(schemes) if schemes else "none"
    logger.info("AUTH: enabled (%s), mode=%s", label, mode)

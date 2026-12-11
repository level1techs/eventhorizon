import asyncio
import logging
import mimetypes
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response
from starlette.types import Scope

from app import auth, endpoint, tlsutil
from app.config import ensure_admin_credential, load_or_generate_token, settings
from app.database import init_db
from app.housekeeping import backfill_event_time, run_pass as run_housekeeping_pass
from app.grouping import backfill_group_keys
from app.search import run_indexer as run_search_indexer
from app.routers import (
    ingest,
    ingest_es,
    events,
    computers,
    findings,
    config as config_router,
    sse,
    analysis,
    verify,
    housekeeping,
    iocs as iocs_router,
    benign as benign_router,
    history as history_router,
)
from app.routers import event_groups

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

# Serve web fonts with their correct MIME type.  Python's mimetypes DB varies
# by distro and some builds have no .woff2 entry, so FileResponse falls back to
# text/plain.  Register explicit types before the static mount and any
# FileResponse can serve a font.
mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("font/woff", ".woff")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting Event Horizon - Event Log Collector")
    load_or_generate_token()
    logger.info("Ingest token: %s", "SET" if settings.ingest_token else "NOT SET (ingest auth disabled)")
    # Admin auth is on unless WELC_AUTH_MODE=none; raises if the generated
    # token cannot be stored, so the API never starts open by accident.
    ensure_admin_credential()
    # An invalid WELC_PUBLIC_URL / WELC_WEF_HOSTNAME stops startup with the
    # reason; the WEF host is then shared with OpenWEC via the cert directory.
    endpoint.publish_wef_hostname(endpoint.validate_at_startup())

    # TLS material is created/validated before serving.  Generation uses
    # RSA-4096 and can take a second or two, so keep it off the event loop.
    try:
        tls_info = await asyncio.to_thread(tlsutil.ensure_certs)
        if tls_info.get("enabled"):
            server = await asyncio.to_thread(tlsutil.cert_info, tls_info["cert_path"])
            ca = await asyncio.to_thread(tlsutil.cert_info, tls_info["ca_path"])
            logger.info(
                "TLS: enabled (mode=%s) server_sha256=%s ca_sha256=%s",
                tls_info.get("mode"),
                server["sha256"],
                ca["sha256"],
            )
        else:
            logger.info("TLS: disabled (mode=%s)", tls_info.get("mode"))
    except Exception as exc:  # noqa: BLE001
        logger.error("TLS initialization failed: %s", exc)
        # "provided" means the operator promised files: fail loudly.
        if (settings.tls_mode or "").lower() == "provided":
            raise

    # OpenWEC loads its copy of the certificates and the WEF host from
    # <cert dir>/openwec/.  Publishing before serving means the compose health
    # gate also guarantees OpenWEC's files are in place.
    await asyncio.to_thread(tlsutil.certificate_pass)

    auth.log_auth_state()

    await init_db()
    logger.info("Database initialized")

    # Restore GUI-provided LLM overrides.  Values that were never overridden
    # stay at the environment defaults captured in app.config.
    try:
        from app.routers.config import load_llm_overrides

        state = await load_llm_overrides()
        logger.info(
            "LLM config: source=%s enabled=%s endpoint=%s model=%s api_key=%s",
            state["source"],
            state["enabled"],
            state["endpoint"] or "(unset)",
            state["model"] or "(unset)",
            "SET" if state["api_key"] else "NOT SET",
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not restore LLM config from DB: %s", exc)

    # Restore GUI retention (persisted in app_settings) before the first
    # housekeeping pass, so a restart never purges with the defaults.
    try:
        from app.routers.config import load_retention_overrides

        retention = await load_retention_overrides()
        logger.info(
            "Retention: raw/info %sd, important %sd (source=%s)",
            retention["raw_days"], retention["important_days"], retention["source"],
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not restore retention settings from DB: %s", exc)

    # --- Periodic housekeeping --------------------------------------------
    # Time-based retention, hourly.  Each step of a pass catches its own
    # errors (see housekeeping.run_pass), so one failure never skips the rest.
    housekeeping_interval = 3600  # hourly

    async def _housekeeping_loop():
        while True:
            try:
                result = await run_housekeeping_pass(
                    info_days=settings.info_retention_days,
                    important_days=settings.important_retention_days,
                )
                logger.info("Housekeeping: %s", result)
            except Exception as e:  # noqa: BLE001 - the loop must survive
                logger.warning("Housekeeping pass failed: %s", e)
            try:
                await asyncio.sleep(housekeeping_interval)
            except asyncio.CancelledError:
                break

    housekeeping_task = asyncio.create_task(_housekeeping_loop())

    # Normalized event time and evidence class for rows that predate them
    # (or that an older build wrote after a rollback), in the background.
    async def _backfill():
        try:
            await backfill_event_time()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - retried at the next start
            logger.warning("Event time backfill failed: %s", exc)

    backfill_task = asyncio.create_task(_backfill())

    # Grouping keys for rows from before schema 3, or written by an older
    # build after a rollback (app.grouping).  It starts once the event-time
    # pass is done, so the two never rewrite the same rows at the same time.
    async def _group_key_backfill():
        await asyncio.wait({backfill_task})
        try:
            await backfill_group_keys()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - retried at the next start
            logger.warning("Group key backfill failed: %s", exc)

    group_key_task = asyncio.create_task(_group_key_backfill())

    # The search index follows the events table (app.search).  It catches up
    # from its mark, and a failure is logged and shown in health; ingest and
    # purge never wait for it.
    search_task = asyncio.create_task(run_search_indexer())

    # Daily, after the startup pass above: renew the server certificate inside
    # its renewal window (auto mode; provided mode warns), load a new one into
    # the HTTPS listener, and re-publish OpenWEC's and the bridge's copies,
    # which also carries over certificates an operator replaced by hand.
    async def _certificate_loop():
        while True:
            try:
                await asyncio.sleep(86400)
            except asyncio.CancelledError:
                break
            try:
                await asyncio.to_thread(tlsutil.certificate_pass)
            except Exception as exc:  # noqa: BLE001 - the loop must keep running
                logger.error("TLS: daily certificate pass failed: %s", exc)

    expiry_task = asyncio.create_task(_certificate_loop())

    yield
    housekeeping_task.cancel()
    backfill_task.cancel()
    group_key_task.cancel()
    search_task.cancel()
    expiry_task.cancel()
    logger.info("Shutting down Event Horizon")


app = FastAPI(
    title="Event Horizon - Event Log Collector",
    version=settings.version,
    lifespan=lifespan,
    # The interactive docs are public when served, so they are opt-in.
    docs_url="/docs" if settings.api_docs else None,
    redoc_url="/redoc" if settings.api_docs else None,
    openapi_url="/openapi.json" if settings.api_docs else None,
    description="""
Event Horizon centralizes Windows, Linux, and network events from monitored
machines and turns them into evidence-backed findings.

## Overview

- **Ingest** — endpoints forward events to `POST /api/v1/events/ingest`.
- **Events** — query, filter, and inspect normalized events.
- **Computers** — enrolled machines, their health, and per-computer event series.
- **Findings** — security / reliability / pattern findings, optionally enriched
  by LLM analysis.
- **Analysis** — send events to a configured LLM endpoint for explanation,
  pattern detection, or thread summaries.
- **SSE** — live event/finding feed via `GET /api/v1/events/stream`.
- **Setup verification** — `GET /api/v1/verify/setup` auto-checks the Windows
  Helper guide steps against live collector data.

## Auth

Admin authentication is on by default. Configure `WELC_ADMIN_TOKEN`, or
`WELC_ADMIN_USER` + `WELC_ADMIN_PASSWORD`; without either, the collector
generates a token on first start and stores it in `<storage dir>/admin_token`.
`WELC_AUTH_MODE` selects bearer, basic, either, or none (no admin auth, an
explicit opt-out).  Endpoint onboarding routes and the SPA shell stay public;
ingest can optionally require `WELC_INGEST_TOKEN`.
""",
)


# Middleware order: add_middleware PREPENDS, so the last one added is the
# OUTERMOST.  Intended chain (outer -> inner):
#   security headers -> CORS (only when configured) -> GZip -> auth -> routes
# Security headers and CORS sit outside auth so 401/502 responses carry them; GZip sits
# inside it and compresses route bodies; auth runs last before the route so it
# sees the final path/method.
@app.middleware("http")
async def _auth_middleware(request: Request, call_next):
    return await auth.auth_middleware(request, call_next)


from starlette.middleware.gzip import GZipMiddleware

app.add_middleware(GZipMiddleware, minimum_size=500)

# CORS.  The UI is served from the collector itself, so by default no other
# site may call the API (no CORS headers at all).  WELC_CORS_ORIGINS lists
# explicit origins; "*" is an explicit opt-in, and because browsers reject a
# wildcard together with credentials, it necessarily disables credentials.
_origins = [origin.strip() for origin in (settings.cors_origins or "").split(",") if origin.strip()]
if _origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_origins,
        allow_credentials=_origins != ["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )


# Baseline browser hardening on every response, including 401s and static
# files: no MIME sniffing, no framing (clickjacking), no Referer leaking
# admin URLs.  A full Content-Security-Policy is tracked separately.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
}


class SecurityHeadersMiddleware:
    """Add SECURITY_HEADERS to each HTTP response start; bodies pass untouched,
    so streaming responses (the live event feed) are unaffected."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)


# Added last, so it is the outermost layer and also covers CORS and auth replies.
app.add_middleware(SecurityHeadersMiddleware)


# --- Structured LLM transport errors ---------------------------------------
# analysis.py converts these to explicit JSON responses; these handlers are a
# safety net so an httpx error raised elsewhere can never surface as a bare 500.
@app.exception_handler(httpx.TimeoutException)
async def _llm_timeout_handler(request: Request, exc: httpx.TimeoutException):
    return JSONResponse(
        status_code=504,
        content={
            "detail": "LLM request timed out",
            "code": "llm_timeout",
            "endpoint": settings.llm_endpoint,
            "error": str(exc),
        },
    )


@app.exception_handler(httpx.RequestError)
async def _llm_request_error_handler(request: Request, exc: httpx.RequestError):
    return JSONResponse(
        status_code=502,
        content={
            "detail": "LLM endpoint unreachable",
            "code": "llm_unreachable",
            "endpoint": settings.llm_endpoint,
            "error": str(exc),
        },
    )


# API routers
app.include_router(ingest.router, prefix="/api/v1", tags=["Ingest"])
# Elasticsearch-compatible bulk ingest for Winlogbeat.  The root router also
# provides the ES ping (`GET /` / `HEAD /`) and a root `_bulk` alias; both must
# be registered before the SPA static mount below.
app.include_router(ingest_es.api_router, prefix="/api/v1", tags=["Ingest"])
app.include_router(ingest_es.root_router, tags=["Ingest"])
# NOTE: sse.router must be registered BEFORE events.router so that
# /events/stream is not shadowed by the dynamic /events/{event_id} route.
app.include_router(sse.router, prefix="/api/v1", tags=["SSE"])
# The grouped view's /events/groups, for the same reason.
app.include_router(event_groups.router, prefix="/api/v1", tags=["Events"])
app.include_router(events.router, prefix="/api/v1", tags=["Events"])
app.include_router(computers.router, prefix="/api/v1", tags=["Computers"])
app.include_router(findings.router, prefix="/api/v1", tags=["Findings"])
app.include_router(config_router.router, prefix="/api/v1", tags=["Config"])
app.include_router(analysis.router, prefix="/api/v1", tags=["Analysis"])
app.include_router(verify.router, prefix="/api/v1", tags=["Verify"])
app.include_router(housekeeping.router, prefix="/api/v1", tags=["Housekeeping"])
app.include_router(iocs_router.router, prefix="/api/v1", tags=["IOC"])
app.include_router(benign_router.router, prefix="/api/v1", tags=["Benign"])
app.include_router(history_router.router, prefix="/api/v1", tags=["History"])


@app.get(
    "/api/v1",
    summary="Root",
    description="API root: service identity, version, and a pointer to the interactive docs.",
)
async def root():
    return {
        "service": "Event Horizon - Event Log Collector",
        "version": settings.version,
        "docs": "/docs",
    }


# Serve frontend static files
static_dir = os.path.join(os.path.dirname(__file__), "..", "static")

# The Vite build emits content-hashed filenames under /assets/ (e.g.
# index-DeE1hJkz.js), so those URLs change whenever content changes and can be
# cached indefinitely. index.html is NOT hashed and is the file that references
# those hashes, so it must always be revalidated -- caching it is what pins a
# browser to a stale bundle. Nothing was sent before, so every page load paid
# to refetch the full JS/CSS.
IMMUTABLE_HEADERS = {"Cache-Control": "public, max-age=31536000, immutable"}
NO_CACHE_HEADERS = {"Cache-Control": "no-cache"}


class CachedStaticFiles(StaticFiles):
    """Serve the built frontend: real files from the build, the SPA shell otherwise.

    Containment is the parent class's job: it resolves every request inside
    ``directory`` (following symlinks) and refuses anything that lands outside
    it. On top of that:

    * an unknown ``/api`` path stays a JSON 404 instead of returning the shell;
    * a missing content-hashed asset is a real 404, not HTML that a browser
      would try to run as a script;
    * any other unknown path is an SPA route and gets ``index.html``.
    """

    async def get_response(self, path: str, scope: Scope) -> Response:
        if path == "api" or path.startswith("api/"):
            raise StarletteHTTPException(status_code=404)
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code != 404 or path == "assets" or path.startswith("assets/"):
                raise
        except ValueError:
            # Paths the OS cannot represent, such as one with an embedded NUL.
            raise StarletteHTTPException(status_code=404) from None
        return await super().get_response("index.html", scope)

    def file_response(self, full_path, stat_result, scope, status_code=200):
        response = super().file_response(full_path, stat_result, scope, status_code)
        try:
            # The parent resolves full_path with realpath; compare like with like
            # so an install path behind a symlink keeps the immutable header.
            rel = os.path.relpath(os.path.realpath(full_path), os.path.realpath(self.directory))
        except ValueError:
            rel = ""
        rel = rel.replace(os.sep, "/")
        response.headers.update(IMMUTABLE_HEADERS if rel.startswith("assets/") else NO_CACHE_HEADERS)
        return response


if os.path.exists(static_dir):
    app.mount("/", CachedStaticFiles(directory=static_dir), name="static")
    logger.info("Serving static files from %s", static_dir)

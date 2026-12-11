#!/usr/bin/env python3
"""TCP-to-HTTP bridge from OpenWEC to the collector's ingest endpoint.

OpenWEC writes one JSON event per line to this bridge over TCP.  Nothing
comes back on that socket: OpenWEC acknowledges events to the Windows client
as soon as its write completes, so a line read here counts as delivered and
the client moves on.  The bridge therefore never discards a line it read:

* A failed batch is retried in place and the queue is not pulled meanwhile.
  The queue is small and the reader awaits ``put()``, so a stalled collector
  stops the reader and TCP back-pressure stops OpenWEC from acknowledging.
* Every response is classified (``classify_status``).  Events the collector
  rejects, and lines that can never be delivered, go to a quarantine file
  (NDJSON, size-capped) with the reason.
* The bridge listens only after the collector has accepted a heartbeat, and
  on SIGTERM it stops accepting, lets the connections drain to EOF and keeps
  delivering until a deadline; whatever is still undelivered then is
  quarantined.  It exits non-zero when one of its tasks dies.

Delivery is at least once.  A batch is re-sent after a timeout or an error
even when the collector had stored it, and the collector does not
deduplicate, so such a replay is stored twice; the request timeout is
generous to keep that rare.  What remains volatile: events in the socket
buffers and in this process, a few MiB at most, die with a crash or a kill of
the bridge.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import dataclasses
import json
import logging
import math
import os
import random
import signal
import ssl
import sys
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx

logger = logging.getLogger("bridge")

DEFAULT_TARGET_URL = "http://eventhorizon:8000/api/v1/events/ingest"
HEARTBEAT = b'{"heartbeat": true}'
# Truthy spellings the collector's settings parser accepts for WELC_WEB_TLS.
_TRUE = frozenset({"1", "true", "yes", "on", "t", "y"})


def default_target_url(env) -> str:
    """The collector's ingest URL on the compose network, following its listener.

    The collector serves HTTPS on WELC_PORT when WELC_WEB_TLS is on and plain
    HTTP otherwise; plain HTTP to an HTTPS listener could never connect.
    """
    tls = str(env.get("WELC_WEB_TLS", "") or "").strip().lower() in _TRUE
    port = str(env.get("WELC_PORT", "") or "").strip() or "8000"
    if not port.isdigit():
        raise ValueError(f"WELC_PORT={port!r} is not a port number")
    return f"{'https' if tls else 'http'}://eventhorizon:{port}/api/v1/events/ingest"

# Response classes (see classify_status).
OK = "ok"                # delivered
SPLIT = "split"          # 413: the request is too large; halve the batch
TRANSIENT = "transient"  # busy or unreachable: back off and retry
CONFIG = "config"        # the request can never succeed as configured: hold
SERVER = "server"        # 500 or a bridge error: bisect, then quarantine


def classify_status(status: int) -> str:
    """Map every HTTP status to a response class; no status is left out."""
    if 200 <= status < 300:
        return OK
    if status == 413:
        return SPLIT
    if status in (429, 502, 503, 504):
        return TRANSIENT
    if 300 <= status < 500:
        return CONFIG
    if 500 <= status < 600:
        return SERVER
    return CONFIG


@dataclasses.dataclass
class Config:
    target_url: str = DEFAULT_TARGET_URL
    auth_token: str = ""
    # For an https target: the CA the collector's certificate must chain to,
    # and the name it must carry (empty: the host of target_url).
    ca_file: str = "/certs/ca.pem"
    tls_server_name: str = ""
    listen_host: str = "0.0.0.0"
    listen_port: int = 9000
    batch_size: int = 50
    # Seconds from the first event of a batch until it is sent, full or not.
    batch_interval: float = 2.0
    # About two batches.  Everything queued is already acknowledged to the
    # endpoints, so a larger queue only enlarges what a crash loses.
    max_queue: int = 100
    # Also the reader limit: asyncio buffers at most twice this per
    # connection before it stops reading the socket.
    max_line_bytes: int = 1024 * 1024
    quarantine_file: str = "/var/lib/bridge/quarantine.ndjson"
    quarantine_max_bytes: int = 64 * 1024 * 1024
    # Delivery deadline after SIGTERM; compose's stop_grace_period is longer.
    drain_seconds: float = 20.0
    # Generous on purpose: a slow answer that would have succeeded must not be
    # retried, because the collector stores a re-sent batch again.
    request_timeout: float = 60.0
    backoff_min: float = 1.0
    backoff_max: float = 60.0
    # Retry interval while the collector answers with a configuration error.
    hold_interval: float = 60.0
    # A batch failing with 500 this many times in a row is bisected; a single
    # event failing this many times is quarantined.
    server_error_attempts: int = 3
    summary_interval: float = 60.0
    # A failure lasting this long is logged as an alarm, once per minute.
    alarm_after: float = 300.0
    repeat_every: float = 60.0

    @classmethod
    def from_env(cls, env=None) -> "Config":
        env = os.environ if env is None else env

        def read(name, default, cast=str):
            value = str(env.get(name, "") or "").strip()
            if not value:
                return default
            try:
                return cast(value)
            except ValueError:
                raise ValueError(f"{name}={value!r} is not a valid {cast.__name__}") from None

        batch_size = read("BRIDGE_BATCH_SIZE", cls.batch_size, int)
        config = cls(
            target_url=read("BRIDGE_TARGET_URL", default_target_url(env)),
            auth_token=str(env.get("BRIDGE_AUTH_TOKEN", "") or "").strip(),
            ca_file=read("BRIDGE_CA_FILE", cls.ca_file),
            tls_server_name=read("BRIDGE_TLS_SERVER_NAME", ""),
            listen_host=read("BRIDGE_LISTEN_HOST", cls.listen_host),
            listen_port=read("BRIDGE_LISTEN_PORT", cls.listen_port, int),
            batch_size=batch_size,
            batch_interval=read("BRIDGE_BATCH_INTERVAL", cls.batch_interval, float),
            max_queue=read("BRIDGE_MAX_QUEUE", 2 * batch_size, int),
            max_line_bytes=read("BRIDGE_MAX_LINE_BYTES", cls.max_line_bytes, int),
            quarantine_file=read("BRIDGE_QUARANTINE_FILE", cls.quarantine_file),
            quarantine_max_bytes=read("BRIDGE_QUARANTINE_MAX_BYTES", cls.quarantine_max_bytes, int),
            drain_seconds=read("BRIDGE_DRAIN_SECONDS", cls.drain_seconds, float),
            request_timeout=read("BRIDGE_REQUEST_TIMEOUT", cls.request_timeout, float),
        )
        for name in ("batch_size", "max_queue", "max_line_bytes", "quarantine_max_bytes"):
            if getattr(config, name) < 1:
                raise ValueError(f"BRIDGE_{name.upper()} must be at least 1")
        return config


# --- Reading and transforming lines -------------------------------------------


class InvalidLine(ValueError):
    """A line that can never become an event: the reason is in the message."""


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise InvalidLine(f"non-finite number {text}")
    return value


def _reject_constant(name: str):
    raise InvalidLine(f"non-finite number {name}")


def parse_line(line: bytes) -> dict:
    """Decode one line as a JSON object; raise InvalidLine with the reason."""
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidLine(f"not UTF-8 ({exc.reason} at byte {exc.start})") from None
    try:
        value = json.loads(text, parse_float=_finite_float, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise InvalidLine(f"not JSON ({exc.msg} at character {exc.pos})") from None
    except RecursionError:
        raise InvalidLine("JSON nested too deeply") from None
    if not isinstance(value, dict):
        raise InvalidLine(f"not a JSON object (a JSON {type(value).__name__})")
    return value


def _nested_get(d, *keys, default=""):
    """Return d[k1][k2]... or default if any key is missing."""
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def _client_identity(openwec):
    """The authenticated sender of an event, or '' when OpenWEC names none.

    OpenWEC 0.3.0 reports it as ``Principal``; later releases add ``Client``
    and deprecate ``Principal``.  Under TLS authentication it is the common
    name of the client certificate the collector issued to that machine.
    """
    for key in ("Client", "Principal"):
        value = openwec.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def transform_event(raw):
    """
    Convert an OpenWEC Json-format event into Event Horizon's flat ingest
    schema. OpenWEC events look like:

        {"System": {...}, "EventData": {...}, "RenderingInfo": {...},
         "OpenWEC": {...}}

    Every line is transformed; there is no pass-through for lines that
    already look flat, so a peer cannot choose the stored fields.
    """
    if not isinstance(raw, dict):
        raise TypeError(f"an OpenWEC event is a JSON object, not {type(raw).__name__}")

    system = raw.get("System") if isinstance(raw.get("System"), dict) else {}
    event_data = raw.get("EventData") if isinstance(raw.get("EventData"), dict) else {}
    rendering = raw.get("RenderingInfo") if isinstance(raw.get("RenderingInfo"), dict) else {}
    openwec = raw.get("OpenWEC") if isinstance(raw.get("OpenWEC"), dict) else {}
    client = _client_identity(openwec)

    # Extract computer name
    computer = system.get("Computer", "")
    if not computer:
        computer = client or "unknown"

    # EventID: unwrap {"Value": N}
    event_id = system.get("EventID", 0)
    if isinstance(event_id, dict):
        event_id = event_id.get("Value", 0)

    # Channel
    channel = system.get("Channel", "ForwardedEvents")
    if not channel:
        channel = _nested_get(openwec, "Subscription", "Name", default="ForwardedEvents")

    # Timestamp: unwrap {"SystemTime": iso}
    ts = system.get("TimeCreated", "")
    if isinstance(ts, dict):
        ts = ts.get("SystemTime", "")
    if not ts:
        ts = openwec.get("TimeReceived", "")

    # Level
    level_map = {0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose"}
    level = system.get("Level", 0)
    if isinstance(level, dict):
        level = level.get("Value", 0)
    if isinstance(level, int):
        level = level_map.get(level, "info")
    level = str(level).lower()

    # Prefer the rendered level string when it is one of ours.
    if rendering.get("Level"):
        rendered = str(rendering.get("Level", "")).lower()
        if rendered in ("critical", "error", "warning", "info", "verbose"):
            level = rendered

    # Provider
    provider = system.get("Provider", {})
    if isinstance(provider, dict):
        provider_name = provider.get("Name", "")
    else:
        provider_name = str(provider)

    # Message from RenderingInfo
    message = rendering.get("Message", "")
    if not message and event_data:
        message = json.dumps(event_data, ensure_ascii=False)

    # Keywords
    keywords = system.get("Keywords", "")
    if isinstance(keywords, dict):
        keywords = keywords.get("Value", "")
    keywords = str(keywords)

    # Process/Thread IDs
    execution = system.get("Execution") if isinstance(system.get("Execution"), dict) else {}
    process_id = execution.get("ProcessID")
    thread_id = execution.get("ThreadID")

    # Security/User
    security = system.get("Security") if isinstance(system.get("Security"), dict) else {}
    user_sid = security.get("UserID", "")

    # Correlation
    correlation = system.get("Correlation") if isinstance(system.get("Correlation"), dict) else {}
    correlation_id = correlation.get("ActivityID", "")

    # Build flat event
    result = {
        "source_computer": computer,
        "channel": channel,
        "event_id": event_id,
        "provider_name": provider_name,
        "timestamp": ts,
        "level": level,
        "message": message,
        "computer_name": computer,
        "user_sid": user_sid,
        "process_id": process_id,
        "thread_id": thread_id,
        "correlation_id": correlation_id,
        "keywords": keywords,
        "ip_address": openwec.get("IpAddress", ""),
        "raw_json": json.dumps(raw, ensure_ascii=False)
    }
    # The Windows event record number, passed on as data.
    record_id = system.get("EventRecordID")
    if isinstance(record_id, dict):
        record_id = record_id.get("Value")
    if record_id is not None and record_id != "":
        result["record_id"] = record_id
    # The machine that authenticated to OpenWEC observed (or relayed) the
    # event; System.Computer stays the host it describes.  Without a client
    # identity the collector defaults the observer to source_computer.
    if client:
        result["observer"] = client

    return result


def encode_event(line: bytes) -> bytes:
    """Parse, transform and encode one line; raise when it can never be sent."""
    flat = transform_event(parse_line(line))
    return json.dumps(flat, ensure_ascii=False, allow_nan=False).encode("utf-8")


def batch_body(encoded: list[bytes]) -> bytes:
    """Always a JSON list, so no line reaches the heartbeat or probe paths."""
    return b"[" + b",".join(encoded) + b"]"


# --- Quarantine ------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Quarantine:
    """Append-only NDJSON file for events that cannot be delivered.

    Each record keeps the original line, so nothing OpenWEC acknowledged is
    lost silently.  Writes are fsynced.  The file is capped: once full,
    ``write`` returns False and logs it, and the operator moves the file
    away to make room.
    """

    def __init__(self, path: str, max_bytes: int):
        self.path = path
        self.max_bytes = max_bytes
        self._last_error_log = None

    def write(self, line: bytes, reason: str) -> bool:
        record = {"time": _utc_now(), "reason": reason}
        try:
            record["line"] = line.decode("utf-8")
        except UnicodeDecodeError:
            record["line_base64"] = base64.b64encode(line).decode("ascii")
        data = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            try:
                size = os.path.getsize(self.path)
            except FileNotFoundError:
                size = 0
            if size + len(data) > self.max_bytes:
                self._error(
                    "QUARANTINE FULL: %s holds %d of %d bytes; move it away to make room",
                    self.path, size, self.max_bytes,
                )
                return False
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as exc:
            self._error("QUARANTINE UNAVAILABLE: cannot write %s: %s", self.path, exc)
            return False
        logger.warning("QUARANTINE: kept one event in %s: %s", self.path, reason)
        return True

    def _error(self, message, *args):
        now = time.monotonic()
        if self._last_error_log is None or now - self._last_error_log >= 60:
            self._last_error_log = now
            logger.error(message, *args)


# --- Delivery state ----------------------------------------------------------------


@dataclasses.dataclass
class Counters:
    received: int = 0         # lines read from OpenWEC
    delivered: int = 0        # events the collector accepted
    duplicates: int = 0       # of those, reported as already stored (if the answer says)
    rejected: int = 0         # refused per item in a 2xx response (quarantined)
    invalid: int = 0          # lines that could not be parsed or transformed
    quarantined: int = 0      # records written to the quarantine file
    oversized: int = 0        # lines over the size cap (dropped; size logged)
    failed_attempts: int = 0  # requests that did not deliver


@dataclasses.dataclass
class Outcome:
    kind: str
    detail: str
    status: int | None = None
    retry_after: float | None = None
    body: dict | None = None


class FailureLog:
    """Log a failure when it starts, then at most once a minute, not per attempt.

    A configuration error is logged as soon as it appears and as an error;
    any other failure becomes an error (an alarm) once it has lasted
    ``alarm_after`` seconds.
    """

    def __init__(self, what: str, config: Config, meanwhile: str):
        self.what = what
        self.config = config
        self.meanwhile = meanwhile
        self.since = None
        self.attempts = 0
        self.kind = OK
        self._last_log = 0.0

    @property
    def state(self) -> str:
        return OK if self.since is None else self.kind

    def failed(self, outcome: Outcome) -> None:
        now = time.monotonic()
        self.attempts += 1
        previous, self.kind = self.kind, outcome.kind
        if self.since is None:
            self.since = now
            self._log(outcome, now, f"{self.what} failed: {outcome.detail}; {self.meanwhile}")
            return
        became_config = outcome.kind == CONFIG and previous != CONFIG
        if became_config or now - self._last_log >= self.config.repeat_every:
            self._log(outcome, now, f"{self.what} still failing after {now - self.since:.0f} s "
                                    f"({self.attempts} attempts): {outcome.detail}")

    def _log(self, outcome: Outcome, now: float, message: str) -> None:
        self._last_log = now
        alarm = now - self.since >= self.config.alarm_after
        if alarm and outcome.status is None:  # no answer at all, not an HTTP error
            message += (
                f". If the collector is up, check BRIDGE_TARGET_URL "
                f"({self.config.target_url}), WELC_PORT and WELC_WEB_TLS"
            )
        level = logging.ERROR if outcome.kind == CONFIG or alarm else logging.WARNING
        logger.log(level, "%s", message)

    def recovered(self) -> None:
        if self.since is not None:
            logger.info(
                "%s recovered after %.0f s and %d failed attempts",
                self.what, time.monotonic() - self.since, self.attempts,
            )
        self.since = None
        self.attempts = 0
        self.kind = OK


class _Item:
    __slots__ = ("line", "encoded")

    def __init__(self, line: bytes, encoded: bytes):
        self.line = line
        self.encoded = encoded


class _Part:
    """A slice of a batch, delivered or bisected as a unit."""

    __slots__ = ("items", "failures")

    def __init__(self, items: list[_Item]):
        self.items = items
        self.failures = 0


class BridgeFailure(RuntimeError):
    """A bridge task died; the process exits non-zero so it is restarted."""


_EOF = object()  # queued after the last line during shutdown


class ConfigError(Exception):
    """The bridge cannot be set up as configured; the message says why."""


def _tls_verification_failure(exc: BaseException) -> str:
    """The certificate verification error behind a transport error, or ''."""
    seen = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return current.verify_message or str(current)
        current = current.__cause__ or current.__context__
    return ""


def _retry_after(response: httpx.Response) -> float | None:
    value = (response.headers.get("retry-after") or "").strip()
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _error_code(response: httpx.Response) -> str:
    """The collector's machine-readable error code (e.g. storage_full), or ''."""
    try:
        body = response.json()
    except ValueError:
        return ""
    code = body.get("code") if isinstance(body, dict) else None
    return code[:64] if isinstance(code, str) else ""


def _status_detail(status: int, token_set: bool) -> str:
    if status in (401, 403):
        if token_set:
            return (
                f"HTTP {status}: the collector rejected the ingest token; BRIDGE_AUTH_TOKEN "
                "must equal the collector's WELC_INGEST_TOKEN (set it once in .env)"
            )
        return (
            f"HTTP {status}: the collector requires an ingest token and the bridge has "
            "none; set WELC_INGEST_TOKEN in .env and recreate the stack"
        )
    if status == 404:
        return "HTTP 404: BRIDGE_TARGET_URL does not name the ingest endpoint"
    if 300 <= status < 400:
        return f"HTTP {status}: redirected; check the scheme and port of BRIDGE_TARGET_URL"
    return f"HTTP {status}"


class EventBridge:
    def __init__(self, config: Config, client: httpx.AsyncClient | None = None):
        self.config = config
        self.client = client
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=config.max_queue)
        self.stats = Counters()
        self.quarantine = Quarantine(config.quarantine_file, config.quarantine_max_bytes)
        self.delivery = FailureLog(
            "delivery to the collector", config, "holding the events and retrying"
        )
        self.server: asyncio.Server | None = None
        self.listening = asyncio.Event()
        self._connections: dict[asyncio.Task, asyncio.StreamWriter] = {}
        self._held: list[bytes] = []        # lines a cancelled reader still held
        self._batch: list[bytes] = []       # lines collected, not yet prepared
        self._pending: collections.deque = collections.deque()  # unresolved parts
        self._attempt = 0
        self._eof = False
        self._owns_client = client is None
        self._reload_client = False
        self._https = config.target_url.lower().startswith("https://")

    # --- HTTP ---------------------------------------------------------------

    def _new_client(self) -> httpx.AsyncClient:
        """One long-lived client: one connection pool and one CA load."""
        headers = {"Content-Type": "application/json", "User-Agent": "eventhorizon-bridge"}
        if self.config.auth_token:
            headers["Authorization"] = f"Bearer {self.config.auth_token}"
        verify = True
        if self._https:
            try:
                verify = ssl.create_default_context(cafile=self.config.ca_file)
            except (OSError, ssl.SSLError) as exc:
                raise ConfigError(
                    f"cannot load the collector CA from BRIDGE_CA_FILE={self.config.ca_file}: {exc}"
                ) from None
        # Proxy variables are ignored: the target is the collector's compose service.
        return httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(self.config.request_timeout, connect=10.0),
            follow_redirects=False,
            trust_env=False,
            verify=verify,
        )

    async def _first_client(self, stop: asyncio.Event) -> httpx.AsyncClient | None:
        """Build the client, retrying while the CA is unreadable; None if stopped."""
        log = FailureLog(
            "loading the collector CA", self.config,
            "not listening for OpenWEC until it loads; retrying",
        )
        while not stop.is_set():
            try:
                client = self._new_client()
            except ConfigError as exc:
                log.failed(Outcome(CONFIG, str(exc)))
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(stop.wait(), self.config.hold_interval)
                continue
            log.recovered()
            return client
        return None

    async def _fresh_client(self) -> Outcome | None:
        """After a failed verification, re-read the CA (it may have been replaced)."""
        self._reload_client = False
        try:
            client = self._new_client()
        except ConfigError as exc:
            return Outcome(CONFIG, str(exc))
        old, self.client = self.client, client
        await old.aclose()
        return None

    async def post(self, body: bytes) -> Outcome:
        """POST one body to the collector and classify the result."""
        if self._reload_client and self._owns_client:
            failed = await self._fresh_client()
            if failed is not None:
                return failed
        extensions = None
        if self._https and self.config.tls_server_name:
            # Connect to the compose service, verify the name in the certificate.
            extensions = {"sni_hostname": self.config.tls_server_name}
        try:
            response = await self.client.post(
                self.config.target_url, content=body, extensions=extensions
            )
        except httpx.TimeoutException as exc:
            return Outcome(TRANSIENT, f"timed out ({type(exc).__name__})")
        except (httpx.UnsupportedProtocol, httpx.InvalidURL) as exc:
            return Outcome(CONFIG, f"BRIDGE_TARGET_URL is unusable: {exc}")
        except httpx.TransportError as exc:
            failure = _tls_verification_failure(exc)
            if failure:
                self._reload_client = True
                name = self.config.tls_server_name or "the host of BRIDGE_TARGET_URL"
                return Outcome(
                    CONFIG,
                    f"the collector's certificate failed verification ({failure}); it must "
                    f"chain to BRIDGE_CA_FILE={self.config.ca_file} and name {name}",
                )
            return Outcome(TRANSIENT, f"cannot reach the collector: {str(exc) or type(exc).__name__}")
        except Exception as exc:  # noqa: BLE001 - classified, never dropped
            return Outcome(SERVER, f"bridge error while sending: {exc!r}")
        status = response.status_code
        kind = classify_status(status)
        outcome = Outcome(kind, _status_detail(status, bool(self.config.auth_token)), status=status)
        if kind == OK:
            try:
                body_json = response.json()
            except ValueError:
                body_json = None
            outcome.body = body_json if isinstance(body_json, dict) else {}
            return outcome
        code = _error_code(response)  # e.g. 503 storage_busy or storage_full
        if code:
            outcome.detail += f" ({code})"
        if kind == TRANSIENT:
            outcome.retry_after = _retry_after(response)
        return outcome

    def _backoff(self, retry_after: float | None = None) -> float:
        """Exponential backoff with jitter, honouring Retry-After."""
        self._attempt += 1
        if retry_after is not None:
            return min(retry_after, self.config.backoff_max)
        # The exponent is bounded so a days-long outage cannot overflow it.
        exponent = min(self._attempt - 1, 30)
        delay = min(self.config.backoff_max, self.config.backoff_min * (2 ** exponent))
        return delay / 2 + random.uniform(0, delay / 2)

    # --- Startup ------------------------------------------------------------

    async def self_check(self, stop: asyncio.Event) -> bool:
        """Post a heartbeat until the collector accepts it; False if stopped first.

        The bridge listens only afterwards: until then OpenWEC cannot connect,
        answers its clients with an error and acknowledges nothing.
        """
        token = "set" if self.config.auth_token else "not set"
        logger.info(
            "checking %s before listening (ingest token %s)", self.config.target_url, token
        )
        if self._https:
            logger.info(
                "the collector's certificate must chain to %s and name %s",
                self.config.ca_file,
                self.config.tls_server_name or "the host of BRIDGE_TARGET_URL",
            )
        check = FailureLog(
            "the startup check of the collector", self.config,
            "not listening for OpenWEC until it passes; retrying",
        )
        while not stop.is_set():
            outcome = await self.post(HEARTBEAT)
            if outcome.kind == OK:
                check.recovered()
                self._attempt = 0
                logger.info("the collector accepted the bridge (HTTP %s)", outcome.status)
                return True
            check.failed(outcome)
            if outcome.kind in (CONFIG, SPLIT):
                delay = self.config.hold_interval
            else:
                delay = self._backoff(outcome.retry_after)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stop.wait(), delay)
        return False

    # --- Reading ------------------------------------------------------------

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        task = asyncio.current_task()
        self._connections[task] = writer
        logger.info("OpenWEC connected from %s", peer)
        held = None
        try:
            while True:
                line = await self._read_line(reader, peer)
                if line is None:
                    continue  # oversized: consumed and logged; the connection stays
                if not line:
                    break  # EOF
                if not line.strip():
                    continue
                held = line
                # Blocks while the queue is full: back-pressure to OpenWEC.
                await self.queue.put(line)
                held = None
                self.stats.received += 1
        except asyncio.CancelledError:
            if held is not None:
                self._held.append(held)
            raise
        except OSError as exc:
            logger.warning("connection from %s failed: %s", peer, exc)
        except Exception:  # noqa: BLE001 - one connection's failure is logged, not fatal
            logger.exception("reading from %s failed", peer)
        finally:
            self._connections.pop(task, None)
            writer.close()
            logger.info("OpenWEC disconnected from %s", peer)

    async def _read_line(self, reader: asyncio.StreamReader, peer):
        """Read one line; None for an oversized line, b"" at EOF.

        An oversized line is consumed through its terminator, whether or not
        the terminator had arrived when the limit was hit, and its full size
        is logged; the next line is never touched.
        """
        try:
            return await reader.readuntil(b"\n")
        except asyncio.IncompleteReadError as exc:
            return exc.partial  # EOF; a final line without a terminator still counts
        except asyncio.LimitOverrunError as exc:
            overrun = exc
        size = 0
        while True:
            # Everything before the reported position belongs to this line.
            await reader.readexactly(overrun.consumed)
            size += overrun.consumed
            try:
                tail = await reader.readuntil(b"\n")
            except asyncio.LimitOverrunError as again:
                overrun = again
                continue
            except asyncio.IncompleteReadError as exc:
                size += len(exc.partial)
                break
            size += len(tail) - 1
            break
        self.stats.oversized += 1
        logger.warning(
            "Dropping oversized line from %s: %d bytes exceeds the %d-byte limit",
            peer, size, self.config.max_line_bytes,
        )
        return None

    # --- Delivering ---------------------------------------------------------

    def _quarantine(self, line: bytes, reason: str) -> bool:
        ok = self.quarantine.write(line.rstrip(b"\r\n"), reason)
        if ok:
            self.stats.quarantined += 1
        return ok

    def _discard(self, line: bytes, reason: str) -> None:
        """Set aside a line that can never be delivered, whatever happens."""
        if not self._quarantine(line, reason):
            preview = line[:200].decode("utf-8", "replace")
            logger.error("LOST one event (%s); first bytes: %s", reason, preview)

    def prepare(self, lines: list[bytes]) -> list[_Item]:
        """Encode each line on its own: a bad line never costs its neighbours."""
        items = []
        for line in lines:
            try:
                encoded = encode_event(line.strip())
            except InvalidLine as exc:
                reason = str(exc)
            except Exception as exc:  # noqa: BLE001 - per event, by design
                reason = f"cannot transform: {exc!r}"
            else:
                items.append(_Item(line, encoded))
                continue
            self.stats.invalid += 1
            self._discard(line, reason)
        return items

    def _accepted(self, part: _Part, outcome: Outcome) -> None:
        body = outcome.body or {}
        rejected = 0
        entries = body.get("rejected")
        if isinstance(entries, list):
            for entry in entries:
                index = entry.get("index") if isinstance(entry, dict) else None
                if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(part.items):
                    rejected += 1
                    reason = str(entry.get("reason") or "no reason given")
                    self._discard(part.items[index].line, f"rejected by the collector: {reason}")
                else:
                    logger.warning("the collector reported a rejection the bridge cannot match: %r", entry)
        duplicates = body.get("duplicates")
        if isinstance(duplicates, list):
            duplicates = len(duplicates)
        if isinstance(duplicates, int) and not isinstance(duplicates, bool):
            self.stats.duplicates += duplicates
        self.stats.rejected += rejected
        self.stats.delivered += len(part.items) - rejected

    def _split(self, part: _Part) -> None:
        middle = len(part.items) // 2
        self._pending.popleft()
        self._pending.extendleft([_Part(part.items[middle:]), _Part(part.items[:middle])])

    async def deliver(self, items: list[_Item]) -> None:
        """Deliver items in order.  Returns once every one is delivered or set aside."""
        self._pending.append(_Part(items))
        while self._pending:
            part = self._pending[0]
            outcome = await self.post(batch_body([item.encoded for item in part.items]))
            if outcome.kind == OK:
                self._accepted(part, outcome)
                self._pending.popleft()
                self._attempt = 0
                self.delivery.recovered()
                continue
            self.stats.failed_attempts += 1
            if outcome.kind == SPLIT:
                if len(part.items) > 1:
                    self._split(part)
                else:
                    self._discard(part.items[0].line, "the collector refuses the event as too large (HTTP 413)")
                    self._pending.popleft()
                continue
            self.delivery.failed(outcome)
            if outcome.kind == CONFIG:
                await asyncio.sleep(self.config.hold_interval)
                continue
            if outcome.kind == SERVER:
                part.failures += 1
                if part.failures >= self.config.server_error_attempts:
                    if len(part.items) > 1:
                        self._split(part)
                        continue
                    reason = f"failed {part.failures} times on its own: {outcome.detail}"
                    if self._quarantine(part.items[0].line, reason):
                        self._pending.popleft()
                        continue
                    # Nowhere to set it aside: keep holding it rather than lose it.
                    await asyncio.sleep(self.config.hold_interval)
                    continue
            await asyncio.sleep(self._backoff(outcome.retry_after))

    async def collect_batch(self) -> list[bytes] | None:
        """Up to batch_size lines; the deadline counts from the first line."""
        self._batch = lines = []
        first = await self.queue.get()
        if first is _EOF:
            self._eof = True
            return None
        lines.append(first)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.config.batch_interval
        while len(lines) < self.config.batch_size:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                async with asyncio.timeout(remaining):
                    line = await self.queue.get()
            except TimeoutError:
                break
            if line is _EOF:
                self._eof = True
                break
            lines.append(line)
        return lines

    async def process(self) -> None:
        """Collect and deliver batches until the end-of-input marker."""
        while not self._eof:
            lines = await self.collect_batch()
            if lines is None:
                break
            items = self.prepare(lines)
            self._batch = []
            if items:
                await self.deliver(items)

    def _unresolved(self) -> list[bytes]:
        """Take every line read but not yet delivered or set aside."""
        lines = list(self._batch)
        for part in self._pending:
            lines.extend(item.line for item in part.items)
        while not self.queue.empty():
            line = self.queue.get_nowait()
            if line is not _EOF:
                lines.append(line)
        lines.extend(self._held)
        self._batch, self._held = [], []
        self._pending.clear()
        return lines

    async def _set_aside(self, processor: asyncio.Task, reason: str) -> None:
        """Stop delivering and quarantine everything read but not delivered.

        The readers are allowed a moment to hand over the lines their
        connections still buffer, so those are kept too.
        """
        loop = asyncio.get_running_loop()
        processor.cancel()
        await asyncio.gather(processor, return_exceptions=True)
        lines = self._unresolved()
        readers = [task for task in self._connections if not task.done()]
        end = loop.time() + 1.0
        while readers and loop.time() < end:
            lines.extend(self._unresolved())  # makes room, so blocked readers go on
            await asyncio.wait(readers, timeout=0.05)
            readers = [task for task in readers if not task.done()]
        for task in readers:
            task.cancel()
        await asyncio.gather(*readers, return_exceptions=True)
        lines.extend(self._unresolved())
        if not lines:
            return
        kept = sum(1 for line in lines if self._quarantine(line, reason))
        logger.error(
            "%d events read from OpenWEC were not delivered (%s); %d of them kept in %s",
            len(lines), reason, kept, self.config.quarantine_file,
        )

    def _close_connections(self) -> None:
        """Accept nothing new; already-buffered lines stay readable, then EOF."""
        self.server.close()
        for writer in list(self._connections.values()):
            writer.close()

    # --- Running ------------------------------------------------------------

    async def summaries(self) -> None:
        last = None
        while True:
            await asyncio.sleep(self.config.summary_interval)
            snapshot = dataclasses.astuple(self.stats)
            state = self.delivery.state
            if snapshot != last or state != OK:
                last = snapshot
                s = self.stats
                logger.info(
                    "summary: received=%d delivered=%d duplicates=%d rejected=%d invalid=%d "
                    "quarantined=%d oversized=%d failed_attempts=%d queue=%d/%d state=%s",
                    s.received, s.delivered, s.duplicates, s.rejected, s.invalid,
                    s.quarantined, s.oversized, s.failed_attempts,
                    self.queue.qsize(), self.config.max_queue, state,
                )

    async def run(self, stop: asyncio.Event) -> None:
        """Check the collector, listen, deliver; on ``stop``, drain and return.

        Raises BridgeFailure when a task dies and OSError when the listener
        cannot be opened; both end the process with a non-zero status.
        """
        if self._owns_client:
            self.client = await self._first_client(stop)
            if self.client is None:
                return
        try:
            if not await self.self_check(stop):
                return
            self.server = await asyncio.start_server(
                self.handle_client,
                self.config.listen_host,
                self.config.listen_port,
                limit=self.config.max_line_bytes,
            )
            address = self.server.sockets[0].getsockname()
            logger.info("listening for OpenWEC on %s:%s", address[0], address[1])
            self.listening.set()
            await self._serve(stop)
        finally:
            if self.server is not None:
                self.server.close()
            if self._owns_client:
                await self.client.aclose()

    async def _serve(self, stop: asyncio.Event) -> None:
        processor = asyncio.create_task(self.process(), name="processor")
        summary = asyncio.create_task(self.summaries(), name="summary")
        stopper = asyncio.create_task(stop.wait(), name="stop")
        try:
            done, _ = await asyncio.wait(
                {processor, summary, stopper}, return_when=asyncio.FIRST_COMPLETED
            )
            if stopper not in done:
                dead = processor if processor in done else summary
                error = None if dead.cancelled() else dead.exception()
                logger.critical("the %s task stopped: %r", dead.get_name(), error)
                self._close_connections()
                await self._set_aside(processor, "the bridge restarted after an internal error")
                raise BridgeFailure(f"the {dead.get_name()} task stopped: {error!r}")
            await self._drain(processor)
        finally:
            for task in (processor, summary, stopper):
                task.cancel()
            for task in list(self._connections):
                task.cancel()
            await asyncio.gather(processor, summary, stopper, return_exceptions=True)

    async def _drain(self, processor: asyncio.Task) -> None:
        """Stop accepting, read what the connections hold, deliver until the deadline.

        Order matters: closing the listener and the transports first lets
        every reader run to EOF, so the lines already buffered reach the
        queue; the end-of-input marker then follows the last of them.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.config.drain_seconds
        logger.info(
            "stopping: no new connections; delivering what was read (up to %.0f s)",
            self.config.drain_seconds,
        )
        readers = list(self._connections)
        self._close_connections()
        if readers:
            await asyncio.wait(readers, timeout=max(0.0, deadline - loop.time()))
        if all(task.done() for task in readers):
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.queue.put(_EOF), max(0.0, deadline - loop.time()))
        await asyncio.wait({processor}, timeout=max(0.0, deadline - loop.time()))
        if processor.done():
            if not processor.cancelled() and processor.exception() is not None:
                raise BridgeFailure(f"the processor task stopped: {processor.exception()!r}")
            logger.info("stopped: every event read was delivered or set aside")
            return
        await self._set_aside(processor, "not delivered before the shutdown deadline")


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] bridge: %(message)s")
    try:
        config = Config.from_env()
    except ValueError as exc:
        logger.critical("invalid configuration: %s", exc)
        return 2
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    bridge = EventBridge(config)
    try:
        await bridge.run(stop)
    except BridgeFailure as exc:
        logger.critical("%s; exiting so the container restarts", exc)
        return 1
    except OSError as exc:
        logger.critical(
            "cannot listen on %s:%s: %s", config.listen_host, config.listen_port, exc
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

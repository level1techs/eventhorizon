"""The address agents use to reach this collector.

One setting is the source of truth: ``WELC_PUBLIC_URL`` (``scheme://host[:port]``),
the URL agents and browsers use for the web UI and HTTP ingest. Native Windows
Event Forwarding reaches OpenWEC on the same host, port 5986, unless
``WELC_WEF_HOSTNAME`` names a different host. Helper scripts, certificate
names, and the OpenWEC configuration all derive from this, so they cannot
disagree.

Nothing here guesses: the request Host header and container addresses are
never used. When ``WELC_PUBLIC_URL`` is unset, the helper scripts refuse with a
clear message instead of embedding an address that may not work.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from app.config import settings
from app.helper_inputs import CollectorEndpoint, normalize_host

logger = logging.getLogger(__name__)

WEF_PORT = "5986"

# Shared with the OpenWEC container through the certificate directory.
WEF_HOSTNAME_FILE = "wef-hostname"

PUBLIC_URL_EXAMPLE = "https://collector.example.lan or http://192.0.2.10:8000"


@dataclass(frozen=True)
class CollectorAddress:
    """Validated addresses for the web/ingest listener and for native WEF."""

    http: CollectorEndpoint
    wef_host: str
    wef_port: str = WEF_PORT


def parse_public_url(value: str) -> CollectorEndpoint:
    """Validate ``WELC_PUBLIC_URL``; raise ValueError with the reason otherwise."""
    text = (value or "").strip()
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"WELC_PUBLIC_URL must look like {PUBLIC_URL_EXAMPLE}")
    if "@" in parts.netloc:
        raise ValueError("WELC_PUBLIC_URL must not contain a user name or password")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError(
            "WELC_PUBLIC_URL must not have a path, query or fragment; "
            "the collector is always served from the root"
        )
    try:
        port = parts.port
    except ValueError:
        raise ValueError("WELC_PUBLIC_URL has an invalid port") from None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    try:
        return CollectorEndpoint(parts.scheme, parts.hostname or "", str(port))
    except ValueError as exc:
        raise ValueError(f"WELC_PUBLIC_URL: {exc}") from None


def configured_address() -> CollectorAddress | None:
    """The configured address, or None when ``WELC_PUBLIC_URL`` is unset.

    Raises ValueError when either setting is invalid.
    """
    if not (settings.public_url or "").strip():
        return None
    http = parse_public_url(settings.public_url)
    wef_setting = (settings.wef_hostname or "").strip()
    if wef_setting:
        try:
            wef_host = normalize_host(wef_setting)
        except ValueError as exc:
            raise ValueError(f"WELC_WEF_HOSTNAME: {exc}") from None
    else:
        wef_host = http.host
    return CollectorAddress(http=http, wef_host=wef_host)


def validate_at_startup() -> CollectorAddress | None:
    """Check the address settings once at startup.

    An invalid value stops the collector with the reason. An unset
    ``WELC_PUBLIC_URL`` is allowed (the UI still works), but logged, because
    helper scripts cannot be generated until it is set.
    """
    try:
        address = configured_address()
    except ValueError as exc:
        raise RuntimeError(f"Invalid collector address: {exc}") from exc
    if address is None:
        logger.warning(
            "ADDRESS: WELC_PUBLIC_URL is not set. Helper scripts are unavailable until it "
            "names the URL agents use to reach this collector, e.g. %s",
            PUBLIC_URL_EXAMPLE,
        )
        if (settings.wef_hostname or "").strip():
            logger.warning("ADDRESS: WELC_WEF_HOSTNAME is ignored while WELC_PUBLIC_URL is unset")
    else:
        logger.info(
            "ADDRESS: agents use %s; native WEF uses %s:%s",
            address.http.base_url,
            address.wef_host,
            address.wef_port,
        )
    hostname = (settings.hostname or "").strip()
    if hostname and hostname != "eventhorizon" and address is None:
        logger.warning(
            "ADDRESS: WELC_HOSTNAME no longer sets the address agents use; set WELC_PUBLIC_URL"
        )
    return address


def publish_wef_hostname(address: CollectorAddress | None) -> Path | None:
    """Share the WEF host with OpenWEC through the certificate directory.

    OpenWEC writes this host into the EndTo/NotifyTo URLs of the subscription
    it serves, so it must be the same validated host the helper scripts and the
    server certificate use.  With no address configured the file is removed:
    OpenWEC then refuses to start instead of advertising a stale or guessed host.
    Returns the file's path when written, otherwise None.
    """
    path = Path(settings.cert_dir) / WEF_HOSTNAME_FILE
    try:
        if address is None:
            path.unlink(missing_ok=True)
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(address.wef_host + "\n", encoding="ascii")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError as exc:
        logger.warning(
            "ADDRESS: could not update %s (%s); OpenWEC needs it to start", path, exc
        )
        return None
    return path

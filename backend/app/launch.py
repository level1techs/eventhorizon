"""Start the collector: issue TLS material first, then serve.

Replaces the shell logic that used to live in run.sh:

* With WELC_WEB_TLS on, certificates are issued *before* the listener binds.
  A first start used to fall back to plain HTTP because the certificates were
  only created later, during the app's startup.  If no certificate can be
  issued or loaded, the collector refuses to start instead of serving HTTP.
* The HTTPS listener gets an explicit protocol floor (TLS 1.2) and a TLS 1.2
  cipher list limited to ECDHE key exchange with AES-256-GCM, checked at
  startup.  TLS 1.3 suites are not configurable through Python's ssl module.
* Its SSL context is registered with app.tlsutil, so the daily certificate
  check loads a renewed certificate into it without a restart.

Run as ``python -m app.launch`` from the directory containing the ``app``
package (the image's working directory).
"""
from __future__ import annotations

import os
import ssl

import uvicorn

from app import tlsutil
from app.config import settings

TLS12_CIPHERS = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
ALLOWED_TLS12_CIPHERS = frozenset(TLS12_CIPHERS.split(":"))
# Seconds uvicorn waits for open requests on shutdown before cancelling them
# (an LLM analysis can run longer).  Compose's stop_grace_period is longer.
GRACEFUL_SHUTDOWN_SECONDS = 20


class LaunchError(SystemExit):
    """Startup refused; the message says why."""


def harden(ctx: ssl.SSLContext) -> None:
    """Apply the protocol floor and verify the negotiable TLS 1.2 suites."""
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    tls12 = {c["name"] for c in ctx.get_ciphers() if c.get("protocol") == "TLSv1.2"}
    if not tls12 or not tls12 <= ALLOWED_TLS12_CIPHERS:
        raise LaunchError(f"unexpected TLS 1.2 cipher set: {sorted(tls12)}")


def build_config() -> uvicorn.Config:
    """The uvicorn configuration, with TLS material issued first when enabled."""
    kwargs = dict(
        app="app.main:app",
        host="0.0.0.0",
        port=int(os.environ.get("WELC_PORT", "8000")),
        proxy_headers=True,
        # Only these peers may set the client address in the access log.
        forwarded_allow_ips=settings.forwarded_allow_ips,
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_SECONDS,
    )
    if settings.web_tls:
        try:
            info = tlsutil.ensure_certs()
        except Exception as exc:  # noqa: BLE001 - reported as the reason to stop
            raise LaunchError(f"WELC_WEB_TLS is on but TLS material is unavailable: {exc}") from exc
        paths = tlsutil.cert_paths()
        if not info.get("enabled") or not (paths["cert"].is_file() and paths["key"].is_file()):
            raise LaunchError(
                "WELC_WEB_TLS is on but no server certificate is available "
                f"(WELC_TLS_MODE={info.get('mode')}); refusing to serve plain HTTP"
            )
        kwargs.update(
            ssl_certfile=str(paths["cert"]),
            ssl_keyfile=str(paths["key"]),
            ssl_ciphers=TLS12_CIPHERS,
        )
    config = uvicorn.Config(**kwargs)
    config.load()  # builds the SSL context now; the server reuses the loaded config
    if config.ssl is not None:
        harden(config.ssl)
        # The daily certificate check loads a renewed certificate into this
        # same context, so the listener never serves an expired one.
        tlsutil.register_listener(config.ssl, kwargs["ssl_certfile"], kwargs["ssl_keyfile"])
    return config


def main() -> None:
    uvicorn.Server(build_config()).run()


if __name__ == "__main__":
    main()

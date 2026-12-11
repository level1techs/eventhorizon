#!/bin/sh
# Container entrypoint: prepare the certificate directory, then hand off to the
# command (normally /usr/local/bin/run.sh).  Kept POSIX sh so it also works on
# minimal images.
set -e

CERT_DIR="${WELC_CERT_DIR:-/certs}"
TLS_MODE="${WELC_TLS_MODE:-auto}"

mkdir -p "$CERT_DIR" 2>/dev/null || true

if [ "$TLS_MODE" != "off" ] && [ "$(id -u)" = "0" ]; then
    if [ ! -w "$CERT_DIR" ]; then
        echo "WARNING: certificate directory $CERT_DIR is not writable; the app will attempt in-process generation and report the failure on /api/v1/config/tls" >&2
    fi
fi

exec "$@"

#!/bin/bash
# OpenWEC entrypoint: wait for the collector's files, render the configuration,
# start openwecd, and restart it whenever the collector publishes new files.
#
# OpenWEC embeds the collector `hostname` verbatim in the EndTo/NotifyTo URLs
# of the subscription it serves to Windows clients.  A name the clients cannot
# resolve lets subscription enumeration succeed while delivery fails with
# "EventDelivery failed, error code 995".
#
# The host is not resolved here.  The collector validates WELC_PUBLIC_URL and
# WELC_WEF_HOSTNAME at startup and publishes the effective WEF host with the
# certificates, so OpenWEC, the generated helper scripts and the server
# certificate always name the same host.  Without it OpenWEC refuses to start
# rather than advertise a guessed address.
#
# The collector publishes what OpenWEC needs in <cert dir>/openwec/, which
# compose mounts read-only at /certs: ca.pem, client-ca.pem (the CA that
# verifies WEF client certificates), server-cert.pem, server-key.pem,
# wef-hostname, and `generation`, a digest of the others written last.
# A host without Compose subpath support mounts the whole certificate volume
# and sets OPENWEC_CERT_DIR=/certs/openwec instead; the template's __CERT_DIR__
# placeholder follows whichever path is in use.
# openwecd loads certificates only at startup (SIGHUP reloads its loggers and
# subscriptions only), so a watcher restarts it when `generation` changes: it
# sends SIGTERM to openwecd, which shuts down cleanly, and the restart policy
# starts the container again on the new files.
#
# Environment (defaults suit the compose deployment; overridden in tests):
#   OPENWEC_CERT_DIR           published files                (/certs)
#   WEF_HOSTNAME_FILE          WEF host the collector wrote   ($OPENWEC_CERT_DIR/wef-hostname)
#   OPENWEC_TEMPLATE           configuration template         (/etc/openwec.conf.toml.template)
#   OPENWEC_CONFIG             rendered configuration         (/tmp/openwec.conf.toml)
#   OPENWEC_BIN_DIR            openwec and openwecd           (/usr/src/openwec)
#   OPENWEC_SUBSCRIPTIONS_DIR  subscription files             (/etc/openwec.d)
#   OPENWEC_WAIT_SECONDS       wait this long for the files   (60)
#   OPENWEC_WATCH_INTERVAL     seconds between checks         (60)
#   OPENWEC_RENDER_ONLY        1 = render the configuration and exit
set -euo pipefail

CERT_DIR="${OPENWEC_CERT_DIR:-/certs}"
HOSTNAME_FILE="${WEF_HOSTNAME_FILE:-$CERT_DIR/wef-hostname}"
GENERATION_FILE="$CERT_DIR/generation"
TEMPLATE="${OPENWEC_TEMPLATE:-/etc/openwec.conf.toml.template}"
RENDERED="${OPENWEC_CONFIG:-/tmp/openwec.conf.toml}"
BIN_DIR="${OPENWEC_BIN_DIR:-/usr/src/openwec}"
SUBSCRIPTIONS_DIR="${OPENWEC_SUBSCRIPTIONS_DIR:-/etc/openwec.d}"
WAIT_SECONDS="${OPENWEC_WAIT_SECONDS:-60}"
WATCH_INTERVAL="${OPENWEC_WATCH_INTERVAL:-60}"
RENDER_ONLY="${OPENWEC_RENDER_ONLY:-0}"

# Wait, at most WAIT_SECONDS, until every published file is readable.
wait_for_files() {
    local waited=0 missing file
    while :; do
        missing=""
        for file in "$CERT_DIR/ca.pem" "$CERT_DIR/client-ca.pem" \
                    "$CERT_DIR/server-cert.pem" "$CERT_DIR/server-key.pem" \
                    "$HOSTNAME_FILE" "$GENERATION_FILE"; do
            [ -r "$file" ] || missing="$missing $file"
        done
        if [ -z "$missing" ]; then
            return 0
        fi
        if [ "$waited" -ge "$WAIT_SECONDS" ]; then
            echo "openwec-entrypoint: not readable after ${WAIT_SECONDS}s:$missing" >&2
            echo "The collector publishes these files to <cert dir>/openwec/ at startup and daily." >&2
            echo "Check its log for TLS errors, and that WELC_PUBLIC_URL is set." >&2
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

GENERATION=""
if [ "$RENDER_ONLY" != "1" ]; then
    wait_for_files || exit 1
    # Read before the files it covers, so any later publication differs.
    GENERATION="$(cat "$GENERATION_FILE")"
fi

WEF_HOSTNAME=""
if [ -r "$HOSTNAME_FILE" ]; then
    WEF_HOSTNAME="$(head -n 1 "$HOSTNAME_FILE" | tr -d '\r\n')"
fi
if [ -z "$WEF_HOSTNAME" ]; then
    echo "openwec-entrypoint: $HOSTNAME_FILE is missing or empty." >&2
    echo "Set WELC_PUBLIC_URL (and optionally WELC_WEF_HOSTNAME) on the collector;" >&2
    echo "it writes this file at startup." >&2
    exit 1
fi

# The collector writes a lowercase DNS name or IPv4 address.  Anything else
# means the file was edited by hand or corrupted: refuse it rather than put it
# into a TOML string and the subscription URLs.
case "$WEF_HOSTNAME" in
    *[!a-z0-9.-]*)
        echo "openwec-entrypoint: invalid host '$WEF_HOSTNAME' in $HOSTNAME_FILE (allowed: a-z 0-9 . -)" >&2
        exit 1
        ;;
esac

sed -e "s|__WEF_HOSTNAME__|$WEF_HOSTNAME|g" -e "s|__CERT_DIR__|$CERT_DIR|g" "$TEMPLATE" > "$RENDERED"
echo "openwec-entrypoint: rendered $RENDERED with hostname=$WEF_HOSTNAME certificates=$CERT_DIR"

if [ "$RENDER_ONLY" = "1" ]; then
    exit 0
fi

cd "$BIN_DIR"
./openwec -c "$RENDERED" db init
if [ -d "$SUBSCRIPTIONS_DIR" ]; then
    ./openwec -c "$RENDERED" subscriptions load "$SUBSCRIPTIONS_DIR"
fi

# This shell's PID becomes openwecd's through the exec below; in the container
# that is PID 1.  The watcher ends once openwecd is gone.
OPENWECD_PID=$$
watch_generation() {
    local current
    while sleep "$WATCH_INTERVAL"; do
        kill -0 "$OPENWECD_PID" 2>/dev/null || return 0
        current="$(cat "$GENERATION_FILE" 2>/dev/null || true)"
        if [ -n "$current" ] && [ "$current" != "$GENERATION" ]; then
            echo "openwec-entrypoint: the collector published new files (generation ${current:0:12}); restarting openwecd" >&2
            kill -TERM "$OPENWECD_PID"
            return 0
        fi
    done
}
watch_generation &

exec ./openwecd -c "$RENDERED"

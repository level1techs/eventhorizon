#!/bin/sh
# Start the collector.  backend/app/launch.py issues TLS material before the
# listener binds (so WELC_WEB_TLS=true never falls back to plain HTTP) and
# applies the HTTPS listener's protocol floor and cipher list.
set -e
exec python -m app.launch

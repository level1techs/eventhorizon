# Event Horizon by Level1Techs

Event Horizon aka Wendell's Event Log Collector! The idea is to gather logs
from machines on your network in one central place to make monitoring a
little easier. Wendell at Level1Techs

It receives Windows Event Forwarding (WEF) traffic through OpenWEC, accepts
HTTP/JSON events from other forwarders, stores them in SQLite, and exposes
a Vue 3 web interface for search, triage, and IOC review.

> **Status: BETA / EXPERIMENTAL.** The stack is functional but not yet
> hardened for untrusted networks. We accept pull requests. Join us on the
> Level1Techs forum for feedback, discussion and friendly chat. NO WARRANTY!
> Not responsible for lost sanity, chaos, acts of code, etc

## Architecture

```text
 Windows endpoints (WEF subscription)
        |  WinRM over mTLS :5986
        v
 +--------------+        +----------------+
 |   OpenWEC    |--TCP-->|   tcp-bridge   |
 |    :5986     |  JSON  |     :9000      |
 +--------------+        +-------+--------+
                                 | POST /api/v1/events/ingest
                                 v
 HTTP/JSON sources:      +-------------------+      +----------------+
 Windows forwarders, --->|   Event Horizon   |----->|     SQLite     |
 laptop script, Linux    |   FastAPI :8000   |      | /data/events.db|
 shipper (table below)   +---------+---------+      +----------------+
                                   | same origin
                                   v
                         +-------------------+
                         |   Vue 3 web UI    |
                         +-------------------+

 Planned: network sensor (mirror port / IDS) --> POST /api/v1/events/ingest
```

OpenWEC terminates the Windows WEF connection and emits newline-delimited JSON
to the bridge. The bridge normalizes each event and forwards it to the
collector. The HTTP ingest endpoint is the stable path for every non-WEF
source, including the planned network sensor.

The other sources post to the collector over HTTP. Each is set up by a script
from the web UI's Windows Helper or Linux Helper page:

| Source | Runs on | Endpoint |
| --- | --- | --- |
| PowerShell forwarder, built in, a scheduled task | Windows | `POST /api/v1/events/ingest` |
| NXLog or Fluent Bit | Windows | `POST /api/v1/events/ingest` |
| Winlogbeat | Windows | `POST /api/v1/events/_bulk` |
| Laptop script, run when you start it | Windows | `POST /api/v1/events/ingest` |
| Linux shipper, from journald | Linux | `POST /api/v1/events/ingest` |

## Quick start

```bash
cp .env.example .env
# Edit .env and set WELC_PUBLIC_URL, the URL agents use to reach this collector
# (e.g. http://192.0.2.10:8000). Optionally choose your own admin credential;
# without one, a token is generated on first start:
#   WELC_ADMIN_TOKEN=<random token>
# or WELC_ADMIN_USER=admin and WELC_ADMIN_PASSWORD=<random password>

docker compose up -d --build
```

Open `http://<host>:8000` (`https://<host>:8000` if `WELC_WEB_TLS=true`) and
sign in with the admin token. A generated token is in `/data/admin_token`:
`docker compose exec eventhorizon cat /data/admin_token`.

On first start with `WELC_TLS_MODE=auto`, the collector creates a CA and a
server certificate in `${WELC_CERT_DIR_HOST:-./certs}`. Check the stack with:

```bash
docker compose ps
curl -s http://<host>:8000/api/v1/health
```

## First run

### TLS fingerprint

The SHA-256 fingerprints are printed in the startup log and exposed at:

- `GET /api/v1/config/tls` for the server certificate and CA fingerprint
- `GET /api/v1/health` for `tls.fingerprint_short`, for signed-in callers
  only (anonymous callers get only the status)

```bash
curl -s http://<host>:8000/api/v1/config/tls | jq
```

### Trust the CA on Windows

The native WEF setup script, and the laptop script over https, add the
collector CA to the machine's Trusted Root store themselves, after checking
its fingerprints against the ones the script carries. To trust it by hand,
for example on an admin machine that opens the web UI when
`WELC_WEB_TLS=true`, download the CA from `GET /api/v1/config/ca-cert`,
verify its SHA-256 fingerprint against `/api/v1/config/tls`, then import it
into the machine Trusted Root store from an elevated PowerShell:

```powershell
Import-Certificate -FilePath .\eventhorizon-ca.pem `
    -CertStoreLocation Cert:\LocalMachine\Root
```

### WEF client certificates

Native WEF over OpenWEC on port 5986 is mutual TLS: each Windows machine also
needs its own client certificate, issued by the collector CA. In the web UI's
**Windows Helper → Native WEF**, enter the machine's FQDN, download the
`.pfx` and its password, and save them next to the setup script as
`wef-client.pfx` and `wef-client.password`. The script imports them. See
`docs/INGEST-FORWARDERS.md`, "Native WEF".

### Ingest endpoint

`POST /api/v1/events/ingest` accepts a single event, a bare array, or
`{"events": [...]}`. `POST /api/v1/events/_bulk` takes the bulk format
Winlogbeat sends, gzip included. When `WELC_INGEST_TOKEN` is set, send
`Authorization: Bearer <token>` to either. With no token configured, ingest
is open, which is the recommended default for isolated Windows forwarders.

### Setup scripts

The web UI's **Windows Helper** and **Linux Helper** pages generate the setup
scripts, which are also served at `/api/v1/config/windows-helper` and
`/api/v1/config/linux-helper`. The laptop script is at
`/api/v1/config/laptop-script`, for signed-in admins only. Every script
embeds `WELC_PUBLIC_URL`, and these endpoints answer 409 until it is set.

Audit policy guidance for Windows endpoints, including the categories-vs-subcategories
trap that makes `auditpol /set` fail with `0x00000057`, is in
`docs/WINDOWS-AUDIT-POLICY.md`.

## Configuration

See `docs/CONFIGURATION.md` for every `WELC_*` variable, including auth modes,
TLS modes, LLM precedence, retention, and reverse-proxy guidance. The `WELC_`
prefix stands for Wendell's Event Log Collector, the project's tongue-in-cheek
working name.

## Documentation

| Document | What it covers |
| --- | --- |
| `docs/CONFIGURATION.md` | Every setting, auth and TLS modes, the API, upgrades and rollback |
| `docs/INGEST-FORWARDERS.md` | The Windows forwarders, native WEF and the laptop script |
| `docs/LINUX-HELPER.md` | The Linux script and its shipper, per distribution |
| `docs/WINDOWS-AUDIT-POLICY.md` | Audit policy for Windows endpoints |
| `SECURITY.md` | Reporting vulnerabilities, and the deployment model |
| `THIRD-PARTY-NOTICES.md` | Third-party software and its licences |

## Project layout

```text
windows-event-collector/
|-- backend/              FastAPI app, static UI bundle, requirements
|-- frontend/             Vue 3 source (Vite)
|-- openwec/              OpenWEC config and the TCP bridge
|-- docs/                 Operator documentation (see Documentation)
|-- docker-compose.yml    Collector, OpenWEC, and bridge services
|-- Dockerfile            Collector image
|-- docker-entrypoint.sh  Certificate directory preparation
|-- run.sh                Container launcher
`-- .env.example          Configuration template
```

## Contributing

We accept pull requests. CI runs the tests and builds on every pull request.
Please report security problems privately, as `SECURITY.md` describes, not in
a public issue or pull request.

## Status and license

Event Horizon is beta, experimental software, and it is not yet hardened for
untrusted networks. `SECURITY.md` describes the deployment it is built for.

Released under the GNU General Public License, version 2 or (at your option)
any later version (GPL-2.0-or-later). See `LICENSE`. The Level1Techs artwork
(logo, wordmark, circuit texture and favicon) is not covered by the GPL: it
may be redistributed unmodified as part of this project, and
`docs/BRANDING.md` states its terms.

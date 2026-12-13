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
| Windows agentless (native WEF), Windows' built-in Event Forwarding (default) | Windows | WEF/WinRM `:5986`, relayed by OpenWEC |
| PowerShell forwarder, built in, a scheduled task | Windows | `POST /api/v1/events/ingest` |
| NXLog or Fluent Bit | Windows | `POST /api/v1/events/ingest` |
| Winlogbeat | Windows | `POST /api/v1/events/_bulk` |
| Laptop script, run when you start it | Windows | `POST /api/v1/events/ingest` |
| Linux shipper, from journald | Linux | `POST /api/v1/events/ingest` |

Windows agentless (native WEF) is the Windows Helper's default forwarder:
Windows' built-in Event Forwarding sends the events, so no agent is installed
on the endpoint. It requires the OpenWEC sidecar on the collector; the other
options post directly to the collector with an agent or a scheduled script.

| Forwarder | Agent on Windows? | Needs OpenWEC sidecar? | Best for |
| --- | --- | --- | --- |
| **Windows agentless (native WEF)** (default) | none (built-in) | yes | always-on machines |
| PowerShell | none, but a scheduled task | no | quick tests / small setups |
| nxlog | yes | no | mixed environments |
| Fluent Bit | yes | no | existing Fluent pipelines |
| Winlogbeat | yes | no | Elastic shops |

## Prerequisites

Docker Engine 25 or later and Docker Compose 2.26 or later, on x86_64. A
minimal Ubuntu 24.04 host has neither:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 curl
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"   # then log out/in (or `newgrp docker`)
```

The `docker compose` subcommand comes from the `docker-compose-v2` package;
after `apt-get update` on Ubuntu 24.04 that package is 2.40.x, above the floor.
The Compose floor exists because `docker-compose.release.yml` mounts
certificate volume subpaths; on an older Compose use
`docker-compose.release.nosubpath.yml` (`docs/DISTRIBUTION.md`, "Certificate
volume fallback"). Engine 25 is needed for the collector healthcheck's
`--start-interval`.

## Run from published images

Prebuilt images are published to GitHub Container Registry, so a deployment
needs neither a checkout nor a build. Download the release compose file, point
`WELC_PUBLIC_URL` at the address agents use to reach this collector, and start:

```bash
curl -fsSLO https://raw.githubusercontent.com/level1techs/eventhorizon/main/docker-compose.release.yml
printf 'WELC_PUBLIC_URL=http://192.0.2.10:8000\nEVENTHORIZON_VERSION=0.1.15\n' > .env
docker compose -f docker-compose.release.yml up -d
```

That pulls `ghcr.io/level1techs/eventhorizon` (collector and web UI),
`ghcr.io/level1techs/eventhorizon-openwec` (WEF listener) and
`ghcr.io/level1techs/eventhorizon-bridge` (OpenWEC-to-collector bridge). The
compose file has no `build:` and no bind mount into a source tree; the compose
file and an optional `.env` are the only inputs. It needs Docker Engine 25 and
Docker Compose 2.26; see `docs/DISTRIBUTION.md` for the certificate-volume
fallback on older Compose.

The API and web UI also run alone, without WEF:

```bash
docker run -d --name eventhorizon -p 8000:8000 \
  -v eventhorizon_data:/data -v eventhorizon_certs:/certs \
  ghcr.io/level1techs/eventhorizon:latest
```

Sign in with the admin token. If `WELC_ADMIN_TOKEN` is set in `.env`, that is
the token. Otherwise the collector generates one on first start and writes it
to `/data/admin_token` in the `eventhorizon_data` volume, mode 0600:

```bash
docker compose -f docker-compose.release.yml exec -T eventhorizon cat /data/admin_token
# single container:
docker exec eventhorizon cat /data/admin_token
```

Port 8000 serves the UI and API, 5986 serves native WEF, and 9000 is internal to
the compose network. The images are **linux/amd64 only** because the pinned
OpenWEC base is; arm64 hosts can run them under emulation but should not use
that for production collection. Tags, digests, GHCR visibility, upgrades and
volume backups are covered in `docs/DISTRIBUTION.md`.

## Quick start (from source)

```bash
cp .env.example .env
# Edit .env and set WELC_PUBLIC_URL, the URL agents use to reach this collector
# (e.g. http://192.0.2.10:8000). Optionally choose your own admin credential;
# without one, a token is generated on first start:
#   WELC_ADMIN_TOKEN=<random token>
# or WELC_ADMIN_USER=admin and WELC_ADMIN_PASSWORD=<random password>

docker compose -f docker-compose.yml up -d --build
```

Open `http://<host>:8000` (`https://<host>:8000` if `WELC_WEB_TLS=true`) and
sign in with the admin token. A generated token is in `/data/admin_token`:
`docker compose -f docker-compose.yml exec -T eventhorizon cat /data/admin_token`.

On first start with `WELC_TLS_MODE=auto`, the collector creates a CA and a
server certificate in `${WELC_CERT_DIR_HOST:-./certs}`. Check the stack with:

```bash
docker compose -f docker-compose.yml ps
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
`/api/v1/config/linux-helper`. The Windows Helper defaults to Windows agentless
(native WEF); add `?forwarder=powershell|nxlog|fluentbit|winlogbeat` to generate
another forwarder's script. The laptop script is at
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
| `docs/DISTRIBUTION.md` | Published images, tags and digests, pull-only deployment, upgrades and volume backups |
| `docs/HOWTO-UBUNTU.md` | Step-by-step Ubuntu 24.04 deployment: host prep, `.env`, verification and Windows onboarding |
| `docs/HOWTO-LOCAL-MODEL.md` | A local llama.cpp model on one small GPU: Qwen3.5-9B on an Intel Arc Pro B50 |
| `docs/NEW-HOST.md` | New-host checklist: requirements, first run, certificates, ingest auth, upgrades, backup, troubleshooting |
| `docs/LOCAL-LLM.md` | Running a small local GPU model: llama.cpp, vLLM, Ollama, networking and prompt caps |
| `docs/CONFIGURATION.md` | Every setting, auth and TLS modes, the API, upgrades and rollback |
| `docs/INGEST-FORWARDERS.md` | The Windows forwarders, native WEF and the laptop script |
| `docs/LINUX-HELPER.md` | The Linux script and its shipper, per distribution |
| `docs/WINDOWS-AUDIT-POLICY.md` | Audit policy for Windows endpoints |
| `SECURITY.md` | Reporting vulnerabilities, and the deployment model |
| `THIRD-PARTY-NOTICES.md` | Third-party software and its licences |

## Project layout

```text
eventhorizon/
|-- backend/              FastAPI app, static UI bundle, requirements
|-- frontend/             Vue 3 source (Vite)
|-- openwec/              OpenWEC wrapper image, config and the TCP bridge
|-- docs/                 Operator documentation (see Documentation)
|-- docker-compose.yml    Build-from-source stack: collector, OpenWEC, bridge
|-- docker-compose.release.yml  Pull-only stack for published images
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

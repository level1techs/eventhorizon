# Event Horizon configuration

Event Horizon reads configuration from `WELC_*` environment variables (and a
local `.env` file in development).  LLM endpoint/model/enabled/API-key can also
be overridden from the GUI; those overrides live in the database and layer on
top of the environment defaults.

The container build copies no `.env` into the image.  Under `docker compose`,
the values are supplied through `env_file: .env` **and** Compose's own
`${...}` interpolation (which the certificate-directory and port mappings use).
Compose sets `WELC_DATABASE_URL`, `WELC_STORAGE_DIR` and `WELC_CERT_DIR` for
the collector itself, so those three have no effect in `.env`.

Containers keep the environment they were created with. After changing
`.env`, run `docker compose -f docker-compose.release.yml up -d`: it recreates every service whose settings
changed. `docker compose -f docker-compose.release.yml restart` does not apply the change.

---

## Variable reference

### Service

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_PORT` | `8000` | Port uvicorn listens on inside the container. Container and host port in `docker-compose.yml` both follow it, and so do the healthcheck and the bridge. Read from the environment only, not from a local `.env` file. |
| `WELC_DATABASE_URL` | `sqlite+aiosqlite:///data/events.db` | SQLite URL: `sqlite+aiosqlite:///relative/path.db` or `sqlite+aiosqlite:////absolute/path.db` (`sqlite:///` works too). Any other value stops the start with an error. Compose overrides it to `sqlite+aiosqlite:////data/events.db` on the named volume. |
| `WELC_STORAGE_DIR` | `/data` | Directory for the generated admin token (`admin_token`), and where the collector looks for the `ingest_token` file of earlier releases. The database location is `WELC_DATABASE_URL`. Compose sets `/data`. |
| `WELC_DB_BUSY_TIMEOUT` | `6` | Seconds a request waits for another writer before the database counts as busy. Ingest then answers `503` with `Retry-After`, and forwarders retry the batch. Keep it below the shortest forwarder timeout (the Linux shipper waits 10 s). |
| `WELC_CORS_ORIGINS` | empty | Comma-separated origins allowed to call the API from other sites. Empty means same-origin only (no CORS headers). `*` allows any origin but disables credentialed CORS (browsers forbid combining them); set explicit origins to allow credentials. |
| `WELC_API_DOCS` | `false` | Serve the interactive API docs at `/docs`, `/redoc` and `/openapi.json`. They are public when enabled. |
| `WELC_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Peers whose `X-Forwarded-For` / `X-Forwarded-Proto` headers are trusted: comma-separated addresses or CIDR ranges, or `*` for any. See "Behind a reverse proxy". |
| `WELC_VERSION` | `0.1.16` | Version string reported by `/api/v1`, `GET /api/v1/config` and, to signed-in callers, `/api/v1/health`. Usually left alone. |

### Identity

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_PUBLIC_URL` | empty | **The address agents use to reach the collector**: `scheme://host[:port]`, for example `https://events.example.com` or `http://192.0.2.10:8000`. Helper scripts embed exactly this URL, its host is added to the server certificate SANs, and it is reported as `public_url`. No path, query or user info; the host must be a DNS name or an IPv4 address. An invalid value stops the collector at startup; while it is unset, helper scripts are unavailable (409). |
| `WELC_WEF_HOSTNAME` | empty | Host Windows clients use for native WEF (OpenWEC on 5986), when it differs from the host of `WELC_PUBLIC_URL`. Generated WEF scripts point the SubscriptionManager at it, and OpenWEC embeds it verbatim in the subscription's `EndTo`/`NotifyTo` URLs, so it must be resolvable from the clients and present in the server certificate SAN (`auto` mode adds it); an IP is fine. The collector writes the effective WEF host (this value, or the host of `WELC_PUBLIC_URL`) to `<cert dir>/wef-hostname` at startup and publishes it to OpenWEC with the certificates, and the `openwec` service renders it into its config, so OpenWEC, the scripts and the certificate always agree. Ignored while `WELC_PUBLIC_URL` is unset. |
| `WELC_HOSTNAME` | `eventhorizon` | Network name of the collector. A SAN of the generated server certificate (and its CN while `WELC_PUBLIC_URL` is unset), the name the bridge expects in that certificate when `WELC_WEB_TLS` is on, and reported as `hostname` by `GET /api/v1/config`. It no longer sets the address in helper scripts; use `WELC_PUBLIC_URL`. |

OpenWEC copies the `hostname` of its collector configuration, which is the
WEF host, into the `EndTo`/`NotifyTo` URLs of
the subscription it serves at `/wsman/SubscriptionManager/WEC`. Those URLs are
what the Windows Event Collector uses for delivery, so they must contain an
address the clients can resolve. If the value is a name with no DNS/mDNS
record (as the `eventhorizon.local` default of earlier releases was), subscription enumeration still
succeeds but delivery fails with `EventDelivery failed, error code 995` and
the client's bookmark never advances. Set `WELC_PUBLIC_URL` (and
`WELC_WEF_HOSTNAME` if WEF uses a different host) to a client-reachable IP or
FQDN. Until it is set, the collector writes no WEF host and the `openwec`
container refuses to start, saying so in its log. The rendered file is
`/tmp/openwec.conf.toml` inside the `openwec` container.

Generated helper scripts (`GET /api/v1/config/windows-helper`, `GET /api/v1/config/linux-helper`, `GET /api/v1/config/laptop-script`) embed exactly `WELC_PUBLIC_URL`: its scheme, host and port. Windows WEF sections use `WELC_WEF_HOSTNAME`, or the same host, on port 5986. The address you happen to browse the UI from is never used, so a script can only point at an address you configured. Until `WELC_PUBLIC_URL` is set, these endpoints return 409 with instructions. The ingest token may use only letters, digits and `. _ ~ + / = -`; otherwise the Windows helper (for every forwarder but native WEF), the laptop script endpoint (when the collector requires a token) and the Linux helper (when it would embed the token) return 409 with the reason. The `?collector_ip=` parameter was removed: all three endpoints answer it with 400.

Every helper response reports `token_required`, whether this collector requires an ingest token for the selected forwarder, to every caller (it is never true for native WEF, which does not use the ingest token), and `token_delivery`, how the script gets the token: `file` for the Windows setup script and the laptop script, `embedded` for the Linux script. The token itself is returned only to signed-in callers (to every caller while admin authentication is off). The Windows and laptop scripts never contain it, because Windows PowerShell can write a script's whole text to its event log: they read it from `-IngestTokenFile <path>` or from `ingest.token` next to the script (the web UI offers that file to signed-in users), move it into their state folder (the protected `%ProgramFiles%\EventHorizon`; for a laptop run without elevation, the user's `%LOCALAPPDATA%\EventHorizon`), and delete the source file. The Linux script carries the token only when the download was signed in. A script without a usable token for a collector that requires one stops with exit code 3 before it changes anything.

The Linux helper is distro-aware: Debian/Ubuntu hosts get journald + snoopy + the shipper, while Arch/CachyOS/Fedora and other systemd distros automatically use journald-only mode. See `docs/LINUX-HELPER.md` for the distro matrix, preflight/rollback behaviour, snoopy limitations, uninstall, and troubleshooting.

The Windows Helper's default forwarder is Windows agentless (native WEF): Windows' built-in Event Forwarding sends the events, so no agent is installed on the endpoint. It is also the evidence-grade path: Windows keeps a per-subscription bookmark, so a busy channel is not cut short. It requires the collector's OpenWEC sidecar, which receives the WEF traffic on port 5986; Windows agentless (native WEF) does not work without it. The built-in PowerShell forwarder needs no extra software or sidecar but remains lossy: every five minutes it reads at most the newest 500 events per channel, so a busier channel loses the older ones. The other options (nxlog, Fluent Bit, Winlogbeat) install a third-party agent and post directly to the ingest endpoint.

| Forwarder | Agent on Windows? | Needs OpenWEC sidecar? | Best for |
| --- | --- | --- | --- |
| **Windows agentless (native WEF)** (default) | none (built-in) | yes | always-on machines |
| PowerShell | none, but a scheduled task | no | quick tests / small setups |
| nxlog | yes | no | mixed environments |
| Fluent Bit | yes | no | existing Fluent pipelines |
| Winlogbeat | yes | no | Elastic shops |

See `docs/INGEST-FORWARDERS.md`.

**Upgrading hosts onboarded by earlier helper scripts:** earlier Windows setup scripts and their scheduled forwarder carried the ingest token in their text, which Windows PowerShell writes to the PowerShell/Operational log, and the forwarders shipped those log entries to the collector; the Linux verification passed the token on command lines, which snoopy logs. First run the new scripts on every host (the Windows script also removes the old forwarder and its files from `%ProgramData%\EventHorizon`). Then rotate the ingest token: set a new `WELC_INGEST_TOKEN`, apply it with `docker compose -f docker-compose.release.yml up -d` (which recreates the collector and the bridge, since both take the token), and give each host the new token: a new `ingest.token` for the Windows and laptop scripts (run them again with it), a newly downloaded script for Linux. Native WEF hosts need nothing. Copies of the old token can remain in endpoint logs and in events already stored; rotating is what makes them useless.

### Authentication

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_ADMIN_TOKEN` | empty | Bearer token accepted for admin API access. When neither this nor `WELC_ADMIN_USER`/`WELC_ADMIN_PASSWORD` is set, the collector generates a token on first start (see below). |
| `WELC_ADMIN_USER` | empty | HTTP Basic username. Must be paired with `WELC_ADMIN_PASSWORD`. |
| `WELC_ADMIN_PASSWORD` | empty | HTTP Basic password. |
| `WELC_AUTH_MODE` | `auto` | `auto` = accept bearer and/or basic for whichever credentials exist. `bearer` = only bearer. `basic` = only basic, and needs `WELC_ADMIN_USER` and `WELC_ADMIN_PASSWORD` (the collector refuses to start without them). `bearer` without `WELC_ADMIN_TOKEN` uses the generated token below. `any` = either. `none` = no admin authentication at all (an explicit opt-out; the startup log says `AUTH: DISABLED`). |
| `WELC_INGEST_TOKEN` | empty | Optional token for `POST /api/v1/events/ingest` and the bulk endpoint. **Empty means ingest is unauthenticated** (the recommended default for Windows forwarders). When set, forwarders must send `Authorization: Bearer <token>`. Under compose the collector and the native WEF bridge both take it from `.env`. The `/data/ingest_token` file of earlier releases is no longer read (see below). |

Admin authentication is **on by default**. When no credential is configured
and `WELC_AUTH_MODE` is not `none`, the collector generates a random token on
first start and stores it in `<WELC_STORAGE_DIR>/admin_token`
(`/data/admin_token` under Compose), readable only by its owner. The token is
never logged. Read it and paste it into the web UI's sign-in prompt:

```bash
docker compose -f docker-compose.release.yml exec -T eventhorizon cat /data/admin_token
```

To rotate it, delete the file and restart. If the file cannot be written, the
collector refuses to start instead of running with an open admin API.

Public endpoints that never require admin credentials:
`/api/v1/health` (anonymous callers get only `{"status": ...}`),
`/api/v1/config/tls`, `/api/v1/config/ca-cert`,
`/api/v1/config/ca-info`, `/api/v1/config/sysmon-config`,
the Windows and Linux helper endpoints (`/api/v1/config/windows-helper`,
`/api/v1/config/linux-helper` and their aliases `/api/v1/helper/windows` and
`/api/v1/helper/linux`; the laptop script is admin-only),
`POST /api/v1/events/ingest` and `POST /api/v1/events/_bulk` (both check the
ingest token when one is set), `/api/v1`, `/docs`, `/openapi.json` and
`/redoc` (only served when `WELC_API_DOCS=true`),
and all non-`/api` paths (SPA shell and static assets).

Every response carries `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'` and
`Referrer-Policy: no-referrer`.

**Upgrading from an open deployment:** earlier releases left the admin API open
when no credential was configured. After upgrading, the web UI asks for a
token: use the one in `/data/admin_token`, or set `WELC_ADMIN_TOKEN` yourself.

**Upgrading an existing deployment:** older releases generated a token at
`/data/ingest_token`. This release reads the token only from
`WELC_INGEST_TOKEN`: the native WEF bridge can get it from nowhere else, and a
token only the file held made the collector reject every WEF event while HTTP
forwarders kept working. If the file holds a token and `WELC_INGEST_TOKEN` is
unset, the collector refuses to start and its log says why. Either copy the
token into `.env`:

```bash
docker compose -f docker-compose.release.yml run --rm --no-deps --entrypoint cat eventhorizon /data/ingest_token
# then add WELC_INGEST_TOKEN=<that value> to .env
```

or delete the file to run with unauthenticated ingest:

```bash
docker compose -f docker-compose.release.yml run --rm --no-deps --entrypoint rm eventhorizon /data/ingest_token
```

then start the stack again. With `WELC_INGEST_TOKEN` set, a leftover file is
ignored (the log says so) and can be deleted. With neither, ingest is open and
the startup log warns about it. Authenticated `/api/v1/health` counts rejected
ingest tokens, so a forwarder or the bridge with the wrong token shows there.

### Per-machine ingest keys

Besides the shared `WELC_INGEST_TOKEN`, the collector keeps an accept list of
per-machine ingest keys (`ehk_...`) in the `ingest_keys` table. Generate a
Linux script from the Linux Helper while signed in: the UI calls
`POST /api/v1/config/ingest-keys` and then renders the script with the new key
embedded (`GET /api/v1/helper/linux?key_id=<id>`). The key is written to the
host's `/etc/eventhorizon-linux.env`; the collector records the first machine
that uses it as that key's `computer`.

- **Enforcement:** ingest requires a credential while `WELC_INGEST_TOKEN` is
  set **or** at least one key is accepted. Any accepted key or the shared
  token opens ingest; neither opens the admin API. Keep `WELC_INGEST_TOKEN`
  set so the native WEF bridge and any shared-token forwarders keep working;
  otherwise all forwarders need a per-machine key.
- **Where the list lives:** the Linux Helper page lists keys, reveals them on
  demand, shows the machine associated with each key and lets you delete one.
  The API is admin-only: `GET /api/v1/config/ingest-keys`,
  `POST /api/v1/config/ingest-keys`, `DELETE /api/v1/config/ingest-keys/{id}`.
- **Rotation:** keys cannot be edited. Delete the old key (while ingest auth is
  required, any machine still presenting it gets `401` on its next ingest) and
  generate a new script from the Linux Helper, which mints and embeds a fresh
  key. If `WELC_INGEST_TOKEN` is unset, deleting the last accepted key leaves
  ingest open until the next key is created.
- Accepted keys are also included in ingest redaction, so a key that appears
  in a shell history or journal line is stored as `[redacted]`.

### TLS

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_TLS_MODE` | `auto` | `auto` generates missing material; `provided` requires the three files and fails startup if any is missing; `off` disables TLS entirely. |
| `WELC_CERT_DIR` | `/certs` | Directory holding the certificates/keys, as seen by the app container. |
| `WELC_CERT_DIR_HOST` | `./certs` | **Compose-only.** Host directory bind-mounted read-write at `/certs` for the app. OpenWEC mounts only its `openwec/` subdirectory (see "OpenWEC's copies" below) and the bridge only `bridge/`, both read-only. |
| `WELC_TLS_CERT_FILE` | `server-cert.pem` | Server certificate. Relative names resolve under `WELC_CERT_DIR`; absolute paths are used as-is. |
| `WELC_TLS_KEY_FILE` | `server-key.pem` | Server private key. |
| `WELC_TLS_CA_FILE` | `ca.pem` | Server CA certificate. Its private key is expected next to it as `ca-key.pem`; the separate client CA, when present, is `client-ca.pem` / `client-ca-key.pem` in the same directory. |
| `WELC_TLS_EXTRA_SANS` | empty | Comma-separated extra SANs for the auto-generated server certificate. Each entry is auto-detected: a value that parses as an IP becomes `IP:<value>`, anything else becomes `DNS:<value>`. The host from `WELC_PUBLIC_URL` is added automatically. |
| `WELC_TLS_CA_NAME_CONSTRAINTS` | empty | Comma-separated permitted DNS names for the auto-generated **server** CA (`x509.NameConstraints`; DNS names only, IP addresses are rejected with an explanatory error). Empty means unconstrained. It is applied only when the CA is first created and must cover every DNS name on the server certificate (`WELC_PUBLIC_URL` host, `WELC_WEF_HOSTNAME`, `WELC_HOSTNAME`, `localhost`, DNS entries in `WELC_TLS_EXTRA_SANS`); an existing CA is never rotated by this setting. Reissue an existing auto-mode CA through `POST /api/v1/config/tls/ca-scope` while no computers are enrolled. |
| `WELC_TLS_KEY_GID` | `1000` | Group assigned to `server-key.pem` and to OpenWEC's copy of it (mode `0640`). OpenWEC runs as uid/gid 1000 and must be able to read the server key. `ca-key.pem` and `client-ca-key.pem` stay `0600`, owner only. Set to `0` to skip the `chown`. |
| `WELC_WEB_TLS` | `false` | When truthy, the launcher (`backend/app/launch.py`, started by `run.sh`) issues the certificates first and serves the web UI and API over HTTPS only (TLS 1.2 or later; see "Serving the web UI over HTTPS"). |

### Compose deployment

These are read by `docker compose` itself (interpolation), not by the
collector.

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_BIND_ADDRESS` | empty | Host address the web UI and API port (`WELC_PORT`) is published on. Empty means every interface, IPv4 and IPv6. Use `127.0.0.1` behind a reverse proxy on the same host. |
| `WELC_WEF_BIND_ADDRESS` | empty | Host address port 5986 (native WEF, OpenWEC) is published on. Empty means every interface. |
| `WELC_OPENWEC_MEM_LIMIT` | `1g` | Memory limit of the `openwec` container. While the collector is down OpenWEC keeps unacknowledged batches in memory; past the limit it is restarted and clients send those batches again. |
| `WELC_BRIDGE_MEM_LIMIT` | `512m` | Memory limit of the `tcp-bridge` container. |
| `COMPOSE_PROJECT_NAME` | `eventhorizon` | The compose file names the project, so volumes keep their names whatever the checkout directory is called. Set this only to keep the volumes of a deployment that an earlier release started from a directory with another name, or under the project name used before 0.1.14 (`docs/DISTRIBUTION.md`, "Migrating a legacy deployment"). A `-p` option overrides it, so the commands in "Upgrading and rolling back" must then name that project too. |

Every service writes JSON logs capped at 5 files of 10 MB.

### LLM (defaults; GUI overrides)

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_LLM_ENDPOINT` | empty | OpenAI-compatible base URL, for example `http://192.0.2.10:8080/v1`. A URL saved from the GUI must be `http(s)://` with a host and no user name or password. |
| `WELC_LLM_MODEL` | `gpt-4o-mini` | Model name sent to the endpoint. |
| `WELC_LLM_API_KEY` | empty | Sent as `Authorization: Bearer <key>` when set. |
| `WELC_LLM_ENABLED` | `false` | Enables `POST /api/v1/analyze`. `/api/v1/llm/test` works regardless. |
| `WELC_LLM_TIMEOUT` | `120` | Timeout in seconds for one analysis request. Reasoning models often spend 20–60 s thinking before emitting content; the old 60 s default cut off larger thread analyses. |
| `WELC_LLM_MAX_TOKENS` | `8000` | Output-token budget for each analysis request. Reasoning models charge thinking tokens against it, so an undersized budget either produces an empty completion or truncates the JSON mid-object. The collector retries once with double the value (capped at 16000) and returns a structured 502 (`llm_empty_response` or `llm_truncated_response`) if the response is still unusable. Raise it for verbose reasoning models or large batches. |
| `WELC_LLM_MAX_EVENTS` | `50` | Maximum evidence events in one analysis prompt. A larger set keeps the first 10 (the anchor) and the most recent events; the prompt states how many were omitted. Lower it for a small-context model; must be at least 1. See `docs/LOCAL-LLM.md`. |
| `WELC_LLM_MAX_MESSAGE_CHARS` | `4000` | Maximum characters kept from each event message. Longer messages are cut and marked `… [truncated]`; the prompt states how many were truncated. Must be at least 1. |
| `WELC_LLM_MAX_PROMPT_CHARS` | `400000` | Safety limit for the assembled prompt. A longer prompt is not sent; the endpoint answers `413 llm_prompt_too_large` with `prompt_chars` and `max_prompt_chars`. Lower it to fail fast on a small-context endpoint, or raise it only for a model that can accept the request. Must be at least 1. |

The evidence block is bounded so an analysis cannot grow without limit:

- At most `WELC_LLM_MAX_EVENTS` events per request (default **50**). A larger set keeps its first 10 events (the anchor) and the most recent ones, after sorting a `thread_summary` chain by time; the prompt states how many were omitted. With a cap of 10 or less, the first N are kept.
- Each event message is truncated to `WELC_LLM_MAX_MESSAGE_CHARS` characters (default **4000**), marked `… [truncated]` in the prompt, with a note stating how many messages were cut.
- `explain` asks for one finding per event; `pattern` groups the set into at most 8 findings; `thread_summary` groups the chain into at most 5 findings. Grouping keeps the completion inside the output budget.
- If the assembled prompt exceeds `WELC_LLM_MAX_PROMPT_CHARS` (default **400,000**), or the model rejects it as too large for its context window, the endpoint returns `413 llm_prompt_too_large` instead of a generic 500/502.
- `thread_summary` writes its result back to the finding it was run on (`ai_analysis`), even when every model finding is a duplicate and no new finding row is created.

**What leaves the host.** Analysis sends the selected events to
`WELC_LLM_ENDPOINT`: for each event its collector row id, level, host,
channel, source type, provider, event ID, timestamp and message (up to
`WELC_LLM_MAX_MESSAGE_CHARS`, with the collector's own secrets redacted).
Messages routinely
contain command lines,
PowerShell script blocks (which can include credentials), user names and IP
addresses. If event data must stay on your network, point the endpoint at a
model server you run locally.

**Model output is untrusted.** Text inside events (a failed-logon user name, a
logged command) can try to steer the model. The collector keeps only finding
types and severities it understands, anchors a finding only to an event that
was part of the analysis, and caps titles and descriptions; review LLM findings
as suggestions, not verdicts.

**The API key stays with its endpoint.** `POST /api/v1/llm/test` can probe an
endpoint you have typed but not saved, but it sends the saved API key only to
the saved endpoint; to test a different endpoint with a key, include the key in
the test. Upstream error bodies are written to the collector log rather than
returned.

### Retention / display

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_INFO_RETENTION_DAYS` | `14` | Short tier: routine informational events (see below). Reported as `retention.raw_days`. |
| `WELC_IMPORTANT_RETENTION_DAYS` | `90` | Long tier: everything else, including the security record. Never shorter than the short tier. Reported as `retention.important_days`. |
| `WELC_TIMEZONE` | `UTC` | Display timezone. Persisted in `app_settings` when changed from the GUI. |

#### How retention decides

Housekeeping runs hourly and deletes events by the collector's receive time
(`created_at`), never by the sender's clock:

- The **short tier** (`WELC_INFO_RETENTION_DAYS`) holds only routine events:
  events whose evidence class is `standard` and whose level is `info`,
  `information` or `verbose`.
- The **long tier** (`WELC_IMPORTANT_RETENTION_DAYS`) holds everything else:
  evidence-class events (the Security, Sysmon, PowerShell, Task Scheduler and
  Defender channels, System events 7045/7040/104, events with a missing
  channel, the Linux security and process categories, suspicious content,
  events that matched an indicator of compromise), every event whose level is
  anything other than those three words (warnings, errors, a localized or
  numeric level), and rows not yet classified. If the long tier is set
  shorter than the short tier, the short tier's value is used for both.
- **Held events** are never deleted: the anchor and every evidence event of a
  finding that is `open` or `acknowledged`. Resolving a finding or marking it
  a false positive releases its events to normal retention. The housekeeping
  result and `DELETE /api/v1/housekeeping/purge` report `held_events`, the rows
  past their window that were kept for this reason.

`DELETE /api/v1/housekeeping/purge` uses the configured retention unless its
`info_days` and `important_days` parameters override it, and `dry_run=true`
only counts.

Deletes run in short chunks with pauses in between, so ingest is never locked
out for long. `DELETE /api/v1/events?older_than_days=N` (1 to 36500) uses the
same purge with one window for both tiers and also honours holds. Deleting a
computer still deletes its events and findings, held or not.

Retention changed in the GUI (`retention.raw_days` /
`retention.important_days` in `PUT /api/v1/config`) is stored in the database
and overrides the environment values, across restarts, until it is cleared
with an empty string. `GET /api/v1/config` reports the effective values,
`retention.source` (`gui` or `env`) and the environment values in
`retention.defaults`.

#### Purging one noisy event type

`POST /api/v1/events/purge` deletes events by content and time, for noise
that is already stored and that retention would otherwise keep. The body is
`{"event_id": 5156, "source_computer": "HOST", "before": "2026-12-12T00:00:00Z", "dry_run": true}`.
`source_computer` and `before` narrow the filter when `event_id` is present;
without `event_id` both are required. An empty filter is refused, so a call
can never match the whole table. `before` is an ISO-8601 time compared with
the event's own time, not the collector's receive time.

`dry_run` defaults to **true**; pass `false` to delete. The response is
`{"matched": N, "deleted": N, "dry_run": bool, "held": N, "truncated": bool}`.
Events behind `open` or `acknowledged` findings are held and counted in
`held`. At most 500,000 rows are deleted per call; `truncated: true` means
more deletable matches remain, so repeat the call. Deletes run in chunks with
pauses, like retention, so ingest keeps working.

Example: remove the Windows Filtering Platform permitted-connection noise
(event 5156) that an older helper version enabled for one host, up to a
cutoff. Dry-run first, then repeat with `"dry_run": false`:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/events/purge \
  -H "Authorization: Bearer $WELC_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"event_id": 5156, "source_computer": "DESKTOP-ABC123", "before": "2026-12-12T00:00:00Z", "dry_run": true}'
```

This endpoint removes stored rows only; it cannot stop new ones. On a host
that still audits successful Filtering Platform connections, turn success
auditing off first (failures only, which keeps blocked connections, event
5157):

```powershell
auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:enable
```

`docs/WINDOWS-AUDIT-POLICY.md` covers the audit-policy side, including how to
opt back into success auditing with `-IncludeAllowedConnections`.

### Noise and duplicates

| Variable | Default | Effect |
| --- | --- | --- |
| `WELC_NOISE_FILTER_ENABLED` | `true` | Drop rules for known housekeeping noise at ingest: Linux housekeeping units (apt, man-db, snapd, systemd setup units, ...) and the shipper's own log chatter. Warning-or-higher events, suspicious events and Linux security events (SSH, sign-ins, `sudo` and `su`, account and password changes, kernel, devices, command execution) are never dropped, whatever unit logged them. `false` stores these events too. |

Every event that passes the drop rules is stored. The collector never
deduplicates: two identical events are two rows, and the `deduped` count in
ingest responses is always 0 (kept for clients that read it).

Delivery is at-least-once. A forwarder that resends a batch after a timeout
or an outage can create duplicate rows; nothing is ever dropped as a
duplicate.

There is no repetition collapse. Earlier releases deleted stored events every
hour, keeping one row per host, channel, event ID and hour regardless of the
events' content; that pass is removed, and
`POST /api/v1/housekeeping/collapse` answers `{"status": "disabled",
"repeats_deleted": 0, ...}` without deleting anything. Housekeeping only deletes events by age.

### Secrets in received events

Endpoints sometimes log the collector's own credentials (a command line, a
PowerShell script block), and those logs come back as events. Ingest replaces
the ingest token and the admin token (each when at least 16 characters long)
and the admin password (at least 12 characters) with `[redacted]` in every
received event, on both ingest routes, before the event is stored, matched
against indicators or sent anywhere; such events get
`parsed_json.redacted = true`. LLM prompts are redacted again, which covers
events stored before this release.

This is defence in depth, not a cleanup: rows stored before the upgrade keep
what they contain, and encoded forms of a secret (for example inside a base64
command line) are not recognized. Rotate the ingest and admin tokens after
upgrading.

Indicators of compromise are matched on every received event before the drop
rules: a matching event is always stored, counts as evidence for retention,
and its finding is written in the same transaction, so a finding never points
at an event that was not stored. Bulk (`_bulk`) ingest is matched too.
Matching ignores case. Hashes, IP addresses and domains must appear as a
whole value: `10.0.0.1` does not match `10.0.0.15`, a hash does not match a
longer hex string, and `evil.example` does not match `notevil.example` but
does match its subdomain `cdn.evil.example`.

### Event time

Senders write event times in many formats. Ingest keeps the original text in
`timestamp` and stores the same instant in `ts_utc` as fixed-width UTC
(`2026-12-10T09:30:00.123456Z`), which sorts and compares correctly. Zone-less
times are taken as UTC. `parsed_json.ts_source` says where `ts_utc` came from:
`event` (the sender's time) or `ingest` (the sender's time was missing or
unreadable, so the collector used the time it received the event).
`parsed_json.ts_assumed_utc` marks a zone-less time, and `parsed_json.ts_skew`
is `future` (more than 5 minutes ahead of the collector) or `past` (more than
24 hours behind).

The event list's `from`/`to` filters, the per-computer series and the first
and last event times use `ts_utc`. Lists stay in ingest order by default, so
an event with a wrong or forged clock cannot pin itself to the top. Rows from
before the upgrade get `ts_utc` from a background pass at startup; until it
finishes, those rows are filtered by the time the collector received them.

### Event search

The Event Log's search box (`search` or `q` on `GET /api/v1/events`) matches
whole words and numbers in the event message, from a full-text index the
collector keeps in the database (SQLite FTS5). Case and accents are ignored.
The index splits text at every character that is not a letter or digit, so:

* words are combined with AND: `failed logon admin`;
* a trailing `*` makes a prefix, after at least 3 letters or digits:
  `powersh*`, `192.168.1*`; a shorter prefix is searched as a whole word;
* quotes make a phrase, whose parts must follow each other: `"cmd.exe /c"`.
  Code-like values work as phrases even without quotes:
  `C:\Windows\System32` finds the path, `192.168.1.10` does not find
  `192.168.1.100`, and `evil-c2.example.net`, a SID, a user name or a full
  hash are found as written;
* terms without a letter or digit (`--`, `/`) are ignored, and the search
  says so; characters with a meaning in the index's own query syntax are
  searched as text. At most 16 terms from the first 512 characters count.
  When no term is left, nothing is searched: the answer is empty, with a
  hint.

Results come newest first, in the order the collector stored them; sorting by
another column is refused while a search is set (it would sort every match).
The total stops at 10,000 (shown as "10,000+", `search.total_capped`). A
search that has not finished within 3 seconds answers HTTP 400, "too broad":
add words, a filter or a shorter time range. The response's `search` object
says how the search ran: `mode`, the query the index ran (`expression`), what
was ignored (`notes`), and `indexed_pct`.

A word search does not find part of a word: `katz` does not find
`Invoke-Mimikatz`, nor a fragment of a hash or of base64. For that, tick
**Contains** (`search_mode=contains`): any substring of the message or the
raw event, matched as earlier releases did, over 24 hours at most: the last
24 hours by default, and a From-To range longer than that keeps its end (To,
or now) and is cut. The response returns the window it used as
`search.window`.

The index covers the message only. Values that appear only in the raw event
are found in Contains mode; Windows messages usually repeat the event's
values (command lines, paths, users, addresses, hashes).

New events become searchable within a few seconds: a background task indexes
what was stored since its last pass. After the upgrade it first indexes the
stored events, in under a minute per million events on fast storage; until
it catches up, results can miss older events, and the search line says how far
it is ("N% indexed"). The index takes about 350 bytes per event, around 6% on
top of the events. Retention purges remove the index entries of the events
they delete; deleting a computer leaves its entries behind, which is harmless
(they point at no event, and event ids are never reused).

At startup the collector checks that its SQLite can build the index and logs
the SQLite version. When it cannot (no FTS5 support, or SQLite older than
3.43), nothing is created, search keeps matching substrings over all events
as earlier releases did, and authenticated health says so. Nothing in the
database depends on the index: ingest and purge work whether it is current,
broken or missing, on this build and on an older one.

### Channels and channel families

A computer's page shows **Events by channel**: its 12 biggest channels, and
an **Other** row that adds up the rest. Channel names that differ only in
numbers or generated ids are one *family*, counted together:
`session-2320.scope` and `session-2491.scope` (one per Linux login) are the
family `session-*.scope`, and `container-<id>.scope` units fold the same way. A
family needs at least two such names; a name alone, like `user@1000.service`
on a single-user machine, keeps its own row. Names an operator chose, like
`vpn@client.service` and `vpn@server.service`, stay apart. The `*`
stands for the parts that vary; it is not a wildcard.

Each row except Other opens the Event Log on exactly the events it counts,
for that machine, as the plain list (the rows count every stored event; the
grouped view shows a recent window). Such a link does not change whether the
Event Log groups by default. The Event Log's **Channel** filter lists each
family, then the family's most frequent channels one by one, then the other
channels.

`GET /api/v1/events` and `GET /api/v1/events/groups` take `channel_family`: a
family's shape (`session-*.scope`) or any member's name, in any case; one
that matches no stored channel selects nothing. `channel` matches one name
exactly, in any case. `GET /api/v1/events/channels` lists `channels` and
`families` (`key`, `label`, `count`, `name_count`, and the 50 most frequent
`members`); a family's members are not repeated under `channels`. A channel
name longer than 256 characters is never in a family. With more than 200,000
distinct channel names stored, `channel_family` is refused (400): filter by
`channel` instead.

### Grouped event view

**Group identical events** in the Event Log (off by default, remembered per
browser) shows identical events once, with a count (`×N`), the first and last
time seen, and the newest one's details; expanding a line lists the events
it stands for. It is a display: nothing is merged, hidden or deleted, and
the counts are worked out when the page loads.

Events are identical when they have the same host, channel, event ID,
provider, level, keywords, user SID and source type, the same message, and
the same structured data: EventData and UserData for WEF events through the
bridge, `winlog.event_data` and `winlog.user_data` from Winlogbeat, and the
Linux shipper's fields except boot ID, address and version fields. Record
IDs, times and process IDs are not compared, so a repeated event, or the same
event delivered twice, joins the group. Events from the PowerShell
forwarder, the laptop script, nxlog and Fluent Bit are compared on the
header and the message only, until their field layouts are verified. Events
with a different benign rule tag, or one tagged and one not, are separate
lines, and the line shows the tag.

Never grouped, and shown as single lines: events without a message and
without structured data; events a forwarder shortened (`truncated`), or that
ingest had to change (`decode_replaced`, `redacted`); and events stored
before the upgrade, until a background pass after startup has worked out
their grouping (it rewrites each stored event once).

Grouping covers a window of event time: the last 24 hours, or from **From**,
at most 7 days; a longer range keeps its end and is cut. The window is shown
above the results. A line says how many of its events a finding or an IOC
match references, with links to them. In grouped mode the page does not
refresh by itself: new events raise the "New events received" banner, and
Refresh reloads. There is no total number of lines, and Export is disabled
while grouping is on. With a search, only the newest 10,000 matches in the
window are grouped (and Contains keeps the window to 24 hours).

`GET /api/v1/events/groups` serves the view. It takes the event list's
filters (`source_computer`, `channel`, `channel_family`, `event_id`, `level`,
`source_type`, `os`, `benign`, `search`/`q`, `search_mode`), `from`/`to`,
`limit`/`offset` (or `page`/`page_size`) and `max_id`. It answers `groups`
(newest first, each with `count`, `first_seen`, `last_seen`, `flagged` and
`flagged_ids`, and the newest event as `event`; `grouped: false` for a single
line), `has_more`, `max_id` (send it back with later pages so they stay
stable while events arrive), `window` (`from`, `to`, `clamped`) and `search`.
A line's events are `GET /api/v1/events` with its `group_key`,
`benign_rule_id` (0 for untagged), the same filters, `from`/`to` from
`window`, and `max_id` (plus `min_id` from `search.capped_min_id` when a
search was capped). With a `group_key`, Contains keeps the group's window
even when it now reaches back more than 24 hours (up to 7 days), so the list
still adds up to the count.

### Database migrations and backups

Schema changes are additive and run at startup. `PRAGMA user_version` records
the newest schema applied; it is logged and never stops a start. The first
start that changes the schema of an existing database first writes a compact
copy of it to `<database>.pre-<version>` next to the database file (for this
release's schema version 3, `/data/events.db.pre-3`), unless that file already
exists. Keep it
until the upgrade is confirmed, then delete it; it is a full copy of the
events. The copy needs free space on the data volume about equal to the
database's size (`db_size` in authenticated health, or the size of
`events.db`): a 2 GiB database needs about 2 GiB free before the upgrade. If
the copy cannot be written, the start logs the error and migrates without
it.

An older build starts and stores events on a database a newer build has
migrated: it ignores the new columns, and the newer build fills them in for
rows the older build wrote when it starts again. The same holds for the
search index of schema 3: an older build ignores it (nothing in the database
updates it), and this build indexes the events stored meanwhile when it
starts again. Releases that still have
repetition collapse, however, delete stored events every hour (and once at
startup); do not roll back to such a release.

This release adds the triage history tables (`finding_history`,
`benign_rule_versions`, with their append-only triggers), the rule version
and tag stamp columns, and `iocs.deleted_at`. The previous release ignores
them, and still deletes findings, rules and computers. What it changes while
it runs leaves no history row (see "Triage history"), and it shows a deleted
indicator as a disabled one.

### Finding lifecycle

Findings carry a lifecycle status: `open` (default), `acknowledged`,
`resolved`, or `false_positive`. The schema is migrated in place at startup;
existing rows are backfilled to `open`.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/findings?status=...` | Filter by status (`all`/omitted keeps the old unfiltered behaviour). The response includes `status_counts` for every state. |
| `PATCH /api/v1/findings/{id}` | `{"status": "...", "note": "..."}`. Invalid statuses return 400. Moving to a non-open state stamps `acknowledged_at`; reopening clears the acknowledgement fields on the finding (its history keeps them). A note is at most 2000 characters (400 above it). |
| `POST /api/v1/findings/bulk` | `{"ids": [...], "action": "acknowledge"\|"resolve"\|"false_positive"\|"reopen"\|"delete", "note": "..."}`. Capped at 1000 IDs; returns `{"updated": N}` (findings that changed) or `{"deleted": N}`. |
| `POST /api/v1/findings/purge` | `{"older_than_days": 30, "status": ["resolved","false_positive"], "dry_run": false}`. Refuses values below 1 day. `dry_run: true` returns the match count without deleting. |
| `GET /api/v1/findings/{id}/history` | The finding's history, oldest first; answers for a deleted finding too (see "Triage history"). |
| `GET /api/v1/findings/history?action=deleted&limit=100` | History rows of every finding, newest first (`limit` at most 1000). `action` takes one or more comma-separated actions; `deleted` lists every tombstone. API only. |

Each finding in the API carries its anchor event (the finding's own
`event_id`), its evidence events with a `severity`, and
`missing_evidence_ids` for evidence whose events no longer exist (deleted with
their computer, or by retention once the finding was resolved).

Acknowledgement never deletes evidence: the finding and its linked events
remain. Deleting or purging findings also never deletes events, and the ingest
path and event retention are unchanged. Purge deletes the findings for good;
each leaves a tombstone in its history (title, severity, type, status and
evidence ids, never its text). The UI requires typing `DELETE` after showing
the dry-run count. Resolving or marking a finding a false positive releases
the retention hold on its evidence. The Findings view defaults to Open when
any open findings exist, and `findings_open` in `/api/v1/stats` counts only
`open` rows.

### Benign baselines

An operator-reviewed pattern can tag future matching events as `benign`. The
feature is **tag-only**: it never hides, suppresses, or deletes an event, and it
never changes a finding's severity or status. See
[`docs/BENIGN-RULES.md`](BENIGN-RULES.md) for the full model and safety rules.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/benign-rules` | List rules with effective mode (`shadow`/`active`/`expired`/`disabled`), match count, last match, and tagged-event count. |
| `POST /api/v1/benign-rules` | Create `{name, note, match, scope, computer, expires_in_days, shadow_days}`. Defaults: 30-day expiry, shadow for 7 days. `match` needs `image_path`, `destination`, or `channel` + `event_id`. |
| `PATCH /api/v1/benign-rules/{id}` | Enable/disable, change expiry (`30`/`90`/`180`/`null`), re-shadow, or promote with `{"mode": "tag"}`. |
| `DELETE /api/v1/benign-rules/{id}` | Revoke (delete the rule). Historical event/finding tags are preserved; no events are deleted. |
| `GET /api/v1/benign-rules/{id}/versions` | Every version of the rule, deleted rules included (see "Triage history"). |
| `POST /api/v1/benign-rules/preview` | `{match, scope, computer, lookback_days}` → matching event count and samples. Read-only. |
| `GET /api/v1/benign-rules/suggest?event_id=N` | Derive match fields from an anchor event for the UI modal. |

The schema migration is idempotent: `benign_rules`, plus nullable
`benign_rule_id` columns and indexes on `events` and `findings`. Existing rows
stay NULL (untagged). Event list filtering uses `?benign=yes|no|only`; the
default `yes` shows everything and only de-emphasises tagged rows.

### Indicators of compromise

Deleting an indicator (`DELETE /api/v1/iocs/{id}`) sets `active = 0` and
`deleted_at` together: it stops matching and leaves the list, and its match
history stays, with `ioc_deleted: true` on its rows in
`GET /api/v1/iocs/matches`. Adding the same value and type again restores the
same indicator (`"restored": true`), so its match history and its 15-minute
throttle carry on, with the description, source and severity given.
`PUT /api/v1/iocs/{id}` changes description, source, severity and `active`;
`value` and `type` cannot change (400: delete it and add the new one), so
the match history always names what matched. A deleted indicator answers 404
to `PUT` and `DELETE`.

Under the previous release, after a rollback, a deleted indicator shows as a
disabled one and does not match. Enabling it there makes it live: the next
start of this release keeps it live and logs it.

### Triage history

The collector keeps an append-only history of what happens to findings and
benign rules. Rows are only ever added: no route changes or deletes them, and
triggers in the database refuse `UPDATE`, `DELETE` and `REPLACE` on both
tables. The history is kept for the life of the database (retention does not
touch it); a row takes roughly 400 to 500 bytes.

**Findings** (`finding_history`). Every change writes its row in the same
transaction as the change, and a history row that cannot be written fails the
change. A change that changes nothing (the same status, no new note) writes
no row, and creating a finding writes none either: the finding's own
`created_at`, type and model record it.

| `action` | When | `detail_json` |
| --- | --- | --- |
| `status` | A status change, single or bulk. `note` is the note given with it, a reopen included. | On a reopen, `previous_acknowledged_at` and `previous_note` (the finding itself clears them); otherwise `previous_note` when a stored note was replaced. |
| `note` | The same status with a note that differs from the stored one. | `previous_note` when a stored note was replaced. |
| `deleted`, `purged`, `deleted_with_computer` | Tombstones: single or bulk delete, purge, deleting the finding's computer. | `title`, `severity`, `finding_type`, `status`, `event_id`, `created_at`, `evidence_count` and the first 50 `evidence_ids` (plus `computer`); never the description or the analysis. |
| `evidence_released` | Retention deleted the finding's anchor event (actor `system:retention`). | `event_id`. If the row cannot be written, retention releases and deletes nothing: the failure is logged as an error and shown in health. |
| `benign_tagged` | A new rule tagged the finding. | `rule_id`, `rule_version`, `benign_mode`. |
| `analysis_replaced` | A thread summary replaced the stored analysis. | `model`, `previous_model`; never the text. |

Each row records the status before (`from_status`, read from the finding
under the write lock) and after (`to_status`, empty once deleted). A row whose
`from_status` differs from the previous row's `to_status` marks a change that
left no row. Notes are capped at 2000 characters.

**Benign rules** (`benign_rule_versions`). Every change appends a full
snapshot of the rule with its kind: `created`, `match`, `enabled`,
`disabled`, `promoted`, `shadowed`, `expiry`, `note` (one change that does
several lists them, comma-separated) and `deleted`. The version number
(`benign_rules.version`) rises only on creation, a new match and
`reconciled`, so events tagged by the same criteria carry the same number.
Rules that existed before the upgrade get a `baseline` version 1. At startup,
and before every new version, a rule that differs from its latest snapshot
gets `reconciled` (actor `unknown`) and a new number; a rule an older build
created gets `baseline`, one it deleted `deleted` (actor `unknown`).
`created_by` holds the actor.

**Tags.** Every new tag records the rule's version and its mode at that
moment (`shadow` or `active`) on the event or finding (`benign_rule_version`,
`benign_mode`); findings copy them from their event. A shadow period ends by
the clock, so the mode belongs on the tag. The tag in API responses carries
them as `rule_version` and `mode_at_tag` next to the rule's current state, and
the UI labels a tag by `mode_at_tag`. A tag whose rule was deleted shows the
name and match of the rule's last version. Tags written before the upgrade,
or by an older build, carry no stamp and display as before.

**Who.** There is one shared admin credential, so `actor` is the sign-in
method the collector verified (`bearer`, `basic`, or `none` when admin auth
is off) and `actor_address` the client address: never a person. Nothing from
the `Authorization` header, the token, the password or a request body is
stored. Behind NAT, published container ports or a proxy that is not in
`WELC_FORWARDED_ALLOW_IPS`, every actor has the same address; with
`WELC_FORWARDED_ALLOW_IPS=*` a client chooses the address it reports. Changes
made without a request have `system:retention` or `system:migration`;
`unknown` marks a change found afterwards (`system:ingest` is reserved:
ingest writes no history).

**Completeness.** The history is complete only for the time this release or
a newer one ran. Changes made by an older release after a rollback, or
directly in the database, leave no row; rules are reconciled when this
release starts again, and a finding's next row shows the gap.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/findings/{id}/history` | A finding's rows, oldest first; answers for deleted findings. |
| `GET /api/v1/findings/history?action=deleted&limit=100` | Every finding's rows, newest first; `action=deleted` lists every tombstone. |
| `GET /api/v1/benign-rules/{id}/versions` | A rule's versions; answers for deleted rules. |
| `POST /api/v1/history/verify` | Verify both chains, optionally against recorded heads (below). |

### The history hash chain

Each history table is a hash chain. Every row stores its format version
(`hash_v`), the hash of the row before it (`prev_hash`) and its own
`row_hash`: SHA-384 over the previous hash and the row's content (its id, the
table name and every column, as RFC 8785 JSON). Ids run 1, 2, 3, ... without
gaps. The first row of a table links to a genesis value derived from the
database's random `history_chain_id`. The format and the verifier are
`backend/app/history_verify.py`, a single file that needs only the Python
standard library.

What a verify shows, as the command and the API state it:

> Every triage history row stores a SHA-384 hash of its own content and of
> the hash of the row before it. "Verify" recomputes these hashes.
>
> On its own, a clean verify shows that the rows are consistent with each
> other. It detects accidental damage, and edits or deletions made in the
> database by someone who did not also recompute every later hash. It does
> not detect a person who can write the database file and recomputes the
> chain; the method is public and needs no secret.
>
> Together with a head (row number and hash) that was recorded on a system
> that person cannot change, a verify that finds that head on the chain shows
> that every row up to it is unchanged since the moment it was recorded
> there. It shows nothing about rows added after the last recorded head.
>
> In no case does it show that a row was true when it was written, or that
> every action produced a row: changes made by an older build, or directly in
> the database, leave none. Events are not covered. There is one shared admin
> credential, so "actor" names the sign-in method and the client address, not
> a person.
>
> A restore from a backup removes rows honestly and looks the same as a
> truncation. Record restores where the heads are recorded.

There is no key or signature: a key kept next to the database would add
little against someone who can write the data volume. A break stays reported
for good; there is no way to mark one as known.

#### Recording the heads

A table's head is its last row, `{head_id, head_hash}`; an empty table's
head is id 0 and its genesis value. Heads count only once they are recorded
on a system that whoever can write the database cannot change. Two routes:

* **The log (recommended; it needs no credential).** The collector logs one
  line per table at startup, after every change that added rows, and every
  hour, changed or not (so a missing hourly line means logging stopped):

  ```
  history-head chain=<32 hex> table=finding_history id=<n> hash=<96 hex>
  ```

  The container log is capped at 10 MB times 5 files and sits on the same
  host: it is a transport, not a record. Ship it off the host, for example
  with a `docker-compose.override.yml` that sends the collector's log to a
  remote syslog server (a different log driver replaces the default
  `json-file` settings; `docker compose -f docker-compose.release.yml logs` keeps working through Docker's
  local cache):

  ```yaml
  services:
    eventhorizon:
      logging:
        driver: syslog
        options:
          syslog-address: "tcp://192.0.2.50:514"
          tag: "eventhorizon"
  ```

* **Polling health.** Authenticated `GET /api/v1/health` carries
  `history: {chain_id, finding_history: {head_id, head_hash},
  benign_rule_versions: {head_id, head_hash}}`, read from the database on
  every request; `null` (the database could not be read in time) is no
  observation. A monitor that polls health holds the one admin credential,
  with full admin rights. Anonymous health stays opaque.

Keep every observation, `(monitor time, chain_id, table, head_id,
head_hash)`, append-only on the monitoring system, and alarm when:

1. `chain_id` differs from the first one recorded (another database);
2. `head_id` is lower than one recorded before (a truncation, or a restore
   from backup);
3. the same `head_id` comes with another hash (a rewrite);
4. `head_id` is higher: no conclusion from the pair alone. On a schedule, and
   before relying on the history, verify with the last recorded head as an
   anchor, and alarm unless it is `on_chain`.

A restore from any backup, the `.pre-<version>` copy a schema upgrade writes
included, is a truncation by rule 2, and the alarm is right: record restores
where the heads are recorded.

#### Verifying

* **On the collector.** `POST /api/v1/history/verify` (signed in), with an
  optional body `{"anchors": [{"table": "finding_history", "id": 12,
  "hash": "<96 hex>"}]}` (at most 100). It walks both chains from genesis in
  a worker thread, one walk at a time, and writes nothing. Each anchor comes
  back `on_chain`, `not_on_chain`, `beyond_head` or `unverifiable`; `result`
  is `ok` only when every table is consistent and every anchor is on the
  chain. A full verify also runs once a day; its outcome is the `history`
  entry in health's `checks`, which also turns red when a history write
  failed. A break reads "the history does not verify at row N (reason)".
* **Offline, on a copy.** Take a consistent copy from the running database,
  never a file copy of its `.db` alone:

  ```bash
  docker compose -f docker-compose.release.yml -p eventhorizon exec eventhorizon python -c \
    'import sqlite3; sqlite3.connect("/data/events.db").execute("VACUUM INTO ?", ("/data/copy.db",))'
  docker compose -f docker-compose.release.yml -p eventhorizon cp eventhorizon:/data/copy.db ./copy.db
  python3 history_verify.py copy.db --anchors-file saved-history-head-lines.log
  ```

  (or stop the stack and copy the `.db` after a clean shutdown).
  `history_verify.py` is `backend/app/history_verify.py` from the release;
  options: `--anchor table:id:hash` (repeatable), `--anchors-file` (saved
  `history-head` lines or `table:id:hash` lines), `--json`. It opens the copy
  read-only as immutable, so nothing is created next to it, and reports the
  file's SHA-384 before and after, the open mode, the chain id, per table the
  rows, the first and last time, the head and every break with its row and
  reason, each anchor's result, the triggers, and the limits above. It
  refuses a copy with a non-empty `-wal` file beside it, whose newest rows it
  would miss. Stored text is printed escaped, and values without their
  expected shape are marked "(malformed)". Exit codes: 0 clean and every
  anchor on the chain, 1 a break, 2 an anchor not on the chain or beyond the
  head, 3 refused or unreadable (including rows in a format this release does
  not know). Inside the container, against the running database:
  `docker compose -f docker-compose.release.yml -p eventhorizon exec eventhorizon python -m
  app.history_verify /data/events.db --live`.

Rows of a format a later release writes are reported `unverified`, never as
proof; if you roll back after such a release, the rows this release appends
behind them read as broken (`known_format_after_unverified`) here, and the
newer release's verify checks them.

---

## First run

Requirements: Docker Engine 25 or later. Docker Compose 2.24 or later runs
`docker-compose.yml`: the image healthcheck uses `--start-interval` (Engine 25),
restarting OpenWEC with a recreated bridge uses `depends_on.restart` (Compose
2.17), and the optional `.env` uses `env_file.required` (Compose 2.24).
`docker-compose.release.yml` needs Compose 2.26, which mounts certificate volume
subpaths; on an older Compose the `docker-compose.release.nosubpath.yml`
override replaces the subpath mounts, see `docs/DISTRIBUTION.md`, "Certificate
volume fallback". Distribution packages are often older; check with
`docker version` and `docker compose version`.

```bash
cp .env.example .env
# Edit .env: at minimum set WELC_PUBLIC_URL, the URL agents will use to reach
# this collector (e.g. http://192.0.2.10:8000). Optionally choose your own admin
# credential; otherwise one is generated on first start:
#   WELC_ADMIN_TOKEN=<long random token>
#   or WELC_ADMIN_USER=admin + WELC_ADMIN_PASSWORD=<password>

docker compose -f docker-compose.yml up -d --build
docker compose -f docker-compose.yml ps
```

Verify:

```bash
ADMIN_TOKEN=$(docker compose -f docker-compose.yml exec -T eventhorizon cat /data/admin_token)  # or your WELC_ADMIN_TOKEN
curl -s http://<collector>:8000/api/v1/health | jq
curl -s http://<collector>:8000/api/v1/config/tls | jq
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
     http://<collector>:8000/api/v1/config | jq
```

On first start with `WELC_TLS_MODE=auto` the collector creates its CAs and
server certificate in the shared certificate directory.  The startup log shows
both SHA-256 fingerprints.

If you leave both admin credentials unset, the collector generates an admin
token on first start (see Authentication). Only `WELC_AUTH_MODE=none` leaves
the admin API open, which suits a quick evaluation on an isolated network, not
a deployment.

---

## Certificates

### `auto` (default)

`backend/app/tlsutil.py` generates, in-process:

* `ca-key.pem` + `ca.pem` — RSA-4096, 10 years, `CN=Event Horizon Collector CA`: the **server CA** that guests install as a trusted root, `/api/v1/config/ca-cert` serves and the bridge verifies. It signs the server certificate. When `WELC_TLS_CA_NAME_CONSTRAINTS` is set, it carries a critical DNS `NameConstraints` extension.
* `client-ca-key.pem` + `client-ca.pem` — RSA-4096, 10 years, `CN=Event Horizon Collector Client CA`, unconstrained: signs per-machine WEF client certificates only. It is published to OpenWEC, never served as a trust anchor and never installed on guests.
* `server-key.pem` + `server-cert.pem` — RSA-2048, 1 year, signed by the server CA.

The server certificate's CN is the host of `WELC_PUBLIC_URL` (or
`WELC_HOSTNAME` while it is unset). Its SANs are the names clients are told to
use, the host of `WELC_PUBLIC_URL` and the WEF host, plus `DNS:<WELC_HOSTNAME>`,
`DNS:localhost`, `IP:127.0.0.1` and every entry in `WELC_TLS_EXTRA_SANS`.
Container addresses are not included: clients cannot reach them. When you
change the collector's address, list the old names in `WELC_TLS_EXTRA_SANS`
until every enrolled machine has the new scripts.

On a fresh auto install both CAs are generated. If `ca.pem` already exists
without `client-ca.pem` (a directory from an earlier release), the collector
stays in **legacy single-CA mode**: client certificates are signed by `ca.pem`
and the log warns that the CA is legacy/unconstrained. When both exist the CA
is **split** (`ca.split` in `/api/v1/config/tls`). An existing CA is never
rotated, and setting `WELC_TLS_CA_NAME_CONSTRAINTS` on an existing directory
only logs a warning; it does not retrofit constraints.

Name constraints buy containment: a leaked server CA key can issue only names
inside the permitted DNS subtrees instead of any hostname the guests trust.
The limitations matter. Constraints are **DNS-only** (IP addresses are
rejected because Windows does not reliably enforce IP name constraints, and
the server certificate still carries `IP:127.0.0.1` and any configured IP
SANs). They only bound names expressible as DNS subtrees (single-label names
work as exact names), and Windows enforcement varies by name type. The
permitted list must cover every DNS name the server certificate carries:
`WELC_PUBLIC_URL`'s host, `WELC_WEF_HOSTNAME`, `WELC_HOSTNAME` (default
`eventhorizon`), `localhost`, and DNS entries in `WELC_TLS_EXTRA_SANS`. If a
later SAN change falls outside the existing subtrees, issuing the leaf fails
clearly rather than producing an invalid certificate, and the CA must be
reissued. The split's benefit also rests on an untested Windows assumption:
whether Schannel needs the client CA in `LocalMachine\Root` to present the
client certificate. The setup script trusts only the server CA in `Root`; if
a guest fails to present its client certificate after the split, check that
first (see `SECURITY.md`).

The server key is written `0640` and assigned to `WELC_TLS_KEY_GID` (default
`1000`, the uid/gid OpenWEC runs as). The CA keys (`ca-key.pem`,
`client-ca-key.pem`) are written `0600`, readable by the collector only;
OpenWEC never needs them. Certificates are `0644`.

Certificates are issued at startup and by a daily check, never as a side
effect of a request. Generation is idempotent: an existing CA is **never**
regenerated, and the server certificate is replaced when it is missing,
unparseable, has a different CN, lacks a required SAN (for example after
changing `WELC_PUBLIC_URL` / `WELC_TLS_EXTRA_SANS`), or expires within 30 days.
A regeneration logs `TLS: regenerating server certificate (...)` with the
reason and reuses the existing CA, so the CA fingerprint stays unchanged. Key
permissions are re-applied on every pass.

Renewal needs no restart. The daily check renews the server certificate once
it is within 30 days of expiry, loads it into the HTTPS listener when
`WELC_WEB_TLS` is on (new connections get it at once), and publishes OpenWEC's
copy, which restarts OpenWEC on it (see below). If renewal fails, the log warns
every day. `GET /api/v1/config/tls` reports `days_left` for the server
certificate and the CA, and `web_listener` for the certificate the HTTPS
listener actually serves.

### OpenWEC's copies

OpenWEC never sees the certificate directory itself. At startup and then once
a day the collector copies what OpenWEC needs into `<cert dir>/openwec/`:
`ca.pem`, `client-ca.pem` (what OpenWEC uses as `ca_certificate` to verify
WEF client certificates; in legacy single-CA mode the collector publishes the
one CA under both names), `server-cert.pem`, `server-key.pem` (`0640`, group
`WELC_TLS_KEY_GID`), `wef-hostname`, and `generation`, a SHA-256 digest of the
other five that is written last. Compose mounts only that directory into the
`openwec` container, at `/certs`, so the CA private keys never exist there.
Files are rewritten only when their bytes change. A server certificate that
does not match its key (for example halfway through replacing both by hand)
is not copied; OpenWEC keeps the pair it has, and the log says why.

openwecd loads certificates only when it starts, so the `openwec` container
watches `generation` (every 60 s) and, when it changes, stops openwecd cleanly;
the restart policy starts it again on the new files. That also covers a new
WEF host. At startup the container waits up to 60 s for the files and then
exits with the list of what is missing.

A new auto install adds `client-ca.pem` and `client-ca-key.pem` next to the
server CA. Otherwise the top-level files match earlier releases, except that
`ca-key.pem` is readable by its owner only, which OpenWEC never needed;
rolling back to a build that mounts the whole directory needs no step. Leave
the `openwec/` directory in place; the collector creates it once and never
replaces it. The bridge mounts only `bridge/ca.pem`, which stays the server CA.

Fingerprints (uppercase, colon-separated SHA-256) are available from:

* `GET /api/v1/config/tls` - public; includes server subject/issuer/SANs,
  `server.constrained`, the server CA fingerprint and `ca.constraints`,
  `ca.split`, `ca.client_sha256` and `ca.client_sha1` (both pairs are the same
  certificate in legacy single-CA mode).
* `GET /api/v1/health` (authenticated) — `tls.fingerprint_short`.

They match `openssl x509 -in cert.pem -noout -fingerprint -sha256`.

### `provided`

```dotenv
WELC_TLS_MODE=provided
```

The app requires `server-cert.pem`, `server-key.pem` and `ca.pem` under
`WELC_CERT_DIR` and fails startup with a clear error if any is missing.  It
never generates or regenerates a certificate in this mode. If `client-ca.pem`
is also supplied (with `client-ca-key.pem`), it signs WEF client certificates
and the CA is reported as split; without it the provided `ca.pem` is the
legacy single CA. A provided CA with its own `NameConstraints` is reported by
`/api/v1/config/tls` and checked when issuing the server leaf; the collector
never modifies a provided CA. `ca-key.pem` (next to `ca.pem`) is needed only
to issue WEF client certificates in legacy single-CA mode; without a usable
signing key, `POST /api/v1/config/wef-client-cert` answers 503.

The collector never renews provided certificates; within 30 days of expiry it
warns daily. Replace the certificate and the key together: the next daily
check, or a restart, loads them into the HTTPS listener and publishes them for
OpenWEC. A certificate that does not match its key is neither loaded nor
published, so a half-finished replacement never breaks a running listener.

### `off`

No TLS material is read, generated, or reported.  `GET /api/v1/config/tls`
returns `{"enabled": false, "mode": "off"}` with HTTP 200.

### Serving the web UI over HTTPS

```dotenv
WELC_WEB_TLS=true
```

The launcher issues the certificates before the listener starts, so even the
first boot serves HTTPS; if no certificate can be issued or loaded (for example
`WELC_TLS_MODE=off`, or `provided` with missing files) the collector refuses to
start rather than serve plain HTTP. `WELC_PUBLIC_URL` should be the `https://`
URL clients use.

The listener accepts TLS 1.2 and 1.3 only. TLS 1.2 is limited to ECDHE key
exchange with AES-256-GCM (`ECDHE-ECDSA-AES256-GCM-SHA384`,
`ECDHE-RSA-AES256-GCM-SHA384`); the launcher checks this at startup. TLS 1.3
uses the TLS library's defaults.

### Installing the CA on Windows

1. Download the CA: `GET /api/v1/config/ca-cert` (no auth required).
2. Verify the fingerprint against `GET /api/v1/config/tls`:
   ```powershell
   openssl x509 -in eventhorizon-ca.pem -noout -fingerprint -sha256
   ```
3. Import it into the machine's Trusted Root store (elevated):
   ```powershell
   Import-Certificate -FilePath .\eventhorizon-ca.pem `
       -CertStoreLocation Cert:\LocalMachine\Root
   ```
   or:
   ```cmd
   certutil -addstore -f Root eventhorizon-ca.pem
   ```

This is required for Windows Event Forwarding mutual TLS (OpenWEC on port 5986)
and for trusting the web UI when `WELC_WEB_TLS=true`. The generated WEF setup
script installs the CA itself after checking the fingerprints it carries, so
do this by hand only if that step failed or WEF is configured by hand.

### WEF client certificates (mutual TLS)

OpenWEC authenticates WEF clients with mutual TLS: trusting the server CA is
not enough, each Windows machine must also present its own client certificate,
signed by the client CA (`client-ca.pem`) or, in legacy single-CA mode, by
`ca.pem`. Issue one per machine:

```
POST /api/v1/config/wef-client-cert      (admin-only)
{"hostname": "DESKTOP-ABC.example.lan"}
```

The response contains `pfx_b64`, a 24-character one-time `password`,
`thumbprint_sha1`, `subject`, `not_after`, `ca_sha1`, `ca_sha256`, and the
`hostname` it was issued for. `ca_sha1`/`ca_sha256` identify the issuing
client CA (the same as the server CA in legacy single-CA mode). The certificate is RSA-2048, valid 825 days,
`CA:FALSE`, `digitalSignature` + `keyEncipherment`, `clientAuth` EKU, with the
FQDN as CN and DNS SAN (plus the short name as a second SAN when it differs).
The key and PFX are generated in memory and never written to the certificate
directory; the response is the only copy. Serial numbers are random 128-bit
values, so no serial file is read or written. Only the hostname, thumbprint
and expiry are logged.

The Windows Helper downloads the PFX as `<fqdn>.pfx` and shows the password
once. Save them next to the generated setup script as `wef-client.pfx` and
`wef-client.password`; the script imports the certificate into
`LocalMachine\My`, grants NETWORK SERVICE read access to its private key, deletes
both files once the import is verified, trusts the server CA in
`LocalMachine\Root`, and writes the client CA SHA-1 as `IssuerCA` into the
SubscriptionManager URL (the installed-certificate chain check also compares
the client CA SHA-1). Nothing sets a WinRM client thumbprint: Windows picks
the machine certificate issued by the CA that `IssuerCA` names.

`GET /api/v1/config/ca-info` (public) returns both CA fingerprints:

```json
{"sha1": "BEBCA8…", "sha256": "9F:99:…", "client_sha1": "…", "client_sha256": "…", "pem_url": "/api/v1/config/ca-cert"}
```

`sha1`/`sha256` identify the server CA served by `pem_url` and trusted in
`LocalMachine\Root`; `client_sha1` is the `IssuerCA` value for the client CA
and `client_sha256` is its display fingerprint. In legacy single-CA mode the
two pairs are identical. It is public by design: the WEF client needs the
fingerprints before it has a certificate. Rotating either CA invalidates every
client certificate; reissue them afterwards. Generated scripts carry the
server CA and client CA pins from the moment they are generated (the WEF
script trusts no other server CA and selects no other client CA), so generate
new scripts after a CA rotation.

### CA scope and reissue (`WELC_TLS_MODE=auto`)

An existing CA is never rotated automatically. To give an existing auto-mode
install name constraints (or change them) while nothing has trusted it yet:

```
POST /api/v1/config/tls/ca-scope      (admin-only)
{"domains": ["collector.example.com", "eventhorizon", "localhost"], "confirm": true}
```

- `409` unless `WELC_TLS_MODE=auto`, unless `confirm` is exactly `true`, and
  unless `SELECT COUNT(*) FROM computers` is `0` (reissue is safe only while no
  devices are enrolled).
- `400` for a non-list, an IP address (constraints are DNS-only), invalid DNS
  syntax, an empty list, or a list that does not cover every required server
  DNS SAN (`WELC_PUBLIC_URL` host, WEF host, `WELC_HOSTNAME`, `localhost`,
  DNS `WELC_TLS_EXTRA_SANS`). Validation happens before any file is replaced.
- On success the collector builds and validates a fresh constrained server CA,
  a fresh unconstrained client CA and a fresh server leaf, replaces
  `ca.pem`, `ca-key.pem`, `client-ca.pem`, `client-ca-key.pem`,
  `server-cert.pem` and `server-key.pem`, republishes OpenWEC's and the
  bridge's copies, and returns
  `{"status": "ok", "restart_required": bool, "ca": {...}}` with the new CA
  readout (`subject`, `sha256`, `constraints`, `split`, `client_sha1`,
  `client_sha256`, `not_after`, `days_left`, `pem_url`). If `WELC_WEB_TLS` is
  on and the HTTPS listener cannot be swapped live, `restart_required` is
  `true`; the Configuration page shows a restart note. Every Windows guest
  must install the new server CA (generate new setup scripts).

The Configuration page's TLS panel shows `Constrained to: …` or
`Unconstrained`, and offers the field and **Set CA scope** button only in auto
mode with zero enrolled computers and an unconstrained CA; otherwise it is
read-only with the reason.

### Upgrading from the legacy layout

Releases before this one mounted `./openwec/certs` directly.  The stack now
mounts `${WELC_CERT_DIR_HOST:-./certs}`.  If WEF clients already trust the old
CA, copy it across instead of letting a new CA be generated:

```bash
mkdir -p certs
cp -a openwec/certs/. certs/
```

If the existing server certificate only has the old collector IP in its SANs,
set `WELC_PUBLIC_URL` (and/or `WELC_TLS_EXTRA_SANS`) and run `docker compose -f docker-compose.release.yml up -d`: the server
certificate is reissued automatically against the current hostname/IPs while
the existing CA (`ca.pem` / `ca-key.pem`) is kept, so WEF clients keep trusting
the same CA.  Deleting `server-cert.pem` / `server-key.pem` by hand is no
longer required.

---

## Native WEF bridge

OpenWEC writes each event it receives from Windows clients as one JSON line
to the `tcp-bridge` service, which posts them in batches to
`/api/v1/events/ingest`. OpenWEC acknowledges a batch to the client as soon as
its TCP write to the bridge completes; from then on the bridge holds the only
copy, so it never discards a line it has read.

### Delivery

Delivery is **at least once**, and some events can be stored twice:

* A failed batch is retried in place, with exponential backoff (1 s to 60 s)
  that honours `Retry-After`. While it retries, the bridge stops reading: its
  queue (about two batches) and the socket buffers fill, and OpenWEC stops
  acknowledging. OpenWEC does not time out a blocked output; it keeps each
  unacknowledged batch in memory, bounded by `WELC_OPENWEC_MEM_LIMIT`, and the
  Windows clients keep unacknowledged events and send them again.
* The collector does not deduplicate. A batch the bridge re-sends after a
  timeout or an error is stored again, and during a collector outage OpenWEC
  can deliver the same batch once per client retry, up to the subscription's
  `connection_retry_count` (10); every copy is stored. The bridge waits up to
  60 s for an answer (`BRIDGE_REQUEST_TIMEOUT`), so a request that is slow but
  would succeed is not retried.
* Volatile window: what sits in the bridge's queue and read buffer and in the
  socket buffers, a few MiB at most, is lost when the bridge or OpenWEC is
  killed (a crash, a kill at the memory limit, `docker kill`). A normal stop
  drains instead: the bridge stops accepting, reads its connections to the end,
  delivers for up to `BRIDGE_DRAIN_SECONDS` (20 s) and quarantines whatever is
  left. A bridge restart while OpenWEC keeps running can lose the one batch
  OpenWEC writes into the old connection, which is why compose restarts OpenWEC
  with a recreated bridge and the upgrade procedure below stops OpenWEC first.
* The bridge starts listening only after the collector has accepted its
  heartbeat (`{"heartbeat": true}`). Until then OpenWEC cannot connect, answers
  its clients with an error and acknowledges nothing.

How each answer from the collector is handled:

| Answer | Bridge |
| --- | --- |
| 2xx | Delivered. Items the body lists as `rejected` (`index`, `reason`) go to the quarantine file. |
| 413 | The batch is split in halves until each part fits; a single event still refused is quarantined. |
| 429, 502, 503, 504, timeout, connection error | Back off and retry the same batch. |
| Any other 4xx, any 3xx | Configuration error (wrong token, wrong URL): the batch is held and retried every minute. |
| 500, or a 5xx not listed above | Retried three times, then the batch is bisected; an event that still fails on its own three times is quarantined, and the rest flow on. |

Failures are logged when they start and then once a minute, as errors for
configuration errors and after five minutes. A summary line with counters is
logged every minute while there is traffic or a failure.

### Quarantine

Events the collector rejects, lines that are not valid JSON objects, events
too large for the collector and events still undelivered at a shutdown
deadline are appended to `/var/lib/bridge/quarantine.ndjson` on the
`bridge_quarantine` volume: one JSON object per event with `time`, `reason` and
the original OpenWEC line (`line`, or `line_base64` when it is not UTF-8).

```bash
docker compose -f docker-compose.release.yml exec tcp-bridge cat /var/lib/bridge/quarantine.ndjson
```

The file is capped at `BRIDGE_QUARANTINE_MAX_BYTES` (64 MiB). When it is full
the bridge logs `QUARANTINE FULL`, holds an event that keeps failing with 500
instead of dropping it, and logs a rejected or unreadable event as `LOST`.
Move the file away to make room; the bridge creates a new one.

### Settings

The bridge reads only the variables compose lists for it (no `env_file`).

| Variable | Default | Effect |
| --- | --- | --- |
| `BRIDGE_TARGET_URL` | empty | Ingest URL. Empty: `http(s)://eventhorizon:<WELC_PORT>/api/v1/events/ingest`, `https` when `WELC_WEB_TLS` is on. |
| `BRIDGE_TLS_SERVER_NAME` | `WELC_HOSTNAME` | Over HTTPS, the name the collector's certificate must carry (always one of its names). The certificate must also chain to the collector CA, which the collector copies to `<cert dir>/bridge/`; a failed verification is a configuration error. |
| `BRIDGE_BATCH_SIZE` | `50` | Events per request. |
| `BRIDGE_BATCH_INTERVAL` | `2.0` | Seconds from the first event of a batch until it is sent. |
| `BRIDGE_MAX_QUEUE` | 2 x batch size | Lines held between reading and sending. Everything here is already acknowledged to the clients, so a larger queue only widens the volatile window. |
| `BRIDGE_MAX_LINE_BYTES` | `1048576` | Longest line accepted; longer lines are dropped with their size logged. |
| `BRIDGE_REQUEST_TIMEOUT` | `60` | Seconds to wait for the collector's answer. |
| `BRIDGE_DRAIN_SECONDS` | `20` | Delivery deadline on shutdown. Keep it below the service's `stop_grace_period` (30 s). |
| `BRIDGE_QUARANTINE_MAX_BYTES` | `67108864` | Size cap of the quarantine file. |

`BRIDGE_AUTH_TOKEN` is always `WELC_INGEST_TOKEN`. The listen address
(`0.0.0.0:9000`, which the subscription's output names), the CA path and the
quarantine path are fixed.

The bridge accepts connections from anything on the `wef` network, which
compose shares with OpenWEC only. OpenWEC has no route to the collector's
container, but like any host on the LAN it can reach the published port 8000;
with ingest open, it could post events there directly.

---

## Upgrading and rolling back

State lives in three named volumes and the certificate directory:

| Where | What |
| --- | --- |
| `eventhorizon_data` | Events, findings, IOCs, benign rules, GUI settings, the generated admin token. |
| `openwec_db` | OpenWEC's bookmarks and heartbeats. Lost bookmarks with `read_existing_events = false` mean clients start at their next event: a gap. |
| `bridge_quarantine` | The bridge's quarantine file. |
| `WELC_CERT_DIR_HOST` | CA, server key and certificate (bind mount, outside compose's volumes). |

`docker compose -f docker-compose.release.yml down` keeps all of them.
`docker compose -f docker-compose.release.yml down -v` deletes the
three volumes and is never part of an upgrade.

Back them up before an upgrade, with the stack stopped. The commands use the
collector image compose built (`<project>-eventhorizon`), which has `tar`:

```bash
P=eventhorizon
docker compose -f docker-compose.release.yml -p "$P" down
for v in eventhorizon_data openwec_db bridge_quarantine; do
  docker run --rm -v "${P}_${v}:/v:ro" -v "$PWD:/backup" \
    --entrypoint tar "${P}-eventhorizon" czf "/backup/${v}.tgz" -C /v .
done
tar czf certs.tgz -C /absolute/path/to/certs .
```

Restore a volume by extracting its archive into it the same way
(`tar xzf /backup/<name>.tgz -C /v`, with the volume mounted read-write).

Upgrade, and roll back, with `down` followed by `up`, always naming the project
and the certificate directory explicitly:

```bash
cd /path/to/checkout
git pull                                    # or check out the release to roll back to
export WELC_CERT_DIR_HOST=/absolute/path/to/certs    # or set it in .env
docker compose -f docker-compose.yml -p eventhorizon down
docker compose -f docker-compose.yml -p eventhorizon up -d --build
```

* `down` first: compose stops OpenWEC before the bridge, so OpenWEC closes its
  connection and the bridge delivers everything it has read. An in-place
  `up -d --build` can recreate the bridge while OpenWEC is still writing to it.
* `-p` makes both commands address the same project whichever directory you
  run them from. Without it, a second checkout addresses the same project
  anyway, because the compose file names it.
* An absolute `WELC_CERT_DIR_HOST`: a relative `./certs` resolved from another
  checkout is a different, empty directory, and in `auto` mode the collector
  would create a new CA that no enrolled Windows client trusts.
* A deployment an earlier release started from a directory with another name
  keeps its volumes under that name: pass that name as `-p` (and as `P` in the
  backup commands) instead of `eventhorizon`. Setting
  `COMPOSE_PROJECT_NAME=<that name>` in `.env` covers commands without `-p`;
  an explicit `-p` overrides it.

The first start on schema 3 copies the database to `events.db.pre-3` before
migrating (see "Database migrations and backups": it needs free space about
equal to the database's size), adds the grouping column and its index, and
creates the search index. The copy and the new index read every stored event
before the collector accepts events, so this start takes longer than usual
(minutes for a database of several GiB); forwarders retry meanwhile. Then, in the background and in short chunks while
ingest goes on, it works out the grouping of every stored event, which
rewrites each event once (roughly 8 KiB of write-ahead log per event, 3.4 GiB
for 420,000 events, written once; a few minutes per million events), and
indexes the stored events.

This release leaves the top-level files of the certificate directory and their
modes as they were, so an older build runs on the same directory; it ignores
the new `openwec/` and `bridge/` subdirectories, which can stay. It also leaves
the `bridge_quarantine` volume and the `wef` and `backend` networks unused.
OpenWEC is pinned to v0.3.0, the release the earlier compose file's `latest`
tag resolved to, so this upgrade does not migrate `openwec_db`; back it up
anyway before changing OpenWEC's version.

---

## Behind a reverse proxy

Terminate TLS at the proxy and forward to the collector over loopback:

```nginx
server {
    listen 443 ssl;
    server_name events.example.com;
    ssl_certificate     /etc/nginx/tls/events.example.com.pem;
    ssl_certificate_key /etc/nginx/tls/events.example.com.key;

    # The collector authenticates admin requests itself; the proxy only
    # terminates TLS.  Never inject the admin token here: every visitor
    # would become an admin.
    location / {
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_buffering off;  # keeps the live event feed streaming
        proxy_pass http://127.0.0.1:8000;
    }
}
```

Set:

```dotenv
WELC_PUBLIC_URL=https://events.example.com
```

Notes:

* Sign in with the admin token as usual. Ingest keeps its own rule:
  `WELC_INGEST_TOKEN` when set, otherwise unauthenticated.
* Publish port 8000 on loopback only (`WELC_BIND_ADDRESS=127.0.0.1` in `.env`)
  so clients cannot bypass the proxy. Port 5986 for native WEF stays on every
  interface unless you also set `WELC_WEF_BIND_ADDRESS`.
* The collector trusts `X-Forwarded-*` only from `WELC_FORWARDED_ALLOW_IPS`
  (default `127.0.0.1`), so no other client can choose the address that lands
  in its access log. A proxy that reaches the published port from the host
  arrives from the Docker network's gateway, not from 127.0.0.1: set the
  variable to that address, or to the Docker range (for example
  `WELC_FORWARDED_ALLOW_IPS=172.16.0.0/12`). Without it the collector still
  works; its log just shows the proxy's address.
* The live event feed (`/api/v1/events/stream`) carries its credential in the
  query string because browsers cannot attach headers to `EventSource`. Keep
  query strings for that path out of proxy access logs.

---

## LLM precedence and GUI overrides

Effective configuration is resolved in this order:

1. **Database override** (`llm_config` row id 1) — written by the GUI /
   `PUT /api/v1/config`.
2. **Environment default** — `WELC_LLM_*`, captured immutably at import time.
3. **Unset** — no endpoint anywhere; analysis returns
   `400 {"code": "llm_not_configured"}`.

`GET /api/v1/config` reports the effective values and a per-block
`llm.source`:

| `llm.source` | Meaning |
| --- | --- |
| `gui` | At least one LLM value is supplied by a database override. |
| `env` | No override; the effective value comes from `WELC_LLM_*`. |
| `unset` | No override, and no environment endpoint, model or `WELC_LLM_ENABLED=true`. |

### `PUT /api/v1/config` semantics

Accepts both shapes:

```json
{"llm_endpoint": "http://host:8080/v1", "llm_model": "model", "llm_enabled": true}
```

```json
{"llm": {"endpoint": "http://host:8080/v1", "model": "model", "api_key": "...", "enabled": true}}
```

For `llm_endpoint`/`llm.endpoint`, `llm_model`/`llm.model`,
`llm_api_key`/`llm.api_key` and `llm_enabled`/`llm.enabled`:

| Value sent | Result |
| --- | --- |
| key missing | unchanged |
| `null` | unchanged |
| `""` (empty string) | **deletes the DB override**; the effective value reverts to the `.env` default |
| any other value | stored as a DB override |

`llm.enabled` accepts `true` / `false` to store a boolean override and `""` to
clear it, falling back to the `WELC_LLM_ENABLED` environment default.  `null`
or an omitted key leaves the override unchanged.  `GET /api/v1/config` reports
the environment default as `llm.defaults.enabled` and the effective value as
`llm.enabled`.

`retention.raw_days` / `retention.important_days` (and the legacy flat
`event_retention_days` for `raw_days`) follow the same pattern: a number from
1 to 36500 stores a GUI override in `app_settings`, `""` deletes it so the
environment default applies again, and a missing key or `null` leaves it
unchanged; other values are ignored. `timezone` is persisted in
`app_settings`.

### Testing the LLM

```bash
curl -s -X POST -H "Authorization: Bearer $WELC_ADMIN_TOKEN" \
     -H 'Content-Type: application/json' -d '{}' \
     http://<collector>:8000/api/v1/llm/test | jq
```

Always HTTP 200.  `ok: true` includes `latency_ms`, the effective `endpoint`
and `model`, and a `models` array from `GET {endpoint}/models`
(`model_list_available` reports whether that endpoint answered).  Failures
carry a `code` (`llm_unreachable`, `llm_timeout`, `llm_http_error`,
`llm_bad_response`, `llm_not_configured`) and `upstream_status` when the
endpoint answered.  If the chat probe fails but `/models` succeeds, the model
list is still returned with `ok: false`.

The body is optional and accepts unsaved values so the Configuration page can
test what is currently in the form without persisting it:

```json
{"endpoint": "http://host:8080/v1", "model": "model-id", "api_key": "...", "enabled": true}
```

Non-empty values override the saved configuration for that probe only; an
empty or omitted field falls back to the saved/GUI value, then the `.env`
default. The exception is `api_key`: a supplied empty string probes without
a key.  `endpoint_url`, `model_name` and the `llm.*` nested shape are also
accepted for compatibility with older UI builds.  The API key is never returned
in the response.

Analysis failures use the same codes with HTTP 502 (`llm_unreachable`,
`llm_http_error`, `llm_bad_response`, `llm_empty_response`,
`llm_truncated_response`), 504 (`llm_timeout`), 413
(`llm_prompt_too_large`), or the existing 400 (`llm_not_configured`).
`llm_empty_response` means the model spent the entire `max_tokens` budget on
reasoning and produced no content; `llm_truncated_response` means it produced
content but ran out of tokens mid-JSON.  Both point at
`WELC_LLM_MAX_TOKENS` (or disabling thinking on the model server).
`llm_prompt_too_large` means the assembled evidence exceeded the collector's
safety limit or the model's context window; reduce the event count/message
length.

The `/analyze` response is synchronous and includes the parsed analysis
inline:

```json
{
  "status": "ok",
  "job_id": "job_1796879679768",
  "mode": "explain",
  "analysis": {"findings": [], "patterns": [], "overall_assessment": "..."},
  "findings_created": [14],
  "skipped_duplicates": 0,
  "updated_finding_id": null,
  "context": {"events_total": 1, "events_included": 1,
              "messages_truncated": 0, "prompt_chars": 1891,
              "prompt_tokens": 630, "completion_tokens": 3447,
              "reasoning_tokens": 2810, "finish_reason": "stop"}
}
```

### Investigate handoff and result navigation

The request may name one event (`event_id`) or an explicit set
(`event_ids`, an array).  **LLM Analyze** on an event explains that one event
(`explain`); **Pull on this thread (LLM)** on the Investigate tab uses the
same handoff modal and `/analyze` endpoint, but fixes the scope:

- If the event is already referenced by a finding (its anchor event, or an
  entry in the finding's evidence chain — see `GET /findings?event_id=<id>`),
  the request is `thread_summary` with that `finding_id`, so the result is
  written back to the finding.
- Otherwise it sends `pattern` with `event_ids`: the event plus up to 19
  same-host related events from the Investigate timeline.  The handoff preview
  lists every event id that will be sent.

When the response creates a finding, or a `thread_summary` updates its parent
(`updated_finding_id`), the UI navigates straight to `/findings/<id>` with no
redirect timer.  When every model finding was a duplicate and nothing was
created or updated, the modal stays open, shows the result inline, and offers
Close (plus **Open finding** when a target finding exists).

---

## Health and statistics

`GET /api/v1/health` reads the database once, with its own 2-second limit:

| Answer | Meaning |
| --- | --- |
| `200 {"status": "ok"}` | The API can serve requests. |
| `200 {"status": "busy"}` | The database stayed locked for about 2 s (for example during maintenance); requests are slow but served. |
| `503 {"status": "error"}` | Any other database failure. The container healthcheck fails on it. |

Anonymous callers, including the container healthcheck, get only that.
Authenticated callers also get uptime, the database size, `tls` with
`server_days_left` and `ca_days_left` (the server figure is the earlier of the
certificate on disk and the one the HTTPS listener serves), `ingest_auth` with
the number of rejected ingest tokens since start and the time of the last one,
and LLM reachability, probed at most once a minute. `search` reports the event
search: `mode` (`index`, or `substring` when this SQLite cannot build the
index), `sqlite_version`, `indexed_pct`, and `indexer_error` with
`indexer_error_at` when the background indexer failed (it retries every
minute; new events are not searchable meanwhile, and ingest and purge are not
affected). `history` reports the chain id and each history table's head, read
from the database on every request (`null` when it cannot be read in time;
see "The history hash chain"). The `checks` list mirrors these for the
Configuration page: the `search_index` check warns when search falls back to
substrings or the indexer failed, and the `history` check reports the daily
verify and failed history writes. Free disk space is not part of health.

`GET /api/v1/stats` is computed at most every 30 seconds; `storage_bytes` is the
size of the database files on disk. `GET /api/v1/config` reports
`api_docs_enabled` (`WELC_API_DOCS`), so the UI links to `/docs` only when it
is served.

## Configuration API quick reference

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/config` | admin | Effective config, defaults, TLS summary. |
| `PUT` | `/api/v1/config` | admin | Update overrides (see semantics above). |
| `GET` | `/api/v1/config/tls` | public | TLS mode, server certificate (`constrained`), server CA fingerprint with `constraints`/`split`, and client CA fingerprints. |
| `GET` | `/api/v1/config/ca-cert` | public | Download the server CA PEM. |
| `GET` | `/api/v1/config/ca-info` | public | Server CA SHA-1/SHA-256 and client CA SHA-1/SHA-256 fingerprints, plus the server CA PEM URL. |
| `POST` | `/api/v1/config/tls/ca-scope` | admin | Reissue the auto-mode server/client CAs and server certificate with DNS name constraints (`domains`, `confirm: true`); 409 unless auto mode, confirmed and no computers enrolled. |
| `POST` | `/api/v1/config/wef-client-cert` | admin | Issue a per-machine WEF client certificate as a password-protected PFX. |
| `GET` | `/api/v1/config/ingest-keys` | admin | List per-machine ingest keys with the machine that first used each key, timestamps and `env_token_set`. |
| `POST` | `/api/v1/config/ingest-keys` | admin | Mint a new per-machine ingest key (`ehk_...`) and add it to the accept list. |
| `DELETE` | `/api/v1/config/ingest-keys/{key_id}` | admin | Revoke a per-machine ingest key immediately (404 if missing). |
| `POST` | `/api/v1/llm/test` | admin | Probe the configured endpoint. |
| `GET` | `/api/v1/health` | public | `ok` / `busy` (200) or `error` (503); authenticated callers also get TLS days left, rejected ingest tokens, LLM reachability and the history heads. |
| `GET` | `/api/v1/config/windows-helper` | public | Onboarding script. It never contains the ingest token; authenticated (or open-mode) callers get the token in the response, to save as `ingest.token` next to the script (`token_delivery: file`). `token_required` is reported to everyone. |
| `GET` | `/api/v1/config/linux-helper` | public | Onboarding script for Linux. The ingest token is embedded only for authenticated (or open-mode) callers (`token_delivery: embedded`); `token_required` is reported to everyone. With `?key_id=<id>` (authenticated only) that per-machine key is embedded instead and `key_id` is echoed in the response. |
| `GET` | `/api/v1/config/laptop-script` | admin | On-demand PowerShell forwarder for laptops. Admin-only because the response includes the ingest token; the script itself never embeds it (`token_delivery: file`). |


## Laptop / portable helper scripts

`GET /api/v1/config/laptop-script?profile=<standard|hardened>` returns the
on-demand forwarder for machines that are not always connected. Unlike the
Windows/Linux helper endpoints it is **admin-only**: the response carries the
ingest token when one is configured, and the caller is already authenticated.

The generated script installs no service, scheduled task or startup entry. It
keeps a per-channel record-id cursor
in `laptop-state.json` (in `%ProgramFiles%\EventHorizon`, SYSTEM and
Administrators only, when elevated; in `%LOCALAPPDATA%\EventHorizon`
otherwise), forwards to
`/api/v1/events/ingest` in batches of 100, and exits **2** without touching the
cursor when `GET /api/v1/health` is unreachable. `-Configure`, which needs an
elevated prompt, installs or updates Sysmon and performs the same
audit-policy, PowerShell-logging, command-line-auditing, log-sizing and
Sysmon-ACL steps as the always-connected helper, removes what earlier versions
left in `%ProgramData%\EventHorizon`, and on an https URL trusts the collector
CA whose fingerprints the script carries; every later run only reads and
forwards. `-WhatIf` previews without sending, and `-ResetCursor`
moves the cursor file aside and restarts from the lookback window.

The ingest token is never embedded in the script. A token file given with
`-IngestTokenFile <path>`, or saved as `ingest.token` next to the script, is
checked, moved into the state folder and deleted by the run that finds it. At
run time the token is read
from `ingest.token` in the state folder, a DPAPI-protected
`%LOCALAPPDATA%\EventHorizon\ingest.token.dpapi` file for the current user,
or an interactive `Read-Host -AsSecureString` prompt that offers to save the
DPAPI copy. If the collector requires a token and none is available, the script
exits **3** before forwarding.

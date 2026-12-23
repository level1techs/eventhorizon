# New host deployment checklist

This is the short path from a bare Linux host to a collector that accepts
Windows Event Forwarding and can run an optional local model. It assumes the
published images; a source checkout is not needed.

For the release record and digest table see `docs/VERSIONS.md`. For every
setting see `docs/CONFIGURATION.md`. For upgrades and volume-level backup
detail see `docs/DISTRIBUTION.md`.

## 1. Host requirements

| Item | Requirement |
| --- | --- |
| CPU architecture | x86_64. All three images are linux/amd64, and the pinned upstream OpenWEC image is amd64-only. arm64 works only under emulation and is not recommended for production collection. |
| Docker Engine | 25 or later. The collector image healthcheck uses `--start-interval`. |
| Docker Compose | 2.26 or later. `eventhorizon_certs` is mounted by subpath so OpenWEC and the bridge see only their published directories. On older Compose use `docker-compose.release.nosubpath.yml`; see `docs/DISTRIBUTION.md`, "Certificate volume fallback". |
| Ports | 8000/tcp for the web UI, API and HTTP ingest; 5986/tcp for WEF over mutual TLS. The bridge's 9000/tcp stays inside the compose network. |
| Disk | Plan for the event database and its full-text index, not just the raw messages. See the sizing note below. |
| RAM | 2 GB for the stack is a workable floor; 4 GB leaves room for bursts. Compose caps OpenWEC at 1 GB and the bridge at 512 MB. The collector itself is small, but SQLite page cache and concurrent analysis requests use memory. A local model needs its own RAM or VRAM. |
| Time | Keep the host clock synchronized. Event times are stored as received and displayed in `WELC_TIMEZONE`; a drifting clock makes correlation unreliable. |

### Disk sizing

The database stores event rows plus a full-text index. The index is sized by
message text, so the database is larger than a raw export of the same events.
Retention decides the steady state:

- `WELC_INFO_RETENTION_DAYS` defaults to 14 days for routine informational
  events.
- `WELC_IMPORTANT_RETENTION_DAYS` defaults to 90 days for everything else,
  including the security record.
- Events behind open or acknowledged findings are held past retention.

A rough starting point, with average messages near 1.5 KB:

| Events/day | Raw text/day | 90-day retention, before index overhead |
| --- | --- | --- |
| 10,000 | ~15 MB | ~1.4 GB |
| 100,000 | ~150 MB | ~14 GB |
| 1,000,000 | ~1.5 GB | ~135 GB |

Treat those as planning numbers, not measurements. Browse `GET /api/v1/stats`
or the dashboard for `db_size_bytes` and watch the trend for a week before
committing disk. Reserve at least 30 percent free space so SQLite can vacuum
and the WAL can grow. If the trend is unacceptable, lower retention or use the
purge endpoint (section 8) before adding disk.

## 2. First run

On the new host, create a deployment directory and fetch the release compose
file. The pinned file is the reproducible choice; the tag-based file follows
`EVENTHORIZON_VERSION`.

```bash
sudo mkdir -p /srv/eventhorizon
cd /srv/eventhorizon
sudo curl -fsSLO \
  https://raw.githubusercontent.com/level1techs/eventhorizon/main/docker-compose.release.pinned.yml
# or, to follow a release tag:
# sudo curl -fsSLO \
#   https://raw.githubusercontent.com/level1techs/eventhorizon/main/docker-compose.release.yml
```

Create a minimal `.env`. `WELC_PUBLIC_URL` is required: helper scripts embed it
and the `openwec` container refuses to start without it.

```bash
sudo tee .env >/dev/null <<'EOF'
WELC_PUBLIC_URL=http://192.0.2.10:8000
# Use the address Windows clients can resolve for native WEF. When it differs
# from the host above, set it; it must also be in the server certificate SAN.
# WELC_WEF_HOSTNAME=events.example.com
# Strongly recommended outside an isolated lab:
# WELC_INGEST_TOKEN=replace-with-a-long-random-token
EOF
```

Start the stack and wait for health:

```bash
sudo docker compose -f docker-compose.release.pinned.yml up -d --wait --wait-timeout 300
sudo docker compose -f docker-compose.release.pinned.yml ps
```

All three services should be running, and the collector and bridge should
report healthy. If `openwec` exits immediately, read its log; the usual cause
is an unset or invalid `WELC_PUBLIC_URL`.

Open `http://<host>:8000`. Admin authentication is on by default. With no
`WELC_ADMIN_TOKEN`, `WELC_ADMIN_USER`/`WELC_ADMIN_PASSWORD` in `.env`, the
collector generated a token on first start:

```bash
sudo docker compose -f docker-compose.release.pinned.yml exec eventhorizon \
  cat /data/admin_token
```

Paste that token into the sign-in box. To choose your own credential, set
`WELC_ADMIN_TOKEN`, or `WELC_ADMIN_USER` plus `WELC_ADMIN_PASSWORD`, in `.env`
and run `up -d` again. `WELC_AUTH_MODE=none` disables admin authentication and
belongs only on an isolated, trusted network.

Verify the basics:

```bash
curl -s http://127.0.0.1:8000/api/v1/health
# {"status":"ok", ...}

curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/api/v1/config
# 401 without credentials
```

## 3. Network and certificates

The collector generates a CA and a server certificate on first start
(`WELC_TLS_MODE=auto`) and keeps them in the `eventhorizon_certs` volume. The
CA private key never leaves the collector container.

`WELC_WEF_HOSTNAME` is the address Windows clients use for native WEF on port
5986. It must meet both of these conditions:

1. Windows clients can resolve it (DNS, or a literal IP).
2. It is present in the server certificate SAN. Auto-generated certificates add
   `WELC_WEF_HOSTNAME`, the host of `WELC_PUBLIC_URL`, `WELC_HOSTNAME` and any
   `WELC_TLS_EXTRA_SANS` values.

A name that clients cannot resolve produces a healthy-looking subscription but
fails delivery with WEF error 995. See section 8.

`WELC_PUBLIC_URL` is the address agents use to reach the collector. It is
embedded in generated helper scripts, so use the address you want written into
those scripts, not the address you happen to browse from. Its host is also
added to the certificate SAN.

Firewall openings:

| Direction | Port | Purpose |
| --- | --- | --- |
| Inbound | 8000/tcp | Web UI, API, HTTP ingest from forwarders |
| Inbound | 5986/tcp | WEF mutual TLS (OpenWEC) |
| Outbound | model endpoint | Only if `WELC_LLM_ENDPOINT` points at another host |
| Outbound | 443/tcp | Pulling images from GHCR, if the host does not use a mirror |

Restrict 8000/tcp to management networks where possible. Set
`WELC_BIND_ADDRESS=127.0.0.1` when a reverse proxy on the same host fronts the
UI. Keep 5986/tcp reachable from the Windows endpoints that forward events.

### Firewall

Docker-published ports bypass ufw's INPUT chain: the rules land in Docker's
own `DOCKER`/`DOCKER-USER` chains and NAT, so `ufw deny 8000` does not block
`-p 8000:8000`. Either bind published ports to the LAN address
(`WELC_BIND_ADDRESS`, or an explicit `host:container` mapping), or add
`DOCKER-USER` rules for the ports that must stay closed, or use a host firewall
that understands Docker. Plain ufw alone is not that firewall.

Trust the CA on Windows before relying on WEF or HTTPS:

```bash
curl -fsS http://<host>:8000/api/v1/config/ca-cert -o eventhorizon-ca.pem
```

Import `eventhorizon-ca.pem` into `Cert:\LocalMachine\Root` on each endpoint,
or let the generated WEF setup script do it. Verify the listener from a client:

```bash
openssl s_client -connect <host>:5986 -servername <WELC_WEF_HOSTNAME> \
  -CAfile eventhorizon-ca.pem </dev/null
# Verify return code: 0 (ok)
```

A bare `openssl s_client` or `curl` probe against `:5986` presents no client
certificate, so OpenWEC logs warnings such as `NoCertificatesPresented` and
drops the connection. That is expected mutual-TLS behaviour, not a fault: the
probe proves the server certificate and CA chain only. To verify the WEF path
end to end, present a client certificate issued by the collector client CA (Windows
Helper → Native WEF).

## 4. Ingest authentication

Ingest is unauthenticated by default. That is convenient for an isolated lab
and a poor default for anything reachable from a user network. Set
`WELC_INGEST_TOKEN` to a long random value before onboarding clients:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Put the value in `.env`, then recreate the services:

```bash
sudo docker compose -f docker-compose.release.pinned.yml up -d
```

Both the collector and the bridge receive the same interpolation
(`WELC_INGEST_TOKEN` becomes `BRIDGE_AUTH_TOKEN` in the bridge), so they cannot
disagree. OpenWEC does not use the token itself: it delivers to the bridge on
the internal `wef` network, and the bridge authenticates to the collector.

Forwarders must then send `Authorization: Bearer <token>`:

- Native WEF does not use the ingest token. It authenticates with the client
  certificate issued during WEF enrollment.
- The Windows and laptop helper scripts read the token from `ingest.token` next
  to the script (offered by the UI to signed-in users) or from
  `-IngestTokenFile`. They never embed it in the script text.
- The Linux helper embeds the token only when the script was downloaded while
  signed in.

Allowed token characters are letters, digits and `. _ ~ + / = -`. Other
characters make the helper endpoints answer 409 with the reason. Rotate the
token by changing `.env`, running `up -d`, and re-running the helper scripts on
each host.

## 5. Upgrades

A digest-pinned deployment upgrades by editing the three digest references
(copy the next `docker-compose.release.pinned.yml`) or by moving
`EVENTHORIZON_VERSION` in a tag-based deployment. Pull first, then recreate:

```bash
cd /srv/eventhorizon
sudo docker compose -f docker-compose.release.pinned.yml pull

# Preferred: stop before starting. OpenWEC learns its peer is gone only when a
# write fails, so an in-place recreate can lose one acknowledged WEF batch.
sudo docker compose -f docker-compose.release.pinned.yml down
sudo docker compose -f docker-compose.release.pinned.yml up -d --wait
```

`down` keeps the named volumes. `down -v` deletes them and is never part of an
upgrade. Back up `eventhorizon_data` and `eventhorizon_certs` before every
version change.

The certificate volume carries the CA forward, so enrolled clients keep
trusting the collector. The data volume carries events, findings, settings and
the generated admin token. Database migrations are one-way: if a newer release
migrated the schema, rolling back means restoring the pre-upgrade data backup.

### The 0.1.14 project-name change

The compose project is `eventhorizon` from 0.1.14; earlier releases used a
different name. A deployment created by an earlier release keeps its volumes
under that old project prefix, and a new project name starts empty volumes: the
collector would come up with a new database and a new CA. Keep addressing the
old project (`-p`, or `COMPOSE_PROJECT_NAME` in `.env`) or copy the data first.
`docs/DISTRIBUTION.md`, "Migrating a legacy deployment", has the commands.

### The legacy `/data/ingest_token` breaking change

Earlier releases read an ingest token from `/data/ingest_token`. Current
releases read only `WELC_INGEST_TOKEN`. If a reused or restored data volume
still contains that file and the variable is unset, the collector refuses to
start with an error naming the file. This is deliberate: silently ignoring the
file would reject every event the bridge sends.

Read the old token and either put it in `.env` or remove the file:

```bash
sudo docker run --rm --entrypoint cat -v eventhorizon_data:/data \
  ghcr.io/level1techs/eventhorizon@sha256:3458230350338d84140b6ef418f750a265fcac5b0b2f89a156eb58ff2a805e69 \
  /data/ingest_token

# After deciding, remove it:
sudo docker run --rm --entrypoint rm -v eventhorizon_data:/data \
  ghcr.io/level1techs/eventhorizon@sha256:3458230350338d84140b6ef418f750a265fcac5b0b2f89a156eb58ff2a805e69 \
  /data/ingest_token
```

Setting `WELC_INGEST_TOKEN` to an empty value does not suppress the check. Set
a real token or remove the file.

## 6. Backup and restore

State lives in four named volumes:

| Volume | Contents | Priority |
| --- | --- | --- |
| `eventhorizon_data` | Events, findings, IOCs, benign rules, GUI settings, generated admin token | Required |
| `eventhorizon_certs` | CA certificate and private key, server certificate and key, published OpenWEC/bridge copies | Required to keep clients enrolled |
| `eventhorizon_openwec_db` | OpenWEC bookmarks and heartbeats | Important: losing it can leave a delivery gap |
| `eventhorizon_bridge_quarantine` | Events the bridge could not deliver | Useful for diagnosis |

Stop the stack first. The collector image contains `tar`, so no host package is
needed. With a tag-based deployment, set `image` to the same reference used by
the stack.

```bash
cd /srv/eventhorizon
image=ghcr.io/level1techs/eventhorizon@sha256:3458230350338d84140b6ef418f750a265fcac5b0b2f89a156eb58ff2a805e69
sudo docker compose -f docker-compose.release.pinned.yml down

for volume in eventhorizon_data eventhorizon_certs \
              eventhorizon_openwec_db eventhorizon_bridge_quarantine; do
  sudo docker run --rm --entrypoint tar \
    -v "${volume}:/v:ro" -v "$PWD:/backup" "$image" \
    czf "/backup/${volume}.tgz" -C /v .
done
```

The certificate archive contains the CA private key. Treat it as a secret: it
lets anyone issue client certificates the collector trusts.

Restore into fresh volumes while the stack is stopped:

```bash
sudo docker volume create eventhorizon_data
sudo docker run --rm --entrypoint tar \
  -v eventhorizon_data:/v -v "$PWD:/backup:ro" \
  ghcr.io/level1techs/eventhorizon@sha256:3458230350338d84140b6ef418f750a265fcac5b0b2f89a156eb58ff2a805e69 \
  xzf /backup/eventhorizon_data.tgz -C /v
```

Repeat for each volume. Restore `eventhorizon_certs` before the first start if
existing Windows clients must keep trusting the same CA; otherwise the
collector generates a new CA and every endpoint has to re-enroll.

## 7. Local model (optional)

Event Horizon does not need GPU access. It calls an OpenAI-compatible endpoint
over HTTP, so the model can run on the same host or on another machine. See
`docs/LOCAL-LLM.md` for llama.cpp, vLLM and Ollama examples, the exact
`WELC_LLM_ENDPOINT` value for each network arrangement, and the prompt caps to
lower on a small-context GPU.

The short version: set `WELC_LLM_ENDPOINT`, `WELC_LLM_MODEL`,
`WELC_LLM_ENABLED=true`, and `WELC_LLM_API_KEY` if the server requires one,
then recreate the collector. Test it:

```bash
curl -s -X POST -H "Authorization: Bearer <admin-token>" \
  -H 'Content-Type: application/json' -d '{}' \
  http://127.0.0.1:8000/api/v1/llm/test
```

## 8. Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| `openwec` restarts or exits; log says it has no WEF host | `WELC_PUBLIC_URL` is unset or invalid. Set it and run `up -d`. |
| WEF subscription enumerates but no events arrive; Windows event 995 (`EventDelivery failed`) | `WELC_WEF_HOSTNAME` is not resolvable from the clients, or is missing from the server certificate SAN. Use a client-reachable IP or FQDN, add it to `WELC_TLS_EXTRA_SANS` if it must stay out of `WELC_PUBLIC_URL`, and recreate the stack. Re-check with `openssl s_client`. |
| System and Application events arrive but Security is empty | WEF reads the Security log as `NETWORK SERVICE`; it must be in `Event Log Readers`. Re-run the generated WEF setup script, which adds it and reads the group back. Confirm with `net localgroup "Event Log Readers"`. |
| The UI returns 401 and no credential is known | Read the generated token: `docker compose -f docker-compose.release.yml exec -T eventhorizon cat /data/admin_token` (mode 0600 in the `eventhorizon_data` volume). If `WELC_ADMIN_TOKEN` is set in `.env`, use that instead. |
| No LLM analysis; `llm_not_configured` | `WELC_LLM_ENABLED` is false or `WELC_LLM_ENDPOINT` is empty. `/api/v1/llm/test` works even when analysis is disabled. |
| LLM test returns 401 or 403 | The model server requires an API key, or `WELC_LLM_API_KEY` is wrong. A key is sent as `Authorization: Bearer <key>`. |
| LLM test returns 404 or `llm_bad_response` | Check the base URL includes `/v1`, the model id is what the server serves, and the server speaks the OpenAI chat-completions shape. |
| Analysis fails with `llm_prompt_too_large` | The prompt exceeded `WELC_LLM_MAX_PROMPT_CHARS` or the model's context. Lower `WELC_LLM_MAX_EVENTS` and `WELC_LLM_MAX_MESSAGE_CHARS`, raise the model's context, or raise `WELC_LLM_MAX_PROMPT_CHARS` only if the model can accept it. |
| Analysis fails with `llm_empty_response` or `llm_truncated_response` | The output budget ran out, usually on reasoning tokens. Raise `WELC_LLM_MAX_TOKENS`, reduce the event count, or disable thinking on the model server. |
| Database grows without bound | Lower `WELC_INFO_RETENTION_DAYS` and/or `WELC_IMPORTANT_RETENTION_DAYS`; housekeeping runs hourly. For a specific noisy source, use `POST /api/v1/events/purge` (dry run by default) with `event_id`, `source_computer` or `before`. Findings' evidence is held; a resolved anchor is released to history. |
| Health answers `busy` or 503 | SQLite is waiting for a writer past `WELC_DB_BUSY_TIMEOUT`. Ingest returns 503 with `Retry-After` and forwarders retry. Check disk latency and long-running queries. |

## 9. Final checklist

- [ ] Docker Engine 25+ and Compose 2.26+ verified.
- [ ] `WELC_PUBLIC_URL` set to the client-reachable address.
- [ ] `WELC_WEF_HOSTNAME` set, resolvable, and in the certificate SAN.
- [ ] 8000/tcp and 5986/tcp reachable from the intended networks only.
- [ ] CA certificate imported on Windows endpoints.
- [ ] `WELC_INGEST_TOKEN` set outside an isolated lab.
- [ ] Admin credential recorded in the deployment's secret store.
- [ ] Backup taken of `eventhorizon_data` and `eventhorizon_certs`.
- [ ] Disk and database growth trend checked after the first week.
- [ ] Optional local model tested through `/api/v1/llm/test`.

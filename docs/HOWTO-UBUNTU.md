# Event Horizon on Ubuntu: from a vanilla install to a running collector

This is the whole path: a stock Ubuntu 24.04 machine, Docker installed from the
distribution, the published Event Horizon images, a verified collector, and a
Windows endpoint forwarding events. Every command below is copy-paste ready and
names the release compose file explicitly.

If you only want the checklist, `docs/NEW-HOST.md` is the condensed version.
This document explains the reasoning and the failure modes.

## 1. What you get

Event Horizon collects Windows event logs in one place: native Windows Event
Forwarding over mutual TLS on port 5986, HTTP/JSON ingest on port 8000, all
stored in SQLite with a Vue web UI for search, triage, findings and IOC review.
The stack is three containers: the collector with the UI, the OpenWEC WEF
listener, and a small TCP-to-HTTP bridge between them.

<!-- SCREENSHOT: Event Horizon dashboard, 1600x900, browser window only. -->
*[Screenshot placeholder: the dashboard after the first events arrive. Add it as
`docs/images/horizon-dashboard.png` and replace this line.]*

> **Status.** Event Horizon is beta and experimental. It is built for a trusted
> management network, not for exposure to the internet. Read `SECURITY.md`
> before you publish a port.

## 2. What you need

| Item | Requirement |
| --- | --- |
| OS | Ubuntu 24.04 LTS, x86_64. The images are linux/amd64 only. |
| CPU / RAM | Any x86_64 CPU. 4 GB RAM is comfortable; 2 GB is the floor for the stack alone. |
| Disk | 20 GB plus room for the event database. Sizing guidance is in `docs/NEW-HOST.md`, "Disk sizing". |
| Docker | Engine 25 or later. |
| Docker Compose | 2.26 or later. The release file mounts certificate volume subpaths. |
| Network | A stable IPv4 address or a DNS name for the collector. |
| Ports | 8000/tcp (UI, API, HTTP ingest) and 5986/tcp (WEF over mutual TLS). |
| A Windows machine | Windows 10/11 or Server, to forward events. |
| Time | A synchronized clock. Event times are stored as received. |

### Decide the address first

Before you touch the host, decide what address Windows clients will use to reach
the collector. You need it twice:

- `WELC_PUBLIC_URL`, the base URL embedded in the helper scripts.
- `WELC_WEF_HOSTNAME`, the host in the WEF subscription's `EndTo`/`NotifyTo`
  URLs.

Both can be the same literal IP. If you have DNS, an FQDN is nicer and survives
an address change. If you do not, reserve the IP in DHCP or configure it
statically: if the collector's address moves, every subscription and every
helper script points at the old one.

## 3. Prepare the host

A minimal Ubuntu 24.04 install has no Docker, no Compose and often no `curl`.
Install them from the distribution:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 curl
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

On a fresh 24.04.3 host, the install prints (trimmed):

```
Setting up docker-compose-v2 (2.40.3+ds1-0ubuntu1~24.04.1) ...
Setting up curl (8.5.0-2ubuntu10.16) ...
Setting up docker.io (29.1.3-0ubuntu3~24.04.2) ...
Created symlink /etc/systemd/system/multi-user.target.wants/docker.service -> /usr/lib/systemd/system/docker.service.
```

`apt-get update` matters. Ubuntu 24.04's base `noble` pocket carries Compose
2.24.6, which is below the 2.26 floor; the update brings 2.40.x from
`noble-updates`.

The `docker` group applies to a new login session only. **Log out and back in**,
or run `newgrp docker` in the current shell. Then verify:

```bash
docker --version
docker compose version
curl --version | head -1
```

On our test host:

```
Docker version 29.1.3, build 29.1.3-0ubuntu3~24.04.2
Docker Compose version 2.40.3+ds1-0ubuntu1~24.04.1
curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13
```

If `docker` answers "permission denied" on the socket, the group change has not
taken effect yet. Open a new SSH session.

## 4. Get Event Horizon

You need two files: `docker-compose.release.yml` and `.env.example`. You can
fetch them on their own, or take the whole repository for the documentation.

### Option A: release files only (recommended)

```bash
sudo mkdir -p /opt/eventhorizon
sudo chown "$USER:$USER" /opt/eventhorizon
cd /opt/eventhorizon
curl -fsSLO https://raw.githubusercontent.com/level1techs/eventhorizon/main/docker-compose.release.yml
curl -fsSLo .env.example https://raw.githubusercontent.com/level1techs/eventhorizon/main/.env.example
cp .env.example .env
chmod 600 .env
```

### Option B: full checkout

```bash
sudo git clone https://github.com/level1techs/eventhorizon.git /opt/eventhorizon
sudo chown -R "$USER:$USER" /opt/eventhorizon
cd /opt/eventhorizon
cp .env.example .env
chmod 600 .env
```

The checkout also contains `docker-compose.yml`, the build-from-source stack.
Always name the release file with `-f docker-compose.release.yml`; an unqualified
`docker compose` command in that directory targets the source-build project
instead.

### Tag-based or digest-pinned

The normal path uses `EVENTHORIZON_VERSION` to select a release tag on all three
images. That is what this guide does.

If you want immutable references, use `docker-compose.release.pinned.yml`
instead: it names each image by digest and needs no version variable. Use it in
place of `docker-compose.release.yml` in every command below. The digests for the
current release are recorded in `docs/VERSIONS.md`.

## 5. Configure `.env`

`.env` is the only configuration input. Open it and set these values:

| Variable | Recommended value | Why |
| --- | --- | --- |
| `EVENTHORIZON_VERSION` | `0.1.15` | Pins the image tag for all three containers. The default, `latest`, moves with every release, so a later pull can change the software you are running. |
| `WELC_PUBLIC_URL` | `http://<collector-ip>:8000` | The address agents use. It is embedded in every generated helper script, and the `openwec` container refuses to start until it is set. The address you browse from is irrelevant. |
| `WELC_WEF_HOSTNAME` | `<collector-ip>` | The host Windows puts in the WEF subscription. OpenWEC copies it verbatim into `EndTo`/`NotifyTo`, so it must resolve from the Windows clients and be present in the server certificate. An IP is fine. |
| `WELC_TLS_EXTRA_SANS` | `<collector-ip>` | Extra names for the auto-generated certificate. Optional when the two values above already carry your address; add any other IP or DNS name clients might use. |
| `WELC_ADMIN_TOKEN` | a generated token, or blank | Your sign-in credential. Leave it blank and the collector generates one at first start, stored at `/data/admin_token` in the data volume (mode 0600). |
| `WELC_INGEST_TOKEN` | a generated token | Turns on authentication for HTTP ingest. Compose gives the same value to the bridge, so the two cannot disagree. Without it, anyone who can reach port 8000 can inject events. |

Generate the tokens with:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Run it twice if you are setting both. A minimal `.env` looks like this:

```dotenv
EVENTHORIZON_VERSION=0.1.15
WELC_PUBLIC_URL=http://192.0.2.10:8000
WELC_WEF_HOSTNAME=192.0.2.10
WELC_TLS_EXTRA_SANS=192.0.2.10
# WELC_ADMIN_TOKEN=leave this commented out to auto-generate one
WELC_INGEST_TOKEN=replace-with-a-generated-token
```

`chmod 600 .env` is not cosmetic: the file holds the ingest token, and a plain
`cp` creates it world-readable.

### The IP-literal case, and the WEF error it prevents

A homelab host often has no FQDN. That is fine: put the literal IP in both
`WELC_PUBLIC_URL` and `WELC_WEF_HOSTNAME`. With `WELC_TLS_MODE=auto`, the
collector adds that address to the server certificate as an IP SAN, and Windows
accepts an IP literal in the subscription URL.

What does not work is a name that nothing resolves. A subscription that points
at, say, `eventhorizon.local` with no DNS or mDNS record enumerates successfully
and then delivers nothing; the Windows event log fills with event 995
(`EventDelivery failed`). This is the single most common way to get a
healthy-looking collector that never receives an event. `WELC_WEF_HOSTNAME` must
resolve **from the Windows client**, not from the collector.

## 6. Start it

Validate, pull, and start. `--wait` blocks until the health checks pass:

```bash
cd /opt/eventhorizon
docker compose -f docker-compose.release.yml config --quiet
docker compose -f docker-compose.release.yml pull
docker compose -f docker-compose.release.yml up -d --wait --wait-timeout 300
```

Healthy output looks like this (trimmed):

```
Container eventhorizon-eventhorizon-1  Started
Container eventhorizon-eventhorizon-1  Healthy
Container eventhorizon-tcp-bridge-1    Started
Container eventhorizon-tcp-bridge-1    Healthy
Container eventhorizon-openwec-1       Started
Container eventhorizon-openwec-1       Healthy
```

```bash
docker compose -f docker-compose.release.yml ps
```

| Service | Image | Status | Ports |
| --- | --- | --- | --- |
| `eventhorizon-eventhorizon-1` | `ghcr.io/level1techs/eventhorizon:0.1.15` | `Up (healthy)` | `0.0.0.0:8000->8000/tcp` |
| `eventhorizon-openwec-1` | `ghcr.io/level1techs/eventhorizon-openwec:0.1.15` | `Up (healthy)` | `0.0.0.0:5986->5986/tcp` |
| `eventhorizon-tcp-bridge-1` | `ghcr.io/level1techs/eventhorizon-bridge:0.1.15` | `Up (healthy)` | `9000/tcp` (internal) |

If `openwec` exits immediately, read its log: the usual cause is an unset or
malformed `WELC_PUBLIC_URL`.

All three services use `restart: unless-stopped`, so a host reboot brings the
stack back on its own. On our test host, SSH returned 59 seconds after a reboot
and all three containers were healthy 31 seconds later.

### The admin token and first login

If you left `WELC_ADMIN_TOKEN` unset, read the generated token:

```bash
docker compose -f docker-compose.release.yml exec -T eventhorizon cat /data/admin_token
```

It is 43 characters plus a newline, mode 0600, inside the `eventhorizon_data`
volume. The `-T` keeps the output clean for copying; `-f` matters, because the
default project in a checkout is not the release stack.

Open `http://<collector-ip>:8000` and paste the token into the sign-in box. If
you set `WELC_ADMIN_TOKEN` yourself, use that instead.

## 7. Verify

Work through these in order. Each one proves a different layer.

**Health, anonymous.** Only the status is public:

```bash
curl -s http://<collector-ip>:8000/api/v1/health
```

```json
{"status":"ok"}
```

**Health, authenticated.** Shows version and TLS state:

```bash
TOKEN=$(docker compose -f docker-compose.release.yml exec -T eventhorizon cat /data/admin_token)
curl -s -H "Authorization: Bearer $TOKEN" http://<collector-ip>:8000/api/v1/health
```

```json
{
  "status": "ok",
  "version": "0.1.15",
  "uptime": 13.0,
  "tls": {"enabled": true, "mode": "auto", "server_days_left": 364, "ca_days_left": 3649},
  "auth": {"mode": "any", "enabled": true},
  "ingest_auth": {"token_set": true, "rejected": 0}
}
```

**Auth boundary.** 401 without a credential, 200 with it (using the `$TOKEN`
from above):

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://<collector-ip>:8000/api/v1/config
# 401
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" \
  http://<collector-ip>:8000/api/v1/config
# 200
```

**UI.** The shell loads, and its assets resolve:

```bash
curl -s -o /tmp/eh-index.html -w 'http=%{http_code} bytes=%{size_download}\n' \
  http://<collector-ip>:8000/
grep -o '<title>[^<]*</title>' /tmp/eh-index.html
```

```
http=200
<title>Level1Techs Event Horizon</title>
```

The byte count varies with the UI bundle, so only the status and title matter.

Loading the pages in a browser is the real check. Every path, including a
nonexistent one, returns the same SPA shell with HTTP 200, so a 200 proves the
static server works, not that a view renders.

**WEF TLS, by IP.** Fetch the collector CA, then verify the listener:

```bash
curl -s -o /tmp/eh-ca.pem http://<collector-ip>:8000/api/v1/config/ca-cert
openssl s_client -connect <collector-ip>:5986 -verify_ip <collector-ip> \
  -CAfile /tmp/eh-ca.pem </dev/null 2>&1 | grep -E 'subject=|Verify return code'
```

```
subject=CN = 192.0.2.10
Verify return code: 0 (ok)
```

The certificate carries the address as an IP SAN, plus `DNS:eventhorizon`,
`DNS:localhost` and `IP:127.0.0.1` for the internal names. A bare `openssl
s_client` presents no client certificate, so OpenWEC logs
`NoCertificatesPresented`. That is expected for a mutual-TLS listener and is not
a stack fault.

**One test event.** With `WELC_INGEST_TOKEN` set:

```bash
cd /opt/eventhorizon
IT=$(grep '^WELC_INGEST_TOKEN=' .env | cut -d= -f2-)
curl -s -X POST http://<collector-ip>:8000/api/v1/events/ingest \
  -H "Authorization: Bearer $IT" -H 'Content-Type: application/json' \
  -d '{"source_computer":"howto-test","channel":"Security","event_id":4624,
       "provider_name":"Microsoft-Windows-Security-Auditing",
       "timestamp":"2026-12-12T22:40:00Z","level":4,
       "message":"how-to ingest verification"}'
```

```json
{"status":"ok","inserted":1,"ids":[1],"filtered":0,"deduped":0,"rejected":[],"observer":"howto-test","subject":"howto-test"}
```

The same request without the header returns 401. The event and the
`howto-test` computer now appear in the UI.

### What success looks like

| Check | Expected |
| --- | --- |
| `docker compose -f docker-compose.release.yml ps` | Three services, all `Up (healthy)` |
| Anonymous `/api/v1/health` | `{"status":"ok"}` |
| Authenticated `/api/v1/health` | `status: ok`, `version: 0.1.15`, `tls.enabled: true` |
| `/api/v1/config` | 401 without a token, 200 with one |
| `/` | 200, title `Level1Techs Event Horizon` |
| `openssl s_client` on 5986 | `Verify return code: 0 (ok)` |
| Ingest with token | `200`, `inserted: 1` |
| Ingest without token | `401` |
| Reboot | Stack returns without intervention |

## 8. Windows client setup

Windows agentless (native WEF) is the default forwarder. Windows' built-in
Event Forwarding sends the events, so no agent is installed; the collector's
OpenWEC sidecar receives them, and each machine presents its own client
certificate signed by the collector CA. The other forwarders (PowerShell,
nxlog, Fluent Bit, Winlogbeat) are covered in
[`INGEST-FORWARDERS.md`](INGEST-FORWARDERS.md).

1. **Open the Helper and sign in.** Browse to
   `http://<collector>:8000/helper/windows` and paste the admin token
   ([section 6](#the-admin-token-and-first-login)). Keep **Windows Agentless
   (native WEF) — default** and the **Standard (SwiftOnSecurity v74)** profile.

   ![Windows Helper with Windows agentless (native WEF) selected and the WEF certificate card](images/windows/01-windows-helper.png)

2. **Issue the machine's certificate.** Read the FQDN on the Windows host:

   ```powershell
   [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
   ```

   Enter it under **MACHINE FQDN** and click **Download client certificate
   (.pfx)**. Save the `.pfx` and one-time password as `wef-client.pfx` and
   `wef-client.password`; the password cannot be retrieved again.

   ![PowerShell showing the issued certificate thumbprint; the one-time password is redacted](images/windows/02-certificate-issued.png)

3. **Run the setup script elevated.** Download the script from the same page,
   put it in one folder with `wef-client.pfx` and `wef-client.password`, and
   run it from an elevated PowerShell. It checks the collector CA's
   fingerprints, applies audit policy and PowerShell logging, installs Sysmon
   with the pinned config, adds `NETWORK SERVICE` to **Event Log Readers**, and
   writes the WEF subscription.

   ![Setup script applying audit policy, PowerShell logging, Sysmon and WEF configuration](images/windows/03-setup-running.png)

4. **Wait for the last step.** Success is
   `=== Setup Complete (all steps OK) ===`. Failed steps are named and the
   script exits non-zero; fix the cause and re-run.

   ![Setup script finishing with Setup Complete (all steps OK)](images/windows/04-setup-complete.png)

5. **Confirm the machine and events.** It appears under **Computers** within
   about a minute, marked **ONLINE**, and its events show under **Event Log**
   filtered by hostname.

   ![Computers page showing DESKTOP-M73KUNS ONLINE with 1,429 events](images/windows/05-computers-online.png)

   ![Event Log filtered to DESKTOP-M73KUNS with Sysmon and Security events](images/windows/06-event-log.png)

Notes:

- Sysmon uses the Microsoft-signed binary and the pinned SwiftOnSecurity
  configuration. The script also sets the audit subcategories and PowerShell
  script-block logging, adds `NETWORK SERVICE` to **Event Log Readers**, and
  writes `SubscriptionManager` with
  `Server=https://<collector>:5986/wsman/SubscriptionManager/WEC` and
  `IssuerCA=<collector CA SHA-1>`.
- Keep the Windows clock synced; WEF bookmarks and last-seen times assume it,
  and a machine minutes off shows clock skew and out-of-order events.
- The certificate is per machine. Reissuing creates a new key and certificate;
  the script reuses the newest installed certificate that chains to the
  collector CA, and warns within 30 days of expiry.

## 9. Updating

Change `EVENTHORIZON_VERSION` in `.env`, pull, and recreate. Stop before
starting: OpenWEC learns its peer is gone only when a write fails, so an
in-place recreate can lose one acknowledged batch.

```bash
cd /opt/eventhorizon
# Replace <new-version> with the release you are moving to.
sed -i 's/^EVENTHORIZON_VERSION=.*/EVENTHORIZON_VERSION=<new-version>/' .env
docker compose -f docker-compose.release.yml pull
docker compose -f docker-compose.release.yml down
docker compose -f docker-compose.release.yml up -d --wait
docker compose -f docker-compose.release.yml ps
```

`down` keeps the named volumes. `down -v` deletes them and is never part of an
upgrade.

### Volumes

| Volume | Contents |
| --- | --- |
| `eventhorizon_data` | Events, findings, IOCs, benign rules, GUI settings, generated admin token |
| `eventhorizon_certs` | CA and server certificates, keys, published OpenWEC/bridge copies |
| `eventhorizon_openwec_db` | OpenWEC bookmarks and heartbeats |
| `eventhorizon_bridge_quarantine` | Events the bridge could not deliver |

### Backup

Stop the stack, then archive each volume with the collector image, which
contains `tar`:

```bash
cd /opt/eventhorizon
image=ghcr.io/level1techs/eventhorizon:0.1.15   # match EVENTHORIZON_VERSION
docker compose -f docker-compose.release.yml down

for volume in eventhorizon_data eventhorizon_certs \
              eventhorizon_openwec_db eventhorizon_bridge_quarantine; do
  docker run --rm --entrypoint tar \
    -v "${volume}:/v:ro" -v "$PWD:/backup" "$image" \
    czf "/backup/${volume}.tgz" -C /v .
done
```

The certificate archive contains the CA private key. Anyone who has it can issue
client certificates your collector trusts, so treat the archive as a secret.

## 10. Troubleshooting and known gotchas

| Symptom | Cause and fix |
| --- | --- |
| WEF subscription enumerates, but no events arrive; Windows event **995** | `WELC_WEF_HOSTNAME` does not resolve from the Windows client, or is missing from the certificate SAN. Use an address the client can resolve, add it to `WELC_TLS_EXTRA_SANS` if it is not already the public URL host, and recreate the stack. Re-check with `openssl s_client`. |
| System and Application events arrive, **Security stays empty** | WEF reads the Security log as `NETWORK SERVICE`, which must be in **Event Log Readers**. Re-run the generated script, which adds it and reads the group back, then confirm with `net localgroup "Event Log Readers"`. |
| OpenWEC logs `NoCertificatesPresented` | Expected. A bare `openssl s_client` or `curl` probe against 5986 presents no client certificate, so mutual TLS rejects it after the handshake. It proves the server certificate and CA chain only. A real WEF client presents a certificate issued by the collector CA. |
| `openwec` restarts or exits; its log says it has no WEF host | `WELC_PUBLIC_URL` is unset or invalid. Set it and run `up -d`. |
| Compose fails with a subpath or `env_file.required` error | Compose is older than 2.26. Run `apt-get update` and reinstall `docker-compose-v2`, or use the fallback override: `docker compose -f docker-compose.release.yml -f docker-compose.release.nosubpath.yml up -d`. Prefer upgrading Compose. |
| `ufw deny 8000` does not block port 8000 | Docker publishes ports through its own NAT and `DOCKER-USER` chains, bypassing ufw's INPUT chain. Bind the port to the LAN address with `WELC_BIND_ADDRESS`, add `DOCKER-USER` rules, or use a firewall that understands Docker. Plain ufw alone is not that firewall. |
| `curl: command not found` | The minimal Ubuntu image ships without it. `sudo apt-get install -y curl`. |
| `permission denied` on `/var/run/docker.sock` | The `docker` group applies to a new session. Log out and back in, or run `newgrp docker`. |
| Helper endpoints answer 409 | `WELC_PUBLIC_URL` is unset, or the ingest token contains a character outside `A-Z a-z 0-9 . _ ~ + / = -`. Fix and recreate. |
| UI returns 401 and no credential is known | Read `/data/admin_token` from the collector container, or use `WELC_ADMIN_TOKEN`. |
| Analysis fails with `llm_prompt_too_large` or `llm_empty_response` | The prompt exceeds the served context or the output budget was consumed by reasoning tokens. See `docs/LOCAL-LLM.md` and `docs/HOWTO-LOCAL-MODEL.md`. |

## 11. Cleanup and uninstall

Stop the stack and remove its containers and networks, keeping data:

```bash
cd /opt/eventhorizon
docker compose -f docker-compose.release.yml down
```

Remove everything, including data:

```bash
docker compose -f docker-compose.release.yml down -v
```

`-v` deletes the four named volumes from the table above: the event database,
the CA and server certificates, the OpenWEC bookmarks, and the bridge
quarantine. After that, the collector starts from scratch, and every Windows
endpoint has to trust a new CA and re-enroll. Take a backup first if there is any
chance you want the data.

The images stay cached on the host; remove them with `docker image rm` if you
want the disk back.

## Where to go next

| Document | What it covers |
| --- | --- |
| `docs/NEW-HOST.md` | The condensed checklist, disk sizing, backup and restore detail |
| `docs/DISTRIBUTION.md` | Tags, digests, pinned deployments, upgrades and backups |
| `docs/CONFIGURATION.md` | Every setting, auth and TLS modes, the API, reverse proxy |
| `docs/INGEST-FORWARDERS.md` | Windows agentless (native WEF), the PowerShell forwarder, NXLog, Winlogbeat |
| `docs/WINDOWS-AUDIT-POLICY.md` | Audit policy for Windows endpoints |
| `docs/HOWTO-LOCAL-MODEL.md` | A local llama.cpp model on one small GPU |
| `SECURITY.md` | The deployment model and how to report a problem |

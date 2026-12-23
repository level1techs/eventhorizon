# Forwarding events to Event Horizon

The Windows Helper offers five forwarders. Windows agentless (native WEF) is
the default: Windows' built-in Event Forwarding does the work, so no
third-party agent is installed on the endpoint. The selector is not cosmetic:
the `forwarder` query parameter changes both the rendered step list and the
generated PowerShell script, and the API echoes the effective forwarder it used.

```
GET /api/v1/helper/windows?forwarder=<id>&profile=<standard|hardened>
```

| id | Display name | Extra software | Auth support | Transport |
|----|--------------|----------------|--------------|-----------|
| `wef` | Windows agentless (native WEF), default | OpenWEC sidecar (collector-side) | handled by the sidecar bridge | WEF/WinRM to `:5986`, relayed to ingest |
| `powershell` | PowerShell (built-in) | none | `Authorization: Bearer` | HTTP/JSON to `/api/v1/events/ingest` (HTTPS when the collector is behind TLS) |
| `winlogbeat` | Winlogbeat | Winlogbeat 8.x | `Authorization: Bearer` header | Elasticsearch `_bulk` to `/api/v1/events/_bulk` |
| `nxlog` | nxlog | nxlog CE 4.x/5.x | `AddHeader Authorization: Bearer` | HTTP/JSON to `/api/v1/events/ingest` |
| `fluentbit` | Fluent Bit | Fluent Bit Windows zip | `Header Authorization Bearer` | HTTP/JSON to `/api/v1/events/ingest` |

| Forwarder | Agent on Windows? | Needs OpenWEC sidecar? | Best for |
| --- | --- | --- | --- |
| **Windows agentless (native WEF)** (default) | none (built-in) | yes | always-on machines |
| PowerShell | none, but a scheduled task | no | quick tests / small setups |
| nxlog | yes | no | mixed environments |
| Fluent Bit | yes | no | existing Fluent pipelines |
| Winlogbeat | yes | no | Elastic shops |

Windows agentless (native WEF) is the evidence-grade path: Windows keeps a
bookmark per subscription and resumes from it, so a busy channel is not cut
short (events that a full log overwrites before they are read are still lost).
It requires the OpenWEC sidecar on the collector; it does not work without it.
The PowerShell forwarder is the zero-dependency option but is not lossless:
each five-minute run reads at most the newest 500 events per channel.

Unknown `forwarder` values fall back to `wef`; the response's `forwarder` field
is the effective value.

The Winlogbeat, nxlog and Fluent Bit configurations have not been tested on a
Windows host yet; confirm that events arrive after setup. They also carry no
TLS trust settings, so for an https collector (`WELC_PUBLIC_URL` with
`https://`) their step is marked unavailable and the generated script records
a failure instead of writing a configuration that could not verify the
collector. Use the PowerShell or Windows agentless (native WEF) forwarder with an https collector.

## Downloading and copying the script

The Windows Helper (`/helper/windows`) has one primary download: **Download
setup script (.ps1)**. It saves the complete generated file
(`event-horizon-configure-windows.ps1`) — comment-based help preamble, steps
1–8, the helper functions (`Add-Failure`, `Test-NativeResult`,
`Set-RegValue`) and the final summary. This is the file to run, from an
elevated PowerShell prompt (`#Requires -RunAsAdministrator` enforces it).

The **Copy** buttons in the page's **Steps** panel copy the command that runs
the script, the checks to run after it and, for Windows agentless (native WEF), the CA import the
script already performs (for reference). The page offers no forwarder block on
its own: `GET /api/v1/helper/windows` returns the selected one as
`forwarder_step.command`, for runbooks. Such a block does not include steps
1–7. Every forwarder block carries idempotent helper shims at the top that
define every helper the block calls, so a block copied into an existing runbook
reports failures instead of dying on an undefined function. When the block
runs inside the complete script, `Get-Command` sees the real helpers and the
shims are no-ops; they never reset the script's failure list. A copied block
still relies on the protected `%ProgramFiles%\EventHorizon` folder that the
complete script creates (see [PowerShell (built-in)](#powershell-built-in)):
the PowerShell forwarder writes its script there, and the native WEF block
stages the collector CA it downloads there. Without the folder, either block
reports a failure instead of creating the folder with a weaker ACL; a
collector CA that is already trusted needs no download. A block also records
what it adds in `state\ours.txt` in that folder (see
[A forwarder block run on its own](WINDOWS-UNDO.md#a-forwarder-block-run-on-its-own));
without the folder, each fact it could not record is a failed step too.

### What setup records, and how to undo it

Before step 1 changes anything, the setup script records every setting it
can change, as the host has it, in
`%ProgramFiles%\EventHorizon\state\original`, once, in a folder only SYSTEM
and Administrators can read; when the record cannot be written, the run
stops before step 1. Each change it makes and reads back is added as a line
to `%ProgramFiles%\EventHorizon\state\ours.txt`. The laptop script's
`-Configure` writes the same record. [What the script changes and how to
undo it](WINDOWS-UNDO.md) lists every change, where its original is
recorded and the command that undoes it, and how to check in a lab what
setup changes. For that check, `GET /api/v1/helper/windows` returns the
same capture as a script on its own, as `capture_step.command`.

### Audit policy backup

Before step 1 changes the audit policy for the first time on a host, the
script also saves it with `auditpol /backup` to
`%ProgramFiles%\EventHorizon\backup\auditpol-<date>.csv`. Later runs keep
that first file, which may not be the policy as it was: a host set up by an
earlier version, or a first run whose backup failed, saved it after the
script's own changes. To undo the audit policy changes, set back each
subcategory the script changed, as the
[undo page](WINDOWS-UNDO.md#audit-policy) shows. Do not use
`auditpol /restore` with this file, which would not only undo the script's
changes but also every audit change made after setup. The laptop script's
`-Configure` does the same.

### The Sysmon binary

Step 4 runs Sysmon (a service and a driver, as SYSTEM) only after checking
the binary: a valid Authenticode signature, a chain to the Microsoft Root
Certificate Authority 2010 or 2011 (built with the certificates in the
signature, so it works offline and after the signing certificate expires), a
signer with `O=Microsoft Corporation`, the product name `Sysinternals Sysmon`,
and version 15 or later (older versions have known privilege escalations).
A failed signature or chain check prints the signer, the root and their
thumbprints.

* `%ProgramFiles%\Sysmon\Sysmon64.exe` is checked on every run. A copy that
  fails is deleted and replaced by one fresh download, which must pass the
  same check; nothing that fails is run.
* `Sysmon.zip` is downloaded into a new folder under
  `%ProgramFiles%\EventHorizon\staging`, which inherits the protected ACL,
  and removed afterwards; only the `Sysmon64.exe` entry is extracted.
* When Sysmon is already installed, the config is applied with the binary the
  `Sysmon64` service runs, after the same check.
* There is no version pin: the Sysinternals download URL always serves the
  latest release. On a host without internet access, put a Sysmon64.exe there
  yourself; it goes through the same check.
* ARM64 Windows is refused: the script installs only the x64 build.

The Sysmon config itself comes from the collector
(`GET /api/v1/config/sysmon-config?profile=...`, public, no credentials sent).
Its expected SHA-256 is embedded in the script when the script is generated,
so a config replaced on the way cannot pass; a hash fetched at run time from
the same collector would only catch corruption. A downloaded config that does
not match is refused with "Generate a new script from the collector". After a
collector upgrade that changes the vendored config, older scripts stop there
by design. Pointed at another collector with `-CollectorUrl`, the laptop
script's `-Configure` stops at the same check.

### The ingest token

The setup script never contains the ingest token, for any forwarder: Windows
PowerShell writes a script's whole text to the PowerShell/Operational log
(event 4104) whenever it contains one of a list of suspicious terms, even with
script block logging off, and the forwarders ship that log. When the collector
requires a token (`token_required` in the helper response):

1. Sign in to the web UI and download `ingest.token` from the Windows Helper
   page. Save it next to the setup script, or pass `-IngestTokenFile <path>`.
2. Before changing anything, the script checks the file holds one line of
   letters, digits and `. _ ~ + / = -`. A missing or unusable token stops it
   with exit code **3**.
3. After creating the protected folder it writes the token to
   `%ProgramFiles%\EventHorizon\ingest.token`, reads it back, and deletes the
   source file. A file that cannot be deleted is a failed step, so it does not
   stay behind unnoticed. For several hosts, give each run its own copy.
4. A later run without a file keeps the installed token. To rotate the token,
   run the script again with the new `ingest.token`.

The token is touched only with .NET calls and language constructs, never as a
cmdlet or function parameter or as pipeline input, which module logging
(event 4103) would record. `forward-events.ps1` reads it from the protected
folder on every run and exits 3 when a required token is missing. The agent
forwarders (nxlog, Fluent Bit, Winlogbeat) take it from the same file when
their configuration is written. Windows agentless (native WEF) scripts have no token at all.

## Per-forwarder notes

### PowerShell (built-in)

No dependency beyond Windows PowerShell 5.1. The generated script writes
`%ProgramFiles%\EventHorizon\forward-events.ps1` and registers the
`EventHorizon-PowerShellForward` scheduled task to run every five minutes as
`SYSTEM`. As a smoke test it then starts the task once and waits up to two
minutes for `LastTaskResult`, so the check runs as SYSTEM, with the account,
proxy and profile of every later run; a non-zero result is a failed step. The
forwarder keeps a cursor per channel in `forward-cursor.json` next to itself:
the time and record ID of the newest event from that channel the collector
accepted. Each run resumes every channel from its own cursor instead of
replaying history. The query names the cursor's time in UTC, to the
millisecond (an XPath filter rather than Get-WinEvent's `StartTime`, which is
read back as local clock time and would move the start by the UTC offset). It
includes that newest event, so the event is read again and skipped: a record
at or before the cursor's time whose record ID is at or below the cursor's was
sent already. A cleared log restarts
its record IDs, but its events are newer than the cursor, so they are sent. A
channel without a cursor starts ten minutes back. The first run after
upgrading from a version that kept one time for all channels in
`last-forward.txt` starts every channel at that time, sends the event at that
time once more, and deletes the old file once the new cursor is written. It
is not lossless: each run reads at most the newest 500 events per channel (see
[Sending](#sending)). Windows agentless (native WEF) is the evidence-grade path.

`%ProgramFiles%\EventHorizon` holds everything the SYSTEM task runs or trusts.
Before step 1 every setup script creates it with an owner of Administrators and
a protected ACL that grants only SYSTEM and Administrators (SDDL
`O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, applied as the folder is
created), resets an existing one to that descriptor, and reads the result back
by SID. A reparse point, another owner, inheritance or any other entry stops
the script before step 1. Only administrators can create names under Program
Files, so the folder cannot be prepared by a standard user, which
`%ProgramData%` allowed. The forwarder never creates the folder itself. The
scripts require 64-bit Windows PowerShell 5.1 (`#Requires -Version 5.1`,
`#Requires -PSEdition Desktop`, and a refusal under 32-bit PowerShell on 64-bit
Windows). Folders come from `[Environment]::GetFolderPath(...)` and system
tools (`auditpol`, `wevtutil`, `certutil`, `icacls`, `schtasks`, `net`,
`wecutil`, `sc`, `powershell`) are called by full path under
`[Environment]::SystemDirectory`, never through environment variables or the
search path, which a process of the same user can prepare before elevation.
Before step 1 the script checks that each of these tools except `powershell`
exists, and stops with exit code 1, changing nothing, if one is missing.
Nothing is staged in `%TEMP%`. The first scheduled run after moving from a
version that kept its files in `%ProgramData%` starts ten minutes back, as a
first run always does; the cursor kept there is not carried over.

Every run, whatever the forwarder, also removes what earlier versions left in
`%ProgramData%\EventHorizon`: the `EventHorizon-PowerShellForward` and
`EventHorizon-Forward` tasks when they run a script from there (stopped, then
unregistered), then the files those versions wrote, by name
(`forward-events.ps1`, which held the ingest token, `last-forward.txt`,
`ingest.token`, `laptop-state.json`, `laptop-state.json.tmp`). The folder
itself is removed only if it is then empty; it is never written to or deleted
recursively, since standard users can write to it. A task or file that cannot
be removed is a failed step; a folder that still holds other files is left in
place with a warning. The same run sets
`EnableScriptBlockInvocationLogging` back to 0: earlier versions turned
invocation logging on, and it writes a start and a stop event for every script
block into the PowerShell channel the forwarders read.

The task is registered from an XML definition (`Register-ScheduledTask -Xml`),
so every setting is explicit instead of a Task Scheduler default:

| Setting | Value | Why |
|---------|-------|-----|
| Trigger | every 5 minutes (`PT5M`), no `<Duration>` | repeats indefinitely, as `schtasks /sc minute /mo 5` does |
| Principal | `S-1-5-18` (SYSTEM), highest privileges | reading the Security log needs it |
| `ExecutionTimeLimit` | `PT15M` | a hung run is stopped instead of blocking every later run |
| `MultipleInstancesPolicy` | `IgnoreNew` | a run still going when the next is due makes that one skip |
| Battery | runs start and continue on battery | the default skips runs on battery |
| Action | `<System32>\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<forward-events.ps1>"` | full path, never a bare `powershell.exe` |

A repetition without `<Duration>` repeats indefinitely. An earlier helper used
`New-ScheduledTaskTrigger ... -RepetitionDuration ([TimeSpan]::MaxValue)`,
which serialises to `P99999999DT23H59M59S`; Task Scheduler rejects that value
as out of range, so registration failed (the one-shot forward itself still
ran).

To inspect or remove the task on a Windows host:

```
schtasks.exe /query /tn EventHorizon-PowerShellForward /fo LIST /v
schtasks.exe /delete /tn EventHorizon-PowerShellForward /f
```

#### Sending

`forward-events.ps1` and the laptop script post events with one shared
function built on `[System.Net.WebRequest]`:

* The body is the JSON array as UTF-8 bytes with
  `Content-Type: application/json; charset=utf-8`. (Windows PowerShell 5.1
  sends a string body as ISO-8859-1, so other characters used to arrive as
  `?`.)
* The `Authorization: Bearer` header is added with a .NET call, so module
  logging (event 4103) never records the token.
* A request carries at most 4 MiB (the collector refuses more than 8 MiB). A
  larger batch, or one the collector answers with 413, is split in half. A
  single event that is still too large is sent with its message cut to 64 KiB
  (and, from the laptop, its raw XML dropped and long `event_data` values cut)
  and marked `"truncated": true` with `original_message_length`.
* Every event carries `record_id` (the Windows `EventRecordID`) and the numeric
  Windows level as `Level`, next to the level name in `level`. They are data:
  the collector stores every event it receives, so a batch that is sent again,
  for example after a timeout, may be stored twice.
* The forwarder builds events in a `foreach` statement, so no script block
  runs per event, and converts each request to JSON once.

Each run writes `forward-status.json` next to the forwarder: the time, the
result (`ok`, `error` or `token-missing`), the number of events sent, per
channel the number read (the event at the cursor, read again and skipped,
counts) and whether the cap was hit, and the last error. The
setup script prints it after the first scheduled run; later, check it with
`Get-Content "$env:ProgramFiles\EventHorizon\forward-status.json"` from an
elevated prompt.

The forwarder reads at most the newest 500 events per channel since its
cursor on each run. A channel that logs more than that in five minutes loses
the older events: the PowerShell forwarder is not lossless. Use Windows
agentless (native WEF) for evidence-grade collection.

### Laptop / portable computers (on-demand PowerShell)

A laptop cannot rely on an always-on shipper: it is often off the LAN or off
the VPN, and a scheduled task would either fail every few minutes or burn a
cursor while disconnected. The **Laptop / portable computer** card on the
Windows Helper page downloads a second script, `event-horizon-laptop.ps1`,
that runs only when you start it.

```
GET /api/v1/config/laptop-script?profile=<standard|hardened>
```

This route is **admin-only** (unlike `/helper/windows`) because its response
includes the ingest token for an authenticated caller. The generated script
does **not** embed the token. A file given with `-IngestTokenFile <path>`, or
`ingest.token` next to the script, is checked before anything changes, moved
into the state folder and deleted. Otherwise the script reads `ingest.token`
in its state folder, a DPAPI-protected file for the current user, or prompts
with `Read-Host -AsSecureString` when the collector requires one. Without a
usable token it exits **3** before configuring or forwarding anything.

| Mode | What it does |
|------|--------------|
| First run: `-Configure` (elevated) | Installs or updates Sysmon with the collector-pinned, SHA-256-verified profile; enables the audit subcategories, PowerShell module and script-block logging (invocation logging is turned off), command-line auditing, log sizing and the Sysmon channel ACL, and removes what earlier versions left in `%ProgramData%\EventHorizon`. On an https URL, trusts the collector CA whose fingerprints the script carries (any other CA is refused); while that CA is not trusted yet, the run accepts the collector's certificate without validation for the health check and the CA download only. Then forwards. Without elevation it exits 1 and changes nothing. |
| Later runs: no switch | Only reads event logs and forwards. No system setting is changed. |
| `-WhatIf` | Prints the per-channel counts and record-id ranges that would be sent, sends nothing, and leaves the cursor untouched. |
| `-ResetCursor` | Moves `laptop-state.json` aside (`.bak-YYYYMMDD-HHMMSS`) and treats every channel as a first run. |

The script keeps a per-channel cursor in `laptop-state.json` in its state
folder: `%ProgramFiles%\EventHorizon` when it runs elevated (the same protected
folder the setup script uses, created or reset the same way), otherwise
`%LOCALAPPDATA%\EventHorizon` for the current user, so a standard-user run
keeps its own cursor and never touches the machine folder. A cursor from an
older version in `%ProgramData%\EventHorizon` is not read; the first run
after upgrading reads the lookback window again:

```json
{"version":1,"channels":{"Security":{"last_record_id":12345}},"last_run_utc":"..."}
```

The channels are the WEF subscription's, except ForwardedEvents: Security,
System, Application, Sysmon/Operational, PowerShell/Operational, Windows
PowerShell, Windows Defender/Operational, TaskScheduler/Operational and
WinRM/Operational. Channels that do not exist on the host are skipped after a
`Get-WinEvent -ListLog` check.

Forwarding rules:

* Before collecting anything the script calls `GET /api/v1/health` with an
  8-second timeout. If that fails it prints the collector URL, exits **2** and
  does not touch the cursor, so an offline run never skips events. A
  `Test-NetConnection` probe runs only in that failure path, to distinguish
  "off the network" from "TCP is open but the collector is unhealthy".
* First run for a channel reads `LookbackDays` (default 7) of history with
  `Get-WinEvent -FilterHashtable`. Later runs filter with
  `EventRecordID > cursor`, so a long backlog is read oldest-first.
* `MaxEventsPerChannel` (default 5000) caps each channel per run and a global
  cap (20,000) is shared across channels. A capped run prints a note and the
  cursor advances only to what was actually sent; re-run to continue.
* Batches are 100 events to `POST /api/v1/events/ingest`, sent by the same
  function the scheduled forwarder uses (see [Sending](#sending)): UTF-8
  with `charset=utf-8`, at most 4 MiB per request, split on HTTP 413, each
  event with its `record_id` and numeric `Level`. A request is tried up to
  four times, after 2 s, 4 s and 8 s, when there is no answer, a 429 or a
  5xx. Other 4xx answers are not retried; the status and the start of the
  response body are printed.
* A channel's cursor advances only after every batch containing that channel's
  events returned HTTP 2xx. If a later batch fails, the whole channel is sent
  again on the next run, and the summary says so. The collector stores every
  event it receives, so events it had already accepted are then stored twice.

There is no service, scheduled task or startup entry: the script is the only
trigger, and it ends after the summary. The main setup script remains the
always-connected option.

### Agent configuration files

The nxlog, Fluent Bit and Winlogbeat configurations contain the ingest token.
Before the token is written, each file is created if needed and restricted
with `icacls <file> /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F`
(SYSTEM and Administrators only; the agents run as SYSTEM), and the ACL is
read back by SID. Anything else on the file stops that forwarder step without
writing the configuration. The content is written with a .NET call:
`Set-Content` would have recorded the whole configuration, token included,
as a cmdlet parameter in the PowerShell log.

### Winlogbeat

Winlogbeat has no generic HTTP output. It speaks the Elasticsearch `_bulk`
protocol, so Event Horizon implements the minimal compatible surface:

* `GET /` and `HEAD /` return an Elasticsearch 7.17 style version body for
  Elastic clients (browsers still receive the SPA shell).
* `POST /api/v1/events/_bulk` accepts NDJSON action/document pairs and ignores
  the action metadata.
* `/_bulk` at the server root is an alias for clients that do not use `path`.
* `/_license` and `/_xpack` are small compatibility shims for optional Beats
  probes.

The generated `winlogbeat.yml` sets:

```yaml
output.elasticsearch:
  hosts: ["http://<collector>:8000"]
  path: "/api/v1/events"
  index: "winlogbeat"
  allow_older_versions: true

setup.template.enabled: false
setup.ilm.enabled: false
```

`path` is the HTTP prefix Beats prepends to API calls, so bulk requests become
`POST /api/v1/events/_bulk`. `allow_older_versions` lets a current 8.x beat
talk to the 7.17-compatible probe. `setup.template.enabled: false` and
`setup.ilm.enabled: false` stop Beats from trying to install templates or ILM
policies that this collector does not implement.

Document mapping:

| Winlogbeat field | Event Horizon column |
|------------------|----------------------|
| `host.name` (fallbacks: `host.hostname`, `agent.name`) | `source_computer` |
| `winlog.channel` | `channel` |
| `winlog.event_id` (fallback: `event.code`) | `event_id` |
| `winlog.provider_name` | `provider_name` |
| `@timestamp` | `timestamp` |
| `winlog.event_data` | `parsed_json.fields` and the full document in `raw_json` |
| `message` | `message` |
| `log.level` / `winlog.level` | `info`, `warning`, `error`, or `critical` |

The bulk response is the Elasticsearch shape
(`{"took":N,"errors":false,"items":[...]}`). A malformed action or document
line produces a per-item error and HTTP 200, so one bad line does not fail the
whole batch. When `WELC_INGEST_TOKEN` is set, the route requires the same
`Authorization: Bearer <token>` header as `/api/v1/events/ingest`; when unset it
is public.

### nxlog

`im_msvistalog` reads the Security, System, Application, Sysmon, and PowerShell
channels. `om_http` posts each event as JSON (default `BatchMode none`) to the
ingest endpoint. The config uses `AddHeader Authorization: Bearer <token>` on
current Community Edition builds. If an older build rejects `AddHeader`, update
nxlog or place a proxy in front of the collector that injects the header.

### Fluent Bit

`[INPUT] Name winlog` reads the channels, a `modify` filter renames the native
Windows fields onto the Event Horizon schema, and `[OUTPUT] Name http` with
`Format json` posts a JSON array to `/api/v1/events/ingest`. The generated
scheduled task runs Fluent Bit at boot as `SYSTEM`, which the Security channel
requires. The task is registered from XML with no execution time limit
(`PT0S`; the default stops a task after three days), runs allowed on battery,
and a restart one minute after a failure. A running `fluent-bit` task is
stopped before it is registered again, so a re-run never starts a second
instance on the same `winlog.db`.

### Windows agentless (native WEF)

WEF needs the collector's OpenWEC sidecar (`openwec` compose service, port
5986) and the collector server CA. OpenWEC 0.3.0 authenticates WEF clients with
**mutual TLS** (`[collectors.authentication] type = "Tls"`), so each Windows
machine must also present a client certificate signed by the collector client
CA (`client-ca.pem`; in legacy single-CA mode, by `ca.pem`).
Without one the handshake ends with `NoCertificatesPresented` and OpenWEC
never receives an event.

The reverse also holds: a bare `openssl s_client` or `curl` probe against
`:5986` presents no client certificate, so OpenWEC logs warnings such as
`NoCertificatesPresented` and drops the connection. That is expected mutual-TLS
behaviour, not a fault. To verify the listener properly, present a client
certificate issued by the collector client CA (Windows Helper → Windows agentless (native WEF)).

#### Collector address in EndTo/NotifyTo

OpenWEC puts the collector `hostname` verbatim into the subscription's
`EndTo`/`NotifyTo` URLs. The `openwec` service renders it into
`openwec/openwec.conf.toml` at container start, from the `wef-hostname` file
the collector publishes in `<cert dir>/openwec/`: `WELC_WEF_HOSTNAME`, or the
host of `WELC_PUBLIC_URL` when that is unset. The generated WEF scripts and
the server certificate SANs use the same host. While `WELC_PUBLIC_URL` is
unset there is no WEF host, and the `openwec` container refuses to start and
says so in its log. Use an address the Windows machine can reach (an IP is
fine).

A WEF host the endpoints cannot resolve, while their `SubscriptionManager`
policy names an address they can (an older script, or a policy set by hand),
produces a deceptive failure: the client fetches the subscription
successfully (and other channels may arrive), but delivery fails with

```
EventDelivery failed, error code 995
```

while `wecutil gr <subscription>` still shows successful enumeration. Set
`WELC_WEF_HOSTNAME` to an address the endpoints can resolve and recreate the
collector (`docker compose -f docker-compose.release.yml up -d`): it publishes the new host, and the
`openwec` container restarts openwecd on it within about a minute. Confirm
the value with `docker compose -f docker-compose.release.yml exec openwec cat /tmp/openwec.conf.toml`; the
client re-reads the subscription on its next refresh (60 seconds).

#### 1. Issue a per-machine client certificate

In **Windows Helper → Windows agentless (native WEF)**, enter the machine's FQDN and click
**Download client certificate (.pfx)**. To get the FQDN on the Windows host:

```powershell
[System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
```

The UI calls:

```
POST /api/v1/config/wef-client-cert      (admin-only)
{"hostname": "DESKTOP-ABC.example.lan"}
```

and receives (PFX and password redacted):

```json
{
  "pfx_b64": "<base64 PKCS#12>",
  "password": "<24-char one-time password>",
  "thumbprint_sha1": "…",
  "subject": "CN=DESKTOP-ABC.example.lan",
  "not_after": "2029-…T…+00:00",
  "ca_sha1": "BEBCA8…",
  "ca_sha256": "9F:99:…",
  "hostname": "DESKTOP-ABC.example.lan"
}
```

The leaf is RSA-2048, valid 825 days, `CA:FALSE`,
`digitalSignature` + `keyEncipherment`, and `clientAuth` EKU. Its CN and DNS
SAN carry the FQDN (plus the short name when it differs); OpenWEC records the
CN as the machine identity. The PFX contains the private key, the leaf, and
the CA chain. The key and PFX are generated in memory and are **never written
to the certificate directory**; the endpoint response is the only copy. The
password is shown once — save it next to the .pfx as `wef-client.password`.
A new issuance creates a new key and certificate; re-running the helper does
not reuse the old one.

The serial number is a random 128-bit value, so issuance keeps no serial file
(`ca.srl`) and only reads the CA.

#### 2. Put the credentials next to the script

The generated setup script looks for two files in its own directory:

```
wef-client.pfx
wef-client.password
```

It also accepts `-WefClientPfx <path>`. The password is read only from
`wef-client.password` next to the .pfx: there is no password parameter,
because process creation events record command lines and module logging
records cmdlet parameters. The script builds the `SecureString` from the
file with .NET calls (`AppendChar`, `MakeReadOnly`) and never passes the
plain password to a cmdlet.

Once the certificate is imported and its private key verified, the script
deletes `wef-client.pfx` and `wef-client.password`: together they are an
exportable copy of the machine's WEF identity. A file that cannot be deleted
is a failed step. Copies may remain wherever they were downloaded (for
example the browser's download folder); there is no secure erase.

On a later run, without the files, the script uses the certificate already
installed in `LocalMachine\My` for this machine: one with a private key, the
client authentication EKU, at least 14 more days of validity, and a chain whose
root matches the pinned client CA SHA-1 (the newest such certificate wins). It warns when the
certificate expires within 30 days, the only renewal signal an operator gets.
With neither a PFX nor such a certificate it records a hard failure:

```
No WEF client certificate found: no .pfx at <path> and no installed
certificate for this machine that chains to the collector CA. On the Event
Horizon server open Windows Helper -> Windows agentless (native WEF), enter this machine's FQDN,
download the .pfx and its password, save them next to this script as
wef-client.pfx / wef-client.password, then re-run.
```

#### 3. What the generated script does

1. Trusts the collector server CA. The script carries the server CA's SHA-1
   and SHA-256 from the moment it was generated. If that CA is not in
   `LocalMachine\Root` yet, it downloads `/api/v1/config/ca-cert` into a
   staging folder inside `%ProgramFiles%\EventHorizon`, refuses it unless both
   fingerprints match, and adds it with `certutil`. A separate client CA
   SHA-1 pin is used for `IssuerCA` and for the installed-certificate chain
   check; in legacy single-CA mode the two pins are the same.
2. Imports the PFX into `Cert:\LocalMachine\My` with
   `Import-PfxCertificate`, or picks the installed certificate as described
   above, and re-reads the store to assert the certificate exists and
   `HasPrivateKey` is true. An imported PFX and its password file are then
   deleted.
3. Grants `NETWORK SERVICE` read access to the certificate's private key with
   `icacls <key> /grant *S-1-5-20:R` and reads the ACL back, both by SID, so
   localized Windows works. The key path is computed from the certificate: CAPI keys live in
   `%ProgramData%\Microsoft\Crypto\RSA\MachineKeys`, CNG keys in
   `%ProgramData%\Microsoft\Crypto\Keys`. `Wecsvc` runs as NETWORK SERVICE and
   opens the key itself.
4. Enables WinRM and adds
   `NETWORK SERVICE` to `Event Log Readers` (WEF reads the Security log as
   that account; `net.exe` gets both names translated from the SIDs
   S-1-5-20 and S-1-5-32-573), and runs `wecutil qc`. Nothing selects the
   client certificate explicitly: WEF uses the machine certificate (with a
   private key) issued by the CA that the SubscriptionManager entry names in
   `IssuerCA`. WinRM has no client setting for it; earlier versions of this
   script ran `winrm set winrm/config/client` with `CertificateThumbprint`,
   which Windows rejects.
5. Writes the `SubscriptionManager` policy with the pinned client CA SHA-1 as
   `IssuerCA`. It updates this collector's own entry, the numbered value
   whose `Server=` host is the WEF host, in place; when there is none it
   takes the next free number. An entry for another collector is never
   overwritten, so after the WEF host changes a re-run adds an entry and
   leaves the old one, which you delete by hand:

```
Server=https://<collector>:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<CA SHA-1>
```

`IssuerCA` is the uppercase-hex client CA SHA-1 with no colons (the same
value as the `ClientCertificate/Thumbprint Role="issuer"` in the WEF policy).
It comes from the script, not from the network at run time, so nobody on the
way can substitute another CA; after a CA rotation, generate a new script
(it carries both the server CA trust pin and the client CA `IssuerCA` pin). The
`Server=` prefix is required: WEF parses the policy value as
`Server=<url>`; without it the value reads back cleanly but registers no
subscription.

6. Reads the policy back and fails if the value is missing, has no
   `IssuerCA=`, or differs from the value written.
7. Restarts WinRM and `Wecsvc` (both cache client/policy state), starts
   `Wecsvc` when stopped, and asserts it is running. Inside a PowerShell
   remoting session it does not restart WinRM, which would end the session:
   that is reported as a failed step with the command to run on the host
   (`Restart-Service WinRM -Force`), since the new policy is not active
   until then.

Both CA steps and the certificate steps are hard failures, not warnings: a
script without a CA fingerprint, a CA download that fails or does not match
the fingerprints, a failing `certutil` exit code, a missing PFX or password, a
failed import, a missing private key, a failed `icacls` grant, and a WinRM or
`Wecsvc` service that cannot be enabled, restarted or started all add a
failure and the script exits non-zero. The read-back assertions also run when
only the WEF block is copied out of the full script.

#### CA fingerprint endpoint

```
GET /api/v1/config/ca-info      (public)
{"sha1": "BEBCA8…", "sha256": "9F:99:…", "client_sha1": "…", "client_sha256": "…", "pem_url": "/api/v1/config/ca-cert"}
```

It is intentionally public: a WEF client needs the fingerprints before it has
a client certificate. `sha1`/`sha256` identify the server CA served by
`pem_url` and trusted in `LocalMachine\Root`; `client_sha1` is the `IssuerCA`
value and `client_sha256` is its display fingerprint. In legacy single-CA
mode the two pairs are identical.

Windows agentless (native WEF) is unavailable when the collector runs with `WELC_TLS_MODE=off`
(there is no CA/server certificate for the sidecar to present). The helper
still shows the option and renders a warning instead of hiding it.

#### Troubleshooting WEF channels and diagnostics

WEF does not use a single log name. The channel depends on the machine's role
and on the Windows build, and some channels only appear after the Event
Collector role is configured:

| Channel | Role | Notes |
|---------|------|-------|
| `Microsoft-Windows-Forwarding/Operational` | source | Current Windows builds. Records outbound subscription-manager attempts, including event 105. |
| `Microsoft-Windows-Eventlog-ForwardingPlugin/Operational` | source (legacy name) | Older and collector-side channel name. **Absent on many current builds; this is normal, not a fault.** |
| `Microsoft-Windows-EventCollector/Operational` | collector | Created when the Event Collector role is configured (`wecutil qc`). |
| `ForwardedEvents` | collector | Received events. Empty on a source-only machine, and empty on a collector until a subscription delivers. |

Running `Get-WinEvent -LogName
'Microsoft-Windows-Eventlog-ForwardingPlugin/Operational'` and getting *"There is
not an event log on the localhost computer that matches the specified selection
criteria"* means the channel does not exist on that machine. It does **not**
mean the channel is empty, and it does not by itself indicate a forwarding
failure. Discover what actually exists instead of assuming a name:

```powershell
Get-WinEvent -ListLog *Forward*, *Collector* |
  Format-Table LogName, IsEnabled, RecordCount -AutoSize

'Microsoft-Windows-Forwarding/Operational',
'Microsoft-Windows-Eventlog-ForwardingPlugin/Operational',
'Microsoft-Windows-EventCollector/Operational',
'ForwardedEvents' | ForEach-Object {
  $l = Get-WinEvent -ListLog $_ -ErrorAction SilentlyContinue
  if ($l) { "{0}: enabled={1} records={2}" -f $_, $l.IsEnabled, $l.RecordCount }
  else    { "{0}: not present" -f $_ }
}
```

Enable a channel that exists but is disabled:

```powershell
wevtutil sl 'Microsoft-Windows-Forwarding/Operational' /e:true
```

If the collector-side channels are absent, configure the collector role first:

```powershell
wecutil qc /q
```

`wecutil qc` is what configures the Event Collector role and creates
`Microsoft-Windows-EventCollector/Operational` and `ForwardedEvents`. Those
channels appear only after it succeeds and `Wecsvc` restarts. On a source-only
machine they are not expected at all. If the source-side channel is also
missing, the machine has no forwarding plugin log to read; use the WinRM
Operational log as the fallback for outbound attempts:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-WinRM/Operational' -MaxEvents 200 |
  Where-Object { $_.Message -match '<collector>|5986|wsman' } |
  Select-Object TimeCreated, Id, Message -First 20 | Format-List
```

Event 105 in `Microsoft-Windows-Forwarding/Operational` embeds the
subscription-manager URL the forwarder tried. If that URL names an old or
incorrect collector, the `SubscriptionManager` policy is stale, or `Wecsvc` has
not re-read it. Compare the URL in the message with the policy value under
`HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager`,
then force a refresh and restart both services. `Wecsvc` and WinRM cache the
old policy and client state, so wait 60-90 seconds before checking the log
again:

```powershell
gpupdate /force
Restart-Service Wecsvc -Force
Restart-Service WinRM -Force
```

Error `2150859046` in the same event means WinRM could not complete the
operation: the subscription-manager address is wrong, port 5986 is blocked, or
TLS was rejected. Check the URL in the message first, then reachability and
certificate trust.

Private-key access is an explicit grant, not something inherited from the
certificate store. `icacls` output that shows `Everyone:(RX)` but no
`NETWORK SERVICE` entry is not sufficient in practice: `Wecsvc` runs as Network
Service, and mutual TLS fails until the key has an explicit `NETWORK SERVICE:R`
ACE. Find the key path printed by the diagnostics script and grant it:

```powershell
icacls "<keypath>" /grant "*S-1-5-20:R"
Restart-Service Wecsvc -Force
```

The Windows Helper exposes the same checks in **Advanced: WEF diagnostics**,
visible only when the forwarder is `wef`. Its script names the WEF host the
generated scripts use (`WELC_WEF_HOSTNAME`, or the host of
`WELC_PUBLIC_URL`), which `GET /api/v1/helper/windows` reports as `wef_host`,
not the address you browse the web UI from. It reports services, all four
channel names, the policy (current versus expected), certificates and their
private-key ACLs, reachability, and recent forwarding and WinRM events.

## Testing the helper endpoint

```bash
for f in powershell winlogbeat nxlog fluentbit wef; do
  curl -s "http://<collector>:8000/api/v1/helper/windows?forwarder=$f&profile=standard" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["forwarder"], d["forwarder_step"]["title"])'
done
```

Each generated script contains a marker-delimited forwarding section:

```
# ==== EVENT HORIZON FORWARDER: <id> BEGIN ====
...
# ==== EVENT HORIZON FORWARDER: <id> END ====
```

For an http collector the section contains the selected forwarder's
distinctive token (`Send-EhEvents` for PowerShell, `output.elasticsearch` for
Winlogbeat, `om_http` for nxlog, `[OUTPUT]` for Fluent Bit, `wecutil` for WEF)
and none of the others, so the section alone shows which forwarder a script
configures. For an https collector the Winlogbeat, nxlog and Fluent Bit
sections hold only the failure described at the top of this document.

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `FAILED: forwarder-powershell :: scheduled task registration failed: The task XML contains a value which is incorrectly formatted or out of range. (8,42):Duration:P99999999DT23H59M59S` | An earlier helper version registered the task with `New-ScheduledTaskTrigger ... -RepetitionDuration ([TimeSpan]::MaxValue)`. That serialises to `<Duration>P99999999DT23H59M59S</Duration>`, and Task Scheduler treats the infinite duration as out of range. The one-shot forward usually succeeded; only the recurring task failed. | Regenerate and rerun the helper script: it now registers the task from an XML definition whose repetition has no `<Duration>`, which repeats indefinitely. If you are editing task XML by hand instead, omit `<Duration>` entirely and keep `<StopAtDurationEnd>false</StopAtDurationEnd>`, or use a bounded value such as `P3650D`. |
| No `EventHorizon-PowerShellForward` task after setup | Registration failed, or the task was removed. | `schtasks.exe /query /tn EventHorizon-PowerShellForward /fo LIST` shows the task when present; rerun the helper script to recreate it. |
| The shipper runs twice / duplicate events after upgrading | The old `EventHorizon-Forward` task survived beside the new one. | The helper deletes the legacy name on upgrade. If it still exists, run `schtasks.exe /delete /tn EventHorizon-Forward /f`. |
| OpenWEC logs `NoCertificatesPresented` and no WEF events arrive | The Windows machine has no client certificate, or WinRM is not presenting it. OpenWEC's TLS collector is mutual TLS. | Issue a certificate in Windows Helper → Windows agentless (native WEF), save it as `wef-client.pfx` / `wef-client.password` next to the setup script, rerun the script, then confirm `Get-Service WinRM` and `Get-Service Wecsvc` are Running and the certificate is in the machine store with a private key, issued by the CA named in the SubscriptionManager entry's `IssuerCA` (`Get-ChildItem Cert:\LocalMachine\My`). |
| `NoCertificatesPresented` after a bare `openssl s_client` or `curl` probe of `:5986` | The probe presents no client certificate. The OpenWEC listener is mutual TLS, so it drops the connection. | Expected behaviour, not a fault: the probe only proves the server certificate and CA chain. To test the WEF path, present a client certificate issued by the collector client CA (Windows Helper → Windows agentless (native WEF)). |
| `No WEF client certificate found` in the setup script | The `.pfx` is not in the script's folder, `-WefClientPfx` was not supplied, and no installed certificate chains to the pinned client CA. | Download the certificate from Windows Helper → Windows agentless (native WEF); rename the download to `wef-client.pfx` and put it next to the script with `wef-client.password`, or pass `-WefClientPfx`. |
| Certificate imported but authentication still fails / key access errors | `Wecsvc` runs as NETWORK SERVICE and cannot read the private key. | Rerun the generated script; it grants NETWORK SERVICE read access by SID (`*S-1-5-20:R`) with `icacls` on the key file computed from the certificate, and reads the ACL back. Check `Get-ChildItem Cert:\LocalMachine\My` shows `HasPrivateKey` for the WEF certificate. |
| Security events never arrive (bookmark pinned at RecordId 1) while System/Application do | WEF reads event logs as `NETWORK SERVICE`; without membership in `Event Log Readers` the Security log cannot be opened. The subscription itself is healthy, so enumeration succeeds. | Rerun the generated WEF setup script: it adds `NETWORK SERVICE` to `Event Log Readers` and reads the group back before `wecutil qc`. Confirm with `net localgroup "Event Log Readers"`. |
| `EventDelivery failed, error code 995` while `wecutil gr` shows successful enumeration | The subscription's `EndTo`/`NotifyTo` URL carries a collector address the Windows machine cannot resolve. Enumeration uses the address in the machine's `SubscriptionManager` policy; delivery uses the URL OpenWEC rendered from the WEF host. | Set `WELC_WEF_HOSTNAME` (or `WELC_PUBLIC_URL`) to a client-reachable IP or FQDN and recreate the collector (`docker compose -f docker-compose.release.yml up -d`); in `auto` mode it adds the host to the server certificate SANs, and OpenWEC restarts on it within about a minute. Confirm with `docker compose -f docker-compose.release.yml exec openwec cat /tmp/openwec.conf.toml`, then run a newly generated WEF setup script on the machine and delete the `SubscriptionManager` entry that names the other address. |
| Events arrive for other collectors but not this one after a CA change | The machine's client certificate was signed by the old CA, or `IssuerCA` names the old fingerprint. | Reissue the client certificate after rotating the CA, generate a new setup script (it carries the CA fingerprints) and run it; it trusts the new CA. |

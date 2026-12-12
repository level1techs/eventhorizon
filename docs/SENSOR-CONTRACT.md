# Sensor Ingest Contract

Event Horizon accepts events from more than Windows endpoints. This document
defines the ingest contract for a **network sensor** container (mirror-port
collector, IDS/IPS, pcap summarizer) that observes traffic on behalf of other
hosts. It is a contract only: no sensor ships in this repository.

The collector's storage model is **one row per event**. A sensor is expected to
pre-aggregate before sending (see [Volume guidance](#volume-guidance)) rather
than emit one event per packet or per connection.

---

## 1. Endpoint

```http
POST /api/v1/events/ingest
Content-Type: application/json
Authorization: Bearer <ingest_token>    # when a token is provisioned
```

The ingest token is optional and shared by every forwarder: the collector
reads it from `WELC_INGEST_TOKEN` only, and none is set by default. While it
is unset the collector does not check the header. When it is set, a request
without it, or with another token, gets `401` and nothing is stored. There are
no per-sensor credentials, so a sensor should support a configurable
`Authorization` header and also work without one.

Accepted request shapes (all three are equivalent):

1. A single event object: `{ ... }`
2. A bare array: `[ {...}, {...} ]`
3. A wrapped batch: `{"events": [ {...}, {...} ]}`

The wrapped batch is recommended. Responses:

- `400`: the body is not valid JSON. Nothing is stored.
- `401`: the ingest token is missing or wrong. Nothing is stored.
- `413`: the request body is larger than 8 MiB. Nothing is stored; send the
  events in smaller batches.
- `200`: the batch was processed. An event that cannot be stored (for example
  an array element that is not a JSON object) is skipped and listed in
  `rejected` as `{"index": <position in the batch>, "reason": "..."}`; every
  other event is stored. Do not resend rejected events unchanged.
- `503` with `Retry-After`: the event store is busy, full or failing. Nothing
  from the batch is stored; resend the same batch after `Retry-After`
  seconds.
- `500`: an unexpected server error. Nothing from the batch is stored.

Delivery is at-least-once: every event the collector receives and does not
drop by rule is stored. If a batch is sent again (after a timeout or an
outage), its events are stored again; the collector never drops an event as a
duplicate.

---

## 2. Event fields

### Required

| Field | Type | Notes |
|---|---|---|
| `source_computer` | string | Sensor identity (the observer). Auto-registered in `computers` and refreshed on every batch. |
| `source_type` | string | Source class. A network sensor must use a new non-empty value such as `net_sensor` (or `suricata`, `pcap`, ...). Do **not** use `windows`, `win`, `windows_eventlog`, `wineventlog`, or a `linux*` value. |
| `timestamp` | string | Event time, ISO-8601 UTC (`2026-12-09T23:05:00Z`). Stored as sent, and normalized into `ts_utc`; a time without a zone is taken as UTC, and a missing or unreadable time is replaced by the receive time (`parsed_json.ts_source = "ingest"`). |
| `message` | string | Human-readable one-line summary of the event. |

The collector does not enforce these: an event without `source_computer` is
stored under `unknown`, and one without `source_type` is treated as a Windows
event, so a sensor must always send both.

### Optional

| Field | Type | Notes |
|---|---|---|
| `observer` | string | Identity of the observing sensor/collector. Defaults to `source_computer`. Also accepted as `Observer`. |
| `subject` | string | The observed entity (host, subnet, endpoint). Defaults to `source_computer`. Also accepted as `Subject`. |
| `category` | string | Coarse namespace for filtering, e.g. `network.flow`, `network.deny`, `ids.alert`. |
| `event_type` | string | Specific event class within the category, e.g. `flow.aggregate`, `deny.inbound`, `alert.signature`. |
| `channel` | string | Logical source/sensor channel, e.g. `mirror0` or `suricata:eve`. Defaults to `ForwardedEvents`. |
| `event_id` | integer | Optional stable numeric code. Defaults to `0`. |
| `level` | string | `info`, `warning`, `error`, or `critical` (case-insensitive). Defaults to `info`. |
| `fields` | object | Arbitrary free-form detail. Per-flow values belong here. |
| `record_id` | integer or string | The source's own id for this record (a Windows `EventRecordID`, a journald cursor, a sensor sequence number). Stored as data: it stays in `raw_json` and is copied to `parsed_json.record_id`. It is never used to drop an event. |

Per-flow details recommended inside `fields`:

| Key | Type | Meaning |
|---|---|---|
| `src_ip` | string | Source address |
| `dst_ip` | string | Destination address |
| `src_port` | integer | Source port |
| `dst_port` | integer | Destination port |
| `proto` | string | `tcp`, `udp`, `icmp`, ... |
| `bytes` | integer | Bytes observed in the aggregation window |

Additional keys are allowed and are not rejected.

**Persistence:** the original payload, including `fields`, is stored in
`raw_json`. `parsed_json` carries normalized keys (including `category` and
`event_type`). `observer`, `subject`, `category`, and `event_type` are also
stored in dedicated, indexed columns for filtering. The event API does not
filter on them yet: its responses carry `category` and `event_type`, and the
list filters by host, channel or channel family, event ID, level,
`source_type`, OS, time and text.

Ingest never fails a batch over a value it can store differently, and records
in `parsed_json` what it changed:

- an integer outside SQLite's signed 64-bit range (or an infinite number) in
  `event_id`, `process_id` or `thread_id` is stored as NULL and named in
  `parsed_json.out_of_range`;
- bytes that are not valid UTF-8, and JSON-escaped lone surrogates, become
  U+FFFD, and the event gets `parsed_json.decode_replaced = true`.

`raw_json` keeps the original number in either case.

### `observer` is not `subject`

This distinction is the point of the reservation:

- **`observer`** is the sensor/collector that saw the event. It is the thing
  that is "online" and forwarding. By convention `source_computer` also carries
  the observer identity (it remains `NOT NULL` for backward compatibility with
  Windows clients).
- **`subject`** is the entity being observed: a firewall, a host, a subnet, an
  endpoint in a flow. A mirror-port sensor observes many subjects; the subject
  must not be written into `source_computer`, or the dashboard would enroll
  every observed host as an independent endpoint and compute its online state
  from sensor traffic.

Example: sensor `mirror-sensor-01` watching firewall `fw-edge-01` produces
events with `source_computer = observer = mirror-sensor-01` and
`subject = fw-edge-01`.

---

## 3. Noise handling for new source types

The collector's ingress filter is scoped by `source_type`:

- `linux*` — Linux housekeeping/self-noise rules.
- `windows`, `win`, `windows_eventlog`, `wineventlog`, and the empty string —
  Windows events: no drop rules, but retention classifies them by Windows
  channel, and one without a channel is kept for the long (evidence) tier.
  An omitted `source_type` is treated as `windows`.
- **anything else** — pass-through: no drop rules.

Warning-or-higher events, events matching an indicator of compromise and
Linux events in a security category (`linux.ssh`, `linux.auth`,
`linux.privilege`, `linux.kernel`, `linux.device`, `linux.process`) are
never dropped. Nothing is deduplicated or collapsed for any source type.
Choose a new non-empty `source_type` and the collector will not silently
discard your events. Note that this is not a substitute for pre-aggregation:
every event you send is stored.

---

## 4. Batch example: mirror-port sensor observing a firewall

Five minutes of denied inbound attempts, aggregated at the sensor into one
event:

```json
{
  "events": [
    {
      "source_computer": "mirror-sensor-01",
      "source_type": "net_sensor",
      "observer": "mirror-sensor-01",
      "subject": "fw-edge-01",
      "timestamp": "2026-12-09T23:05:00Z",
      "message": "47 inbound denies 203.0.113.44 -> 192.0.2.10:443 over 5 min",
      "category": "network.deny",
      "event_type": "deny.inbound",
      "channel": "mirror0",
      "event_id": 200001,
      "level": "warning",
      "fields": {
        "src_ip": "203.0.113.44",
        "dst_ip": "192.0.2.10",
        "src_port": 51822,
        "dst_port": 443,
        "proto": "tcp",
        "bytes": 18432,
        "count": 47,
        "window_start": "2026-12-09T23:00:00Z",
        "window_end": "2026-12-09T23:05:00Z",
        "action": "deny",
        "rule": "edge-inbound-deny"
      }
    }
  ]
}
```

Expected response:

```json
{
  "status": "ok",
  "inserted": 1,
  "ids": [1234],
  "filtered": 0,
  "deduped": 0,
  "rejected": [],
  "benign_tagged": 0,
  "ioc_findings": 0,
  "observer": "mirror-sensor-01",
  "subject": "fw-edge-01"
}
```

`observer` and `subject` in the response echo the first event of the batch.
`deduped` is always 0: it stays for clients that read it.

---

## 5. Heartbeat shape

A sensor that is alive but has nothing to report should refresh its
`last_seen` without writing event rows:

```json
{
  "heartbeat": true,
  "source_computer": "mirror-sensor-01",
  "source_type": "net_sensor"
}
```

`{"type": "heartbeat", ...}` is also accepted. Response:

```json
{
  "status": "ok",
  "heartbeat": true,
  "source_computer": "mirror-sensor-01",
  "inserted": 0,
  "filtered": 0,
  "deduped": 0
}
```

Send a heartbeat at least every few minutes (the dashboard treats a computer
as offline after 5 minutes without contact).

---

## 6. Volume guidance

The collector stores one row per event and its ingest path is a Python loop
with one `INSERT` per event. A mirror-port sensor sees orders of magnitude
more traffic than an endpoint event log, so:

- **Pre-aggregate at the sensor.** "N connection attempts in 5 minutes = 1
  event" is the intended shape. Put the count and the window in `fields`.
- Aggregate by a stable tuple: `(subject, category, event_type, src_ip,
  dst_ip, dst_port, proto, action)`.
- Keep high-severity, low-volume signals (IDS alerts, new flows to a watched
  port) at event granularity; aggregate routine allow/deny churn.
- Batch sends (the wrapper shape) rather than one HTTP request per event.
- When a batch stores at least one row, the collector publishes one live
  notification after the commit (`count` = rows stored, up to 50 `ids`, and the
  first stored event's fields), and it matches every received event against
  the active indicators of compromise; a matching event is always stored.

---

## 7. What is reserved for sensors

The `events` table reserves the following nullable columns and indexes so a
sensor can be added without another schema change:

| Column | Index | Purpose |
|---|---|---|
| `observer` | `idx_events_observer` | observing sensor/collector identity |
| `subject` | `idx_events_subject` | observed entity |
| `category` | `idx_events_category` | promoted from `parsed_json`, filterable |
| `event_type` | `idx_events_event_type` | promoted from `parsed_json`, filterable |
| `source_type` | `idx_events_source_type` | source class dispatch |

Legacy rows are backfilled once with `observer = subject = source_computer`.
`source_computer` remains `NOT NULL`; sensors set it to the observer identity.

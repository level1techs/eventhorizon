# Benign baselines

A benign baseline is an operator-reviewed statement that a *pattern* of events
is expected. Matching events are **tagged** `benign`. The rule engine never
hides, suppresses, or deletes them; normal retention still applies.

The feature is intentionally tag-only. It exists so an analyst can answer "I
reviewed this, future matching events are tagged benign" without creating a
silent blind spot. The rule engine never hides, suppresses, or deletes a row,
and it never changes a finding's severity or lifecycle status. Normal
retention still applies to every event; `match_count` is the durable audit of
how many events the rule tagged.

---

## Model

Rules live in the `benign_rules` table:

| Column | Meaning |
| --- | --- |
| `id` | Primary key. |
| `name` | Short operator label (required by the API). |
| `note` | Why the baseline exists (required by the API; audit trail). |
| `match_json` | JSON object of match fields (below). |
| `scope` | `computer` (one host) or `all` (every host, optionally narrowed by `match.computer`). |
| `computer` | Hostname when `scope=computer`; NULL for `scope=all`. |
| `mode` | Stored mode: `shadow` or `tag`. |
| `shadow_until` | ISO timestamp. While `now < shadow_until` the rule is effectively shadow. |
| `expires_at` | ISO timestamp or NULL (never expires). |
| `enabled` | `1` / `0`. |
| `created_at` / `created_by` | Audit fields; `created_by` is the sign-in method that created the rule (`bearer`, `basic`, `none`). |
| `version` | The rule's version number: 1 at creation, raised by a new match (see "Versions"). |
| `match_count` | Number of events tagged by the rule at ingest. |
| `last_matched_at` | Last ingest match. |

`events.benign_rule_id` and `findings.benign_rule_id` are nullable tag columns
with indexes. They deliberately have **no foreign key**: deleting a rule must
not cascade into event or finding history. Next to them, `benign_rule_version`
and `benign_mode` record the version of the rule that tagged the row and its
mode at that moment (`shadow` or `active`); they are empty for tags written
before that stamp existed.

### Match fields

All fields are optional, but at least one strong identity is required:

| Field | Semantics |
| --- | --- |
| `image_path` | Case-insensitive glob matched against the acting executable (`Image`, `image_path`, `exe`, `NewProcessName`, `ImagePath`, `process_path`). `*` matches within one path segment, `**` across segments; `\` and `/` are equivalent. The pattern must contain a separator, and its directory part must name a folder beyond the drive. |
| `channel` | Exact case-insensitive channel match. Single spaces inside the name are part of it (`Windows PowerShell`, `Microsoft-Windows-Windows Defender/Operational`); tabs, line breaks and runs of spaces are refused. |
| `event_id` | Integer event ID in the range `0..2147483647` (non-negative, signed 32-bit). Windows EventIDs are `0..65535`; Linux events use synthetic codes `>= 1,000,000` assigned by the normalizer. |
| `destination` | Case-insensitive glob (`*` matches anything) compared with the event's **primary destination field** only (see below), or the host of a URL in it. |
| `computer` | Hostname glob, used with `scope=all`. Ignored for `scope=computer`, which carries its own `computer` column. The UI never seeds this from the anchor host; if `scope=all` arrives with `match.computer` equal to the anchor event's host, the API drops it unless `computer_match_explicit` is true. |

`*` is the only wildcard: `?`, like every other character, matches itself,
and the safety rules below count it as a literal character.

Every supplied field must match (logical AND). Rules are evaluated in id
order and the first matching (oldest) rule wins; its id is written to
`events.benign_rule_id`.

### Where field values come from

Values come from the event's structured data (`event_data`, `fields`, the
WEF record's `EventData`, Winlogbeat's `winlog.event_data`). Message lines of
the form `Label: value` are used only when the structured data has no value,
and only for event types whose rendered message has a fixed layout:

| Event type | Message labels used |
| --- | --- |
| Sysmon 1 (process create) | `Image` |
| Sysmon 3 (network connection) | `Image`, `DestinationIp` |
| Sysmon 22 (DNS query) | `Image`, `QueryName` |
| Security 4688 (process creation) | `New Process Name` |
| Security 5156 (connection permitted) | `Application Name`, `Destination Address` |

For those, the first occurrence of each label counts. Every other event type,
including PowerShell script blocks and command lines, never contributes
fields from its message: such text can contain lines that look like labels.

The destination a rule is compared with is one field per event type:

| Event type | Primary destination field |
| --- | --- |
| Sysmon 3 | `DestinationIp` (also `destination_ip`, `dst_ip`) |
| Sysmon 22 | `QueryName` (also `query_name`) |
| Security 5156 | `DestAddress` (also `destination_ip`, `dst_ip`) |
| any other | the first present of `DestinationHostname`, `QueryName`, `domain`, `DestinationDomain`, `destination_ip`, `DestinationIp`, `dst_ip`, `destination`, `url`, ... |

Sysmon 3 deliberately uses the IP: its `DestinationHostname` comes from
reverse DNS, which whoever controls the remote address also controls. A rule
for a network connection should therefore name the address range, or match the
DNS query (Sysmon 22) instead.

The matcher is deterministic and cheap: no LLM, no network call, no regex
backtracking beyond fixed glob expansion. It runs once per stored event during
ingest, after normalization and before the insert.

---

## Safety rules

The API rejects a proposed rule when:

1. **No strong identity.** There is no `image_path`, no `destination`, and not
   both `channel` and `event_id`.
   Error: `rule too broad: provide image_path, destination, or both channel and event_id`.
2. **Bare executable name.** `image_path` has no path separator
   (`Discord.exe`). Such a rule would match every executable with that name.
3. **Wildcard-only filename.** The last path segment is only wildcards
   (`C:\Users\*`).
4. **Wildcard-only directory.** The directory part names nothing beyond a
   drive (`*\Discord.exe`, `C:\**\Discord.exe`, `/**/bash`): such a pattern
   matches that file name in any folder, including one an attacker created.
5. **Wildcard-only destination.** `destination` is made only of `*`.
6. **Unknown match field.** A typo such as `imag_path` is rejected rather than
   silently ignored.
7. **Malformed identity.** Whitespace in a `destination` or `computer` value,
   whitespace other than single spaces in a `channel` value (a tab, a line
   break, a run of spaces), or an event ID that is not an integer in
   `0..2147483647` (Windows EventIDs are `0..65535`; Linux synthetic event IDs
   are `>= 1,000,000`). An empty string counts as an absent field.

These checks run when a rule is created, updated or previewed. Stored rules
are loaded leniently: a rule whose directory part is only wildcards, created
before that check existed, keeps matching (a stored rule that fails any other
check is skipped, with a warning in the log). The rules API reports
`needs_review: true` with `review_reasons`
for a directory part made only of wildcards and for a pattern in a location
ordinary users can write to (`\Users\`, `AppData`, `Temp`, `/tmp`, `/home`,
...). Prefer a vendor-controlled install folder.

Earlier releases let `*` cross path separators. On the first start of this
release, every run of `*` in a stored `image_path` is rewritten as `**`, which
keeps each existing rule matching exactly the same paths (the log names each
rewritten rule). Review those rules and narrow them where one segment is
meant.

Defaults applied at creation:

* `expires_at` = **now + 30 days**. The API accepts `30`, `90`, `180`, or
  `null` (never).
* `mode` = **shadow**, `shadow_until` = **now + 7 days**.
  Passing `shadow_days: 0` creates an already-active (`tag`) rule; `14` is
  also accepted.

There is no option to drop, hide, or delete events. The only destructive
operation is `DELETE /api/v1/benign-rules/{id}`, which deletes the **rule row
only**.

---

## Shadow mode

Shadow mode is a display distinction, not a second matching mode. The tag
column is set either way.

| Effective mode | When | UI label |
| --- | --- | --- |
| `shadow` | `enabled=1`, not expired, stored `mode=shadow`, and `now < shadow_until` | `BENIGN · SHADOW` (amber) |
| `active` | `enabled=1`, not expired, and the shadow period has ended or the rule was promoted | `BENIGN · ACTIVE` (green) |
| `expired` | `expires_at` has passed | `BENIGN · EXPIRED` (dim) |
| `disabled` | Operator disabled the rule | `BENIGN · DISABLED` (dim) |
| `revoked` | Historical tag whose rule row was deleted | `BENIGN · REVOKED` (dim) |

A tag is labelled by the mode it was written in (`mode_at_tag`), not the
rule's mode today: an event tagged during the shadow period stays
`BENIGN · SHADOW` after the rule is promoted, and one tagged while the rule
was active stays `BENIGN · ACTIVE` after it is disabled, expired or revoked;
the tooltip names the rule's current state. A tag without a stamp (written
before it existed) is labelled by the rule's current mode.

While a rule is in shadow:

* matching events are still tagged;
* findings keep their original severity and status;
* the UI shows the tag as `BENIGN · SHADOW` instead of `BENIGN · ACTIVE`.

Promote a rule early with `PATCH /api/v1/benign-rules/{id}` and
`{"mode": "tag"}`. Expired and disabled rules stop matching new events, but
tags already written stay in place.

---

## Examples

### Discord cache timestamp changes (image path)

A finding came from Sysmon event 2 ("File creation time changed") for a signed
Discord install. A baseline scoped to that host:

```json
{
  "name": "Discord cache timestamps",
  "note": "Reviewed the finding: Discord rewrites cache timestamps during normal startup.",
  "scope": "computer",
  "computer": "ws01.example",
  "expires_in_days": 90,
  "shadow_days": 7,
  "match": {
    "image_path": "C:\\Users\\*\\AppData\\Local\\Discord\\app-*\\Discord.exe",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "event_id": 2
  }
}
```

### Widening an existing rule (PATCH match)

`PATCH /api/v1/benign-rules/{id}` accepts a full `match` object and re-runs the
same validation as creation. To widen a version-pinned image path without
changing scope, mode, shadow end, or expiry:

```json
{
  "match": {
    "image_path": "C:\\Users\\test\\AppData\\Local\\Discord\\app-*\\Discord.exe",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "event_id": 2,
    "computer": "ws01.example"
  },
  "note": "Reviewed the finding … image path widened to app-* on 2026-12-10"
}
```

A rejected match (bare filename, wildcard-only destination, no strong
identity) returns `400` and leaves the stored match unchanged. Use preview
before and after to confirm the widened pattern matches the same population;
preview counts are over the lookback window and grow as new events arrive.

### Discord DNS queries (image + destination)

For network activity, require both the binary and the destination, and match
the DNS query (Sysmon 22), whose `QueryName` is the destination field:

```json
{
  "match": {
    "image_path": "C:\\Users\\*\\AppData\\Local\\Discord\\**\\Discord.exe",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "event_id": 22,
    "destination": "*.discord.com"
  }
}
```

`*` in `C:\Users\*\...` matches one user folder; `**` matches the
version folder at any depth. The rule is reported as `needs_review`, because
`AppData` is writable by the user. The destination glob is exact over the
whole value. `discord.com` matches only the bare domain; use `*.discord.com`
to match subdomains (`cdn.discord.com`; `gateway.discord.gg` is a different
suffix and needs its own pattern).

A non-matching event from the same binary but a different destination is **not**
tagged. This is the false-positive guard: the tag requires both identity fields.

### Channel + event ID

When no executable or destination exists (for example a routine operational
message):

```json
{
  "match": {
    "channel": "Microsoft-Windows-WindowsUpdateClient/Operational",
    "event_id": 19
  }
}
```

This is the weakest accepted identity, so prefer an image path or destination
when one is available.

---

## Creating a baseline from the UI

1. Open a finding or event and choose **Mark as benign…**.
2. The modal pre-fills the match from the anchor event (image path, channel,
   event ID, destination when present).
3. It calls the preview endpoint and shows
   `This rule would have matched N event(s) in the last 7 days`, with up to
   five samples.
4. Choose scope, expiry, and shadow period; the **note is required**.
   Switching Scope to **All computers** clears the optional computer-name
   pattern so the rule is not silently narrowed back to the anchor host. A
   pattern typed after the switch is explicit and is kept.
5. Creating the rule also tags the reviewed event/finding immediately.

The event log shows a `BENIGN · SHADOW` / `BENIGN · ACTIVE` /
`BENIGN · REVOKED` chip on tagged rows (rule name in the tooltip) and a
**Show benign** filter (`Yes` default, `No`, `Only`). Tagged rows are
de-emphasised, never hidden by default. Findings show the same chip and keep
their status tabs.

---

## API

All endpoints require the normal admin credential.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/benign-rules` | List rules with effective mode, match count, last match, expiry, and tagged-event count. |
| `POST /api/v1/benign-rules` | Create. Body: `{name, note, match, scope, computer, computer_match_explicit?, expires_in_days, shadow_days, tag_event_id?, tag_finding_id?}`. |
| `PATCH /api/v1/benign-rules/{id}` | `{enabled}`, `{expires_in_days}`, `{mode: "tag"}` (promote), `{mode: "shadow", shadow_days}` (7 days when omitted; `0` promotes), `{note}`, or `{match}` (re-validated with the creation safety rules), alone or combined. The name, scope and scoped computer cannot be changed; other keys are ignored. |
| `DELETE /api/v1/benign-rules/{id}` | Revoke: delete the rule row. Historical tags are kept, and keep the name and match of the rule's last version. |
| `GET /api/v1/benign-rules/{id}/versions` | Every version of the rule, oldest first, deleted rules included. |
| `POST /api/v1/benign-rules/preview` | `{match, scope, computer, lookback_days}` (default 7, at most 90 days) → `{matched, scanned, truncated, lookback_days, match, samples}`, with at most five samples; `truncated` is true once 100,000 candidate events have been scanned. Read-only. |
| `GET /api/v1/benign-rules/suggest?event_id=N` | Derive editable match fields for the modal. |

`POST` accepts `tag_event_id` and/or `tag_finding_id` to apply the tag to the
item the operator reviewed. Tagging uses `COALESCE`, so an existing benign tag
is never replaced. Findings that already exist for a tagged anchor event are
tagged too; LLM and manual findings created later inherit the anchor event's
tag at insert time. A finding of type `ioc` never gets a benign tag: one
raised at ingest or created through `POST /api/v1/findings` does not inherit
its event's tag, creating a rule skips the anchor event's IOC findings, and an
IOC finding given as `tag_finding_id` stays untagged while its event is
tagged. A baseline must not put a benign badge on a known-bad indicator.

`match_count` counts **ingest** matches. A one-off retro-tag applied while
creating a rule is not counted as an ingest match. The preview is
informational: creating a rule tags the reviewed anchor immediately, but it
does **not** retroactively tag the other historical matches it reported.

---

## Revoking and deleting

`DELETE /api/v1/benign-rules/{id}`:

* stops future matching immediately;
* removes the rule from the list and from future serialization lookups;
* **does not** clear `events.benign_rule_id` or `findings.benign_rule_id`;
* **does not** delete any event, finding, or evidence row;
* does not exempt tagged events from normal retention;
* leaves already-tagged rows showing `BENIGN · REVOKED` (the tag is
  historical; the rule metadata is gone).

To stop matching temporarily without losing the rule, disable it instead.
Disabling also preserves the rule row, note, and counters.

Re-creating a similar rule does **not** re-tag historical events. Only events
ingested while the rule is enabled and unexpired are tagged automatically.

---

## Schema migration

`init_db()` runs the benign migration on every startup:

* creates `benign_rules` if missing;
* adds nullable `benign_rule_id` to `events` and `findings` if missing;
* creates `idx_events_benign_rule_id`, `idx_findings_benign_rule_id`, and the
  rule lookup indexes.

It is idempotent and safe to run repeatedly. Existing rows keep
`benign_rule_id = NULL`, which means "not tagged".

---

## Versions

Every change to a rule appends a full snapshot of it to `benign_rule_versions`,
append-only and hash-chained like the finding history (see
[`CONFIGURATION.md`](CONFIGURATION.md), "Triage history"). The version number
rises only when what the rule matches may have changed: on creation, a new
`match`, and a `reconciled` difference (a change an older build or a direct
database edit made, recorded when this release next starts or changes the
rule). Toggles, promotion, re-shadowing, expiry and note changes keep the
number, so events tagged by the same criteria carry the same version.

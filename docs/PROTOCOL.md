# Communication Protocol

For current Foundation firmware use the [UNLOCK-V4 contract](#foundation-normal-unlock-v4)
and [device events](V07_DEVICE_EVENTS.md). Earlier M5/M6 and dev1/dev2
descriptions below document their respective releases.

For v0.8.0-dev4, see [snapshot release and receipt admission](#snapshot-release-and-receipt-admission).

The M6 [ADMIN-V1 lifecycle pass](M6_ADMIN_LIFECYCLE.md) implements the strict
operation-specific administrative challenge/proof domain, verified mutations,
independent disabled-device maintenance and narrow current-authority USB recovery.
These are separate from READINESS and do not expose an operational unlock path.

The M6 [channel/journal foundation](M6_CHANNELS_JOURNAL.md) defines CONFIG-V4,
epoch-aware journal reads/events and internal ACK-V2. CONFIG/ACK administrative
transports remain disabled; M5 wire formats below are not silently reinterpreted.

M6/v0.6.0 normal/recovery images use [READINESS-V1 and DIAGNOSTICS-V1](M6_READINESS_DIAGNOSTICS.md)
for connection-bound authenticated readiness, minimal pre-authentication identity,
READY-only diagnostics/journal reads and physical LED semantics. This supersedes
the experimental M5 status/admission assumptions below for M6. The new exchange
does not enable lock commands or add a policy-enable transition.

Acceptance boundary: M10 production passed the operator's esptool factory
installation, USB Improv commissioning, USB-staged/button-gated ENROLL-V1 proof,
and separate both-slot app replacement. Enrollment and automatic retrieval of
three journal records remained available after replacement. Browser-native
flashing is not accepted. CONFIG-V3 updates, JOURNAL-ACK-V1, circular wrap/recovery
and explicit zero-timeout unlocks remain offline-verified, not newly physically
accepted by M10. Earlier signed-channel acceptance remains separate. See
[STATUS.md](STATUS.md) for identities, channel equivalence and qualifications.

All active hardware identifiers are purpose-neutral: `lock_1`, `lock_2`, and
`sensor_1` through `sensor_4`. The canonical hardware always exposes all six.

## Status and live events

`GET /api/v1/status` returns current device, build, Wi-Fi, journal, lock,
sensor, and arbiter state with `Cache-Control: no-store`. `GET /api/v1/ws`
upgrades to WebSocket and supports at most four current clients. A successful
handshake receives the same state as a `welcome` object.

Each `locks` member reports inactive/active state, paired `sensor_id`, `sensor_required`, and
operation state. Each `sensors` member reports physical state, monitoring,
alarm, silence, and unexpected-opening state. Physical state remains visible
when monitoring is disabled.

New live journal records have this shape:

```json
{"type":"event","device_id":"keyvalet-a1b2c3","sequence":43,"event":"SENSOR_OPEN","sensor_id":"sensor_1","uptime_ms":123456,"utc_valid":true,"utc_s":1793476800,"flags":1,"detail":1}
```

Active firmware emits `SENSOR_OPEN` (54), `SENSOR_CLOSED` (55),
`SENSOR_UNEXPECTED_OPEN` (56), `SENSOR_ALARM` (57),
`SENSOR_ALARM_SILENCED` (58), and target-identified
`LOCK_UNLOCK_AUTHORIZED` (48). `detail` is the one-based channel number.
Other current event types are `DEVICE_BOOT` (1), `HEARTBEAT` (2),
`ENROLLMENT_ACCEPTED` (31), and `CONFIG_UPDATED` (32). Historical channel-specific
event names and translations have been removed. Numeric IDs need not be
contiguous; no obsolete identifier is an alias for a current one.

The journal, not WebSocket delivery, is authoritative. Live delivery never
advances the durable synchronization cursor.

## Journal synchronization

Every `welcome` and status object includes `journal_sync` with
`protocol_version`, `oldest_available_sequence`, `latest_available_sequence`,
`highest_produced_sequence`, `acknowledged_sequence`, `unsynchronized_records`,
`unrecoverable_gap`, exact first-missing-interval bounds, `max_batch_size`, and
`available`. This announces
work but does not transmit the backlog.

Read-only retrieval uses:

```json
{"type":"journal_get","protocol_version":1,"request_id":"local-uuid","from_sequence":41,"limit":8}
```

`limit` is 1–8. A `journal_batch` echoes the request and device IDs and returns
`requested_from_sequence`, `next_sequence`, `returned_count`, `more`, a `gap`
object, ascending `records`, and the oldest/latest available and highest
produced sequences from the same storage snapshot. Each record includes device ID, durable
sequence, numeric and named event identity, uptime, nullable UTC, flags, detail,
and the unchanged 12-byte metadata as lowercase hex. Repeating a request is an
idempotent read. At most 16 retained physical positions are examined per request.
Overwritten prefixes use the RAM index and return their full contiguous missing
range without reading discarded flash. A gap-only batch with zero records is
valid; continue from `next_sequence` while `more` is true. Repeated reads do not
mutate storage, but records overwritten between requests cannot be retransmitted.

A state-changing acknowledgment has `type: "journal_ack"`, protocol version 1,
device ID, action `JOURNAL_ACK`, `highest_contiguous_sequence`, and the standard
operation ID, nonce, issue/expiry, and signature fields. Exact signed UTF-8 is:

```text
KEYVALET-JOURNAL-ACK-V1
<device_id>
JOURNAL_ACK
<highest_contiguous_sequence decimal>
<operation_id>
<nonce_hex>
<issued_at_utc_s>
<expires_at_utc_s>
```

Every line ends with LF. The enrolled operational authority, UTC rules, and
durable replay store are shared with other signed commands. After successful
authentication, firmware commits a CRC-protected cursor in the `keyvalet_sync`
NVS namespace before returning `ACKNOWLEDGED`. A signed cursor at or below the
stored cursor returns `ALREADY_ACKNOWLEDGED`; a cursor beyond the produced
journal is rejected. Cursor advancement does not append a journal record.
An ambiguous cursor persistence error disables further acknowledgment writes
until reboot recovery, so a stale RAM value cannot move durable state backward.

If an unacknowledged physical slot is unavailable, metadata sets
`unrecoverable_gap` and retrieval reports explicit missing bounds. Surviving
records remain retrievable. The authority may acknowledge beyond a gap only
after TowneCore durably records that loss. KeyValet cannot prove remote
durability: production integration must durably store, deduplicate, determine
the contiguous cursor, sign the acknowledgment, and forward it.

Storage reclaims the oldest 4 KiB sector when full. Missing sequences include
overwritten records and non-erased interrupted/corrupt records; no events are
fabricated. For cursor 100 and oldest survivor 151, metadata and retrieval
report missing 101–150. Multiple disjoint losses are returned one interval per
batch. A fully acknowledged journal has no unacknowledged gap, even if older
acknowledged records have been reclaimed. Bounds are zero when no record
survives; `highest_produced_sequence` preserves consumed sequence accounting.
An unfilled sector tail is never treated as produced history. The reference
console exports loss ranges alongside records for explicit operator persistence.

## Enrollment

All signatures are ECDSA P-256 over SHA-256. Public keys are 65-byte
uncompressed SEC1 points encoded as 130 lowercase hex characters. Signatures
are fixed-width 64-byte `r || s` encoded as 128 lowercase hex characters.
Nonces and challenges are 32-byte lowercase hex.

First use requires the exact intended operational public key to be temporarily
staged over protected USB. There is no compiled enrollment root or root-signature
fallback in either build. USB establishes key intent, the button establishes
physical participation, and `ENROLL-V1` proves possession of that key's private
counterpart. Previously persisted valid trust remains readable unchanged.

### Protected USB key staging (KeyValet RPC `0x81`)

Uses the existing Improv framing/RPC envelope, explicitly **not a standard
Improv operation**. Type `0x03` payload is command `0x81`, data length `131`,
string length `130`, then 130 lowercase ASCII hex characters (65-byte
uncompressed SEC1 P-256 point starting `04`). Validate exact lengths, no NUL,
hex encoding and actual curve membership. No private key is accepted or needed.

On success, type `0x02` error 0 precedes a type `0x04` RPC `0x81` result with
exactly three strings: `STAGED`, lowercase SHA-256 of the **65 decoded public-key
bytes**, and remaining monotonic lifetime in decimal seconds (1–300, rounded
up). Compare the digest to the backend's intended key. Bad framing, invalid key,
busy/different candidate, enrolled or unavailable security returns error 1;
never interpret a transport write receipt as success.

Staging is RAM-only and permitted only before first enrollment. There is one
candidate. Repeating the same USB key is idempotent without extending its
deadline; a different one is rejected. A staged key lasts at most five minutes,
and clears on reboot, expiry, successful or failed proof, physical pairing
cancellation/expiry. Staging may precede or follow the five-second button hold;
it does not open the existing ten-minute pairing window itself. Expired state
is cleared by the existing controller/security polling or on the next request.
An unsuccessful preflight (`enroll_begin` without a button/window) does not
consume the staged key. There is no network operation that can stage a key,
persist trust directly or replace an enrolled authority.

### WebSocket challenge and proof

Within both the live staged-key lifetime and physical window, send exactly:

```json
{"type":"enroll_begin"}
```

Response fields are `type:"enrollment_challenge"`, `device_id`, 64-character
lowercase `challenge`, and integer `expires_in_s`. It is a new random 32-byte
challenge whose monotonic lifetime is clamped by the remaining staged-key and
physical-window deadlines (never more than 300 seconds). The returned seconds
are rounded up, not a new extension of the deadline. A competing begin is
rejected without replacing a live challenge. It is not bound to a particular
WebSocket descriptor; proof remains bound to device, challenge and USB key.

The backend signs with the staged operational **private** key this exact UTF-8
form, including the final LF. No root delegation is involved:

```text
KEYVALET-ENROLL-V1
<device_id>
<challenge_hex>
<operational_public_key_hex>
ENROLL_FIRST
<expires_at_utc_s>
```

Relay the resulting fields:

```json
{"type":"enroll_complete","challenge":"<64 lowercase hex>","operational_public_key":"<130 lowercase hex>","expires_at":1800000060,"signature":"<128 lowercase hex r||s>"}
```

No explicit device-ID field is consumed in this completion message: firmware
derives its own ID for canonicalization. UTC must be valid; integer `expires_at`
must be between device UTC now and now+300 inclusive. Use a short expiry within
the reported remaining lifetime; the monotonic challenge/key/window deadlines
apply independently. The reference signer uses at most 60 seconds. Signatures
are not interchangeable with operational command canonicalizations.

Only the exact USB key and live challenge may pass. Signature verification and
first-use trust commit are serialized; one completion can succeed. The unchanged
104-byte `trust_v1` NVS blob is committed before
`{"type":"command_result","accepted":true,"code":"ENROLLED"}`. Success clears
candidate, challenge and physical window. The handler attempts an
`ENROLLMENT_ACCEPTED` journal append afterwards; a journal failure is logged but
does not undo an already durable enrollment. Refresh status to see `enrolled`.

Enrollment failures return `command_result`, `accepted:false`, no operation ID:

| Code | Meaning / retry |
| --- | --- |
| `MALFORMED` | Missing/invalid JSON completion fields; clears candidate/challenge and closes physical window |
| `ESP_ERR_INVALID_STATE` | Not ready/already enrolled, missing/expired stage/window/challenge, competing begin or substituted key |
| `ESP_ERR_INVALID_ARG` | Bad hex/length, unavailable UTC or signed expiry outside allowed bounds |
| `ESP_ERR_INVALID_RESPONSE` | Invalid ECDSA proof |
| `ESP_ERR_TIMEOUT` | Challenge expired during proof verification |
| Other ESP error | Storage/internal failure; do not assume enrollment succeeded |

A failed completion clears the temporary candidate/challenge, not persisted
trust. Re-stage through USB before another proof; the physical window may remain
open except after malformed completion/cancellation/expiry. A competing begin
retains the live transaction. An attacker can cause denial of service by
consuming a challenge or submitting invalid completion, but cannot substitute
its key or acquire the intended private key. After ambiguous NVS set/commit
failure, further enrollment/authorization fails closed until reboot reloads
actual durable trust. Do not automatically erase or overwrite uncertain state.

An enrolled device rejects staging/begin/complete; no in-place authority rotation
or reset API exists. Operational commands still verify only the persisted key.
See [TowneCore handoff](TOWNECORE_INTEGRATION_V1.md) for ownership, identity/history
limits, browser constraints and future recovery responsibilities.

## Signed targeted unlock

The only unlock request has `type: "unlock"`, `protocol_version: 2`,
`device_id`, `action: "UNLOCK"`, `lock_id`, operation ID, nonce, issue/expiry
times, and signature. `lock_id` is exactly `lock_1` or `lock_2`.
`door_open_timeout_s` is optional. Omission uses the persistent default; explicit
integer `0` disables this operation's authorized-opening reminder; integers
5–3600 select seconds. Values 1–4, negative, fractional, string and boolean values
are invalid. Persistent defaults remain 5–3600 seconds.

The signed canonical form is:

```text
KEYVALET-UNLOCK-V2
<device_id>
UNLOCK
<lock_id>
<door_open_timeout_s decimal including 0, or DEFAULT when omitted>
<operation_id>
<nonce_hex>
<issued_at_utc_s>
<expires_at_utc_s>
```

Every line ends with LF. Omission snapshots the persisted default for this
operation; a supplied positive timeout is temporary and starts when the paired
sensor opens. Explicit zero signs the line `0`, not `DEFAULT`; zero disables
only that reminder, never a required sensor prerequisite or urgent alarm policy.
The controller reserves the target guard and shared arbiter before
consuming replay state. Durable replay and `LOCK_UNLOCK_AUTHORIZED` journal
acceptance precede the pulse. Failure cancels the reservation without delayed
actuation.

By default each lock requires its fixed paired sensor known CLOSED. Signed
administrative configuration may set `locks.<lock_id>.sensor_required: false`.
That permits sensor-independent actuation with an OPEN/unknown/uninstalled input.
The operation guard is released at successful pulse start, with no paired-door
timer or OPEN/CLOSED lifecycle; the shared arbiter still enforces the finite pulse
and recovery interval. Zero, positive and omitted timeouts are accepted but do
not create a door reminder for a sensor-independent lock. A monitored input
opening in this mode is still unexpected and urgent. An unlock request cannot
change the persistent dependency; only signed configuration can do so.

The pre-v1 purpose-named unlock request and its signature format are not
accepted.

## Signed configuration

`GET /api/v1/config` returns protocol version 3, storage schema version 4,
revision, default door-open timeout, both lock dependency flags and all four
sensor monitoring flags. The canonical default configuration is:

```json
{"protocol_version":3,"schema_version":4,"revision":1,"default_door_open_timeout_s":90,"locks":{"lock_1":{"sensor_required":true},"lock_2":{"sensor_required":true}},"sensors":{"sensor_1":{"monitoring_enabled":true},"sensor_2":{"monitoring_enabled":false},"sensor_3":{"monitoring_enabled":true},"sensor_4":{"monitoring_enabled":true}}}
```

`PATCH /api/v1/config` requires protocol version 3, device ID, action
`UPDATE_CONFIG`, expected revision, complete `locks` and `sensors` objects,
replay/time fields, and signature. All six flags must be JSON booleans.

The canonical form is:

```text
KEYVALET-CONFIG-V3
<device_id>
UPDATE_CONFIG
<operation_id>
<nonce_hex>
<issued_at_utc_s>
<expires_at_utc_s>
<expected_revision>
<default_door_open_timeout_s>
2
lock_1.sensor_required=<0 or 1>
lock_2.sensor_required=<0 or 1>
4
sensor_1=<0 or 1>
sensor_2=<0 or 1>
sensor_3=<0 or 1>
sensor_4=<0 or 1>
```

Every line ends with LF. Timeout bounds are 5–3600 seconds. The complete-state
update uses compare-and-swap revision semantics and is committed to NVS before
live application and response. CONFIG-V3 replaces earlier development signatures:
there is no CONFIG-V1/V2 reader, signature fallback or migration. The version
increment explicitly binds the new security-relevant dependencies. UNLOCK-V2,
ENROLL-V1, JOURNAL-ACK-V1 and the `/api/v1/` route namespace remain current.
All four sensor entries must be present, but any or all may specify
`monitoring_enabled: false`. This describes the complete configuration of the
available capacity, not four required installed/connected/CLOSED sensors. The
signer and console validate entry completeness and boolean values, not physical
population. Unused inputs remain visible in telemetry without generating alarms
when monitoring is disabled. An unused lock does not block the other lock;
target-specific authorization is mandatory, and the target's own known-CLOSED
paired-sensor guard applies whenever `sensor_required` is true. Monitoring=false
does not bypass that guard. There is no lock-level enable/discovery setting.

Changing a dependency invalidates that lock's previous door bookkeeping and any
not-yet-actuated controller reservation. A previously started finite hardware
pulse/recovery is not altered. Ordinary reminders are cleared on that change;
independently monitored urgent alarms remain. Closing a paired door completes
its authorized-opening window; a subsequent opening needs a new authorization
to be expected. A settings persistence error disables further writes until
reboot reloads durable state, avoiding a stale-RAM CAS after an ambiguous commit.

Per-operation overrides and opening guards are volatile, as before. Reboot
starts normal input initialization using persisted configuration; an operation's
zero or positive temporary override is not a new persisted settings value.
Following a settings persistence error, live settings remain the last accepted
RAM values until reboot loads whichever blob actually became durable. Treat the
failed administrative response as uncertain and reload before proceeding.

## Replay and transport security

Unlock, configuration, and journal acknowledgment share a durable 160-entry replay ring. Each accepted
identity stores separate 128-bit SHA-256 truncations of operation ID and nonce;
reuse of either is rejected. Signed lifetime is at most 120 seconds with at
most 15 seconds future issue skew. Invalid time, trust, target, action,
signature, replay state, or persistence fails closed.

The existing replay window also requires **strictly increasing device UTC
acceptance seconds**, shared across unlock/configuration/ACK. Two otherwise
distinct valid signed operations in the same device UTC second cannot both
consume replay state; the later one returns a time/replay failure. A clock
rollback similarly blocks acceptance until it advances past the stored value.
Changing `issued_at` does not bypass this check on actual device acceptance time.
TowneCore must serialize/cadence signed mutations and retry within validity
bounds; M10 does not change this accepted replay policy.

M11C replaces cleartext with HTTPS/WSS on port 443 at the commissioned hostname.
No port-80 listener or certificate-warning bypass exists in either variant.
The application messages/signatures above are unchanged. TLS authenticates the
server and protects transport; it does not replace signed capabilities or
authenticate a staff user to KeyValet. Safari/Chrome four-client acceptance is
recorded in STATUS; broader browser/OS/PWA qualification remains pending.

Both HTTPS requests and WSS admission require an exact non-null Origin from the
active USB-provisioned list. Absent, literal `null`, malformed/oversized and
unlisted Origins fail closed. At most three canonical Origins are provisioned:
HTTPS DNS origins without path, query, credentials or default `:443`, or the
explicit localhost test origins `http://localhost:8765` and
`http://127.0.0.1:8765`. Localhost is never implicitly enabled. Native clients
must also send a provisioned Origin; Origin is not cryptographic authentication.
The reference console uses HTTPS/WSS to the entered commissioned hostname while
its signing helper may remain on localhost. No firmware development exception
or insecure client verification flag is needed.

Four WSS clients remain fixed; a fifth socket permits short HTTPS overlap.
Admission never evicts a healthy WSS client. The server sends empty PING every
15 seconds and closes clients without any received frame for 60 seconds;
browsers automatically PONG. Non-WSS idle sessions are reclaimed on that sweep.
Handshake timeout is 3 seconds, send/receive timeout 2 seconds; TCP keepalive
also applies. Physical commands are never retried automatically after a close.

Status/welcome additionally expose `device_uid` (full station MAC, distinct from
the unchanged short operational `device_id`), `ssid`, `wifi_available`,
`enrollment_available`, `websocket_max_clients:4`, `tls` and `resources`.
`tls` contains `state`, `ready`, `listening`, `hostname`, `generation`,
`certificate_expires_at`, `candidate_available`, `activation`, and
`maintenance_state:"NOT_IMPLEMENTED"`. Expiration is the earliest supplied-chain
expiration. States distinguish UNAVAILABLE, UNCOMMISSIONED, STORAGE_UNCERTAIN,
CLOCK_REQUIRED, NOT_YET_VALID, EXPIRED and READY. `ready` describes date-valid
active material; `listening` describes the actual listener. A storage error can
leave a valid existing identity ready while writes are inhibited.
`resources` contains byte-valued free/minimum/largest heap and HTTPS/worker
stack margins, current/created/closed TLS sessions and TLS error counts.
These counters are instrumentation, not hardware attestation or capacity proof.

## Diagnostic USB protocol

Both variants expose the standard Improv Serial Wi-Fi provisioning protocol on
native USB. It supports device info, state, scan, credentials and connection URL;
the standard optional network-state query is also implemented. A read-only
KeyValet RPC `0x80` returns exactly
`["NETWORK-USB-V1", full_uid, connection_state, current_ssid, assigned_ipv4]`.
IPv4 is empty unless the live station interface has a current accepted address;
SSID is empty unless actually associated. The exact states, identity checks and
bounded polling are specified in [M6_USB_NETWORK_STATUS.md](M6_USB_NETWORK_STATUS.md).
This extension uses existing framing and does not change standard RPCs or
reinterpret their URL fields. The historical protected USB `0x81` public-key
staging and legacy enrollment operations are denied in M6; use the separate
USB FRESH ceremony documented in [M6_FACTORY_ENROLLMENT.md](M6_FACTORY_ENROLLMENT.md).
This interface never exposes lock actuation, policy changes, journal mutation,
password retrieval or firmware-installation commands. See
[WIFI_PROVISIONING.md](WIFI_PROVISIONING.md) for framing, limits and recovery.

## Protected USB TLS RPC `0x82` — implemented in both variants

This KeyValet-specific operation reuses the existing receiver and vendor RPC
framing, not standard Improv command semantics. RPC data is binary. An incoming
type-3 frame payload is `[0x82, data_length, action, action_data...]`; outer
Improv lengths/checksum remain unchanged. Successful type-4 results use ordinary
length-prefixed UTF-8 strings. Rejection produces Improv error 1. No private
key, operational signature or password is ever returned.

| Action | Binary action data | Result / meaning |
| --- | --- | --- |
| `0` | none | `[tls_state, CANDIDATE/NO_CANDIDATE, activation_state]` |
| `1` | kind u8, total u16-LE, SHA-256[32] | `[OK]`; begin one transfer, replacing any volatile incomplete transfer |
| `2` | offset u16-LE, 1–220 bytes | `[OK]`; strictly sequential, no gaps/overlaps |
| `3` | none | `[OK]` only after full length/hash verification and durable candidate preparation/installation |
| `4` | object u8, offset u16-LE | `[total_decimal, offset_decimal, lowercase_hex_chunk]`; at most 100 decoded bytes |
| `5` | none | `[PENDING]`; queue activation, not proof of completion; query status |
| `6` | none | `[OK]`; discard volatile transfer/export only |
| `7` | none | `[OK]`; discard inactive candidate, never active identity |
| `8` | UTC seconds u64-LE | `[OK]`; physically authorized clock input, 2026-01-01 through 2100-01-01 |

Transfer kind 1 is canonical ASCII JSON, at most 1024 bytes, exactly
`{"hostname":"assigned.public.name","origins":["https://staff.example.com"],"rotate_key":false}`.
The example domains are placeholders, not firmware defaults. One to three
distinct Origins are required; strings may not contain JSON escape sequences.
Names must be lowercase DNS names, at most 253 bytes, without wildcard, terminal
dot, IP literal or `.local`. False preserves an existing candidate/current key
or creates the initial key; true explicitly creates a replacement P-256 key.
Wi-Fi must be connected for the guaranteed RF entropy source. Configuration
prepares a candidate; it does not immediately change the live hostname/Origins.

Transfer kind 2 is leaf-first PEM certificate plus CA chain, at most 6144 bytes
and four certificates; NULs are rejected. One transfer has a fixed 30-second
lifetime from begin, including interruption; reboot/abort clears it. Length,
hash, order or timeout failure cannot activate or partially install a chain.

Read objects: 1 candidate CSR PEM, 2 candidate SEC1 public point (130 lowercase
hex characters), 3 JSON TLS status, 4 active CSR, 5 active SEC1 public point.
Offset zero creates an export snapshot; subsequent offsets read that snapshot.
The status JSON includes device ID/UID, active hostname/Origins/generation,
readiness/candidate/expiration, activation, `usb_stack_free_bytes` and deferred maintenance state.
No export includes private material. Keep one USB transaction owner.

Activation states are IDLE, PENDING, ACTIVATED or FAILED. Query after an uncertain
response/disconnect. PENDING inhibits other TLS mutations until the worker
finishes; it waits for ACTIVE/RESERVED operations before safely restarting HTTPS.
ACTIVATED means the selector committed, not a browser's TLS trust verdict.
An expired/invalid candidate is rejected without replacing the active identity.
After ambiguous storage failure reboot reloads durable truth before another
write. See STORAGE for corrupt-store recovery and FACTORY_INSTALLATION for the
separate partition transition.

UTC action 8 is USB-only and reuses existing UTC validity. Unauthenticated SNTP
remains the normal policy; USB time is physical authorization, not authenticated
network time. Invalid/missing UTC or expired certificates do not enable fallback
transport. No LAN clock mutation, signature timestamp change or replay reset is
introduced. Standard Improv connection results contain a commissioned HTTPS URL
only when TLS is ready and the URL fits one standard result; otherwise no URL.

Diagnostic builds accept exact allowlisted `KVTEST` commands for finite Lock 1
or Lock 2 pulses, chirp, LED, status, safe reboot, and bounded read-only journal
inspection. Production omits the parser. Neither build exposes arbitrary GPIO,
flash erase, unsigned journal acknowledgment, or OTA commands.
## Signed journal batches and READY-preserving ACK

Both v0.8.0-dev5 images advertise `welcome.capabilities.journal_batch_signature_v1`
and `ack_preserves_ready_v1` as true. Require the approved firmware identity
and both flags for automatic synchronization. The flags grant no privileges.
The existing authenticated READY or same-session signed VERIFY_STATE lease
permits a read. Recovery supports maintenance reads only. Neither read path
authorizes an ACK.

Send exactly these fields over WSS. Use a fresh 16-byte lowercase hex request
ID and the bound 16-byte lowercase hex journal epoch. The positive cursor
accepts canonical unsigned decimal text through uint64 or a safe JSON integer
through 9007199254740991. The numeric limit is 1–8.

```json
{"type":"journal_get","protocol_version":2,"request_id":"0123456789abcdef0123456789abcdef","journal_epoch":"1234567890abcdef1234567890abcdef","from_sequence":"873","limit":8}
```

Every successful Foundation `journal_batch` v2 adds `requested_limit` (number)
and `batch_signature` (128 lowercase hex digits). The device checks the epoch
and copies the records, gap and boundaries under one journal lock. It releases
that lock before signing. A later append or rollover cannot change this copy.
The active commissioned TLS key signs SHA-256 of the following ASCII bytes with
ECDSA P-256. The signature is 32-byte big-endian r followed by 32-byte
big-endian s. No key, digest, records or gap can be supplied for signing.
Failure returns an error, including `JOURNAL_EVIDENCE_UNAVAILABLE` for signing
failure. There is no unsigned success fallback.

Use one ASCII space between fields, LF after **every** line including the last,
no BOM, no trailing spaces and no terminating NUL. Substitute the indicated
response values. Use shortest decimal integers, 0/1 for booleans, literal
`null` for absent UTC and lowercase hex for bytes. The last line repeats
once per record, in array order, and is absent for zero records.

```text
KEYVALET-JOURNAL-BATCH-V1
device_uid
journal_epoch
request_id
requested_from_sequence requested_limit next_sequence returned_count more
oldest_available_sequence latest_available_sequence highest_produced_sequence
gap.exists gap.start_sequence gap.end_sequence
sequence event_schema_version event_id event uptime_ms utc_s flags detail metadata_hex
```

The domain fixes `type=journal_batch` and `protocol_version=2`. Require
the exact existing v2 fields plus the two additions, no duplicates or unknown
fields. The top-level and every record's `device_id` must equal `keyvalet-`
plus the last six hex digits of the signed full UID. Require schema 1 and the
documented ID/name pairing, uint16 flags, uint32 detail, 12-byte metadata
and safe integer UTC exactly when flag bit 0 is set. Sequence, boundary,
gap and uptime values remain decimal strings. Check the request ID, limit,
epoch, full UID and starting cursor against the intended request.

Verify the signature **on the backend before authoritative persistence** using
the current commissioned public key pinned to the accepted installation,
generation and TLS SPKI. Never use a browser-provided verification key or
trust a browser verification result. Check the fresh signed state and durable
head. Require contiguous coverage of `[requested_from_sequence,next_sequence)`
by the ordered records and at most one inclusive gap. A missing gap has two
zero endpoints. Check count against the array and limit, and `more` against
`next_sequence <= highest_produced_sequence`. The limit bounds records, so
a retired gap may span more sequences. Stop for reconciliation if the result
crosses the authorized synchronization bound. A gap-only batch is evidence.
An empty, gap-free read at produced + 1 advances nothing. A repeated read may
have different boundaries or signature. Deduplicate by committed sequence
coverage, never by signature bytes.

Persist the full signed batch and chain link, verify readback, then authorize
only the durable contiguous prefix through existing signed ADMIN
`ACK_JOURNAL_V2`. Bind the exact prior cursor, epoch, target and stored
evidence digest. Refresh VERIFY_STATE as needed and release each verified
receipt before the next proof. Successful healthy ACK leaves existing READY
contexts, expiry, LED and opening authority intact. It neither grants nor
renews READY. An uncertain outcome or unhealthy storage revokes access.
Inspect fresh signed state and reconcile the original intent before proceeding.
Never replay a lost proof. Preserve historical unsigned evidence with its
original provenance. A later signed ACK cannot authenticate those old records.

## Snapshot release and receipt admission

Both dev4 roles advertise `welcome.capabilities.snapshot_release_v1: true`
on WSS protocol 1. Require the approved image and this capability before
using the new operations. The flag grants no privilege. Four WSS connections
share two 8192-byte diagnostic slots and one separate 1536-byte ADMIN receipt
buffer. Recovery retains its existing operational restrictions.

Use the same authenticated connection throughout. Request IDs, snapshot IDs
and operation IDs below stand for 32 lowercase hex digits each. Send fresh
request IDs. The only allowed fields are those shown. Release after complete
readback and verification, before the next acquisition or ADMIN proof.

```json
{"type":"diagnostics_release","protocol_version":1,"request_id":"<request>","snapshot_id":"<snapshot>"}
{"type":"admin_diagnostics_release","protocol_version":1,"request_id":"<request>","snapshot_id":"<snapshot>"}
{"type":"admin_receipt_release","protocol_version":1,"request_id":"<request>","operation_id":"<operation>","snapshot_id":"<snapshot>"}
```

The corresponding successful replies echo the request and snapshot IDs.
For administrative diagnostics the returned operation ID is the lease ID
from `admin_diagnostics_snapshot`. For a receipt it is the original proof's
operation ID. Verify all fields before proceeding.

```json
{"type":"diagnostics_result","protocol_version":1,"request_id":"<request>","snapshot_id":"<snapshot>","accepted":true,"code":"RELEASED"}
{"type":"admin_result","protocol_version":1,"request_id":"<request>","operation_id":"<lease>","snapshot_id":"<snapshot>","accepted":true,"code":"RELEASED"}
{"type":"admin_result","protocol_version":1,"request_id":"<request>","operation_id":"<operation>","snapshot_id":"<snapshot>","accepted":true,"code":"RELEASED"}
```

Operational diagnostics require live READY and the same session and
authorization ID. A renewal retaining that ID preserves the outstanding
snapshot. A changed ID invalidates the old one. Administrative diagnostics
require the current signed VERIFY lease, session and lifecycle. A successful
new VERIFY invalidates only the previous maintenance lease's diagnostics.
Receipt access requires the original signed ADMIN operation, session and
snapshot ID, even after disablement or deauthorization. Releasing the receipt
leaves the maintenance lease intact. The protected Recovery USB transport
also accepts the two ADMIN release messages within its existing session.

Reads remain repeatable, bounded to 512 bytes and do not extend the 30-second
monotonic lifetime. Expiry is inclusive at 30 seconds. Disconnect clears
owned RAM. A stale release cannot clear a replacement. Release is read-only
with respect to persistent state, replay, policy and journal.

Errors use the existing `diagnostics_result` or `admin_result` with
`accepted:false`, request ID and code. ADMIN errors also carry `operation_id`
(empty before proof identification). No release error returns snapshot bytes.
Preserve the exact code for diagnostics.

| Code | Meaning |
| --- | --- |
| `BUSY` / `SNAPSHOT_OUTSTANDING` | Both diagnostic slots occupied / this owner already holds one |
| `RECEIPT_BUSY` / `RECEIPT_OUTSTANDING` | Another session / this session holds the single receipt |
| `RECEIPT_UNAVAILABLE` | Receipt ID allocation or VERIFY signing failed |
| `NOT_AUTHORIZED` / `MAINTENANCE_AUTHORIZATION_REQUIRED` | Wrong owner or missing live authorization |
| `SNAPSHOT_EXPIRED_OR_UNKNOWN` | Unknown, released or expired ID |
| `MALFORMED` / `INVALID_RANGE` / `UNAVAILABLE` | Invalid frame, invalid read range or diagnostic capture failure |

After proof validation the ADMIN mutex reserves the receipt before durable
intent, replay consumption or execution. Contention rejects the proof before
mutation. The challenge is consumed. Resolve capacity and obtain a fresh
challenge for any separately authorized attempt. A lost reply or failed
post-mutation signature still requires reconciliation. Never repeat a mutation
because a read or release failed.

TowneCore must release every verified receipt, including VERIFY_STATE and
each mutation, before sending another proof on a reused socket. Verify the
exact bytes, digest, signed identity and operation binding first. Retain the
verified evidence for backend reconciliation. Release diagnostics after
digest and state validation on both initial acquisition and renewal. Keep
event buffering and the existing request correlation active during release.
Older firmware lacks this capability. The legacy wire path stays gated by
the approved image. For the coordinated upgrade see [OTA](V07_DUAL_IMAGE_OTA.md).

## Foundation Normal UNLOCK-V4

The protocol-1 WSS welcome advertises `capabilities.unlock_v4: true` on Normal
and false on Recovery. Require true and an approved firmware identity before
signing. The capability describes support. The device still requires an
enabled lifecycle, an approved target and a fresh operational READY lease.
Normal accepts only unlock protocol 4. Recovery rejects unlock. The published
dev1/dev2 clients and images require a coordinated upgrade. Never retry with
another version. READY-V1, ADMIN, event transport and journal storage retain
their own versions.

Send exactly these JSON members over the authenticated READY socket.

```json
{
  "type": "unlock",
  "protocol_version": 4,
  "device_id": "keyvalet-001122334455",
  "action": "UNLOCK",
  "lock_id": "lock_2",
  "expected_open_s": 60,
  "operation_id": "55555555555555555555555555555555",
  "nonce": "6666666666666666666666666666666666666666666666666666666666666666",
  "issued_at": 100,
  "expires_at": 160,
  "lifecycle_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "ready_context_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
  "signature": "<128 lowercase hex characters>"
}
```

The sole optional member is `door_open_timeout_s`. Use integer JSON numbers.
The signed `expected_open_s` is mandatory on every lock, 1–120 inclusive.
TowneCore should initially request 60 for either scanning workflow. Omission,
zero, fractions, out-of-range values, extra and duplicate fields fail closed.
The reminder accepts omitted (persistent default), 0 (suppress) or 5–3600.
The two durations are independent.

Sign these exact UTF-8 lines with LF after every line including the last.
Use canonical decimal integers and lowercase hexadecimal. The following
vector uses the sample values above with the reminder omitted.

```text
KEYVALET-UNLOCK-V4
keyvalet-001122334455
1111111111111111111111111111111111111111111111111111111111111111
2222222222222222222222222222222222222222222222222222222222222222
UNLOCK
lock_2
60
DEFAULT
55555555555555555555555555555555
6666666666666666666666666666666666666666666666666666666666666666
100
160
```

Replace DEFAULT with the explicit reminder seconds, including 0, when supplied.
Use SHA-256 and raw P-256 `r || s` with the current active authority. Copy both
hashes from the latest accepted READY result on this socket. The lifecycle hash
covers the canonical 512-byte lifecycle record. The context hash covers the
canonical READY-V1 proof through its final LF, excluding its signature.
Renewal replaces this context even with the same authorization ID. A different
connection cannot use it. The existing [dispatch and replay requirements](#v080-dev1-operational-revision)
apply, including strict UTC expiry at commit, 120 s maximum command lifetime,
15 s future skew and one durable acceptance per increasing UTC second shared
with ADMIN. Use a fresh operation ID and nonce. Never automatically retry an
uncertain result.

Successful response (example reference 42)

```json
{"type":"command_result","operation_id":"55555555555555555555555555555555","lock_id":"lock_2","accepted":true,"code":"PULSE_STARTED","operation_ref":42}
```

The nonzero unsigned 32-bit `operation_ref` is unique within this boot. A
rejection omits it. If the device cannot allocate the reference and queue its
ID fragments, dispatch stops before reservation. A lost reply leaves the
outcome uncertain. A successful reply establishes pulse start only.

For a required reed, the shared deadline is successful pulse-start uptime
plus `expected_open_s * 1000` ms. The first non-initial, debounced OPEN
observed from start through that deadline inclusive consumes the allowance.
Processing delay does not extend it. The same-lock guard then lasts until
first CLOSE. A reminder starts at observed OPEN and cannot end the guard.
Without OPEN, the guard expires strictly after the deadline, recording
`UNLOCK_NO_OPEN`. A later OPEN is unexpected. The independent pulse remains
350 ms with 2000 ms output recovery. A sensor-independent lock releases its
guard at pulse start and grants no opening allowance.

Disconnect, READY expiry or renewal after pulse start leaves the physical
allowance intact. Reboot, applied configuration and lifecycle/maintenance
quiescence invalidate unused authority. A new configuration requires fresh
baselines. An open baseline cannot qualify. The controller owns these rules
across all sessions. TowneCore owns workflow decisions.

### TowneCore opening correlation

Capture the authenticated UID, journal epoch, boot and current sequence
boundary, target lock, configuration revision, operation ID and result reference.
Buffer live records even before the reply. Reconcile with ordered journal
reads, deduplicating by UID, epoch and sequence. Match only a subsequent
`SENSOR_OPEN` in the same boot with the paired sensor number, same revision,
`(flags & 0x18) == 0x08`, delayed bit clear and matching nonzero reference
in metadata bytes 8–11, little-endian. Use the first such edge only. Match
its subsequent CLOSE on the same sensor and revision. An unexpected edge,
baseline, reminder, pulse completion or no-open record cannot qualify.
Missing reply, gaps, capture loss, changed epoch/boot or ambiguous provenance
require reconciliation. Never infer an opening from timing alone. See the
[event contract](V07_DEVICE_EVENTS.md#operation-provenance-not-a-workflow).

## v0.8.0-dev1 operational revision

Historical V3 wire format for dev1/dev2. The common authorization, replay
and output prerequisites below continue to apply to V4.

This section supersedes the historical M6 unconditional Normal inhibit and
historical targeted-unlock section above for Foundation Normal. Recovery always
rejects unlock. No published dev4 artifact or UNLOCK-V2 meaning is changed.

Normal accepts only `type: "unlock"`, integer `protocol_version: 3`,
`device_id` (full UID), `action: "UNLOCK"`, `lock_id`, `operation_id`, `nonce`,
`issued_at`, `expires_at`, `signature`, `lifecycle_sha256`,
`ready_context_sha256`, and optional `door_open_timeout_s`.
Unexpected/duplicate fields are rejected. The canonical signed UTF-8 bytes are:

```text
KEYVALET-UNLOCK-V3
<full device UID>
<lifecycle_sha256>
<ready_context_sha256>
UNLOCK
<lock_1 or lock_2>
<door_open_timeout_s decimal, or DEFAULT when omitted>
<operation_id>
<nonce>
<issued_at UTC integer seconds>
<expires_at UTC integer seconds>
```

Every line, including the last, ends in LF. Hex is lowercase: lifecycle hash,
READY-context hash and nonce are 64 characters; operation ID is 32. The
signature remains raw P-256 `r || s`, 128 hex characters, verified with the
current enrolled lifecycle's active authority key. The hash is SHA-256 of the
canonical 512-byte lifecycle record, binding UID, installation, lifecycle epoch,
authority/key/epoch, enablement, policy revision and transition state. An accepted
READY-V1 result now supplies `lifecycle_sha256` and `ready_context_sha256`
(empty on rejection); the READY proof and its canonical signature remain
unchanged. Obtain this result over the
authenticated device WSS connection, not from unsigned operator configuration.

The context hash is SHA-256 of the exact canonical UTF-8 READY-V1 proof bytes,
including the final LF, excluding the signature itself. This covers full UID,
installation/lifecycle/authority/policy, boot, connection session, fresh random
challenge, Origin, authorization ID, issue/expiry and OPERATIONAL_READY scope.
READY IDs alone are backend-selected and may be reused, even during renewal;
hashing the proof binds every accepted lease without duplicating those fields
in UNLOCK-V3. The backend can independently compute it from the proof it signs.
The requesting socket must hold that exact live READY context.
Neither device-wide READY nor another connection's lease is sufficient. A
lifecycle change, disconnect, expiry or revocation invalidates the context.
A successful renewal replaces the context even when the authorization ID is
reused; failed renewal preserves the earlier lease only until its original expiry.

The existing controller transition mutex serializes dispatch against signed
configuration/lifecycle changes. READY is locked through dispatch and refreshed
again after durable replay consumption and authorization-journal append, directly
before the controller's final commit. Command expiry is rechecked there too.
No security mutex is held while entering the controller. A consumed command whose
journal, final gate or driver fails remains consumed: do not replay it.
Pending input observations, including dequeued/in-flight observations waiting
for the transition mutex, block reservation and commit. Sensor-queue overflow
latches an input fault until reboot; a lost reed observation is not treated as
known-closed. Reboot must establish fresh input baselines before actuation.

Normal additionally requires confirmed local startup health, selected/running
SDK VALID application, healthy commissioned ENROLLED identity, enabled
device, no staged successor, approved/enabled target channel, healthy settings,
alarm-ack storage and output controller, and the configured reed prerequisite.
Recovery rejects at dispatch, verifier, reservation and pulse-start boundaries.
M5 trust and UNLOCK-V2 are not M6 operational fallback paths. Maintenance VERIFY
does not grant READY or unlock authority; disabled devices can still use signed
maintenance/OTA. No command enables a device implicitly.

The existing replay limits remain: issue time at most 15 seconds ahead, command
lifetime at most 120 seconds, strict expiry, and at most one durable acceptance
per increasing UTC second across shared ADMIN/operational replay storage.
Door timeout semantics are unchanged: DEFAULT, explicit zero, or 5–3600 seconds;
zero suppresses only the authorized-opening reminder, never urgent alarms.
Sensor-independent operation still requires explicit signed channel policy.

The only Normal output path is the existing reserved controller commit. A
successful response uses `PULSE_STARTED`, not a claim of completed physical
opening. The profile requests 350 ms regardless of door timeout; the independent
timer forces both outputs inactive. Driver failure forces inactive/fault state.
Journal ACTUATOR events distinguish start/completion/failure; authorized intent is
durable before pulse start and does not assert checkout or key custody.

Lock 2 is GPIO3, paired with Reed 2 GPIO7 (HIGH=open). Unknown/open required
Reed 2 blocks operation; Lock 2 never selects Lock 1 GPIO10. Unused channels
must be explicitly disabled; firmware does not detect absent wiring. Green's
PCB leads are installed, but the cabinet solenoid and reed are not connected or
physically qualified. See [candidate validation](V07_DEVELOPMENT_RELEASE.md).

# M6 READINESS-V1 and DIAGNOSTICS-V1

Local firmware foundation only; no physical or TowneCore acceptance. This contract
implements the supplied READINESS-V1 canonical proposal on the existing M6
lifecycle format. v0.6.0 is the intended complete release, not a claim that the
current inhibited M6 images are operationally complete. No enablement transition,
lock-command bypass, lifecycle mutation or new persisted session record exists.

## Admission and connection identity

Existing browser-trusted TLS and exact provisioned canonical Origin admission
remain mandatory. Four connections are admitted; a fifth is rejected. Each gets
a fresh random 128-bit lowercase-hex session ID, independent of its descriptor.
A random 128-bit boot ID is created once per boot after Wi-Fi/RF entropy becomes
available. Listener restart does not invent another boot. Reconnect never inherits
the old lease, challenge or snapshot even if the descriptor is reused.

M6 HTTP status and WSS welcome expose only protocol version, full UID, firmware,
boot/session IDs, capability flags and `CONNECTED_UNVERIFIED`. The HTTP status
session ID is empty. No trust, DHCP, settings, journal or certificate snapshot is
returned pre-authentication. M6 HTTP configuration GET returns 403; signed mutation
gates are unchanged. Journal reads/live events require that connection's READY
lease. Old transport-only admission is not authority or hardware attestation.

## READINESS-V1 messages

Send exactly:

```json
{"type":"readiness_begin","protocol_version":1,"request_id":"<32 lowercase hex>"}
```

Successful `readiness_challenge` echoes the request ID and protocol version and
includes `device_uid`, `installation_id_sha256` (64 hex), `lifecycle_epoch` (32
hex), `authority_epoch`, `authority_sha256` (64 hex), `device_policy_revision`,
`boot_id` (32 hex), `session_id` (32 hex), `challenge` (64 hex) and
`challenge_expires_in_s:30`. Authority epoch and policy revision are canonical
unsigned decimal **strings**, preserving the aggregate's full u64 range without
JavaScript rounding. The device UID is the full canonical MAC-derived UID.

Respond with exactly these 17 fields:

```text
type = readiness_proof
protocol_version = 1
request_id, device_uid, installation_id_sha256, lifecycle_epoch,
authority_epoch, authority_sha256, device_policy_revision,
boot_id, session_id, challenge,
origin, authorization_id, issued_at, expires_at, signature
```

Echo the challenge identities verbatim. `origin` is the admitted provisioned
Staff Origin, `authorization_id` is 32 lowercase hex, UTC fields are integer JSON
seconds and `signature` is 128 lowercase hex (64 decoded bytes r||s). Other fields
use the types above. The exact ECDSA-P256/SHA256 signed UTF-8 is:

```text
KEYVALET-READINESS-V1
<device_uid>
<installation_id_sha256>
<lifecycle_epoch>
<authority_epoch>
<authority_sha256>
<device_policy_revision>
<boot_id>
<session_id>
<challenge>
<canonical Staff Origin>
<authorization_id>
<issued_at_utc_s>
<expires_at_utc_s>
OPERATIONAL_READY
```

Every line, including the last, ends in LF. There is no generic signing or
verification endpoint. The real verifier uses only the active lifecycle public
point. The installation backend retains its private key; the browser only relays
the proof. Request correlation, all identity/epoch/policy fields, admitted Origin,
freshness and exact current challenge must agree. Unknown lifecycle, migration,
deauthorization, disabled policy, unhealthy trust/settings, missing UTC, recovery
mode or unavailable TLS/network cannot produce READY. A structurally invalid
aggregate cannot supply an authority even if the platform health flag is true.

Input frames are under 2048 bytes and flat ASCII JSON. Reject duplicate/unknown
fields, NUL, escapes (including Unicode/escaped NUL), nested values, exponent or
fractional numbers, leading-zero numerals and trailing input. Hex is lowercase;
decimal strings have no leading zero except `0`. Fragmented WSS input is rejected.
JSON member ordering and ordinary whitespace are not signature inputs.

One outstanding challenge per connection is allowed. A well-formed proof attempt
consumes it even on identity/signature failure; malformed frames do not grant or
extend anything. Maximum proof lifetime is 60 seconds, future issued-time skew
15 seconds, and challenge lifetime 30 monotonic seconds. A READY lease ends at
the earlier of signed expiry and 60 seconds from acceptance, enforced by UTC and
a monotonic deadline. The response reports this actual lease expiry. Suggested
client renewal is about 45 seconds with jitter; a failed renewal preserves only
the remaining original lease and can never extend it.

Per-connection begin rate is one/second. A live outstanding challenge cannot be
replaced. Readiness requests share an eight/second device budget. Rate limiting
does not extend leases or consume durable command replay slots. Backend
authorization IDs should be fresh per proof. Challenges, boot/session binding and
one-use state prevent replay; no readiness exchange writes NVS, ACKs or journal.

`readiness_result` includes `protocol_version`, `request_id`, `session_id`,
`authorization_id`, `accepted`, `code`, `expires_at`. Empty correlation values
mean the input was not valid enough to echo. Errors include `MALFORMED`,
`SESSION_REQUIRED`, `DISABLED`, `NOT_ENROLLED`, `TRUST_UNAVAILABLE`,
`SETTINGS_UNAVAILABLE`, `IDENTITY_MISMATCH`, `POLICY_CHANGED`, `CHALLENGE_REQUIRED`,
`CHALLENGE_OUTSTANDING`, `CHALLENGE_EXPIRED`, `CHALLENGE_USED`, `INVALID_SIGNATURE`,
`PROOF_EXPIRED`, `CLOCK_REQUIRED`, `RATE_LIMITED`. Only accepted `READY` establishes
readiness. Policy/time are refreshed again after cryptographic verification.

## Revocation and LED

Per-browser leases are independent. Disconnect clears that browser and its
snapshot slots. Wi-Fi loss and listener stop/restart revoke all challenges,
leases and snapshots. Reboot loses all RAM state. Every operation and LED poll
rechecks current policy/authority/lifecycle generation and health. Changes revoke
leases. Dev5 [journal ACK](PROTOCOL.md#signed-journal-batches-and-ready-preserving-ack)
preserves existing leases on healthy success. It changes no lifecycle generation,
READY context or expiration. Uncertainty and security failures still revoke.
Expiry/disablement/security failure cannot be hidden by raw client count.

The physical LED is steady on only with Wi-Fi and at least one currently READY
browser. Last READY disconnect/expiry turns it off. The indicator checks the real
lease aggregate every 250 ms, independently of journal delivery. Existing Wi-Fi
fault blinking (one second on/off after initial grace or previous connection) is
retained as a visibly non-steady fault pattern, not an assertion of readiness.
TowneCore's future green icon must use that individual browser's result/expiry.

## DIAGNOSTICS-V1 operational snapshot

Dev4 adds [explicit owner-bound release](PROTOCOL.md#snapshot-release-and-receipt-admission).
Release each verified snapshot before acquiring another, including at renewal.
The two diagnostic slots stay shared with maintenance diagnostics. ADMIN
receipts use separate capacity.

Only a current READY connection may send:

```json
{"type":"diagnostics_begin","protocol_version":1,"request_id":"<32 lowercase hex>"}
{"type":"diagnostics_read","protocol_version":1,"request_id":"<32 lowercase hex>","snapshot_id":"<32 lowercase hex>","offset":0,"length":100}
```

Begin returns `diagnostics_snapshot` with protocol/request/snapshot IDs, exact
`bytes`, `sha256`, `expires_in_s:30`, `max_chunk_bytes:512`. Read returns a
`diagnostics_chunk` echoing IDs and offset with lowercase `hex`. Reassemble exact
bytes and verify SHA-256 before parsing. Offset and nonzero length must be fully
inside the snapshot; length is at most 512. Repeated reads are stable and do not
extend its deadline. Two fixed snapshot slots, each under 8192 bytes, are allowed
globally, at most one per session/authorization owner; no unbounded allocation.
Begin is limited to one/second per browser. Revocation/reconnect/renewal with a
new authorization ID invalidates access to the old owner. Snapshot expiry is
independent of lease expiry; both checks apply to every read.

Errors are bounded `diagnostics_result` messages (`accepted:false`) with protocol
and request ID and one of `MALFORMED`, `NOT_AUTHORIZED`, `RATE_LIMITED`,
`SNAPSHOT_OUTSTANDING`, `BUSY`, `INVALID_RANGE`, `SNAPSHOT_EXPIRED_OR_UNKNOWN`,
`UNAVAILABLE`. Unknown or expired snapshot IDs reveal no stored data.

Each immutable JSON snapshot includes:

- Device UID, hardware profile, firmware/build/variant, uptime, reset-reason code,
  boot ID and SDK running-application digest when available. The SDK digest is
  labeled `running_app_sdk_sha256`, not confused with package file SHA-256.
- Actual network availability/connectivity/current DHCP IPv4 (null if
  disconnected) and persistence-uncertainty flag; no password or SSID export.
- Lifecycle state, authority SEC1 fingerprint, lifecycle/authority epochs,
  enabled policy/revision and health. No raw trust record is exported.
- Active TLS hostname/generation/validity/health, candidate generation/chain
  availability, and independently derived public SPKI/leaf/ordered-chain hashes.
- Settings schema/revision/health, explicit actuation inhibit and
  `AWAITING_CHANNEL_APPROVAL` until explicit complete channel approval; no guessed
  installed-channel map. The subsequent [channel/journal pass](M6_CHANNELS_JOURNAL.md)
  adds schema 5, independent lock/reed/dependency/monitoring readback and an
  approval gate that revokes READY while unapproved.
- Raw WSS and READY client counts, readiness protocol version; journal health,
  retained sequence range, capacity/occupancy, corruption/gap counts and ACK.

u64 counters and sequence numbers are decimal strings. Unavailable data is omitted
or marked unavailable. Journal epoch, capture-loss and independent-channel-map
capabilities now report the implemented foundation; epoch binding and metadata
health are separate from capability support. Sources are sampled once into
a typed public-only record, serialized once, then immutable; this is not an
atomic transaction across all subsystem locks. Policy/lease health is checked
again before publishing a snapshot.

Public hash definitions: authority SHA256(decoded 65-byte SEC1 point); TLS key
SHA256(DER SPKI); leaf SHA256(DER certificate); chain
SHA256(concat(u32 **big-endian** length, DER certificate), leaf-first). A private-
key-containing NVS slot integrity digest is never used as a public fingerprint.
TLS/Wi-Fi formats, keys, chain, generation and selector are unchanged.

## Administrative/USB boundary and next integration

This operational read-only snapshot is not authority to administer the device.
Recovery never grants operational READY. No unsigned detailed
HTTP/USB diagnostic route was added. Existing protected USB `0x82` TLS commands
and bounded public TLS readbacks remain unchanged and usable when disabled.

The [ADMIN-V1 pass](M6_ADMIN_LIFECYCLE.md) adds independently authorized
maintenance diagnostics for disabled devices. Its lease is operation-, session-,
epoch- and expiry-bound and never counts as operational READY. Both mechanisms
share the existing two bounded snapshot slots. Recovery-only USB `0x83` supports
current-authority-signed, physically confirmed maintenance with at most 100-byte
transfer chunks. Authority-loss reset and post-deauthorization/reboot receipt
access remain deliberately unavailable. There is no arbitrary memory read or
raw storage export. ADMIN/journal storage health now also gates operational READY.

TowneCore still needs an operation-specific, bounded readiness-proof endpoint,
user/association/enrollment/assignment/enablement checks, exact field/Origin
validation, private-key custody and the browser relay/renewal/state UI. It must
not sign arbitrary canonical bytes or infer READY from transport/enrollment.
The firmware now implements operation-specific ADMIN enable/configuration,
journal and authority lifecycle transitions. No physical device has been enabled
or changed. Firmware-side OTA/TLS maintenance is now specified in
[M6_OTA_TLS_MAINTENANCE.md](M6_OTA_TLS_MAINTENANCE.md). TowneCore integration,
authority-loss recovery and P2D3/P2D4 remain deferred; M6's hard actuation inhibit remains.

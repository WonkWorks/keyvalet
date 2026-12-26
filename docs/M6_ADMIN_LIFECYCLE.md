# M6 ADMIN-V1 and authority lifecycle

The current development baseline requires signed state format 2: ordinary JSON
snapshots include `state_format:2`, `boot_health`, `recovery` and `ota_state`.
Maintenance snapshots use `maintenance_v2` with `KVMSTAT2` binary evidence.
See [current-boot health and consumer requirements](M6_OTA_TLS_MAINTENANCE.md#current-boot-health-and-townecore-consumption).
ADMIN-V1 proofs and TLS receipt signatures retain their existing bindings and
domains. Earlier M6 evidence formats are superseded, not negotiated or parsed
as a fallback. This does not change any protected identity/storage format.

This is an offline-validated firmware foundation, not device acceptance or a
permission to enable, rotate, deauthorize, flash, publish or connect to hardware.
Both M6 variants retain the hard lock-actuation inhibit. P2D3 operational lock
commands are not implemented. TowneCore remains unchanged.

The appended action **16 `RELEASE_DEVICE`** is specified normatively in
[V07_RELEASE_DEVICE.md](V07_RELEASE_DEVICE.md): exact 104-byte payload, fixed
profile/image-set digests, current-authority recovery USB intent 4 plus physical
confirmation, durable early-boot retirement, bounded cleanup/evidence and
new-key same-UID FRESH adoption. It is **not** DEAUTHORIZE or a WSS reset.

## Security boundary and framing

ADMIN-V1 is independent of READINESS-V1. A READY browser is not an administrator;
a disabled enrolled device can be administered without any READY browser. The
existing TLS Origin admission, four-client limit and minimal welcome/status
remain. The welcome advertises capability support, not authorization.

WSS routes only the following ADMIN operations:

| Name | Effect |
| --- | --- |
| `VERIFY_STATE` | Read-only signed state evidence and bounded maintenance lease |
| `SET_DEVICE_ENABLED` | Persistent independent operational policy |
| `SET_CHANNEL_CONFIG` | Complete schema-5 CAS update through the controller |
| `BIND_JOURNAL_EPOCH` | Explicit verified binding of existing history |
| `ACK_JOURNAL_V2` | Epoch-bound durable cursor advancement |
| `AUTHORITY_STAGE` | Persist a disabled staged successor; retain current authority |
| `AUTHORITY_COMMIT` | Verify successor possession and atomically cut over |
| `AUTHORITY_ABORT` | Remove the eligible staged successor, retain active authority |
| `DEAUTHORIZE` | Persist a disabled tombstone, never a missing trust key |

The operation-specific OTA/TLS extension is specified in
[M6_OTA_TLS_MAINTENANCE.md](M6_OTA_TLS_MAINTENANCE.md). There is no general
signing, reset, raw storage or arbitrary command operation. Fresh enrollment and M5 adoption retain their
previous explicit internal boundaries; ADMIN does not reinterpret missing,
legacy or corrupt trust as an enrolled authority.

All frames are canonical ASCII JSON of at most 2047 bytes. The production parser
rejects duplicate/unknown fields, escapes, arrays, booleans/null, fractional or
exponent numbers, embedded NULs and trailing data. Operation payloads are bounded
hex of explicitly encoded public values, not arbitrary JSON or native structs.

`admin_begin` has exactly:

```json
{"type":"admin_begin","protocol_version":1,"request_id":"<32 lowercase hex>","operation":"<whitelisted name>","payload_hex":"<bounded lowercase hex>"}
```

The device validates operation, payload shape, enrollment and expected policy
revision before issuing a challenge. Begin is limited to one per connection per
second, with one live challenge per connection. A challenge expires after 30
monotonic seconds. Reconnect assigns a new connection-specific session ID.

`admin_challenge` returns protocol/request identity, full UID, installation hash,
lifecycle epoch, active authority epoch/fingerprint, policy revision, boot ID,
session ID, fresh 32-byte challenge, exact operation, payload SHA-256 and the
30-second lifetime. These challenge identity fields are public authentication
routing evidence, not access to protected configuration/history diagnostics.

`admin_proof` has exactly these fields:

```text
type=admin_proof, protocol_version=1, request_id, device_uid,
installation_id_sha256, lifecycle_epoch, active_authority_epoch,
device_policy_revision, boot_id, session_id, challenge, operation_id,
issued_at, expires_at, operation, payload_sha256, signature
```

IDs are 16-byte lowercase hex; hashes/challenges are 32-byte lowercase hex.
Epoch/revision values are canonical unsigned decimal strings. UTC times are
integers within the existing 2100 horizon. Signature is fixed-width lowercase
hex of 64 bytes `r || s`, ECDSA P-256/SHA-256. The **exact** signed domain is:

```text
KEYVALET-ADMIN-V1
<device_uid>
<installation_id_sha256>
<lifecycle_epoch>
<active_authority_epoch>
<device_policy_revision>
<boot_id>
<session_id>
<challenge>
<operation_id>
<issued_at_utc_s>
<expires_at_utc_s>
<operation>
<payload_sha256>
```

Every line, including the last, ends in LF. The exact full lifecycle aggregate
captured at challenge issuance must remain unchanged. Its fingerprint is
validated against the public point by the lifecycle codec; verification uses
that current point. Thus fingerprint/key changes cannot substitute underneath
the accepted canonical domain. Proof lifetime is at most 60 seconds, future
skew at most 15 seconds, and monotonic challenge expiry is independent of UTC.
Every syntactically valid proof attempt consumes its connection challenge,
including failed signatures. Unsupported operations never receive a challenge.

## Exact operation payloads

All integers below are unsigned little endian. Every payload begins with:

| Bytes | Meaning |
| --- | --- |
| 0–31 | Nonzero backend verification nonce; also bound into the state receipt |
| 32–39 | Exact expected lifecycle policy revision, u64 |

Additional bytes are operation-specific:

| Operation | Total bytes | Suffix |
| --- | ---: | --- |
| VERIFY / DEAUTHORIZE | 40 | None; intent is the signed operation name |
| ENABLED | 41 | Byte 40: exact 0/1 |
| CONFIG | 88 | Bytes 40–87: complete reviewed 48-byte schema-5 record at expected settings revision, approval true |
| BIND | 112 | Epoch16 at 40, expected produced u64 at 56, verified legacy ACK u64 at 64, zero reserved u64 at 72, full raw journal-partition SHA-256 at 80 |
| ACK | 112 | Epoch16 at 40, exact prior ACK u64 at 56, intended cursor u64 at 64, zero reserved u64 at 72, nonzero ingestion/gap evidence SHA-256 at 80 |
| STAGE | 161 | Transition16 at 40, successor epoch u64 at 56, complete SEC1 public point65 at 64, fingerprint32 at 129 |
| COMMIT | 152 | Transition16 at 40, exact staged lifecycle-record SHA-256 at 56, successor-possession signature64 at 88 |
| ABORT | 88 | Transition16 at 40, exact staged lifecycle-record SHA-256 at 56 |

Payload SHA-256 is over the exact decoded bytes. CONFIG includes the entire
record, including its revision, approval, reserved zeros and CRC. The existing
CONFIG-V4 and ACK-V2 adapter boundaries are bridged only after an ADMIN proof has
been verified and durably consumed; they do not accept an unsigned public route
or reinterpret old CONFIG/ACK signatures as ADMIN proofs.

For unbound, healthy history, signed VERIFY evidence includes
`journal_binding_sha256` (the complete raw journal partition's public hash),
`produced_sequence` and the validated legacy `ack_cursor`. No raw storage is
exported. The hash is `null` if unavailable or already bound. BIND requires a
disabled device and re-reads all three values under the journal mutex before
committing; intervening events invalidate the witness and require a fresh VERIFY.
The backend must explicitly authorize the witnessed history, not choose a new
epoch merely because metadata is missing. VERIFY performs no persistence writes.

For ACK, the authorized backend attests that it saved records or explicit gaps
through the requested cursor. Firmware checks exact prior cursor, epoch,
non-backward movement and the produced upper bound. The evidence digest binds
that attestation; the device cannot independently inspect future TowneCore
storage. WSS delivery alone never advances ACK. From dev5, verify [signed
batch evidence](PROTOCOL.md#signed-journal-batches-and-ready-preserving-ack)
before persistence. A healthy applied ACK preserves READY. The ADMIN mutex
serializes the intent, replay, cursor and receipt writes. A pending intent
found at boot or an unresolved result blocks READY until reconciliation.

## Persistence, replay and interruptions

The production security adapter rechecks the exact current lifecycle under its
mutex, verifies the P-256 signature, and consumes operation/challenge digests in
the existing durable replay ring before side effects. The replay append now
requires exact readback. Replay time must strictly increase: accepted persistent
operations are limited to one per UTC second. A rollback or reuse does not bypass
the existing watermark. Proofs are independently bound to fresh boot/session
identities. The 160-record replay window exceeds the maximum number accepted
during the 60-second proof horizon. Backend operation IDs must never be reused.

`replay_nvs/admin_v1` holds eight bounded intent/result records, each one verified
2048-byte NVS aggregate under `a<sequence modulo 8>`. This is bounded recent
receipt retention, not an unlimited audit database. Record layout:

| Offset | Meaning |
| --- | --- |
| 0/4/6 | `KVA1`, u16 version 1, u16 length 2048 |
| 8/16/17 | u64 sequence, outcome byte, operation byte |
| 18/20 | u16 payload length and bounded 256-byte payload area |
| 276/292 | operation ID16 / request ID16 |
| 308/340 | old state hash32 / exact intended state hash32 |
| 372/374 | u16 snapshot length and 1536-byte public snapshot area |
| 1910/1974 | device signature64 / snapshot SHA-256 |
| 2006–2043 | Reserved zero |
| 2044 | CRC32 over bytes 0–2043 |

Intents have no snapshot/signature. Completed outcomes require a snapshot hash
matching their exact bytes and a bounded signature. Decoder validates all
reserved/padding bytes; startup rejects missing records inside the retained
sequence window. There is no erase-on-corruption behavior.

Ordering is: validate proof/target → save/read back PENDING intent → consume/read
back replay → apply/read back subsystem state → sign state receipt → save/read
back outcome → reply. No multi-key NVS atomicity is assumed. Success is withheld
when any relevant outcome is uncertain, including a durable write whose API
reported failure. No action is retried blindly.

After reboot, the existing worker compares the verified durable state against
the exact old and intended hashes. It may record `APPLIED_RECOVERED` or
`NOT_APPLIED_RECOVERED` and a signed receipt, **without repeating the action**.
An existing completed durable receipt remains completed after a lost reply.
Neither match means reconciliation is required and further mutations remain
blocked. Reconciliation waits for valid TLS/RF entropy availability. VERIFY is
side-effect-free; it never triggers a repair write itself.

Recent complete receipts remain in the eight-slot ledger. Journal event 33
`ADMIN_OPERATION` retains action and an operation-ID prefix in ordinary local
history; metadata 0–7 is the first eight ID bytes, **not** a configuration revision.
This is an audit correlation prefix, not a replacement for the full signed
receipt. Existing journal retention/gap and capture-loss semantics still apply.
If audit append fails, capture-loss evidence is set; the verified ledger receipt
is not erased. The backend must eventually retain full receipts it receives.

## Policy, configuration and safety

Enable requires enrolled/not-staged authority, healthy trust/replay/admin store,
healthy explicitly approved channels, healthy journal metadata and a bound epoch;
recovery cannot enable. These prerequisites are checked again before policy CAS.
Enable is only persistent policy: it does not create READY, authorize an unlock
or remove M6's structural no-actuation gate.

Lifecycle writes run through controller/output maintenance arbitration. Pending
reservations are cancelled; any existing finite pulse is allowed to finish,
never truncated. Configuration uses its existing serialized writer and exact
settings revision. All core commits are read back before publishing actual state.
Disable and authority transitions revoke READY and explicitly extinguish the
logical readiness LED. Invalid trust/settings/admin/journal storage prevents
READY. Prior-epoch capabilities are not accepted after cutover.

The lifecycle format remains the reviewed 512-byte schema 2: its existing
successor slots already cover these transitions. Staged records must be
disabled. Each lifecycle mutation increments policy revision. Stage requires a
valid distinct successor point/fingerprint, next authority epoch and explicit
transition ID, while leaving the current authority active.

Successor possession is a separate signature under the staged key:

```text
KEYVALET-AUTHORITY-SUCCESSOR-V1
<full UID>
<installation hash>
<lifecycle epoch>
<transition ID>
<successor epoch>
<successor SEC1 point hex>
<successor fingerprint>
<exact staged-record SHA-256>
<boot ID>
<session ID>
```

Every line ends LF. It is carried inside the current-authority-authorized COMMIT
payload. Reboot/reconnect therefore requires a fresh successor proof. Commit
atomically promotes the successor and clears staged authority; abort clears only
the eligible staged successor. There are never two active operational keys.

Deauthorization increments authority epoch and policy revision, clears active
and staged public keys and persists a disabled tombstone retaining UID,
installation/lifecycle identity and transition evidence. TLS, Wi-Fi, replay and
journal are untouched. Neither deleting a TowneCore row nor observing a missing
key constitutes deauthorization. Tombstones cannot silently become fresh factory
enrollment. M5's 104-byte reader cannot accept this lifecycle record; M5 is not
an operational rollback target. Normal/recovery both load the same schema-2 state.

## Verification, maintenance and receipts

VERIFY returns bounded actual state: UID/installation, active fingerprint and
epochs, lifecycle policy/state, configuration revision/approval/channel policy,
journal epoch/ACK, security/storage health, last administrative outcome, firmware,
boot identity and commissioned TLS SPKI fingerprint. No private material appears.

Device receipt canonical domain:

```text
KEYVALET-STATE-RECEIPT-V1
<full UID>
<original backend nonce>
<operation ID>
<exact snapshot SHA-256>
```

Every line ends LF; signature is P-256/SHA-256 fixed-width `r || s`. Only this
restricted domain is signed by the existing active commissioned TLS key. The
identity adapter checks that the sampled public SPKI still matches under its
lock before signing, preventing a concurrent TLS activation from signing under
a different identity. The backend must verify the receipt against its accepted
device public identity and its own nonce/operation expectations. No alternate
trust anchor or general signing interface is introduced.

`admin_result` carries request/operation IDs, acceptance/reason, receipt nonce,
signature, durable sequence and snapshot ID/hash/length. `admin_read` retrieves
owned receipt bytes in at most 512-byte chunks. Dev4 reserves a separate
1536-byte buffer before mutation. A second proof cannot replace an outstanding
receipt. A final receipt remains readable by its owning session after
disable/cutover/deauthorization until release, disconnect or 30-second expiry.
See [receipt admission and release](PROTOCOL.md#snapshot-release-and-receipt-admission).

VERIFY also grants a read-only maintenance lease, bounded by both monotonic time
and the signed UTC expiry (maximum 60 seconds), and the exact lifecycle hash.
`admin_diagnostics_begin`, `admin_diagnostics_read` and `admin_diagnostics_release` require that lease, even if
the device is disabled. Their strict fields mirror existing bounded snapshot
begin/read fields. Maintenance is never READY and does not illuminate its LED.
Authority/policy changes, disconnect, session replacement and expiry revoke access.

## Protected USB 0x83 — current-authority continuity only

See the separate [post-deauthorization verification contract](M6_DEAUTHORIZATION_VERIFICATION.md)
for fresh, minimal LAN tombstone evidence after session loss or reboot. It grants
no administrative authority and does not retrieve historical receipts.

Normal firmware exposes capability status but rejects recovery mutations.
Recovery firmware supports explicit verify/rotate/offboard/release intents. No LAN
frame can arm this USB state. Existing 0x82 TLS commissioning is unchanged.

Decoded body actions (existing outer Improv checksum/length framing applies):

| Action | Exact body |
| --- | --- |
| 0 | One byte: public capability/UID/recovery-mode status |
| 1 | 56 bytes: action, version 1, intent (1 verify / 2 rotate / 3 offboard / 4 release), exact 21-byte UID, nonzero backend nonce32 |
| 2 | 35 bytes: action, u16 total JSON bytes, SHA-25632 |
| 3 | 4–103 bytes: action, u16 exact next offset, 1–100 data bytes |
| 4 | One byte: validate complete digest/JSON and execute the bounded ADMIN message |
| 5 | Four bytes: action, u16 response offset, count 1–100; reply total/offset/hex |
| 6 | One byte: cancel/clear volatile transfer and session |

Arming requires exact UID, initialized boot entropy, current enrolled authority
and explicit intent. It returns boot/session identity with a fixed 60-second
ceremony deadline. The backend nonce must match subsequent begin payloads.
Proofs still require current-authority ADMIN signatures; successor commit also
requires its distinct possession proof. Mutation additionally requires a physical
button hold begun after arming, of at least five seconds **released before ten seconds**, valid for
15 seconds and consumed on a proof attempt. Ten-second reboot priority remains.
Controller observations only set atomic confirmation evidence, avoiding reverse
lock ordering against USB/administrative maintenance. Partial transfers, wrong
offsets, digest mismatch, timeout or reboot cannot execute an operation.

### Explicit recovery limitations

- Complete loss/corruption of current authority continuity has no approved
  independent recovery trust anchor/custody proof. That mutation branch is
  stopped, not replaced with a physical-only or unsigned reset.
- RF-backed entropy and commissioned TLS receipt availability are required by
  the existing primitives. A completely disconnected cold boot is not qualified
  as a standalone USB authority-loss recovery mode.
- After deauthorization **and reboot/disconnect**, no current authority exists
  to authorize a new historical receipt read. Historical receipt browsing remains
  unimplemented. The approved `deauthorization_verify` WSS exchange instead signs
  fresh, minimal evidence of an exactly matching durable tombstone. It works
  without an old receipt and never grants a maintenance lease. The original
  already-authorized session may still retrieve its final receipt before TTL.

Future recovery approval must specify intended custody/owner verification,
exact allowed evidence and nonce/identity binding without turning diagnostics
into trust restoration. No factory reset or generic NVS write is acceptable.

## Offline validation and remaining integration

`tests/m6_admin_test.py` compiles normal/recovery with real P-256 signatures and
production ADMIN, lifecycle, replay, settings, journal, controller and GPIO
adapters; only platform services are simulated. It covers malicious identity,
epoch/policy/session/operation/payload substitutions, challenge use/expiry,
duplicate IDs, receipts, concurrent-session conflicts, channel/ACK bounds,
stage/abort/cutover/deauthorization, disabled maintenance and protected USB.
Fourteen interrupted-write/reboot pairs per variant cover lifecycle, config,
replay and intent/result writes, including durable-error responses and lost ACKs.
The existing TLS identity test independently verifies real device-adapter receipt
signatures using OpenSSL and rejects wrong receipt bindings/SPKI.

Host tests are not real NVS power-cut, physical-button, TLS/USB timing, stack or
hardware qualification. TowneCore still needs separate audited OPS_MANAGER
authorization and protected private-key custody for each operation, accepted
device-identity receipt verification, explicit ACK ingestion evidence and a
reconciliation UI. No generic signing endpoint belongs there. Firmware-side
OTA/TLS maintenance is now implemented as documented in the linked extension;
its TowneCore orchestration, P2D3/P2D4, physical authority-loss recovery, the commissioning wizard
and hardware acceptance remain future work.
## v0.8.0-dev1 scope note

For v0.8.0-dev1, Normal's temporary structural inhibit
is replaced by lifecycle/READY-bound UNLOCK-V3; Recovery's prohibition is
permanent. Existing ADMIN enablement remains explicit and does not itself grant
READY or unlock. See [the current operational contract](PROTOCOL.md#v080-dev1-operational-revision).
Historical M6 non-actuation statements in this document retain their image scope.

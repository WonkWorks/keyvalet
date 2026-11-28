# M6 post-deauthorization state verification

Offline firmware implementation, not hardware acceptance or permission to flash.
Both M6 applications retain their hard actuation inhibit. This is proof of current
durable state, not a replacement historical completion receipt, hardware attestation
or authorization for any further administrative action.

## Transport and exact request

One WSS exchange, normal and recovery images, after existing trusted TLS,
exact-Origin admission and four-client limit. No USB protocol change. Origin is
browser admission, **not OPS_MANAGER authentication**. No READY is required or
granted. A new admitted WSS connection can query after disconnect or reboot.

The request is ASCII JSON with exactly these ten fields (including `type`):

```json
{"type":"deauthorization_verify","protocol_version":1,"request_id":"<nonzero 32 lowercase hex>","device_uid":"<full UID>","installation_id_sha256":"<64 lowercase hex>","lifecycle_epoch":"<32 lowercase hex>","operation_id":"<original nonzero 32 lowercase hex>","expected_authority_epoch":"<post-deauthorization u64>","expected_policy_revision":"<post-deauthorization u64>","verification_nonce":"<fresh nonzero 64 lowercase hex>"}
```

At most 1023 bytes. Epoch/revision are nonzero canonical unsigned decimal
strings, without leading zeros; version is an integer. Shared strict parsing
rejects unknown/duplicate fields, escapes, non-ASCII, fractional/exponent values,
arrays, booleans/null, embedded NUL and trailing data. No wildcard, list, latest,
offset, history selector, caller snapshot/hash or arbitrary signing payload exists.

## Durable observation and disclosure

The security adapter holds its existing lifecycle mutex, refuses latched trust or
replay uncertainty, and reads the actual `keyvalet/trust_v1` aggregate. It checks
exact 512-byte schema-2 decoding/CRC, full device identity, equality with the
last verified lifecycle and the tombstone's disabled/no-active/no-successor
invariants. It hashes the exact durable bytes. It never reloads uncertain trust,
repairs storage or changes security capabilities.

Only exact UID, installation, lifecycle epoch, `transition` operation ID,
authority epoch and policy revision matches can produce evidence. Operation IDs
are correlation identifiers, not secret bearer credentials. The accepted
disclosure is confirmation of this supplied current tuple, not public diagnostics
or OPS_MANAGER authentication at the device. No expected values are returned on
mismatch; no historical record is read, even if a receipt is missing.

A dedicated mutex limits **all admitted handler attempts globally to one per
monotonic second**, across reconnects and clients. This is volatile abuse control,
not persistent authorization replay consumption. Reboot resets the limiter.
Malformed outer WSS/JSON framing can be rejected earlier by existing transport
handling; no signing occurs there. Exact tuple validation precedes signing.

## Exact success response and snapshot

```json
{"type":"deauthorization_verify_result","protocol_version":1,"request_id":"<request ID>","accepted":true,"code":"VERIFIED","verification_nonce":"<request nonce>","operation_id":"<original operation ID>","snapshot_base64":"<standard padded base64 of exact ASCII JSON bytes>","snapshot_sha256":"<64 lowercase hex>","receipt_signature":"<128 lowercase hex>"}
```

The decoded snapshot is shorter than 1024 bytes and has exactly these fields, in
this fixed order, with no spaces or trailing newline:

```text
evidence_kind = "deauthorization-state-v1"
device_uid
installation_id_sha256
lifecycle_epoch
operation_id
authority_epoch (decimal string)
policy_revision (decimal string)
deauthorized = true
device_enabled = false
active_authority_present = false
staged_successor_present = false
lifecycle_record_sha256
boot_id
firmware
build_identity
```

Hash the base64-decoded bytes **without reserializing JSON**. The whole response
fits the existing 2047-byte WSS text framing. The snapshot is generated solely
from validated device state, verified matching selectors and firmware constants.
No SSID, Wi-Fi/TLS material, former authority public key, journal, configuration,
old receipt, unrelated operation or diagnostic snapshot is returned.

The commissioned TLS identity signs this exact LF-terminated domain:

```text
KEYVALET-STATE-RECEIPT-V1
<full UID>
<fresh backend verification nonce>
<original deauthorization operation ID>
<SHA-256 of exact snapshot bytes>
```

ECDSA P-256/SHA-256, fixed 64-byte `r || s`, lowercase hex. The existing TLS
adapter checks the sampled SPKI under its lock while signing. A second durable
tombstone read must match after signing; a changed/uncertain record withholds
success. No association signature is accepted or restored.

## Failures and side effects

Handler failure response has only `type`, `protocol_version`, `request_id`,
`accepted=false` and `code`. Codes are `MALFORMED`, `UNSUPPORTED_PROTOCOL`,
`NOT_VERIFIED`, `UNAVAILABLE`, `RATE_LIMITED`. Identity, state, operation, epoch,
corrupt storage and latched uncertainty share `NOT_VERIFIED`; expected values
are never disclosed. Request ID is echoed only when safely parsed/available.
Outer framing failures retain the existing generic transport errors.

No ADMIN client/challenge, maintenance or READY lease, LED update, GPIO operation,
journal/ACK change, persistent replay entry, receipt write, reset, re-enrollment
or recovery call occurs. The existing asynchronous ADMIN interruption worker may
independently reconcile old intents under its original contract; this exchange
never calls or triggers that repair path. RAM rate limiting and TLS signing are
the only new service effects.

## TowneCore contract — not implemented here

1. Authenticate OPS_MANAGER and identify the original uncertain deauthorization.
2. Use the previously accepted UID, installation/lifecycle identity and TLS
   public identity; retain exact expected post-transition epochs/revision and ID.
3. Generate a CSPRNG 32-byte nonce; track purpose, tuple, expiration and single
   use. A short bounded verification window (for example 60 seconds) is required.
4. Relay via Staff browser; the backend need not reach the private LAN.
5. Decode/hash exact snapshot bytes and verify `r || s` against the **stored**
   commissioned identity, never a browser-supplied public key. Validate kind,
   all tuple fields, disabled/deauthorized assertions and expected record hash
   when available. Browser possession alone proves nothing.
6. Check the outstanding nonce/expiry, then atomically consume it and reconcile
   the original operation with concurrency protection. Preserve the original
   authorization, uncertain outcome and audit history; append fresh evidence.

Device firmware cannot know that a caller nonce was backend-issued or expired.
It may answer the same read-only request again. The backend must reject expired,
consumed or different-nonce responses, including across device/backend restarts.
Fresh request-ID uniqueness likewise belongs to the backend. Browser withholding
causes unavailability, not false completion. A valid signature reports the state
of commissioned device software, not trusted hardware execution or the exact
historical wall-clock completion time.

## Remaining limits and tests

Healthy tombstone and accepted TLS identity/entropy/transport are prerequisites.
Current latched uncertainty must fail closed until ordinary reboot/readback
establishes healthy state; verification never clears it. Corrupt trust, expired
browser TLS, unavailable network or changed accepted key are not bypassed. New
enrollment/different lifecycle cannot confirm an old tuple. Complete authority
loss, historical receipt access and USB recovery changes remain separate.
Subsequent enrolled-only OTA/TLS operations are documented in
[M6_OTA_TLS_MAINTENANCE.md](M6_OTA_TLS_MAINTENANCE.md), not authorized by this proof.
Package `deauthorization_state_v1=true` describes this new proof;
`post_deauthorization_reboot_receipt_access=false` still means no old-receipt API.

`m6_admin_test.py` runs normal/recovery production parser, durable security reader,
P-256 receipt signing, storage and controller adapters with fake platform services
and RAM-generated test keys. Cases cover lost response/reconnect, absent history,
power loss before/after commit and reboot, tuples, signatures, malformed input,
rate limits and zero persistent/GPIO changes. Real power-cut, WSS/TLS/browser,
timing and hardware-stack qualification remain separately authorized bench work.

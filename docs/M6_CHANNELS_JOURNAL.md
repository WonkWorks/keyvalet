# M6 channel configuration and journal hardening

The subsequent [ADMIN-V1 pass](M6_ADMIN_LIFECYCLE.md) now supplies verified,
operation-specific transport and durable replay for the internal CONFIG/ACK
boundaries below. No standalone unsigned CONFIG-V4 or ACK-V2 route is exposed.

Offline foundation only. Normal and recovery firmware retain the structural M6
actuation inhibit. No prototype channel map has been approved. Nothing here
authorizes installation, migration, enabling a device, or an electrical pulse.

## Channels and storage

PCB v0.4.2 has exactly two locks and four reeds: internal Lock/Reed 1,
combined-connector Lock/Reed 2, and independent Reeds 3 and 4. No cable-presence
detection is possible from a digital contact. Every channel is independently
disabled by default. Disabled inputs are `DISABLED`, never an inferred door fault.

Schema 5 is one 48-byte LE `keyvalet/settings` aggregate:

| Offset | Meaning |
| --- | --- |
| 0 | `KVS5` |
| 4, 6 | u16 schema 5, u16 length 48 |
| 8 | u64 configuration revision |
| 16 | u32 default timeout, 5–3600 seconds |
| 20–23 | lock-enable, paired-reed-required, reed-enable, monitoring bitsets |
| 24 | explicit channel approval, 0 or 1 |
| 25–43 | reserved zero |
| 44 | CRC32 over bytes 0–43 |

An enabled required lock needs its paired reed enabled. Monitoring needs its
reed enabled. A disabled lock may retain its required-sensor preference. An
enabled sensor-independent lock is explicit, not an automatic fallback.
CAS accepts exactly the current nonzero revision and advances once. Commit and
exact readback precede publishing actual settings. Set/commit/readback ambiguity
latches settings unhealthy; a retry cannot overwrite from stale RAM.

A valid 28-byte schema-4 record is evaluated read-only: preserve its timeout and
revision, but infer no physical wiring from its dependency/monitoring bits. All
channels remain disabled and `AWAITING_CHANNEL_APPROVAL`. Only an explicitly
authorized complete CONFIG-V4 commit can replace that record with schema 5.
Corrupt/unsupported records are not overwritten. No device record was migrated
in this assignment.

## Administrative contracts — intentionally unwired

`admin_contract` parses at most 2047 JSON bytes, rejecting duplicate/unknown keys,
escapes, arrays, null, fractional/exponent numbers, trailing data and unexpected
types/nesting. CONFIG-V4 uses the complete nested lock/reed structure, schema 5,
and a canonical decimal-string `expected_revision`. Both operation envelopes
carry `device_uid`, lowercase-hex `installation` (32 bytes), `lifecycle_epoch`
(16), decimal-string `authority_epoch`, `authority_fingerprint` (32),
`operation_id` (16), `nonce` (32), integer `issued_at`/`expires_at`, and raw P-256
`signature` (64). ACK-V2 additionally carries `journal_epoch` (16) and a
decimal-string `cursor`. Times are bounded to the existing 2100 horizon;
maximum lifetime is 120 seconds, maximum future skew 15 seconds.

Canonical LF-terminated fields, in order:

1. Domain: `KEYVALET-CONFIG-V4` or `KEYVALET-JOURNAL-ACK-V2`.
2. Full UID, installation hex, lifecycle epoch hex, authority epoch decimal,
   authority fingerprint hex, operation ID hex, nonce hex, issued and expiry.
3. CONFIG: expected revision decimal, then hex of the entire 48-byte settings
   record (at that revision, with approval true), including reserved zeros/CRC.
   ACK: journal epoch hex, then intended cursor decimal.

Current enrolled lifecycle identity and freshness must match. A non-null future
administrative verifier must verify the operation and **durably consume replay
identity before returning true**. ADMIN-V1 now verifies its reviewed signed
domain and exact complete payload, consumes durable replay, and installs a
stack-scoped bridge limited to that one validated CONFIG/ACK target. Neither
READY nor possession of unsigned JSON is administrative authority. Private
association signing material is never sent to the firmware/browser. Existing
READINESS-V1 signature/lease/session/LED behavior remains separate.

## Controller ordering and physical safety

The controller transition mutex serializes queue processing/timers and the sole
configuration writer. Configuration is authorized, obtains the existing output
maintenance gate (atomically cancels RESERVED, refuses ACTIVE without truncating
its finite pulse), commits/readbacks settings, then publishes controller policy.
Relevant software reservations, alarms and timers are invalidated; inputs
re-baseline after a full debounce interval without a fabricated transition.

Sampling carries a generation token. A sample racing policy publication is
counted as capture loss, not applied to the new configuration. Accepted callbacks
snapshot monotonic/optional UTC time and revision before entering the bounded
16-entry queue. A queued observation crossing a configuration boundary retains
its old revision/time in history, with `DELAYED_CONFIG_BOUNDARY` flag (bit 2), but
cannot update current input state or alarms. Current sensor records put the
configuration revision in metadata bytes 0–7 LE. Configuration boundary event
32 carries the committed revision there as well. The sequence order expresses
durable processing order; observation timestamps may therefore be non-monotonic.

Reservation and final commit independently check enabled lock, approval and
enabled/known-CLOSED required reed, in addition to the unchanged trust/settings,
operation-guard and hard M6 output gates. Sensor-independent operation is not a
monitoring setting. No pending electrical operation is replayed on reboot.

## Existing journal and history identity

The 40,960 × 64-byte CRC/commit-marker circular journal, sequence recovery,
bounded retrieval and explicit gaps remain intact. No cloud queue is added.
Record format remains 1. Schema-2 journal-history metadata is one 96-byte
`keyvalet_jrnl/history_v2` aggregate: `KVJH`, u16 version/length at 4/6, epoch
16 bytes at 8, ACK u64 at 24, queue/append losses at 32/40, summary watermarks at
48/56, flags (sticky degraded, coverage unknown) at 64, zero reserved 65–71,
revision u64 at 72, zero reserved 80–91, CRC32 at 92. All integers are LE.

Missing metadata creates only an **unbound** loss-accounting aggregate, never a
new epoch or a claim of complete historical capture. Corrupt/uncertain metadata
is not recreated. Epoch binding is internal-only and explicit: the future
verifier must authorize a nonzero proposed 128-bit epoch, exact full raw journal
partition SHA-256, produced sequence and verified legacy ACK. Binding preserves
all records, gaps and that ACK. An existing bound epoch cannot be replaced.
There is no reset/erase API. Reboot, OTA, authority rotation and deauthorization
must retain this key; lifecycle identity and journal identity are independent.

M6 authorized WSS `journal_get` requires protocol 2 and the exact bound epoch;
responses and live events include full UID/epoch; live delivery is suppressed
until a healthy epoch is explicitly bound. Sequence/cursor/uptime u64 values
use decimal strings to avoid JSON double rounding. The internal epoch-aware read API does not
advance ACK. ACK-V2 rejects wrong epoch, backward cursor or cursor beyond
produced history, and durably commits/readbacks before success. Duplicate cursor
is idempotent only after fresh operation authorization. ACK-V1 remains available
only in non-foundation M5/internal regression builds; M6 explicitly denies V1
writes and never reinterprets a V1 signature. Delivery is not durable ingestion:
TowneCore must save records or explicit gap evidence before requesting ACK.
For dev5, [verify the signed batch](PROTOCOL.md#signed-journal-batches-and-ready-preserving-ack)
before saving it. The history key, record format, retention and ACK payload
remain unchanged.

## Capture loss and durability limits

Queue overflow (including a sample racing configuration publication) and
controller journal-append failure have separate saturating 32-bit boot counters.
They are atomically incremented without flash writes. The existing heartbeat
task flushes at most once per minute, folding deltas into saturating u64 durable
totals. A flush may append at most two cumulative summary records: event 59
`QUEUE_CAPTURE_LOSS`, event 60 `APPEND_CAPTURE_LOSS`, total u64 LE in metadata
0–7. Summary watermarks are committed only after those records. A power cut
between append and watermark can duplicate a cumulative summary; do not sum it.
Summary events are retrieved from history, not relied on as live notifications.

| Interruption | Evidence retained |
| --- | --- |
| Browser disconnect / Wi-Fi outage | RAM counters and local recording continue independently |
| Ordinary reboot | Verified persisted totals, sticky flag, epoch and ACK survive; unflushed RAM deltas do not |
| Interrupted append | Ring recovery preserves commits and exposes sequence gaps; saved loss totals survive |
| Storage unavailable | RAM indication remains during that boot; durability reports false/unknown as appropriate |
| Later successful writes/recovery | Pending durable summaries are retried; sticky degraded is never cleared |

An ambiguous metadata commit blocks further writes from stale metadata until
reboot. A failed ring append requires existing reboot recovery, not an automatic
history reset. Counters saturate rather than wrap. `coverage_unknown` remains
true: powered-off intervals, boot-counter saturation, RAM deltas lost before
flush and catastrophic storage failures cannot be made lossless. A successful
write never retroactively proves complete capture.

Authenticated bounded diagnostic snapshots include exact string revision,
independent channel/dependency/monitoring policy, approval/config health, epoch,
retained range/ACK, loss totals, durability, coverage and sticky-degraded state.
Snapshot ownership, TTL, chunk size and four-client restrictions are unchanged;
disabled devices do not gain a public diagnostic transport.

## Offline validation scope

`tests/m6_channels_test.py` uses actual settings, JSON/canonical, controller,
input-task, journal/ring and ACK storage adapters. Storage/peripherals are host
fixtures; no real device state is read or written. Controller policy tests
explicitly stub the global operational gate and compile the host GPIO owner
without the foundation flag so both policy checks can be exercised. Independent
normal/recovery no-actuation tests verify the real production structural gate.
The channel-only fixture verifier is not a production signer. The subsequent
ADMIN tests exercise actual signatures and storage. Actual Prototype 2 channel
approval, enablement and authority transitions have not been performed.
Firmware-side OTA/TLS maintenance is documented in
[M6_OTA_TLS_MAINTENANCE.md](M6_OTA_TLS_MAINTENANCE.md); hardware qualification,
authority-loss recovery and TowneCore P2D3/P2D4 remain future work.

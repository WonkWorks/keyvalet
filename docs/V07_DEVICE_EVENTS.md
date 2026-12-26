# v0.7 device event contract

Current Foundation Normal uses [UNLOCK-V4](PROTOCOL.md#foundation-normal-unlock-v4).
Recovery stays non-actuating. V4 adds OPEN classification and event 71 to
the existing record layout. Dev1/dev2 used UNLOCK-V3.
The historical inhibit statements below apply to the v0.7 releases, not this
[operational release](V07_DEVELOPMENT_RELEASE.md#v080-dev1-operational-release--december-19-2026).

Included in the published inhibited dev4 firmware; see [current acceptance and
operational handoff](STATUS.md#v07-dev4-firmware-checkpoint--december-13-2026).
Historical local-test results below do not claim physical Solenoid 1/Reed 1 or
end-to-end hardware-event journal synchronization qualification.

This extends the existing journal, not the operational authorization model.
M6 normal remains structurally actuation-inhibited; recovery remains non-actuating.
No TowneCore ingestion or pairing-accepted acknowledgment is added.
The [RELEASE_DEVICE extension](V07_RELEASE_DEVICE.md) reuses event 34 with
detail 16/value 1 for durable release intent; its erased-journal progress is
reported by retained release control, not another telemetry system.
This work does not change the approved 45/30/15-second acknowledgment policy.

## Storage and wire schema

The on-flash codec remains format 1, 64 bytes: magic/version/size (0..7),
sequence u64 (8), uptime_ms u64 (16), UTC seconds i64 (24), type u16 (32),
flags u16 (34), detail u32 (36), public metadata[12] (40), CRC (52), reserved
zero (56), commit marker (60). Integers are little-endian. CRC/body precede
the commit marker; both stages are independently read back. Existing retained
records remain readable without migration or partition changes.

M6 live `event` and `journal_batch.records` now add `event_schema_version: 1`.
The transport remains protocol 2; sequence/uptime/cursor fields remain decimal
strings. The batch envelope supplies full UID and journal epoch. Live events
also carry UID/epoch. Unknown IDs/flags must be preserved, not guessed.
Existing records keep their historical semantics; schema 1 documents those too.

Flag bit 0 means valid UTC. Bits 1/2 retain legacy alarm-resumed/delayed-config
meaning **for the legacy sensor family**. Other flag payloads are type-specific.
Without bit 0, UTC is unknown (`null` on wire), never host receipt time. Uptime
is milliseconds within a boot, not a cross-reboot clock. UTC can jump; ordering
is journal sequence, not UTC. Sequence orders commits, not necessarily physical
observations: queued telemetry can commit after a later synchronous record.
Use captured uptime within its boot and current snapshots when interpreting
state; do not invent causal joins. Older observations are never retroactively dated.

Notation below: `C` = metadata[0..7] u64; `V` = metadata[8..11] u32.
All unmentioned flags/metadata bytes are zero.

## Complete vocabulary

Names below are exact `KEYVALET_EVENT_` enum suffixes and wire strings.

| ID | Name | Scope, detail, metadata and trigger |
|---:|---|---|
| 1 | DEVICE_BOOT | Device; detail=ESP reset reason. Synchronous append after ring recovery. Defines a new boot-reference namespace. |
| 2 | HEARTBEAT | Device; detail=0, hourly while running. |
| 3 | IMAGE_IDENTITY | Current image SDK SHA-256, in three 12/12/8-byte metadata fragments; detail=fragment 0..2, flag 0x100=recovery. Last four bytes zero. Emitted once at boot, not the package whole-file hash. |
| 4 | NETWORK_STATE | Coalesced; detail=0 disconnected/1 accepted IPv4 lease; V=IPv4 `addr` representation (decode V little-endian to the four network-order address octets), zero when disconnected. No SSID/password. |
| 5 | CLOCK_STATE | Coalesced; detail=0 invalid/1 valid; V=1 SNTP/2 USB or system-clock invalidation. Reports validity transitions, not every time correction. |
| 6 | READINESS_STATE | Coalesced; detail=current authenticated READY client count; V=0. Not raw socket count. |
| 7 | HEALTH_STATE | Coalesced journal status; detail bit0=ring writable, bit1=history metadata unhealthy, bit2=durable degraded-history evidence. V=0. Failure may prevent its own append. |
| 8 | OPERATION_ID | Full public operation identifier fragments; see provenance below. |
| 9 | SECURITY_SUMMARY | Coalesced unattributed unlock diagnostics; detail=1 malformed/target/timeout, 2 reservation unavailable, 3 authorization rejected; V=0. Does not identify a person or log attacker-supplied IDs. |
| 10 | NETWORK_CONFIG | After Wi-Fi credential persistence attempt; detail=1, V=1 API success/2 failure or uncertainty. No credentials or credential hashes are logged. |
| 11 | TLS_IDENTITY | Local commissioning TLS mutation; detail=1 candidate/key preparation, 2 validated chain installation, 3 selector activation, 4 actual candidate discard; C=generation, V=1 API success/2 storage uncertainty. No key/certificate/CSR contents logged. Signed renewal uses maintenance outcomes instead. |
| 31 | ENROLLMENT_ACCEPTED | Historical legacy enrollment; detail=0. Not emitted by M6 FRESH. |
| 32 | CONFIG_UPDATED | M6 detail=5, C=applied configuration revision; legacy detail=new revision. Persisted after settings commit. |
| 33 | ADMIN_OPERATION | Preserved synchronous applied non-maintenance ADMIN marker: detail=action, C=first eight operation-ID bytes. Legacy prefix is NOT an identity join key; companion 37 supplies full provenance/outcome. |
| 34 | LIFECYCLE_TRANSITION | detail=1 FRESH, 2 legacy-to-M6 adoption, 3 bootstrap trial selection; V=1 applied, 2 uncertain/failure. Independent durable lifecycle storage remains authoritative. |
| 35 | PHYSICAL_CONFIRMATION | detail=1 consumed bootstrap physical gate, 2 confirmed USB ADMIN mutation after result processing. Does not claim signature acceptance or a business decision. |
| 36 | MAINTENANCE_OUTCOME | See maintenance domains below; C=operation reference or zero. |
| 37 | ADMIN_OUTCOME | detail=existing ADMIN action 2..9; C=operation reference; V=existing durable ADMIN outcome enum (1 pending, 2 applied, 3 rejected, 4 uncertain, 5 applied-recovered, 6 not-applied-recovered). Emitted after durable result, including reconciliation. VERIFY_STATE does not create an event per read. |
| 48 | LOCK_UNLOCK_AUTHORIZED | Existing mandatory synchronous evidence after security replay consume, before actuator commit; detail=lock 1/2. Does not prove a pulse. No operation reference in historical record. |
| 49 | UNLOCK_RECEIVED | Attributable, parsed request on an operational READY connection; detail=lock 1/2, C=operation reference. Not proof of valid command signature. |
| 50 | UNLOCK_REJECTED | Same scope/reference; V=1 reservation/guard unavailable, 3 downstream authorization/journal/start failure. No mechanical outcome implied. |
| 51 | ACTUATOR_STARTED | GPIO activation and finite cutoff timer both returned success; detail=lock, C=reference or zero, V=requested pulse milliseconds. No latch/door claim. |
| 52 | ACTUATOR_COMPLETED | Timer callback successfully forced outputs inactive; detail=lock, C=reference. Electrical software cutoff evidence only, not measured coil current. |
| 53 | ACTUATOR_FAILED | detail=lock, C=reference; V=1 start failed, 3 recovery timer failed. |
| 54 | SENSOR_OPEN | Non-initial debounced edge, detail=sensor 1..4, C=observed configuration revision. V4 sets bit3 expected (V=operation reference) or bit4 unexpected (V=0). |
| 55 | SENSOR_CLOSED | Corresponding independent close edge. |
| 56 | SENSOR_UNEXPECTED_OPEN | Separate unexpected paired opening, detail=sensor 1/2, C=config revision. Monitoring may be disabled, so this alone cannot establish an active alarm. |
| 57 | SENSOR_ALARM | Historical/current reminder or sensor-only onset; bit1=resumed after suppression. detail=sensor, C=config revision. Retained for compatibility; 62 disambiguates onset reason. |
| 58 | SENSOR_ALARM_SILENCED | Existing actual suppression grant marker; detail=sensor, C=config revision. Companion 64 supplies exact policy grant. |
| 59 | QUEUE_CAPTURE_LOSS | C=cumulative queue loss count, including telemetry enqueue failure. Flush summary can repeat after interruption; do not sum duplicate totals. |
| 60 | APPEND_CAPTURE_LOSS | C=cumulative reported append failures; same summary rule. |
| 61 | SENSOR_BASELINE | Initial/re-enabled channel observation, not a transition; detail=sensor, C=config revision, V=0 closed/1 open. Only enabled channels. |
| 62 | ALARM_STARTED | detail=sensor, C=config revision; V=1 paired unexpected opening, 2 open-too-long, 3 independent monitored opening, 4 monitored-open baseline. |
| 63 | ALARM_CLEARED | detail=sensor, C=config revision; V=1 observed closed, 2 configuration stopped alarm. Does not equate configuration disablement with closure. |
| 64 | ALARM_ACK_GRANTED | After verified NVS counter commit; detail=sensor, C=config revision; V bits24..31=ordinal 1..3, low24=suppression seconds 45/30/15. |
| 65 | ALARM_ACK_EXHAUSTED | Third allowance consumed; detail=sensor, C=config revision, V=3. Current final suppression still runs; repeated exhausted presses emit nothing. |
| 66 | ALARM_ACK_RESTORED | Verified allowance reset after five continuous closed seconds, with pending-input protection; detail=sensor, C=config revision, V=0. |
| 67 | ALARM_ACK_STORAGE_FAULT | detail=0 initialization/global fault or sensor 1..4 triggering fault; V=1. Fail-closed RAM allowances remain exhausted. One event on healthy-to-failed transition, not every press. |
| 68 | ACTUATOR_UNCERTAIN | detail=lock or 0 device-wide; C=reference; V=1 controller bookkeeping failed after pulse initiation, 2 output-inactive write failed. Never automatically retries actuation. |
| 70 | UNLOCK_AUTHORIZATION | Attributable request; detail=lock, C=reference; V=0 accepted, 2 rejected. Existing security API does not reliably distinguish replay from other rejection; no invented replay diagnosis. |
| 71 | UNLOCK_NO_OPEN | Required reed allowance expired without a qualifying observation. detail=lock 1/2, C=operation reference, V=0. No assertion about the latch, mechanical security or custody. |

Legacy and enriched alarm records describe the same boundary, not multiple
alarms. Resumption uses event 57 + bit1; no repeated beep/LED/poll events.
Lock 1 maps to Reed 1, Lock 2 to Reed 2. Reeds 3/4 are independent. Reed
observations do not detect a broken wire or prove mechanical unlocking.

### Operation provenance, not a workflow

`keyvalet_journal_operation` accepts 1..63 printable non-space ASCII bytes and
assigns a nonzero boot-local u32 reference. It never wraps. OPERATION_ID detail
is that reference; flags bits1..6 are total byte length, bits8..10 fragment
index; metadata is consecutive 12-byte chunks, zero-padded at the end. Bit0
retains UTC validity. IDs are neither truncated nor hashed into ambiguous keys.

Reference identity is `(UID, journal_epoch, preceding DEVICE_BOOT sequence,
reference)`. Fragments may interleave with other events. Accept provenance
only with every fragment, consistent length, and an available boot boundary;
missing/retired fragments or zero references mean **unattributed**, not a guessed
join. The asynchronous worker starts only after successful DEVICE_BOOT append.
V4 returns the reference with PULSE_STARTED and carries it directly in the
expected OPEN. For example, revision 12 and reference 42 encode as
`0c000000000000002a000000` in `metadata_hex`. The expected flag is 8,
unexpected 16, plus 1 when UTC is valid. Earlier unclassified records
remain historical evidence. Missing or conflicting classification cannot
qualify an opening. References may repeat after reboot. Use the reply
and authenticated boot context for live correlation, or complete fragments
and a proven boot boundary for historical attribution. Fragments can arrive
after the edge. Never join by adjacency or solely by lock or time.

Reeds 3/4 and sensor-independent paired inputs cannot qualify. They retain
their existing monitoring and alarm behavior. A delayed old-revision OPEN
sets bits 2 and 4, carries the old revision and zero reference, and cannot
change the current baseline or alarm state. Initial observations use event 61.

The controller appends expiry synchronously through the existing flash gate
after pending inputs drain, or immediately before a late OPEN and its separate
unexpected record. Uptime records the deciding timer sample or late observation.
Expiry occurs at most once per allowance. Revocation, reboot and configuration
invalidation discard authority without fabricating expiry. Loss or a missing
record leaves the outcome uncertain. TowneCore owns correlation and custody.

### Maintenance domains

Event 36 with flags0x100 reports actual transfer/worker outcome: detail=ADMIN
FIRMWARE_STAGE(11), TLS_INSTALL(14), or TLS_ACTIVATE(15); V=1 completed/staged,
2 failure/expiry, 3 uncertain write. C references the full operation ID.
Without flag0x100, detail10..15 uses the durable ADMIN outcome enum above;
APPLIED can mean authorized/queued, **not successfully booted/activated**.
Without flag0x100, detail0 reports rejected local boot health (V=2), detail1
reports pending-trial validation (V=1 success/2 failure), C=0.
IMAGE_IDENTITY's variant distinguishes recovery entry on boot. No rollback
event is fabricated from a reset reason. Signed maintenance/image/OTA state
evidence remains the way to establish a rollback/update outcome across cuts.

## Runtime snapshot and access

Existing `diagnostics_*` and signed-maintenance `admin_diagnostics_*` snapshots
add `runtime`: available, sampled uptime, configuration revision, acknowledgment
storage health, output availability/arbiter phase/selected lock/recovery time;
four sensors with enablement, known state, OPEN/CLOSED/UNKNOWN, monitoring,
alarm active/reason, current silence deadline, used/remaining allowances;
two locks with enablement, dependency, guard-active, output-active when known,
and authorized-open reminder, expected-opening and no-open guard deadlines,
plus guard-started state. In V4 the expected and guard deadline fields share
one timestamp. Both clear on first OPEN while the guard remains active until
CLOSE. Zero deadline means none, not expiration.
Alarm reasons use event62's values. Deadlines are boot-local uptime, not UTC.

Controller fields are copied under its mutex; serialization occurs afterward.
The output snapshot uses a zero-wait lock: if flash owns the gate, outputs are
explicitly unknown rather than holding up input processing. Configuration and
controller revisions must agree, otherwise runtime is unavailable. Journal,
network and controller are separate timed samples, not one global transaction.
Existing network/trust/TLS/journal/configuration/READY counts remain present;
network adds clock_valid; capabilities add event_schema_version and
maintenance_journal. No private material enters these serializers.

`journal_get` protocol2 is now accepted with **either** existing operational
READINESS **or** the same connection's current signed VERIFY_STATE maintenance
lease. Session, lifecycle generation, UTC and monotonic expiry are checked.
Disabled accepted devices and recovery can use this existing LAN maintenance
lease. Recovery still cannot obtain operational READY or unlock. USB ADMIN
permissions are unchanged; this is not a USB enrollment/read bypass.

The request still requires epoch, from_sequence, limit1..8, request_id and
protocol_version2. Reads are non-destructive, expose full UID/epoch, next/more,
retained/highest sequence and explicit gaps. Live notifications remain READY-
only. ACK_JOURNAL_V2 remains separately signed ADMIN; reads grant no ACK/mutation.
Dev5 adds [device-signed batch evidence](PROTOCOL.md#signed-journal-batches-and-ready-preserving-ack)
for the exact retained records and reported gaps. Live events remain hints.
The signature establishes the device's report at read time. It cannot recover
overwritten events or prove that a power loss left no uncommitted observations.
Unbound/corrupt epochs still fail closed. Never ACK before durable host ingestion.

## Reliability, economics and boundaries

New telemetry is zero-wait into a 32-record RAM queue, drained by a low-priority
worker through the existing journal CRC/commit/readback and output flash gate.
Timer/network/physical callbacks never append flash. Existing mandatory replay,
configuration and authorization persistence is not replaced by telemetry.
Callback UTC is optional; baseline time/configuration uses the captured input
observation. The worker's coalesced state records use flush-time timestamps.

Network/clock/READY/journal-health/unattributed-security summaries are limited
to one record per family per 30 seconds. C is cumulative transition/attempt
count, flag0x100 means multiple changes were coalesced. Intermediate states
are deliberately not reconstructed; quiet unchanged polling emits nothing.
These counters are boot-local and saturate at UINT32_MAX. Nothing logs every
retry, alarm beep or LED. Companion ADMIN_OPERATION/ADMIN_OUTCOME markers
describe one administrative transaction, not two decisions.

Capacity remains 40,960 records, 640 sectors, erase64 records at rollover.
Retirement is independent of ACK and may remove up to a sector at once. A
typical short unlock/open/close is 4 new operation/actuator records plus
1..6 ID fragments and existing authorization/edges (8..13 total,
depending on path). Alarm grants add legacy + enriched evidence, with one
exhaustion marker. No new periodic flash writes are introduced beyond existing
heartbeat/loss flushing. A continuously unstable single state family is at most
2,880 records/day (about14 days capacity alone); all five saturated families
can consume14,400/day (under3 days). Synchronize opportunistically; no infinite
retention/wear guarantee is claimed.

New telemetry becomes durable only after worker commit. Power loss can discard
queued records, unflushed state summaries and RAM loss counters. The existing
minute-scale loss flush records cumulative loss/degraded evidence when storage
permits; a failed journal cannot reliably log its own failure. Initial valid
history may already have coverage_unknown. Gaps and unknown coverage must remain
visible. Neither telemetry failure nor retrieval authorizes/retries an actuator.

OTA/app/bootloader-only updates and reboot preserve journal/NVS under existing
guarded procedures. Factory erasure loses them. The separate
[RELEASE_DEVICE contract](V07_RELEASE_DEVICE.md) defines its fixed erase/history
boundary and retained public release evidence. Same-UID
re-enrollment must use the verified installation/lifecycle/journal mapping,
never UID alone. Dedupe raw events by `(UID, journal_epoch, sequence)` and keep
device evidence separate from TowneCore's operator/unit/business interpretation.

## Offline validation

With the pinned ESP-IDF v5.5.5 environment and host mbedTLS prepared as described
in M6_FOUNDATION.md:

```sh
python tests/event_contract_test.py
```

This runs real journal consumer/ring/codec/NVS fixtures, existing feedback/GPIO/
timer/acknowledgment fixtures, channel/history tests, signed ADMIN/maintenance
and diagnostics tests, and normal/recovery inhibit/bootstrap tests. All devices,
radio, USB and storage peripherals are fixtures. No live signer is accessed.
Build normal/recovery with the existing M6 defaults/procedures; binaries remain
local qualification outputs, not deployment packages or v0.7 release approval.

Validated locally: all 40 vocabulary IDs documented; 10 focused event/feedback
fixtures and 6 integration suites passed, including normal/recovery variants.
READINESS/diagnostics:309 assertions; bootstrap USB:38 scenarios/15,095 checks.
Existing ring tests cover105 append-cut cases plus reboot cuts and rollover.
Signed ADMIN/maintenance normal/recovery also passed AddressSanitizer/UBSan
with `ASAN_OPTIONS=detect_leaks=0`. LeakSanitizer itself could not run under this
environment's ptrace restrictions; this is not a leak-check pass.
Whitespace and stack-allocation ownership checks passed.

ESP-IDF v5.5.5 builds passed with the existing strict M6 qualification version
strings (no deployment package was created): normal 1,228,928 bytes; recovery
1,225,552 bytes, both within the unchanged 2,621,440-byte application slots.
Actual build commands, after SDK export:

```sh
idf.py -B /tmp/keyvalet-v07-events-normal -DSDKCONFIG=/tmp/keyvalet-v07-events-normal.sdkconfig '-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.m6.defaults' -DPROJECT_VER=0.6.0-m6-normal build
idf.py -B /tmp/keyvalet-v07-events-recovery -DSDKCONFIG=/tmp/keyvalet-v07-events-recovery.sdkconfig '-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.m6.defaults;sdkconfig.m6-recovery.defaults' -DPROJECT_VER=0.6.0-m6-recovery build
```

## Assignment source inventory

The following files were touched by this event-logging assignment. Files already
containing uncommitted feedback work were extended in place, not replaced.
Other pre-existing changes, including the audio removal and feedback modules,
remain outside this inventory and are preserved. No commit was made.

Firmware:

```text
main/admin_service.c
main/admin_service.h
main/admin_usb.c
main/app_main.c
main/bootstrap.c
main/bootstrap_usb.c
main/device_controller.c
main/device_controller.h
main/device_diagnostics.c
main/device_diagnostics.h
main/factory_usb.c
main/hardware_io.c
main/hardware_io.h
main/journal.c
main/journal.h
main/journal_format.c
main/journal_format.h
main/network_manager.c
main/readiness_service.c
main/time_sync.c
main/tls_identity.c
main/web_server.c
main/wifi_store.c
```

Tests and platform fixtures:

```text
tests/clock_event_test.c
tests/controller_configuration_test.c
tests/event_contract_test.py
tests/event_log_stub.c
tests/event_queue_test.c
tests/feedback_controller_test.c
tests/host_stubs/esp_netif_sntp.h
tests/host_stubs/freertos/queue.h
tests/journal_format_test.c
tests/m6_admin_integration_test.c
tests/m6_admin_test.py
tests/m6_bootstrap_usb_test.py
tests/m6_channels_journal_test.c
tests/m6_channels_test.py
tests/m6_foundation_test.py
tests/readiness_fixture.c
tests/readiness_test.py
tests/run_m6_checks.py
tests/tls_identity_test.c
tests/tls_identity_test.py
tests/wifi_provision_test.c
```

Documentation: `docs/V07_DEVICE_EVENTS.md` (this file).

GO for coordinated v0.7 source integration on this offline evidence, not for
deployment/publication. Physical qualification, coordinated release identity/
package preparation, and TowneCore event synchronization/enrichment remain
separate work. Existing event security, operational inhibits and feedback
behavior are preserved; RELEASE_DEVICE is now a separately documented extension.
Final-pairing audio remains future.

# M6 authenticated OTA and LAN TLS renewal

The v0.8.0-dev1 operational release advances the exact reader declaration at byte 25
to 3 for both roles, with actuation byte 9 set to 1 only in Normal. Historical
revision-2/non-actuation declarations below describe dev4 and earlier images.
The OTA wire format and storage readers stay unchanged; compatibility hashes
now bind the new role-specific declarations. See [initial transition and
future-pair support](V07_DEVELOPMENT_RELEASE.md#v080-dev1-operational-release--december-19-2026).

The legacy normal-only path below is preserved. The appended, explicit dev2
dual-image commands and verified-pair release gate are specified in
[V07_DUAL_IMAGE_OTA.md](V07_DUAL_IMAGE_OTA.md); they require new firmware and
separate host integration/approval, not a reinterpretation of these commands.

Firmware-side, offline-validated foundation only. No hardware installation,
publication, cloud deployment or TowneCore implementation is implied. M6's hard
actuation inhibit and recovery's permanent non-actuating role remain intact.
The existing two application slots, rollback bootloader and storage layout are
unchanged. There is no third slot, raw-flash API, second updater or new polling
worker. The existing web worker handles bounded expiry, restart and TLS handoff.

## Recovery-first firmware workflow

This corrected M6 development baseline supersedes the earlier M6 protocol.
Only maintenance state format **2** is authoritative. There is no old-M6 parser,
negotiation, fallback or OTA migration path. Both normal and recovery images must
be rebuilt and separately approved for guarded installation before qualification.
Updating this document does not authorize installation or device contact.

The eventual OPS_MANAGER experience is **one Update Firmware action**. TowneCore
must orchestrate the following progress states and independently sign each
internal ADMIN-V1 transition under that human authorization, not ask the human
to approve each hop. That browser/backend orchestration is not implemented here.

1. Select an immutable approved release and independently pin its exact normal
   image, manifest and installed compatible recovery image identities. A URL,
   downloaded manifest, capability advertisement or READINESS lease is not
   authorization. No floating `latest` selection is permitted.
2. On normal firmware, inspect the recovery manifest under an ADMIN VERIFY
   maintenance lease. A separate `FIRMWARE_ENTER_RECOVERY` proof binds the
   recovery file hash, exact size, manifest hash and current normal file hash.
   Firmware verifies both images, SDK VALID running state, exact slot geometry,
   descriptors and compatible reader/non-actuation declarations. Failure stops
   before selection. This operation never overwrites an application image.
3. Read the correlated receipt, reconnect after the deferred reboot and verify
   recovery is actually running and locally healthy/SDK VALID. Do not infer
   successful entry from a missing response. Recovery never grants READY.
4. Fresh `FIRMWARE_STAGE` authorization binds the approved new normal image and
   the actually installed recovery file hash. Only recovery can open the SDK
   inactive-slot OTA handle. Normal-to-normal writing is refused. Recovery
   remains untouched while the other slot receives sequential bounded chunks.
5. Finish verifies exact byte count, whole-file SHA-256, ESP32-C6 image validity,
   application/SDK descriptors and the embedded compatibility declaration.
   Persist and read back the completed STAGED record before reporting evidence.
6. Fresh `FIRMWARE_ACTIVATE` authorization binds the completed record hash.
   Firmware re-verifies target and running fallback, quiesces operations and
   uses ESP-IDF boot selection with readback. The existing full-subsystem local
   health checks confirm the trial; transient Wi-Fi loss is not image failure.

Slots must remain 0x10000 and 0x290000, each 0x280000 bytes, with partition table
SHA-256 `ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad`.
No OTA write API can target bootloader, table, active app or a data partition.
This path deliberately cannot replace recovery. Recovery upgrades/bootstrap
need a separately approved procedure; a missing/incompatible recovery stops OTA.

## Authorization and transfer

Existing ADMIN-V1 exact identity/epoch/policy/boot/session/challenge/operation
bindings, operation-specific P-256 signatures, durable replay protection and
intent/result receipts apply unchanged. Staged authority transitions and
deauthorization prohibit these maintenance mutations. USB cannot invoke the new
LAN maintenance operations. Disabled enrolled devices may perform maintenance.

All integers below are unsigned little-endian. Every operation starts with the
existing 32-byte verification nonce at offset 0 and expected policy u64 at 32.
Transfer IDs are 16 bytes. Names are case-sensitive.

| Operation | Bytes | Payload after common 40 bytes |
| --- | ---: | --- |
| `FIRMWARE_ENTER_RECOVERY`, `FIRMWARE_STAGE` | 156 | transfer ID@40, target file SHA256@56, image size u32@88, manifest SHA256@92, current running file SHA256@124 |
| `FIRMWARE_ACTIVATE` | 88 | transfer ID@40, completed normalized record SHA256@56 |
| `TLS_PREPARE_RENEWAL` | 124 | transfer ID@40, active generation u32@56, hostname SHA256@60, accepted SPKI SHA256@92 |
| `TLS_INSTALL` | 132 | transfer ID@40, active/candidate generations u32@56/60, PEM bytes u32@64, exact PEM SHA256@68, hostname SHA256@100 |
| `TLS_ACTIVATE` | 128 | transfer ID@40, active/candidate generations u32@56/60, candidate leaf SHA256@64, ordered chain SHA256@96 |

`admin_maintenance_manifest` has exactly type, protocol_version=1, request_id and
manifest_hex (384 bytes as lowercase hex). It requires an existing VERIFY lease
and only caches validated public metadata in RAM: `MANIFEST_INSPECTED_NOT_AUTHORIZED`.

After the signed transfer proof is consumed, `admin_maintenance_chunk` has exactly
type, protocol_version, request_id, transfer_id, offset and hex (1–768 bytes).
`admin_maintenance_finish` has those first four fields only. Existing 2047-byte
ASCII framing and strict field parsing remain. Ownership is the exact authorized
session, transfer identity and lifecycle hash, with a 60-second monotonic bound
and signed UTC expiry. No per-chunk signature or READY lease grants authority.
An exact retransmission of the last chunk is acknowledged without advancing;
conflicting bytes close the transfer. Other offsets/bounds are rejected.

Transfers retain the existing output-maintenance gate without holding a
task-owned mutex across web/worker tasks. Pending reservations are cancelled;
finite active pulses must terminate before flash maintenance. READY leases and
the READY LED are revoked. Unrelated administrative mutations are refused while
a transfer is live. The existing mandatory ADMIN replay/receipt writes and the
bounded maintenance metadata are permitted bookkeeping, not replay-history
erasure. Firmware OTA does not rewrite trust, settings, Wi-Fi, TLS identities,
journal/history/ACK data or raw data partitions.

## Durable truth and interrupted operations

`kv_maintenance` in existing default NVS holds at most two 512-byte control blobs,
`fw_v1` and `tls_v1`, with exact readback and CRC32. No new partition or log is
created. A failed/uncertain durable write inhibits subsequent mutations until
reboot and reconciliation; corrupt metadata is not silently erased.

Record offsets: magic `KVMT`@0; format=1@4; kind (firmware=1/TLS=2)@5;
phase (AUTHORIZED=1/STAGED=2/QUEUED=3)@6; reserved zero@7; transfer ID@8;
last operation ID@24; lifecycle record SHA256@40; signed UTC expiry u64@72;
firmware target address u32@80; transfer size u32@84; 384-byte manifest or TLS
operation suffix starting at signed payload offset 56@88; firmware running
fallback file SHA256@472; reserved zeros through 507; CRC32 of [0,508)@508.
TLS reserves [472,508). The activation record pin hashes all 512 bytes with
expiry [72,80) and CRC [508,512) zeroed; it includes the completed phase and
prior operation ID. All actual target/fallback checks are repeated at activation.

An initial STAGE/INSTALL `APPLIED` receipt means **transfer authorized**, not image
or certificate staging complete. Successful finish returns fresh signed durable
STAGED evidence. A lost finish response is reconciled from that record and actual
target identity, not by blindly restarting activation. Last error is bounded RAM
diagnostic state, not a persistent history.

Same-boot reconnect requires a fresh matching signed stage/install proof before
reattaching to partial progress; transfer ID, image/chain and lifecycle cannot
change. Across reboot, partial byte progress and SDK OTA handles are deliberately
not restored: a fresh authorized transfer restarts at offset zero in the same
inactive slot. Completed staged records survive reboot and do not need upload
again. No restart, selection or TLS handoff queue is reconstructed from NVS.

For an uncertain selection/selector write, read actual state and the original
durable ADMIN intent. Existing reconciliation compares before/target hashes and
returns recovered applied/not-applied truth; it never re-executes the operation.
If boot selection succeeded but no reboot occurred, a fresh authorized entry or
activation may schedule reboot after verification, skipping duplicate selection.
Never treat an HTTP/WSS timeout as permission to retry activation automatically.

SDK rollback covers an unconfirmed trial with a valid compatible fallback; a
hung trial still needs reset/watchdog to exercise the bootloader. A previously
confirmed image that later fails is not automatically rolled back. Corrupted
bootloaders and the first commissioned M5→M6 bootstrap are outside application
OTA recovery. Hardware power-cut, reset and real stack/timing qualification remain
pending; host fault injection is not a substitute.

## Manifest format and trust limits

The fixed 384-byte manifest is public, canonical and signed indirectly by its
exact SHA256 in ADMIN. Fields: `KVM6OTA1`@0; u16 format=1@8; u16 size=384@10;
variant normal=1/recovery=2@12; seven reader/security bytes [2,5,1,2,1,1,6]@13;
chip u16=13@20; zeros@22; file size u32@24; release ID ASCII[64]@28;
version ASCII[32]@92; IDF ASCII[32]@124; hardware ASCII[32]@156; raw file SHA256@188;
partition SHA256@220; target capability SHA256@252; compatible opposite-variant
capability SHA256@284; recovery capability SHA256@316; reserved zeros [348,384).
Strings are NUL-terminated/zero padded [A-Za-z0-9_.-], version starts `0.6.`,
IDF is `v5.5.5`, hardware is `keyvalet-v0.4.2`. Backend release policy must reject
all floating aliases; package generation rejects `latest` case-insensitively.

Each approved image contains exactly one 64-byte `KVM6CAP1` declaration: variant@8,
actuation=0@9, trust=2@10, settings=5@11, journal=1@12, journal history=2@13,
replay record=1@14, TLS=1@15, chip=13@16, security profile=6@17,
ASCII `v5.5.5`@18, hardware=0x42@24, maintenance=2@25, replay marker=2@26,
Wi-Fi=1@27, then zeros. This is a whole-approved-image-bound declaration, not
independent attestation, Secure Boot or proof against malicious signed firmware.
The signed installed fallback **file** hash is separate from the release's
immutable compatible-reader hash, allowing new normal releases to retain an
already installed compatible recovery. No lifecycle-reader downgrade is allowed.

`tools/package_bootstrap.py` additionally emits `normal.ota.manifest` and
`recovery.ota.manifest`, with exact hashes/sizes in bootstrap.json. Default
`keyvalet-m6-offline-<content hash>` IDs are local evidence, not official releases
or approval. Bootstrap's forbidden raw-partition writes remain forbidden; only
the runtime SDK selection and narrowly authorized NVS bookkeeping described here
are exceptions to a blanket interpretation of that installation checklist.

## TLS renewal and listener handoff

PREPARE requires expected active generation, established hostname hash and
accepted SPKI. It copies the existing device key, hostname and exact Origins
into the other identity slot, incrementing candidate generation. It exports
only the public CSR through leased `admin_tls_csr` (type/protocol_version/
request_id/candidate_generation decimal string/offset/length 1–512). No WSS key
replacement, arbitrary hostname change or ACME implementation is provided.

INSTALL accepts the exact authorized PEM bytes into bounded RAM, validates chain,
SAN, key correspondence and validity using the existing TLS material validator,
persists/readbacks the candidate, and leaves the active certificate unchanged.
ACTIVATE separately pins both generations and exact leaf/ordered-chain hashes.
Its immediate receipt is `ACTIVATION_PENDING`, **not completed activation**.
The existing worker closes HTTPS, atomically rechecks/selects the candidate,
starts the listener and reconciles the pending ADMIN intent from actual state.
If listener startup fails after selection, it attempts a checked restore of the
retained still-valid same-key prior slot. Uncertain storage remains inhibited
until reboot/readback. After reconnect, verify both the browser-trusted TLS peer
and device-signed active generation/fingerprints; a missing ACK proves nothing.

Renew before expiry. If browser TLS fails, use separately authorized existing
protected USB recovery; no plaintext WS, certificate-validation bypass or
unprotected LAN repair endpoint exists.

## Signed public evidence

`admin_maintenance_status` requires a VERIFY lease and exactly type,
protocol_version, request_id, kind (`firmware`/`tls`), verification_nonce (32-byte
hex) and operation_id (16-byte hex); signing is limited globally to once/second.
Response `STATE_EVIDENCE` carries snapshot_base64, raw snapshot_sha256, echoed
backend_nonce/operation_id and the existing TLS-key state-receipt signature.
Verify the accepted SPKI and existing `KEYVALET-STATE-RECEIPT-V1` domain bindings.
No private key, SSID, raw journal or credential blob appears in this evidence.

The fixed 1024-byte public block contains `KVMSTAT2`@0; kind@8; record-present@9;
health flags@10 (bit 0 maintenance/storage healthy, bit 1 aggregate current-boot
health confirmed; bits 2–7 zero); recovery@11; running address u32@12; selected address
u32@16; SDK OTA state u32@20; RAM byte offset u32@24; RAM error u32@28;
boot ID bytes16@32; running version ASCII[32]@48; build identity ASCII[128]@80;
running **SDK application SHA**@208 (not the raw file SHA); raw control record@240.

Firmware suffix: live-transfer@752, queued-restart@753, durable-STAGED@754,
SDK-handle-open@755, remaining zeros. STAGED alone is not current integrity proof:
activation rehashes the actual file. TLS suffix: active/candidate generation
u32@752/756; available/writable/active/candidate-chain/same-key/live/pending/
selector-applied bytes@760–767; hostname/SPKI/active leaf/active ordered chain/
candidate PEM/candidate leaf/candidate ordered chain hashes@768/800/832/864/
896/928/960; active notAfter u64@992; remaining zeros.

Ordinary ADMIN receipts retain the existing envelope and durable receipt ledger;
their bounded JSON snapshot is `{"maintenance_v2":"<1024-byte block base64>",
"outcome":N}`. Finish evidence is reproducible through a fresh status nonce after
loss/reboot. Interpret the control record phase, actual boot/selector truth and
ADMIN outcome together; never infer completion from capability or HTTP success.

### Current-boot health and TowneCore consumption

Ordinary signed ADMIN JSON snapshots, including VERIFY_STATE, require
`state_format:2`, `boot_health` (boolean), `recovery` (boolean, actual compiled
application variant) and `ota_state` (u32 SDK state). The existing full UID,
installation hash, lifecycle/authority epochs, authority fingerprint, policy,
boot ID, TLS SPKI and operation bindings remain signed. Unknown/unavailable SDK
state is `4294967295`, never a successful state. The binary block uses the same
SDK-state sentinel at offset 20. Neither representation infers health from VALID.

`boot_health`/bit 1 comes only from
`keyvalet_bootstrap_local_health_confirmed()`: the actual aggregate startup gate,
including successful SDK trial confirmation/readback where needed. It starts
false on each boot and is safely read across tasks. A previously VALID image
that fails this boot's gate reports false while still reporting VALID. A failed
fresh trial reports false and PENDING_VERIFY. Startup confirmation behavior is
unchanged. This flag is not operational READY or actuation authorization.

TowneCore must require the new formats (no earlier-M6 fallback), verify the exact
snapshot hash and existing TLS-key `KEYVALET-STATE-RECEIPT-V1` signature against
the saved device identity, and correlate fresh backend nonce/operation IDs with
its exact authorized ADMIN request. ADMIN proofs still bind request, challenge,
session, boot and accepted installation/lifecycle/authority/policy. Status reads
require the same live session's VERIFY lease, bound to the current lifecycle
hash. Match the status boot ID to that freshly verified boot. A historical
operation receipt is not fresh startup evidence after a reboot or reconnection.
The standalone binary status does not replace the signed VERIFY identity/epoch
check; the two form one existing authenticated maintenance exchange.

Before accepting recovery as ready to stage, require `recovery=true`, current
boot health=true, maintenance/storage health=true, actual expected image and
slot/selection, and SDK VALID. Final normal acceptance requires recovery=false,
health=true, SDK VALID and the approved normal image. Preserve the distinction
between SDK application SHA and raw release-file SHA.

Firmware independently checks current boot health before recovery entry,
normal-image staging/reattachment and activation. Worker ticks and every chunk
or finish request abort a live firmware transfer if health is not confirmed;
no further bytes, STAGED completion or selection is permitted. Existing rejected
ADMIN/replay bookkeeping still applies. Read-only signed diagnostics remain
available when their existing identity, TLS and authorization requirements pass.
No protected storage is cleared or rewritten to repair failed health.

Package metadata requires `maintenance_state_format:2`, and both images must
contain the maintenance=2 capability. Old-M6 images fail the existing exact
capability checks, including fallback validation; no compatibility shim is added.
The 384-byte manifest layout, ADMIN-V1 proof/signature domain, TLS receipt domain,
512-byte maintenance control records, partitions and identity formats do not
change. Red needs separately authorized corrected normal and recovery firmware
before physical OTA qualification; TowneCore changes are a separate task.

## Validation boundary

Host ADMIN tests exercise production authorization, replay, metadata, controller,
receipts and updater logic with explicit SDK flash/boot and TLS workflow models.
The independent TLS suite exercises production key/CSR/chain/slot persistence,
selector faults and restore with ephemeral fixture keys and real cryptography.
Real ESP-IDF normal/recovery builds and package inspection verify actual embedded
descriptors and deterministic application/bootloader/table bytes. No host test
claims physical OTA, real listener timing or power-cut acceptance. All hardware
and TowneCore orchestration acceptance remains separately authorized work.

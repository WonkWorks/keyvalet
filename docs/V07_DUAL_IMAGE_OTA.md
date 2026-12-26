# Dual-image OTA contract

## Green v0.8.0-dev4 to v0.8.0-dev5

TowneCore checkpoint `5c13ea6` records a completed dev4 pair, generation 4
and a synchronized journal through 910. Obtain fresh signed state before
any update. Require the exact approved completed source pair, healthy Normal,
no pending operation and a verified baseline. Retain the historical panic
and unsigned batch provenance. Dev5 preserves reader 3, maintenance format 2,
roles, storage and the consecutive-pair transition. No retirement or
recommissioning is required.

Approve the exact dev5 release in the catalog and admit its Normal source
and build in the operational allowlist with snapshot release enabled.
Qualify the client against the retained dev4 phase-3 record. Use the existing
signed disable, Recovery entry, Normal staging and trial, pair begin,
Recovery staging and trial, return to Normal and signed pair completion.
Verify each boot, SDK VALID and the final signed pair. Reconcile interruption
before any further action. Compare commissioning, TLS, channels, policy,
journal epoch and ACK to the baseline before a separate signed enable.

Enable automatic sync only after backend verification of [signed batches
and non-disruptive ACK](PROTOCOL.md#signed-journal-batches-and-ready-preserving-ack)
is deployed and qualified. Retain existing policy and capability checks.
The dev4 historical panic remains a separate physical qualification item.

## Green v0.8.0-dev3 to v0.8.0-dev4

The [dev4 release](V07_DEVELOPMENT_RELEASE.md#v080-dev4-snapshot-contention)
preserves reader 3, maintenance format 2, the role declarations and the
fixed-partition upgrade procedure. The published packages passed TowneCore's
offline catalog verifier and cross-release pair policy. Green's previous
dev3 OTA completed with phase 3. Its most recent recorded generation is 4.

**Hold physical OTA until the TowneCore client is qualified for a second
consecutive update.** The December 26 client has three independent gates.

1. `src/modules/keyvalet/ota.js` rejects entry to installed Recovery if
   firmware status has phase 3. The previous successful recovery activation
   leaves that durable record. Require signed, healthy, completed source
   evidence for the exact approved installed pair and matching firmware
   record before allowing new entry. Keep existing pending/uncertain guards.
2. `public/assets/keyvalet/maintenance.js` treats any phase-3 pair as target
   completion. `ota-protocol.js` requires an absent pair for PAIR_BEGIN.
   Distinguish the completed source from the target. Bind that source and
   its prior record to the new job before mutation. Verify the new Normal,
   previous pair and fresh transaction evidence before PAIR_BEGIN. The
   firmware chains a completed record to the new pair. Do not delete old
   evidence or authorize an unrelated, incomplete or mixed pair.
3. `src/modules/keyvalet/operational.js` pins dev3 source. Admit the exact
   approved dev4 source and build before restoring operational access.
   Implement [explicit release](PROTOCOL.md#snapshot-release-and-receipt-admission)
   for every verified diagnostic and receipt. A reused socket must release
   the previous receipt before a new proof, including OTA and journal ACK.

Test a second upgrade from a retained completed record with both roles,
interrupted transfers, lost releases, unchanged commissioning and signed
preservation checks. Require OPS_MANAGER approval of the exact dev4 package
and retain dev3 approval. After client deployment and separate authorization,
follow the same disabled, recovery-first sequence below using dev3 as source
and dev4 as target. Verify the approved surviving image at each step.
Reconcile pending custody, confirm closure, preserve generation, credentials,
assignment, channels, journal epoch and ACK cursor. Keep the disabled policy
fixed until final exact-pair verification. Re-enable only by separate signed
operation. No factory replacement or recommissioning is required by firmware.

## Green v0.8.0-dev2 to v0.8.0-dev3

The [UNLOCK-V4 release](V07_DEVELOPMENT_RELEASE.md#v080-dev3-unlock-v4)
uses the same reader 3, maintenance format 2, role descriptors, storage
schemas and flash geometry as v0.8.0-dev2. Green's last recorded identity
is `keyvalet-d40592aa1344`, generation 4, Primary Lock 2 / Reed 2.
Confirm those facts from fresh signed evidence before an authorized update.
Use authenticated OTA. The reader-2 replacement requirement below applies
to v0.7.0-dev4. A healthy dev2 installation needs no retirement or pairing.

1. In TowneCore Settings → KeyValet, an OPS_MANAGER must verify and approve
   the exact immutable dev3 release. Retain dev2 approval for the installed
   source. Verify the approval readback and the full source commit. The
   matching TowneCore commit `e5c2799` requires exactly one approved release
   for that source. Plan a maintenance window with access suspended.
2. Reconcile custody and outstanding operations, confirm closure and finish
   journal ingestion and acknowledgements. Record the accepted identity,
   generation, TLS and authority fingerprints, lifecycle, channel revision
   and masks, reminder policy, journal epoch and ACK cursor. Disable key
   access by signed ADMIN and verify the disabled state. This increments
   policy revision. Keep the disabled lifecycle and cursor fixed throughout
   OTA. Avoid concurrent changes, including ACK, binding and provisioning.
3. Under Manage Devices → Green → Firmware Update, choose
   `keyvalet-v0.8.0-dev3` explicitly. Check device firmware. Require approved
   dev2 Normal, healthy storage, SDK VALID, no pending transaction and the
   expected recovery image. Stop on mismatch. Use Install approved firmware
   with separate authorization. The signed workflow records the installed
   source and preservation baseline before mutation.
4. Follow actions 10, 11, 12, 17, 18, 19, 20 and 21 below. Confirm the old
   Recovery before staging new Normal, then confirm new Normal before
   replacing Recovery. Require a fresh boot identity, exact role and build,
   local health and SDK VALID at every boot. After the return to Normal,
   verify signed phase 3, release eligibility and both exact images.
5. Compare the post-update evidence against the disabled baseline. Require
   unchanged commissioning, credentials, configuration, epoch and cursor.
   Boot and maintenance events can advance the produced sequence. Reconcile
   any uncertainty through signed inspection. Stop on loss, gaps, storage
   degradation or preservation drift. Never repeat a write blindly.
6. Deploy and promote TowneCore `e5c2799` through its guarded deployment
   procedure before restoring access. Verify canonical Staff Origin,
   current identity, healthy journal, approved Normal, `unlock_v4` and
   Primary CLOSED. Restore the prior enablement through separate signed
   ADMIN if authorized, checking the new policy revision. Obtain fresh READY
   and complete [physical acceptance](STATUS.md#physical-acceptance-pending).

The old Normal disappears during the first application write. After pair
begin, legacy Recovery is outside the supported fallback contract. Keep
power stable and use the recorded phase for reconciliation. Factory metadata,
bootloader and partition-table assets are outside the OTA write plan.

## Earlier releases

For v0.8.0-dev1, the same transaction now supports an
operational Normal plus permanently non-actuating Recovery. Both role-specific
reader declarations advance to revision 3; Normal alone advertises actuation.
Exact role/hash/manifest checks remain mandatory. This is intentionally not
dev4 OTA-compatible: a one-time separately authorized USB installation is
required. Future approved revision-3 pairs use the existing two-image flow,
including disabled-device maintenance, both SDK trials and durable completion.
See [release boundary](V07_DEVELOPMENT_RELEASE.md#v080-dev1-operational-release--december-19-2026).
All historical dev2–dev4 results and non-actuation claims below retain their
original image scope.

Development checkpoint contract. Publication is not installation approval or
physical qualification. The published dev1 assets and source checkpoint remain
immutable. TowneCore integration is separate.

The contract introduced in dev2 remains in dev4, with the dev3
[startup-stack correction](V07_STARTUP_STACK.md). Earlier local validation and
integration-preparation statements below are historical. Current release pins
are in [the dev4 release record](V07_DEVELOPMENT_RELEASE.md#accepted-dev4-checkpoint--december-13-2026).

## Green physical qualification — December 13, 2026

Accepted operator-reported test: Green `keyvalet-d40592aa1344`, dev3 → dev4.
Both approved applications were independently installed, booted healthy and
confirmed SDK VALID, then the device returned successfully to dev4 Normal.
Fresh signed pair evidence afterward confirmed phase 3, healthy storage and
release eligibility, with approved pair SHA-256
`c60d681af73d47fb0fc5004bdefdc13e13e3c1a663a91f8de421aa7ae69f8485`.
Firmware-side end-to-end dual-image OTA: **PASSED**.

The original browser exchange failed at final completion acknowledgment.
Subsequent durable signed evidence establishes firmware success, not successful
delivery of that original acknowledgment. TowneCore's later reconciliation
correction has not yet been physically requalified. No production solenoid
unlock was performed; Normal/Recovery actuation inhibits remain unchanged.
This result does not qualify arbitrary power cuts, runtime stack high-water
margin, enclosure installation, power integrity or solenoid/reed operation.

## Compatibility and ordering

Existing ADMIN actions 1–16, normal-only OTA payloads, KVM6CAP1 declarations,
384-byte per-image manifests and firmware/TLS status kinds 1/2 are unchanged.
Application descriptors remain `0.6.0-m6-normal/recovery`. Do not identify a
release using those strings alone. Require immutable file hashes, source
provenance and independent release approval.

1. Inspect accepted UID/installation/authority/TLS/configuration/journal state.
   Existing normal enters the exact approved installed recovery with action 10.
2. Existing M6 recovery stages the approved dev2 normal at `ota_1`, `0x290000`,
   with existing action 11, and separately activates it with action 12.
3. Confirm a new normal boot, exact artifact identity, local health and SDK VALID.
4. Under a fresh VERIFY maintenance lease, inspect the normal manifest. Sign
   action 17 to bind the entire approved pair to this device and normal boot.
5. Inspect the recovery manifest. Sign action 18; upload recovery through the
   existing bounded chunk/finish channel into inactive `ota_0`, `0x10000`.
   Finish independently reads/hashes the actual target, validates SDK image,
   exact size/descriptor, reader and new role capability, and persists STAGED.
6. Sign action 19 against that completed record. Reverify target and fallback,
   then select recovery using the SDK. Obtain a fresh recovery boot/health/VALID
   receipt, not merely an activation acknowledgment.
7. Sign action 20 from confirmed recovery. It verifies both approved images and
   both SDK VALID states, durably records recovery's boot evidence, then selects
   the fixed normal image without rewriting it.
8. After the return trial, confirm normal health/VALID under a new boot ID.
   Sign action 21 to durably complete pair qualification. Inspect fresh signed
   pair status and ordinary installation/TLS/configuration/journal evidence.

Every write is to the inactive application. Both slots remain `0x280000` bytes.
No bootloader, partition-table or data-partition flash API is added. The previous
normal is no longer available once step 2 erases it. During recovery replacement
the confirmed dev2 normal is the surviving repair application; do not promise
two usable images throughout a two-slot update.

## New signed ADMIN commands

All integers are unsigned little-endian. All commands retain the existing
ADMIN-V1 canonical signature, full UID/installation/lifecycle/authority/policy,
boot/session/challenge/op-ID/time binding, durable replay consumption, intent
storage, result receipts and uncertain-outcome reconciliation. No generic signer,
new transport or authority-loss path exists. New commands are LAN maintenance,
not protected-USB mutations. Network OTA has no new GPIO2 ceremony.

Each payload begins with nonce32 at 0, expected policy u64 at 32 and transaction
ID16 at 40. The same transaction ID is used for the pair and recovery transfer.

| ID / operation | Bytes | Remaining fields |
| --- | --- | --- |
| 17 `FIRMWARE_PAIR_BEGIN` | 256 | Approved pair metadata200 at 56 |
| 18 `FIRMWARE_STAGE_RECOVERY` | 188 | Recovery file SHA256 at 56, size u32 at 88, manifest SHA256 at 92, running normal file SHA256 at 124, pair SHA256 at 156 |
| 19 `FIRMWARE_ACTIVATE_RECOVERY` | 120 | Completed normalized firmware-record SHA256 at 56, pair SHA256 at 88 |
| 20 `FIRMWARE_PAIR_RETURN` | 88 | Pair SHA256 at 56 |
| 21 `FIRMWARE_PAIR_COMPLETE` | 88 | Pair SHA256 at 56 |

The 200-byte metadata is normal size u32/hash32/manifest-hash32 at 0/4/36;
recovery size/hash/manifest-hash at 68/72/104; immutable, NUL-padded release ID64
at 136. Both images and manifests must have the same approved release identity.
Pair SHA256 is `SHA256("KEYVALET-OTA-PAIR-V1\n" || metadata200)`.

The role is authenticated through command and manifest, never a supplied flash
offset. Action 18 cannot write normal or execute in recovery. Actions 11/12
remain normal-only; they are refused during an incomplete pair transaction.
Neither old firmware nor old TowneCore is advertised as supporting actions 17–21.

`tools/maintenance_pair.py` is an offline public metadata/payload/status codec,
not a signer or updater. Recovery authorization renewal uses action 18 with the
same transaction, image, manifest, lifecycle and pair hash; the existing live
transfer retains its offset. Reboot/expiry requires fresh authorization and
restart from zero, not an old chunk or proof replay.

## Capability and publication metadata

Both apps retain KVM6CAP1 for legacy readers and append exactly one 32-byte
KVDUAL01 declaration: magic8, role byte (1 normal / 2 recovery), version=1,
features (7 normal / 6 recovery), then 21 zero bytes. Bit 0 is normal-side
recovery writing, bit 1 coordinated pair/return support, bit 2 verified-pair
release gating. Reader hashes in the existing manifests stay unchanged.
Exact approved file hashes authenticate these declarations; markers are not
Secure Boot, attestation or independent authorization.

Factory packaging automatically adds `pair.json` only for a complete dual-aware
pair. It includes metadata hex, pair SHA256, named image/manifest hashes, fixed
role offsets, role-specific capability requirements, ordered signed actions and
intermediate-pair compatibility restrictions. It explicitly denies release
eligibility without boot verification and is covered by the
existing release.json file inventory and SHA256SUMS. Mixed legacy/dual inputs,
different release IDs, malformed manifests or missing pair metadata are rejected.
Legacy/dev1 packages still validate unchanged. The factory manifest and initial
OTA data remain virgin-only; they are never an installed-device update plan.

Dev2 requires separately authorized clean-source checkpoint, independent builds,
immutable package publication and TowneCore approval. Dirty local validation
builds cannot pass clean-provenance packaging and are not release assets.

## Durable state and read-only evidence

Two 512-byte SHA256-sealed aggregates, `kv_maintenance/pair0` and `pair1`, contain:

| Offset | Field |
| --- | --- |
| 0 | KVDUAL01 magic8 |
| 8 | Phase: 1 normal approved / 2 recovery confirmed, return intended / 3 complete |
| 9 | Reserved zero7 |
| 16 | Generation u64 |
| 24 | Previous aggregate SHA25632 |
| 56 | Original full lifecycle-record SHA25632 |
| 88 | Transaction ID16 |
| 104 | Approved metadata200 |
| 304 / 320 / 336 | Initial normal / confirmed recovery / final normal boot IDs16 |
| 352 | SHA256 of UID21 + installation32 + lifecycle epoch16 |
| 384 | Reserved zero96 |
| 480 | SHA256 of bytes 0–479 |

Mirrors must be identical or adjacent hash-linked generations. A single initial
generation-1/phase-1 record is allowed after an interrupted first commit; missing
later mirrors, corrupt records and unexplained generations fail closed.
Before advancing, the current generation is repaired to both mirrors, so repeated
power cuts cannot produce a generation gap. Each commit has independent readback.
No boot automatically repairs, advances, selects or resumes anything.

`admin_maintenance_status` accepts an explicit new `kind: "pair"` under the
existing VERIFY lease. It returns the same TLS-signed 1024-byte KVMSTAT2 envelope,
kind=3. Common boot/running/selected/OTA fields are unchanged; bytes 240–751 hold
the pair aggregate; 752–755 retain live/restart/STAGED/handle flags; 756–787 hold
the actual app's dual capability; 788 pair hash32; 820 record hash32; 852 phase;
853 storage-valid boolean; 854 presence boolean; 855 current release-eligible
boolean; 856 normalized firmware-record hash32; 888–1023 zero. Presence at byte 9
now refers to the pair. Missing pair state is ordinary absence, not qualification.
Kind 1/2 reserved bytes remain zero for unchanged legacy host parsers.
Actions 17/20/21 result receipts use kind 3; recovery stage/activation use kind 1.
Decode only after verifying the existing receipt signature and fresh request/
device/boot correlation. Reading status never repairs or writes storage.
The existing connection-time ADMIN reconciler may persist a recovered result
receipt for a previously signed intent; it never replays the mutation or advances
the pair. Distinguish that bookkeeping from the read-only status request itself.

### Completion ordering and uncertain acknowledgment

Action 21 validates signed authorization and the proposed pair, persists ADMIN
intent and consumes replay authorization, then revalidates during application.
It requires selected healthy Normal, phase 2, a boot ID different from the
initial Normal boot, both images SDK VALID, exact approved whole-image hashes
and role markers, and the bound lifecycle/transaction. It repairs existing
mirrors and commits/reads back COMPLETE before generating the signed outcome,
persisting the ADMIN result and transmitting the WSS acknowledgment. It does
not select another boot target or rewrite either application.

Image verification is synchronous, including SDK verification, whole-image
hash/capability scanning and a separate dual-marker scan. Target construction,
application and successful receipt eligibility each validate both images.
A client timeout or failed acknowledgment can therefore follow durable success;
no measured completion latency or specific timeout cause is inferred here.

Completion is **not a repeatable idempotent no-op**: a fresh action 21 against
phase 3 is rejected because phase 2 is required. Never resend an uncertain
proof. First obtain fresh signed `admin_maintenance_status`, `kind: "pair"`,
under a VERIFY lease. Require phase 3, valid/present storage, approved pair
metadata/hash and current release eligibility, correlated with healthy selected
Normal. A still-incomplete valid phase-2 transaction can be considered for a
fresh separately authorized completion without image retransfers, only after
reconciliation and all preconditions pass. Corrupt/conflicting state fails closed.

Firmware kind-1 OTA activation phase 3 means QUEUED, not pair COMPLETE.
Ordinary firmware status and diagnostics are not substitutes for kind-3 pair
evidence. `status.pair` is a host-decoded representation of the signed binary
snapshot, not a literal firmware JSON field. Factory2 lacks pair-kind support.

## Release and interruption safety

RELEASE_DEVICE action 16 and its 104-byte payload are unchanged. Its preflight
now also requires phase 3, matching commissioned owner, no live transfer/restart,
healthy selected current boot, both slots SDK VALID and both actual images equal
the approved hashes with the exact role-specific dual markers. It returns
`RELEASE_VERIFIED_PAIR_REQUIRED` otherwise. Historical boot evidence or matching
descriptor strings alone cannot qualify a mixed pair. A completed pair remains
image-qualified across legitimate authority/policy rotation within its same
installation and lifecycle epoch.

The original release gate still executes before credentials/settings/network.
Absent `kv_release` means ordinary existing-M6 startup. Empty/corrupt/conflicting
release control still quarantines. Pair progress NEVER creates `kv_release`.
An active release gate rejects updater mutations; incomplete release control
continues to pin its exact image set. No rollback to a release-unaware image is
introduced during an active release.

| Interruption | Surviving application / permitted repair |
| --- | --- |
| Initial normal erase/upload | Existing selected recovery; fresh authorized normal upload |
| Normal unconfirmed trial | SDK aborts on next reboot and falls back to existing recovery |
| After normal VALID, before pair begin | Normal remains usable; release unavailable without a qualified pair |
| Pair commit | Read-only ADMIN reconciliation plus validated mirror selection; no automatic replay |
| Recovery erase/upload | Selected confirmed normal; fresh action 18 restarts exact approved recovery from zero |
| Recovery verified but not selected | Normal remains selected; inspect STAGED and request separate action 19 |
| Recovery unconfirmed trial | Next reboot falls back to confirmed normal; repair/retrial only the bound recovery |
| Recovery confirmed, before/during return | Inspect actual selection; new action 20 only if needed |
| Return normal unconfirmed trial | Fall back to confirmed recovery; fresh signed action 20 may retry |
| Final completion commit | Read signed phase/hash and both images/states; never blindly repeat completion |

SDK target erase and inactive OTA metadata invalidation are destructive even
before chunks arrive. The overwritten image is not counted as fallback. Trial
failure is not an immediate automatic reboot: rollback occurs on a subsequent
reset while PENDING_VERIFY. VALID firmware does not roll back for transient
Wi-Fi loss. Unknown selection/commit outcomes require fresh signed inspection.

After an unconfirmed return trial rolls back, action 20 has one narrow retry:
phase 2 may reselect the exact unchanged previously confirmed normal image in
SDK ABORTED state, from healthy VALID recovery, under a new signed proof. No
UNKNOWN, INVALID or pending target is admitted. Pair completion and release
still require both applications VALID. This is an explicit retry, never an
automatic selection or a different-image repair bypass.

Once new ADMIN actions have been persisted, the old recovery's ADMIN decoder
cannot be assumed to understand them. Begin the pair only after new normal is
confirmed VALID; after that, count the new normal as the repair application,
not old recovery. Arbitrary record corruption is a reviewed-service condition,
not permission to erase records, reset trust, substitute firmware or initialize
fresh credentials. Changing lifecycle/authority mid-transaction invalidates its
binding and is not a supported continuation.

## Preservation and remaining qualification

No FRESH enrollment, TLS renewal, Wi-Fi replacement, factory initialization,
release cleanup, journal reset or replay reset is invoked. Legitimate ADMIN,
replay/maintenance records, startup journal appends and version initialization
may change. Existing retained journal data remains subject to normal ring
capacity, not an indefinite archival promise. Solenoid inhibition is unchanged.

Host coverage uses actual ADMIN crypto/replay/NVS/controller/OTA code with
synthetic flash and SDK adapters; independent normal/recovery processes share
only synthetic storage. It tests both transfer directions, role/hash rejection,
replay/renewal, mirror/erase/chunk/selection cuts, unconfirmed trials in both
directions, signed read-only reconciliation, corrupted pair state and identity/
settings/Wi-Fi/TLS-model/journal preservation. Separate release tests retain
absent/empty/corrupt release-control coverage and exercise the new pair gate.
These simulations do not certify real flash/NVS power-loss behavior or physical
timing. Green-only physical qualification requires separate authorization.

TowneCore must extend its approved catalog, capability/status parser, constrained
signing adapter, artifact delivery and browser phase/reconciliation logic for
this contract. One operator update intent can orchestrate separately signed
steps, but publication alone grants no authority. No TowneCore or cloud change
is included here; Red and Green remain untouched.

## Local validation result

Focused validation passed, without hardware or TowneCore tests:

- Actual ADMIN normal/recovery regressions plus 159 cross-process dual-image
  checks under ASan/UBSan (leak detection disabled for the fork-based fixture).
  Existing journal records and a signed-bound journal epoch are seeded before
  the update and preserved through the simulated power-cut matrix.
- RELEASE_DEVICE: 335,805 normal plus 335,818 recovery checks and independent
  canonical vectors, including absent/empty/corrupt control and the pair gate.
- Eleven feedback/event fixtures and six identity/normal/recovery integrations.
- Six factory-package tests, including the unchanged real dev1 package and
  dev2/mixed-package rejection; three independent pair-codec test groups.
- Stack-allocation ownership and whitespace checks.
- ESP-IDF v5.5.5 normal/recovery builds: 1,253,600 / 1,250,560 bytes, both within
  the 0x280000-byte slots. SDK image validation, unique dual markers, canonical
  manifests and pair metadata verified against the actual local build outputs.
- Generated partition table unchanged; both bootloaders byte-identical to dev1
  (`77bdc39fe6f6307c8e5711685c79de77ebe712890214636524d219b229c52a64`).
  Compiler dependency inspection confirms no ignored historical local credential
  headers were included. All eight historical P0 checksums remain unchanged.

These local validation builds are not release artifacts. Release qualification
must independently rebuild both variants twice from the clean committed source,
compare complete packages and publish the resulting qualification metadata.
Physical OTA qualification and TowneCore approval remain separate requirements.

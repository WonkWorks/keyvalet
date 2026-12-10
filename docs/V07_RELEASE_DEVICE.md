# RELEASE_DEVICE — normative firmware contract v1

This is the firmware contract for a future TowneCore client, not authorization
to operate a device. Both applications must be built with this implementation
and ESP-IDF v5.5.5 rollback support. Existing M6 binaries without `KVRELEASE1`
are deliberately ineligible. Firmware, partitions, hardware UID/eFuses and the
M6 actuator inhibit are unchanged. No TowneCore or live installation was changed.

## Authorization and payload

ADMIN-V1 action **16**, exact name **`RELEASE_DEVICE`**, is appended after action
15. All earlier numbers/domains are unchanged. It is distinct from DEAUTHORIZE:
a tombstone cannot authorize release and is never interpreted as released-clean.

Use the existing ADMIN JSON/canonical signature contract in
[M6_ADMIN_LIFECYCLE.md](M6_ADMIN_LIFECYCLE.md). Require ENROLLED, **disabled**,
no staged successor, the current association key, and exact UID, installation
hash, lifecycle epoch, authority epoch and policy revision. READY/key access
is neither needed nor sufficient. Recovery must be selected/running/VALID,
locally healthy, with healthy settings, reconciled ADMIN state, no maintenance
operation, no active outputs and every monitored input known closed/no alarm.
Unknown default-NVS entries, insufficient NVS space or incompatible images deny
initiation; they never authorize broader deletion. Do not disable monitoring to
work around an open-input failure.

Only physically attached **recovery USB 0x83, intent 4** can execute it. WSS
cannot release. Existing ADMIN begin/proof freshness remains: 30-second device
challenge, proof issued at most 15 seconds in the future, expiry strictly in the
future, lifetime at most 60 seconds, boot/session/exact-operation binding and
one-use challenge. The existing security adapter durably consumes operation ID
and nonce replay before any release-control write. Never retry a lost proof.
GPIO2 must be pressed after arming, held at least 5000 ms and less than 10000 ms,
then proof submitted within 15 seconds of release and the 60-second USB arm.
Do signing preparation before that hold. USB possession alone cannot initiate.

The payload is **104 bytes**, no optional/reserved bytes or trailing extensions:

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 32 | Nonzero backend nonce (existing ADMIN prefix) |
| 32 | 8 | Expected nonzero policy revision, unsigned little-endian |
| 40 | 32 | Fixed erase-profile SHA-256 |
| 72 | 32 | Approved actual firmware image-set SHA-256 |

The request's `payload_hex` is lowercase hex of exactly these bytes.
`payload_sha256 = SHA256(payload)`. UID/installation/lifecycle/authority/policy,
fresh challenge, operation ID and operation name are already signed by ADMIN-V1;
they are not redundantly encoded in this payload. No separate release ID exists:
the 16-byte ADMIN operation ID identifies this transaction.

## Fixed profile and image-set identity

The exact ASCII profile is `keyvalet_release_profile` in `main/release_record.c`,
also independently reproduced as `PROFILE` in `tests/release_vectors.py`.
Hash all its bytes including the final LF, excluding C's terminating NUL:

```
KEYVALET-RELEASE-PROFILE-V1
nvs:00009000:00004000:logical:keyvalet,keyvalet_wifi,kv_maintenance,keyvalet_jrnl,keyvalet_sync,nvs.net80211
retain:phy/cal_version,phy/cal_mac,phy/cal_data,kv_release/r0,kv_release/r1
replay_nvs:00790000:00010000:erase-ff
journal:00510000:00280000:erase-ff
tls_nvs:007a0000:00010000:erase-ff-last
preserve:bootloader,partition-table,otadata,phy_init,apps,efuses
unknown-default-nvs-entry:reject
completion:physical-usb-verify;adoption:new-key-new-installation-new-epoch-new-tls
```

Profile digest: `f079d3939e93f446c6271e8cb5e6df78686af48bd42e2a9ae8212eb69d04a7f9`.
All bounds are compiled, not accepted from a browser. Require 8 MiB flash,
unencrypted matching partitions and the unchanged partition-table digest
`ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad`
(exact 3072-byte SDK table, excluding the rest of its sector).

Image-set identity is 160 bytes, zero-initialized; integers unsigned LE:

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 / 4 / 8 | 4 / 4 / 32 | Normal flash offset / exact image byte count / SHA-256 |
| 40 / 44 / 48 | 4 / 4 / 32 | Recovery offset / exact image byte count / SHA-256 |
| 80 / 84 | 4 / 32 | Bootloader exact image byte count / SHA-256 from address 0 |
| 116 | 32 | Partition-table SHA-256 |
| 148 | 4 | Release compatibility version 1 |
| 152 | 8 | Required zero |

`image_set_sha256 = SHA256(ASCII("KEYVALET-RELEASE-IMAGE-SET-V1\n") || identity160)`.
Image lengths come from SDK image verification, not host-controlled ranges.
Each application is SDK-verified, project `keyvalet`, IDF `v5.5.5`, version
`0.6.0-m6-normal` or `0.6.0-m6-recovery`, and contains the 16 bytes
`KVRELEASE1 || 01 || role || 00000000`, role 1 normal/2 recovery. Both roles
must be present, in distinct existing 0x280000-byte OTA slots. Role markers are
compatibility evidence, not signatures; the **whole approved binary hashes**
are bound by the current authority. Version 1 keeps the existing M6 development
image names, not an unapproved v0.7 release/version/package change.

TowneCore must calculate this digest from an approved package and compare the
device's read-only actual identity. Do not blindly sign a device-supplied digest.

## Storage, retirement and interruption

The retained default-NVS namespace `kv_release` contains only `r0`/`r1`, each a
1536-byte explicitly encoded versioned record. It is outside every dedicated
erased partition. The initial signed public intent and every transition use
commit plus independent readback. Preflight requires at least 164 free NVS
entries (two records plus copy-on-write replacement and index margin).

| Record offset | Bytes | Meaning |
| --- | --- | --- |
| 0 / 8 / 12 | 8 / 4 / 4 | `KVREL001` / stage u32 / length 1536 u32 |
| 16 / 24 | 8 / 32 | Nonwrapping generation u64 / previous record SHA-256 |
| 56 / 77 | 21 / 3 | Full UID ASCII / zero padding |
| 80 / 96 | 16 / 32 | Operation ID binary / original backend nonce |
| 128 | 32 | SHA-256 of exact old 512-byte lifecycle record |
| 160 / 192 / 208 | 32 / 16 / 32 | Old installation / lifecycle epoch / authority fingerprint |
| 240 / 272 | 32 / 32 | Old TLS SPKI / leaf certificate fingerprints |
| 304 / 336 | 32 / 32 | Profile / image-set digest |
| 368 / 528 | 160 / 48 | Exact image identity / retained safety settings (schema-5 codec) |
| 576 | 64 | Pre-erasure receipt signature, big-endian r followed by s |
| 640 | 512 | New lifecycle target; zero before ADOPTING |
| 1152 / 1184 / 1216 | 32 / 32 / 32 | New FRESH SPKI / leaf / exact 420-byte request SHA-256; zero until the first accepted new-key/physical FRESH proof |
| 1248 | 256 | Required zero |
| 1504 | 32 | SHA-256 of bytes 0..1503 |

Only identical valid mirrors or a valid adjacent hash-linked transition are
accepted. A single initial generation-1 INTENT and missing second key is a valid
first-write cut. Missing later mirrors, invalid lengths/digests, incompatible
records, conflicting same-generation copies or skipped generations quarantine.
An existing empty control namespace is **not** fresh. Repair a valid partial
mirror before advancing again; never repair corruption using a guessed copy.
An uncertain write latches this boot closed; reboot to reconcile actual storage.
If power fails after the namespace is allocated but before its first complete
record, the empty namespace deliberately quarantines. There is no durable
authorized intent to resume in that case; a separately reviewed service recovery
is required. Do not delete control or restore old authority as a workaround.

The stages are sequential; ADOPTING alone also permits a hash-linked same-stage
update of its FRESH TLS/request binding after a complete fresh new-key/physical
proof. This update never changes the target or old retirement receipt:

1. **INTENT** — durable irreversible authority boundary. Deny old ADMIN,
   enrollment/migration and operational authority immediately. Reboot required;
   no erasure allowed in this boot with old subsystem handles/cached keys.
2. **DEFAULT** — namespace-local `nvs_erase_all`/commit of the six owned
   namespaces, **not** whole-partition or whole-flash erase. Verify no owned
   entries remain. `nvs.net80211` is not classified as calibration.
3. **REPLAY** — erase/read back each 4096-byte sector of replay_nvs.
4. **JOURNAL** — same, journal only.
5. **TLS** — same, tls_nvs last, including keys/chains/selectors/candidates.
6. **VERIFY** — rescan all three entire partitions for 0xff, owned NVS absence
   and unchanged approved applications/bootloader/table/layout.
7. **CLEAN** — `released_clean:true` only following that verification.
8. **ADOPTING** — separately signed by the **new** key and physically confirmed,
   with an exact durable fresh lifecycle target; only new provisioning/FRESH.
   After FRESH proof, persist/read back its new SPKI, leaf and request hash
   **before** trust creation. New TLS binding cannot be inferred from LC alone.
9. **PAIRED** — exact target trust read back after normal startup health/new TLS
   verification; the new authority may use ordinary administration, not actuation.

A new release from PAIRED may start a new linked INTENT after full new-current-
authority authorization. No path from DEAUTHORIZED resurrects an old authority.

Boot reads release control immediately after default-NVS initialization, before
settings, security/replay, journal, TLS or Wi-Fi. INTENT through CLEAN,
ADOPTING in recovery, and all uncertainty/corruption start **restricted USB
only**. No old TLS/Wi-Fi initialization or signing occurs on these boots.
PAIRED requires a valid lifecycle in the committed new epoch, not absent trust.
ADOPTING normal permits absent trust or **exactly** the staged new record, never
a different/legacy/tombstone trust record. Later legitimate firmware maintenance
under the new paired authority is not pinned forever to the old release images.

Cleanup resumes only after another physical USB confirmation following reboot;
it deliberately repeats the interrupted partition from sector zero. Cleanup has
no OTA writes or image writes. Four-KiB work is bounded and followed by explicit
readback. Monitored inputs must remain known closed/no alarm before each step;
an input opening pauses cleanup. A physical change cannot undo a sector already
erased/in progress. No result on a lost connection means completion.

The existing controller/input monitor/LED/piezo remain active in restricted mode.
They use the retained safety profile, never ordinary settings/trust/TLS or ACK
NVS. Startup-open still alarms; no suppression grants, pairing shortcuts or
button restart are offered. Corrupt control uses conservative all-input
monitoring, not guessed old settings. Existing 45/30/15 acknowledgment behavior
is unchanged outside restricted mode. Retained enabled sensor/monitoring and
dependency masks are hardware safety configuration: adoption defaults disable
both locks, reset revision to 1 and door timeout to 90 seconds without silently
turning off monitoring. The public receipt also retains the old safety settings.

Default-NVS deletion is **logical**, justified by the shared calibration/NVS
layout. Garbage/wear-leveled flash may still contain obsolete Wi-Fi/trust/settings
bytes. This is not forensic sanitization. Dedicated replay/journal/TLS partition
bytes are actually erased and independently read back. Retained records contain
bounded public release evidence/target, never private keys, passwords or raw
persistent-partition backups. Unknown hardware/calibration state is preserved by
rejecting release, not deleting it. PHY key ownership is from pinned SDK
`components/esp_phy/src/phy_init.c` (`phy/cal_version`, `cal_mac`, `cal_data`).

## Signed pre-erasure evidence

`receipt_body` is exactly record bytes **56..575** (520 bytes).
`receipt_sha256 = SHA256(ASCII("KEYVALET-RELEASE-INTENT-V1\n") || receipt_body)`.
It uses the existing active TLS key/`KEYVALET-STATE-RECEIPT-V1` machinery:

```
KEYVALET-STATE-RECEIPT-V1
<full UID>
<original backend nonce, 64 lowercase hex>
<ADMIN operation ID, 32 lowercase hex>
<receipt_sha256, 64 lowercase hex>
```

Every line ends LF. Signature is P-256/SHA-256, fixed 64-byte r||s (128 lowercase
hex). The backend verifies it against its previously verified old TLS certificate
and matches its SPKI/leaf, authority/installation/epoch/trust, exact intent,
approved images and profile. Require RF-connected entropy and ready TLS before
initiation; no new signer/key-generation bypass is introduced.

The statement means **AUTHORIZED_INTENT_NOT_ERASE_COMPLETION**. Its signature
is prepared after verified ADMIN replay consumption and persisted *with* the
first intent; it is not exposed until durable retirement/readback succeeds.
It never asserts that future erases have happened. This atomic combination means
an interrupted release never needs to reload the old TLS key to recover a lost
receipt. Body/signature remain unchanged throughout progress/adoption and can
be retrieved after TLS destruction, until a separately authorized later release
replaces this bounded last-transaction record. Corrupt evidence/control quarantines rather
than inventing/re-signing a result. Only physical USB supplies final completion
evidence; there is **no post-erasure device signature** or permanent attestation.

## RELEASE-USB-V1 (Improv vendor RPC 0x86)

Existing outer Improv framing/checksum applies. Body fields are binary; offsets
and counts are LE. Result strings use the same existing Improv result envelope.
This is not a LAN protocol, raw-flash API, new signer or unauthenticated reset.

| Opcode | Exact body and result |
| --- | --- |
| 0 | 33 bytes: opcode, fresh nonzero verifier nonce32. Snapshot result `RELEASE-USB-V1`, decimal total bytes, SHA-256 of exact JSON bytes. |
| 4 | 4 bytes: opcode, u16 offset, u8 count 1..100. One lowercase hex chunk string; offsets/count must lie entirely within captured snapshot. |
| 1 | 120 bytes: opcode, version=1, purpose u8, UID21, current record SHA-25632, target SHA-25632, fresh client nonce32. Purpose 1 cleanup / 2 fixed normal handoff / 3 stage adoption. Target hash zero for 1/2, nonzero for 3. |
| 5 | 4..223 bytes: opcode, u16 exact next target offset, 1..220 bytes. Purpose 3 only, exactly 512 total target bytes. |
| 2 | Purpose 1/2: one byte; purpose 3: opcode followed by 64-byte new-key signature. Consumes the one-use GPIO2 confirmation. |
| 3 | One byte: bounded cleanup progress step; permitted only after purpose-1 confirmation in this restricted boot. |
| 6 | One byte: cancel volatile ceremony/cleanup grant; no reversal of intent. |
| 7 | One byte: reconcile durable ADOPTING target after normal startup/new TLS. Returns `PAIRED_NEW_LIFECYCLE` or `ADOPTION_NOT_CONFIRMED`. May update release control, not a read query. |

Opcode 1 returns `ARMED`, boot16 hex, fresh device nonce32 hex, `60`,
`FIVE_SECOND_RELEASE_BEFORE_TEN_REQUIRED`. GPIO2 must start after arming,
hold approximately six seconds, release, submit opcode 2 within 15 seconds and
the arm's 60 seconds. Restricted boots use SDK `bootloader_random_enable`'s
internal entropy source solely around nonce generation, never concurrently with
Wi-Fi. This does not start a network listener. A confirmed cleanup grant remains
valid only for this fixed transaction/current restricted boot until cancel or
CLEAN; the expired signing arm cannot extend or switch its purpose/target.

Opcode 0 is read-only even in quarantine: nonce echo, UID, numeric stage,
generation decimal string, record/profile/actual-image-set hashes, complete
160-byte `image_identity_hex`, variant/running offset/OTA state, inputs_safe,
quarantine/reboot flags, authority gate flags, receipt body/hash/signature and
target hash and committed `fresh_spki_sha256`, `fresh_leaf_sha256`,
`fresh_request_sha256` (zero until FRESH intent). `receipt_present:false` means zero/placeholder receipt fields must
not be used. `old_authority_retired` and `ordinary_authority_blocked` differ:
after PAIRED the old authority stays retired while the new one can administer.

For completed destruction require **all**: full expected UID and verifier nonce,
stage 7, `quarantine:false`, `released_clean:true`, `owned_nvs_empty:true`,
`replay_erased:true`, `journal_erased:true`, `tls_erased:true`,
`approved_images_match:true`, `images_verified:true`, expected image/profile
identities and `ordinary_authority_blocked:true`. Compare snapshot digest/length
while retrieving chunks; preserve the exact public evidence. Booleans are based
on actual bounded reads, not progress alone. This is unsigned **physical USB**
evidence. Missing/mismatching/partial evidence, silence or disconnection is NO-GO.

Success responses: `RELEASE_INTENT_DURABLE_REBOOT_REQUIRED`,
`CLEANUP_AUTHORIZED`, `PROGRESS`, `RELEASED_CLEAN`,
`ADOPTING_NORMAL_SELECTED_REBOOT_REQUIRED`, `NORMAL_SELECTED_REBOOT_REQUIRED`,
`PAIRED_NEW_LIFECYCLE`. Initial proof response uses ordinary `admin_result`,
with no fictional standard ADMIN outcome-store receipt (that store is erased).

Fail closed on `RELEASE_DISABLED_BINDING_REQUIRED`,
`RELEASE_LOCAL_HEALTH_REQUIRED`, `RELEASE_UNKNOWN_STORAGE`,
`RELEASE_STORAGE_CAPACITY`, `RELEASE_IMAGE_SET_MISMATCH`,
`RELEASE_RECEIPT_UNAVAILABLE`, `RECONCILIATION_REQUIRED` or existing ADMIN
authentication/freshness/physical/replay failures. No release intent on known
preflight rejection. `RELEASE_UNCERTAIN_REBOOT_REQUIRED`,
`ADOPTION_UNCERTAIN_REBOOT_AND_RECONCILE`, `RELEASE_QUARANTINE`,
`RELEASE_QUARANTINE_OR_REBOOT_REQUIRED`, `RELEASE_STORAGE_ERROR`,
`RELEASE_READBACK_FAILED`, `RELEASE_VERIFICATION_FAILED` and
`HANDOFF_FAILED_RECONCILE` require stop/read-only reconciliation, not blind retry.
`RELEASE_PAUSED_NOT_SAFE` permits progress only after safe inputs are established;
`RELEASE_NOT_CLEANING` is not completion. Malformed/wrong-purpose/out-of-order
USB bodies return the existing Improv command error and have no authorized effect.

## Same-UID commissioning and recovery-to-normal handoff

After verified CLEAN, build a new standard **512-byte schema-2 lifecycle target**:
same full hardware UID, **different installation hash, lifecycle epoch and
association public-key fingerprint**, ENROLLED but disabled, no successor,
authority epoch/policy revision 1, fresh nonzero transition ID. No old authority,
TLS identity or signed proof is reused. An installation that historically shared
one association key must arrange a different authority for this re-pair; this
contract does not silently rotate or restore credentials on the installation's
behalf. Mode 2 of the old 420-byte FRESH request remains reserved/rejected.

1. Capture new RELEASE-USB-V1 CLEAN evidence; approve its record hash. Prepare
   target512/hash and a new-key signing operation. Arm purpose 3, transfer target,
   sign this exact ASCII (final LF included), then do GPIO2/submit:

   ```
   KEYVALET-RELEASE-ADOPT-V1
   <full UID>
   <current CLEAN record SHA-256, 64 lowercase hex>
   <SHA-256 of exact new target512, 64 lowercase hex>
   <arm boot identity, 32 lowercase hex>
   <arm device nonce, 64 lowercase hex>
   <client arm nonce, 64 lowercase hex>
   ```

2. Firmware verifies possession/physical gate and persists ADOPTING **before**
   selecting only the previously approved normal image via SDK rollback/otadata.
   It does not select arbitrary offsets/images. Stop/reboot/reconcile; no host
   substitute raw OTA writes. A cut before selection leaves recovery restricted
   in ADOPTING: arm purpose 2 and physically confirm the exact fixed handoff.
   A failed normal trial rolls back to that restricted recovery; staged target
   survives and no old credentials are revived. Incompatible images quarantine.
3. On normal boot ADOPTING alone permits new USB Wi-Fi/TLS provisioning and the
   existing FRESH ceremony. Keep HTTPS/WSS authority offline until PAIRED. Prepare
   a fresh TLS key/CSR/certificate through existing 0x82 and provision new Wi-Fi.
   RF/clock/local health/rollback VALID and all existing FRESH image/package/
   TLS bindings still apply. Use exactly the staged lifecycle target, not a new
   guessed target on retry. FRESH still requires its **own fresh** signed GPIO2
   ceremony. Its exact request hash and SPKI/leaf are committed/read back in
   release control before trust is created. No trust mutation occurs merely from
   staging ADOPTING.
4. After FRESH persistence, reboot and reconcile normal startup health, exact
   durable target, fresh active/ready SPKI and leaf **equal to the committed
   FRESH binding** and unequal to the old values, no TLS candidate,
   and unchanged approved image-set. Opcode 7 completes PAIRED once these hold
   (normal startup also attempts this reconciliation, but clock/network may not
   yet be available). A cut between trust creation and PAIRED safely reconciles
   that exact target; absent trust may repeat the authorized FRESH ceremony;
   different/corrupt trust quarantines. Neither result uncertainty nor a reset
   permits replacing the staged target.
   If its new certificate expires or needs replacement before completion, USB
   may provision a new certificate/key, but opcode 7 cannot accept substituted
   fingerprints. Repeat **all** FRESH image/health/TLS/new-key signature and
   GPIO2 gates for the same target to durably rebind the exact new 420-byte
   request. In this ADOPTING-only case an already committed exact target is
   independently read back, not overwritten/re-enrolled. Any nonmatching trust,
   tombstone or PAIRED device is ineligible. This explicit CLEAN-descendant
   recovery exception is not general enrollment of an existing trust record.
5. Verify stage 9 plus existing read-only FACTORY-USB startup and TLS public
   status: expected UID, normal image/offset, OTA VALID, startup health, disabled
   enrolled new installation/epoch/authority and new ready TLS fingerprints.
   Only then should TowneCore label the *new* enrollment complete. M6 actuation
   remains inhibited. The old retirement receipt is not new-enrollment authority.

No whole-flash reset, raw partition export, credential initialization/replacement
of a paired device, normal-image bypass, blanket USB ADMIN or LAN reset is added.
Corrupt/unreadable control is a service/quarantine condition, not permission to
erase it. Physical ROM/service repair needs a separately reviewed procedure;
do not clear the namespace to manufacture FRESH eligibility.

## Deterministic vectors and offline validation

`tests/release_vectors.py` independently constructs all bytes using Python's
stdlib `hashlib`, `struct`, `zlib`; `tests/release_device_test.py` compares its
results with real C codecs, ADMIN P-256 verification and both platform variants.
Fixture images are **not installable firmware**: 4096 bytes of 0x5a with the
role-specific 16-byte marker at offset 32; bootloader 2048 bytes of 0x5a; the
real SDK-generated partition table. Normal offset 0x290000, recovery 0x10000.

| Vector | SHA-256 |
| --- | --- |
| Profile | `f079d3939e93f446c6271e8cb5e6df78686af48bd42e2a9ae8212eb69d04a7f9` |
| Fixture image-set | `a012680334259eb4960ce5ac47766dbed43db4116e56de0a662dd8e715b99fce` |
| Payload (nonce=0x11 repeated, revision=1, above digests) | `f27bccbfe485082c6d0b7e8b44939b02fb5b2296b18af377557bc73eb3d44739` |
| ADMIN canonical | `9c158ce59f922be5d3531cf0cce905ec968a5b3b9b7174545ee943ab479d1aac` |
| Initial receipt body with domain | `c6f33bc9a1ccb10147736300467b9d40aeffc5f3e940275b89454b09aebeca1c` |

ADMIN vector: UID `keyvalet-001122abcdef`, installation 0x88 repeated 32,
epoch 0x99 repeated 16, authority/policy 1, boot 0x11 repeated 16, session
0x22 repeated 16, challenge 0x33 repeated 32, operation ID binary 15 zero bytes
then 0x02, issued 1800000000, expiry 1800000060. Signature verification uses
test-only P-256 scalar 2; signatures need not be byte-identical (ECDSA nonce).
Receipt vector: operation ID ends 0x01, old installation 0x22 repeated,
epoch 0x33 repeated, old key=P-256 generator, transition 0x44 repeated,
old SPKI 0x66 repeated, leaf 0x77 repeated; settings revision 1/timeout90,
both dependencies, all four sensors enabled/monitored, no enabled locks.
The vector generator emits complete payload/canonical/identity/receipt-body bytes.

Run offline with the pinned SDK/previous host mbedTLS build:

```sh
IDF_PATH=/home/ecash/.espressif/v5.5.5/esp-idf \
KEYVALET_MBEDTLS_BUILD=/tmp/keyvalet-ota-qualification-mbedtls \
python3 tests/release_device_test.py
```

These model NVS/flash failures, not physical power-cut, real NVS capacity/GC,
wear-out, USB/button timing or hardware acceptance. Neither ordinary firmware
hashes nor physical USB evidence attest against a malicious replaced firmware/
ROM operator; no secure-boot/anti-rollback eFuse policy is created here.

## TowneCore implementation requirements

Keep release intent, backend certificate revocation and verified destruction as
**separate** states. Define UI custody/owner approval and audit retention. Use
the existing authority key only for the recovery ADMIN operation, never a new
standing reset signer. Independently approve package/profile/actual UID and
all evidence bindings. Persist intent receipt and USB completion evidence;
do not revoke/delete your only verification certificate before verifying the
pre-erasure signature. Backend certificate revocation is a separate backend
operation, not something the device claims it completed.

Implement bounded Improv transfers and purpose-specific prompts. Prepare all
signing before the physical window, cancel on wrong UID/hash/state/timeout,
and reconcile any uncertain outcome without reusing proofs. Do not report
released-clean on connection loss or a pre-erasure signature. Require a new
installation/key/lifecycle/TLS identity for same-UID adoption; provide two fresh
physical ceremonies (staging/handoff and existing normal FRESH). Do not reuse
old epoch, authority, certificate or replay material. Keep operational binding/
enablement distinct and honor the unchanged M6 actuator inhibit.

Firmware source inventory: `release_record.[ch]` (codec/profile/hash/chain),
`release_device.[ch]` (NVS/platform/USB/state gate), `admin_protocol.[ch]`,
`admin_service.c`, `admin_usb.c`, `app_main.c`, `security.c`, `settings.c`,
`factory_usb.c`, `usb_provision.c`, `web_server.c`, `device_controller.[ch]`,
and `main/CMakeLists.txt`. Existing lifecycle codec, flash layout, TLS receipt
signer and journal formats are reused without new dependencies or a new
telemetry system. Existing LIFECYCLE_TRANSITION event 34, detail 16/value INTENT
records initiation before cleanup; subsequent restricted progress is durable
release control, not fictional journal events after that journal is erased.

## Implementation handoff and validation results

**GO for a separate TowneCore client implementation assignment, not deployment.**
No firmware was deployed, no hardware was accessed, no live signer/credentials
were used, and no Git commit, push, tag, release or TowneCore/cloud mutation was
performed. Existing uncommitted feedback/event work remains in place.

Firmware files changed by this extension (distinct from pre-existing dirty work):

```
main/CMakeLists.txt
main/admin_protocol.c
main/admin_protocol.h
main/admin_service.c
main/admin_usb.c
main/app_main.c
main/device_controller.c
main/device_controller.h
main/factory_usb.c
main/release_device.c          (new)
main/release_device.h          (new)
main/release_record.c          (new)
main/release_record.h          (new)
main/security.c
main/settings.c
main/usb_provision.c
main/web_server.c
```

New tests: `release_device_test.c/.py`, `release_feedback_test.c`,
`release_vectors.py`, and six `tests/release_stubs/` headers. Updated integration
fixtures: `event_log_stub.c`, `event_contract_test.py`,
`m6_admin_integration_test.c`, `m6_admin_test.py`, `m6_bootstrap_usb_test.py`,
`m6_factory_usb_cases.h`, `run_m6_checks.py`. Three stale earlier event/feedback
fixtures were aligned to actual APIs without changing their firmware behavior:
`hardware_profile_test.py`, `tls_transport_test.py`, `m6_factory_package_test.py`.
Documentation links update both ADMIN/FRESH specifications and the existing
event/feedback reports; no event IDs were renumbered or added.

| Check | Result |
| --- | --- |
| `tests/run_m6_checks.py` in pinned SDK Python | **52/52 test groups passed**; optional supplied-real-factory-package test skipped because no candidate package was supplied/rebuilt |
| Release platform/codec/crypto/gate fixtures | Normal **335,754**, recovery **335,766** checks passed |
| Independent C/Python vectors | All five profile/image-set/payload/canonical/receipt digests match |
| Release fixtures ASan/UBSan | Passed both variants; leak detection disabled under this execution environment |
| `tests/event_contract_test.py` | 11 feedback/event fixtures + 6 integration suites passed; all **40** IDs still unique/documented |
| Existing bootstrap USB | 38 scenarios / 15,095 checks passed |
| Expanded actual FRESH USB/security | 50 scenarios per variant, including exact ADOPTING target, failed binding persistence and read-only trust-resume boundary |
| IDF v5.5.5 normal build | Passed, **1,247,216 bytes**, compatible release role marker verified |
| IDF v5.5.5 recovery build | Passed, **1,243,904 bytes**, compatible recovery marker verified |
| Layout/config and historical P0 | No partition/default-config changes; both generated table digests unchanged; all eight historical P0 SHA256SUMS entries passed |
| Whitespace/index | `git diff --check` passed; nothing staged/committed |

Builds are under `/tmp/keyvalet-v07-release-normal` and
`/tmp/keyvalet-v07-release-recovery`; they are not approved installation packages.
The complete offline runner needs the pinned SDK Python environment (existing
esptool dependency). One existing serial IPC fixture uses a private pseudo-
terminal/local Unix socket, not a KeyValet; the sandboxed IPC restriction was
lifted solely to run that simulator. No tests performed physical USB access.

Remaining physical qualification: both release-aware applications/approved
rollback bootloader as one independently pinned image set; actual 16-KiB NVS
capacity/GC and power cuts at namespace/record/erase/adoption boundaries;
GPIO2 timing and restricted ADC-entropy/USB behavior; startup-open alarms during
cleanup/pause/reboots; fixed normal trial/rollback under the real bootloader;
new TLS/FRESH completion and readback. Corrupt/empty control and loss of the
staged new authority require separately reviewed service handling, never an old-
authority fallback. Logical default-NVS deletion is not forensic sanitization.

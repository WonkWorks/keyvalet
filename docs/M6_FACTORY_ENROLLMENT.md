# M6 factory installation and fresh enrollment

Authoritative firmware/browser handoff: FACTORY-USB-V1 and
KEYVALET-FRESH-ENROLL-V1. Development candidate only. No hardware operation,
release publication, operational enablement or actuation is authorized here.
The accepted physical network OTA at `408e57d35198fd14ba7ddf90ea70deb9fe8ed09d`
remains historical evidence; its binaries and profiles are not this release.

## Factory artifacts and eligibility

`tools/package_factory.py` packages independent clean normal/recovery IDF v5.5.5
builds. `tools/qualify_factory.py` reuses the existing four-build qualification
runner, retaining two clean source worktrees and comparing all eleven release
assets byte-for-byte. Never use the historical single-app/duplicated-slot
packager or the commissioned-device bootstrap installer for virgin installation.

| Ordered artifact | Offset | Maximum erase end |
| --- | ---: | ---: |
| bootloader-m6-rollback.bin | 0x000000 | 0x008000 |
| partition-table.bin | 0x008000 | 0x009000 |
| ota-data-factory.bin | 0x00d000 | 0x00f000 |
| keyvalet-m6-recovery.bin | 0x010000 | 0x290000 |
| keyvalet-m6-normal.bin | 0x290000 | 0x510000 |

Actual byte lengths, SHA-256 and sector-rounded erase extents are in
`release.json`. The existing table and 0x280000-byte application slots are
unchanged. ESP32-C6-WROOM-1-N8 / KeyValet v0.4.2, 8 MiB, DIO/80 MHz, chip ID 13,
rollback enabled; secure boot/flash encryption are not provisioned by this plan.
Verify actual ROM chip/MAC/full UID, flash capacity and security configuration;
do not infer PCB revision from a chip ID. Require operator-confirmed hardware.

Before ANY factory write, independently pin release.json, verify the exact file
set, every size/hash, image headers/variants and all offsets/erase extents. Require
the entire 8 MiB flash to be 0xff. Inspect in bounded volatile buffers; never save
raw persistent-partition backups or credentials. Nonblank/previously commissioned
or partially programmed hardware is ineligible: STOP, do not erase or treat this
as repair. No erase-all, eFuse changes, raw selector edits or implicit retry.

Program ONLY the five ordered ranges. Disable automatic reset between files.
Independently read back and SHA-256 each exact payload; verify erased padding and
the entire complement of those payloads before first reset. In particular NVS
0x9000..0xd000, PHY 0xf000..0x10000, journal 0x510000..0x790000,
replay 0x790000..0x7a0000 and TLS 0x7a0000..0x7b0000 must remain erased.
Do not extend a write across a gap. Interruption/mismatch means STOP in ROM;
no automatic reset, full restart, repair or reenrollment is authorized.

Initial OTA metadata is exactly 8192 bytes, otherwise 0xff, with one 32-byte SDK
entry at each sector start. Entry layout is little-endian sequence at 0,
20 erased label bytes, state at 24 and CRC at 28. CRC is
`binascii.crc32(struct.pack('<I', sequence), 0xffffffff) & 0xffffffff`, matching
`esp_rom_crc32_le(UINT32_MAX, ..., 4)` over the sequence only.

- First sector: sequence 1, recovery SDK VALID (2).
- Second sector: sequence 2, normal SDK NEW (0).
- The pinned SDK selects normal, records PENDING_VERIFY (1), and production
  startup confirms VALID only after aggregate local health. Unconfirmed reset
  marks normal ABORTED (4), leaving recovery eligible.

Recovery's manufactured VALID selector is NOT evidence of a qualified recovery
boot. Host tests execute the actual pinned SDK selection functions and production
health confirmation, not a substitute Python boot model. Electrical behavior and
physical power-interruption/rollback qualification remain separate.

## Read-only startup status

All operations use Improv Serial vendor RPC **0x85**, ordinary Improv framing and
string-result encoding. Firmware does not expose these operations on LAN. Imports
of the Python codec never connect, sign or write. The CLI in
`tools/m6_factory_usb.py` performs status only; it requires an explicit port, full
UID, approved package and independently pinned release.json SHA-256.

Body `00 || nonce[32]` (nonzero) captures a read-only snapshot and returns
`["FACTORY-USB-V1", decimal_length, sha256_hex]`. Length is below 1536.
Body `04 || offset:u16le || count:u8` reads 1..100 bytes as one lowercase hex
string. Reassemble exact length, verify snapshot SHA, protocol and original nonce.
Concurrent snapshot replacement must fail digest/nonce verification; restart the
read, never accept mixed chunks. No signatures or arming occur on status reads.

JSON fields:

- `protocol`, `nonce`, `uid`, `boot` (nonzero 16-byte boot identity as hex).
- `variant` normal/recovery, actual `offset`, whole-file `image_sha256`,
  `image_bytes`, `image_verified` (SDK image verification plus raw-file hashing).
- `boot_health`, `ota_state` (SDK number, or -1 if unavailable).
- `trust`: FRESH / ENROLLED / RELEASED / LEGACY_INELIGIBLE / INVALID.
- `enabled`, `actuation_inhibited`, `reboot_required`.
- `installation_sha256`, `authority_sha256`, `lifecycle_epoch` (zero when absent).

Initial GO requires expected full ROM-derived UID, exact approved normal file
hash/length, normal/0x290000, image_verified and boot_health true, OTA VALID (2),
FRESH, enabled false, actuation_inhibited true and reboot_required false.
Recovery/fallback, invalid trust, unhealthy boot or unknown OTA state is NO-GO.
The device starts empty stores and safe defaults itself; it does not generate TLS
credentials until provisioning. USB status is physical-channel evidence, NOT a
cryptographic network receipt or hardware attestation. The whole-file hash here
must not be compared to the SDK app digest used by other status formats.

## Commissioning order

1. Connect: virgin check, program/read back, reset, verify fresh startup above.
2. Network: use existing Improv Wi-Fi configuration and the
   [NETWORK-USB-V1 current-network query](M6_USB_NETWORK_STATUS.md) to obtain the
   full assigned IPv4 automatically, without ordinary manual address entry.
3. Security: use existing TLS USB RPC 0x82 to prepare commissioned hostname and
   exact HTTPS Origin with `rotate_key:false`; connected RF is required. Export
   candidate CSR/public key only. Approve issuance through the existing backend,
   initialize valid UTC, install matching certificate, request activation and
   verify active certificate/SPKI, hostname and trusted browser-owned WSS.
4. Use the following FRESH USB ceremony with the backend-owned association key.
   Do not call legacy key-staging/enroll_begin/enroll_complete or M5 adoption.
5. Finish: after APPLIED, explicitly reset, reconnect read-only, verify the exact
   durable disabled lifecycle using existing TLS-key-signed ADMIN VERIFY_STATE
   state_format:2. TowneCore performs explicit acceptance only after verifying the
   signature against the independently accepted TLS SPKI and expected full tuple.

No private TLS key enters/exits the browser; association private keys remain under
backend custody. The device requires current healthy normal, VALID OTA, empty
trust, healthy stores/quiescent outputs, connected RF and active ready/writable
TLS without a pending candidate throughout enrollment.

## Exact FRESH protocol

The request is **420 fixed bytes**. Integers are little-endian; hex text uses
lowercase. There are no ignored fields, JSON normalization rules or trailing bytes.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 1 | protocol version 1 |
| 1 | 1 | entry mode 1 = FRESH; 2 = RELEASED reserved/rejected |
| 2 | 21 | full ASCII UID, no terminator |
| 23 | 32 | canonical Core-workbook installation SHA-256 |
| 55 | 65 | candidate P-256 uncompressed SEC1 public key |
| 120 | 32 | SHA-256 of those 65 public-key bytes |
| 152 | 32 | independently approved release.json SHA-256 |
| 184 | 32 | normal whole-file SHA-256 |
| 216 | 32 | recovery whole-file SHA-256 |
| 248 | 32 | bootloader whole-file SHA-256 |
| 280 | 32 | fixed partition-table SHA-256 |
| 312 | 12 | normal, recovery, bootloader byte lengths, three u32le |
| 324 | 32 | active TLS SPKI SHA-256 |
| 356 | 32 | active TLS leaf certificate SHA-256 |
| 388 | 16 | new nonzero lifecycle epoch |
| 404 | 16 | new nonzero transition identifier |

The backend must independently approve installation, candidate authority and the
entire release catalog. Physical USB custody plus GPIO2 confirmation authorizes
that exact association. Candidate signing proves key possession, not prior
authority. Firmware independently verifies actual normal/recovery/loader bytes,
their exact lengths/variants, fixed table, TLS fingerprints and hardware UID.
The release.json digest is a signed catalog binding, NOT a digest the device can
derive from flash; the backend/browser must verify that digest and its complete
artifact mapping. This is not Secure Boot or fleet-root attestation.

Wire operations and exact replies:

1. `01 || 420:u16le || SHA256(request)[32]` → `["OK"]`; reserves one upload
   for 30 seconds. Concurrent begins cannot replace/extend it.
2. `02 || offset:u16le || bytes[1..220]` → `["OK"]`; exact sequential upload.
   Wrong offset clears it. No persistence and no deadline extension.
3. `03` → `["CHALLENGE", nonce_hex, boot_hex, "60",
   "FIVE_SECOND_RELEASE_BEFORE_TEN_REQUIRED"]`; verifies complete request,
   eligibility and actual identities, then arms the shared physical gate.
4. Prepare/sign these exact UTF-8/ASCII bytes (including final newline), before
   prompting for the GPIO2 hold:

   ```text
   KEYVALET-FRESH-ENROLL-V1\nFRESH\n<420-byte request as 840 hex chars>\n<boot hex>\n<nonce hex>\n
   ```

   Signature: ECDSA P-256/SHA-256, raw fixed-width `r[32] || s[32]`, not DER.
   `m6_factory_usb.canonical()` and `Device.begin()` implement these bytes.
5. Operator presses GPIO2 AFTER arming, holds approximately six seconds (at least
   five, strictly less than ten), releases and confirms immediately. Backend work
   must finish before this prompt. Submit within 15 seconds of release AND the
   60-second challenge lifetime. Use a conservative host deadline/margin; if
   backend signing consumes too much time, cancel instead of rushing.
6. `05 || signature[64]` → `["APPLIED_REBOOT_REQUIRED"]` or
   `["UNCERTAIN_REBOOT_AND_RECONCILE"]`. Proof consumes the challenge even on
   failure. No automatic reset. No automatic retry after lost reply.
7. `06` cancels volatile upload/challenge only; it cannot clear a reboot latch.

GPIO2 is active-low with the approved external pull-up/button assembly and common
ground. Onboard BOOT/RESET are not GPIO2 substitutes. The existing button driver
requires release; pre-held/short/ten-second holds cannot authorize this ceremony.

Lifecycle creation rechecks bindings inside the existing verified writer;
schema 2, ENROLLED, disabled, authority epoch 1, policy revision 1, no successor.
Any persistence attempt blocks further USB mutation until reboot, including
Wi-Fi, TLS, ADMIN and bootstrap changes. Only bounded reads remain available.
Existing security uncertainty handling independently denies network authority.
Lost acknowledgment: stop, explicitly reboot and reconcile signed actual state;
never assume failure means no write. If creation did not commit, only a fresh
authorized ceremony after reconciliation may retry. TLS/Wi-Fi are not rewritten.

## RELEASED boundary

Mode 2 remains reserved/rejected. Ordinary FRESH rejects every existing trust
record, including tombstones, corrupt and legacy records. A tombstone's startup label is
now explicitly `DEAUTHORIZED`, not `RELEASED`. Verified release eligibility is
only the new [RELEASE_DEVICE contract](V07_RELEASE_DEVICE.md): durable current-
authority release intent, restricted cleanup, physical CLEAN verification, then
new-key/physical authorization of an exact ADOPTING target before new credential
provisioning. Existing mode-1 FRESH must exactly match that target and retains all
its prior signing/physical/image/health gates. ADOPTING alone permits a fully
reauthorized certificate/request rebinding when trust is already exactly that
target: independent durable readback only, not replacement/re-enrollment. A
PAIRED record can never use this exception. Recovery remains non-actuating; its narrowly pinned normal
handoff is documented there. No old association key/epoch/TLS or proof is reused.

## Release and TowneCore handoff

Candidate release ID: `keyvalet-v0.6.0-dev-factory2`, superseding the preserved,
unpublished factory1 candidate. Asset base, when separately
approved and actually published:
`https://github.com/WonkWorks/keyvalet/releases/download/keyvalet-v0.6.0-dev-factory2/`
No such publication is performed or implied. Never use `latest`.

Eleven assets: release.json, manifest.factory.json, bootloader-m6-rollback.bin,
partition-table.bin, ota-data-factory.bin, keyvalet-m6-recovery.bin,
keyvalet-m6-normal.bin, normal.ota.manifest, recovery.ota.manifest,
source-provenance.json and SHA256SUMS. release.json pins all payloads/metadata
except itself and SHA256SUMS; SHA256SUMS pins every other asset. TowneCore must pin
release.json independently; a downloaded checksum catalog is not a trust anchor.
Provenance contains clean source commit/tree, SDK/compiler/tool identities and
configuration/ELF hashes, not workstation paths, profiles, secrets or device logs.

Generate candidates from a clean reviewed source with the pinned IDF environment:

```sh
python tools/qualify_factory.py --source "$PWD" \
  --output "$PWD/build-m6-factory-ipv4-candidate" \
  --release-id keyvalet-v0.6.0-dev-factory2
```

Output is new-only; package-a/package-b, qualification.json and four build logs
remain outside Git. Complete asset sizes/hashes are machine-readable in each
release.json and SHA256SUMS; qualification.json records byte-equivalence for all
eleven assets, including the checksum catalog. Do not rebuild historical OTA
artifacts. No qualification profiles, device evidence, private material or
unconfirmed-trial fixture enters these release directories.

TowneCore changes: acquire only on explicit install, use the established bounded
same-origin asset route first, replace P0 merged-image assumptions with this
ordered plan and strict virgin/readback contract, add status/FRESH codecs and
backend canonical authorization, then extend existing acceptance beyond the
M5-adoption-only binding. Do not redo browser-owned WSS or installation hashing.

Preserve maintenance_v2/state_format:2/KVMSTAT2. Renew OTA authorization before
expiry on the same session/transfer, verify exact offsets and latest authorization
binding, reconcile expired transfers explicitly, accept durable staging only from
verified receipts even with a narrow historical timeout, reconnect read-only with
bounds after reboot, and never blindly repeat activation.

Remaining physical gates: virgin factory/Green wizard acceptance, independent
network restoration, deterministic automatic unconfirmed-trial rollback and final
release acceptance. None is claimed by offline tests or candidate artifacts.
## v0.8.0-dev1 scope note

Operational Normal capability does not enable a FRESH or newly commissioned
device. Existing signed commissioning, disabled lifecycle defaults, explicit
channel approval and operational enablement remain unchanged. Recovery cannot
actuate. The v0.8.0-dev1 factory package truthfully reports Normal's structural
capability; startup verification checks it against approved package metadata,
independently of `enabled: false`. See [release boundaries](V07_DEVELOPMENT_RELEASE.md#v080-dev1-operational-release--december-19-2026).

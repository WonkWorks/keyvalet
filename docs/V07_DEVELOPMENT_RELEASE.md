# Development releases

## v0.8.0-dev5 signed journal synchronization

[Immutable prerelease](https://github.com/WonkWorks/keyvalet/releases/tag/keyvalet-v0.8.0-dev5) from
`1335b5625cba913f5ed2c02008c4497929966403`, tree `1a04cd3317e7e0937233b69232e721495d7925c6`.

| Role | Slot | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Normal | ota_1 / 0x290000 | 1261344 | `968d167c3fe176f1e5aa30b5acba7549037d80343a6e442becd0463f6ae184f6` |
| Recovery | ota_0 / 0x10000 | 1255264 | `7fd5d7630f90e42ee0eabcbee37ec216a11bad7630e694cfb31e87f2bc671607` |

Normal runtime identity `1335b5625cba-clean-production-1b62e62e489d30d9206c6f53bea23d5d3321d32e13d1d8c1aed4aab92beb49ea`

Recovery runtime identity `1335b5625cba-clean-recovery-eeadf854ec1ceb8e58be67cfe8fa63b7807b53c7029dbd2d0b3d3e48a4c641e9`

Pair identity `14ac62326e7db499cec64d205b07f0f13870d0a7caa018423ff6a87ccb757f47`

release.json SHA-256 `4923d302ae3ed9a4bf88b044980eb95c5c11cccdb6db4c8cf77baa3bffa8c098`

Two independent ESP-IDF v5.5.5 builds per role reproduced all 12 package files
and both ELFs. The 15 assets include qualification and provenance. Reader 3,
maintenance format 2, SDK configuration, rollback bootloader, partition table
and factory OTA metadata match dev4. The TowneCore offline catalog verifier
and dev4-to-dev5 pair policy passed. All 15 public downloads matched the
local builds and GitHub digests. The immutable tag resolves to the source
commit above.

All 53 regressions passed including the private PTY test run separately.
The event suite, six candidate package tests, both role stack checks and
sanitized ADMIN integration with 165 dual-image process checks passed.
OpenSSL independently verified the commissioned-key batch signatures.
Failure tests exercised cursor commit, readback, receipt signing and reboot
reconciliation. Physical qualification remains pending.

Static DRAM is unchanged. Normal and Recovery BSS remain 91,672 and 95,544
bytes. Application growth is 1,984 and 1,968 bytes respectively. Each batch
adds 169 JSON bytes, one P-256 signature and a transient 7,280-byte TLS slot
copy plus SDK working memory. The selected WSS signing frames total 4,976
bytes before deeper calls. In a 100-read host fixture with eight records,
median elapsed time was 8.2 ms and p95 was 9.6 ms, including serialization
and parsing. A separate run during compilation measured 18.7 ms median and 43.3 ms p95.
The fixture uses simulated storage and no network. Measure
runtime margins and latency on the target before automatic sync.

See the [batch contract](PROTOCOL.md#signed-journal-batches-and-ready-preserving-ack)
and [dev4 upgrade prerequisites](V07_DUAL_IMAGE_OTA.md#green-v080-dev4-to-v080-dev5).
Reproduce from a clean checkout using ESP-IDF v5.5.5 and esptool 4.12.0.

```sh
python tools/qualify_factory.py --release-id keyvalet-v0.8.0-dev5 --output /tmp/keyvalet-v080-dev5-qualification
```

## v0.8.0-dev4 snapshot contention

[Immutable prerelease](https://github.com/WonkWorks/keyvalet/releases/tag/keyvalet-v0.8.0-dev4)
from `7e5476cc0825d823baefef5199a2a5a7d61ab2fe`, tree
`ae49b0b321805f4202053847171fe070bf822b38`. The tag pins the firmware
commit. This release record follows it on main.

| Role | Slot | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Normal | ota_1 / 0x290000 | 1,259,360 | `0d7c26bd896ce1f68015b63a00525461385962c4e1c942b5816cd29d4fa58d9e` |
| Recovery | ota_0 / 0x10000 | 1,253,296 | `97fabc1c569950e609745a3e99d7da8a5e4a1c8b335545533196e50ee3895bea` |

Normal runtime identity `7e5476cc0825-clean-production-f0f8b9bb8bac5d0ab5d91f4cac50186d0a6c9c5f30df576b1834a6548f939566`

Recovery runtime identity `7e5476cc0825-clean-recovery-74128c2c794b230ca80adad7643a5098bd29297c453548260e1d9c22d3cc9057`

Pair identity `a4bb9adc82b70c2bdd5f7b363141ebf3c09c6a430fb383b5443d7ff52e49ef28`

release.json SHA-256 `7ab68c9cd03429b97af4960de9575c2078d28646a5dd0c55a5ee5199fb35dd19`

Two independent ESP-IDF v5.5.5 builds per role reproduced all 12 package files and both ELFs byte for byte. The 15 assets include the qualification record. Reader 3, maintenance format 2, rollback bootloader, partition table and factory OTA metadata match dev3.

All 53 regressions passed across runs including a separate private PTY run. The event suite, six candidate package tests, both startup and connectivity stack checks, and sanitized ADMIN integration including the 165-process dual-image matrix passed. Physical acceptance remains pending.

The new receipt adds 1536 payload bytes and 120 bytes of metadata and alignment. Removing redundant client fields saves 320 bytes. Net static RAM increase is 1336 bytes per image. Normal BSS is 91672 bytes and Recovery BSS is 95544 bytes. The diagnostic slots and capture workspace are unchanged.

The 15 downloaded assets matched the clean builds and GitHub digests.
The [release checksums](https://github.com/WonkWorks/keyvalet/releases/download/keyvalet-v0.8.0-dev4/SHA256SUMS)
cover the canonical package. Source provenance includes both ELF digests.
Reproduce from a clean tagged checkout with ESP-IDF v5.5.5 and esptool 4.12.0.

```sh
python tools/qualify_factory.py --release-id keyvalet-v0.8.0-dev4 --output /tmp/keyvalet-v080-dev4-qualification
```

See [snapshot release](PROTOCOL.md#snapshot-release-and-receipt-admission)
and [Green OTA prerequisites](V07_DUAL_IMAGE_OTA.md#green-v080-dev3-to-v080-dev4).

## v0.8.0-dev3 UNLOCK-V4

[Immutable prerelease](https://github.com/WonkWorks/keyvalet/releases/tag/keyvalet-v0.8.0-dev3)
from `fca114d60593a5e58eac292c7ed47d32cf279dc3`, tree
`0c8603bc3b0ec6d4225680cc9391d9e4cb839f95`. The tag pins the firmware
commit. This release record follows it on main.

| Role | Slot | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Normal | ota_1 / 0x290000 | 1,257,696 | `3c938e28a43ad2276113d4933afc4edcfa58b785e1b6f94d4fa4f6bf26ea27f9` |
| Recovery | ota_0 / 0x10000 | 1,251,568 | `a3d849aa5ac55eb44577eca756a69faa18a3bd6dabfc4032d95db48fb5f96e97` |

Normal runtime identity `fca114d60593-clean-production-3a241b4913a10940424326562d53a88200a9031938e895c4a094626ee9ba52d4`

Recovery runtime identity `fca114d60593-clean-recovery-070bef8a13b79b56639bca9269523ac9a2d29be09eebfd083a1ea74eb6cad670`

Pair identity `a7043b5ac8b63896372c50e528488c792ddbd70c2fa4d27c10ea081369b32255`

release.json SHA-256 `6bc4aef27421f2dd8a29c0e0d00b8db5a50caf20ee03090de7c112fe52e0101e`

Two independent ESP-IDF v5.5.5 clean builds per role reproduced all 12 package files and both ELFs byte for byte. The 15 assets include the qualification record. The release and provenance bind the exact tree, toolchain, role, ELF and image. Reader 3, maintenance format 2, rollback bootloader, partition table and factory OTA metadata match dev2.

All 53 regressions passed across runs including a separate private PTY run. Both startup and connectivity stack checks, six candidate package tests and sanitized ADMIN integration including the 165-process dual-image matrix passed. These are offline results. Hardware qualification and installation authorization remain separate.

The 15 downloaded assets matched the clean local files and GitHub digests.
The [release checksums](https://github.com/WonkWorks/keyvalet/releases/download/keyvalet-v0.8.0-dev3/SHA256SUMS)
cover the canonical package. The ELF digests are in source-provenance.json
and the two-build comparison is in qualification.json. Use the existing
[source and notices](../THIRD_PARTY_NOTICES.md) and reproduce from a clean
tagged checkout with ESP-IDF v5.5.5 and esptool 4.12.0.

```sh
python tools/qualify_factory.py --release-id keyvalet-v0.8.0-dev3 --output /tmp/keyvalet-v080-dev3-qualification
```

The compatibility descriptors remain `0.6.0-m6-normal` and
`0.6.0-m6-recovery`. Use the full runtime identity and image pins.
TowneCore's offline catalog verifier and pair policy accepted the dev2
source and dev3 target. See [UNLOCK-V4](PROTOCOL.md#foundation-normal-unlock-v4)
and [Green OTA](V07_DUAL_IMAGE_OTA.md#green-v080-dev2-to-v080-dev3).

## v0.8.0-dev2 connectivity-stack correction — December 24, 2026

Release target: immutable
[`keyvalet-v0.8.0-dev2`](https://github.com/WonkWorks/keyvalet/releases/tag/keyvalet-v0.8.0-dev2).
Only the READY service's mutex-owned scratch lifetime changes in production;
the connectivity task remains 2,048 bytes. Fresh authorization, revocation,
UNLOCK-V3, fixed-role reader-3 capabilities, storage and partition contracts are
unchanged. See [review and compiler/test evidence](V08_CONNECTIVITY_STACK.md).
The release must reproduce two clean Normal/Recovery build pairs and both ELFs;
published provenance, qualification, checksum and pair assets are the final
source/image identities. Prior releases are not replaced.

The [proposed Green retirement/CLI/recommissioning procedure](V08_GREEN_RECOVERY.md)
requires separate approval. No board or backend action accompanies publication;
the original generation-3 BIND outcome remains unknown. Runtime stack and physical
qualification remain separate from the passing offline checks.

## v0.8.0-dev1 operational release — December 19, 2026

Reviewed source for immutable prerelease
[`keyvalet-v0.8.0-dev1`](https://github.com/WonkWorks/keyvalet/releases/tag/keyvalet-v0.8.0-dev1).
Publication is gated on two independent clean build pairs and byte-identical
packages, binaries and ELFs. The tag and published `source-provenance.json`
identify the exact commit/tree; `qualification.json`, `release.json`, `pair.json`
and `SHA256SUMS` provide the final image hashes, runtime identities and pair pin.
This record does not authorize installation, commissioning or enablement.
Normal replaces the temporary foundation inhibit with current-lifecycle,
connection-specific READY and [UNLOCK-V3](PROTOCOL.md#v080-dev1-operational-revision)
authorization. Recovery remains permanently non-actuating. The old default
`version.txt` and `0.6.0-m6-normal/recovery` SDK role descriptors are unchanged
compatibility identifiers, not the immutable release ID.

`KVM6CAP1` Normal byte 9 is now 1 (actuation supported); Recovery is 0.
Both roles advance reader byte 25 from 2 to 3. New readers require these exact
role-specific descriptors and hashes. In particular new Recovery can validate,
stage and activate future approved operational Normal; new Normal can validate
non-actuating Recovery and complete the existing pair transaction. Fixed slots,
SDK trials, pair formats, storage codecs and signed maintenance actions do not
change. Disabled devices remain eligible for maintenance; no automatic enablement
is added. The existing factory metadata now derives `actuation_inhibited` from
the actual Normal declaration, independently of disabled commissioning defaults.

Dev4 cannot install these revised readers over OTA. Initial v0.8 installation
requires separately authorized manual USB installation; clean factory install
and recommissioning are acceptable. No preservation/migration workaround or
hardware operation is included. The commissioned M5 bootstrap packager explicitly
refuses operational Normal instead of labeling it inhibited. Offline factory
validation retains explicit historical descriptor support; running v0.8 firmware
does not accept historical inhibited readers as its new operational pair.

Status distinguishes image capability, device enablement, channel policy,
connection READY and controller/output state. Factory/ADMIN
`actuation_inhibited` describes the structural image boundary (false for Normal,
true for Recovery), not operational enablement. Diagnostics additionally expose
`actuation_capable` and effective inhibition; existing enablement, READY counts,
reed/alarm and output snapshots remain separate. No new status endpoint exists.

No TowneCore integration, credentials, commissioning records or device access
are changed. TowneCore requires separate UNLOCK-V3 signing, READY-result and
reader/catalog integration before deployment. Runtime stack margin, physical
cutoff/power behavior, Lock 2/Reed 2 wiring and enclosure testing remain open.
No simulated pulse is physical qualification. Accepted dev4 evidence follows
unchanged as history.

### Precommit offline qualification

Passed with pinned ESP-IDF v5.5.5 and its host mbedTLS, without hardware:

- `tests/event_contract_test.py`: eleven event/feedback fixtures and six
  integration runners, covering commissioning, READY, TLS, controller, journal,
  ADMIN and Normal/Recovery trials. Forty event IDs remain unchanged.
- `tests/m6_admin_test.py`, additionally with ASan/UBSan
  (`KEYVALET_ADMIN_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1`):
  actual WSS unlock parser plus lifecycle/P-256/replay/journal/controller/GPIO
  adapters; eleven operational scenarios per variant and the 165-process
  dual-image/power-cut/preservation matrix. SDK flash and peripherals are models.
  Two READY connections deliberately reuse the authorization ID; cross-connection
  and renewed-proof contexts remain distinct. Bad authority/UID/generation,
  unknown/open reed, missing/expired/disconnected READY, disabled/unapproved
  policy, replay/duplicates, busy/faulted controller, journal/timer failure,
  late expiry, unconfirmed startup and in-flight input all reject without a new
  simulated pulse. Valid Lock 2 starts once on GPIO3, not GPIO10, cuts off at
  350 ms after disconnect, and produces channel-2 intent/start/completion facts.
- Actual OTA staging/SDK trial/pair completion in both role processes, including
  approved-but-incompatible actuation/reader declarations, wrong role, corrupted
  image, signed disabled-device maintenance and interruption rejection.
- `tests/m6_factory_package_test.py`: six tests, including retained real dev4
  package validation (`KEYVALET_FACTORY_PACKAGE`), with no skips;
  `tests/maintenance_pair_test.py`: four codec/capability groups.
- `tests/m6_factory_usb_test.py`: fifty fresh-enrollment scenarios per variant.
- `tests/release_device_test.py`: 337,121 Normal / 336,446 Recovery checks and
  independent canonical vectors. Historical V2/new V3 vectors, pin mapping and
  allocation-ownership checks also passed.

Fresh build directories were `/tmp/keyvalet-v08-normal.433agj` and
`/tmp/keyvalet-v08-recovery.GBbRos`, with isolated SDKCONFIG files and
`-DCMAKE_C_FLAGS=-fstack-usage`. Use the established build commands in
[startup-stack reproduction](V07_STARTUP_STACK.md#offline-reproduction), choosing
new paths. These are dirty-tree qualification images, **not release assets**:

| Role | Bytes | Local image SHA-256 |
| --- | ---: | --- |
| Normal | 1,257,056 | `7dbcbc22acdac27575a0f76931eabf6e615a11f9c57b7bdea762cd4eae7efaed` |
| Recovery | 1,251,248 | `f5ec9508b001795d067dfafd2df0a8c7fc05ccc1a236771283435331a4521b74` |

Both fit the unchanged `0x280000` slots. Actual compiled role/reader markers,
SDK image descriptors, generated per-image manifests and pair metadata passed
offline inspection. Both bootloaders and partition tables match the accepted
hashes recorded below. Recovery's compiled reservation routine is a constant
`ESP_ERR_NOT_ALLOWED` return; host tests also exercise direct/reserved calls.

Both compiled startup-stack checks and six checker self-tests passed: unchanged
effective main stack 4,096 bytes, `app_main` 1,280, release init 48, adoption
finalization 16; selected paths retain at least 512 bytes of uncounted headroom.
These are not complete call-graph bounds or runtime stack high-water measurements.
Whitespace checks passed. Clean-source provenance correctly refuses these
uncommitted builds. Release qualification must repeat the focused authorization,
canonical-vector, permanent Recovery-denial and dual-image OTA regressions, then
independently reproduce clean packages and compare both ELFs before publication.
Compiler stack evidence is checked separately for both clean variants using
`-fstack-usage`; the production build configuration is otherwise unchanged.
The immutable release assets and release notes record the clean results, not
the dirty-tree image identities above. No deployment, device enablement or
physical acceptance is granted by offline qualification.

### Reviewed change inventory

The release changes 47 files from baseline
`2e2867d524074bf863404888fbb4400063422626`: 20 production firmware files,
5 capability/packaging tools, 14 contract/regression tests and 8 documentation
files. No unrelated files were included. New files are `main/image_role.h`
and `tests/operational_cases.h`. Final review required only documentation
reconciliation, not a signed-contract or production-code correction.

- `main/` (20): `Kconfig.projbuild`, `admin_service.c`, `app_main.c`,
  `device_controller.c`, `device_controller.h`, `device_diagnostics.c`,
  `factory_usb.c`, `hardware_io.c`, `image_role.h`, `maintenance_manifest.c`,
  `readiness.c`, `readiness.h`, `readiness_service.c`, `readiness_service.h`,
  `security.c`, `security.h`, `settings.c`, `unlock_contract.c`,
  `unlock_contract.h`, `web_server.c`.
- `tests/` (14): `m6_admin_integration_test.c`, `m6_admin_test.py`,
  `m6_channels_controller_test.c`, `m6_channels_settings_test.c`,
  `m6_factory_package_test.py`, `m6_factory_usb_cases.h`, `m6_foundation_test.py`,
  `m6_maintenance_cases.h`, `maintenance_pair_test.py`, `operational_cases.h`,
  `readiness_fixture.c`, `readiness_stubs/esp_ota_ops.h`, `readiness_test.py`,
  `unlock_contract_test.c`.
- `tools/` (5): `m6_factory_usb.py`, `maintenance_manifest.py`,
  `maintenance_pair.py`, `package_bootstrap.py`, `package_factory.py`.
- `docs/` (8): `M6_ADMIN_LIFECYCLE.md`, `M6_FACTORY_ENROLLMENT.md`,
  `M6_OTA_TLS_MAINTENANCE.md`, `PROTOCOL.md`, `STATUS.md`,
  `V07_DEVELOPMENT_RELEASE.md`, `V07_DEVICE_EVENTS.md`, `V07_DUAL_IMAGE_OTA.md`.

## Accepted dev4 checkpoint — December 13, 2026

Immutable prerelease: [keyvalet-v0.7.0-dev4](https://github.com/WonkWorks/keyvalet/releases/tag/keyvalet-v0.7.0-dev4).
Source: `8099e6264d2c6f97feaa2447a4dd12a08803c4a4`;
tree: `b2af126ed42d69c53d200144f6eefb9a44a1ce2f`.
Dev4 is a separate clean release identity over the corrected dev3 implementation;
dev2/dev3 artifacts and tags are not replaced.

| Role | Slot / offset | Bytes | Whole-image SHA-256 |
| --- | --- | ---: | --- |
| Recovery | `ota_0` / `0x10000` | 1,250,656 | `d39bff3342234c2b6d55f66882e864fab56be202a8901b0bd403de4ec0d0a349` |
| Normal | `ota_1` / `0x290000` | 1,253,664 | `928fcd3fbf51c497dbfe0bf10a5fdd4476a1712387d8280ed715ed5764fde48d` |

Pair SHA-256:
`c60d681af73d47fb0fc5004bdefdc13e13e3c1a663a91f8de421aa7ae69f8485`.
The published `pair.json`, `release.json`, `source-provenance.json`,
`qualification.json` and `SHA256SUMS` pin the roles, lengths, manifests,
source and independent byte-identical package comparison. The release has
15 assets including both ELFs. Its unchanged bootloader SHA-256 is
`77bdc39fe6f6307c8e5711685c79de77ebe712890214636524d219b229c52a64`;
partition-table SHA-256 is
`ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad`.

The December 13 documentation checkpoint verified the published asset digests
against retained downloaded files, their checksum inventory and provenance.
No firmware rebuild or release modification was performed. Published
`hardware_qualified: false` remains the honest packaging-time result, not a
mutable record of later bench acceptance.

Green's subsequent dev3 → dev4 firmware-side dual-image OTA **PASSED**, including
fresh signed COMPLETE pair evidence. The original browser acknowledgment failed;
TowneCore's subsequent reconciliation correction still needs physical
requalification. See [physical result](V07_DUAL_IMAGE_OTA.md#green-physical-qualification--december-13-2026)
and [current limitations / handoff](STATUS.md#v07-dev4-firmware-checkpoint--december-13-2026).
This remains inhibited development firmware, not production unlock acceptance.

## Historical dev1 checkpoint

The remainder records dev1 preparation and its then-current blockers, not the
current dev4 catalog, implementation or Green qualification state.

Release ID: `keyvalet-v0.7.0-dev1`. This is a development prerelease, not
physical acceptance or authorization to install firmware.

Includes the physical feedback, forty-event telemetry and RELEASE_DEVICE work
documented in V07_PHYSICAL_FEEDBACK.md, V07_DEVICE_EVENTS.md and
V07_RELEASE_DEVICE.md. Startup-open sensors alarm immediately. Recovery remains
non-actuating and normal retains the M6 operational actuation inhibit.
RELEASE_DEVICE has no TowneCore client yet. No release/decommission ceremony
is part of this publication.

## Identity and reproducible packaging

The existing package/firmware contracts deliberately retain SDK descriptors
`0.6.0-m6-normal` and `0.6.0-m6-recovery`, the M6 filenames and format-2
maintenance capability. These are compatibility identifiers, NOT sufficient
evidence of release identity. The v0.7 development release is distinguished by
its immutable release ID, clean source commit/tree, embedded build identity and
whole-file hashes in release.json, source-provenance.json and SHA256SUMS.
Do not relabel descriptors or loosen version/security checks for publication.

From a clean checkout of the release tag, with the pinned ESP-IDF v5.5.5
environment and compiler installed:

```sh
source /home/ecash/.espressif/v5.5.5/esp-idf/export.sh
python - <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, 'tools')
from qualify_bootstrap import qualify
qualify(Path.cwd(), Path('/tmp/keyvalet-v07-dev1-qualification'),
        'keyvalet-v0.7.0-dev1', factory=True)
PY
```

Choose a new output path if it already exists. This existing offline tool builds
two independent normal/recovery pairs and requires byte-identical packages.
It never opens hardware. Publish only package-a's eleven assets and the public
qualification.json comparison record; never source/build directories, keys,
operator profiles, certificates, device trust records or qualification evidence.
The factory manifest/initial OTA data are virgin-device composition only, NOT
an installed-device update plan. Publication grants no installation permission.

## Upgrade safety and limits

The release gate opens `kv_release` read-only before settings/security/TLS/Wi-Fi
initialization. An absent namespace means no prior release transaction: ordinary
M6 initialization continues without creating a release record or migration.
An existing empty namespace, invalid records, conflicting mirrors or unavailable
NVS fail closed. Never delete control records to bypass that distinction.
Focused host coverage exercises repeated boots with an existing encoded M6
lifecycle, settings, Wi-Fi and maintenance state and compares all modeled NVS
and flash bytes before/after the early gate in both variants. This is not a
physical upgrade qualification. Normal startup still appends journal events and
may initialize the new alarm-ack blob; preservation does not mean every byte of
mutable runtime storage stays frozen.

The partition table, rollback/security defaults, TLS/Wi-Fi/lifecycle codecs and
journal format remain unchanged. SDK application OTA targets the inactive app
slot, not credential/journal storage. Release cleanup is a separately signed,
physically confirmed operation; a normal update does not initiate it.

## OTA assessment: blocked, no device contacted

Read-only inspection of TowneCore checkpoint
`4a0db5f7fad9650d7114003c2a947935b21b48a7` (including its local documentation-only
changes) found an empty `APPROVED_M6_RELEASES` in
`src/modules/keyvalet/ota.js`. `otaPrepare` refuses unapproved releases with
`KEYVALET_M6_RELEASE_PUBLICATION_REQUIRED`. Publishing GitHub assets alone does
not grant authority or populate this catalog.

The existing UI/service implements verified recovery entry, normal staging and
activation with signed, current-boot authorization and TLS receipts. Its
`otaArtifact` downloads only normal, and authorization pins the installed
recovery. Firmware stages only while running recovery and validates a normal
target. Recovery entry selects an already installed recovery image; it does not
replace it. Thus no existing supported TowneCore route updates both images.
Retaining an old recovery would also prevent RELEASE_DEVICE's required
release-aware two-image compatibility check from passing.

The retained M6 descriptors avoid a new version parser incompatibility, but do
not solve catalog approval or recovery replacement. Genuine `0.7.*` descriptors
would additionally be rejected by the existing `0.6.*` firmware/TowneCore
validators. No updater, catalog entry, alternate transport or cloud change was
implemented to overcome these boundaries.

Green's exact installed images, binding/TLS/configuration/journal baseline and
before/after continuity have NOT been measured in this assignment. OTA is
NO-GO before hardware preflight; no physical attempt is justified. Red remains
the untouched v0.6 reference. Next TowneCore work may integrate the documented
event/feedback/RELEASE_DEVICE contracts and separately design/review release
approval and a safe recovery-image update path. That is not deployment approval.

Physical feedback, real NVS capacity/GC and interrupted release/adoption,
new-artifact startup/rollback, pairing-preserving two-image OTA and the future
TowneCore RELEASE_DEVICE client remain unqualified physically.

## Checkpoint validation

The prior complete regression run passed 52/52 groups and ASan/UBSan for both
release variants. The focused checkpoint rerun passed:

- Release state machine and independent canonical vectors: 335,805 normal plus
  335,817 recovery checks, including the additional existing-M6 upgrade test.
- Eleven event/feedback fixtures and six normal/recovery/identity integration
  suites, with forty unique documented event IDs.
- Foundation startup/trial health and actual GPIO actuation-denial tests.
- FRESH USB integration: fifty scenarios per variant.
- OTA qualification host client: sixteen tests.
- Whitespace checks and all eight historical P0 package checksums.

No partition/default security configuration changed. Publication additionally
requires the clean-source independent build/package comparison described above
and downloading the published assets to recheck their checksum inventory.

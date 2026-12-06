# M6 bootstrap and lifecycle foundation

The subsequent guarded ROM installer and signed physical USB bridge are documented
in [M6_BOOTSTRAP_INSTALLER.md](M6_BOOTSTRAP_INSTALLER.md). Historical "not
implemented" statements below describe the original foundation checkpoint,
not the later installer checkpoint. Current implemented, Red-qualified and
pending results are separated in [STATUS](STATUS.md#m6-development-milestone-acceptance--december-2-2026).

The subsequent [ADMIN-V1 pass](M6_ADMIN_LIFECYCLE.md) implements firmware-side
policy and authority lifecycle administration on these same storage foundations.
It does not authorize physical migration or remove the hard actuation inhibit.

M6 originated from baseline `a2d3bf8e6f4690a95c7207b14c262643196f1838`
using ESP-IDF v5.5.5 and is now checkpointed as a development foundation.
The accepted firmware and later host correction are identified in STATUS;
documentation acceptance does not produce a new binary or production release.
Both variants deliberately inhibit operational authorization and lock outputs.
`version.txt` and the historical factory packaging rules remain unchanged.
These `0.6.0-m6-normal` / `0.6.0-m6-recovery` artifacts remain an inhibited
development foundation, not a completed operational release. M5 is compatibility
input, not a supported product line or operational rollback image. No continuing M5 protocol compatibility is
promised. The non-foundation baseline remains available for historical regression
tests, but its trust/enrollment writer is not used by either M6 artifact.

## Isolated builds

After activating the existing ESP-IDF v5.5.5 environment, these isolated variant
build commands are development examples. For an installation qualification
package use the clean-worktree reproduction procedure in the installer runbook;
do not replace the accepted artifacts with a new build.

```sh
idf.py -B build-m6-normal -DSDKCONFIG=/tmp/keyvalet-m6-normal.sdkconfig '-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.m6.defaults' -DPROJECT_VER=0.6.0-m6-normal build
idf.py -B build-m6-recovery -DSDKCONFIG=/tmp/keyvalet-m6-recovery.sdkconfig '-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.m6.defaults;sdkconfig.m6-recovery.defaults' -DPROJECT_VER=0.6.0-m6-recovery build
python tools/package_bootstrap.py --normal build-m6-normal --recovery build-m6-recovery --output build-m6-bootstrap-package
python tests/run_m6_checks.py
python tests/m6_package_test.py
git diff --check
```

Use new build/config paths for independent reproduction; never overwrite an
accepted package. Host tests resolve SDK-built mbedTLS archives through
`KEYVALET_MBEDTLS_BUILD` (default: ignored `build-host-mbedtls`); prepare them with
`python tests/host_dependencies.py --build`. Test signing material is
generated only in temporary directories, not loaded from repository credentials.
The identity-preservation refinement uses `build-m6-adoption-normal` and
`build-m6-adoption-recovery`, with matching new `/tmp/` SDKCONFIG paths, and a new
`build-m6-adoption-bootstrap-package`. Set `KEYVALET_M6_NORMAL_BUILD` and
`KEYVALET_M6_RECOVERY_BUILD` to those build directory names when running
`tests/m6_package_test.py`. Prior M6 packages/builds are not overwritten.

The package checks both actual bootloader and application configuration, image
integrity, descriptors, unchanged partition-table hash and 8 MiB DIO/80 MHz
geometry. The partition table is verification-only, not an upgrade write target.
There is no merged factory image or factory OTA initialization in this package.
The original factory packager is untouched and still rejects incompatible modes.

## Trust aggregate and migration boundary

The authoritative key remains `nvs/keyvalet/trust_v1`. Legacy input is the exact
104-byte record, validated for magic, version, CRC, padding, short device identity
and actual public-curve membership. The common normal/recovery reader classifies
it as `M5_IMPORT_REQUIRED`, not enrolled operational trust, and exposes no authority
from it to runtime authorization. Only explicit adoption can replace it. Absent
trust means `FRESH_COMMISSIONING_REQUIRED`; corruption/unsupported data is INVALID,
never a fresh device. The authoritative v0.6.0 value is a bounded 512-byte aggregate:

| Byte offset | Encoding |
| --- | --- |
| 0–7 | KVLC magic, schema 2 and length 512 |
| 8 | Full canonical UID, 22 bytes including terminator |
| 30 | Installation identity hash, 32 bytes |
| 62 | Lifecycle epoch, 16 bytes |
| 78 | Authority epoch, little-endian u64 |
| 86 / 151 | Active SEC1 public key (65), SHA-256 fingerprint (32) |
| 183 / 184 | Lifecycle state / enabled policy |
| 185 | Policy revision, little-endian u64 |
| 193 | Successor-present flag |
| 194 / 259 / 291 | Successor key, fingerprint and u64 epoch |
| 299 | Transition identity, 16 bytes |
| 315 | Minimum reader generation, u32 value 6 |
| 319–507 | Zero reserved bytes |
| 508 | CRC32 over preceding bytes |

CRC detects accidental corruption, not malicious writes. Authority authorization
must be supplied by the future authenticated transition integration. Epochs and
installation identity must come from that integration, never inferred locally.
The subsequent ADMIN-V1 protocol implements rotation and deauthorization over
these storage fields; this does not establish their physical acceptance.

Migration preserves the exact legacy public key, starts disabled with authority
and policy revision 1, and forbids a staged successor. It requires healthy
settings, full MAC-derived UID agreement, maintenance quiescence, a VALID normal
application and structurally valid compatible recovery image, and a non-null
authorizer for the old record hash and proposed aggregate. It replaces the same
NVS value, commits, and verifies an exact readback. No erase, second-key fallback,
or automatic boot migration exists. An attempted transition latches security
unavailable until reboot, even after a commit/readback error. Reboot reads the
durable record; an error is never treated as proof that the old value survived.
Legacy M5 readers reject the new length/version. A deauthorized aggregate remains
present and keyless; legacy enrollment handlers cannot replace it in M6.
No arbitrary historical-version decoder is provided. After cutover, both normal
and recovery read the same lifecycle state; only a compatible v0.6.0 image is a
rollback candidate. Trust presence, including a tombstone, requires existing valid
replay metadata rather than silently initializing a new replay marker.

The M5 record binds only the historical short MAC suffix. It cannot itself prove
the upper MAC bytes, installation identity or full TowneCore correspondence.
The security wrapper compares the proposed full UID to the actual hardware MAC;
the future authorizer must bind that UID, the exact old-record hash, installation
identity and SEC1 SHA-256 fingerprint to the accepted TowneCore commissioning
baseline. No Prototype 2 key/UID is hard-coded as a fleet default. In particular,
the accepted Prototype 2 SEC1 fingerprint is
`a03bd9e952fd4fda03a95fe1a196774544e386b8b66fb36be0b26ac9e0b5ba5e`.

`keyvalet_security_create_lifecycle()` is a separate internal persistence boundary
for fresh v0.6.0 enrollment: hardware UID match, healthy settings,
maintenance quiescence, explicit authorizer, absent trust only, disabled initial
aggregate, commit and exact readback. It shares the lifecycle writer with adoption;
it never writes M5 format and refuses tombstones, import input and corrupt stores.
The subsequent [factory enrollment contract](M6_FACTORY_ENROLLMENT.md) calls this
boundary only through a distinct USB-only, candidate-signed, GPIO2-confirmed
FRESH ceremony. It remains unavailable as a general LAN enrollment operation.

The subsequent signed physical bootstrap USB bridge calls the migration boundary.
The installer establishes recovery health and loader identity before normal
staging; adoption independently checks the installed pair and loader. The
image-pair check alone does not prove previous physical qualification occurred.

## Trial confirmation and recovery

Early security initialization no longer confirms M6 trials. Confirmation follows
local trust/replay, settings, journal, TLS/server, controller, inactive-output and
storage-compatibility checks. Enrolled and M5-import units require an active TLS identity.
Wi-Fi association and a Staff session are not health prerequisites. Normal images
must be VALID or genuinely PENDING_VERIFY; recovery additionally supports the
old-loader NEW/UNDEFINED bootstrap state after local health checks. Failed health
does not confirm or automatically reboot: rollback requires a later reset and a
compatible rollback-enabled bootloader with a valid fallback.

Recovery excludes diagnostic sources and the operational unlock handler. Its
lowest-level lock-pulse and reservation code is compiled to denial; the normal
foundation image has the same hard inhibit. Settings integrity also gates both
reservation and final commitment in the ordinary controller path. Schema-4 input
is retained; `keyvalet_settings_operational_allowed()` is the later channel-policy
extension point, not permission to enable unconfigured channels.

The bootstrap sequence is: separately bench-qualify ROM recovery; install
and locally validate recovery under the old loader; replace and independently
read back the exact rollback loader; transfer a hash-authorized normal image to
the inactive slot; select it with ESP-IDF; confirm full local health; separately
authorize trust migration. Selection verifies actual image length, metadata and
full image SHA-256, requires a VALID recovery and non-null authorizer, and calls
`esp_ota_set_boot_partition`. There is no custom otadata selector.

The subsequent guarded installer implements ROM transfer and bootloader
write/readback; the signed USB bridge implements selection/adoption authorization.
First bootloader replacement is not power-loss-safe and cannot be protected by
application rollback. Stable bench power, verified physical ROM download access,
known exact original artifacts and an independently verified no-erase recovery
procedure are mandatory before any future installation authorization. Preserve
all persistent partitions and never write factory otadata or the partition table.

## Validation scope and next pass

Host tests exercise real aggregate/NVS and SDK-selection adapters with explicit
platform mocks, uncertain writes, fail-closed decoding, local health gates,
exact-image authorization and permanently inactive outputs. They do not reproduce
real NVS power interruption or prove ESP-IDF redundant-otadata flash behavior.
Both image variants and their rollback-enabled bootloader build locally; independent
build directories are compared byte-for-byte. See `bootstrap.json` in the new
local package for exact artifact identities, schema readers and ordering.

Existing security, settings, replay, journal, controller, TLS and USB regressions
remain required. Historical factory *repacking* cannot pass its private-history
ancestry guard in the public-root tree; that guard is intentionally preserved.
Historical release integrity is verified separately against all nine pinned hashes.

The subsequent [READINESS-V1 and diagnostics pass](M6_READINESS_DIAGNOSTICS.md)
adds authenticated RAM-only browser leases and READY-aggregated LED behavior
without weakening these actuation gates. ADMIN-V1 subsequently adds an explicit
signed policy transition; no actual device has been enabled.

Red's guarded installation, ROM access, recovery/normal boots and signed physical
trial selection are accepted operator-reported results. Automatic rollback of an
unconfirmed trial, physical interrupted-write repair and electrical GPIO safety
remain unqualified. No deterministic physical rollback-test mechanism exists at
the accepted checkpoint; do not infer rollback from a healthy normal reset.
The subsequent
[channel/journal pass](M6_CHANNELS_JOURNAL.md) adds schema-5 policy and loss/epoch
foundations. ADMIN-V1 now connects the operation-specific administrative and
lifecycle boundaries. Firmware-side recovery-first OTA and LAN TLS renewal are
implemented in [M6_OTA_TLS_MAINTENANCE.md](M6_OTA_TLS_MAINTENANCE.md).
Physical authority-loss recovery and operational/TowneCore integration remain
deferred. Firmware mechanisms do not complete TowneCore integration or authorize
cloud operations. Lifecycle adoption remains physically unqualified.

## Commissioned identity preservation

The existing `tls_nvs/tls_identity` schema-1 `identity0`/`identity1` slots and
`selected` selector remain unchanged. Normal and recovery use the same reader,
preserving the device-held private key, active certificate/chain, generation and
selector without migration, export, re-key or certificate request. The slot
integrity digest covers a credential tuple; it is **not** a certificate fingerprint.
The existing `nvs/keyvalet_wifi/station` 112-byte schema-1 record is reused without
rewriting credentials. Schema-4 settings are evaluated as input, not interpreted
as an approved independent lock/reed channel map. All channels await approved
configuration, with the foundation's unconditional actuation inhibit retained.
No TLS/Wi-Fi production adapter changes are required. Host tests verify unchanged
synthetic credential bytes and selector/generation across reader reinitialization;
this is not a read of Prototype 2 or proof of that live device's current state.

## Future genuine factory-state contract (documentation only)

A destructive reset requires separate authorization, physical recovery planning
and a reviewed interruption-safe procedure; **there is no reset command here**.
The future target is an explicitly uncommissioned device, not a deauthorization
tombstone masquerading as a new unit. Locks remain inhibited throughout.

Clear all application NVS namespaces in `nvs` (trust aggregate/import input,
settings, Wi-Fi and any future application state); clear `replay_nvs`, `tls_nvs`
(both credential slots and selector, including the private key), and `journal`.
The future reset contract must initialize their valid virgin states before
enrollment and reject interrupted/ambiguous reset state. It must not leave an
old authority or credential in another slot or recover it as a fallback. Do not
run a selective erase based only on this document; a persistent fail-closed reset
transaction marker and its recovery behavior still need implementation/review.

Keep the accepted release bootloader, compatible normal/recovery images,
partition table and a valid ESP-IDF OTA selection. Do not use erase-all or factory
otadata on a commissioned unit. `phy_init` is radio calibration input, not an
association trust store; its treatment must follow the qualified SDK reset plan.
Immutable eFuse MAC/full UID and chip identity survive; TLS keys/certificates,
Wi-Fi credentials and installation/lifecycle identity are replaceable commissioned
data and must not silently survive a genuine reset. Do not alter eFuses.

Deauthorization instead retains a durable tombstone, epochs, transition/audit and
replay protections; it does not imply factory state or permit fresh enrollment.
TowneCore must reconcile the unchanged hardware UID with any existing device row,
not manufacture a second UID or silently trust that stale row. Fresh commissioning
requires positively established empty trust, no active TLS identity, no saved
Wi-Fi/settings/channel authorization and a successful reset/virgin-storage check.
Any tombstone, invalid or partially cleared state requires recovery, not automatic
enrollment. TowneCore-side stale certificate/DNS/device-record reconciliation is
future authorized wizard work, not a cloud mutation in this pass.

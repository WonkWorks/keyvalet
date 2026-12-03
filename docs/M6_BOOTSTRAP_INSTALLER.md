# M6 bootstrap qualification and commissioned-device installation

The installer targets v0.4.2 ESP32-C6/N8, 8 MiB DIO/80 MHz and the unchanged
partition table. All M6 images retain the hard actuation inhibit. An offline
package is not hardware qualification. `installation_authorized` stays `false`;
later installation requires independent approval of the exact manifest hash and
device inventory. No hardware operation is authorized by this document alone.

Red's guarded installation/readback, recovery boots and signed normal trial boot
have passed operator physical acceptance. Normal is `NORMAL_ADOPT VALID`, with
legacy trust retained and no lifecycle adoption. This does not establish
automatic rollback, hardware network OTA or production readiness. See the
[current milestone acceptance](STATUS.md#m6-development-milestone-acceptance--december-2-2026).
Published documentation omits device UIDs and trust-record identities; operators
must retain those accepted values privately for their own device.

## Reproduce and review a package

Use a clean reviewed checkpoint and ESP-IDF v5.5.5 with initialized submodules
and its installed RISC-V toolchain. Activate that SDK, then:

```sh
export KEYVALET_MBEDTLS_BUILD=/absolute/path/to/host-mbedtls-build
python tests/host_dependencies.py --build
python tests/run_m6_checks.py
python tools/qualify_bootstrap.py --output /absolute/path/to/new-qualification \
  --release-id keyvalet-m6-development-EXACT-CHECKPOINT
```

The host libraries come from the installed SDK, with no downloads. Their build
directory is configurable; its default is `build-host-mbedtls` in the checkout.
The full runner needs a host C compiler, CMake, OpenSSL, Node, SDK Python/esptool
and permission for private PTY/Unix socket fixtures. Those fixtures do not open
physical ports. No fixed workstation archive or private signing key is required.

Qualification creates two detached clean source worktrees and four independent
builds in new directories. It retains logs/configurations, packages both pairs
and requires all package files to match byte-for-byte. `qualification.json`
records the comparison. The manifest-hashed `source-provenance.json` records
full source/tree and SDK/submodule revisions, compiler identity, configuration
hashes, ELF/image bindings and clean embedded identities. Dirty sources, local
private headers, mixed source revisions and mismatched ELF bindings are rejected.
A successful build does not grant installation approval.

```sh
python tools/m6_bootstrap_installer.py --package /absolute/package-a verify-package
```

Earlier v1 packages and v2 images without recovery-health capability/provenance
are rejected. Historical P0/M5 artifacts are never replaced.

## Inventory and preserved storage

Establish the full eFuse UID, accepted M5 association fingerprint, old trust-record
hash, original bootloader/application bytes and hashes, active slot and preserved
TLS/Wi-Fi identities. Both initial slots must match the accepted M5 application.
M5 status does not expose its current association fingerprint: an accepted
commissioning record or separately reviewed read-only inspection remains required.
No raw NVS backups or credential export are permitted.

Only bootloader `0x0..0x8000`, slot 0 `0x10000..0x290000`, and slot 1
`0x290000..0x510000` can be written (ends exclusive). Sector-rounded extents
are checked. The table sector `0x8000..0x9000`, NVS `0x9000..0xd000`, otadata
`0xd000..0xf000`, PHY `0xf000..0x10000`, journal `0x510000..0x790000`, replay
`0x790000..0x7a0000`, TLS `0x7a0000..0x7b0000` and unrelated flash are excluded.
There is **no erase-all**, partition-table replacement or otadata initialization.
Protected partitions are hashed on the target; only MD5 digests are transferred.
Written public code receives independent SHA-256 readback. Application boots may
append journal records; preservation digests are compared around each ROM write,
not falsely treated as immutable across firmware boots.

Use independently accepted values, never these placeholders as approval:

```sh
PKG=/absolute/path/to/approved-package
ROM=/explicit/path/to/this-board-rom-port
USB=/explicit/path/to/this-board-running-usb-port
UID=keyvalet-FULL-LOWERCASE-MAC
M5_BOOT=/absolute/path/to/accepted-m5-bootloader.bin
M5_APP=/absolute/path/to/accepted-m5-app.bin
M5_BOOT_SHA=accepted-64-hex-hash
M5_APP_SHA=accepted-64-hex-hash
PACKAGE_SHA=independently-approved-bootstrap-json-hash
SLOT=accepted-current-slot-0-or-1
COMMON=(--port "$ROM" --expected-uid "$UID" --old-bootloader "$M5_BOOT" \
  --old-bootloader-sha256 "$M5_BOOT_SHA" --old-app "$M5_APP" \
  --old-app-sha256 "$M5_APP_SHA" --active-slot "$SLOT")
```

## Live recovery-health gate

Read-only USB RPC `0x84`, action `4`, accepts exactly 85 bytes: action, 16-byte
host nonce, manifest SHA-256, expected recovery SHA-256 and u32 LE image length.
One bounded response encodes version/health flags, full UID, boot ID, nonce,
manifest/image hashes, running address, OTA state and storage classification.
It requires the intended actual recovery image and descriptor, complete local
boot health, current storage/inactive-output checks, SDK `VALID` and selected ==
running. It does not arm a button, issue a signature or mutate lifecycle state.

For loader replacement and normal staging the host collects this directly while
recovery is running, in the same invocation, before the esptool ROM transition.
It then rechecks UID, image bytes and selection/state through ROM. Evidence
expires after 120 seconds. No receipt file, supplied JSON or operator health flag
is accepted. The boot ID identifies recovery before the intentional ROM reset;
it does not claim recovery is still executing in ROM mode. Physical USB custody
is the channel trust boundary, not hardware attestation against malicious code
or a USB proxy. Timeout, re-enumeration failure or changed selection is a stop;
restore recovery and repeat the complete live observation.

## Later commissioned-device sequence

All installer names below follow
`python tools/m6_bootstrap_installer.py --package "$PKG" COMMAND ...`.

1. Establish inventory, approval, stable power and proven ROM recovery first.
   Run `preflight "${COMMON[@]}" --phase recovery`. Erased/corrupt/incomplete
   OTA metadata or an existing NEW/PENDING_VERIFY trial stops this workflow.
2. In ROM, run `write-recovery "${COMMON[@]}"
   --approved-manifest-sha256 "$PACKAGE_SHA"`. Require application readback and
   protected digests. Boot recovery; require non-actuation, local health/`VALID`.
3. Starting in running recovery, run `write-bootloader "${COMMON[@]}"
   --health-port "$USB" --approved-manifest-sha256 "$PACKAGE_SHA"`. Live health
   precedes the ROM transition. Verify loader readback/protected digests and
   boot recovery again. Loader replacement remains power-loss-sensitive;
   application rollback cannot protect this write.
4. Starting in running recovery, run `write-normal "${COMMON[@]}"
   --health-port "$USB" --approved-manifest-sha256 "$PACKAGE_SHA"`. Require
   live recovery evidence, approved rollback loader and inactive-slot readback.
   The host does not change otadata.
5. In recovery, use `tools/m6_bootstrap_usb.py begin --action select` with its
   required global explicit port, full UID, independently accepted M5 authority
   fingerprint and old-record hash, plus package and new public request path.
   The existing M5 authority signs the exact `KEYVALET-BOOTSTRAP-V1` canonical
   request outside this transport. A fresh nonce, new **five-second** physical
   release (less than ten seconds) and proof within 60 seconds are required.
   `prove` accepts raw P-256 `r||s` signature hex. Require `TRIAL_SELECTED`.
6. Perform the normal trial boot; require complete local health and durable
   `VALID`. An unconfirmed trial rolls back on a subsequent reset. Qualify a
   controlled trial interruption and return to recovery before adoption; a
   successful normal boot alone does not demonstrate rollback. Selecting a new
   trial requires a fresh signed physical ceremony.
   **Qualification limitation:** this checkpoint has no deterministic physical
   rollback-test procedure. Normal confirms healthy startup automatically, and
   the pre-adoption selector only runs in recovery; it cannot return a running
   normal device to recovery. Do not improvise quick resets, corrupt images or
   edit OTA metadata to fill this gap. Physical rollback remains pending; it is
   not a passed milestone or an executable instruction in this runbook.
7. In validated normal, separately `begin --action adopt` with accepted
   installation hash, new signature and physical release. Require
   `APPLIED_REBOOT_REQUIRED`, reboot, then read-only `status` with expected
   installation hash. Require `M6_LIFECYCLE_PRESENT ... DISABLED_DURABLE`, exact
   UID/authority and preserved TLS/Wi-Fi behavior. Legacy bootstrap is rejected
   after migration, rotation or deauthorization. No lock operation is enabled.
   The installation hash must be independently assigned/approved by the owning
   integration; neither a UID nor a package hash is a substitute. Durable
   post-adoption status requires the separately authorized reboot. Red has not
   completed this step.

Bootstrap status RPC action `0` returns the legacy UID/fingerprint/record hash,
`RECOVERY_SELECT` or `NORMAL_ADOPT`, and `VALID` only when startup health and OTA
state pass. The host must check all six fields, not only the CLI exit status.
Normal status does not return a fresh running-image hash or partition offset;
prior readback and signed exact-image selection provide that installation
evidence. Recovery-only health action `4` must not be used as a normal-health RPC.

Do not substitute ordinary `idf.py flash`, both-slot factory images or erasure.

## Host transport and the first-write collision

The reviewed host transport uses the Python interpreter invoking the installer
and imports esptool **4.12.0** in that process. It does not launch an esptool
executable or subprocess. WonkServ's automatic ESP-IDF activation selects its
Python environment; it is not the cause of the reported stub collision.

`EsptoolDevice` enters ROM and starts (or recognizes) one RAM stub for preflight.
The write reuses that exact open stub/serial session, with an explicit port,
`--before no_reset_no_sync`, `--no-stub`, `--compress` and
`--after no_reset_stub`. Here `--no-stub` only prevents esptool's CLI from
uploading a **second** stub: the supplied connection remains a stub object,
not a ROM-only connection. No close, reopen, discovery, reset or device switch
occurs between verification and writing. Whole-image reconnect/retry and
same-block retries are disabled during the write; uncertainty stops the attempt.
The temporary block-retry setting is restored on success or failure. This is a
single-threaded CLI, not a shared concurrent flashing service.

The earlier host call omitted `--no-stub`. In esptool 4.12.0, passing an external
connection does not suppress `run_stub()`. The reused stub therefore hit
`mem_begin()`'s resident-loader overlap guard before `write_flash()` was called.
The reported "Found 33 serial ports" came from CLI enumeration despite that
external connection; it does not establish that another port was opened.
For this exact exception, the failed write dispatch never reached a flash
erase/write command. Do not generalize that conclusion to other failures or
use it to skip current-device verification.

This is a host-only correction. Keep the approved firmware/package provenance
at `03df4fd99c335e4557125380969db3652f44bc50`; do not rebuild or relabel it as
firmware from the later host checkpoint. Its pinned manifest remains
`fa3e7554d43b3770b8881a03feb656574a2b84d9942dd55304781aa123e78080`.
Run later commands from the reviewed corrected host checkpoint, not an exact-HEAD
guard requiring the older host implementation. Retain the manifest hash,
original-image hashes, full UID and selected-slot guards.

Before seeking a new write authorization, run one fresh guarded
`preflight --phase recovery` using Red's exact accepted original images, full UID
and `--active-slot 0`. Require `PREFLIGHT OK: no writes performed`; this checks
both original application images and loader, selector, hardware/security/table
and protected-digest availability. If it fails, stop for review rather than
retrying the write. No previous write authorization carries over to a retry.
This preflight resets into ROM and runs a RAM stub but performs no persistent
writes. Successful write/readback is not first-boot health qualification.

## Interrupted writes and bounded ROM recovery

Readback mismatch, lost USB, timeout, unexpected boot or persistence uncertainty
means stop. There is no automatic retry. Inspect only the affected target:

```sh
python tools/m6_bootstrap_installer.py --package "$PKG" inspect-repair \
  "${COMMON[@]}" --target recovery
```

Substitute `bootloader` or `normal` only for that affected region. Normal
inspection/repair starts in running recovery and needs `--health-port "$USB"`.
Inspection reports the whole allowed code-region hash, approved-image match and
repair eligibility; it exports no raw payload. Review that exact hash before a
separate explicitly authorized invocation:

```sh
python tools/m6_bootstrap_installer.py --package "$PKG" repair-recovery \
  "${COMMON[@]}" --approved-manifest-sha256 "$PACKAGE_SHA" \
  --observed-region-sha256 "$INDEPENDENTLY_INSPECTED_REGION_SHA" \
  --authorize-repair "REPAIR:$UID:recovery"
```

Corresponding `repair-bootloader` and `repair-normal` commands require their
exact target in the authorization token. Every attempt requires unchanged
observed bytes and explicit authorization. Already completed writes are
recognized with **no rewrite**. Intact unknown images stop for review.

- Recovery repair requires the original loader and intact original M5 fallback.
  It restores only approved M6 recovery in the selected slot.
- Normal repair requires fresh live recovery health, intact approved recovery
  and the approved rollback loader. Only the inactive normal slot is restored.
- Damaged-loader repair is the narrow ROM-only exception to live health:
  approved recovery and SDK `VALID` selector must be intact, and the other slot
  must match approved M5 or M6 normal. The operator authorizes the exact damaged
  loader-region hash. Only the approved M6 rollback loader is restored. This
  proves code/selector integrity, not runtime health; a fresh recovery-health
  observation is mandatory before advancing.

Every repair repeats hardware/table/slot/protected checks and SHA-256 readback.
Unknown hardware, changed unaffected image, corrupt/erased selector or unfinished
trial stops. If ROM access or preserved state cannot be established, quarantine
the board for separate recovery review. Software cannot guarantee recovery from
every interrupted loader replacement. Uncertain adoption is reconciled after
reboot using read-only status; never restore M5 trust over lifecycle state.

## Remaining physical qualification (not authorized here)

Green remains reserved for fresh commissioning acceptance. A blank board
does not satisfy this commissioned-M5 installer. Fresh initial installation needs
a separately reviewed procedure; never override these gates to install Green.
Verify the fuse and electrical configuration before any later 12 V/solenoid test;
neither is needed for initial USB identity inspection.

Red's installed baseline was verified as M11C WSS Repair (`0.5.0-m5`) under the
M10 loader before the accepted M6 installation. It now runs healthy M6 normal;
do not repeat the original-image preflight against this changed state. Blue is
commissioned Prototype 2; its eventual in-place upgrade must preserve its exact
TLS and association identity. Keep peripheral wiring in place between stages.
No board connection or physical operation is authorized by this document.

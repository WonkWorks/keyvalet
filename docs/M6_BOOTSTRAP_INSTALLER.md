# M6 commissioned-device bootstrap (operator procedure)

This procedure is **not** installation authorization. `bootstrap.json` deliberately says
`installation_authorized: false`. An accepted, independently recorded package hash,
the bootstrap-v2 manifest with the protected USB capability in both images,
M5 bootloader/application hashes, full eFuse-derived UID, M5 association-key
fingerprint, M5 trust-record SHA-256, and physical custody of the specific board
are prerequisites. Use one board at a time on stable bench power with proven ROM
download access. This procedure has not been exercised on hardware by the M6
installer implementation checkpoint.
Earlier bootstrap-v1 packages lack the required signed USB bridge and are
intentionally rejected; build and independently approve a new v2 package.

## Offline preparation

Use ESP-IDF v5.5.5 and its esptool Python environment. Build the normal and
recovery configurations at `0.6.0-m6-normal` and `0.6.0-m6-recovery`, respectively;
`sdkconfig.m6.defaults` and `sdkconfig.m6-recovery.defaults` are the checked-in
configuration inputs. Use `tools/package_bootstrap.py --normal NORMAL_BUILD
--recovery RECOVERY_BUILD --output NEW_PACKAGE --release-id ACCEPTED_ID`.
Do not overwrite a prior package. Run
`python tools/m6_bootstrap_installer.py --package NEW_PACKAGE verify-package`.
Record the SHA-256 of `bootstrap.json` from a separately reviewed, immutable
package, along with every artifact hash. The package includes the canonical
partition table for comparison only; it is never written.

The original M5 bootloader and M5 application **public firmware images** must be
independently accepted exact artifacts. Both current OTA slots must match the
accepted M5 application bytes before this bounded procedure starts. If they do
not, stop for a separate engineering review; do not broaden the write allowlist.
Do not read, export, or back up raw TLS, Wi-Fi, trust/NVS, replay, or journal
partitions. Original artifact paths must remain immutable for each command.

Set these shell variables to explicit accepted values (example values are
placeholders, not approval):

```sh
PKG=/absolute/path/to/accepted-package
PORT=/dev/serial/by-id/accepted-keyvalet-rom-port
USB=/dev/serial/by-id/accepted-keyvalet-protected-usb-port
UID=keyvalet-001122abcdef
M5_BOOT=/absolute/path/to/accepted-m5-bootloader.bin
M5_APP=/absolute/path/to/accepted-m5-app.bin
M5_BOOT_SHA=64-lowercase-hex-digits
M5_APP_SHA=64-lowercase-hex-digits
PACKAGE_SHA=64-lowercase-hex-digits
M5_FP=64-lowercase-hex-digits
M5_RECORD_SHA=64-lowercase-hex-digits
INSTALLATION_SHA=64-lowercase-hex-digits
SLOT=0
```

`SLOT` is the independently accepted current M5 OTA slot (0 or 1), not a guess
from the installer. The preflight reads OTA metadata and rejects a mismatch.
Erased or ambiguous OTA metadata is a stop: recovery cannot establish `VALID`
without an otadata write, which this installer never performs.
The host uses the eFuse MAC to derive the **full** UID, rejects encrypted flash,
secure boot/download, wrong ESP32-C6/8 MB geometry, wrong table, wrong old image
bytes, and an unexpected selected slot. It obtains only on-chip MD5 digests of
protected partitions to check they remained unchanged. Readback of each written
bootloader/application byte range is independently SHA-256 checked.

All ROM commands share this exact common argument set:

```sh
COMMON=(--port "$PORT" --expected-uid "$UID" --old-bootloader "$M5_BOOT" \
  --old-bootloader-sha256 "$M5_BOOT_SHA" --old-app "$M5_APP" \
  --old-app-sha256 "$M5_APP_SHA" --active-slot "$SLOT")
python tools/m6_bootstrap_installer.py --package "$PKG" preflight \
  "${COMMON[@]}" --phase recovery
```

`preflight` performs no write. Resolve every discrepancy before proceeding.
The ROM writer permits only offset `0x0` for the rollback bootloader and exactly
the selected/inactive OTA application bases (`0x10000`, `0x290000`). It checks
sector-rounded erase extent. There is **no erase-all** and no write to the
partition table, otadata, NVS, PHY, journal, replay, TLS, Wi-Fi, or unrelated
storage. esptool's `keep` flash settings preserve the target flash header
parameters. Never substitute `idf.py flash`, `erase_flash`, or a wildcard image
write on a commissioned device.

## Exact installation sequence

1. Qualify the actual board and ROM recovery path. Confirm accepted eFuse UID,
   package and original M5 hashes, M5 association fingerprint, and the current
   TLS identity/Wi-Fi association authority out of band. Record a baseline
   functional check without exposing credentials. Do not begin if stable power,
   direct ROM download, or a way to reinstall the accepted original M5 public
   firmware is unavailable.
2. Run the read-only recovery preflight above. With the board in ROM download
   mode, run:

   ```sh
   python tools/m6_bootstrap_installer.py --package "$PKG" write-recovery \
     "${COMMON[@]}" --approved-manifest-sha256 "$PACKAGE_SHA"
   ```

   This replaces only the selected old M5 application slot with M6 recovery.
   Independently inspect `READBACK OK`, protected digests and the unchanged
   inactive M5 slot. Exit ROM mode, boot recovery under the existing M5 loader,
   and confirm local health, permanent non-actuation, expected recovery image,
   and SDK `VALID` OTA state. Stop if any check is absent.
3. Re-enter ROM download mode. Run read-only `preflight "${COMMON[@]}"
   --phase bootloader`. Then run:

   ```sh
   python tools/m6_bootstrap_installer.py --package "$PKG" write-bootloader \
     "${COMMON[@]}" --approved-manifest-sha256 "$PACKAGE_SHA" \
     --recovery-health-confirmed
   ```

   This is the power-loss-sensitive loader replacement. Confirm independent
   bootloader readback and protected digests before leaving ROM mode. Reboot
   recovery and confirm health/`VALID` again. If the loader write was
   interrupted, use manual ROM recovery; never proceed to the normal slot.
4. Re-enter ROM download mode. Run read-only `preflight "${COMMON[@]}"
   --phase normal`. Then run:

   ```sh
   python tools/m6_bootstrap_installer.py --package "$PKG" write-normal \
     "${COMMON[@]}" --approved-manifest-sha256 "$PACKAGE_SHA" \
     --recovery-health-confirmed --rollback-loader-confirmed
   ```

   This writes only the inactive OTA application slot; otadata is unchanged.
   Confirm normal-image SHA-256 readback, protected digests, and recovery
   `VALID` again. Do not boot the normal slot merely because ROM writing ended.
5. In running recovery, use its protected USB interface for signed trial
   selection. `tools/m6_bootstrap_usb.py` always requires the expected UID,
   fingerprint and old record hash as global arguments. For example:

   ```sh
   USB_COMMON=(--port "$USB" --expected-uid "$UID" \
     --expected-fingerprint "$M5_FP" --expected-old-record-sha256 "$M5_RECORD_SHA")
   python tools/m6_bootstrap_usb.py "${USB_COMMON[@]}" status
   python tools/m6_bootstrap_usb.py "${USB_COMMON[@]}" begin \
     --package "$PKG" --action select --request /tmp/kv-select-request.json
   ```

   Require `BOOTSTRAP-USB-V1 ... RECOVERY_SELECT VALID`, then release the
   physical confirmation button after a **five-second** hold (less than ten
   seconds). Have the existing M5 authority sign the printed canonical
   `KEYVALET-BOOTSTRAP-V1` message with its existing P-256 private key using a
   separately controlled signer. The signer must inspect all fields and issue
   the raw 64-byte `r||s` signature as 128 lowercase hex digits. No private
   key is loaded by these tools; no standing LAN enrollment bypass or generic
   bootstrap signer is created. Within 60 seconds run:

   ```sh
   python tools/m6_bootstrap_usb.py "${USB_COMMON[@]}" prove \
     --request /tmp/kv-select-request.json --signature "$SELECT_SIGNATURE"
   ```

   Require `TRIAL_SELECTED`. Recovery checks the signed full UID, authority
   fingerprint and exact M5 record hash, physical release, actual rollback
   loader SHA-256, and both actual ESP image descriptors and SHA-256 hashes.
   Only then does ESP-IDF set the normal image as the OTA trial. Reboot normally.
6. The normal trial must independently pass local health and confirm SDK
   `VALID`; otherwise rollback returns to recovery. Verify TLS identity,
   Wi-Fi association and inactive actuation remain unchanged. On a `VALID`
   normal image, begin a separate signed physical lifecycle adoption:

   ```sh
   python tools/m6_bootstrap_usb.py "${USB_COMMON[@]}" begin \
     --package "$PKG" --action adopt --installation-sha256 "$INSTALLATION_SHA" \
     --request /tmp/kv-adopt-request.json
   ```

   Require `NORMAL_ADOPT VALID`; perform a new five-second physical release,
   sign the new canonical message using the same accepted M5 association
   authority, and run `prove` with that request and raw signature. Require
   `APPLIED_REBOOT_REQUIRED`, then reboot. The normal firmware verifies both
   images and loader again, then durably changes only the M5 trust record to a
   schema-2 M6 lifecycle record with the **exact same public key**, full
   physical UID, and disabled operations. TLS identity and Wi-Fi configuration
   are not rewritten. After reboot run:

   ```sh
   python tools/m6_bootstrap_usb.py "${USB_COMMON[@]}" status \
     --installation-sha256 "$INSTALLATION_SHA"
   ```

   Require `M6_LIFECYCLE_PRESENT ... DISABLED_DURABLE`, exact UID, accepted
   fingerprint and installation identity. A subsequent legacy bootstrap begin
   must be rejected. M5 trust cannot regain authority after lifecycle
   rotation/deauthorization; this path never enables operations or lock actuation.

## Interruption, uncertainty and ROM recovery

Every phase is a separate invocation and stops after its write. A timeout,
disconnect, CRC/hash mismatch, unexpected OTA state, health failure, or
ambiguous commit is a **stop**, not permission to advance. An interrupted app
write can be retried only after read-only inspection of slot selection and
remaining accepted image. The installer intentionally refuses a partially
written selected recovery slot: an operator must enter manual ROM recovery and
restore the exact accepted public firmware image into only the affected allowed
application region, verify SHA-256 readback, and re-run all preflight checks.
An interrupted bootloader write similarly requires direct ROM download and
reinstallation of the exact approved bootloader (original M5 or approved M6,
as established by inspection), followed by independent readback. Never touch
otadata or preserved partitions. If ROM access is unavailable, quarantine the
board; do not improvise a broader erase.

If trial selection is uncertain, reboot and inspect OTA state/booted variant
before any new signature. If lifecycle adoption is uncertain, reboot and use
read-only USB `status`: `M6_LIFECYCLE_PRESENT` means adoption is durable;
`BOOTSTRAP-USB-V1` means M5 import still exists and a new challenge can be
started after all image/identity checks. A corrupt or unavailable record is a
stop for separate recovery review; do not restore M5 trust after rotation or
deauthorization. Preserve the accepted M5 commissioned TLS/Wi-Fi identity and
association authority for Prototype 2 throughout.

## Reproducibility and limits

Offline tests: `python tests/m6_bootstrap_installer_test.py`, then with the
ESP-IDF environment exported `python tests/m6_foundation_test.py`; build both
M6 variants. The host fixtures exercise package/manifest corruption, offset
policy, wrong target/UID, protected digests, readback and interruption. The
foundation tests exercise actual lifecycle storage, import, non-actuation and
rollback contracts. Hardware-only prerequisites remain exact physical identity
and flash evidence, recovery/normal health, physical button, accepted M5
authority signature, stable power, ROM recovery demonstration and preservation
of commissioned TLS/Wi-Fi behavior. None is established by offline tests.

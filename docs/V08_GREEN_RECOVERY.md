# Green dev2 recovery decision and operator gates

Target only: **Green `keyvalet-d40592aa1344`**, MAC `D4:05:92:AA:13:44`.
Firmware: immutable `keyvalet-v0.8.0-dev2`, containing the
[connectivity stack correction](V08_CONNECTIVITY_STACK.md).
This is an operator proposal requiring separate approval before any device,
retirement, erasure, reset, commissioning or cloud mutation. Publication is not
installation or operational enablement approval.

## Decision

Choose the established **retire generation 3 → clean ROM/CLI factory install →
open generation 4 → ordinary TowneCore commissioning** route. It requires no
new firmware recovery endpoint, signer, selector bypass or flashing tool.

| Path | Existing contract and limitation | Decision |
| --- | --- | --- |
| Authenticated WSS maintenance | Supports disabled commissioned devices and signed dual-image OTA, but requires stable running firmware and fresh authorization. A reboot loop cannot provide a reliable session. | Do not race the reboot loop or replay BIND. |
| Protected USB ADMIN | `admin_usb.c` is Recovery-only; operation allowlist covers verification, authority actions, deauthorization and release, not image transfer or firmware activation. Bootstrap legacy selection/adoption rejects already-migrated M6 trust. Both original images share the stack defect. | Not a firmware-repair transport; do not extend its allowlist. |
| Data-preserving ROM app replacement | Physical ROM/stub access can overwrite application sectors while preserving data on an unsecured board, independent of Normal health. However the M5 bootstrap installer requires its old-image/bootstrap schema and live Recovery gates; the historical both-slots-same-image replacement contract is incompatible with fixed M6 roles. No general commissioned-M6 guarded replacement CLI is implemented. Existing pair/release records also need reconciliation. ROM capability is not firmware authorization or a tested recovery contract. | Technically possible with a separately reviewed manual exception, but not the simplest supported route; no special in-place tool is added. |
| Retire/factory/recommission | Existing server-side retirement fences the old generation and preserves its evidence. Standard ESP-IDF/esptool factory programming restores the approved fixed-role pair. Normal FRESH commissioning establishes a new generation. | Selected, subject to the gates below. |

TowneCore's local device-management Flash sources were inspected read-only:
`public/assets/keyvalet/flash-workflow.js` and `flasher.js`. On a nonblank board
the workflow prepares retirement, explicitly erases all flash, verifies blank
flash, installs the approved factory package, then opens a new generation.
It has no data-preserving mode. Its whole-flash-erased-complement checks would
also reject retained commissioning data. This is intentional, not a reason to
relax firmware or wizard validation. CLI installation avoids browser transport
complexity but must not bypass retirement, exact release approval or generation
opening. Do not start a browser replacement in parallel with the CLI route.

## Evidence gate — before retirement or erase

Use existing authorized device-management/GCS readback to identify generation 3
and retain references to the original administrative intent: operation ID,
canonical signed payload and intended journal epoch/witness/cursors, timestamps,
request/proof status, saved receipt if any, administrative audits, incident serial
capture and exact dev1 identity. Preserve the original objects/generations and
audit history. Do not delete, rewrite, mark APPLIED/FAILED, reset or replay the
intent. An incident or retirement explanation must say **device outcome unknown**.
No private key, credential export or raw persistent-partition backup is needed.

Destructive recovery loses Green's remaining on-device generation-3 journal,
replay and administrative records, certificates/private TLS key and Wi-Fi
configuration. GCS intent, certificates/public evidence and audit history remain
historical records. Retirement is not proof of BIND success or failure. After
erasure, generation-4 state cannot establish generation 3's on-device result.
If definitive on-device reconciliation is required, STOP before erase and
reconsider the separately reviewed in-place option. Otherwise retain the unknown
outcome indefinitely unless existing independent evidence resolves it.

## Approval and retirement gate

1. A device-management operator must review/approve the exact dev2 release and
   all 15 published asset pins through the existing firmware catalog. Publication
   alone is not catalog approval or FRESH baseline approval. Validate both fixed
   roles, reader revision 3, source/ELF/build identities and all manifests.
2. Read the authoritative current inventory version and generation; require
   Green, generation **3**, accepted trust graph, disabled device, terminal and
   lease-free certificate state. Do not guess a Version or edit GCS records by
   hand. If an existing safeguard rejects the operation, stop for existing
   device-management reconciliation; do not clear uncertain intents to proceed.
3. Use the existing explicit retirement operation, scoped only to Green:
   `DeviceUid`, `Generation: 3`, exact current `Version`, a new unique
   `OperationId`, `Confirmed: true`. The supported manager/same-Origin/CSRF
   checks remain required. No device connection, RELEASE_DEVICE, association
   authority replacement or CA mutation is involved. Observe the existing
   short-lease expiry gate before physical reuse.
4. Require readback of the immutable retirement checkpoint and audit, with the
   old public inventory/certificate references retained, and inventory
   **RETIRED, unassigned, disabled**. A timeout is uncertain, not permission to
   erase. Existing exact-request reconciliation is allowed only through the
   retirement service; do not invent another retirement intent.

No live backend state was inspected or changed by the firmware release task.
See TowneCore's existing `docs/KEYVALET_RECOMMISSIONING.md` for this contract.

## Proposed physical sequence — only after separate authorization

Use the pinned ESP-IDF v5.5.5 environment and esptool 4.12.0. Download the full
immutable dev2 package and ELFs. Verify the independent release.json and
qualification pins from the reviewed release record, then `SHA256SUMS`, public
provenance and pair. Do not substitute dev1 or the historical P0/Factory2 bundle.
Choose a new output directory; do not overwrite accepted packages.

Set `GREEN_PORT` to the operator-identified persistent serial path. No path has
been discovered by this task. Never select the first enumerated device or use
an unverified `/dev/ttyACM*` number. Set `PKG` to the verified package directory.

1. Prove physical identity before any erase. Hold the PCB BOOT switch, tap
   RESET, then release BOOT after ROM entry. BOOT is the ROM strap, not the
   GPIO2 commissioning confirmation button. Using standard esptool ROM commands
   or the existing `EsptoolDevice` read-only adapter, require ESP32-C6/chip ID 13,
   MAC exactly `D4:05:92:AA:13:44`, 8 MiB flash, Secure Boot disabled, flash
   encryption disabled and no secure-download mode. Ambiguity or any mismatch
   means STOP; do not force access or change eFuses.
2. Reconfirm retirement and explicit destructive-operation approval, stable
   power and the exact port before the sole erase attempt. Example standard
   CLI command (NOT authorized by this document):

   ```sh
   python -m esptool --chip esp32c6 --port "$GREEN_PORT" --baud 115200 \
     --before default_reset --after no_reset erase_flash
   ```

   Verify the entire 8 MiB is erased using an on-chip digest; do not export a
   raw former-data backup. Any error/timeout stops the sequence with erase
   outcome uncertain. No automatic retry or progression to commissioning.

   ```sh
   python - "$GREEN_PORT" <<'PY'
   import hashlib,sys
   sys.path.insert(0,'tools')
   from m6_bootstrap_installer import EsptoolDevice
   d=EsptoolDevice(sys.argv[1])
   try:
       assert d.uid=='keyvalet-d40592aa1344' and d.chip=='ESP32-C6'
       assert d.flash_bytes==0x800000 and not d.secure_boot and not d.flash_encrypted
       assert d.md5(0,0x800000)==hashlib.md5(b'\xff'*0x800000).hexdigest()
       print('GREEN BLANK OK: full 8 MiB erased; no data exported')
   finally:d.close()
   PY
   ```
3. Program the five approved factory parts; metadata is intentionally factory
   metadata, not an installed-device OTA update plan:

   ```sh
   python -m esptool --chip esp32c6 --port "$GREEN_PORT" --baud 115200 \
     --before default_reset --after no_reset write_flash \
     --flash_mode dio --flash_freq 80m --flash_size 8MB \
     0x0      "$PKG/bootloader-m6-rollback.bin" \
     0x8000   "$PKG/partition-table.bin" \
     0xd000   "$PKG/ota-data-factory.bin" \
     0x10000  "$PKG/keyvalet-m6-recovery.bin" \
     0x290000 "$PKG/keyvalet-m6-normal.bin"
   ```

   These are standard CLI templates, not a guarded M6 in-place replacement
   command. Keep the exact port/UID and artifact checks as explicit preceding
   gates. Do not use `idf.py flash`, a merged image, two copies of Normal, or
   a stale build directory's `flash_args`. No automatic reset into the app.
4. Before boot, independently read back only the five public payload regions
   and compare SHA-256 with the approved package. Verify payload padding and
   the full erased complement by on-chip digests. The existing
   `EsptoolDevice.read/md5` primitives and package validator support this
   verification without new firmware or raw persistent-data exports.
   All images, bootloader and table must match; otadata must be the exact
   approved factory bytes. Any mismatch means STOP in ROM; no reset/retry.

   Run from the reviewed firmware repository with the 12-file canonical package:

   ```sh
   python - "$GREEN_PORT" "$PKG" "$APPROVED_RELEASE_JSON_SHA256" <<'PY'
   import hashlib,sys
   from pathlib import Path
   sys.path.insert(0,'tools')
   from package_factory import load_package
   from m6_bootstrap_installer import EsptoolDevice,rounded
   p=Path(sys.argv[2]).resolve()
   assert hashlib.sha256((p/'release.json').read_bytes()).hexdigest()==sys.argv[3]
   m=load_package(p)
   assert m['release_id']=='keyvalet-v0.8.0-dev2'
   d=EsptoolDevice(sys.argv[1])
   try:
       assert d.uid=='keyvalet-d40592aa1344' and d.chip=='ESP32-C6'
       assert d.flash_bytes==0x800000 and not d.secure_boot and not d.flash_encrypted
       cursor=0
       for part in m['programming_plan']:
           at,n=part['offset'],part['bytes']
           if at>cursor:
               assert d.md5(cursor,at-cursor)==hashlib.md5(b'\xff'*(at-cursor)).hexdigest()
           data=d.read(at,rounded(n))
           assert hashlib.sha256(data[:n]).hexdigest()==m['files'][part['path']]['sha256']
           assert data[n:]==b'\xff'*(rounded(n)-n)
           cursor=at+rounded(n)
       assert d.md5(cursor,0x800000-cursor)==hashlib.md5(b'\xff'*(0x800000-cursor)).hexdigest()
       print('GREEN FACTORY READBACK OK: five SHA-256 payloads; padding and erased complement verified')
   finally:d.close()
   PY
   ```

   These snippets use existing read-only ROM primitives; they do not write,
   erase, boot or mutate lifecycle. Their connection may reset into ROM/upload
   a RAM stub. They are future operator instructions, not permission to connect.
5. Only after successful readback, perform a separately approved RESET without
   BOOT. Require stable Normal in `ota_1` at `0x290000`, dev2 whole-image hash,
   full build identity, local health, SDK VALID, FRESH trust and enabled=false.
   The existing read-only factory startup check is:

   ```sh
   python tools/m6_factory_usb.py --package "$PKG" \
     --manifest-sha256 "$APPROVED_RELEASE_JSON_SHA256" \
     --port "$GREEN_PORT" --uid keyvalet-d40592aa1344
   ```

   Its directory must contain the 12 canonical package files only; keep ELFs
   and qualification sidecar separately, as in the established release layout.
   Require `FACTORY STARTUP OK`, expected dev2 identity and no recurring panic.
   This reports image capability separately from enablement; operational Normal
   is not structurally inhibited, but FRESH/disabled does not authorize unlock.
   A manufactured Recovery VALID selector is not a Recovery boot-health result.

## Generation 4 and acceptance gates

After verified CLI installation, use the supported explicit generation `open`
operation for the retired generation 3, its new authoritative Version, a distinct
OperationId and confirmation. Require generation **4**, PENDING/NOT_ENROLLED,
assigned and disabled. If inventory is already generation 4, reconcile that exact
opening rather than incrementing again. Never remove the generation field or
restore old acceptance references.

Use the ordinary **Set up KeyValet → Check device status** path with the
new-unprogrammed checkbox unchecked, followed by Network, Security, signed
FRESH enrollment, new device-owned key/CSR/certificate, fresh TLS-bound signed
verification and explicit acceptance. Keep generation 4 disabled. Require exact
dev2 fixed-role images/bootloader/table and the newly approved catalog baseline;
old generation-3 receipts or certificates cannot authorize it. No CLI-generated
association credentials or manual signing shortcut is needed.

Monitor stable boots/network transitions long enough to exercise the 4 Hz READY
poll. Qualify actual connectivity-task high-water headroom (target >=512 bytes)
using a separately approved task-aware bench method; existing USB/HTTPS metrics
are not this task. Recovery boot/return and rollback qualification are separate
signed maintenance steps after stable commissioning; do not fabricate a pair
transaction/completion record for a factory pair. Stop on panic, unexpected
identity/generation/image/OTA state, storage uncertainty or premature enablement.

Return to Keys integration only after accepted generation-4 trust, stable firmware
and appropriate device-management acceptance. This task does not approve Keys
deployment, unlock, solenoid operation or backend modification. The generation-3
BIND intent remains historical and unknown; any later generation-4 binding is a
new, separately authorized operation, not a retry or reconciliation of it.

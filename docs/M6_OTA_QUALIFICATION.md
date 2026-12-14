# M6 network OTA bench qualification

## Current dual-image result — December 13, 2026

Green's dev3 → dev4 firmware-side Normal/Recovery OTA **PASSED**, including
independent healthy SDK VALID boots, return to Normal and subsequent fresh
signed phase-3, healthy, release-eligible pair evidence matching the approved
dev4 pair. See [the accepted result and acknowledgment distinction](V07_DUAL_IMAGE_OTA.md#green-physical-qualification--december-13-2026)
and [immutable artifact identities](V07_DEVELOPMENT_RELEASE.md#accepted-dev4-checkpoint--december-13-2026).
TowneCore's subsequent completion-reconciliation correction remains physically
unqualified. No operational solenoid unlock or new physical testing is claimed.
The Red normal-only OTA record below is earlier acceptance, not the current
two-image qualification boundary.

## Earlier accepted physical network OTA

Red completed the first genuine M6-to-M6 network OTA qualification. The saved
operator-local evidence independently verifies the authority signatures and
TLS-key-signed receipts for normal inspection, recovery entry, recovery boot,
network staging, activation and final normal inspection. Final acceptance is
based on `final-normal-recheck.jsonl`, not the terminal success line or the
empty evidence file left by the earlier unsuccessful post-reboot connection.
Raw evidence, failed-attempt records, local profiles, certificates and signer
inputs remain outside Git under `<private-qualification-evidence>/`. This is a
local evidence location, not a claim of durable archival backup.

Accepted whole-file firmware SHA-256 identities:

| Role | SHA-256 |
| --- | --- |
| Previous normal | `8f9c1ad3a4f29f2d895908f99b640c5061017bd0f494949aee467b02e6938ecd` |
| Retained recovery | `b3b6dc437e643c08473f5b9754824c5b3e26c3b5662ad5c06941e416b7142eea` |
| Updated normal | `7b1952d82e6fd34705df33f607461daf0b4d2103037274d2d56c229e26c6d1cd` |

The 1,212,480-byte normal image was uploaded in 1,579 sequential network chunks,
with eight signed authorization renewals. Durable STAGED evidence binds the
approved image/manifest and retained recovery. Signed activation selected the
new normal; final fresh evidence confirms a different boot, normal running and
selected at `0x290000`, corrected format-2 aggregate health, SDK OTA VALID,
installation/lifecycle/authority continuity, enrolled-but-disabled lifecycle and
actuation inhibit. There was no USB firmware transfer during this OTA and recovery was
not replaced. This does not imply operational READY or lock acceptance.

The corrected firmware implementation originated at source checkpoint
`75163a5de7262c8b36b1bb154dd897a9b3dbbf79`. The distinct accepted qualification
image was built reproducibly from clean checkpoint
`456c139aaff19d94d0b3dc29df28dfd238f8cb53`, using immutable release identity
`keyvalet-m6-ota-qualification-456c139`. The subsequent host-tooling acceptance
checkpoint is not the source identity embedded in that installed image. Do not
rebuild or replace accepted packages to make these commit identifiers match.

The original offline preparation procedure follows. Historical statements about
"this pass" describe that earlier preparation, not the completed acceptance.
Further device operations always require separate authorization. Green remains
untouched; no cloud, TowneCore custody or permanent updater was introduced.

## Existing authorization prerequisite

The shortest supported route on Red's accepted current state is the existing
`tools/m6_bootstrap_usb.py` ADOPT production RPC, signed by the retained authority
in an operator-controlled terminal, followed by a separately controlled reboot.
This uses the already installed corrected pair, not another image flash. It is
not a requirement to preserve Red's historical state in product architecture.
It is simply the existing supported authorization path on this particular board.
If its actual state/key differs, STOP; do not erase trust, manufacture lifecycle
bytes, use an unsigned reset or invent authority-loss recovery.

Baseline package `<approved-package-directory>` independently loads
through `load_package`, including provenance and all image/manifest hashes.
Do not regenerate or overwrite it. Its normal/recovery hashes are respectively
`8f9c1ad3a4f29f2d895908f99b640c5061017bd0f494949aee467b02e6938ecd` and
`b3b6dc437e643c08473f5b9754824c5b3e26c3b5662ad5c06941e416b7142eea`.

After explicit physical authorization, one WonkServ command can consolidate the
existing functions below. First source ESP-IDF v5.5.5 and set `RED_PORT` to the
independently identified Red USB path. Close other serial owners. This command
does not flash or reset and uses no network/Cloud Run/Secret Manager service.
It reads the retained private key only in that separately authorized operator
process; neither private material nor a new key is printed/created.

This is a generic procedure, not a device profile. Supply the named
`KEYVALET_*` environment values from independently accepted local operator
inventory; keep the authority key and adoption-evidence output outside Git.
No installation values or private-key location are provided here.

```sh
cd "${KEYVALET_SOURCE_DIR:?Set the reviewed KeyValet source directory}"
python - <<'PY'
import hashlib, json, os, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from m6_bootstrap_usb import (UsbDevice, accepted_status, begin_bytes,
    proof_parameters, canonical, load_package, open_serial)
from m5_signing_helper import public_point, sign  # crypto utilities only; no server/key creation
uid = os.environ['KEYVALET_DEVICE_UID']
fp = os.environ['KEYVALET_AUTHORITY_SHA256']
old = os.environ['KEYVALET_LEGACY_TRUST_SHA256']
key = Path(os.environ['KEYVALET_AUTHORITY_KEY'])
assert hashlib.sha256(public_point(key)).hexdigest() == fp
p = load_package(Path(os.environ['KEYVALET_APPROVED_PACKAGE']))
parameters = proof_parameters('adopt', os.environ['KEYVALET_INSTALLATION_SHA256'])
begin = begin_bytes('adopt', uid, fp, old, p.image('normal'), p.image('recovery'), p.content['bootloader-m6-rollback.bin'])
fd = open_serial(os.environ['RED_PORT'])
try:
    device = UsbDevice(fd); accepted_status(device, uid, fp, old, 'adopt')
    r = device.rpc(begin)
    assert len(r) == 4 and r[0] == 'CHALLENGE' and r[2] == '60'
    message = canonical(begin, bytes.fromhex(r[1]), parameters)
    answer = input('Hold GPIO2 >=5 and <10 seconds, RELEASE, then type RELEASED immediately: ')
    assert answer == 'RELEASED'
    signature = sign(key, message)
    with Path(os.environ['KEYVALET_ADOPTION_EVIDENCE']).open('x') as evidence:
        json.dump(dict(uid=uid, fingerprint=fp, canonical=message,
                       parameters_hex=parameters.hex(), signature=signature), evidence)
    result = device.rpc(b'\x02' + bytes.fromhex(signature) + parameters)
    assert result == ['APPLIED_REBOOT_REQUIRED'], 'Uncertain outcome; STOP, do not repeat'
    print('APPLIED_REBOOT_REQUIRED: stop for separately controlled reboot/readback.')
finally:
    os.close(fd)
PY
```

The normal bootstrap implementation enforces the actual five-second release,
15-second confirmation window and 60-second ceremony. Preserve the public proof
on failure; never blindly reissue it. USB status after the separately authorized
reboot must show the exact UID/authority/installation and `DISABLED_DURABLE`.
This unsigned status alone is not network acceptance: fresh TLS-signed VERIFY
must confirm the exact lifecycle epoch from `parameters_hex[64:96]`, epoch/revision
1, disabled state and current-boot health. Do not select another firmware image
merely to establish adoption. No old-generation operational compatibility is added.

## Bounded network client

`tools/m6_ota_qualification.py` reuses `ws_client`'s commissioned-hostname TLS/WSS
transport, ADMIN-V1 and the canonical manifest generator. Use the pinned IDF
Python environment (esptool and cryptography). There is no insecure TLS option,
device discovery, credential generator, upload URL, USB flash path, automatic
reconnect or state-changing retry. Each explicit stage writes a new public JSONL
evidence file with intent persisted before sending the proof. Evidence files
are operator-local acceptance records, never release assets or source fixtures.

An independently approved public JSON profile must contain exactly:

```text
url                       wss://commissioned-hostname/api/v1/ws
origin                    exact already-provisioned HTTPS Origin
uid                       full independently verified hardware UID
installation_sha256       exact canonical installation SHA-256
lifecycle_epoch           approved adoption parameters, not unsigned challenge discovery
authority_epoch           "1" initially
policy_revision           "1" initially
authority_public_key      approved 65-byte SEC1 point as lowercase hex
tls_public_key            saved commissioned 65-byte TLS SEC1 point as lowercase hex
tls_spki_sha256            independently approved DER SPKI SHA-256
installed_normal_path     accepted pre-update image, relative to profile
installed_normal_sha256   its approved whole-file SHA-256
recovery_path             actually installed compatible recovery file
recovery_sha256            its approved whole-file SHA-256
new_normal_path           approved distinct normal file
new_normal_sha256          independently approved whole-file SHA-256
release_id                immutable non-floating local qualification identity
```

The profile is operator approval, not a downloaded manifest or unsigned device
claim. No real profile is created in this pass. Preserve existing TLS/Wi-Fi if
usable; a public archived certificate does not prove current device identity.
Inspect the current device only under physical-test authorization. If TLS,
Origin or Wi-Fi is unusable, stop for separately approved existing protected USB
network/TLS preparation; no validation bypass or flash erase is appropriate.

Supply `--signer` as an operator-controlled executable accepting canonical
ADMIN text on stdin and returning one lowercase 64-byte P1363 signature as hex.
The client verifies its output against the independently pinned authority point
before sending. An operator may use the existing crypto `sign` function above
in a local stdin wrapper; do not run the old HTTP signing server. This pass uses
only RAM-generated test keys, not Red's real signing material.

Each stage is one command (replace profile/signer with approved operator paths):

```sh
python tools/m6_ota_qualification.py --profile APPROVED_PROFILE.json --signer APPROVED_SIGNER --evidence inspect.jsonl inspect
python tools/m6_ota_qualification.py --profile APPROVED_PROFILE.json --signer APPROVED_SIGNER --evidence recovery-entry.jsonl enter-recovery
# After the acknowledged deferred reboot, a NEW connection freshly verifies recovery.
python tools/m6_ota_qualification.py --profile APPROVED_PROFILE.json --signer APPROVED_SIGNER --evidence network-stage.jsonl stage
python tools/m6_ota_qualification.py --profile APPROVED_PROFILE.json --signer APPROVED_SIGNER --evidence activation.jsonl activate
# After the acknowledged trial reboot, verify new normal, health and SDK VALID.
python tools/m6_ota_qualification.py --profile APPROVED_PROFILE.json --signer APPROVED_SIGNER --evidence final-normal.jsonl confirm-new-normal
```

These are bench acceptance stages, not the product UI. TowneCore's eventual one
Update Firmware action still owns orchestration. Network staging requires
recovery and a fresh VERIFY/lease; whole-file hashing and compatibility happen
both locally and in production firmware. Finish must provide signed durable
STAGED, not merely APPLIED/transfer authorization. Activation independently
pins the normalized durable record, target manifest and installed fallback.
Current-boot health, actual slot, SDK digest and fresh TLS signature are checked
again after reboot. Unknown SDK state never passes. Each stage stops on uncertain
connection loss; inspect its saved intent and fresh signed actual state before
authorizing continuation. Never automatically repeat an uncertain activation.

## Recovery, rollback and publication gates

The forward network OTA above is PASSED. Independent network restoration of an
approved normal image and deterministic unconfirmed-trial rollback are NOT
PASSED. M6 factory composition/fresh enrollment for the browser installer,
GitHub firmware publication, TowneCore loader/avoidable GitHub-console error
corrections, a complete fresh-board wizard, live TowneCore OTA and operational
Rx/Tx remain outstanding. Do not infer these results from this qualification.

After the first genuine transfer succeeds, demonstrate recovery restoration with
another approved public profile: the now-installed changed normal becomes the
installed-normal pin and the prior accepted normal becomes the target. Retain
the actual installed recovery pin. Repeat the same authenticated network stages;
do not substitute USB flashing. This proves recovery-based restore, not rollback.

Deterministic unconfirmed-trial rollback is still BLOCKED: production confirms
healthy startup before network initialization and has no qualification-only
hold-unconfirmed/watchdog fixture. Resetting VALID firmware proves nothing.
Do not race a manual reset or corrupt flash. A separately reviewed nonproduction
trial fixture would be required and must never enter production assets. No such
fixture or production startup modification is introduced here.

Current corrected source is one commit ahead of observed public main
`92ea64ab98a6ea17ebbec7b70f4d802c502d3ade`; neither corrected source nor this
qualification checkpoint is thereby published. Recheck refs before a separately
authorized push/release. `tools/qualify_bootstrap.py` builds two independent
clean normal/recovery pairs and byte-compares complete packages. Use an explicit
versioned release ID and retain qualification.json, provenance, SDK/tool hashes
and whole-file SHA-256 for all eight package assets. Changes in the clean Git
build prefix provide a harmless distinct normal image without new functionality.
The baseline bootloader/table and historical packages must not be overwritten.

The existing bootstrap package is NOT a ready M6 browser factory release. It has
normal/recovery, two OTA manifests, rollback loader, partition table,
source-provenance.json and bootstrap.json, but no approved M6 virgin factory
composition or fresh-enrollment entry contract. The old package_firmware factory
plan stages only one app and its replacement plan duplicates it in both slots;
neither may be reused to overwrite dedicated M6 recovery. Do not fabricate a
factory manifest/URL or claim the Green wizard is ready.

TowneCore handoff (read-only findings): release.js still pins P0, including exact
release.json, manifest.factory.json and keyvalet-factory.bin hashes/length. Its
direct public GitHub asset fetch is followed by the existing bounded same-origin
proxy only on fetch TypeError (CORS/network). No GitHub API or authentication is
needed. The served older P2D1 setup automatically calls loadRelease on modal
construction and again on explicit check/factory connection, so reopening can
repeat visible CORS failures despite a successful proxy fallback. Current local
M6 setup does not load firmware on construction; factory controls are gated and
old release routes return 410. Its M6 OTA approved release catalog is empty.
Switching a base URL alone cannot adopt M6. Hand source corrections and the new
approved immutable asset/pin contract back to Inspect certificate lifecycle.
Without the actual failing DevTools request/status, missing assets, rate limits
and incorrect URLs remain hypotheses; do not hide errors or claim one cause.

No production GitHub release should include profiles, keys, evidence JSONL,
qualification-only binaries or an unconfirmed-trial fixture. The accepted forward
OTA does not close network restore, deterministic rollback or the M6 factory/loader
contract, which remain separate acceptance/publication gates. No push, release or physical action is
authorized by a successful offline test.

## Physical-test handoff to Inspect certificate lifecycle

Reconcile TowneCore's existing browser-owned WSS OTA integration against these
proven requirements; no TowneCore implementation is changed by this checkpoint:

1. The upload exceeds the initial 30-second signed authorization lifetime. The
   observed failure acknowledged 218,112 bytes before the next chunk was rejected
   at expiry; one initial proof is insufficient for the whole image.
2. Renew FIRMWARE_STAGE before expiry (the bench client reserves ten seconds),
   on the same session/transfer, preserving image, manifest and lifecycle. Check
   the signed renewal's exact current offset and open-handle/live-transfer flags.
   Use the latest nonce and operation ID when verifying finish evidence. A lost
   renewal acknowledgment stops the stream; never retry an uncertain proof.
3. Expiry closes the SDK handle and resets RAM offset, but leaves AUTHORIZED
   and sticky ESP_ERR_TIMEOUT diagnostics. Offset zero after closure is not
   evidence that no bytes were previously written. Fresh verified eligibility
   may permit a separately authorized transfer from zero, not raw chunk resume.
4. Historical timeout alone must not invalidate otherwise verified durable
   STAGED. The narrow host exception requires the exact approved completed
   record, no live handle/restart and all normal identity/health checks. Other
   errors remain blocking; firmware revalidates the actual image at activation.
5. A fixed twelve-second post-reboot connection attempt failed in this test.
   Fresh later confirm-new-normal succeeded. A bounded reconnect policy may
   retry read-only verification, never activation, recovery entry or transfer.
   Separate a failed connection from an uncertain signed mutation outcome.
6. Persist distinct proof intent, chunk intent/acknowledgment, renewal, durable
   completion, activation and fresh-boot evidence. Capture bounded rejection
   codes/timestamps and safe exception details, without credentials or private
   signer output. Preserve failed-attempt files; never overwrite them.

Review of the temporary operator wrapper found no need for a second updater:
the reusable guards, renewal and diagnostics reside in the existing client.
The wrapper's hardcoded paths, real-device bindings, key paths and twelve-second
single reconnect remain operator-local, not reusable source or acceptance gates.

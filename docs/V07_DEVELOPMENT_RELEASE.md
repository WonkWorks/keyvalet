# v0.7.0 development checkpoint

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

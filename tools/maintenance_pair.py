"""Offline dev2 pair metadata/payload codec. No signer, transport or device I/O."""
import hashlib
import re
import struct

DOMAIN = b'KEYVALET-OTA-PAIR-V1\n'


def capability(recovery):
    return b'KVDUAL01' + bytes((2 if recovery else 1, 1, 6 if recovery else 7)) + bytes(21)


def metadata(normal, recovery, normal_manifest, recovery_manifest):
    from maintenance_manifest import capability as reader
    operational=normal.count(reader(False))==1
    data = bytearray(200)
    release = None
    for rec, image, manifest, at in ((False, normal, normal_manifest, 0),
                                     (True, recovery, recovery_manifest, 68)):
        if not image or len(image) > 0x280000 or image.count(capability(rec)) != 1:
            raise ValueError('Missing/ambiguous dual-image capability or invalid size')
        if len(manifest) != 384 or manifest[:8] != b'KVM6OTA1' or manifest[12] != (2 if rec else 1):
            raise ValueError('Wrong manifest format/role')
        current = manifest[28:92]
        name = current.split(b'\0', 1)[0]
        if not re.fullmatch(rb'[A-Za-z0-9_.-]{1,63}', name) or current != name.ljust(64, b'\0') or \
                name.lower() in (b'latest', b'main', b'head', b'stable', b'nightly'):
            raise ValueError('Immutable release ID required')
        if release is not None and current != release:
            raise ValueError('Different normal/recovery release IDs')
        release = current
        digest = hashlib.sha256(image).digest()
        expected_version = b'0.6.0-m6-' + (b'recovery' if rec else b'normal')
        from maintenance_manifest import manifest as canonical
        partition = 'ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad'
        if manifest != canonical(image, rec, name.decode('ascii'), partition) or \
                manifest[92:124] != expected_version.ljust(32, b'\0') or image.count(reader(rec,operational)) != 1:
            raise ValueError('Manifest/image/reader mismatch')
        struct.pack_into('<I', data, at, len(image))
        data[at+4:at+36] = digest
        data[at+36:at+68] = hashlib.sha256(manifest).digest()
    if data[4:36] == data[72:104]:
        raise ValueError('Duplicated role images')
    data[136:200] = release
    return bytes(data)


def digest(meta):
    if len(meta) != 200:
        raise ValueError('Pair metadata must be 200 bytes')
    return hashlib.sha256(DOMAIN + meta).digest()


def artifact(normal, recovery, normal_manifest, recovery_manifest):
    meta = metadata(normal, recovery, normal_manifest, recovery_manifest)
    return dict(schema='keyvalet-ota-pair-v1', metadata_hex=meta.hex(),
                pair_sha256=digest(meta).hex(), normal_offset=0x290000,
                recovery_offset=0x10000, release_eligible_without_boot_verification=False,
                release_id=meta[136:].split(b'\0', 1)[0].decode('ascii'),
                artifacts={role: dict(file=f'keyvalet-m6-{role}.bin',
                    bytes=struct.unpack_from('<I', meta, at)[0], sha256=meta[at+4:at+36].hex(),
                    manifest=f'{role}.ota.manifest', manifest_sha256=meta[at+36:at+68].hex(),
                    slot='ota_0' if rec else 'ota_1', capability_hex=capability(rec).hex())
                    for role, at, rec in (('normal', 0, False), ('recovery', 68, True))},
                required_capabilities=dict(marker='KVDUAL01', version=1,
                    normal_features=7, recovery_features=6,
                    feature_bits={'0': 'normal_side_recovery_writer',
                                  '1': 'coordinated_pair_return', '2': 'verified_pair_release_gate'}),
                sequence=[dict(action=10, running='existing_normal', target='existing_recovery'),
                          dict(action=11, running='existing_recovery', target='normal'),
                          dict(action=12, running='existing_recovery', target='normal'),
                          dict(require='new_normal_boot_exact_image_local_health_sdk_valid'),
                          dict(action=17, running='normal', target='approved_pair'),
                          dict(action=18, running='normal', target='recovery'),
                          dict(action=19, running='normal', target='recovery'),
                          dict(require='new_recovery_boot_exact_image_local_health_sdk_valid'),
                          dict(action=20, running='recovery', target='normal_without_rewrite'),
                          dict(require='returned_normal_new_boot_local_health_sdk_valid'),
                          dict(action=21, running='normal', target='complete_pair'),
                          dict(require='fresh_signed_pair_status_both_exact_images_sdk_valid')],
                compatibility=dict(legacy_actions_1_through_16_unchanged=True,
                    initial_recovery_requires_existing_m6_normal_ota_reader=True,
                    pair_begin_requires_confirmed_new_normal=True,
                    both_new_images_require_role_specific_dual_capability=True,
                    incomplete_pair_blocks_legacy_firmware_commands=True,
                    incomplete_pair_blocks_release_device=True,
                    lifecycle_or_authority_change_during_transaction_supported=False,
                    legacy_recovery_after_pair_begin_is_supported_fallback=False,
                    two_bootable_images_guaranteed_during_writes=False,
                    recovery_replacement_survivor='confirmed_approved_normal',
                    normal_replacement_survivor='selected_existing_recovery',
                    automatic_mutation_replay_on_boot=False,
                    factory_metadata_is_installed_device_update_plan=False,
                    townecore_approval_and_orchestration_required=True,
                    physical_ota_qualification_required=True))


def begin_payload(nonce, policy, transaction, meta):
    if len(nonce) != 32 or not any(nonce) or len(transaction) != 16 or not any(transaction) or \
            len(meta) != 200 or not 0 < policy < 2**64:
        raise ValueError('Invalid pair begin binding')
    return nonce + struct.pack('<Q', policy) + transaction + meta


def decode_status(raw):
    """Decode ONLY AFTER the existing TLS-signed receipt has been verified."""
    if len(raw) != 1024 or raw[:8] != b'KVMSTAT2' or raw[8] != 3 or \
            raw[11] not in (0, 1) or raw[756:788] != capability(bool(raw[11])) or \
            any(raw[888:]) or any(x not in (0, 1) for x in raw[752:756]) or \
            any(x not in (0, 1) for x in raw[853:856]):
        raise ValueError('Invalid pair status/capability')
    record = raw[240:752]
    present = bool(raw[854])
    if raw[9] != present or (not present and (any(record) or any(raw[788:853]) or raw[855])):
        raise ValueError('Pair presence differs')
    if present:
        meta = record[104:304]
        name = meta[136:].split(b'\0', 1)[0]
        generation = struct.unpack_from('<Q', record, 16)[0]
        if record[:8] != b'KVDUAL01' or record[8] not in (1, 2, 3) or raw[852] != record[8] or \
                hashlib.sha256(record[:480]).digest() != record[480:] or any(record[9:16]) or \
                not any(record[352:384]) or any(record[384:480]) or record[480:] != raw[820:852] or \
                digest(meta) != raw[788:820] or not generation or \
                (generation == 1) != (not any(record[24:56])) or not all((any(record[56:88]), any(record[88:104]), any(record[304:320]))) or \
                (record[8] >= 2) != any(record[320:336]) or (record[8] == 3) != any(record[336:352]) or \
                not all(0 < struct.unpack_from('<I', meta, at)[0] <= 0x280000 for at in (0, 68)) or \
                not all(any(meta[at:at+32]) for at in (4, 36, 72, 104)) or meta[4:36] == meta[72:104] or \
                not re.fullmatch(rb'[A-Za-z0-9_.-]{1,63}', name) or meta[136:] != name.ljust(64, b'\0') or \
                name.lower() in (b'latest', b'main', b'head', b'stable', b'nightly'):
            raise ValueError('Invalid pair record/digest')
    if raw[855] and (not raw[853] or raw[852] != 3 or any(raw[752:754])):
        raise ValueError('Invalid release eligibility')
    return dict(present=present, healthy=bool(raw[853]), phase=raw[852],
                pair_sha256=raw[788:820].hex(), record_sha256=raw[820:852].hex(),
                firmware_record_sha256=raw[856:888].hex(), release_eligible=bool(raw[855]),
                metadata_hex=record[104:304].hex() if present else None)

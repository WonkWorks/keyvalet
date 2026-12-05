#!/usr/bin/env python3
"""Real built-image validation, deterministic packaging and rejection tests."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from package_bootstrap import package

with tempfile.TemporaryDirectory(prefix='keyvalet-m6-package-') as directory:
    root = Path(directory)
    normal = ROOT / os.environ.get('KEYVALET_M6_NORMAL_BUILD', 'build-m6-normal')
    recovery = ROOT / os.environ.get('KEYVALET_M6_RECOVERY_BUILD', 'build-m6-recovery')
    a = package(normal, recovery, root / 'a')
    package(normal, recovery, root / 'b')
    for path in (root / 'a').iterdir():
        assert path.read_bytes() == (root / 'b' / path.name).read_bytes()
    for name, metadata in a['files'].items():
        data = (root / 'a' / name).read_bytes()
        assert len(data) == metadata['bytes']
        assert hashlib.sha256(data).hexdigest() == metadata['sha256']
    assert a['offsets'] == {'bootloader': 0, 'partition_table': 32768,
                            'application_slots': [65536, 2686976]}
    assert not a['installation_authorized'] and not a['migration_automatic']
    assert a['schema']=='keyvalet-commissioned-bootstrap-v2'
    assert 'guarded ROM normal staging' in a['ota_policy']
    assert any('M5-authorized physical USB recovery trial selection' == step for step in a['ordering'])
    assert any('M5-authorized physical USB lifecycle adoption' in step for step in a['ordering'])
    assert a['compatibility_policy']['operational_trust'] == 'lifecycle-schema-2-only'
    assert a['compatibility_policy']['rollback'] == 'compatible v0.6.0 normal/recovery only'
    assert a['storage_readers']['trust'] == [2] and a['storage_readers']['m5_trust_import'] == [1]
    assert a['storage_readers']['settings']==[5] and a['storage_readers']['settings_explicit_import']==[4]
    assert a['internal_contracts']['config_v4'] and a['internal_contracts']['journal_ack_v2']
    assert a['internal_contracts']['admin_signing_transport'] and not a['internal_contracts']['epoch_binding_automatic']
    assert a['administration']['authority_rotation'] and a['administration']['state_receipt_v1']
    assert not a['administration']['authority_loss_recovery'] and not a['administration']['post_deauthorization_reboot_receipt_access']
    assert a['administration']['deauthorization_state_v1']
    assert a['ota_transfer_implemented'] and a['maintenance_state_format']==2
    from maintenance_manifest import manifest as ota_manifest,capability
    for name,binary,recovery_variant in [('normal.ota.manifest','keyvalet-m6-normal.bin',False),('recovery.ota.manifest','keyvalet-m6-recovery.bin',True)]:
        raw=(root/'a'/name).read_bytes();image=(root/'a'/binary).read_bytes()
        assert len(raw)==384 and raw[:8]==b'KVM6OTA1' and raw[188:220]==hashlib.sha256(image).digest()
        assert raw[252:284]==hashlib.sha256(capability(recovery_variant)).digest()
        assert raw==ota_manifest(image,recovery_variant,a['maintenance_release_id'],a['files']['partition-table.bin']['sha256'])
        try: ota_manifest(image,recovery_variant,'latest',a['files']['partition-table.bin']['sha256'])
        except ValueError: pass
        else: raise AssertionError('Floating release accepted')
    def reject(n, r, out):
        try:
            package(n, r, out)
        except (ValueError, AssertionError, RuntimeError, struct.error):
            return
        raise AssertionError('Unsafe package accepted')
    reject(normal, recovery, root / 'a')
    reject(recovery, normal, root / 'wrong-variant')
    files = ['project_description.json', 'config/sdkconfig.json',
             'bootloader/config/sdkconfig.json', 'flasher_args.json',
             'partition_table/partition-table.bin', 'keyvalet.bin', 'bootloader/bootloader.bin']
    for scenario in ['rollback', 'bootloader-rollback', 'geometry', 'table', 'truncated', 'oversized']:
        fixture = root / scenario
        for name in files:
            target = fixture / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(normal / name, target)
        if scenario in ['rollback', 'bootloader-rollback', 'geometry']:
            name = {'rollback': 'config/sdkconfig.json',
                    'bootloader-rollback': 'bootloader/config/sdkconfig.json',
                    'geometry': 'flasher_args.json'}[scenario]
            p = fixture / name
            data = json.loads(p.read_text())
            if scenario == 'geometry':
                data['flash_settings']['flash_size'] = '4MB'
            else:
                data['BOOTLOADER_APP_ROLLBACK_ENABLE'] = False
            p.write_text(json.dumps(data))
        elif scenario == 'table':
            (fixture / 'partition_table/partition-table.bin').write_bytes(b'invalid')
        elif scenario == 'truncated':
            (fixture / 'keyvalet.bin').write_bytes(b'')
        else:
            p = fixture / 'bootloader/bootloader.bin'
            p.write_bytes(p.read_bytes() + bytes(32769))
        reject(fixture, recovery, root / ('reject-' + scenario))
print('M6 package: deterministic outputs, hashes, offsets and 8 rejection cases passed')

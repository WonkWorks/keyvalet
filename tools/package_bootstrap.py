#!/usr/bin/env python3
"""M6 commissioned-device bootstrap artifacts. Never a flash/install command."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
from package_firmware import checked_image, PARTITION_SHA256, PARTITIONS, require
from maintenance_manifest import capability,manifest as ota_manifest
from bootstrap_provenance import capture,canonical,validate

def bootstrap_capability(recovery):
    return b'KVM6USB1' + bytes([2 if recovery else 1,1,1,1,1,1,1]) + bytes(17)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def inspect(build, variant):
    project = json.loads((build / 'project_description.json').read_text())
    config = json.loads((build / 'config/sdkconfig.json').read_text())
    bootconfig = json.loads((build / 'bootloader/config/sdkconfig.json').read_text())
    flash = json.loads((build / 'flasher_args.json').read_text())
    require(project['target'] == 'esp32c6' and project['git_revision'] == 'v5.5.5'
            and project['project_name'] == 'keyvalet', 'Wrong project/target/SDK')
    version = '0.6.0-m6-' + variant
    require(project['project_version'] == version, 'Wrong variant application descriptor')
    require(config.get('KEYVALET_FOUNDATION') and config.get('APP_REPRODUCIBLE_BUILD')
            and not config.get('KEYVALET_DIAGNOSTICS')
            and bool(config.get('KEYVALET_RECOVERY_ONLY')) == (variant == 'recovery'), 'Unsafe variant')
    for cfg in [config, bootconfig]:
        require(cfg.get('BOOTLOADER_APP_ROLLBACK_ENABLE') and not cfg.get('SECURE_BOOT')
                and not cfg.get('SECURE_FLASH_ENC_ENABLED'), 'Wrong bootstrap rollback/security mode')
    require(flash['flash_settings'] == {'flash_mode':'dio','flash_size':'8MB','flash_freq':'80m'}, 'Flash geometry differs')
    require(sha(build / 'partition_table/partition-table.bin') == PARTITION_SHA256, 'Partition table differs')
    app = build / 'keyvalet.bin'; boot = build / 'bootloader/bootloader.bin'
    image = checked_image(app); checked_image(boot)
    descriptor = image.segments[0].data
    require(descriptor[16:48].split(b'\0')[0].decode() == version, 'Actual image version differs')
    require(0 < app.stat().st_size <= 0x280000, 'Application exceeds slot')
    require(sum(app.read_bytes().count(c) for c in {capability(variant=='recovery'),capability(variant=='recovery',False)})==1,
            'Missing/ambiguous maintenance compatibility declaration')
    require(app.read_bytes().count(bootstrap_capability(variant=='recovery'))==1,
            'Missing/ambiguous protected bootstrap USB capability')
    require(0 < boot.stat().st_size and (boot.stat().st_size + 4095)//4096*4096 <= 0x8000, 'Bootloader erase extent overlaps table')
    return app, boot

def package(normal, recovery, output, release_id=None):
    require(not output.exists(), 'Output must be new; never overwrite historical artifacts')
    normal_app, boot = inspect(normal, 'normal'); recovery_app, recovery_boot = inspect(recovery, 'recovery')
    require(capability(False) not in normal_app.read_bytes(),
            'Operational Normal requires factory packaging; legacy commissioned bootstrap is inhibited-only')
    provenance={'schema':'keyvalet-bootstrap-provenance-v1',
                'normal':capture(normal,'normal'),'recovery':capture(recovery,'recovery')}
    require(sha(boot) == sha(recovery_boot), 'Normal/recovery bootloaders differ')
    files = {'keyvalet-m6-normal.bin':normal_app,'keyvalet-m6-recovery.bin':recovery_app,
             'bootloader-m6-rollback.bin':boot,'partition-table.bin':normal/'partition_table/partition-table.bin'}
    release_id=release_id or ('keyvalet-m6-offline-'+sha(normal_app)[:16])
    ota={'source-provenance.json':canonical(provenance),
         'normal.ota.manifest':ota_manifest(normal_app.read_bytes(),False,release_id,PARTITION_SHA256),
         'recovery.ota.manifest':ota_manifest(recovery_app.read_bytes(),True,release_id,PARTITION_SHA256)}
    manifest = {'schema':'keyvalet-commissioned-bootstrap-v2','firmware':'0.6.0-m6',
        'hardware':'keyvalet-v0.4.2','chip':'esp32c6','esp_idf':'v5.5.5','flash_bytes':8388608,
        'flash_mode':'dio','flash_frequency_mhz':80,'bootloader_rollback':True,
        'bootstrap_usb_protocol':'KEYVALET-BOOTSTRAP-V1;M5-authority;physical-release;select-adopt-only',
        'partitions':[{'name':p[0],'type':p[1],'subtype':p[2],'offset':p[3],'bytes':p[4]} for p in PARTITIONS],
        'files':{name:{'bytes':p.stat().st_size,'sha256':sha(p)} for name,p in files.items()},
        'variants':{'keyvalet-m6-normal.bin':'inhibited-normal','keyvalet-m6-recovery.bin':'recovery-no-actuation'},
        'offsets':{'bootloader':0,'partition_table':32768,'application_slots':[65536,2686976]},
        'partition_table_purpose':'compatibility verification only; never write to commissioned device',
        'storage_readers':{'trust':[2],'m5_trust_import':[1],'settings':[5],'settings_explicit_import':[4],
            'journal':[1],'journal_history':[2],'replay_marker':[2],'tls':[1],'wifi':[1]},
        'migration_automatic':False,'operational_enabled':False,'ota_transfer_implemented':True,
        'maintenance_release_id':release_id,'maintenance_state_format':2,
        'ota_policy':'guarded ROM normal staging with independent readback; signed physically confirmed recovery trial selection',
        'lan_tls_renewal':'existing key, generation/hash checked candidate, separate listener handoff',
        'protocol_capabilities':{'readiness_v1':True,'operational_diagnostics_v1':True,
            'maintenance_diagnostic_transport':True,'policy_enable_transition':True,'admin_v1':True,
            'recovery_operational_ready':False,'lock_actuation':False},
        'internal_contracts':{'config_v4':True,'journal_ack_v2':True,'admin_signing_transport':True,
            'independent_channels':True,'capture_loss_evidence':True,'epoch_binding_automatic':False},
        'administration':{'authority_rotation':True,'deauthorization':True,'state_receipt_v1':True,
            'protected_usb_current_authority':True,'authority_loss_recovery':False,
            'post_deauthorization_reboot_receipt_access':False,'deauthorization_state_v1':True,'operational_commands':False},
        'compatibility_policy':{'operational_trust':'lifecycle-schema-2-only',
            'm5':'one-time explicit commissioned-authority import; not operational or rollback support',
            'rollback':'compatible v0.6.0 normal/recovery only',
            'tls':'schema-1 unchanged; retain device key, chain, generation and selector',
            'wifi':'schema-1 unchanged; no rewrite',
            'fresh_enrollment':'disabled lifecycle record; no trust present; explicit authorization required',
            'channels':'disabled-awaiting-approved-configuration'},
        'legacy_boundary':'512-byte schema-2 aggregate under keyvalet/trust_v1; no legacy fallback',
        'ordering':['bench qualification and ROM recovery prerequisites','recovery-only app bootstrap under old loader; manual recovery only',
            'verify local health and SDK VALID selection','replace and verify rollback loader; not power-loss safe',
            'guarded ROM inactive normal-slot write and independent readback',
            'M5-authorized physical USB recovery trial selection','SDK normal trial boot and full local health confirmation',
            'separate M5-authorized physical USB lifecycle adoption after compatible normal/recovery verification'],
        'forbidden_writes':['partition-table','factory otadata','nvs','phy_init','journal','replay_nvs','tls_nvs'],
        'recovery_prerequisites':['stable bench power','verified ROM download access','exact original bootloader/app/table identities',
            'accepted full physical UID and M5 authority fingerprint','existing M5 authority signature and five-second physical confirmation',
            'independent write readback','no erase-all','no private-data export'],
        'installation_authorized':False}
    manifest['files'].update({name:{'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()} for name,data in ota.items()})
    validate(provenance,manifest['files'])
    output.mkdir(parents=True)
    for name,path in files.items(): shutil.copyfile(path,output/name)
    for name,data in ota.items(): (output/name).write_bytes(data)
    (output/'bootstrap.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    return manifest

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--normal',type=Path,required=True);p.add_argument('--recovery',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--release-id',help='Explicit versioned release identity; default is an offline content-derived ID, not publication')
    a=p.parse_args(); print(json.dumps(package(a.normal.resolve(),a.recovery.resolve(),a.output.resolve(),a.release_id),indent=2))

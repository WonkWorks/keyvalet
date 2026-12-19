#!/usr/bin/env python3
"""Deterministic M6 virgin-only factory release. Offline; never opens hardware."""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import re
import struct
from bootstrap_provenance import canonical, capture, validate
from maintenance_manifest import manifest as ota_manifest, capability
from package_bootstrap import inspect
from package_firmware import PARTITIONS, PARTITION_SHA256, checked_image, require

CAPABILITY = b'KVM6FRESH' + bytes([1, 1, 2, 0, 0, 0, 0])
NETWORK_CAPABILITY = b'KVM6NET1' + bytes([1,0x80,1,0,0,0,0,0])
PLAN = [('bootloader-m6-rollback.bin', 0), ('partition-table.bin', 0x8000),
        ('ota-data-factory.bin', 0xd000), ('keyvalet-m6-recovery.bin', 0x10000),
        ('keyvalet-m6-normal.bin', 0x290000)]
EMPTY = [(0x9000, 0x4000), (0xf000, 0x1000), (0x510000, 0x280000),
         (0x790000, 0x10000), (0x7a0000, 0x10000)]
NAMES = {name for name, _ in PLAN} | {'normal.ota.manifest', 'recovery.ota.manifest',
         'source-provenance.json', 'manifest.factory.json', 'release.json', 'SHA256SUMS'}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def initial_otadata():
    # esp_ota_select_entry_t: seq, seq_label[20], state, CRC(seq only).
    result = bytearray(b'\xff' * 8192)
    for sector, seq, state in [(0, 1, 2), (4096, 2, 0)]:
        struct.pack_into('<I', result, sector, seq)
        struct.pack_into('<II', result, sector + 24, state,
                         binascii.crc32(struct.pack('<I', seq), 0xffffffff) & 0xffffffff)
    return bytes(result)

def plan(files):
    return [{'path': name, 'offset': offset, 'bytes': files[name]['bytes'],
             'erase_start': offset, 'erase_end': offset + (files[name]['bytes'] + 4095)//4096*4096}
            for name, offset in PLAN]

def validate_assets(blobs, release):
    from maintenance_pair import artifact, capability as dual_capability
    dual = any(dual_capability(v == 'recovery') in blobs.get(f'keyvalet-m6-{v}.bin', b'')
               for v in ('normal', 'recovery'))
    require(set(blobs) == NAMES | ({'pair.json'} if dual else set()), 'Unexpected/missing factory assets; no credentials or extra files allowed')
    if dual:
        require(json.loads(blobs['pair.json']) == artifact(blobs['keyvalet-m6-normal.bin'],
            blobs['keyvalet-m6-recovery.bin'], blobs['normal.ota.manifest'], blobs['recovery.ota.manifest']),
            'Incorrect approved pair metadata')
    require(set(release)=={'schema','release_id','status','hardware','module','chip','flash_bytes','flash_mode',
            'flash_frequency_mhz','esp_idf','bootloader_rollback','maintenance_state_format','fresh_enrollment',
            'source_commit','source_tree','files','programming_plan','partitions','required_erased_regions',
            'initial_ota','virgin_only','erase_all_allowed','independent_readback_required','installation_authorized',
            'actuation_inhibited','virgin_check','post_write_verification','network_usb_protocol'}, 'Unexpected/missing release fields')
    require(release['schema'] == 'keyvalet-m6-factory-v1' and release['status'] == 'development'
            and re.fullmatch(r'[A-Za-z0-9_.-]{1,63}', release['release_id'])
            and release['release_id'].lower() != 'latest', 'Wrong release identity/status')
    require(release['hardware'] == 'keyvalet-v0.4.2' and release['module']=='ESP32-C6-WROOM-1-N8' and release['chip'] == 'esp32c6'
            and release['flash_bytes'] == 0x800000 and release['flash_mode'] == 'dio'
            and release['flash_frequency_mhz'] == 80 and release['esp_idf'] == 'v5.5.5'
            and release['bootloader_rollback'] is True and release['maintenance_state_format'] == 2
            and release['fresh_enrollment'] == 'KEYVALET-FRESH-ENROLL-V1;FRESH;USB;GPIO2'
            and release['network_usb_protocol']=='NETWORK-USB-V1', 'Wrong geometry/capability')
    require(release['virgin_only'] is True and release['erase_all_allowed'] is False
            and release['independent_readback_required'] is True and release['installation_authorized'] is False
            and release['actuation_inhibited'] is (capability(False) not in blobs['keyvalet-m6-normal.bin']), 'Unsafe installation policy')
    require(release['virgin_check']=={'offset':0,'bytes':0x800000,'erased_byte':255}
            and release['post_write_verification']=='independent-sha256-and-erased-complement-before-reset',
            'Unsafe virgin/readback policy')
    require(release['files'] == {n: {'bytes': len(b), 'sha256': sha(b)} for n, b in blobs.items()
                                if n not in ('release.json', 'SHA256SUMS')}, 'Artifact hashes/sizes differ')
    expected = plan(release['files'])
    require(release['programming_plan'] == expected and release['required_erased_regions'] ==
            [{'offset': o, 'bytes': n} for o, n in EMPTY], 'Unsafe offsets/erase plan')
    require(release['partitions'] == [list(p) for p in PARTITIONS], 'Partition layout differs')
    require(release['initial_ota'] == {'recovery_sequence': 1, 'recovery_state': 'VALID',
            'normal_sequence': 2, 'normal_state': 'NEW', 'first_boot': 'normal',
            'recovery_boot_qualified': False}, 'Wrong initial OTA semantics')
    for entry, limit in zip(expected, [0x8000, 0x9000, 0xf000, 0x290000, 0x510000]):
        require(entry['bytes'] > 0 and entry['erase_end'] <= limit, 'Artifact overlaps protected storage')
    require(blobs['ota-data-factory.bin'] == initial_otadata(), 'Wrong SDK factory OTA metadata')
    require(sha(blobs['partition-table.bin']) == PARTITION_SHA256, 'Wrong partition table')
    for variant in ('normal', 'recovery'):
        app = blobs[f'keyvalet-m6-{variant}.bin']
        require(app.count(CAPABILITY) == 1, 'Missing/ambiguous fresh enrollment capability')
        require(app.count(NETWORK_CAPABILITY) == 1, 'Missing/ambiguous assigned IPv4 USB capability')
        require(blobs[f'{variant}.ota.manifest'] == ota_manifest(app, variant == 'recovery',
                release['release_id'], PARTITION_SHA256), 'Incorrect OTA manifest/image binding')
    require(blobs['keyvalet-m6-normal.bin'] != blobs['keyvalet-m6-recovery.bin'], 'Duplicated applications')
    manifest = json.loads(blobs['manifest.factory.json'])
    require(manifest == factory_manifest(release['release_id']), 'Factory manifest differs')
    provenance=json.loads(blobs['source-provenance.json']);validate(provenance, release['files'])
    require(release['source_commit']==provenance['normal']['source_commit']
            and release['source_tree']==provenance['normal']['source_tree'], 'Release/source binding differs')
    public_fields={'source_commit','source_tree','embedded_identity','idf_version','idf_commit','mbedtls_commit',
                   'compiler','esptool_version','configuration_defaults_sha256','configuration_sha256',
                   'bootloader_configuration_sha256','elf_sha256','application_sha256','bootloader_sha256'}
    for variant in ('normal','recovery'):
        require(set(provenance[variant])<=public_fields, 'Nonpublic provenance fields forbidden')
    require(blobs['SHA256SUMS'] == sums({n:b for n,b in blobs.items() if n!='SHA256SUMS'}), 'Checksum catalog differs')

def factory_manifest(release):
    return {'name': 'KeyValet M6 development', 'version': release,
            'keyvalet_installation': 'virgin-only', 'keyvalet_release_id': release,
            'builds': [{'chipFamily': 'ESP32-C6', 'parts': [{'path': n, 'offset': o} for n,o in PLAN]}]}

def sums(blobs):
    return ''.join(f'{sha(blobs[n])}  {n}\n' for n in sorted(blobs)).encode('ascii')

def load_package(path):
    require(not path.is_symlink() and path.is_dir(), 'Not a factory package directory')
    require(all(p.is_file() and not p.is_symlink() for p in path.iterdir()), 'Unsafe asset path')
    blobs = {p.name: p.read_bytes() for p in path.iterdir()}
    release = json.loads(blobs['release.json'])
    validate_assets(blobs, release)
    for name in ('bootloader-m6-rollback.bin', 'keyvalet-m6-normal.bin', 'keyvalet-m6-recovery.bin'):
        image=checked_image(path/name)
        if name!='bootloader-m6-rollback.bin':
            version='0.6.0-m6-'+('recovery' if 'recovery' in name else 'normal')
            require(image.segments[0].data[16:48].split(b'\0')[0].decode()==version, 'Actual image variant differs')
    return release

def package(normal, recovery, output, release_id):
    require(not output.exists(), 'Never overwrite an existing package')
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,63}', release_id) and release_id.lower()!='latest', 'Immutable release ID required')
    normal_app, boot = inspect(normal, 'normal'); recovery_app, other_boot = inspect(recovery, 'recovery')
    require(boot.read_bytes() == other_boot.read_bytes(), 'Variant bootloaders differ')
    provenance = {'schema': 'keyvalet-bootstrap-provenance-v1',
                  'normal': capture(normal, 'normal'), 'recovery': capture(recovery, 'recovery')}
    blobs = {'bootloader-m6-rollback.bin': boot.read_bytes(),
             'partition-table.bin': (normal/'partition_table/partition-table.bin').read_bytes(),
             'ota-data-factory.bin': initial_otadata(), 'keyvalet-m6-normal.bin': normal_app.read_bytes(),
             'keyvalet-m6-recovery.bin': recovery_app.read_bytes(), 'source-provenance.json': canonical(provenance),
             'manifest.factory.json': canonical(factory_manifest(release_id))}
    for variant in ('normal', 'recovery'):
        blobs[f'{variant}.ota.manifest'] = ota_manifest(blobs[f'keyvalet-m6-{variant}.bin'],
                                                      variant=='recovery', release_id, PARTITION_SHA256)
    from maintenance_pair import artifact, capability as dual_capability
    if any(dual_capability(v == 'recovery') in blobs[f'keyvalet-m6-{v}.bin'] for v in ('normal','recovery')):
        blobs['pair.json'] = canonical(artifact(blobs['keyvalet-m6-normal.bin'], blobs['keyvalet-m6-recovery.bin'],
                                               blobs['normal.ota.manifest'], blobs['recovery.ota.manifest']))
    files = {n: {'bytes':len(b), 'sha256':sha(b)} for n,b in blobs.items()}
    release = {'schema':'keyvalet-m6-factory-v1', 'release_id':release_id, 'status':'development',
        'hardware':'keyvalet-v0.4.2', 'module':'ESP32-C6-WROOM-1-N8', 'chip':'esp32c6',
        'flash_bytes':0x800000, 'flash_mode':'dio', 'flash_frequency_mhz':80, 'esp_idf':'v5.5.5',
        'bootloader_rollback':True, 'maintenance_state_format':2,
        'fresh_enrollment':'KEYVALET-FRESH-ENROLL-V1;FRESH;USB;GPIO2',
        'network_usb_protocol':'NETWORK-USB-V1',
        'source_commit':provenance['normal']['source_commit'], 'source_tree':provenance['normal']['source_tree'],
        'files':files, 'programming_plan':plan(files), 'partitions':[list(p) for p in PARTITIONS],
        'required_erased_regions':[{'offset':o,'bytes':n} for o,n in EMPTY],
        'initial_ota':{'recovery_sequence':1,'recovery_state':'VALID','normal_sequence':2,
                       'normal_state':'NEW','first_boot':'normal','recovery_boot_qualified':False},
        'virgin_only':True, 'erase_all_allowed':False, 'independent_readback_required':True,
        'installation_authorized':False, 'actuation_inhibited':capability(False) not in blobs['keyvalet-m6-normal.bin'],
        'virgin_check':{'offset':0,'bytes':0x800000,'erased_byte':255},
        'post_write_verification':'independent-sha256-and-erased-complement-before-reset'}
    blobs['release.json'] = canonical(release); blobs['SHA256SUMS'] = sums(blobs)
    validate_assets(blobs, release)
    output.mkdir(parents=True)
    for name,data in blobs.items(): (output/name).write_bytes(data)
    load_package(output)
    return release

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('normal','recovery','output'): parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--release-id',required=True)
    args=parser.parse_args()
    print(json.dumps(package(args.normal.resolve(),args.recovery.resolve(),args.output.resolve(),args.release_id),indent=2))

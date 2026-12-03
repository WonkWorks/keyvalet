"""Public, path-independent source/build provenance for bootstrap-v2 packages."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
from esptool import __version__ as ESPTOOL_VERSION


def run(root,*args):
    return subprocess.check_output(['git','-C',str(root),*args],text=True).strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()


def capture(build,variant):
    project=json.loads((build/'project_description.json').read_text())
    root=Path(project['project_path']).resolve()
    if run(root,'status','--porcelain=v1','--untracked-files=all'):
        raise ValueError('Qualification packages require a clean source snapshot')
    for name in ('wifi_credentials.local.h','enrollment_root.local.h','replay_recovery.local.h'):
        if (root/'main'/name).exists():
            raise ValueError('Private/local build inputs are forbidden in qualification packages')
    revision=run(root,'rev-parse','HEAD');tree=run(root,'rev-parse','HEAD^{tree}')
    expected=f'{revision[:12]}-clean-'+('recovery' if variant=='recovery' else 'production')
    app=(build/'keyvalet.bin').read_bytes()
    if app.count(expected.encode())!=1 or re.search(rb'[0-9a-f]{12}-dirty-(?:production|recovery)',app):
        raise ValueError('Actual image build identity differs from clean source checkpoint')
    from package_firmware import checked_image
    image=checked_image(build/'keyvalet.bin')
    elf_sha=sha((build/'keyvalet.elf').read_bytes())
    if image.segments[0].data[144:176].hex()!=elf_sha:
        raise ValueError('Application descriptor is not bound to the supplied ELF')
    idf=Path(project['idf_path']).resolve()
    if run(idf,'describe','--tags','--exact-match')!='v5.5.5':
        raise ValueError('Pinned ESP-IDF v5.5.5 is required')
    if run(idf,'status','--porcelain=v1','--untracked-files=no'):
        raise ValueError('SDK source must be clean')
    compiler=subprocess.check_output([project['c_compiler'],'--version'],text=True).splitlines()[0]
    if 'riscv32-esp-elf-gcc' not in compiler:
        raise ValueError('Build must use the installed ESP-IDF RISC-V GCC toolchain')
    defaults={}
    for name in project['config_defaults'].split(';'):
        path=Path(name)
        if path.resolve().parent!=root:
            raise ValueError('Configuration defaults must be reviewed source files')
        defaults[path.name]=sha(path.read_bytes())
    configuration=json.loads((build/'config/sdkconfig.json').read_text())
    bootconfig=json.loads((build/'bootloader/config/sdkconfig.json').read_text())
    return {'source_commit':revision,'source_tree':tree,'embedded_identity':expected,
            'idf_version':'v5.5.5','idf_commit':run(idf,'rev-parse','HEAD'),
            'mbedtls_commit':run(idf/'components/mbedtls/mbedtls','rev-parse','HEAD'),
            'compiler':compiler,'esptool_version':ESPTOOL_VERSION,'configuration_defaults_sha256':defaults,
            'configuration_sha256':sha(canonical(configuration)),
            'bootloader_configuration_sha256':sha(canonical(bootconfig)),
            'elf_sha256':elf_sha,'application_sha256':sha(app),
            'bootloader_sha256':sha((build/'bootloader/bootloader.bin').read_bytes())}


def validate(provenance,files):
    if set(provenance)!= {'schema','normal','recovery'} or provenance['schema']!='keyvalet-bootstrap-provenance-v1':
        raise ValueError('Missing/unsupported source provenance')
    for variant in ('normal','recovery'):
        record=provenance[variant]
        for field in ('source_commit','source_tree','idf_commit','mbedtls_commit'):
            if not re.fullmatch('[0-9a-f]{40}',record.get(field,'')):
                raise ValueError('Invalid source/toolchain revision')
        expected=record['source_commit'][:12]+'-clean-'+('production' if variant=='normal' else 'recovery')
        if record.get('embedded_identity')!=expected or record.get('idf_version')!='v5.5.5' or \
           record.get('application_sha256')!=files[f'keyvalet-m6-{variant}.bin']['sha256'] or \
           record.get('bootloader_sha256')!=files['bootloader-m6-rollback.bin']['sha256']:
            raise ValueError('Source provenance/artifact binding differs')
        for field in ('elf_sha256','configuration_sha256','bootloader_configuration_sha256'):
            if not re.fullmatch('[0-9a-f]{64}',record.get(field,'')):
                raise ValueError('Invalid build provenance hash')
    for field in ('source_commit','source_tree','idf_commit','mbedtls_commit','compiler','esptool_version'):
        if provenance['normal'][field]!=provenance['recovery'][field]:
            raise ValueError('Normal/recovery source or toolchain differs')

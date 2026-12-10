#!/usr/bin/env python3
"""Offline release platform/codec/physical-confirmation tests; no device access."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
from host_dependencies import sdk, libraries
from release_vectors import vectors

ROOT = Path(__file__).resolve().parents[1]
IDF = sdk()
startup = (ROOT/'main/app_main.c').read_text()
gate = startup.index('keyvalet_release_init(nvs_result)')
assert startup.index('keyvalet_hardware_io_init(profile)') < startup.index('nvs_flash_init()') < gate
for initialization in ('keyvalet_settings_init()', 'keyvalet_security_init()',
                       'keyvalet_journal_init()', 'keyvalet_tls_identity_init()',
                       'keyvalet_network_manager_start('):
    assert gate < startup.index(initialization)
assert startup.index('return;', gate) < startup.index('keyvalet_settings_init()')
with tempfile.TemporaryDirectory(prefix='keyvalet-release-') as directory:
    work = Path(directory)
    table = work/'table.bin'
    subprocess.run([sys.executable, str(IDF/'components/partition_table/gen_esp32part.py'),
                    '--flash-size', '8MB', str(ROOT/'partitions.csv'), str(table)], check=True)
    expected = vectors(table.read_bytes())
    for recovery in (False, True):
        binary = work/('recovery' if recovery else 'normal')
        cmd = ['cc', '-std=c11', '-D_GNU_SOURCE', '-DMBEDTLS_ALLOW_PRIVATE_ACCESS',
               '-DCONFIG_KEYVALET_FOUNDATION=1', '-DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=1',
               *(['-DCONFIG_KEYVALET_RECOVERY_ONLY=1'] if recovery else []),
               *(['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
                 if os.environ.get('KEYVALET_RELEASE_SANITIZE') else []),
               '-Wall', '-Wextra', '-Werror', '-Wno-sign-compare',
               '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
               *['-I'+str(ROOT/'tests'/name) for name in
                 ('release_stubs', 'maintenance_stubs', 'readiness_stubs', 'host_stubs')],
               '-I'+str(ROOT/'main'), '-I'+str(IDF/'components/mbedtls/mbedtls/include'),
               '-I'+str(IDF/'components/json/cJSON'),
               str(ROOT/'tests/release_device_test.c'), str(ROOT/'tests/event_log_stub.c'),
               *[str(ROOT/f'main/{name}.c') for name in
                 ('release_record', 'admin_protocol', 'admin_usb', 'lifecycle',
                  'settings_format', 'replay_record', 'protocol_json')],
               str(IDF/'components/json/cJSON/cJSON.c'), *libraries('mbedcrypto'),
               '-lpthread', '-o', str(binary)]
        subprocess.run(cmd, check=True)
        output = subprocess.check_output([str(binary), str(table)], text=True)
        print(output, end='')
        assert f"ADMIN_VECTOR payload={expected['payload']} canonical={expected['canonical']}" in output
        assert f"VECTORS profile={expected['profile']} image_set={expected['image_set']} receipt={expected['receipt']}" in output
    print('PASS: independently reproduced C/Python canonical and digest vectors')

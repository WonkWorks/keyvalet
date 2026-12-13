#!/usr/bin/env python3
"""Real ADMIN cryptography and persistent adapters. No device/network contact."""
import os
from pathlib import Path
import subprocess
import tempfile
from host_dependencies import sdk, libraries
ROOT=Path(__file__).resolve().parents[1]
IDF=sdk()
SOURCES=['bootstrap','admin_protocol','release_record','admin_service','admin_store','admin_contract','admin_usb','deauthorization_verify','maintenance','maintenance_manifest',
    'security','lifecycle','settings','settings_format','settings_schema','replay_store',
    'replay_record','replay_window','journal','journal_ring','journal_history',
    'journal_format','journal_sync','journal_sync_contract','device_controller','control_logic',
    'hardware_io','led_feedback','alarm_ack','lock_arbiter','unlock_contract','readiness_service','readiness',
    'diagnostic_snapshot','device_diagnostics','protocol_json','tls_material']
with tempfile.TemporaryDirectory(prefix='keyvalet-m6-admin-') as directory:
    binaries = {}
    for recovery in (False,True):
        binary=Path(directory)/('recovery' if recovery else 'normal')
        binaries[recovery] = binary
        cmd=['cc','-std=c11','-D_GNU_SOURCE','-DMBEDTLS_ALLOW_PRIVATE_ACCESS','-DCONFIG_KEYVALET_FOUNDATION=1','-DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=1',
             *(['-DCONFIG_KEYVALET_RECOVERY_ONLY=1'] if recovery else []),
             *(['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if os.environ.get('KEYVALET_ADMIN_SANITIZE') else []),
             '-Wall','-Wextra','-Werror','-Wno-sign-compare','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
             '-I'+str(ROOT/'tests/maintenance_stubs'),'-I'+str(ROOT/'tests/readiness_stubs'),'-I'+str(ROOT/'tests/host_stubs'),'-I'+str(ROOT/'main'),
             '-I'+str(IDF/'components/mbedtls/mbedtls/include'),'-I'+str(IDF/'components/json/cJSON'),
             str(ROOT/'tests/m6_admin_integration_test.c'),str(ROOT/'tests/event_log_stub.c'),*[str(ROOT/f'main/{name}.c') for name in SOURCES],
             str(IDF/'components/json/cJSON/cJSON.c'),*libraries('mbedx509','mbedcrypto'),'-lpthread','-o',str(binary)]
        subprocess.run(cmd,check=True);subprocess.run([str(binary)],check=True)
    from m6_dual_test import run
    run(binaries, Path(directory))

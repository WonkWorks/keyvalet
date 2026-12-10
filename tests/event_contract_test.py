#!/usr/bin/env python3
"""Focused offline event/feedback/journal validation; never opens hardware."""
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from host_dependencies import sdk, libraries

ROOT = Path(__file__).resolve().parents[1]
IDF = sdk()
vocabulary = re.findall(r'KEYVALET_EVENT_(\w+)\s*=\s*(\d+),', (ROOT/'main/journal_format.h').read_text())
documentation = (ROOT/'docs/V07_DEVICE_EVENTS.md').read_text()
assert len({int(value) for _, value in vocabulary}) == len(vocabulary)
for name, value in vocabulary:
    assert f'| {value} | {name} |' in documentation, name
print(f'Event vocabulary: {len(vocabulary)} unique IDs, all documented', flush=True)
CASES = {
    'clock_event': [],
    'event_queue': ['journal_ring', 'journal_history', 'journal_format', 'journal_sync', 'journal_sync_contract', 'admin_contract', 'settings_format', 'protocol_json', 'replay_record', 'replay_window'],
    'feedback_controller': ['hardware_io', 'led_feedback', 'alarm_ack', 'lock_arbiter', 'control_logic', 'unlock_contract'],
    'release_feedback': ['hardware_io', 'led_feedback', 'alarm_ack', 'lock_arbiter', 'control_logic', 'unlock_contract'],
    'controller_configuration': ['hardware_io', 'led_feedback', 'alarm_ack', 'lock_arbiter', 'control_logic', 'unlock_contract'],
    'physical_feedback': ['admin_usb', 'led_feedback'],
    'piezo_feedback': ['piezo', 'hardware_io', 'led_feedback', 'lock_arbiter'],
    'alarm_ack_store': ['alarm_ack'],
    'journal_format': ['journal_format'],
    'journal_ring': ['journal_ring', 'journal_format', 'journal_sync_contract'],
    'wifi_provision': ['wifi_store', 'improv_serial'],
}
with tempfile.TemporaryDirectory(prefix='keyvalet-events-') as directory:
    for name, sources in CASES.items():
        binary = Path(directory) / name
        args = ['cc', '-std=c11', '-D_GNU_SOURCE', '-Wall', '-Wextra', '-Werror', '-Wno-sign-compare',
                '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
                '-I'+str(ROOT/'tests/host_stubs'), '-I'+str(ROOT/'main'),
                '-I'+str(IDF/'components/json/cJSON'), '-I'+str(IDF/'components/mbedtls/mbedtls/include')]
        if name == 'event_queue':
            args += ['-DCONFIG_KEYVALET_FOUNDATION=1']
        if name == 'piezo_feedback':
            args += ['-DKEYVALET_TEST_LEDC_EXTERN=1']
        args += [str(ROOT/f'tests/{name}_test.c'), str(ROOT/'tests/event_log_stub.c')]
        args += [str(ROOT/f'main/{source}.c') for source in sources]
        args += [str(IDF/'components/json/cJSON/cJSON.c'), *libraries('mbedcrypto'), '-lpthread', '-o', str(binary)]
        subprocess.run(args, check=True)
        subprocess.run([str(binary)], check=True)
    for script in ('m6_channels_test', 'readiness_test', 'm6_admin_test', 'm6_foundation_test', 'm6_bootstrap_usb_test', 'tls_identity_test'):
        subprocess.run([sys.executable, str(ROOT/f'tests/{script}.py')], check=True)
print('PASS: 11 event/feedback fixtures and 6 normal/recovery/identity integration suites')

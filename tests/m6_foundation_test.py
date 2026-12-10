#!/usr/bin/env python3
"""Compile real M6 adapters; platform storage/OTA calls are explicit host mocks."""
import os
from pathlib import Path
import subprocess
import tempfile
from host_dependencies import sdk, libraries
ROOT=Path(__file__).resolve().parents[1]
IDF=sdk()
MBED=IDF/'components/mbedtls/mbedtls/include'
LIB=Path(libraries('mbedcrypto')[0])
with tempfile.TemporaryDirectory(prefix='keyvalet-m6-host-') as directory:
    tmp=Path(directory)
    for name,sources,extra in [
        ('lifecycle',['tests/m6_lifecycle_test.c','main/lifecycle.c','main/replay_record.c','main/replay_window.c'],[]),
        ('identity-adoption',['tests/m6_identity_adoption_test.c','main/lifecycle.c','main/replay_record.c','main/replay_window.c'],['-DCONFIG_KEYVALET_FOUNDATION=1']),
        ('recovery-adoption',['tests/m6_identity_adoption_test.c','main/lifecycle.c','main/replay_record.c','main/replay_window.c'],['-DCONFIG_KEYVALET_FOUNDATION=1','-DCONFIG_KEYVALET_RECOVERY_ONLY=1']),
        ('bootstrap',['tests/m6_bootstrap_test.c','main/bootstrap.c'],['-I'+str(ROOT/'tests/m6_stubs'),'-DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=1']),
        ('recovery-trial',['tests/m6_bootstrap_test.c','main/bootstrap.c'],['-I'+str(ROOT/'tests/m6_stubs'),'-DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=1','-DCONFIG_KEYVALET_RECOVERY_ONLY=1']),
        ('recovery-no-actuation',['tests/m6_no_actuation_test.c','main/hardware_io.c','main/led_feedback.c','main/lock_arbiter.c','main/wifi_store.c'],['-DCONFIG_KEYVALET_RECOVERY_ONLY=1','-lpthread']),
        ('normal-no-actuation',['tests/m6_no_actuation_test.c','main/hardware_io.c','main/led_feedback.c','main/lock_arbiter.c','main/wifi_store.c'],['-DCONFIG_KEYVALET_FOUNDATION=1','-lpthread']),
    ]:
        cmd=['cc','-std=c11','-D_GNU_SOURCE','-Wall','-Wextra','-Werror',
             '-ffunction-sections','-fdata-sections','-Wl,--gc-sections',*extra,
             '-I'+str(ROOT/'tests/host_stubs'),'-I'+str(ROOT/'main'),'-I'+str(MBED),
             *[str(ROOT/s) for s in sources],str(ROOT/'tests/event_log_stub.c'),str(LIB),'-o',str(tmp/name)]
        subprocess.run(cmd,check=True);subprocess.run([str(tmp/name)],check=True)

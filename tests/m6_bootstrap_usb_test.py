#!/usr/bin/env python3
"""Exercise actual serial RX, Improv frames, dispatch and bootstrap authorization."""
from pathlib import Path
import os
import subprocess
import tempfile
from host_dependencies import sdk, libraries

ROOT=Path(__file__).resolve().parents[1]
IDF=sdk()
with tempfile.TemporaryDirectory(prefix='keyvalet-bootstrap-usb-') as tmp:
    for recovery in (False,True):
        binary=Path(tmp)/('recovery' if recovery else 'normal')
        sources=['tests/m6_bootstrap_usb_integration_test.c','main/bootstrap_usb.c','main/factory_usb.c',
                 'main/bootstrap.c','main/admin_usb.c','main/admin_protocol.c','main/release_record.c','main/led_feedback.c',
                 'main/protocol_json.c','main/improv_serial.c','main/wifi_store.c','main/lifecycle.c',
                 'main/replay_record.c','main/replay_window.c']
        cmd=['cc','-std=c11','-D_GNU_SOURCE','-DCONFIG_KEYVALET_FOUNDATION=1',
             '-DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=1',
             *(['-DFACTORY_TEST=1'] if os.environ.get('KEYVALET_TEST_FRESH')=='1' else []),
             *(['-DCONFIG_KEYVALET_RECOVERY_ONLY=1'] if recovery else []),
             '-Wall','-Wextra','-Werror','-Wno-sign-compare','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
             *['-I'+str(ROOT/p) for p in ('tests/bootstrap_stubs','tests/maintenance_stubs','tests/host_stubs','main')],
             '-I'+str(IDF/'components/mbedtls/mbedtls/include'),'-I'+str(IDF/'components/json/cJSON'),
             *[str(ROOT/p) for p in sources],str(ROOT/'tests/event_log_stub.c'),str(IDF/'components/json/cJSON/cJSON.c'),
             *libraries('mbedcrypto'),'-lpthread','-o',str(binary)]
        subprocess.run(cmd,check=True);subprocess.run([str(binary)],check=True)

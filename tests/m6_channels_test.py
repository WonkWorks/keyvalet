#!/usr/bin/env python3
"""M6 channel/history actual adapters; all storage/peripherals are host fixtures."""
import os
from pathlib import Path
import subprocess
import tempfile
from host_dependencies import sdk, libraries
ROOT=Path(__file__).resolve().parents[1]
IDF=sdk()
with tempfile.TemporaryDirectory(prefix='keyvalet-m6-channels-') as tmp:
    for name,sources in [
        ('settings',['tests/m6_channels_settings_test.c','main/settings_format.c','main/settings_schema.c','main/replay_record.c','main/replay_window.c']),
        ('journal',['tests/m6_channels_journal_test.c','main/journal_ring.c','main/journal_history.c','main/journal_format.c','main/journal_sync.c','main/journal_sync_contract.c','main/admin_contract.c','main/settings_format.c','main/protocol_json.c','main/replay_record.c','main/replay_window.c']),
        ('admin',['tests/m6_channels_admin_test.c','main/admin_contract.c','main/protocol_json.c','main/settings_format.c','main/replay_record.c','main/replay_window.c']),
        ('inputs',['tests/m6_channels_inputs_test.c','main/sensor_debounce.c']),
        ('controller',['tests/m6_channels_controller_test.c','main/led_feedback.c','main/alarm_ack.c','main/lock_arbiter.c','main/control_logic.c','main/unlock_contract.c','main/admin_contract.c','main/protocol_json.c','main/settings_format.c','main/replay_record.c','main/replay_window.c']),
    ]:
        binary=Path(tmp)/name
        command=['cc','-std=c11','-D_GNU_SOURCE','-DCONFIG_KEYVALET_FOUNDATION=1',
            '-Wall','-Wextra','-Werror','-Wno-sign-compare','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
            '-I'+str(ROOT/'tests/host_stubs'),'-I'+str(ROOT/'main'),
            '-I'+str(IDF/'components/json/cJSON'),'-I'+str(IDF/'components/mbedtls/mbedtls/include'),
            *[str(ROOT/s) for s in sources],str(ROOT/'tests/event_log_stub.c'),str(IDF/'components/json/cJSON/cJSON.c'),
            *libraries('mbedcrypto'),'-lpthread','-o',str(binary)]
        if name=='controller':
            # Controller policy must be exercised past its global test stub;
            # real normal/recovery structural inhibits are separate fixtures.
            output=Path(tmp)/'policy-hardware.o'
            subprocess.run(command[:command.index(str(ROOT/sources[0]))]+['-UCONFIG_KEYVALET_FOUNDATION','-c',str(ROOT/'main/hardware_io.c'),'-o',str(output)],check=True)
            command.insert(-2,str(output))
        subprocess.run(command,check=True);subprocess.run([str(binary)],check=True)
    subprocess.run([os.sys.executable,str(ROOT/'tests/m6_journal_wire_test.py')],check=True)

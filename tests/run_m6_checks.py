#!/usr/bin/env python3
"""Offline firmware regressions; test signer keys live only in a temporary directory."""
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from host_dependencies import sdk, libraries
ROOT=Path(__file__).resolve().parents[1]
IDF=sdk()
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
pure={'led_feedback':['led_feedback','connectivity_state'],'config_contract':['config_contract'],'control_logic':['control_logic'],
      'clock_event':[],
      'event_queue':['journal_ring','journal_history','journal_format','journal_sync','journal_sync_contract','admin_contract','settings_format','protocol_json','replay_record','replay_window'],
      'journal_format':['journal_format'],'journal_ring':['journal_ring','journal_format','journal_sync_contract'],
      'journal_sync_contract':['journal_sync_contract'],'lock_arbiter':['lock_arbiter'],
      'replay_record':['replay_record','replay_window'],'replay_window':['replay_window'],
      'sensor_debounce':['sensor_debounce'],'settings_schema':['settings_schema'],'unlock_contract':['unlock_contract'],
      'storage_integration':['settings','settings_schema','replay_store','replay_record','replay_window'],
      'controller_configuration':['hardware_io','led_feedback','alarm_ack','lock_arbiter','control_logic','unlock_contract'],
      'feedback_controller':['hardware_io','led_feedback','alarm_ack','lock_arbiter','control_logic','unlock_contract'],
      'release_feedback':['hardware_io','led_feedback','alarm_ack','lock_arbiter','control_logic','unlock_contract'],
      'physical_feedback':['admin_usb','led_feedback'],
      'piezo_feedback':['piezo','hardware_io','led_feedback','lock_arbiter'],
      'alarm_ack_store':['alarm_ack'],
      'journal_integration':['journal','journal_ring','journal_format','journal_sync_contract','hardware_io','led_feedback','lock_arbiter'],
      'wifi_flash_gate':['hardware_io','led_feedback','lock_arbiter','wifi_store'],
      'wifi_provision':['wifi_store','improv_serial'], 'usb_provision':['improv_serial','wifi_store'],
      'enrollment':['replay_window','config_contract','unlock_contract','journal_sync_contract']}
results=[]
with tempfile.TemporaryDirectory(prefix='keyvalet-m6-regressions-') as directory:
    tmp=Path(directory)
    for name,sources in pure.items():
        args=['cc','-D_GNU_SOURCE','-DMBEDTLS_ALLOW_PRIVATE_ACCESS','-std=c11','-Wall','-Wextra','-Werror','-Wno-sign-compare',
              '-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
              '-I'+str(ROOT/'tests/host_stubs'),'-I'+str(ROOT/'main'),
              '-I'+str(IDF/'components/json/cJSON'),
              '-I'+str(IDF/'components/mbedtls/mbedtls/include'),str(ROOT/f'tests/{name}_test.c'),
              *[str(ROOT/f'main/{s}.c') for s in sources],str(ROOT/'tests/event_log_stub.c'),*libraries('mbedcrypto'),'-lpthread','-o',str(tmp/name)]
        if name=='piezo_feedback':args.insert(1,'-DKEYVALET_TEST_LEDC_EXTERN=1')
        if name=='event_queue':args.insert(1,'-DCONFIG_KEYVALET_FOUNDATION=1');args.insert(-4,str(IDF/'components/json/cJSON/cJSON.c'))
        c=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        if c.returncode==0:c=subprocess.run([str(tmp/name)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        results.append({'name':name,'passed':c.returncode==0});print(name,c.stdout,flush=True)
    helper=importlib.import_module('m5_signing_helper')
    helper.SECRETS=tmp/'signer';helper.OPERATIONAL_KEY=helper.SECRETS/'operational-key.pem'
    for name in ['m5_security_test','m7_targeted_unlock_test']:
        try: importlib.import_module(name).main();results.append({'name':name,'passed':True})
        except Exception as e: print(name,repr(e));results.append({'name':name,'passed':False})
    scripts=['config_http_test','hardware_profile_test','journal_json_test','m5_acceptance_contract_test',
        'm7_purpose_neutral_test','m7_journal_sync_test','stack_allocation_contract_test','tls_transport_test',
        'usb_wifi_tool_test','ws_client_test','ws_receive_test','tls_identity_test','m6_foundation_test','readiness_test','m6_channels_test','m6_admin_test',
        'm6_bootstrap_installer_test','m6_bootstrap_transport_test','m6_bootstrap_usb_test','m6_ota_qualification_test',
        'm6_factory_usb_test','m6_factory_package_test','maintenance_pair_test','release_device_test']
    for name in scripts:
        c=subprocess.run([sys.executable,str(ROOT/f'tests/{name}.py')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        results.append({'name':name,'passed':c.returncode==0});print(name,c.stdout,flush=True)
    c=subprocess.run(['node',str(ROOT/'tests/journal_console_test.js')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    results.append({'name':'journal_console','passed':c.returncode==0});print(c.stdout)
print(json.dumps(results,indent=2));print('RESULT',sum(r['passed'] for r in results),'/',len(results))
sys.exit(any(not r['passed'] for r in results))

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
    'journal_format','journal_sync','journal_sync_contract','control_logic',
    'hardware_io','led_feedback','alarm_ack','lock_arbiter','unlock_contract','readiness_service','readiness',
    'diagnostic_snapshot','device_diagnostics','protocol_json','tls_material']
with tempfile.TemporaryDirectory(prefix='keyvalet-m6-admin-') as directory:
    # Compile the actual operational WSS parser/handler with the existing
    # transport boundary stub, not a second implementation of UNLOCK-V4.
    web=(ROOT/'main/web_server.c').read_text()
    def section(start,end):
        at=web.index(start);return web[at:web.index(end,at)]
    wire='''#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
typedef struct {int fd;bool accepted;char code[64];uint32_t reference;} httpd_req_t;
static int httpd_req_to_sockfd(httpd_req_t *r){return r->fd;}
static esp_err_t ws_send_json(httpd_req_t *r,cJSON *root){
    r->accepted=cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root,"accepted"));
    cJSON *ref=cJSON_GetObjectItemCaseSensitive(root,"operation_ref");
    if(r->accepted!=cJSON_IsNumber(ref))return ESP_FAIL;
    r->reference=ref?(uint32_t)ref->valuedouble:0;
    snprintf(r->code,sizeof(r->code),"%s",cJSON_GetObjectItemCaseSensitive(root,"code")->valuestring);
    return ESP_OK;}
'''
    wire+=section('static esp_err_t ws_unlock_result(', '\n#endif')
    wire+=section('static const char *json_string(', 'static bool json_u64(')
    wire+=section('static bool parse_authorization(', 'static esp_err_t handle_enroll_begin(')
    wire+=section('static esp_err_t handle_targeted_unlock(', '\n#endif\nstatic bool add_journal_record_json(')
    (Path(directory)/'operational_ws_handler.h').write_text(wire+'\n#endif\n')
    binaries = {}
    for recovery in (False,True):
        binary=Path(directory)/('recovery' if recovery else 'normal')
        binaries[recovery] = binary
        cmd=['cc','-std=c11','-D_GNU_SOURCE','-DMBEDTLS_ALLOW_PRIVATE_ACCESS','-DCONFIG_KEYVALET_FOUNDATION=1','-DCONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=1',
             *(['-DCONFIG_KEYVALET_RECOVERY_ONLY=1'] if recovery else []),
             *(['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if os.environ.get('KEYVALET_ADMIN_SANITIZE') else []),
             '-Wall','-Wextra','-Werror','-Wno-sign-compare','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
             '-I'+str(ROOT/'tests/maintenance_stubs'),'-I'+str(ROOT/'tests/readiness_stubs'),'-I'+str(ROOT/'tests/host_stubs'),'-I'+str(ROOT/'main'),
             '-I'+directory,
             '-I'+str(IDF/'components/mbedtls/mbedtls/include'),'-I'+str(IDF/'components/json/cJSON'),
             str(ROOT/'tests/m6_admin_integration_test.c'),str(ROOT/'tests/event_log_stub.c'),*[str(ROOT/f'main/{name}.c') for name in SOURCES],
             str(IDF/'components/json/cJSON/cJSON.c'),*libraries('mbedx509','mbedcrypto'),'-lpthread','-o',str(binary)]
        subprocess.run(cmd,check=True);subprocess.run([str(binary)],check=True)
    from m6_dual_test import run
    run(binaries, Path(directory))

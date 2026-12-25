#!/usr/bin/env python3
"""Compile actual M6 wire serializers; assert epoch and lossless u64 encoding."""
import os
from pathlib import Path
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]
IDF=Path(os.environ['IDF_PATH'])
source=(ROOT/'main/web_server.c').read_text()
event=source[source.index('static int build_event_json'):source.index('static esp_err_t status_handler')]
records=source[source.index('static bool add_journal_record_json'):source.index('static esp_err_t handle_journal_get')]
program=r'''
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "journal.h"
#include "cJSON.h"
static bool healthy=true,bound=true;
const char *keyvalet_network_device_id(void){return "keyvalet-test";}
const char *keyvalet_tls_device_uid(void){return "keyvalet-001122abcdef";}
esp_err_t keyvalet_journal_get_stats(keyvalet_journal_stats_t *s){memset(s,0,sizeof(*s));s->history_healthy=healthy;s->history.epoch[0]=bound?1:0;return ESP_OK;}
''' + event + records + r'''
int main(void){
    char text[2048];keyvalet_journal_record_t r={.sequence=UINT64_MAX,.uptime_ms=UINT64_MAX,.type=KEYVALET_EVENT_SENSOR_OPEN,.flags=KEYVALET_EVENT_FLAG_DELAYED_CONFIG_BOUNDARY,.detail=1,.metadata={12}};
    int n=build_event_json(text,sizeof(text),&r);assert(n>0&&(size_t)n<sizeof(text));cJSON *wire=cJSON_Parse(text);assert(wire);
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(wire,"sequence")->valuestring,"18446744073709551615"));
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(wire,"journal_epoch")->valuestring,"01000000000000000000000000000000"));
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(wire,"device_uid")->valuestring,"keyvalet-001122abcdef"));cJSON_Delete(wire);
    r.flags=KEYVALET_EVENT_FLAG_OPEN_EXPECTED;
    r.metadata[8]=0x78;r.metadata[9]=0x56;r.metadata[10]=0x34;r.metadata[11]=0x12;
    assert(build_event_json(text,sizeof(text),&r)>0);wire=cJSON_Parse(text);
    assert(cJSON_GetObjectItemCaseSensitive(wire,"flags")->valueint==8);
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(wire,"metadata_hex")->valuestring,"0c0000000000000078563412"));
    cJSON_Delete(wire);
    r.type=KEYVALET_EVENT_UNLOCK_NO_OPEN;r.flags=0;
    assert(build_event_json(text,sizeof(text),&r)>0);wire=cJSON_Parse(text);
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(wire,"event")->valuestring,"UNLOCK_NO_OPEN"));
    cJSON_Delete(wire);
    healthy=false;assert(build_event_json(text,sizeof(text),&r)<0);healthy=true;bound=false;assert(build_event_json(text,sizeof(text),&r)<0);bound=true;
    cJSON *array=cJSON_CreateArray();assert(add_journal_record_json(array,&r));wire=cJSON_GetArrayItem(array,0);
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(wire,"sequence")->valuestring,"18446744073709551615"));
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(wire,"uptime_ms")->valuestring,"18446744073709551615"));
    cJSON *cursor=journal_u64(wire,"cursor",UINT64_MAX);assert(cursor&&!strcmp(cursor->valuestring,"18446744073709551615"));cJSON_Delete(array);
    puts("M6 actual journal wire: full UID/epoch, unbound/corrupt guards and exact UINT64_MAX strings passed");return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='keyvalet-m6-journal-wire-') as tmp:
    binary=str(Path(tmp)/'test')
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-DCONFIG_KEYVALET_FOUNDATION=1',
        '-I'+str(ROOT/'tests/host_stubs'),'-I'+str(ROOT/'main'),'-I'+str(IDF/'components/json/cJSON'),
        '-x','c','-',str(IDF/'components/json/cJSON/cJSON.c'),str(ROOT/'main/journal_format.c'),
        str(ROOT/'main/journal_history.c'),str(ROOT/'main/replay_record.c'),str(ROOT/'main/replay_window.c'),'-o',binary],input=program,text=True,check=True)
    subprocess.run([binary],check=True)

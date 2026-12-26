#include "admin_store.h"
#include "replay_record.h"
#include "replay_store.h"
#include "hardware_io.h"
#include "mbedtls/sha256.h"
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
static nvs_handle_t s_nvs;
static atomic_bool s_healthy;
static bool s_initialized;
static keyvalet_admin_log_t s_latest;
static uint8_t s_ids[KEYVALET_ADMIN_LOG_SLOTS][16];
static bool any(const uint8_t *p,size_t n){while(n--)if(*p++)return true;return false;}
bool keyvalet_admin_log_encode(const keyvalet_admin_log_t *r,uint8_t raw[2048]){
    if(!r||!raw||!r->sequence||r->outcome<1||r->outcome>6||!keyvalet_admin_payload_valid(r->action,r->payload,r->payload_length)||!any(r->operation_id,16)||r->snapshot_length>KEYVALET_ADMIN_STATE_MAX||strnlen(r->snapshot,KEYVALET_ADMIN_STATE_MAX+1)!=r->snapshot_length)return false;
    if(r->outcome==KV_ADMIN_PENDING&&(r->snapshot_length||any(r->signature,64)))return false;
    if(r->outcome!=KV_ADMIN_PENDING){uint8_t hash[32];if(!r->snapshot_length||!any(r->signature,64)||mbedtls_sha256((const uint8_t*)r->snapshot,r->snapshot_length,hash,0)||memcmp(hash,r->snapshot_hash,32))return false;}
    memset(raw,0,2048);memcpy(raw,"KVA1",4);keyvalet_admin_put(raw+4,1,2);keyvalet_admin_put(raw+6,2048,2);keyvalet_admin_put(raw+8,r->sequence,8);raw[16]=r->outcome;raw[17]=r->action;keyvalet_admin_put(raw+18,r->payload_length,2);memcpy(raw+20,r->payload,r->payload_length);
    memcpy(raw+276,r->operation_id,16);memcpy(raw+292,r->request_id,16);memcpy(raw+308,r->before,32);memcpy(raw+340,r->target,32);keyvalet_admin_put(raw+372,r->snapshot_length,2);memcpy(raw+374,r->snapshot,r->snapshot_length);memcpy(raw+1910,r->signature,64);memcpy(raw+1974,r->snapshot_hash,32);keyvalet_admin_put(raw+2044,keyvalet_replay_crc32(raw,2044),4);return true;
}
bool keyvalet_admin_log_decode(const uint8_t *raw,size_t n,keyvalet_admin_log_t *r){
    if(!raw||!r||n!=2048||memcmp(raw,"KVA1",4)||keyvalet_admin_le(raw+4,2)!=1||keyvalet_admin_le(raw+6,2)!=2048||keyvalet_admin_le(raw+2044,4)!=keyvalet_replay_crc32(raw,2044))return false;
    size_t payload=keyvalet_admin_le(raw+18,2),snapshot=keyvalet_admin_le(raw+372,2);if(payload>256||snapshot>KEYVALET_ADMIN_STATE_MAX)return false;
    memset(r,0,sizeof(*r));r->sequence=keyvalet_admin_le(raw+8,8);r->outcome=raw[16];r->action=raw[17];r->payload_length=payload;r->snapshot_length=snapshot;
    memcpy(r->payload,raw+20,payload);memcpy(r->operation_id,raw+276,16);memcpy(r->request_id,raw+292,16);memcpy(r->before,raw+308,32);memcpy(r->target,raw+340,32);memcpy(r->snapshot,raw+374,snapshot);memcpy(r->signature,raw+1910,64);memcpy(r->snapshot_hash,raw+1974,32);
    uint8_t check[2048];return keyvalet_admin_log_encode(r,check)&&!memcmp(raw,check,2048);
}
esp_err_t keyvalet_admin_store_init(void){
    if(s_initialized)return ESP_ERR_INVALID_STATE;
    s_initialized=true;
    esp_err_t e=nvs_open_from_partition(KEYVALET_REPLAY_PARTITION,"admin_v1",NVS_READWRITE,&s_nvs);if(e!=ESP_OK)return e;
    /* Heap, not the web/boot task stack: decoder has one bounded scratch record. */
    uint8_t *raw=malloc(2048);keyvalet_admin_log_t *record=malloc(sizeof(*record));if(!raw||!record){free(raw);free(record);return ESP_ERR_NO_MEM;}
    uint64_t sequences[KEYVALET_ADMIN_LOG_SLOTS]={0};
    for(unsigned i=0;i<KEYVALET_ADMIN_LOG_SLOTS;i++){
        char key[8];snprintf(key,sizeof(key),"a%u",i);size_t n=2048;e=nvs_get_blob(s_nvs,key,raw,&n);
        if(e==ESP_ERR_NVS_NOT_FOUND)continue;
        if(e!=ESP_OK||!keyvalet_admin_log_decode(raw,n,record)||record->sequence%KEYVALET_ADMIN_LOG_SLOTS!=i){e=ESP_ERR_INVALID_CRC;goto done;}
        sequences[i]=record->sequence;memcpy(s_ids[i],record->operation_id,16);if(record->sequence>s_latest.sequence)s_latest=*record;
    }
    if(s_latest.sequence){uint64_t first=s_latest.sequence>=KEYVALET_ADMIN_LOG_SLOTS?s_latest.sequence-KEYVALET_ADMIN_LOG_SLOTS+1:1;
        for(uint64_t sequence=first;;sequence++){if(sequences[sequence%KEYVALET_ADMIN_LOG_SLOTS]!=sequence){e=ESP_ERR_INVALID_CRC;goto done;}if(sequence==s_latest.sequence)break;}
    }
    e=ESP_OK;s_healthy=true;
done:free(raw);free(record);return e;
}
bool keyvalet_admin_store_healthy(void){return s_healthy;}
const keyvalet_admin_log_t *keyvalet_admin_store_latest(void){return &s_latest;}
bool keyvalet_admin_store_seen(const uint8_t id[16]){for(unsigned i=0;i<KEYVALET_ADMIN_LOG_SLOTS;i++)if(!memcmp(id,s_ids[i],16))return true;return false;}
esp_err_t keyvalet_admin_store_save(keyvalet_admin_log_t *record,bool fresh){
    if(!s_healthy||!record||s_latest.sequence==UINT64_MAX||(!fresh&&record->sequence!=s_latest.sequence))return ESP_ERR_INVALID_STATE;
    if(fresh){if(keyvalet_admin_store_seen(record->operation_id))return ESP_ERR_NOT_ALLOWED;record->sequence=s_latest.sequence+1;}
    uint8_t *raw=malloc(2048),*check=malloc(2048);if(!raw||!check){free(raw);free(check);return ESP_ERR_NO_MEM;}
    esp_err_t e=ESP_ERR_INVALID_ARG;if(!keyvalet_admin_log_encode(record,raw))goto saved;
    char key[8];unsigned slot=record->sequence%KEYVALET_ADMIN_LOG_SLOTS;snprintf(key,sizeof(key),"a%u",slot);e=keyvalet_lock_flash_begin();
    if(e==ESP_OK){e=nvs_set_blob(s_nvs,key,raw,2048);if(e==ESP_OK)e=nvs_commit(s_nvs);size_t n=2048;if(e==ESP_OK)e=nvs_get_blob(s_nvs,key,check,&n);if(e==ESP_OK&&(n!=2048||memcmp(check,raw,2048)))e=ESP_FAIL;keyvalet_lock_flash_end();if(e!=ESP_OK)s_healthy=false;}
    if(e==ESP_OK){s_latest=*record;memcpy(s_ids[slot],record->operation_id,16);}
saved:free(raw);free(check);return e;
}

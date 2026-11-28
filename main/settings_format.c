#include "settings.h"
#include "replay_record.h"
#include <string.h>
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[i]=(uint8_t)(n>>(8*i));}
static uint64_t get(const uint8_t *p,unsigned size){uint64_t n=0;for(unsigned i=0;i<size;i++)n|=(uint64_t)p[i]<<(8*i);return n;}
bool keyvalet_settings_v5_encode(const keyvalet_settings_t *s,uint8_t raw[48]){
    if(!s||!raw||s->schema_version!=5||!s->revision||s->default_door_open_timeout_s<5||s->default_door_open_timeout_s>3600)return false;
    memset(raw,0,48);memcpy(raw,"KVS5",4);put(raw+4,5,2);put(raw+6,48,2);put(raw+8,s->revision,8);put(raw+16,s->default_door_open_timeout_s,4);
    raw[24]=s->channels_approved;
    for(unsigned i=0;i<2;i++){
        if(s->lock_enabled[i]&&(!s->channels_approved||(s->lock_sensor_required[i]&&!s->sensor_enabled[i])))return false;
        raw[20]|=(uint8_t)s->lock_enabled[i]<<i;raw[21]|=(uint8_t)s->lock_sensor_required[i]<<i;
    }
    for(unsigned i=0;i<4;i++){
        if((s->sensor_enabled[i]&&!s->channels_approved)||(s->sensor_monitoring_enabled[i]&&!s->sensor_enabled[i]))return false;
        raw[22]|=(uint8_t)s->sensor_enabled[i]<<i;raw[23]|=(uint8_t)s->sensor_monitoring_enabled[i]<<i;
    }
    put(raw+44,keyvalet_replay_crc32(raw,44),4);return true;
}
bool keyvalet_settings_v5_decode(const uint8_t *r,size_t n,keyvalet_settings_t *s){
    if(!r||!s||n!=48||memcmp(r,"KVS5",4)||get(r+4,2)!=5||get(r+6,2)!=48||r[20]>3||r[21]>3||r[22]>15||r[23]>15||r[24]>1||get(r+44,4)!=keyvalet_replay_crc32(r,44))return false;
    for(unsigned i=25;i<44;i++)if(r[i])return false;
    keyvalet_settings_t v={.schema_version=5,.revision=(keyvalet_settings_revision_t)get(r+8,8),.default_door_open_timeout_s=(uint32_t)get(r+16,4),.channels_approved=r[24]};
    for(unsigned i=0;i<2;i++){v.lock_enabled[i]=(r[20]>>i)&1;v.lock_sensor_required[i]=(r[21]>>i)&1;}
    for(unsigned i=0;i<4;i++){v.sensor_enabled[i]=(r[22]>>i)&1;v.sensor_monitoring_enabled[i]=(r[23]>>i)&1;}
    uint8_t verify[48];if(!keyvalet_settings_v5_encode(&v,verify)||memcmp(r,verify,48))return false;
    *s=v;return true;
}

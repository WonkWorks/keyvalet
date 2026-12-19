/* Real settings adapter, explicit persistence faults, no target device. */
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../main/settings.c"
#include "replay_record.h"
static uint8_t disk[128],pending[128];static size_t disk_n,pending_n;
static unsigned fault,writes,checks;
bool keyvalet_security_lifecycle_get(keyvalet_lifecycle_t *lc){(void)lc;return false;}
#define CHECK(x) do{assert(x);checks++;}while(0)
SemaphoreHandle_t xSemaphoreCreateMutex(void){SemaphoreHandle_t m=malloc(sizeof(*m));assert(!pthread_mutex_init(m,NULL));return m;}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned timeout){(void)timeout;return pthread_mutex_lock(m)==0;}
int xSemaphoreGive(SemaphoreHandle_t m){return pthread_mutex_unlock(m)==0;}
uint32_t esp_crc32_le(uint32_t initial,const uint8_t *p,uint32_t n){assert(!initial);return keyvalet_replay_crc32(p,n);}
esp_err_t nvs_open(const char *name,int mode,nvs_handle_t *h){assert(!strcmp(name,"keyvalet")&&mode==NVS_READWRITE);*h=1;return ESP_OK;}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *key,void *p,size_t *n){(void)h;assert(!strcmp(key,"settings"));if(!disk_n)return ESP_ERR_NVS_NOT_FOUND;size_t cap=*n;*n=disk_n;if(!p)return ESP_OK;if(cap<disk_n)return ESP_ERR_NVS_INVALID_LENGTH;memcpy(p,disk,disk_n);if(fault==3)((uint8_t*)p)[0]^=1;return ESP_OK;}
esp_err_t nvs_set_blob(nvs_handle_t h,const char *key,const void *p,size_t n){(void)h;(void)key;assert(n<=sizeof(pending));memcpy(pending,p,n);pending_n=n;writes++;return fault==4?ESP_FAIL:ESP_OK;}
esp_err_t nvs_commit(nvs_handle_t h){(void)h;if(fault==1)return ESP_FAIL;memcpy(disk,pending,pending_n);disk_n=pending_n;return fault==2?ESP_FAIL:ESP_OK;}
static bool approve(const keyvalet_settings_t *s,keyvalet_settings_revision_t rev,void *p){return p&&s->channels_approved&&rev==s->revision;}
static void reboot(void){s_lock=NULL;s_storage_valid=false;fault=0;}
int main(void){
    CHECK(keyvalet_settings_init()==ESP_OK);CHECK(disk_n==48);CHECK(keyvalet_settings_healthy());CHECK(!keyvalet_settings_operational_allowed());
    keyvalet_settings_t s;CHECK(keyvalet_settings_get(&s)==ESP_OK);CHECK(s.schema_version==5&&s.revision==1&&!s.channels_approved);
    for(unsigned i=0;i<2;i++)CHECK(!s.lock_enabled[i]);
    for(unsigned i=0;i<4;i++)CHECK(!s.sensor_enabled[i]&&!s.sensor_monitoring_enabled[i]);
    s.channels_approved=true;
    for(unsigned timeout=0;timeout<=3601;timeout++){
        keyvalet_settings_t v=s;v.default_door_open_timeout_s=timeout;uint8_t raw[48];
        CHECK(keyvalet_settings_v5_encode(&v,raw)==(timeout>=5&&timeout<=3600));
    }
    {uint8_t raw[48];keyvalet_settings_t decoded;CHECK(keyvalet_settings_v5_encode(&s,raw));raw[20]=4;
        uint32_t crc=keyvalet_replay_crc32(raw,44);for(unsigned i=0;i<4;i++)raw[44+i]=(uint8_t)(crc>>(8*i));
        CHECK(!keyvalet_settings_v5_decode(raw,48,&decoded));
        CHECK(keyvalet_settings_v5_encode(&s,raw));raw[25]=1;crc=keyvalet_replay_crc32(raw,44);for(unsigned i=0;i<4;i++)raw[44+i]=(uint8_t)(crc>>(8*i));
        CHECK(!keyvalet_settings_v5_decode(raw,48,&decoded));
        keyvalet_settings_t large=s;large.revision=UINT64_MAX-1;CHECK(keyvalet_settings_v5_encode(&large,raw)&&keyvalet_settings_v5_decode(raw,48,&decoded)&&decoded.revision==large.revision);}
    /* Exhaust every combination of enable/dependency/monitoring bits. */
    for(unsigned locks=0;locks<4;locks++)for(unsigned dep=0;dep<4;dep++)for(unsigned reeds=0;reeds<16;reeds++)for(unsigned monitoring=0;monitoring<16;monitoring++){
        for(unsigned i=0;i<2;i++){s.lock_enabled[i]=(locks>>i)&1;s.lock_sensor_required[i]=(dep>>i)&1;}
        for(unsigned i=0;i<4;i++){s.sensor_enabled[i]=(reeds>>i)&1;s.sensor_monitoring_enabled[i]=(monitoring>>i)&1;}
        bool valid=!(monitoring&~reeds)&&!(locks&dep&~reeds);uint8_t raw[48];CHECK(keyvalet_settings_v5_encode(&s,raw)==valid);
        if(valid){keyvalet_settings_t decoded;CHECK(keyvalet_settings_v5_decode(raw,48,&decoded));for(unsigned j=0;j<48;j++){raw[j]^=0x80;CHECK(!keyvalet_settings_v5_decode(raw,48,&decoded));raw[j]^=0x80;}}
    }
    s=(keyvalet_settings_t){.schema_version=5,.revision=1,.default_door_open_timeout_s=90,.channels_approved=true,.lock_enabled={true,false},.lock_sensor_required={true,true},.sensor_enabled={true,false,false,true}};
    CHECK(keyvalet_settings_commit_channels(&s,1,NULL,NULL)!=ESP_OK);CHECK(keyvalet_settings_commit_channels(&s,1,approve,NULL)!=ESP_OK);
    CHECK(keyvalet_settings_commit_channels(&s,1,approve,&s)==ESP_OK);CHECK(keyvalet_settings_channels_approved());unsigned before=writes;
    CHECK(keyvalet_settings_commit_channels(&s,1,approve,&s)!=ESP_OK&&writes==before);
    reboot();CHECK(keyvalet_settings_init()==ESP_OK);CHECK(keyvalet_settings_get(&s)==ESP_OK&&s.revision==2&&s.lock_enabled[0]&&s.sensor_enabled[3]);
    for(unsigned f=1;f<=4;f++){
        fault=f;CHECK(keyvalet_settings_commit_channels(&s,s.revision,approve,&s)!=ESP_OK);CHECK(!keyvalet_settings_healthy());before=writes;fault=0;
        CHECK(keyvalet_settings_commit_channels(&s,s.revision,approve,&s)!=ESP_OK&&writes==before);
        reboot();CHECK(keyvalet_settings_init()==ESP_OK);CHECK(keyvalet_settings_get(&s)==ESP_OK);
    }
    /* Valid schema 4 retains timeout+revision, never infers wiring; no write. */
    settings_blob_t old={.magic=SETTINGS_MAGIC,.schema_version=4,.revision=12,.default_door_open_timeout_s=123,.lock_sensor_required_bits=3,.sensor_monitoring_enabled={1,1,1,1}};old.crc32=blob_crc(&old);memcpy(disk,&old,sizeof(old));disk_n=sizeof(old);before=writes;reboot();
    CHECK(keyvalet_settings_init()==ESP_OK&&writes==before);CHECK(keyvalet_settings_get(&s)==ESP_OK&&s.revision==12&&s.default_door_open_timeout_s==123&&!s.channels_approved);
    for(unsigned i=0;i<4;i++)CHECK(!s.sensor_enabled[i]&&!s.sensor_monitoring_enabled[i]);
    disk[0]^=1;reboot();CHECK(keyvalet_settings_init()!=ESP_OK&&!keyvalet_settings_healthy()&&writes==before);
    printf("M6 settings: %u assertions passed\n",checks);return 0;
}

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "alarm_ack.h"
#include "nvs.h"
static uint8_t durable[12],pending[12];
static size_t stored;
static unsigned commits,mode;
static bool gated;
esp_err_t keyvalet_lock_flash_begin(void){assert(!gated);gated=true;return ESP_OK;}
void keyvalet_lock_flash_end(void){assert(gated);gated=false;}
esp_err_t nvs_open(const char *s,int m,nvs_handle_t *h){assert(!strcmp(s,"keyvalet")&&m==NVS_READWRITE);*h=1;return mode==4?ESP_FAIL:ESP_OK;}
void nvs_close(nvs_handle_t h){assert(h==1);}
esp_err_t nvs_set_blob(nvs_handle_t h,const char *k,const void *b,size_t n){
    assert(gated&&h==1&&!strcmp(k,"alarm_ack_v1")&&n==12);memcpy(pending,b,n);return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h){
    assert(gated&&h==1);commits++;
    if(mode==1)return ESP_FAIL; /* cut before durable commit */
    memcpy(durable,pending,12);stored=12;
    return mode==2?ESP_FAIL:ESP_OK; /* uncertain outcome after commit */
}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *k,void *b,size_t *n){
    assert(h==1&&!strcmp(k,"alarm_ack_v1"));if(!stored)return ESP_ERR_NVS_NOT_FOUND;
    assert(*n>=stored);memcpy(b,durable,stored);*n=stored;
    if(mode==3)((uint8_t*)b)[0]^=1;
    return ESP_OK;
}
uint32_t esp_crc32_le(uint32_t crc,const uint8_t *p,uint32_t n){
    while(n--){crc^=*p++;for(unsigned i=0;i<8;i++)crc=(crc>>1)^((crc&1)?0xedb88320U:0);}return crc;
}
int main(void){
    keyvalet_alarm_ack_t s,reboot;
    assert(keyvalet_alarm_ack_init(&s)==ESP_OK&&!commits);
    for(unsigned i=0;i<10000;i++)keyvalet_alarm_ack_observe(&s,0,true,1+i);
    assert(!commits); /* No periodic writes. */
    for(unsigned sensor=0;sensor<4;sensor++) {
        assert(keyvalet_alarm_ack_take(&s,sensor)==45000);
        assert(keyvalet_alarm_ack_init(&reboot)==ESP_OK&&reboot.used[sensor]==1);
        assert(keyvalet_alarm_ack_take(&s,sensor)==30000);
        assert(keyvalet_alarm_ack_take(&s,sensor)==15000);
        unsigned before=commits;assert(!keyvalet_alarm_ack_take(&s,sensor));assert(before==commits);
    }
    assert(commits==12);
    keyvalet_alarm_ack_observe(&s,1,false,20000);
    keyvalet_alarm_ack_observe(&s,1,true,21000);
    keyvalet_alarm_ack_observe(&s,1,true,25999);assert(s.used[1]==3);
    keyvalet_alarm_ack_observe(&s,1,false,25999);
    keyvalet_alarm_ack_observe(&s,1,true,26000);
    keyvalet_alarm_ack_observe(&s,1,true,31000);assert(!s.used[1]&&commits==13);
    assert(s.used[0]==3&&s.used[2]==3&&s.used[3]==3);
    for(unsigned fault=1;fault<=4;fault++) {
        stored=0;mode=0;assert(keyvalet_alarm_ack_init(&s)==ESP_OK);
        mode=fault;assert(!keyvalet_alarm_ack_take(&s,0));assert(!s.healthy&&s.used[0]==3&&!gated);
        mode=0;assert(keyvalet_alarm_ack_init(&reboot)==ESP_OK);
        assert(reboot.used[0]==(fault==2||fault==3?1:0));
    }
    mode=0;stored=0;assert(keyvalet_alarm_ack_init(&s)==ESP_OK);
    assert(keyvalet_alarm_ack_take(&s,0)==45000);
    stored=11;assert(keyvalet_alarm_ack_init(&reboot)!=ESP_OK&&reboot.used[0]==3);
    stored=12;durable[4]=255;assert(keyvalet_alarm_ack_init(&reboot)!=ESP_OK&&reboot.used[0]==3);
    puts("alarm NVS: all sensors, bounded writes, before/after-commit cuts, readback/open failure and malformed records passed");
}

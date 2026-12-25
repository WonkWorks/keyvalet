#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../main/journal.c"
#include "journal_sync.h"
static uint8_t flash[8192];static const esp_partition_t partition={sizeof(flash)};
static struct {uint8_t disk[96],pending[96];size_t n,pn;} slots[3];
static unsigned fault,write_failure,checks;static int64_t clock_us=1000000;
static keyvalet_lifecycle_t identity;
#define CHECK(x) do{assert(x);checks++;}while(0)
SemaphoreHandle_t xSemaphoreCreateMutex(void){SemaphoreHandle_t m=malloc(sizeof(*m));assert(!pthread_mutex_init(m,NULL));return m;}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned t){(void)t;return pthread_mutex_lock(m)==0;}
int xSemaphoreGive(SemaphoreHandle_t m){return pthread_mutex_unlock(m)==0;}
int64_t esp_timer_get_time(void){return clock_us;}
void vTaskDelay(unsigned t){clock_us+=1000*t;}
int xTaskCreate(void (*task)(void*),const char *n,unsigned st,void *arg,unsigned pr,void *h){(void)task;(void)n;(void)st;(void)arg;(void)pr;(void)h;return 1;}
esp_err_t keyvalet_lock_flash_begin(void){return ESP_OK;}void keyvalet_lock_flash_end(void){}
static bool valid_clock=true;
bool keyvalet_time_get_utc(int64_t *utc){*utc=1800000000;return valid_clock;}
bool keyvalet_security_lifecycle_get(keyvalet_lifecycle_t *lc){*lc=identity;return true;}
const esp_partition_t *esp_partition_find_first(int type,esp_partition_subtype_t sub,const char *label){(void)type;(void)sub;assert(!strcmp(label,"journal"));return &partition;}
esp_err_t esp_partition_read(const esp_partition_t *p,size_t off,void *out,size_t n){assert(p==&partition&&off+n<=sizeof(flash));memcpy(out,flash+off,n);return ESP_OK;}
esp_err_t esp_partition_write(const esp_partition_t *p,size_t off,const void *in,size_t n){assert(p==&partition&&off+n<=sizeof(flash));if(write_failure)return ESP_FAIL;for(size_t i=0;i<n;i++){assert((flash[off+i]&((uint8_t*)in)[i])==((uint8_t*)in)[i]);flash[off+i]&=((uint8_t*)in)[i];}return ESP_OK;}
esp_err_t esp_partition_erase_range(const esp_partition_t *p,size_t off,size_t n){assert(p==&partition&&n==4096&&off+n<=sizeof(flash));memset(flash+off,255,n);return ESP_OK;}
static unsigned slot(const char *key){if(!strcmp(key,"ring_v1"))return 0;if(!strcmp(key,"history_v2"))return 1;assert(!strcmp(key,"cursor_v1"));return 2;}
esp_err_t nvs_open(const char *n,int mode,nvs_handle_t *h){(void)n;(void)mode;*h=1;return ESP_OK;}void nvs_close(nvs_handle_t h){(void)h;}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *key,void *out,size_t *n){(void)h;unsigned i=slot(key);if(!slots[i].n)return ESP_ERR_NVS_NOT_FOUND;if(*n<slots[i].n)return ESP_ERR_NVS_INVALID_LENGTH;memcpy(out,slots[i].disk,slots[i].n);*n=slots[i].n;return ESP_OK;}
static unsigned pending_slot;
esp_err_t nvs_set_blob(nvs_handle_t h,const char *key,const void *in,size_t n){(void)h;unsigned i=slot(key);assert(n<=96);memcpy(slots[i].pending,in,n);slots[i].pn=n;pending_slot=i;return ESP_OK;}
esp_err_t nvs_commit(nvs_handle_t h){(void)h;unsigned i=pending_slot;if(fault==1||(fault==3&&i==1&&slots[i].pending[48]!=slots[i].disk[48]))return ESP_FAIL;memcpy(slots[i].disk,slots[i].pending,slots[i].pn);slots[i].n=slots[i].pn;return fault==2?ESP_FAIL:ESP_OK;}
static bool bind(const uint8_t e[16],const uint8_t digest[32],uint64_t produced,uint64_t ack,void *c){CHECK(e[0]==1&&digest[0]!=0&&produced>0&&ack==0);return c!=NULL;}
static bool verify(const char *text,size_t n,const char sig[129],void *context){CHECK(n==strlen(text)&&!strncmp(text,"KEYVALET-JOURNAL-ACK-V2\n",24)&&strlen(sig)==128);return context!=NULL;}
static void reboot(void){s_partition=NULL;s_lock=NULL;s_history_healthy=false;s_ring=(keyvalet_journal_ring_t){0};atomic_store(&s_queue_loss,0);atomic_store(&s_append_loss,0);s_queue_flushed=s_append_flushed=0;fault=write_failure=0;CHECK(keyvalet_journal_init()==ESP_OK);}
int main(void){
    memset(flash,255,sizeof(flash));CHECK(keyvalet_journal_init()==ESP_OK);keyvalet_journal_stats_t stats;CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&!keyvalet_history_bound(&stats.history));
    CHECK(keyvalet_journal_append_observed(KEYVALET_EVENT_SENSOR_OPEN,KEYVALET_EVENT_FLAG_OPEN_EXPECTED,1,123,1800000000,true,12,0x12345678)==ESP_OK);
    keyvalet_journal_record_t r[8];size_t count;CHECK(keyvalet_journal_read_recent(r,8,&count)==ESP_OK&&count==1&&r[0].uptime_ms==123&&r[0].metadata[0]==12);
    CHECK((r[0].flags&KEYVALET_EVENT_FLAG_OPEN_EXPECTED)&&r[0].metadata[8]==0x78&&r[0].metadata[11]==0x12);
    keyvalet_journal_capture_lost(true);keyvalet_journal_capture_lost(false);keyvalet_journal_capture_lost(true);
    CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.history.queue_loss==2&&stats.history.append_loss==1&&stats.history.degraded&&!stats.loss_durable);
    CHECK(keyvalet_journal_flush_loss()==ESP_OK);CHECK(keyvalet_journal_read_recent(r,8,&count)==ESP_OK&&count==3&&r[1].type==KEYVALET_EVENT_QUEUE_CAPTURE_LOSS&&r[2].type==KEYVALET_EVENT_APPEND_CAPTURE_LOSS);
    CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.loss_durable&&stats.history.queue_summarized==2);
    uint64_t produced=stats.produced_sequence;reboot();CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.history.queue_loss==2&&stats.history.append_loss==1&&stats.history.degraded);
    uint8_t epoch[16]={1};CHECK(keyvalet_journal_bind_epoch(epoch,produced,NULL,NULL)!=ESP_OK);CHECK(keyvalet_journal_bind_epoch(epoch,produced,bind,NULL)!=ESP_OK);CHECK(keyvalet_journal_bind_epoch(epoch,produced+1,bind,&stats)!=ESP_OK);CHECK(keyvalet_journal_bind_epoch(epoch,produced,bind,&stats)==ESP_OK);
    uint64_t next,gs,ge;bool more;CHECK(keyvalet_journal_read_epoch(epoch,1,r,8,&count,&next,&more,&gs,&ge,&stats)==ESP_OK&&count==3);
    epoch[1]=1;CHECK(keyvalet_journal_read_epoch(epoch,1,r,8,&count,&next,&more,&gs,&ge,&stats)!=ESP_OK);epoch[1]=0;
    strcpy(identity.uid,"keyvalet-001122abcdef");identity.state=KEYVALET_LC_ENROLLED;identity.authority_epoch=1;
    keyvalet_admin_operation_t op={.ack=true,.authority_epoch=1,.issued_at=1800000000,.expires_at=1800000060,.cursor=produced};strcpy(op.uid,identity.uid);
    memset(op.installation,'0',64);memset(op.lifecycle_epoch,'0',32);memset(op.authority_fingerprint,'0',64);memset(op.operation_id,'1',32);memset(op.nonce,'2',64);memset(op.signature,'3',128);memset(op.journal_epoch,'0',32);op.journal_epoch[1]='1';
    CHECK(keyvalet_journal_ack_v2(&op,NULL,NULL)!=ESP_OK);CHECK(keyvalet_journal_ack_v2(&op,verify,NULL)!=ESP_OK);CHECK(keyvalet_journal_ack_v2(&op,verify,&stats)==ESP_OK);
    reboot();CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.history.ack==produced&&!memcmp(stats.history.epoch,epoch,16));CHECK(keyvalet_journal_bind_epoch(epoch,produced,bind,&stats)!=ESP_OK);
    identity.state=KEYVALET_LC_DEAUTHORIZED;CHECK(keyvalet_journal_ack_v2(&op,verify,&stats)!=ESP_OK);
    identity.authority_epoch=2;CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&!memcmp(stats.history.epoch,epoch,16)&&stats.history.ack==produced);
    identity.state=KEYVALET_LC_ENROLLED;identity.authority_epoch=1;
    bool already;CHECK(keyvalet_journal_sync_init()==ESP_OK);CHECK(keyvalet_journal_sync_advance(produced,&already)==ESP_ERR_NOT_ALLOWED);
    op.cursor=produced+1;CHECK(keyvalet_journal_ack_v2(&op,verify,&stats)!=ESP_OK);op.cursor=produced;op.journal_epoch[0]='f';CHECK(keyvalet_journal_ack_v2(&op,verify,&stats)!=ESP_OK);
    write_failure=1;CHECK(keyvalet_journal_append_observed(KEYVALET_EVENT_SENSOR_CLOSED,0,1,456,0,false,12,0)!=ESP_OK);keyvalet_journal_capture_lost(false);CHECK(keyvalet_journal_flush_loss()!=ESP_OK);CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.history.append_loss==2&&stats.history.degraded);
    reboot();CHECK(keyvalet_journal_flush_loss()==ESP_OK);CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.history.append_summarized==2);
    /* Ring full: retain bounded records, expose retired gap without reset. */
    for(unsigned i=0;i<160;i++)CHECK(keyvalet_journal_append(KEYVALET_EVENT_HEARTBEAT,0,0)==ESP_OK);
    CHECK(keyvalet_journal_read_epoch(epoch,1,r,8,&count,&next,&more,&gs,&ge,&stats)==ESP_OK&&gs==1&&ge>0&&stats.produced_sequence>160);
    keyvalet_journal_capture_lost(true);fault=2;CHECK(keyvalet_journal_flush_loss()!=ESP_OK);CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&!stats.history_healthy&&!stats.loss_durable);fault=0;CHECK(keyvalet_journal_flush_loss()!=ESP_OK);
    reboot();CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.history.queue_loss==3);
    /* Power cut after committed summary, before metadata watermark: duplicate
     * cumulative summary is explicit and does not double the durable total. */
    CHECK(keyvalet_journal_flush_loss()==ESP_OK);keyvalet_journal_capture_lost(true);fault=3;CHECK(keyvalet_journal_flush_loss()!=ESP_OK);
    reboot();CHECK(keyvalet_journal_flush_loss()==ESP_OK);CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&stats.history.queue_loss==4&&stats.history.queue_summarized==4);
    CHECK(keyvalet_journal_read_recent(r,2,&count)==ESP_OK&&count==2&&r[0].type==KEYVALET_EVENT_QUEUE_CAPTURE_LOSS&&r[1].type==KEYVALET_EVENT_QUEUE_CAPTURE_LOSS&&r[0].metadata[0]==4&&r[1].metadata[0]==4);
    for(unsigned i=0;i<96;i++){uint8_t raw[96];keyvalet_history_t decoded;memcpy(raw,slots[1].disk,96);raw[i]^=128;CHECK(!keyvalet_history_decode(raw,96,&decoded));}
    slots[1].disk[10]^=1;reboot();CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&!stats.history_healthy);CHECK(keyvalet_journal_bind_epoch(epoch,stats.produced_sequence,bind,&stats)!=ESP_OK);
    printf("M6 journal: %u assertions passed\n",checks);return 0;
}

#include "journal_history.h"
#include "replay_record.h"
#include <string.h>
static void put(uint8_t *p,uint64_t n,unsigned width){for(unsigned i=0;i<width;i++)p[i]=(uint8_t)(n>>(i*8));}
static uint64_t get(const uint8_t *p,unsigned width){uint64_t n=0;for(unsigned i=0;i<width;i++)n|=(uint64_t)p[i]<<(i*8);return n;}
bool keyvalet_history_bound(const keyvalet_history_t *s){uint8_t any=0;for(unsigned i=0;i<16;i++)any|=s->epoch[i];return any!=0;}
uint64_t keyvalet_history_add(uint64_t a,uint64_t b){return UINT64_MAX-a<b?UINT64_MAX:a+b;}
bool keyvalet_history_encode(const keyvalet_history_t *s,uint8_t raw[96]){
    if(!s||!raw||!s->revision||s->queue_summarized>s->queue_loss||s->append_summarized>s->append_loss||
       (!keyvalet_history_bound(s)&&s->ack)||((s->queue_loss||s->append_loss)&&!s->degraded))return false;
    memset(raw,0,96);memcpy(raw,"KVJH",4);put(raw+4,2,2);put(raw+6,96,2);memcpy(raw+8,s->epoch,16);
    put(raw+24,s->ack,8);put(raw+32,s->queue_loss,8);put(raw+40,s->append_loss,8);put(raw+48,s->queue_summarized,8);put(raw+56,s->append_summarized,8);
    raw[64]=(s->degraded?1:0)|(s->coverage_unknown?2:0);put(raw+72,s->revision,8);put(raw+92,keyvalet_replay_crc32(raw,92),4);return true;
}
bool keyvalet_history_decode(const uint8_t *raw,size_t n,keyvalet_history_t *s){
    if(!raw||!s||n!=96||memcmp(raw,"KVJH",4)||get(raw+4,2)!=2||get(raw+6,2)!=96||get(raw+92,4)!=keyvalet_replay_crc32(raw,92))return false;
    *s=(keyvalet_history_t){.ack=get(raw+24,8),.queue_loss=get(raw+32,8),.append_loss=get(raw+40,8),.queue_summarized=get(raw+48,8),.append_summarized=get(raw+56,8),.revision=get(raw+72,8),.degraded=(raw[64]&1)!=0,.coverage_unknown=(raw[64]&2)!=0};memcpy(s->epoch,raw+8,16);
    uint8_t check[96];return keyvalet_history_encode(s,check)&&!memcmp(raw,check,96);
}

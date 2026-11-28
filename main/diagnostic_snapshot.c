#include "diagnostic_snapshot.h"
#include "protocol_json.h"
#include "mbedtls/sha256.h"
#include <string.h>
static void hex(const uint8_t *bytes,size_t n,char *out){
    const char *digits="0123456789abcdef";
    for(size_t i=0;i<n;i++){out[i*2]=digits[bytes[i]>>4];out[i*2+1]=digits[bytes[i]&15];}out[n*2]=0;
}
const char *keyvalet_diagnostic_create(keyvalet_diagnostic_store_t *s,const char *owner,
    int64_t now,const char *bytes,size_t length,keyvalet_ready_random_t random,keyvalet_diagnostic_snapshot_t **snapshot)
{
    *snapshot=NULL;
    if(!owner||strlen(owner)!=65||!random||!bytes||!length||length>=KEYVALET_DIAGNOSTIC_MAX)return "MALFORMED";
    keyvalet_diagnostic_snapshot_t *free_slot=NULL;
    for(unsigned i=0;i<KEYVALET_DIAGNOSTIC_SLOTS;i++){
        keyvalet_diagnostic_snapshot_t *p=&s->slots[i];
        if(p->used&&now>=p->deadline)memset(p,0,sizeof(*p));
        if(p->used&&!strcmp(p->owner,owner))return "SNAPSHOT_OUTSTANDING";
        if(!p->used)free_slot=p;
    }
    if(!free_slot)return "BUSY";
    uint8_t hash[32],id[16];
    if(mbedtls_sha256((const uint8_t*)bytes,length,hash,0))return "UNAVAILABLE";
    random(id,sizeof(id));hex(id,sizeof(id),free_slot->id);hex(hash,32,free_slot->sha256);
    memcpy(free_slot->bytes,bytes,length);free_slot->bytes[length]=0;
    strcpy(free_slot->owner,owner);free_slot->length=length;free_slot->deadline=now+30000000;free_slot->used=true;
    *snapshot=free_slot;return "OK";
}
const char *keyvalet_diagnostic_read(keyvalet_diagnostic_store_t *s,const char *owner,
    int64_t now,const char *id,size_t offset,size_t length,const char **bytes)
{
    *bytes=NULL;
    if(!owner||!keyvalet_protocol_hex(id,16)||!length||length>KEYVALET_DIAGNOSTIC_CHUNK)return "MALFORMED";
    for(unsigned i=0;i<KEYVALET_DIAGNOSTIC_SLOTS;i++){
        keyvalet_diagnostic_snapshot_t *p=&s->slots[i];
        if(p->used&&now>=p->deadline){memset(p,0,sizeof(*p));continue;}
        if(!p->used||strcmp(p->id,id))continue;
        if(strcmp(p->owner,owner))return "NOT_AUTHORIZED";
        if(offset>p->length||length>p->length-offset)return "INVALID_RANGE";
        *bytes=p->bytes+offset;return "OK";
    }
    return "SNAPSHOT_EXPIRED_OR_UNKNOWN";
}
void keyvalet_diagnostic_release(keyvalet_diagnostic_store_t *s,const char *session)
{
    for(unsigned i=0;i<KEYVALET_DIAGNOSTIC_SLOTS;i++)if(!session||!strncmp(s->slots[i].owner,session,32))memset(&s->slots[i],0,sizeof(s->slots[i]));
}

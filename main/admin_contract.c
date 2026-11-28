#include "admin_contract.h"
#include "protocol_json.h"
#include "cJSON.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool object(const cJSON *o,const char *const *names,size_t n)
{
    return keyvalet_protocol_fields(o,names,n);
}
static bool string(const cJSON *o,const char *name,char *out,size_t size)
{
    const char *s=keyvalet_protocol_string(o,name);
    if(!s||strlen(s)!=size-1)return false;
    memcpy(out,s,size);return true;
}
static bool boolean(const cJSON *o,const char *name,bool *out)
{
    const cJSON *v=cJSON_GetObjectItemCaseSensitive(o,name);
    if(!cJSON_IsBool(v))return false;
    *out=cJSON_IsTrue(v);return true;
}
/* Bounded JSON lexer: no escapes, floating point, arrays, null, trailing data,
 * duplicate keys, or unbounded nesting. Actual field/type checks follow. */
static bool tree(const cJSON *o,unsigned depth)
{
    if(depth>4||!cJSON_IsObject(o))return false;
    for(const cJSON *a=o->child;a;a=a->next){
        for(const cJSON *b=a->next;b;b=b->next)if(!strcmp(a->string,b->string))return false;
        if(cJSON_IsObject(a)){if(!tree(a,depth+1))return false;}
        else if(!cJSON_IsString(a)&&!cJSON_IsNumber(a)&&!cJSON_IsBool(a))return false;
    }return true;
}
bool keyvalet_admin_parse(const char *json,size_t length,keyvalet_admin_operation_t *op)
{
    if(!json||!op||!length||length>=2048||memchr(json,0,length))return false;
    bool quoted=false;
    for(size_t i=0;i<length;i++){
        unsigned char c=json[i];if(c=='"'){quoted=!quoted;continue;}
        if(quoted){if(c<32||c>126||c=='\\')return false;continue;}
        if(c>='0'&&c<='9'){size_t start=i;while(i+1<length&&json[i+1]>='0'&&json[i+1]<='9')i++;if(json[start]=='0'&&start!=i)return false;}
        else if(length-i>=4&&!strncmp(json+i,"true",4)){i+=3;}
        else if(length-i>=5&&!strncmp(json+i,"false",5)){i+=4;}
        else if(!strchr("{}:, \t\r\n",c))return false;
    }
    if(quoted)return false;
    char text[2048];memcpy(text,json,length);text[length]=0;
    cJSON *r=cJSON_ParseWithLengthOpts(text,length+1,NULL,true);bool ok=false;
    memset(op,0,sizeof(*op));
    if(!tree(r,0))goto done;
    const char *type=keyvalet_protocol_string(r,"type");
    if(!type||(strcmp(type,"config_v4")&&strcmp(type,"journal_ack_v2")))goto done;
    op->ack=!strcmp(type,"journal_ack_v2");
    const char *const config[]={"type","protocol_version","schema_version","expected_revision","default_door_open_timeout_s","locks","sensors","device_uid","installation","lifecycle_epoch","authority_epoch","authority_fingerprint","operation_id","nonce","issued_at","expires_at","signature"};
    const char *const ack[]={"type","protocol_version","device_uid","installation","lifecycle_epoch","authority_epoch","authority_fingerprint","operation_id","nonce","issued_at","expires_at","signature","journal_epoch","cursor"};
    int64_t version,schema,timeout;
    if(!object(r,op->ack?ack:config,op->ack?14:17)||!keyvalet_protocol_number(r,"protocol_version",&version)||version!=(op->ack?2:4))goto done;
    if(!string(r,"device_uid",op->uid,sizeof(op->uid))||!string(r,"installation",op->installation,sizeof(op->installation))||
       !string(r,"lifecycle_epoch",op->lifecycle_epoch,sizeof(op->lifecycle_epoch))||!string(r,"authority_fingerprint",op->authority_fingerprint,sizeof(op->authority_fingerprint))||
       !string(r,"operation_id",op->operation_id,sizeof(op->operation_id))||!string(r,"nonce",op->nonce,sizeof(op->nonce))||!string(r,"signature",op->signature,sizeof(op->signature))||
       !keyvalet_protocol_u64(keyvalet_protocol_string(r,"authority_epoch"),&op->authority_epoch)||
       !keyvalet_protocol_number(r,"issued_at",&op->issued_at)||!keyvalet_protocol_number(r,"expires_at",&op->expires_at))goto done;
    if(op->ack){ok=string(r,"journal_epoch",op->journal_epoch,sizeof(op->journal_epoch))&&keyvalet_protocol_u64(keyvalet_protocol_string(r,"cursor"),&op->cursor);goto done;}
    if(!keyvalet_protocol_number(r,"schema_version",&schema)||schema!=5||
       !keyvalet_protocol_number(r,"default_door_open_timeout_s",&timeout)||
       !keyvalet_protocol_u64(keyvalet_protocol_string(r,"expected_revision"),&op->expected_revision))goto done;
    op->settings.schema_version=5;op->settings.revision=op->expected_revision;
    op->settings.default_door_open_timeout_s=(uint32_t)timeout;op->settings.channels_approved=true;
    const cJSON *locks=cJSON_GetObjectItemCaseSensitive(r,"locks"),*sensors=cJSON_GetObjectItemCaseSensitive(r,"sensors");
    const char *const ln[]={"lock_1","lock_2"},*const sn[]={"sensor_1","sensor_2","sensor_3","sensor_4"};
    const char *const lf[]={"enabled","sensor_required"},*const sf[]={"enabled","monitoring_enabled"};
    if(!object(locks,ln,2)||!object(sensors,sn,4))goto done;
    for(unsigned i=0;i<2;i++){const cJSON *l=cJSON_GetObjectItemCaseSensitive(locks,ln[i]);if(!object(l,lf,2)||!boolean(l,"enabled",&op->settings.lock_enabled[i])||!boolean(l,"sensor_required",&op->settings.lock_sensor_required[i]))goto done;}
    for(unsigned i=0;i<4;i++){const cJSON *s=cJSON_GetObjectItemCaseSensitive(sensors,sn[i]);if(!object(s,sf,2)||!boolean(s,"enabled",&op->settings.sensor_enabled[i])||!boolean(s,"monitoring_enabled",&op->settings.sensor_monitoring_enabled[i]))goto done;}
    uint8_t raw[48];ok=keyvalet_settings_v5_encode(&op->settings,raw);
done:cJSON_Delete(r);
    if(ok){char canonical[768];ok=keyvalet_admin_canonical(op,canonical,sizeof(canonical))>0;}
    if(!ok)memset(op,0,sizeof(*op));
    return ok;
}
static void hex(char *out,const uint8_t *p,size_t n){const char *d="0123456789abcdef";for(size_t i=0;i<n;i++){out[i*2]=d[p[i]>>4];out[i*2+1]=d[p[i]&15];}out[n*2]=0;}
int keyvalet_admin_canonical(const keyvalet_admin_operation_t *op,char *out,size_t size)
{
    if(!op||!out||strncmp(op->uid,"keyvalet-",9)||!keyvalet_protocol_hex(op->uid+9,6)||
       !keyvalet_protocol_hex(op->installation,32)||!keyvalet_protocol_hex(op->lifecycle_epoch,16)||!keyvalet_protocol_hex(op->authority_fingerprint,32)||
       !keyvalet_protocol_hex(op->operation_id,16)||!keyvalet_protocol_hex(op->nonce,32)||!keyvalet_protocol_hex(op->signature,64)||!op->authority_epoch)return -1;
    char payload[128];
    if(op->ack){if(!keyvalet_protocol_hex(op->journal_epoch,16))return -1;snprintf(payload,sizeof(payload),"%s\n%" PRIu64,op->journal_epoch,op->cursor);}
    else{uint8_t raw[48];if(!op->expected_revision||op->expected_revision==UINT64_MAX||op->settings.revision!=op->expected_revision||!op->settings.channels_approved||!keyvalet_settings_v5_encode(&op->settings,raw))return -1;char encoded[97];hex(encoded,raw,48);snprintf(payload,sizeof(payload),"%" PRIu64 "\n%s",op->expected_revision,encoded);}
    int n=snprintf(out,size,"%s\n%s\n%s\n%s\n%" PRIu64 "\n%s\n%s\n%s\n%" PRId64 "\n%" PRId64 "\n%s\n",op->ack?"KEYVALET-JOURNAL-ACK-V2":"KEYVALET-CONFIG-V4",op->uid,op->installation,op->lifecycle_epoch,op->authority_epoch,op->authority_fingerprint,op->operation_id,op->nonce,op->issued_at,op->expires_at,payload);
    return n>0&&(size_t)n<size?n:-1;
}
bool keyvalet_admin_authorize(const keyvalet_admin_operation_t *op,const keyvalet_lifecycle_t *lc,int64_t utc,keyvalet_admin_verifier_t verify,void *context)
{
    if(!op||!lc||!verify||utc<=0||op->issued_at<=0||op->expires_at<=op->issued_at||op->expires_at-op->issued_at>120||op->issued_at>utc+15||op->expires_at<=utc||lc->state!=KEYVALET_LC_ENROLLED||strcmp(op->uid,lc->uid)||op->authority_epoch!=lc->authority_epoch)return false;
    char h[65];hex(h,lc->installation,32);if(strcmp(h,op->installation))return false;hex(h,lc->lifecycle_epoch,16);if(strcmp(h,op->lifecycle_epoch))return false;hex(h,lc->active_fingerprint,32);if(strcmp(h,op->authority_fingerprint))return false;
    char canonical[768];int n=keyvalet_admin_canonical(op,canonical,sizeof(canonical));
    return n>0&&verify(canonical,(size_t)n,op->signature,context);
}

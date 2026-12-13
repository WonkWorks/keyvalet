#include "admin_protocol.h"
#include "settings.h"
#include "release_record.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ecdsa.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
static const char *const names[]={"","VERIFY_STATE","SET_DEVICE_ENABLED","SET_CHANNEL_CONFIG","BIND_JOURNAL_EPOCH","ACK_JOURNAL_V2","AUTHORITY_STAGE","AUTHORITY_COMMIT","AUTHORITY_ABORT","DEAUTHORIZE","FIRMWARE_ENTER_RECOVERY","FIRMWARE_STAGE","FIRMWARE_ACTIVATE","TLS_PREPARE_RENEWAL","TLS_INSTALL","TLS_ACTIVATE","RELEASE_DEVICE","FIRMWARE_PAIR_BEGIN","FIRMWARE_STAGE_RECOVERY","FIRMWARE_ACTIVATE_RECOVERY","FIRMWARE_PAIR_RETURN","FIRMWARE_PAIR_COMPLETE"};
const char *keyvalet_admin_action_name(keyvalet_admin_action_t a){return a>=1&&a<=KV_ADMIN_PAIR_COMPLETE?names[a]:"";}
void keyvalet_admin_hex(const uint8_t *p,size_t n,char *s){const char *d="0123456789abcdef";for(size_t i=0;i<n;i++){s[i*2]=d[p[i]>>4];s[i*2+1]=d[p[i]&15];}s[n*2]=0;}
bool keyvalet_admin_unhex(const char *s,uint8_t *p,size_t n){if(!keyvalet_protocol_hex(s,n))return false;for(size_t i=0;i<n;i++){unsigned b;if(sscanf(s+i*2,"%2x",&b)!=1)return false;p[i]=(uint8_t)b;}return true;}
uint64_t keyvalet_admin_le(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)p[i]<<(i*8);return v;}
void keyvalet_admin_put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[i]=(uint8_t)(v>>(i*8));}
static bool nonzero(const uint8_t *p,size_t n){while(n--)if(*p++)return true;return false;}
bool keyvalet_admin_lifecycle_hash(const keyvalet_lifecycle_t *s,uint8_t hash[32]){uint8_t raw[512];return keyvalet_lifecycle_encode(s,raw)&&!mbedtls_sha256(raw,512,hash,0);}
bool keyvalet_admin_signature(const uint8_t key[65],const char *text,const char signature[129]){
    uint8_t sig[64],digest[32];if(!text||!keyvalet_admin_unhex(signature,sig,64))return false;
    mbedtls_ecp_group g;mbedtls_ecp_point q;mbedtls_mpi r,s;mbedtls_ecp_group_init(&g);mbedtls_ecp_point_init(&q);mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);
    bool ok=key[0]==4&&!mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256R1)&&!mbedtls_ecp_point_read_binary(&g,&q,key,65)&&!mbedtls_ecp_check_pubkey(&g,&q)
        &&!mbedtls_mpi_read_binary(&r,sig,32)&&!mbedtls_mpi_read_binary(&s,sig+32,32)&&!mbedtls_sha256((const uint8_t*)text,strlen(text),digest,0)
        &&!mbedtls_ecdsa_verify(&g,digest,32,&q,&r,&s);
    mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);mbedtls_ecp_point_free(&q);mbedtls_ecp_group_free(&g);return ok;
}
bool keyvalet_admin_payload_valid(keyvalet_admin_action_t a,const uint8_t *p,size_t n){
    if(!p||n<40||!nonzero(p,32)||!keyvalet_admin_le(p+32,8))return false;
    switch(a){
    case KV_ADMIN_PAIR_BEGIN:return n==256&&nonzero(p+40,16)&&keyvalet_admin_le(p+56,4)&&keyvalet_admin_le(p+56,4)<=0x280000&&nonzero(p+60,32)&&nonzero(p+92,32)&&keyvalet_admin_le(p+124,4)&&keyvalet_admin_le(p+124,4)<=0x280000&&nonzero(p+128,32)&&nonzero(p+160,32);
    case KV_ADMIN_RECOVERY_STAGE:return n==188&&nonzero(p+40,16)&&nonzero(p+56,32)&&keyvalet_admin_le(p+88,4)&&keyvalet_admin_le(p+88,4)<=0x280000&&nonzero(p+92,32)&&nonzero(p+124,32)&&nonzero(p+156,32);
    case KV_ADMIN_RECOVERY_ACTIVATE:return n==120&&nonzero(p+40,16)&&nonzero(p+56,32)&&nonzero(p+88,32);
    case KV_ADMIN_PAIR_RETURN:case KV_ADMIN_PAIR_COMPLETE:return n==88&&nonzero(p+40,16)&&nonzero(p+56,32);
    case KV_ADMIN_RELEASE:return keyvalet_release_payload(p,n);
    case KV_ADMIN_VERIFY:case KV_ADMIN_DEAUTHORIZE:return n==40;
    case KV_ADMIN_ENABLED:return n==41&&p[40]<=1;
    case KV_ADMIN_CONFIG:{keyvalet_settings_t s;return n==88&&keyvalet_settings_v5_decode(p+40,48,&s)&&s.channels_approved&&s.revision<UINT64_MAX;}
    case KV_ADMIN_BIND:return n==112&&nonzero(p+40,16)&&!nonzero(p+72,8)&&nonzero(p+80,32);
    case KV_ADMIN_ACK:return n==112&&nonzero(p+40,16)&&keyvalet_admin_le(p+56,8)<=keyvalet_admin_le(p+64,8)&&nonzero(p+80,32)&&!nonzero(p+72,8);
    case KV_ADMIN_STAGE:return n==161&&nonzero(p+40,16)&&keyvalet_admin_le(p+56,8)&&p[64]==4&&nonzero(p+129,32);
    case KV_ADMIN_COMMIT:return n==152&&nonzero(p+40,16)&&nonzero(p+56,32)&&nonzero(p+88,64);
    case KV_ADMIN_ABORT:return n==88&&nonzero(p+40,16)&&nonzero(p+56,32);
    case KV_ADMIN_FW_RECOVERY:case KV_ADMIN_FW_STAGE:return n==156&&nonzero(p+40,16)&&nonzero(p+56,32)&&keyvalet_admin_le(p+88,4)&&nonzero(p+92,32)&&nonzero(p+124,32);
    case KV_ADMIN_FW_ACTIVATE:return n==88&&nonzero(p+40,16)&&nonzero(p+56,32);
    case KV_ADMIN_TLS_PREPARE:return n==124&&nonzero(p+40,16)&&keyvalet_admin_le(p+56,4)&&nonzero(p+60,32)&&nonzero(p+92,32);
    case KV_ADMIN_TLS_INSTALL:return n==132&&nonzero(p+40,16)&&keyvalet_admin_le(p+56,4)&&keyvalet_admin_le(p+60,4)&&keyvalet_admin_le(p+64,4)&&nonzero(p+68,32)&&nonzero(p+100,32);
    case KV_ADMIN_TLS_ACTIVATE:return n==128&&nonzero(p+40,16)&&keyvalet_admin_le(p+56,4)&&keyvalet_admin_le(p+60,4)&&nonzero(p+64,32)&&nonzero(p+96,32);
    default:return false;
    }
}
const char *keyvalet_admin_begin(keyvalet_admin_challenge_t *c,const cJSON *r,const keyvalet_lifecycle_t *lc,const char *boot,const char *session,int64_t now,void (*random)(void*,size_t)){
    const char *const fields[]={"type","protocol_version","request_id","operation","payload_hex"};int64_t version;
    const char *id=keyvalet_protocol_string(r,"request_id"),*op=keyvalet_protocol_string(r,"operation"),*payload=keyvalet_protocol_string(r,"payload_hex");
    if(!c||!lc||!random||!keyvalet_protocol_fields(r,fields,5)||!keyvalet_protocol_number(r,"protocol_version",&version)||version!=1||!keyvalet_protocol_hex(id,16)||!op||!payload||strlen(payload)>512||strlen(payload)%2||!keyvalet_protocol_hex(boot,16)||!keyvalet_protocol_hex(session,16))return "MALFORMED";
    keyvalet_admin_action_t a=0;for(unsigned i=1;i<=KV_ADMIN_PAIR_COMPLETE;i++)if(!strcmp(names[i],op))a=(keyvalet_admin_action_t)i;
    if(!a)return "UNSUPPORTED_OPERATION";
    uint8_t raw[256],hash[32];size_t n=strlen(payload)/2;
    if(!keyvalet_admin_unhex(payload,raw,n)||!keyvalet_admin_payload_valid(a,raw,n))return "INVALID_PAYLOAD";
    if(lc->state!=KEYVALET_LC_ENROLLED&&lc->state!=KEYVALET_LC_STAGED)return "NOT_ENROLLED";
    if(lc->state==KEYVALET_LC_STAGED&&a!=KV_ADMIN_VERIFY&&a!=KV_ADMIN_COMMIT&&a!=KV_ADMIN_ABORT&&a!=KV_ADMIN_DEAUTHORIZE)return "ROTATION_IN_PROGRESS";
    if(a==KV_ADMIN_RELEASE&&(lc->enabled||lc->successor_present))return "RELEASE_DISABLED_BINDING_REQUIRED";
    if(keyvalet_admin_le(raw+32,8)!=lc->policy_revision)return "REVISION_CONFLICT";
    if(c->live&&now<c->deadline_us)return "CHALLENGE_OUTSTANDING";
    memset(c,0,sizeof(*c));c->action=a;c->length=n;memcpy(c->payload,raw,n);c->lifecycle=*lc;
    strcpy(c->request_id,id);strcpy(c->boot,boot);strcpy(c->session,session);mbedtls_sha256(raw,n,hash,0);keyvalet_admin_hex(hash,32,c->payload_hash);
    random(raw,32);keyvalet_admin_hex(raw,32,c->challenge);c->deadline_us=now+30000000;c->live=true;return "CHALLENGE";
}
int keyvalet_admin_challenge_json(const keyvalet_admin_challenge_t *c,char *out,size_t size){
    char installation[65],epoch[33],fingerprint[65];keyvalet_admin_hex(c->lifecycle.installation,32,installation);keyvalet_admin_hex(c->lifecycle.lifecycle_epoch,16,epoch);keyvalet_admin_hex(c->lifecycle.active_fingerprint,32,fingerprint);
    return snprintf(out,size,"{\"type\":\"admin_challenge\",\"protocol_version\":1,\"request_id\":\"%s\",\"device_uid\":\"%s\",\"installation_id_sha256\":\"%s\",\"lifecycle_epoch\":\"%s\",\"active_authority_epoch\":\"%" PRIu64 "\",\"active_authority_sha256\":\"%s\",\"device_policy_revision\":\"%" PRIu64 "\",\"boot_id\":\"%s\",\"session_id\":\"%s\",\"challenge\":\"%s\",\"operation\":\"%s\",\"payload_sha256\":\"%s\",\"challenge_expires_in_s\":30}",c->request_id,c->lifecycle.uid,installation,epoch,c->lifecycle.authority_epoch,fingerprint,c->lifecycle.policy_revision,c->boot,c->session,c->challenge,names[c->action],c->payload_hash);
}
static bool equal(const cJSON *r,const char *field,const char *expected){const char *s=keyvalet_protocol_string(r,field);return s&&!strcmp(s,expected);}
const char *keyvalet_admin_proof(keyvalet_admin_challenge_t *c,const cJSON *r,const keyvalet_lifecycle_t *current,int64_t now,int64_t utc,char opid[33],char canonical[1024]){
    const char *const fields[]={"type","protocol_version","request_id","device_uid","installation_id_sha256","lifecycle_epoch","active_authority_epoch","device_policy_revision","boot_id","session_id","challenge","operation_id","issued_at","expires_at","operation","payload_sha256","signature"};
    int64_t version,issued,expires;const char *id=keyvalet_protocol_string(r,"operation_id"),*sig=keyvalet_protocol_string(r,"signature");
    if(!keyvalet_protocol_fields(r,fields,17)||!keyvalet_protocol_number(r,"protocol_version",&version)||version!=1||!keyvalet_protocol_hex(id,16)||!keyvalet_protocol_hex(sig,64)||!keyvalet_protocol_number(r,"issued_at",&issued)||!keyvalet_protocol_number(r,"expires_at",&expires))return "MALFORMED";
    strcpy(opid,id);if(!c->live)return "CHALLENGE_USED";c->live=false;
    if(now>=c->deadline_us)return "CHALLENGE_EXPIRED";
    if(utc<=0||issued<=0||issued>utc+15||expires<=utc||expires<=issued||expires-issued>60)return "PROOF_EXPIRED";
    uint8_t before[32],after[32];if(!keyvalet_admin_lifecycle_hash(&c->lifecycle,before)||!keyvalet_admin_lifecycle_hash(current,after)||memcmp(before,after,32))return "POLICY_CHANGED";
    char installation[65],epoch[33],authority[24],policy[24];keyvalet_admin_hex(current->installation,32,installation);keyvalet_admin_hex(current->lifecycle_epoch,16,epoch);snprintf(authority,sizeof(authority),"%" PRIu64,current->authority_epoch);snprintf(policy,sizeof(policy),"%" PRIu64,current->policy_revision);
    if(!equal(r,"request_id",c->request_id)||!equal(r,"device_uid",current->uid)||!equal(r,"installation_id_sha256",installation)||!equal(r,"lifecycle_epoch",epoch)||!equal(r,"active_authority_epoch",authority)||!equal(r,"device_policy_revision",policy)||!equal(r,"boot_id",c->boot)||!equal(r,"session_id",c->session)||!equal(r,"challenge",c->challenge)||!equal(r,"operation",names[c->action])||!equal(r,"payload_sha256",c->payload_hash))return "BINDING_MISMATCH";
    int n=snprintf(canonical,1024,"KEYVALET-ADMIN-V1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%" PRId64 "\n%" PRId64 "\n%s\n%s\n",current->uid,installation,epoch,authority,policy,c->boot,c->session,c->challenge,id,issued,expires,names[c->action],c->payload_hash);
    return n>0&&n<1024&&keyvalet_admin_signature(current->active_key,canonical,sig)?"AUTHORIZED":"INVALID_SIGNATURE";
}
int keyvalet_admin_successor_canonical(const keyvalet_admin_challenge_t *c,char *out,size_t capacity){
    uint8_t digest[32];char record[65],key[131],fp[65],transition[33],installation[65],epoch[33];
    if(!c||c->lifecycle.state!=KEYVALET_LC_STAGED||!keyvalet_admin_lifecycle_hash(&c->lifecycle,digest))return -1;
    keyvalet_admin_hex(digest,32,record);keyvalet_admin_hex(c->lifecycle.successor_key,65,key);keyvalet_admin_hex(c->lifecycle.successor_fingerprint,32,fp);keyvalet_admin_hex(c->lifecycle.transition,16,transition);keyvalet_admin_hex(c->lifecycle.installation,32,installation);keyvalet_admin_hex(c->lifecycle.lifecycle_epoch,16,epoch);
    return snprintf(out,capacity,"KEYVALET-AUTHORITY-SUCCESSOR-V1\n%s\n%s\n%s\n%s\n%" PRIu64 "\n%s\n%s\n%s\n%s\n%s\n",c->lifecycle.uid,installation,epoch,transition,c->lifecycle.successor_epoch,key,fp,record,c->boot,c->session);
}
bool keyvalet_admin_lifecycle_target(const keyvalet_admin_challenge_t *c,const char opid[33],keyvalet_lifecycle_t *target){
    if(!c||!target||!keyvalet_protocol_hex(opid,16)||c->lifecycle.policy_revision==UINT64_MAX)return false;
    *target=c->lifecycle;target->policy_revision++;const uint8_t *p=c->payload;
    if(c->action==KV_ADMIN_ENABLED){if(target->state!=KEYVALET_LC_ENROLLED||target->successor_present)return false;target->enabled=p[40];keyvalet_admin_unhex(opid,target->transition,16);}
    else if(c->action==KV_ADMIN_STAGE){if(target->enabled||target->state!=KEYVALET_LC_ENROLLED||target->successor_present||target->authority_epoch==UINT64_MAX||keyvalet_admin_le(p+56,8)!=target->authority_epoch+1)return false;
        target->state=KEYVALET_LC_STAGED;target->successor_present=true;memcpy(target->transition,p+40,16);target->successor_epoch=keyvalet_admin_le(p+56,8);memcpy(target->successor_key,p+64,65);memcpy(target->successor_fingerprint,p+129,32);}
    else if(c->action==KV_ADMIN_COMMIT||c->action==KV_ADMIN_ABORT){uint8_t hash[32];if(target->enabled||target->state!=KEYVALET_LC_STAGED||memcmp(target->transition,p+40,16)||!keyvalet_admin_lifecycle_hash(&c->lifecycle,hash)||memcmp(hash,p+56,32))return false;
        if(c->action==KV_ADMIN_COMMIT){char canonical[1024],signature[129];int n=keyvalet_admin_successor_canonical(c,canonical,sizeof(canonical));keyvalet_admin_hex(p+88,64,signature);if(n<=0||n>=sizeof(canonical)||!keyvalet_admin_signature(target->successor_key,canonical,signature))return false;
            memcpy(target->active_key,target->successor_key,65);memcpy(target->active_fingerprint,target->successor_fingerprint,32);target->authority_epoch=target->successor_epoch;}
        target->state=KEYVALET_LC_ENROLLED;target->successor_present=false;target->successor_epoch=0;memset(target->successor_key,0,65);memset(target->successor_fingerprint,0,32);keyvalet_admin_unhex(opid,target->transition,16);
    }else if(c->action==KV_ADMIN_DEAUTHORIZE){if(target->authority_epoch==UINT64_MAX)return false;target->enabled=false;target->state=KEYVALET_LC_DEAUTHORIZED;target->authority_epoch++;memset(target->active_key,0,65);memset(target->active_fingerprint,0,32);target->successor_present=false;target->successor_epoch=0;memset(target->successor_key,0,65);memset(target->successor_fingerprint,0,32);keyvalet_admin_unhex(opid,target->transition,16);}
    else return false;
    uint8_t raw[512];return keyvalet_lifecycle_encode(target,raw);
}

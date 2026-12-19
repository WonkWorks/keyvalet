#include "readiness.h"
#include "protocol_json.h"
#include "sdkconfig.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/sha256.h"

static void hex(const uint8_t *bytes,size_t n,char *out)
{
    static const char digits[]="0123456789abcdef";
    for(size_t i=0;i<n;i++){out[i*2]=digits[bytes[i]>>4];out[i*2+1]=digits[bytes[i]&15];}out[n*2]=0;
}
static void random_hex(keyvalet_readiness_t *s,size_t n,char *out)
{
    uint8_t bytes[32];s->random(bytes,n);hex(bytes,n,out);
}
void keyvalet_readiness_init(keyvalet_readiness_t *s,keyvalet_ready_random_t random)
{
    memset(s,0,sizeof(*s));s->random=random;if(random)random_hex(s,16,s->boot_id);
}
keyvalet_ready_client_t *keyvalet_readiness_client(keyvalet_readiness_t *s,int fd)
{
    for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++)if(s->clients[i].occupied&&s->clients[i].fd==fd)return &s->clients[i];
    return NULL;
}
bool keyvalet_readiness_connect(keyvalet_readiness_t *s,int fd,const char *origin)
{
    if(!s->random||!origin||!origin[0]||strlen(origin)>=KEYVALET_READY_ORIGIN_BYTES||strchr(origin,'\n')||strchr(origin,'\r')||keyvalet_readiness_client(s,fd))return false;
    for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++)if(!s->clients[i].occupied){
        keyvalet_ready_client_t *c=&s->clients[i];memset(c,0,sizeof(*c));c->occupied=true;c->fd=fd;
        strcpy(c->origin,origin);random_hex(s,16,c->session_id);return true;
    }
    return false;
}
void keyvalet_readiness_disconnect(keyvalet_readiness_t *s,int fd)
{
    keyvalet_ready_client_t *c=keyvalet_readiness_client(s,fd);if(c)memset(c,0,sizeof(*c));
}
void keyvalet_readiness_revoke(keyvalet_readiness_t *s)
{
    for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++){
        s->clients[i].ready=false;s->clients[i].challenge_live=false;
        s->clients[i].challenge_used=true;s->clients[i].authorization_id[0]=0;
    }
}
static const char *gate(const keyvalet_ready_environment_t *e)
{
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    (void)e;return "DISABLED";
#else
    if(!e->trust_healthy)return "TRUST_UNAVAILABLE";
    if(!e->settings_healthy)return "SETTINGS_UNAVAILABLE";
    if(!e->channels_approved)return "AWAITING_CHANNEL_APPROVAL";
    if(!e->administration_healthy)return "SECURITY_STORAGE_UNAVAILABLE";
    if(!e->lifecycle_present||e->lifecycle.state==KEYVALET_LC_DEAUTHORIZED)return "NOT_ENROLLED";
    if(e->recovery||!e->lifecycle.enabled||!e->connected)return "DISABLED";
    return NULL;
#endif
}
void keyvalet_readiness_refresh(keyvalet_readiness_t *s,const keyvalet_ready_environment_t *e)
{
    uint8_t raw[512],generation[32];
    bool valid=e->lifecycle_present&&keyvalet_lifecycle_encode(&e->lifecycle,raw)
        &&!mbedtls_sha256(raw,sizeof(raw),generation,0);
    if(!valid||!s->generation_valid||memcmp(generation,s->generation,32)||gate(e)||!e->clock_valid)
        keyvalet_readiness_revoke(s);
    if(valid)memcpy(s->generation,generation,32);
    s->generation_valid=valid;
    for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++){
        keyvalet_ready_client_t *c=&s->clients[i];
        if(c->ready&&(e->monotonic_us>=c->lease_deadline||e->utc_s>=c->expires_at))c->ready=false;
    }
}
size_t keyvalet_readiness_count(keyvalet_readiness_t *s,const keyvalet_ready_environment_t *e)
{
    keyvalet_readiness_refresh(s,e);size_t n=0;
    for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++)n+=s->clients[i].occupied&&s->clients[i].ready;
    return n;
}
static bool signature_valid(const uint8_t key[65],const char *text,const char *signature)
{
    if(!keyvalet_protocol_hex(signature,64))return false;
    uint8_t sig[64],hash[32];
    for(unsigned i=0;i<64;i++){unsigned v;sscanf(signature+i*2,"%2x",&v);sig[i]=(uint8_t)v;}
    mbedtls_ecp_group g;mbedtls_ecp_point q;mbedtls_mpi r,t;
    mbedtls_ecp_group_init(&g);mbedtls_ecp_point_init(&q);mbedtls_mpi_init(&r);mbedtls_mpi_init(&t);
    bool ok=!mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256R1)
        &&!mbedtls_ecp_point_read_binary(&g,&q,key,65)&&!mbedtls_ecp_check_pubkey(&g,&q)
        &&!mbedtls_mpi_read_binary(&r,sig,32)&&!mbedtls_mpi_read_binary(&t,sig+32,32)
        &&!mbedtls_sha256((const uint8_t*)text,strlen(text),hash,0)
        &&!mbedtls_ecdsa_verify(&g,hash,32,&q,&r,&t);
    mbedtls_mpi_free(&r);mbedtls_mpi_free(&t);mbedtls_ecp_point_free(&q);mbedtls_ecp_group_free(&g);return ok;
}
static int result(char *out,size_t capacity,const keyvalet_ready_client_t *c,const char *request,
    const char *authorization,const char *code,int64_t expiry,const uint8_t *generation)
{
    char hash[65]="",context[65]="";if(generation&&c&&!strcmp(code,"READY")){hex(generation,32,hash);hex(c->ready_context_sha256,32,context);}
    return snprintf(out,capacity,"{\"type\":\"readiness_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"session_id\":\"%s\",\"authorization_id\":\"%s\",\"accepted\":%s,\"code\":\"%s\",\"expires_at\":%" PRId64 ",\"lifecycle_sha256\":\"%s\",\"ready_context_sha256\":\"%s\"}",
        request?request:"",c?c->session_id:"",authorization?authorization:"",!strcmp(code,"READY")?"true":"false",code,expiry,hash,context);
}
int keyvalet_readiness_handle(keyvalet_readiness_t *s,int fd,const keyvalet_ready_environment_t *e,
    const char *json,size_t length,char *out,size_t capacity)
{
    keyvalet_readiness_refresh(s,e);
    keyvalet_ready_client_t *c=keyvalet_readiness_client(s,fd);
    const char *code="MALFORMED",*id=NULL,*authorization=NULL;
    cJSON *root=keyvalet_protocol_parse(json,length);
    if(!c)return cJSON_Delete(root),result(out,capacity,NULL,NULL,NULL,"SESSION_REQUIRED",0,NULL);
    id=keyvalet_protocol_string(root,"request_id");
    if(!keyvalet_protocol_hex(id,16))id=NULL;
    if(e->monotonic_us-s->rate_window>=1000000){s->rate_window=e->monotonic_us;s->requests=0;}
    if(++s->requests>8){code="RATE_LIMITED";goto done;}
    int64_t version;
    const char *type=keyvalet_protocol_string(root,"type");
    if(!id||!type||!keyvalet_protocol_number(root,"protocol_version",&version)||version!=1)goto done;
    code=gate(e);if(code)goto done;
    if(!s->generation_valid){code="TRUST_UNAVAILABLE";goto done;}
    if(!e->clock_valid){code="CLOCK_REQUIRED";goto done;}
    code="MALFORMED";
    if(!strcmp(type,"readiness_begin")){
        static const char *const fields[]={"type","protocol_version","request_id"};
        if(!keyvalet_protocol_fields(root,fields,3))goto done;
        if(e->monotonic_us<c->next_begin){code="RATE_LIMITED";goto done;}
        if(c->challenge_live&&e->monotonic_us<c->challenge_deadline){code="CHALLENGE_OUTSTANDING";goto done;}
        c->next_begin=e->monotonic_us+1000000;c->challenge_live=true;c->challenge_used=false;
        strcpy(c->request_id,id);random_hex(s,32,c->challenge);c->challenge_deadline=e->monotonic_us+30000000;
        char installation[65],epoch[33],authority[65];
        hex(e->lifecycle.installation,32,installation);hex(e->lifecycle.lifecycle_epoch,16,epoch);hex(e->lifecycle.active_fingerprint,32,authority);
        int n=snprintf(out,capacity,"{\"type\":\"readiness_challenge\",\"protocol_version\":1,\"request_id\":\"%s\",\"device_uid\":\"%s\",\"installation_id_sha256\":\"%s\",\"lifecycle_epoch\":\"%s\",\"authority_epoch\":\"%" PRIu64 "\",\"authority_sha256\":\"%s\",\"device_policy_revision\":\"%" PRIu64 "\",\"boot_id\":\"%s\",\"session_id\":\"%s\",\"challenge\":\"%s\",\"challenge_expires_in_s\":30}",
            id,e->lifecycle.uid,installation,epoch,e->lifecycle.authority_epoch,authority,e->lifecycle.policy_revision,s->boot_id,c->session_id,c->challenge);
        cJSON_Delete(root);return n;
    }
    if(strcmp(type,"readiness_proof"))goto done;
    static const char *const fields[]={"type","protocol_version","request_id","device_uid","installation_id_sha256","lifecycle_epoch","authority_epoch","authority_sha256","device_policy_revision","boot_id","session_id","challenge","origin","authorization_id","issued_at","expires_at","signature"};
    if(!keyvalet_protocol_fields(root,fields,17))goto done;
    const char *uid=keyvalet_protocol_string(root,"device_uid"),*installation=keyvalet_protocol_string(root,"installation_id_sha256"),
        *epoch=keyvalet_protocol_string(root,"lifecycle_epoch"),*authority=keyvalet_protocol_string(root,"authority_sha256"),
        *boot=keyvalet_protocol_string(root,"boot_id"),*session=keyvalet_protocol_string(root,"session_id"),
        *challenge=keyvalet_protocol_string(root,"challenge"),*origin=keyvalet_protocol_string(root,"origin"),
        *signature=keyvalet_protocol_string(root,"signature");
    authorization=keyvalet_protocol_string(root,"authorization_id");
    if(!keyvalet_protocol_hex(authorization,16)){authorization=NULL;goto done;}
    int64_t issued,expires;uint64_t authority_epoch,revision;
    if(!uid||strlen(uid)!=21||!keyvalet_protocol_hex(installation,32)||!keyvalet_protocol_hex(epoch,16)
        ||!keyvalet_protocol_hex(authority,32)||!keyvalet_protocol_hex(boot,16)||!keyvalet_protocol_hex(session,16)
        ||!keyvalet_protocol_hex(challenge,32)||!origin||strlen(origin)>=KEYVALET_READY_ORIGIN_BYTES
        ||!keyvalet_protocol_hex(signature,64)||!keyvalet_protocol_u64(keyvalet_protocol_string(root,"authority_epoch"),&authority_epoch)
        ||!keyvalet_protocol_u64(keyvalet_protocol_string(root,"device_policy_revision"),&revision)
        ||!keyvalet_protocol_number(root,"issued_at",&issued)||!keyvalet_protocol_number(root,"expires_at",&expires))goto done;
    if(!c->challenge_live){code=c->challenge_used?"CHALLENGE_USED":"CHALLENGE_REQUIRED";goto done;}
    c->challenge_live=false;c->challenge_used=true; /* Every well-formed attempt consumes once. */
    if(e->monotonic_us>=c->challenge_deadline){code="CHALLENGE_EXPIRED";goto done;}
    char expected[65];hex(e->lifecycle.active_fingerprint,32,expected);
    if(authority_epoch!=e->lifecycle.authority_epoch||revision!=e->lifecycle.policy_revision||strcmp(authority,expected)){code="POLICY_CHANGED";goto done;}
    hex(e->lifecycle.installation,32,expected);
    if(strcmp(uid,e->lifecycle.uid)||strcmp(installation,expected)||strcmp(boot,s->boot_id)||strcmp(session,c->session_id)
        ||strcmp(challenge,c->challenge)||strcmp(origin,c->origin)||strcmp(id,c->request_id)){code="IDENTITY_MISMATCH";goto done;}
    hex(e->lifecycle.lifecycle_epoch,16,expected);if(strcmp(epoch,expected)){code="POLICY_CHANGED";goto done;}
    if(issued>e->utc_s+15||expires<=e->utc_s||expires<=issued||expires-issued>60){code="PROOF_EXPIRED";goto done;}
    char canonical[1024];
    int n=snprintf(canonical,sizeof(canonical),"KEYVALET-READINESS-V1\n%s\n%s\n%s\n%" PRIu64 "\n%s\n%" PRIu64 "\n%s\n%s\n%s\n%s\n%s\n%" PRId64 "\n%" PRId64 "\nOPERATIONAL_READY\n",
        uid,installation,epoch,authority_epoch,authority,revision,boot,session,challenge,origin,authorization,issued,expires);
    if(n<0||(size_t)n>=sizeof(canonical)||!signature_valid(e->lifecycle.active_key,canonical,signature)){code="INVALID_SIGNATURE";goto done;}
    if(mbedtls_sha256((const uint8_t*)canonical,(size_t)n,c->ready_context_sha256,0)){code="TRUST_UNAVAILABLE";goto done;}
    c->ready=true;strcpy(c->authorization_id,authorization);
    int64_t seconds=expires-e->utc_s;if(seconds>60)seconds=60;
    c->expires_at=e->utc_s+seconds;
    c->lease_deadline=e->monotonic_us+seconds*1000000;
    code="READY";
done:;
    int response_length=result(out,capacity,c,id,authorization,code,!strcmp(code,"READY")?c->expires_at:0,s->generation);
    cJSON_Delete(root);return response_length;
}

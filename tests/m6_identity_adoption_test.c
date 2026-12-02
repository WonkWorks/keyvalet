/* Actual foundation security and lifecycle storage. Mock platform only; no
 * credentials/devices. Forks reset firmware statics; durable mock NVS persists. */
#include <assert.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "mbedtls/ecdsa.h"
#include "../main/security.c"
#include "replay_record.h"

typedef struct { uint8_t raw[512]; size_t size; unsigned writes; int fault; } storage_t;
static storage_t *durable;
static uint8_t pending[512];
static size_t pending_size;
static bool pair_valid=true, maintenance;
static keyvalet_lifecycle_t proposal;
static int fixture_rng(void *context,unsigned char *out,size_t n) {
    (void)context; memset(out,0,n); out[n-1]=7; return 0;
}
static void bootstrap_signature(const char *message,char result[129]) {
    uint8_t hash[32],raw[64]; mbedtls_ecp_group group;mbedtls_mpi private_key,r,s;
    mbedtls_ecp_group_init(&group);mbedtls_mpi_init(&private_key);
    mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);
    assert(!mbedtls_ecp_group_load(&group,MBEDTLS_ECP_DP_SECP256R1));
    assert(!mbedtls_mpi_lset(&private_key,1));
    assert(!mbedtls_sha256((const uint8_t*)message,strlen(message),hash,0));
    assert(!mbedtls_ecdsa_sign(&group,&r,&s,&private_key,hash,32,fixture_rng,NULL));
    assert(!mbedtls_mpi_write_binary(&r,raw,32));
    assert(!mbedtls_mpi_write_binary(&s,raw+32,32));
    static const char digits[]="0123456789abcdef";
    for(size_t i=0;i<64;i++){result[2*i]=digits[raw[i]>>4];result[2*i+1]=digits[raw[i]&15];}
    result[128]=0;
    mbedtls_mpi_free(&s);mbedtls_mpi_free(&r);mbedtls_mpi_free(&private_key);mbedtls_ecp_group_free(&group);
}

SemaphoreHandle_t xSemaphoreCreateMutex(void) {
    SemaphoreHandle_t m=malloc(sizeof(*m));assert(m&&!pthread_mutex_init(m,NULL));return m;
}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned timeout) {(void)timeout;return !pthread_mutex_lock(m);}
int xSemaphoreGive(SemaphoreHandle_t m) {return !pthread_mutex_unlock(m);}
esp_err_t esp_read_mac(uint8_t *mac,int type) {
    (void)type;const uint8_t bytes[]={0,0x11,0x22,0xab,0xcd,0xef};memcpy(mac,bytes,6);return ESP_OK;
}
esp_err_t nvs_open(const char *name,int mode,nvs_handle_t *h) {
    assert(!strcmp(name,"keyvalet")&&mode==NVS_READWRITE);*h=1;return ESP_OK;
}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *name,void *data,size_t *size) {
    assert(h==1&&!strcmp(name,"trust_v1"));size_t cap=*size;*size=durable->size;
    if(!durable->size)return ESP_ERR_NVS_NOT_FOUND;
    if(!data)return ESP_OK;
    if(cap<durable->size)return ESP_ERR_NVS_INVALID_LENGTH;
    memcpy(data,durable->raw,durable->size);return ESP_OK;
}
esp_err_t nvs_set_blob(nvs_handle_t h,const char *name,const void *data,size_t size) {
    assert(h==1&&!strcmp(name,"trust_v1")&&size==512);durable->writes++;
    memcpy(pending,data,size);pending_size=size;return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h) {
    assert(h==1);if(durable->fault==1)return ESP_FAIL;
    memcpy(durable->raw,pending,pending_size);durable->size=pending_size;
    return durable->fault==2?ESP_FAIL:ESP_OK;
}
esp_err_t keyvalet_replay_store_init(bool enrolled,keyvalet_replay_window_t *window) {
    /* M5 input and enrolled lifecycle must not reset replay metadata. */
    assert(enrolled==(durable->size!=0)); /* Tombstones also retain replay requirements. */
    memset(window,0,sizeof(*window));return ESP_OK;
}
bool keyvalet_settings_healthy(void) {return true;}
bool keyvalet_bootstrap_pair_validated(void) {return pair_valid;}
esp_err_t keyvalet_lock_maintenance_begin(void) {assert(!maintenance);maintenance=true;return ESP_OK;}
void keyvalet_lock_maintenance_end(void) {assert(maintenance);maintenance=false;}
static bool fresh(const keyvalet_lifecycle_t *s,void *context) {
    return context&&!s->enabled&&!memcmp(s->active_fingerprint,proposal.active_fingerprint,32);
}
static bool adopt(const uint8_t hash[32],const keyvalet_lifecycle_t *s,void *context) {
    uint8_t expected[32];assert(!mbedtls_sha256(durable->raw,durable->size,expected,0));
    return !memcmp(hash,expected,32)&&fresh(s,context);
}
static void fresh_boot(void) {
    assert(keyvalet_security_init()==ESP_OK&&!keyvalet_security_is_enrolled());
    assert(keyvalet_security_trust_storage()==KEYVALET_TRUST_EMPTY);
    assert(keyvalet_security_create_lifecycle(&proposal,NULL,NULL)!=ESP_OK);
    keyvalet_lifecycle_t wrong=proposal;wrong.uid[9]='9';
    assert(keyvalet_security_create_lifecycle(&wrong,fresh,&proposal)!=ESP_OK&&!durable->writes);
    assert(keyvalet_security_create_lifecycle(&proposal,fresh,&proposal)==ESP_OK);
    assert(!keyvalet_security_is_available()&&durable->size==512&&durable->writes==1);
}
static void lifecycle_boot(void) {
    assert(keyvalet_security_init()==ESP_OK);
    assert(keyvalet_security_trust_storage()==KEYVALET_TRUST_LIFECYCLE);
    keyvalet_lifecycle_t read;
    assert(keyvalet_security_lifecycle_get(&read)&&!read.enabled);
    if(proposal.state==KEYVALET_LC_ENROLLED){
        keyvalet_lifecycle_t durable_read;
        assert(keyvalet_security_bootstrap_adopted(&durable_read)==ESP_OK);
        assert(!memcmp(&durable_read,&read,sizeof(read)));
    }else assert(keyvalet_security_bootstrap_adopted(&read)!=ESP_OK);
    uint8_t key[65],legacy_fp[32],record[32];
    assert(keyvalet_security_bootstrap_legacy(key,legacy_fp,record)!=ESP_OK);
    assert(!memcmp(read.active_key,proposal.active_key,65));
    assert(!memcmp(read.active_fingerprint,proposal.active_fingerprint,32));
    assert(keyvalet_security_is_enrolled()==(proposal.state!=KEYVALET_LC_DEAUTHORIZED));
    unsigned before=durable->writes;
    assert(keyvalet_security_migrate_lifecycle(&proposal,adopt,&proposal)!=ESP_OK);
    assert(keyvalet_security_create_lifecycle(&proposal,fresh,&proposal)!=ESP_OK);
    char fp[65],challenge[65];uint32_t seconds;
    assert(keyvalet_security_stage_enrollment_key("",fp,&seconds)!=ESP_OK);
    assert(keyvalet_security_begin_enrollment(challenge,&seconds)!=ESP_OK);
    assert(keyvalet_security_open_pairing_window()!=ESP_OK);
    assert(keyvalet_security_complete_enrollment("","",0,"")!=ESP_OK);
    assert(keyvalet_security_authorize_and_consume(KEYVALET_AUTH_UNLOCK,NULL,NULL,NULL,NULL)!=ESP_OK);
    assert(durable->writes==before); /* No old ENROLL/command can restore authority. */
}
static void import_boot(void) {
    assert(keyvalet_security_init()==ESP_OK);
    assert(keyvalet_security_trust_storage()==KEYVALET_TRUST_M5_IMPORT_REQUIRED);
    assert(!keyvalet_security_is_enrolled());
    keyvalet_lifecycle_t output;
    assert(!keyvalet_security_lifecycle_get(&output));
    assert(keyvalet_security_bootstrap_adopted(&output)!=ESP_OK);
    uint8_t public_key[65],fp[32],record[32];
    assert(keyvalet_security_bootstrap_legacy(public_key,fp,record)==ESP_OK);
    assert(!memcmp(public_key,proposal.active_key,65));
    assert(!memcmp(fp,proposal.active_fingerprint,32));
    char signature[129];const char *message="KEYVALET-BOOTSTRAP-V1\nfixture\n";
    bootstrap_signature(message,signature);
    assert(keyvalet_security_bootstrap_verify(fp,record,message,signature)==ESP_OK);
    fp[0]^=1;assert(keyvalet_security_bootstrap_verify(fp,record,message,signature)!=ESP_OK);fp[0]^=1;
    record[0]^=1;assert(keyvalet_security_bootstrap_verify(fp,record,message,signature)!=ESP_OK);record[0]^=1;
    assert(keyvalet_security_bootstrap_verify(fp,record,"KEYVALET-BOOTSTRAP-V1\nreplay\n",signature)!=ESP_OK);
    assert(keyvalet_security_bootstrap_verify(fp,record,"KEYVALET-ADMIN-V1\nfixture\n",signature)!=ESP_OK);
    pair_valid=false;
    assert(keyvalet_security_migrate_lifecycle(&proposal,adopt,&proposal)!=ESP_OK);
    pair_valid=true;
    keyvalet_lifecycle_t wrong=proposal;wrong.uid[9]='9'; /* Same old short-ID suffix. */
    assert(keyvalet_security_migrate_lifecycle(&wrong,adopt,&proposal)!=ESP_OK&&!durable->writes);
    esp_err_t e=keyvalet_security_migrate_lifecycle(&proposal,adopt,&proposal);
    assert((e==ESP_OK)==!durable->fault);
    assert(!keyvalet_security_is_available()&&!maintenance);
    assert(keyvalet_security_trust_storage()==KEYVALET_TRUST_INVALID);
    assert(keyvalet_security_migrate_lifecycle(&proposal,adopt,&proposal)!=ESP_OK);
}
static void invalid_boot(void) {
    assert(keyvalet_security_init()!=ESP_OK&&!keyvalet_security_is_available());
    assert(keyvalet_security_trust_storage()==KEYVALET_TRUST_INVALID);
    assert(keyvalet_security_create_lifecycle(&proposal,fresh,&proposal)!=ESP_OK&&!durable->writes);
}
static void run(void (*phase)(void)) {
    pid_t child=fork();assert(child>=0);if(!child){phase();_exit(0);}int status;
    assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
}
static void put32(uint8_t *p,uint32_t value) {for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(value>>(8*i));}
int main(void) {
    durable=mmap(NULL,sizeof(*durable),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(durable!=MAP_FAILED);
    strcpy(proposal.uid,"keyvalet-001122abcdef");proposal.state=KEYVALET_LC_ENROLLED;
    proposal.authority_epoch=proposal.policy_revision=1;
    memset(proposal.installation,1,32);memset(proposal.lifecycle_epoch,2,16);memset(proposal.transition,3,16);
    mbedtls_ecp_group g;mbedtls_ecp_group_init(&g);assert(!mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256R1));size_t len;
    assert(!mbedtls_ecp_point_write_binary(&g,&g.G,MBEDTLS_ECP_PF_UNCOMPRESSED,&len,proposal.active_key,65));
    mbedtls_ecp_group_free(&g);assert(!mbedtls_sha256(proposal.active_key,65,proposal.active_fingerprint,0));
    run(fresh_boot);run(lifecycle_boot);
    uint8_t legacy[104]={0};put32(legacy,0x4b565452);put32(legacy+4,1);
    memcpy(legacy+8,"keyvalet-abcdef",15);memcpy(legacy+32,proposal.active_key,65);
    put32(legacy+100,keyvalet_replay_crc32(legacy,100));
    for(int fault=0;fault<=2;fault++) {
        memset(durable,0,sizeof(*durable));memcpy(durable->raw,legacy,104);durable->size=104;durable->fault=fault;
        run(import_boot);durable->fault=0;
        if(fault!=1)run(lifecycle_boot);
        else {assert(durable->size==104);durable->writes=0;run(import_boot);run(lifecycle_boot);}
    }
    for(unsigned version=2;version<5;version++) {
        memset(durable,0,sizeof(*durable));memcpy(durable->raw,legacy,104);durable->size=104;
        put32(durable->raw+4,version);put32(durable->raw+100,keyvalet_replay_crc32(durable->raw,100));run(invalid_boot);
    }
    proposal.state=KEYVALET_LC_DEAUTHORIZED;memset(proposal.active_key,0,65);memset(proposal.active_fingerprint,0,32);
    assert(keyvalet_lifecycle_encode(&proposal,durable->raw));durable->size=512;run(lifecycle_boot);
    puts("M6 identity adoption: actual normal/recovery security, full hardware UID, fingerprint, fresh disabled enrollment, import-only M5, uncertain commits, no re-enrollment/fallback passed");
}

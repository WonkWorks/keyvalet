#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "lifecycle.h"
#include "replay_record.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
static uint8_t durable[512],pending[512]; static size_t durable_size,pending_size; static int fault,writes;
esp_err_t nvs_get_blob(nvs_handle_t h,const char *key,void *p,size_t *n){
    assert(h==1&&!strcmp(key,"trust_v1"));size_t cap=*n;*n=durable_size;
    if(!durable_size)return ESP_ERR_NVS_NOT_FOUND;
    if(!p)return ESP_OK;
    if(cap<durable_size)return ESP_ERR_NVS_INVALID_LENGTH;
    memcpy(p,durable,durable_size);if(fault==3&&durable_size==512)((uint8_t*)p)[100]^=1;return ESP_OK;
}
esp_err_t nvs_set_blob(nvs_handle_t h,const char *key,const void *p,size_t n){
    assert(h==1&&!strcmp(key,"trust_v1")&&n==512);writes++;pending_size=n;memcpy(pending,p,n);return fault==4?ESP_FAIL:ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h){assert(h==1);if(fault==1)return ESP_FAIL;memcpy(durable,pending,pending_size);durable_size=pending_size;return fault==2?ESP_FAIL:ESP_OK;}
static bool authorize(const uint8_t hash[32],const keyvalet_lifecycle_t *s,void *context){
    uint8_t expected[32];assert(!mbedtls_sha256(durable,durable_size,expected,0));assert(!memcmp(hash,expected,32));
    return context&&s->state==KEYVALET_LC_ENROLLED&&!s->enabled;
}
static void put32(uint8_t*p,uint32_t v){for(int i=0;i<4;i++)p[i]=(uint8_t)(v>>(i*8));}
static bool fresh(const keyvalet_lifecycle_t *s,void *context){return context&&!s->enabled;}
int main(void){
    keyvalet_lifecycle_t s={.uid="keyvalet-001122abcdef",.authority_epoch=1,.policy_revision=1,.state=KEYVALET_LC_ENROLLED};
    memset(s.installation,1,32);memset(s.lifecycle_epoch,2,16);memset(s.transition,3,16);
    mbedtls_ecp_group g;mbedtls_ecp_group_init(&g);assert(!mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256R1));size_t len;
    assert(!mbedtls_ecp_point_write_binary(&g,&g.G,MBEDTLS_ECP_PF_UNCOMPRESSED,&len,s.active_key,65));mbedtls_ecp_group_free(&g);
    assert(!mbedtls_sha256(s.active_key,65,s.active_fingerprint,0));
    uint8_t legacy[104]={0};put32(legacy,0x4b565452);put32(legacy+4,1);memcpy(legacy+8,"keyvalet-abcdef",15);
    memcpy(legacy+32,s.active_key,65);put32(legacy+100,keyvalet_replay_crc32(legacy,100));
    uint8_t key[65],raw[512];keyvalet_lifecycle_t decoded;
    assert(keyvalet_lifecycle_legacy(legacy,104,s.uid,key));assert(!memcmp(key,s.active_key,65));
    for(unsigned i=0;i<104;i++){legacy[i]^=1;assert(!keyvalet_lifecycle_legacy(legacy,104,s.uid,key));legacy[i]^=1;}
    assert(!keyvalet_lifecycle_legacy(legacy,104,"keyvalet-001122abcdee",key));
    assert(keyvalet_lifecycle_encode(&s,raw));assert(keyvalet_lifecycle_decode(raw,512,&decoded));assert(!memcmp(decoded.active_key,key,65));
    for(unsigned i=0;i<512;i++){raw[i]^=1;assert(!keyvalet_lifecycle_decode(raw,512,&decoded));raw[i]^=1;}
    assert(!keyvalet_lifecycle_decode(raw,511,&decoded));assert(!keyvalet_lifecycle_legacy(raw,512,s.uid,key));
    keyvalet_trust_storage_t kind;
    durable_size=0;assert(keyvalet_lifecycle_read(1,s.uid,&kind,&decoded)==ESP_OK&&kind==KEYVALET_TRUST_EMPTY);
    for(int mode=0;mode<=4;mode++){
        durable_size=0;fault=mode;writes=0;
        assert(keyvalet_lifecycle_create(1,&s,NULL,NULL)!=ESP_OK&&!writes);
        assert(keyvalet_lifecycle_create(1,&s,fresh,NULL)!=ESP_OK&&!writes);
        assert((keyvalet_lifecycle_create(1,&s,fresh,&s)==ESP_OK)==(mode==0));
        fault=0;
        assert(keyvalet_lifecycle_read(1,s.uid,&kind,&decoded)==ESP_OK);
        assert(kind==((mode==1||mode==4)?KEYVALET_TRUST_EMPTY:KEYVALET_TRUST_LIFECYCLE));
        if(kind==KEYVALET_TRUST_LIFECYCLE){
            assert(!decoded.enabled&&!memcmp(decoded.active_fingerprint,s.active_fingerprint,32));
            assert(keyvalet_lifecycle_create(1,&s,fresh,&s)!=ESP_OK);
            assert(keyvalet_lifecycle_read(1,"keyvalet-991122abcdef",&kind,&decoded)!=ESP_OK&&kind==KEYVALET_TRUST_INVALID);
        }
    }
    for(int mode=0;mode<=4;mode++){
        memcpy(durable,legacy,104);durable_size=104;fault=mode;writes=0;
        assert(keyvalet_lifecycle_migrate(1,&s,NULL,NULL)!=ESP_OK&&writes==0);
        assert(keyvalet_lifecycle_migrate(1,&s,authorize,NULL)!=ESP_OK&&writes==0);
        esp_err_t e=keyvalet_lifecycle_migrate(1,&s,authorize,&s);assert((e==ESP_OK)==(mode==0));
        fault=0;
        if(mode==1||mode==4){assert(durable_size==104&&keyvalet_lifecycle_legacy(durable,durable_size,s.uid,key));}
        else {assert(durable_size==512&&keyvalet_lifecycle_decode(durable,512,&decoded));assert(!decoded.enabled);
            assert(!memcmp(decoded.active_key,s.active_key,65));assert(keyvalet_lifecycle_migrate(1,&s,authorize,&s)!=ESP_OK);}
    }
    s.enabled=true;assert(keyvalet_lifecycle_encode(&s,raw));assert(keyvalet_lifecycle_migrate(1,&s,authorize,&s)!=ESP_OK);
    s.enabled=false;s.state=KEYVALET_LC_DEAUTHORIZED;memset(s.active_key,0,65);memset(s.active_fingerprint,0,32);
    assert(keyvalet_lifecycle_encode(&s,raw));assert(keyvalet_lifecycle_decode(raw,512,&decoded));assert(!keyvalet_lifecycle_legacy(raw,512,s.uid,key));
    puts("M6 lifecycle: codec tamper, legacy rejection, exact authority preservation, denied migration, pre/post durable failure, readback failure, tombstone passed");
}

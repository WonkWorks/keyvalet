#include "deauthorization_verify.h"
#include "admin_protocol.h"
#include "build_identity.h"
#include "protocol_json.h"
#include "readiness_service.h"
#include "security.h"
#include "tls_identity.h"
#include "esp_app_desc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static SemaphoreHandle_t s_lock;
static int64_t s_next;
static bool nonzero_hex(const char *s,size_t bytes){
    if(!keyvalet_protocol_hex(s,bytes))return false;
    for(size_t i=0;i<bytes*2;i++)if(s[i]!='0')return true;
    return false;
}
esp_err_t keyvalet_deauthorization_verify_init(void){
    if(s_lock)return ESP_ERR_INVALID_STATE;
    s_lock=xSemaphoreCreateMutex();return s_lock?ESP_OK:ESP_ERR_NO_MEM;
}
static int failure(char *out,size_t capacity,const char *id,const char *code){
    return snprintf(out,capacity,"{\"type\":\"deauthorization_verify_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"accepted\":false,\"code\":\"%s\"}",id,code);
}
int keyvalet_deauthorization_verify_handle(int fd,const char *json,size_t length,char *out,size_t capacity){
    char boot[33],session[33],id[33]="";
    if(!out||!capacity)return -1;
    if(!s_lock||!keyvalet_readiness_service_binding(fd,boot,session))return failure(out,capacity,"","UNAVAILABLE");
    cJSON *r=length<1024?keyvalet_protocol_parse(json,length):NULL;
    const char *code="MALFORMED";int n;
    const char *request=keyvalet_protocol_string(r,"request_id");
    if(nonzero_hex(request,16))strcpy(id,request);
    xSemaphoreTake(s_lock,portMAX_DELAY);int64_t now=esp_timer_get_time();
    if(now<s_next){cJSON_Delete(r);xSemaphoreGive(s_lock);return failure(out,capacity,id,"RATE_LIMITED");}
    s_next=now+1000000; /* Global attempts, not per-connection signing quota. */
    const char *const fields[]={"type","protocol_version","request_id","device_uid","installation_id_sha256","lifecycle_epoch","operation_id","expected_authority_epoch","expected_policy_revision","verification_nonce"};
    int64_t version;uint64_t authority,policy;
    const char *uid=keyvalet_protocol_string(r,"device_uid"),*installation=keyvalet_protocol_string(r,"installation_id_sha256"),
        *epoch=keyvalet_protocol_string(r,"lifecycle_epoch"),*operation=keyvalet_protocol_string(r,"operation_id"),*nonce=keyvalet_protocol_string(r,"verification_nonce"),*type=keyvalet_protocol_string(r,"type");
    if(!keyvalet_protocol_fields(r,fields,10)||!id[0]||!type||strcmp(type,"deauthorization_verify")||
       !keyvalet_protocol_number(r,"protocol_version",&version)||!uid||!nonzero_hex(installation,32)||!nonzero_hex(epoch,16)||!nonzero_hex(operation,16)||!nonzero_hex(nonce,32)||
       !keyvalet_protocol_u64(keyvalet_protocol_string(r,"expected_authority_epoch"),&authority)||!authority||
       !keyvalet_protocol_u64(keyvalet_protocol_string(r,"expected_policy_revision"),&policy)||!policy)goto rejected;
    if(version!=1){code="UNSUPPORTED_PROTOCOL";goto rejected;}
    keyvalet_lifecycle_t lc;uint8_t record_hash[32];char actual_installation[65],actual_epoch[33],actual_operation[33],record_hex[65];
    code="NOT_VERIFIED"; /* No state/identity/operation distinctions on failure. */
    if(keyvalet_security_deauthorization_read(&lc,record_hash)!=ESP_OK)goto rejected;
    keyvalet_admin_hex(lc.installation,32,actual_installation);keyvalet_admin_hex(lc.lifecycle_epoch,16,actual_epoch);keyvalet_admin_hex(lc.transition,16,actual_operation);
    if(strcmp(uid,lc.uid)||strcmp(uid,keyvalet_tls_device_uid())||strcmp(installation,actual_installation)||strcmp(epoch,actual_epoch)||strcmp(operation,actual_operation)||authority!=lc.authority_epoch||policy!=lc.policy_revision)goto rejected;
    keyvalet_admin_hex(record_hash,32,record_hex);
    char snapshot[1024],encoded[1369],hash[65],signature[129];uint8_t digest[32];size_t encoded_length;
    keyvalet_tls_public_status_t tls;
    code="UNAVAILABLE";
    if(keyvalet_tls_public_status_get(&tls)!=ESP_OK||!tls.available||!tls.active||!tls.fingerprints_valid)goto rejected;
    n=snprintf(snapshot,sizeof(snapshot),"{\"evidence_kind\":\"deauthorization-state-v1\",\"device_uid\":\"%s\",\"installation_id_sha256\":\"%s\",\"lifecycle_epoch\":\"%s\",\"operation_id\":\"%s\",\"authority_epoch\":\"%" PRIu64 "\",\"policy_revision\":\"%" PRIu64 "\",\"deauthorized\":true,\"device_enabled\":false,\"active_authority_present\":false,\"staged_successor_present\":false,\"lifecycle_record_sha256\":\"%s\",\"boot_id\":\"%s\",\"firmware\":\"%s\",\"build_identity\":\"%s\"}",lc.uid,installation,epoch,operation,lc.authority_epoch,lc.policy_revision,record_hex,boot,esp_app_get_description()->version,keyvalet_build_identity());
    if(n<=0||(size_t)n>=sizeof(snapshot)||mbedtls_sha256((const uint8_t*)snapshot,(size_t)n,digest,0)||
       mbedtls_base64_encode((uint8_t*)encoded,sizeof(encoded),&encoded_length,(const uint8_t*)snapshot,(size_t)n))goto rejected;
    encoded[encoded_length]=0;keyvalet_admin_hex(digest,32,hash);
    if(keyvalet_tls_state_receipt(nonce,operation,hash,tls.spki_sha256,signature)!=ESP_OK)goto rejected;
    /* No stale response if a lifecycle change raced signing. Neither read repairs. */
    if(keyvalet_security_deauthorization_read(&lc,digest)!=ESP_OK||memcmp(digest,record_hash,32)){code="NOT_VERIFIED";goto rejected;}
    n=snprintf(out,capacity,"{\"type\":\"deauthorization_verify_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"accepted\":true,\"code\":\"VERIFIED\",\"verification_nonce\":\"%s\",\"operation_id\":\"%s\",\"snapshot_base64\":\"%s\",\"snapshot_sha256\":\"%s\",\"receipt_signature\":\"%s\"}",id,nonce,operation,encoded,hash,signature);
    if(n<=0||(size_t)n>=capacity){code="UNAVAILABLE";goto rejected;}
    cJSON_Delete(r);xSemaphoreGive(s_lock);return n;
rejected:n=failure(out,capacity,id,code);cJSON_Delete(r);xSemaphoreGive(s_lock);return n;
}

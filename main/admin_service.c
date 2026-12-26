#include "admin_service.h"
#include "image_role.h"
#include "admin_protocol.h"
#include "admin_store.h"
#include "admin_contract.h"
#include "maintenance.h"
#include "bootstrap.h"
#include "device_controller.h"
#include "diagnostic_snapshot.h"
#include "hardware_io.h"
#include "hardware_profile.h"
#include "journal.h"
#include "journal_sync.h"
#include "readiness_service.h"
#include "security.h"
#include "settings.h"
#include "tls_identity.h"
#include "time_sync.h"
#include "release_device.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/sha256.h"
#include "sdkconfig.h"
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {
    bool used;int fd;char session[33];keyvalet_admin_challenge_t challenge;
    int64_t next_begin,lease_deadline,lease_expires;uint8_t lease_generation[32];char lease_id[33];
} admin_client_t;
static SemaphoreHandle_t s_lock;
static admin_client_t s_clients[5]; /* four WSS connections plus protected USB */
static atomic_bool s_blocked;
bool keyvalet_admin_service_operational_safe(void)
{
    return !s_blocked && keyvalet_admin_store_healthy();
}
static keyvalet_admin_log_t s_work;
/* The ADMIN mutex covers admission, execution and publication. A reserved
 * receipt has a session but no readable bytes until signing completes. */
static struct {
    char bytes[KEYVALET_ADMIN_STATE_MAX];
    char session[33],operation[33],id[33];
    int64_t deadline;
    size_t length;
} s_receipt;

static void expire_receipt(int64_t now)
{
    if(s_receipt.length && now>=s_receipt.deadline)
        memset(&s_receipt,0,sizeof(s_receipt));
}

static const char *reserve_receipt(const char *session,const char *operation)
{
    expire_receipt(esp_timer_get_time());
    if(s_receipt.session[0])
        return strcmp(session,s_receipt.session) ? "RECEIPT_BUSY" : "RECEIPT_OUTSTANDING";
    uint8_t id[16];
    esp_fill_random(id,sizeof(id));
    if(!memcmp(id,(uint8_t[16]){0},sizeof(id)))return "RECEIPT_UNAVAILABLE";
    keyvalet_admin_hex(id,sizeof(id),s_receipt.id);
    strcpy(s_receipt.session,session);
    strcpy(s_receipt.operation,operation);
    return "OK";
}

static void clear_client(admin_client_t *client)
{
    keyvalet_maintenance_disconnect(client->session);
    keyvalet_readiness_maintenance_cleanup(client->session);
    if(!strcmp(client->session,s_receipt.session))memset(&s_receipt,0,sizeof(s_receipt));
    memset(client,0,sizeof(*client));
}
static const char *outcome_name(unsigned outcome){switch(outcome){case 1:return "PENDING";case 2:return "APPLIED";case 3:return "REJECTED";case 4:return "UNCERTAIN";case 5:return "APPLIED_RECOVERED";case 6:return "NOT_APPLIED_RECOVERED";default:return "NONE";}}
static bool state_hash(keyvalet_admin_action_t action,uint8_t hash[32]){
    if(KV_ADMIN_MAINTENANCE(action))return keyvalet_maintenance_state_hash(action,hash);
    if(action==KV_ADMIN_ENABLED||(action>=KV_ADMIN_STAGE&&action<=KV_ADMIN_DEAUTHORIZE)){keyvalet_lifecycle_t lc;return keyvalet_security_lifecycle_get(&lc)&&keyvalet_admin_lifecycle_hash(&lc,hash);}
    if(action==KV_ADMIN_CONFIG){keyvalet_settings_t settings;uint8_t raw[48];return keyvalet_settings_healthy()&&keyvalet_settings_get(&settings)==ESP_OK&&keyvalet_settings_v5_encode(&settings,raw)&&!mbedtls_sha256(raw,48,hash,0);}
    keyvalet_journal_stats_t journal;if(keyvalet_journal_get_stats(&journal)!=ESP_OK||!journal.history_healthy||journal.health==KEYVALET_JOURNAL_UNAVAILABLE)return false;
    uint8_t raw[24];memcpy(raw,journal.history.epoch,16);keyvalet_admin_put(raw+16,journal.history.ack,8);return !mbedtls_sha256(raw,24,hash,0);
}
static bool target_hash(const keyvalet_admin_challenge_t *c,const char *id,uint8_t hash[32]){
    if(KV_ADMIN_MAINTENANCE(c->action))return keyvalet_maintenance_target_hash(c,id,hash);
    if(c->action==KV_ADMIN_ENABLED||(c->action>=KV_ADMIN_STAGE&&c->action<=KV_ADMIN_DEAUTHORIZE)){keyvalet_lifecycle_t lc;return keyvalet_admin_lifecycle_target(c,id,&lc)&&keyvalet_admin_lifecycle_hash(&lc,hash);}
    if(c->action==KV_ADMIN_CONFIG){keyvalet_settings_t settings;uint8_t raw[48];if(!keyvalet_settings_v5_decode(c->payload+40,48,&settings))return false;settings.revision++;return keyvalet_settings_v5_encode(&settings,raw)&&!mbedtls_sha256(raw,48,hash,0);}
    uint8_t raw[24];memcpy(raw,c->payload+40,16);keyvalet_admin_put(raw+16,keyvalet_admin_le(c->payload+64,8),8);return !mbedtls_sha256(raw,24,hash,0);
}
static bool snapshot(const char *boot,const char *id,unsigned outcome,char out[KEYVALET_ADMIN_STATE_MAX+1],uint8_t receipt_spki[32]){
    esp_ota_img_states_t ota;uint32_t ota_state=UINT32_MAX;
    if(esp_ota_get_state_partition(esp_ota_get_running_partition(),&ota)==ESP_OK)ota_state=(uint32_t)ota;
    const bool recovery=
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        true;
#else
        false;
#endif
    keyvalet_lifecycle_t lc={0};keyvalet_settings_t settings={0};keyvalet_journal_stats_t journal={0};keyvalet_tls_public_status_t tls={0};
    bool trust=keyvalet_security_lifecycle_get(&lc),config=keyvalet_settings_healthy()&&keyvalet_settings_get(&settings)==ESP_OK;
    bool history=keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.history_healthy;
    uint8_t witness[32];uint64_t produced=journal.produced_sequence,legacy_ack=0;char binding[67]="null";
    if(history&&!keyvalet_history_bound(&journal.history)&&keyvalet_journal_binding_witness(witness,&produced,&legacy_ack)==ESP_OK){
        binding[0]='"';keyvalet_admin_hex(witness,32,binding+1);binding[65]='"';binding[66]=0;journal.history.ack=legacy_ack;
    }
    if(keyvalet_tls_public_status_get(&tls)!=ESP_OK||!tls.active||!tls.fingerprints_valid)return false;
    memcpy(receipt_spki,tls.spki_sha256,32);
    char installation[65],epoch[33],authority[65],journal_epoch[33],spki[65],locks[3]={0},reeds[5]={0},dependencies[3]={0},monitoring[5]={0};
    keyvalet_admin_hex(lc.installation,32,installation);keyvalet_admin_hex(lc.lifecycle_epoch,16,epoch);keyvalet_admin_hex(lc.active_fingerprint,32,authority);keyvalet_admin_hex(journal.history.epoch,16,journal_epoch);keyvalet_admin_hex(tls.spki_sha256,32,spki);
    for(unsigned i=0;i<2;i++){locks[i]=settings.lock_enabled[i]?'1':'0';dependencies[i]=settings.lock_sensor_required[i]?'1':'0';}
    for(unsigned i=0;i<4;i++){reeds[i]=settings.sensor_enabled[i]?'1':'0';monitoring[i]=settings.sensor_monitoring_enabled[i]?'1':'0';}
    const keyvalet_admin_log_t *last=keyvalet_admin_store_latest();char last_id[33];keyvalet_admin_hex(last->operation_id,16,last_id);
    int n=snprintf(out,KEYVALET_ADMIN_STATE_MAX+1,"{\"protocol_version\":1,\"device_uid\":\"%s\",\"installation_id_sha256\":\"%s\",\"lifecycle_epoch\":\"%s\",\"authority_sha256\":\"%s\",\"authority_epoch\":\"%" PRIu64 "\",\"policy_revision\":\"%" PRIu64 "\",\"lifecycle_state\":%u,\"enabled\":%s,\"successor_staged\":%s,\"trust_healthy\":%s,\"configuration_healthy\":%s,\"configuration_schema\":%u,\"configuration_revision\":\"%" PRIu64 "\",\"channels_approved\":%s,\"locks\":\"%s\",\"reeds\":\"%s\",\"sensor_required\":\"%s\",\"monitoring\":\"%s\",\"door_timeout_s\":%u,\"journal_epoch\":\"%s\",\"ack_cursor\":\"%" PRIu64 "\",\"history_healthy\":%s,\"journal_health\":%u,\"replay_healthy\":%s,\"admin_storage_healthy\":%s,\"last_operation_id\":\"%s\",\"last_outcome\":\"%s\",\"operation_id\":\"%s\",\"outcome\":\"%s\",\"firmware\":\"%s\",\"boot_id\":\"%s\",\"tls_spki_sha256\":\"%s\",\"actuation_inhibited\":" KEYVALET_ACTUATION_INHIBITED_JSON "}",
        keyvalet_tls_device_uid(),installation,epoch,authority,lc.authority_epoch,lc.policy_revision,(unsigned)lc.state,lc.enabled?"true":"false",lc.successor_present?"true":"false",trust?"true":"false",config?"true":"false",(unsigned)settings.schema_version,(uint64_t)settings.revision,settings.channels_approved?"true":"false",locks,reeds,dependencies,monitoring,(unsigned)settings.default_door_open_timeout_s,journal_epoch,journal.history.ack,history?"true":"false",(unsigned)journal.health,keyvalet_security_is_available()?"true":"false",keyvalet_admin_store_healthy()?"true":"false",last_id,outcome_name(last->outcome),id,outcome_name(outcome),esp_app_get_description()->version,boot,spki);
    if(n<=0||n>=KEYVALET_ADMIN_STATE_MAX)return false;
    int extra=snprintf(out+n-1,KEYVALET_ADMIN_STATE_MAX+2-n,",\"produced_sequence\":\"%" PRIu64 "\",\"journal_binding_sha256\":%s,\"state_format\":2,\"boot_health\":%s,\"recovery\":%s,\"ota_state\":%u}",
        produced,binding,keyvalet_bootstrap_local_health_confirmed()?"true":"false",recovery?"true":"false",(unsigned)ota_state);
    return extra>0&&(size_t)(n-1+extra)<=KEYVALET_ADMIN_STATE_MAX;
}
static bool sign_result(keyvalet_admin_log_t *r,const char *boot){
    char nonce[65],id[33],hash[65],signature[129];keyvalet_admin_hex(r->payload,32,nonce);keyvalet_admin_hex(r->operation_id,16,id);
    uint8_t receipt_spki[32];
    if(KV_ADMIN_MAINTENANCE(r->action)){
        keyvalet_tls_public_status_t tls;if(!keyvalet_maintenance_receipt(r->action,r->outcome,r->snapshot,sizeof(r->snapshot))||keyvalet_tls_public_status_get(&tls)!=ESP_OK||!tls.active||!tls.fingerprints_valid)return false;memcpy(receipt_spki,tls.spki_sha256,32);
    }else if(!snapshot(boot,id,r->outcome,r->snapshot,receipt_spki))return false;
    r->snapshot_length=strlen(r->snapshot);
    if(mbedtls_sha256((const uint8_t*)r->snapshot,r->snapshot_length,r->snapshot_hash,0))return false;
    keyvalet_admin_hex(r->snapshot_hash,32,hash);
    return keyvalet_tls_state_receipt(nonce,id,hash,receipt_spki,signature)==ESP_OK&&keyvalet_admin_unhex(signature,r->signature,64);
}
esp_err_t keyvalet_admin_service_init(void){
    if(s_lock)return ESP_ERR_INVALID_STATE;
    s_lock=xSemaphoreCreateMutex();if(!s_lock)return ESP_ERR_NO_MEM;
    esp_err_t maintenance=keyvalet_maintenance_init();if(maintenance!=ESP_OK){s_blocked=true;return maintenance;}
    esp_err_t e=keyvalet_admin_store_init();if(e!=ESP_OK){s_blocked=true;return e;}
    s_work=*keyvalet_admin_store_latest();s_blocked=s_work.sequence&&(s_work.outcome==KV_ADMIN_PENDING||s_work.outcome==KV_ADMIN_UNCERTAIN);
    return ESP_OK;
}
void keyvalet_admin_service_connected(void){
    if(keyvalet_release_blocked())return;
    char boot[33];if(!s_lock||!keyvalet_readiness_service_boot(boot))return;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    /* Reconcile only previously authorized durable intents, never replay their
     * effects. Read-only VERIFY itself performs no repair or storage write. */
    if(s_blocked&&keyvalet_admin_store_healthy()&&!keyvalet_maintenance_pending()){
        s_work=*keyvalet_admin_store_latest();uint8_t actual[32];
        if(s_work.sequence&&state_hash(s_work.action,actual)){
            if(!memcmp(actual,s_work.target,32))s_work.outcome=KV_ADMIN_APPLIED_RECOVERED;
            else if(!memcmp(actual,s_work.before,32))s_work.outcome=KV_ADMIN_NOT_APPLIED_RECOVERED;
            if((s_work.outcome==KV_ADMIN_APPLIED_RECOVERED||s_work.outcome==KV_ADMIN_NOT_APPLIED_RECOVERED)&&sign_result(&s_work,boot)&&keyvalet_admin_store_save(&s_work,false)==ESP_OK){
                s_blocked=false;char id[33];keyvalet_admin_hex(s_work.operation_id,16,id);
                keyvalet_journal_post(KEYVALET_EVENT_ADMIN_OUTCOME,0,s_work.action,keyvalet_journal_operation(id),s_work.outcome);
            }
        }
    }xSemaphoreGive(s_lock);
}
void keyvalet_admin_service_disconnect(int fd){
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    for(unsigned i=0;i<5;i++)if(s_clients[i].used&&s_clients[i].fd==fd)clear_client(&s_clients[i]);
    xSemaphoreGive(s_lock);
}
typedef struct {const keyvalet_admin_challenge_t *challenge;keyvalet_admin_operation_t *bridge;bool consumed;} effect_t;
static bool bridge_verify(const char *canonical,size_t length,const char signature[129],void *opaque){
    effect_t *effect=opaque;char intended[768];int n=keyvalet_admin_canonical(effect->bridge,intended,sizeof(intended));
    return effect->consumed&&n>0&&(size_t)n==length&&!memcmp(canonical,intended,length)&&!strcmp(signature,effect->bridge->signature);
}
static bool bind_verify(const uint8_t epoch[16],const uint8_t digest[32],uint64_t produced,uint64_t ack,void *opaque){
    effect_t *effect=opaque;const uint8_t *p=effect->challenge->payload;
    return effect->consumed&&!memcmp(epoch,p+40,16)&&produced==keyvalet_admin_le(p+56,8)&&ack==keyvalet_admin_le(p+64,8)&&!memcmp(digest,p+80,32);
}
static bool enable_prerequisites(const keyvalet_admin_challenge_t *c){
    if(c->action!=KV_ADMIN_ENABLED||!c->payload[40])return true;
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    return false;
#else
    keyvalet_journal_stats_t journal;
    return c->lifecycle.state==KEYVALET_LC_ENROLLED&&!c->lifecycle.successor_present&&keyvalet_maintenance_operational_safe()&&keyvalet_security_is_available()&&keyvalet_settings_healthy()&&keyvalet_settings_channels_approved()&&
        keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.history_healthy&&keyvalet_history_bound(&journal.history)&&journal.health!=KEYVALET_JOURNAL_UNAVAILABLE;
#endif
}
static esp_err_t apply(const keyvalet_admin_challenge_t *c,const cJSON *proof,const char *id){
    if(KV_ADMIN_MAINTENANCE(c->action))return keyvalet_maintenance_apply(c,proof,id);
    if(c->action==KV_ADMIN_ENABLED||(c->action>=KV_ADMIN_STAGE&&c->action<=KV_ADMIN_DEAUTHORIZE)){keyvalet_lifecycle_t target;if(!keyvalet_admin_lifecycle_target(c,id,&target))return ESP_ERR_INVALID_ARG;
        if(!enable_prerequisites(c))return ESP_ERR_NOT_ALLOWED;
        esp_err_t e=keyvalet_device_maintenance_begin();if(e!=ESP_OK)return e;
        keyvalet_readiness_service_revoke();(void)keyvalet_status_led_set_automatic(keyvalet_hardware_profile(),false);
        e=keyvalet_security_admin_cas(&c->lifecycle,&target,id);keyvalet_device_maintenance_end();return e;
    }
    keyvalet_admin_operation_t operation={.authority_epoch=c->lifecycle.authority_epoch};
    strcpy(operation.uid,c->lifecycle.uid);strcpy(operation.operation_id,id);strcpy(operation.nonce,c->challenge);
    keyvalet_admin_hex(c->lifecycle.installation,32,operation.installation);keyvalet_admin_hex(c->lifecycle.lifecycle_epoch,16,operation.lifecycle_epoch);keyvalet_admin_hex(c->lifecycle.active_fingerprint,32,operation.authority_fingerprint);
    keyvalet_protocol_number(proof,"issued_at",&operation.issued_at);keyvalet_protocol_number(proof,"expires_at",&operation.expires_at);strcpy(operation.signature,keyvalet_protocol_string(proof,"signature"));
    effect_t effect={.challenge=c,.bridge=&operation,.consumed=true};
    if(c->action==KV_ADMIN_CONFIG){if(!keyvalet_settings_v5_decode(c->payload+40,48,&operation.settings))return ESP_ERR_INVALID_ARG;operation.expected_revision=operation.settings.revision;return keyvalet_device_configure(&operation,bridge_verify,&effect);}
    if(c->action==KV_ADMIN_BIND)return c->lifecycle.enabled?ESP_ERR_NOT_ALLOWED:keyvalet_journal_bind_epoch(c->payload+40,keyvalet_admin_le(c->payload+56,8),bind_verify,&effect);
    if(c->action==KV_ADMIN_ACK){keyvalet_journal_stats_t current;if(keyvalet_journal_get_stats(&current)!=ESP_OK||!current.history_healthy||current.history.ack!=keyvalet_admin_le(c->payload+56,8))return ESP_ERR_INVALID_STATE;
        operation.ack=true;operation.cursor=keyvalet_admin_le(c->payload+64,8);keyvalet_admin_hex(c->payload+40,16,operation.journal_epoch);return keyvalet_journal_ack_v2(&operation,bridge_verify,&effect);}
    return ESP_ERR_NOT_ALLOWED;
}
static int result(char *out,size_t size,const char *request,const char *operation,bool accepted,const char *code,const keyvalet_admin_log_t *record){
    char evidence[768]="";
    if(record&&record->snapshot_length){
        char signature[129],nonce[65],hash[65];
        memcpy(s_receipt.bytes,record->snapshot,record->snapshot_length);
        s_receipt.length=record->snapshot_length;
        s_receipt.deadline=esp_timer_get_time()+KEYVALET_SNAPSHOT_TTL_US;
        keyvalet_admin_hex(record->snapshot_hash,32,hash);
        keyvalet_admin_hex(record->signature,64,signature);keyvalet_admin_hex(record->payload,32,nonce);
        snprintf(evidence,sizeof(evidence),",\"snapshot_id\":\"%s\",\"snapshot_sha256\":\"%s\",\"snapshot_bytes\":%u,\"snapshot_expires_in_s\":30,\"backend_nonce\":\"%s\",\"receipt_signature\":\"%s\",\"durable_sequence\":\"%" PRIu64 "\"",s_receipt.id,hash,(unsigned)s_receipt.length,nonce,signature,record->sequence);
    }
    return snprintf(out,size,"{\"type\":\"admin_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"operation_id\":\"%s\",\"accepted\":%s,\"code\":\"%s\"%s}",request,operation,accepted?"true":"false",code,evidence);
}
static int handle(int fd,const char *json,size_t length,const char *boot,const char *session,bool usb,bool physical,char *out,size_t size){
    cJSON *r=keyvalet_protocol_parse(json,length);const char *type=keyvalet_protocol_string(r,"type"),*request=keyvalet_protocol_string(r,"request_id");
    if(!keyvalet_protocol_hex(request,16))request="";
    const char *code="MALFORMED";char opid[33]="";int n=0;
    if(keyvalet_release_blocked()){code="RELEASE_GATE_ACTIVE";goto rejected;}
    admin_client_t *client=NULL;unsigned start=usb?4:0,end=usb?5:4;
    for(unsigned i=start;i<end;i++)if(s_clients[i].used&&s_clients[i].fd==fd){client=&s_clients[i];break;}
    if(!client)for(unsigned i=start;i<end;i++)if(!s_clients[i].used){client=&s_clients[i];break;}
    if(!client){code="CLIENT_LIMIT";goto rejected;}
    if(client->used&&strcmp(client->session,session))clear_client(client);
    if(!client->used){client->used=true;client->fd=fd;strcpy(client->session,session);}
    if(!type||!request[0])goto rejected;
    int64_t version;if(!keyvalet_protocol_number(r,"protocol_version",&version)||version!=1)goto rejected;
    int64_t now=esp_timer_get_time(),utc;keyvalet_lifecycle_t lc;
    /* Owned result reads remain possible after their deauthorization result. */
    if(!strcmp(type,"admin_read")||!strcmp(type,"admin_receipt_release")){
        bool release=!strcmp(type,"admin_receipt_release");
        const char *const fields[]={"type","protocol_version","request_id","operation_id","snapshot_id","offset","length"};
        const char *operation=keyvalet_protocol_string(r,"operation_id"),*snapshot=keyvalet_protocol_string(r,"snapshot_id");
        if(!keyvalet_protocol_fields(r,fields,release?5:7)||!keyvalet_protocol_hex(operation,16)||!keyvalet_protocol_hex(snapshot,16))goto rejected;
        expire_receipt(now);
        if(!s_receipt.length||strcmp(snapshot,s_receipt.id)){code="SNAPSHOT_EXPIRED_OR_UNKNOWN";goto rejected;}
        if(strcmp(session,s_receipt.session)||strcmp(operation,s_receipt.operation)){code="NOT_AUTHORIZED";goto rejected;}
        if(release){
            memset(&s_receipt,0,sizeof(s_receipt));
            n=snprintf(out,size,"{\"type\":\"admin_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"accepted\":true,\"code\":\"RELEASED\"}",request,operation,snapshot);
            goto done;
        }
        int64_t offset,count;char hex[1025];
        if(!keyvalet_protocol_number(r,"offset",&offset)||!keyvalet_protocol_number(r,"length",&count)||count<1||count>KEYVALET_DIAGNOSTIC_CHUNK)goto rejected;
        if((uint64_t)offset>s_receipt.length||(size_t)count>s_receipt.length-(size_t)offset){code="INVALID_RANGE";goto rejected;}
        keyvalet_admin_hex((const uint8_t*)s_receipt.bytes+offset,(size_t)count,hex);
        n=snprintf(out,size,"{\"type\":\"admin_chunk\",\"protocol_version\":1,\"request_id\":\"%s\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"offset\":%u,\"hex\":\"%s\"}",request,operation,snapshot,(unsigned)offset,hex);goto done;
    }
    if(!keyvalet_security_lifecycle_get(&lc)){code="TRUST_UNAVAILABLE";goto rejected;}
    if(!keyvalet_time_get_utc(&utc)){code="CLOCK_REQUIRED";goto rejected;}
    if(!strcmp(type,"admin_begin")){
        if(now<client->next_begin){code="RATE_LIMITED";goto rejected;}client->next_begin=now+1000000;
        code=keyvalet_admin_begin(&client->challenge,r,&lc,boot,session,now,esp_fill_random);
        if(!strcmp(code,"CHALLENGE")){n=keyvalet_admin_challenge_json(&client->challenge,out,size);goto done;}goto rejected;
    }
    uint8_t generation[32];bool lease=keyvalet_admin_lifecycle_hash(&lc,generation)&&client->lease_deadline>now&&client->lease_expires>utc&&!memcmp(generation,client->lease_generation,32);
    if(!strcmp(type,"admin_maintenance_manifest")||!strcmp(type,"admin_maintenance_status")||!strcmp(type,"admin_tls_csr")){
        if(usb||!lease){code="MAINTENANCE_AUTHORIZATION_REQUIRED";goto rejected;}
        n=keyvalet_maintenance_read(type,r,out,size);goto done;
    }
    if(!strcmp(type,"admin_maintenance_chunk")||!strcmp(type,"admin_maintenance_finish")){
        if(usb||s_blocked||!keyvalet_admin_store_healthy()){code="TRANSFER_NOT_AUTHORIZED";goto rejected;}
        n=keyvalet_maintenance_transfer(r,session,out,size);goto done;
    }
    if(!strcmp(type,"admin_diagnostics_release")){
        const char *const fields[]={"type","protocol_version","request_id","snapshot_id"};
        if(!lease){code="MAINTENANCE_AUTHORIZATION_REQUIRED";goto rejected;}
        if(!keyvalet_protocol_fields(r,fields,4))goto rejected;
        const char *snapshot=keyvalet_protocol_string(r,"snapshot_id");
        char owner[66];snprintf(owner,sizeof(owner),"%s%c%s",session,KEYVALET_MAINTENANCE_OWNER,client->lease_id);
        code=keyvalet_readiness_maintenance_release(owner,snapshot);
        if(strcmp(code,"RELEASED"))goto rejected;
        n=snprintf(out,size,"{\"type\":\"admin_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"accepted\":true,\"code\":\"RELEASED\"}",request,client->lease_id,snapshot);
        goto done;
    }
    if(!strcmp(type,"admin_diagnostics_read")){
        const char *const fields[]={"type","protocol_version","request_id","snapshot_id","offset","length"};int64_t offset,count;
        if(!lease){code="MAINTENANCE_AUTHORIZATION_REQUIRED";goto rejected;}
        if(!keyvalet_protocol_fields(r,fields,6)||!keyvalet_protocol_number(r,"offset",&offset)||!keyvalet_protocol_number(r,"length",&count))goto rejected;
        const char *snapshot_id=keyvalet_protocol_string(r,"snapshot_id");char owner[66],hex[1025];snprintf(owner,sizeof(owner),"%s%c%s",session,KEYVALET_MAINTENANCE_OWNER,client->lease_id);
        code=keyvalet_readiness_maintenance_read(owner,snapshot_id,(size_t)offset,(size_t)count,hex);if(strcmp(code,"OK"))goto rejected;
        n=snprintf(out,size,"{\"type\":\"admin_chunk\",\"protocol_version\":1,\"request_id\":\"%s\",\"snapshot_id\":\"%s\",\"offset\":%u,\"hex\":\"%s\"}",request,snapshot_id,(unsigned)offset,hex);goto done;
    }
    if(!strcmp(type,"admin_diagnostics_begin")){
        const char *const fields[]={"type","protocol_version","request_id"};if(!keyvalet_protocol_fields(r,fields,3))goto rejected;
        if(!lease){code="MAINTENANCE_AUTHORIZATION_REQUIRED";goto rejected;}
        char owner[66];snprintf(owner,sizeof(owner),"%s%c%s",session,KEYVALET_MAINTENANCE_OWNER,client->lease_id);keyvalet_snapshot_info_t info;
        code=keyvalet_readiness_maintenance_snapshot(owner,&info);if(strcmp(code,"OK"))goto rejected;
        n=snprintf(out,size,"{\"type\":\"admin_diagnostics_snapshot\",\"protocol_version\":1,\"request_id\":\"%s\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"snapshot_sha256\":\"%s\",\"snapshot_bytes\":%u}",request,client->lease_id,info.id,info.sha256,(unsigned)info.length);goto done;
    }
    if(strcmp(type,"admin_proof"))goto rejected;
    code=keyvalet_admin_proof(&client->challenge,r,&lc,now,utc,opid,(char[1024]){0});
    if(strcmp(code,"AUTHORIZED"))goto rejected;
    keyvalet_admin_challenge_t *c=&client->challenge;
    if(usb&&(KV_ADMIN_MAINTENANCE(c->action)||c->action==KV_ADMIN_ENABLED||c->action==KV_ADMIN_CONFIG||c->action==KV_ADMIN_BIND||c->action==KV_ADMIN_ACK)){code="USB_OPERATION_NOT_ALLOWED";goto rejected;}
    if(usb&&c->action!=KV_ADMIN_VERIFY&&!physical){code="PHYSICAL_CONFIRMATION_REQUIRED";goto rejected;}
    code=reserve_receipt(session,opid);
    if(strcmp(code,"OK"))goto rejected;
    if(c->action==KV_ADMIN_RELEASE){
        if(!usb||!physical){code="RECOVERY_USB_PHYSICAL_REQUIRED";goto rejected;}
        if(s_blocked||!keyvalet_admin_store_healthy()){code="RECONCILIATION_REQUIRED";goto rejected;}
        code=keyvalet_release_preflight(c);if(strcmp(code,"OK"))goto rejected;
        keyvalet_admin_challenge_t checked=*c;checked.live=true;
        char canonical[1024],checked_id[33];int64_t issued,expires;
        code=keyvalet_admin_proof(&checked,r,&lc,now,utc,checked_id,canonical);
        keyvalet_protocol_number(r,"issued_at",&issued);keyvalet_protocol_number(r,"expires_at",&expires);
        if(strcmp(code,"AUTHORIZED")||keyvalet_security_admin_consume(&lc,opid,c->challenge,
            canonical,keyvalet_protocol_string(r,"signature"),issued,expires)!=ESP_OK){code="AUTHORIZATION_OR_REPLAY_REJECTED";goto rejected;}
        code=keyvalet_release_begin(c,opid);
        n=result(out,size,request,opid,!strcmp(code,"RELEASE_INTENT_DURABLE_REBOOT_REQUIRED"),code,NULL);
        goto done;
    }
    memset(&s_work,0,sizeof(s_work));s_work.action=c->action;s_work.payload_length=c->length;memcpy(s_work.payload,c->payload,c->length);keyvalet_admin_unhex(opid,s_work.operation_id,16);keyvalet_admin_unhex(c->request_id,s_work.request_id,16);
    if(c->action==KV_ADMIN_VERIFY){s_work.outcome=KV_ADMIN_APPLIED;
        if(!sign_result(&s_work,boot)){code="RECEIPT_UNAVAILABLE";goto rejected;}
        if(client->lease_id[0])keyvalet_readiness_maintenance_cleanup(session);
        keyvalet_protocol_number(r,"expires_at",&client->lease_expires);client->lease_deadline=now+(client->lease_expires-utc)*1000000;
        memcpy(client->lease_generation,generation,32);memcpy(client->lease_id,c->challenge,32);client->lease_id[32]=0;
        n=result(out,size,request,opid,true,"VERIFIED",&s_work);goto done;
    }
    if(!keyvalet_admin_store_healthy()||s_blocked){code="RECONCILIATION_REQUIRED";goto rejected;}
    if(!keyvalet_maintenance_action_allowed(c->action)){code="MAINTENANCE_BUSY";goto rejected;}
    if(!enable_prerequisites(c)){code="ENABLE_PREREQUISITES_REQUIRED";goto rejected;}
    if(!state_hash(c->action,s_work.before)||!target_hash(c,opid,s_work.target)){code="INVALID_TARGET";goto rejected;}
    s_work.outcome=KV_ADMIN_PENDING;if(keyvalet_admin_store_save(&s_work,true)!=ESP_OK){code="DURABLE_INTENT_REJECTED";goto rejected;}
    /* The ADMIN mutex serializes ACK, including intent and receipt. A healthy
     * cursor advance changes no READY generation or cabinet authorization. */
    if(c->action!=KV_ADMIN_ACK)s_blocked=true;
    /* Reconstruct canonical proof after validation without reusing the challenge. */
    keyvalet_admin_challenge_t checked=*c;checked.live=true;char canonical[1024],checked_id[33];
    code=keyvalet_admin_proof(&checked,r,&lc,now,utc,checked_id,canonical);
    int64_t issued,expires;keyvalet_protocol_number(r,"issued_at",&issued);keyvalet_protocol_number(r,"expires_at",&expires);
    esp_err_t e=strcmp(code,"AUTHORIZED")?ESP_ERR_NOT_ALLOWED:keyvalet_security_admin_consume(&lc,opid,c->challenge,canonical,keyvalet_protocol_string(r,"signature"),issued,expires);
    if(e==ESP_OK)e=apply(c,r,opid);
    if(e==ESP_ERR_NOT_FINISHED&&c->action==KV_ADMIN_TLS_ACTIVATE){
        /* Durable intent/replay exist. This receipt reports QUEUED uncertainty,
         * not completed activation. Worker stops old listener before selection;
         * subsequent ordinary reconciliation observes the actual selector. */
        s_work.outcome=KV_ADMIN_UNCERTAIN;
        keyvalet_journal_post(KEYVALET_EVENT_MAINTENANCE_OUTCOME,0,c->action,keyvalet_journal_operation(opid),s_work.outcome);
        if(!sign_result(&s_work,boot)){code="RECONCILIATION_REQUIRED";goto rejected;}
        n=result(out,size,request,opid,true,"ACTIVATION_PENDING",&s_work);goto done;
    }
    uint8_t actual[32];bool known=state_hash(c->action,actual);
    s_work.outcome=e==ESP_OK&&known&&!memcmp(actual,s_work.target,32)?KV_ADMIN_APPLIED:known&&!memcmp(actual,s_work.before,32)?KV_ADMIN_REJECTED:KV_ADMIN_UNCERTAIN;
    if(c->action!=KV_ADMIN_ACK || s_work.outcome!=KV_ADMIN_APPLIED ||
       !keyvalet_admin_store_healthy() || !keyvalet_security_is_available()){
        s_blocked=true;
        keyvalet_readiness_service_revoke();(void)keyvalet_status_led_set_automatic(keyvalet_hardware_profile(),false);
    }
    if(!sign_result(&s_work,boot)||keyvalet_admin_store_save(&s_work,false)!=ESP_OK){
        s_blocked=true;code="RECONCILIATION_REQUIRED";goto rejected;
    }
    s_blocked=s_work.outcome==KV_ADMIN_UNCERTAIN;
    /* Preserve the synchronous applied marker. Its legacy prefix is not a
     * join key; ADMIN_OUTCOME adds complete public operation provenance. */
    if(s_work.outcome==KV_ADMIN_APPLIED&&!KV_ADMIN_MAINTENANCE(c->action)){
        int64_t wall=0;bool valid=keyvalet_time_get_utc(&wall);
        if(keyvalet_journal_append_observed(KEYVALET_EVENT_ADMIN_OPERATION,0,c->action,
            (uint64_t)now/1000,wall,valid,keyvalet_admin_le(s_work.operation_id,8),0)!=ESP_OK)
            keyvalet_journal_capture_lost(false);
    }
    keyvalet_journal_post(KV_ADMIN_MAINTENANCE(c->action)?KEYVALET_EVENT_MAINTENANCE_OUTCOME:KEYVALET_EVENT_ADMIN_OUTCOME,
        0,c->action,keyvalet_journal_operation(opid),s_work.outcome);
    if(usb&&physical)keyvalet_journal_post(KEYVALET_EVENT_PHYSICAL_CONFIRMATION,0,2,0,0);
    const char *reason=s_work.outcome==KV_ADMIN_APPLIED?"APPLIED":s_work.outcome==KV_ADMIN_UNCERTAIN?"PERSISTENCE_UNCERTAIN":
        e==ESP_ERR_TIMEOUT?"REPLAY_CLOCK_REQUIRED":e==ESP_ERR_NOT_ALLOWED?"AUTHORIZATION_OR_REPLAY_REJECTED":e==ESP_ERR_INVALID_STATE?"STATE_CONFLICT":"OPERATION_REJECTED";
    n=result(out,size,request,opid,s_work.outcome==KV_ADMIN_APPLIED,reason,&s_work);goto done;
rejected:
    if(s_blocked||!keyvalet_admin_store_healthy()||!keyvalet_security_is_available()){
        keyvalet_readiness_service_revoke();(void)keyvalet_status_led_set_automatic(keyvalet_hardware_profile(),false);
    }
    n=result(out,size,request,opid,false,code,NULL);
done:
    if(!s_receipt.length)memset(&s_receipt,0,sizeof(s_receipt));
    cJSON_Delete(r);return n;
}
bool keyvalet_admin_service_journal_authorized(int fd){
    if(keyvalet_release_blocked())return false;
    char boot[33],session[33];
    if(!s_lock||!keyvalet_readiness_service_binding(fd,boot,session))return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_lifecycle_t lc;uint8_t generation[32];int64_t utc;
    bool allowed=false;
    if(keyvalet_security_lifecycle_get(&lc)&&lc.state!=KEYVALET_LC_DEAUTHORIZED&&
       keyvalet_time_get_utc(&utc)&&keyvalet_admin_lifecycle_hash(&lc,generation)){
        for(unsigned i=0;i<4;i++){
            admin_client_t *c=&s_clients[i];
            if(c->used&&c->fd==fd&&!strcmp(c->session,session)&&
               c->lease_deadline>esp_timer_get_time()&&c->lease_expires>utc&&
               !memcmp(c->lease_generation,generation,32))allowed=true;
        }
    }
    xSemaphoreGive(s_lock);return allowed;
}
int keyvalet_admin_service_handle(int fd,const char *json,size_t length,char *out,size_t capacity){
    char boot[33],session[33];if(!s_lock)return result(out,capacity,"","",false,"SESSION_REQUIRED",NULL);
    xSemaphoreTake(s_lock,portMAX_DELAY);
    int n=keyvalet_readiness_service_binding(fd,boot,session)?
        handle(fd,json,length,boot,session,false,false,out,capacity):
        result(out,capacity,"","",false,"SESSION_REQUIRED",NULL);
    xSemaphoreGive(s_lock);return n;
}
int keyvalet_admin_service_usb(const char *json,size_t length,const char boot[33],const char session[33],bool physical,char *out,size_t capacity){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    if(!s_lock||!keyvalet_protocol_hex(boot,16)||!keyvalet_protocol_hex(session,16))return -1;
    xSemaphoreTake(s_lock,portMAX_DELAY);int n=handle(-83,json,length,boot,session,true,physical,out,capacity);xSemaphoreGive(s_lock);return n;
#else
    (void)json;(void)length;(void)boot;(void)session;(void)physical;return result(out,capacity,"","",false,"RECOVERY_IMAGE_REQUIRED",NULL);
#endif
}

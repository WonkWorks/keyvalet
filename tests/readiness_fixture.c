/* Controlled enabled policy exists only in this host fixture. Production has
 * no policy-enable command. Service/parser/P-256/store/serializer are real. */
#include <assert.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "../main/readiness_service.c"
#include "connectivity_state.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/sha256.h"
static keyvalet_lifecycle_t policy;
/* Isolated READY/diagnostics fixture never dispatches operational commands;
 * the ADMIN integration fixture exercises the actual adapters end-to-end. */
esp_err_t keyvalet_device_operation_begin(void){return ESP_ERR_NOT_ALLOWED;}
void keyvalet_device_operation_end(void){}
esp_err_t keyvalet_device_unlock_reserve(keyvalet_lock_id_t l,bool t,uint32_t s,uint32_t expected){(void)expected;(void)l;(void)t;(void)s;return ESP_ERR_NOT_ALLOWED;}
void keyvalet_device_unlock_cancel(keyvalet_lock_id_t l){(void)l;}
esp_err_t keyvalet_device_unlock_commit_reference(keyvalet_lock_id_t l,uint32_t r){(void)l;(void)r;return ESP_ERR_NOT_ALLOWED;}
esp_err_t keyvalet_security_unlock_v4_consume(const keyvalet_authorization_t *a,const keyvalet_unlock_authorization_payload_t *p){(void)a;(void)p;return ESP_ERR_NOT_ALLOWED;}
esp_err_t keyvalet_journal_append(keyvalet_event_type_t t,uint16_t f,uint32_t d){(void)t;(void)f;(void)d;return ESP_ERR_NOT_ALLOWED;}
static bool trust=true,settings=true,present=true,clock_valid=true,tls_ready=true;
static bool channels_approved=true;
static bool administration_healthy=true;
static bool journal_bound=true,local_health=true,selected_running=true,ota_valid=true;
static unsigned boot_reads,state_reads;
bool keyvalet_admin_service_operational_safe(void){return administration_healthy;}
bool keyvalet_maintenance_operational_safe(void){return true;}
static int64_t utc=1800000000,mono=1000000;
static unsigned random_state=7861,writes;
static mbedtls_ecp_keypair key,other;
static char response[2048],signature[129];
static esp_app_desc_t descriptor={.version="0.6.0-m6-normal"};
void esp_fill_random(void *out,size_t length){uint8_t *p=out;while(length--){random_state^=random_state<<13;random_state^=random_state>>17;random_state^=random_state<<5;*p++=(uint8_t)random_state;}}
static int rng(void *ctx,uint8_t *out,size_t n){(void)ctx;esp_fill_random(out,n);return 0;}
SemaphoreHandle_t xSemaphoreCreateMutex(void){pthread_mutex_t *m=malloc(sizeof(*m));assert(m&&!pthread_mutex_init(m,NULL));return m;}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned t){(void)t;return !pthread_mutex_lock(m);}
int xSemaphoreGive(SemaphoreHandle_t m){return !pthread_mutex_unlock(m);}
bool keyvalet_security_is_available(void){return trust;}
bool keyvalet_settings_healthy(void){return settings;}
bool keyvalet_settings_channels_approved(void){return settings&&channels_approved;}
bool keyvalet_security_lifecycle_get(keyvalet_lifecycle_t *out){if(present)*out=policy;return present;}
bool keyvalet_time_get_utc(int64_t *out){*out=utc;return clock_valid;}
int64_t esp_timer_get_time(void){return mono;}
void keyvalet_tls_status_get(keyvalet_tls_status_t *out){memset(out,0,sizeof(*out));out->ready=tls_ready;}
bool keyvalet_web_server_tls_activation_pending(void){return false;}
const char *keyvalet_tls_device_uid(void){return "keyvalet-001122abcdef";}
const esp_app_desc_t *esp_app_get_description(void){return &descriptor;}
const char *keyvalet_build_identity(void){return "host-enabled-fixture-only";}
const char *keyvalet_build_variant(void){return "production";}
int esp_reset_reason(void){return 3;}
static keyvalet_hardware_profile_t profile={.name="keyvalet-v0.4.2"};
const keyvalet_hardware_profile_t *keyvalet_hardware_profile(void){return &profile;}
esp_err_t keyvalet_settings_get(keyvalet_settings_t *out){memset(out,0,sizeof(*out));out->schema_version=5;out->revision=9;out->channels_approved=channels_approved;return ESP_OK;}
esp_err_t keyvalet_device_status_get(keyvalet_device_status_t *out){
    memset(out,0,sizeof(*out));out->configuration_revision=9;out->sampled_uptime_ms=mono/1000;
    out->ack_healthy=true;out->outputs_known=true;out->inputs_current=true;out->outputs.phase=KEYVALET_LOCK_PHASE_READY;
    out->sensor_enabled[0]=out->sensor_known[0]=out->sensor_open[0]=true;
    out->sensor_monitoring_enabled[0]=out->sensor_alarm_active[0]=out->sensor_alarm_silenced[0]=true;
    out->alarm_reason[0]=4;out->ack_used[0]=2;out->silence_until_ms[0]=mono/1000+30000;
    return ESP_OK;
}
esp_err_t keyvalet_network_status_get(keyvalet_network_status_t *out){memset(out,0,sizeof(*out));out->connected=s_connected;out->available=true;if(s_connected)strcpy(out->ip_address,"192.0.2.28");return ESP_OK;}
esp_err_t keyvalet_tls_public_status_get(keyvalet_tls_public_status_t *out){memset(out,0,sizeof(*out));out->available=out->active=out->ready=out->writable=out->fingerprints_valid=true;out->generation=7;memset(out->spki_sha256,1,32);memset(out->leaf_sha256,2,32);memset(out->chain_sha256,3,32);return ESP_OK;}
esp_err_t keyvalet_journal_get_stats(keyvalet_journal_stats_t *out){memset(out,0,sizeof(*out));out->record_capacity=40960;out->valid_record_count=10;out->oldest_sequence=4;out->latest_sequence=13;out->health=KEYVALET_JOURNAL_HEALTHY;out->history_healthy=true;out->history.epoch[0]=journal_bound?7:0;return ESP_OK;}
esp_err_t keyvalet_journal_sync_get_status(keyvalet_journal_sync_status_t *out){memset(out,0,sizeof(*out));out->acknowledged_sequence=6;return ESP_OK;}
static const esp_partition_t running_partition={0};
bool keyvalet_bootstrap_local_health_confirmed(void){return local_health;}
const esp_partition_t *esp_ota_get_running_partition(void){return &running_partition;}
const esp_partition_t *esp_ota_get_boot_partition(void){boot_reads++;return selected_running?&running_partition:NULL;}
esp_err_t esp_ota_get_state_partition(const esp_partition_t *p,esp_ota_img_states_t *s){(void)p;state_reads++;*s=ota_valid?ESP_OTA_IMG_VALID:ESP_OTA_IMG_PENDING_VERIFY;return ESP_OK;}
esp_err_t esp_partition_get_sha256(const esp_partition_t *p,unsigned char *out){(void)p;memset(out,0xab,32);return ESP_OK;}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *k,void *p,size_t *n){(void)h;(void)k;(void)p;(void)n;return ESP_ERR_NVS_NOT_FOUND;}
esp_err_t nvs_set_blob(nvs_handle_t h,const char *k,const void *p,size_t n){(void)h;(void)k;(void)p;(void)n;writes++;return ESP_FAIL;}
esp_err_t nvs_commit(nvs_handle_t h){(void)h;writes++;return ESP_FAIL;}
static void point(mbedtls_ecp_keypair *k,uint8_t out[65]){size_t n;assert(!mbedtls_ecp_point_write_binary(&k->MBEDTLS_PRIVATE(grp),&k->MBEDTLS_PRIVATE(Q),MBEDTLS_ECP_PF_UNCOMPRESSED,&n,out,65)&&n==65);}
void fixture_reset(void){
    if(!s_lock){assert(keyvalet_readiness_service_init()==ESP_OK);mbedtls_ecp_keypair_init(&key);mbedtls_ecp_keypair_init(&other);assert(!mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,&key,rng,NULL));assert(!mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,&other,rng,NULL));}
    memset(&s_state,0,sizeof(s_state));memset(&s_snapshots,0,sizeof(s_snapshots));
    memset(&policy,0,sizeof(policy));strcpy(policy.uid,keyvalet_tls_device_uid());policy.state=KEYVALET_LC_ENROLLED;
    policy.enabled=true;policy.authority_epoch=2;policy.policy_revision=3;
    memset(policy.installation,1,32);memset(policy.lifecycle_epoch,2,16);memset(policy.transition,3,16);
    point(&key,policy.active_key);assert(!mbedtls_sha256(policy.active_key,65,policy.active_fingerprint,0));
    trust=settings=present=clock_valid=tls_ready=channels_approved=administration_healthy=true;utc=1800000000;mono=1000000;writes=0;
    journal_bound=local_health=selected_running=ota_valid=true;boot_reads=state_reads=0;
    keyvalet_readiness_service_network(true);
}
int fixture_connect(int fd,const char *origin){return keyvalet_readiness_service_connect(fd,origin);}
void fixture_disconnect(int fd){keyvalet_readiness_service_disconnect(fd);}
void fixture_network(int connected){keyvalet_readiness_service_network(connected);}
void fixture_revoke(void){keyvalet_readiness_service_revoke();}
unsigned fixture_count(void){return keyvalet_readiness_service_count();}
void fixture_poll_gate(unsigned gate){
    xSemaphoreTake(s_lock,portMAX_DELAY);
    journal_bound=gate!=1;local_health=gate!=2;selected_running=gate!=3;ota_valid=gate!=4;
    xSemaphoreGive(s_lock);
}
unsigned fixture_boot_reads(void){return boot_reads;}
unsigned fixture_state_reads(void){return state_reads;}
int fixture_authorized(int fd){return keyvalet_readiness_service_authorized(fd);}
unsigned fixture_writes(void){return writes;}
void fixture_advance(int seconds){utc+=seconds;mono+=(int64_t)seconds*1000000;}
void fixture_clock(int seconds){utc+=seconds;}
void fixture_policy(unsigned field){
    switch(field){case 0:policy.enabled=false;break;case 1:present=false;break;case 2:policy.state=KEYVALET_LC_DEAUTHORIZED;policy.enabled=false;memset(policy.active_key,0,65);memset(policy.active_fingerprint,0,32);break;
    case 3:trust=false;break;case 4:settings=false;break;case 5:policy.policy_revision++;break;case 6:policy.authority_epoch++;point(&other,policy.active_key);assert(!mbedtls_sha256(policy.active_key,65,policy.active_fingerprint,0));break;
    case 7:policy.lifecycle_epoch[0]++;break;case 8:clock_valid=false;break;case 9:tls_ready=false;break;case 10:policy.enabled=true;break;case 11:channels_approved=false;break;case 12:administration_healthy=false;break;}
}
const char *fixture_handle(int fd,const char *json){int n=keyvalet_readiness_service_handle(fd,json,strlen(json),response,sizeof(response));assert(n>0&&n<(int)sizeof(response));return response;}
int fixture_exchange(int fd,const char *json,char *out,size_t size){
    return keyvalet_readiness_service_handle(fd,json,strlen(json),out,size);
}
const char *fixture_identity(int fd){assert(keyvalet_readiness_service_identity(fd,"welcome",response,sizeof(response))>0);return response;}
const char *fixture_sign(const char *message,int bad){
    uint8_t hash[32],raw[64];mbedtls_mpi r,s;mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);
    mbedtls_ecp_keypair *k=bad?&other:&key;
    assert(!mbedtls_sha256((const uint8_t*)message,strlen(message),hash,0));
    assert(!mbedtls_ecdsa_sign(&k->MBEDTLS_PRIVATE(grp),&r,&s,&k->MBEDTLS_PRIVATE(d),hash,32,rng,NULL));
    assert(!mbedtls_mpi_write_binary(&r,raw,32)&&!mbedtls_mpi_write_binary(&s,raw+32,32));
    const char *digits="0123456789abcdef";for(unsigned i=0;i<64;i++){signature[i*2]=digits[raw[i]>>4];signature[i*2+1]=digits[raw[i]&15];}signature[128]=0;
    mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);return signature;
}
int fixture_led(unsigned phase){return keyvalet_connectivity_led_on(s_connected,true,true,fixture_count(),phase);}
const char *fixture_disconnected_diagnostics(void){
    xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_ready_environment_t e;environment(&e);assert(capture(&e,0)>0);
    xSemaphoreGive(s_lock);return s_workspace;
}
static unsigned allocations_left;
static void *limited_malloc(size_t size){if(!allocations_left)return NULL;allocations_left--;return malloc(size);}
int fixture_capture_failure(unsigned after){
    xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_ready_environment_t e;environment(&e);allocations_left=after;
    cJSON_Hooks hooks={.malloc_fn=limited_malloc,.free_fn=free};cJSON_InitHooks(&hooks);
    int n=capture(&e,0);cJSON_InitHooks(NULL);xSemaphoreGive(s_lock);return n;
}
int fixture_snapshot_oversize(void){
    keyvalet_diagnostic_snapshot_t *snapshot;
    return !strcmp(keyvalet_diagnostic_create(&s_snapshots,
        "11111111111111111111111111111111:22222222222222222222222222222222",mono,
        s_workspace,8192,esp_fill_random,&snapshot),"MALFORMED");
}

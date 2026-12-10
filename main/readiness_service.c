#include "readiness_service.h"
#include "readiness.h"
#include "device_diagnostics.h"
#include "protocol_json.h"
#include "admin_store.h"
#include "security.h"
#include "build_identity.h"
#include "hardware_profile.h"
#include "time_sync.h"
#include "web_server.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "sdkconfig.h"
#include <stdio.h>
#include <string.h>
#include "maintenance.h"

static SemaphoreHandle_t s_lock;
static keyvalet_readiness_t s_state;
static keyvalet_diagnostic_store_t s_snapshots;
static char s_workspace[KEYVALET_DIAGNOSTIC_MAX];
static bool s_connected;
static size_t s_reported_ready;
bool keyvalet_readiness_service_boot(char boot[33]){
    if(!s_lock||!boot)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);bool ready=s_state.random!=NULL;
    if(ready)strcpy(boot,s_state.boot_id);
    xSemaphoreGive(s_lock);return ready;
}
void keyvalet_readiness_maintenance_release(const char *session){
    if(!s_lock||!session)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_diagnostic_release(&s_snapshots,session);xSemaphoreGive(s_lock);
}
bool keyvalet_readiness_service_binding(int fd,char boot[33],char session[33]){
    if(!s_lock||!boot||!session)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_ready_client_t *c=keyvalet_readiness_client(&s_state,fd);
    bool ok=s_connected&&s_state.random&&c;
    if(ok){strcpy(boot,s_state.boot_id);strcpy(session,c->session_id);}xSemaphoreGive(s_lock);return ok;
}
static void environment(keyvalet_ready_environment_t *e)
{
    memset(e,0,sizeof(*e));e->trust_healthy=keyvalet_security_is_available();
    e->settings_healthy=keyvalet_settings_healthy();e->lifecycle_present=keyvalet_security_lifecycle_get(&e->lifecycle);
    e->channels_approved=keyvalet_settings_channels_approved();
    keyvalet_journal_stats_t journal;
    e->administration_healthy=keyvalet_admin_store_healthy()&&keyvalet_maintenance_operational_safe()&&keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.history_healthy&&keyvalet_history_bound(&journal.history)&&journal.health!=KEYVALET_JOURNAL_UNAVAILABLE;
    e->clock_valid=keyvalet_time_get_utc(&e->utc_s);e->monotonic_us=esp_timer_get_time();
    keyvalet_tls_status_t tls;keyvalet_tls_status_get(&tls);e->connected=s_connected&&tls.ready&&!keyvalet_web_server_tls_activation_pending();
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    e->recovery=true;
#endif
}
static size_t refresh(keyvalet_ready_environment_t *e)
{
    bool previously_ready[KEYVALET_READY_CLIENTS];uint8_t previous_generation[32];
    bool previous_valid=s_state.generation_valid;
    memcpy(previous_generation,s_state.generation,32);
    for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++)previously_ready[i]=s_state.clients[i].ready;
    environment(e);size_t count=keyvalet_readiness_count(&s_state,e);
    if(count!=s_reported_ready){s_reported_ready=count;keyvalet_journal_state(KEYVALET_EVENT_READINESS_STATE,(uint32_t)count,0);}
    if(previous_valid!=s_state.generation_valid||memcmp(previous_generation,s_state.generation,32))
        keyvalet_diagnostic_release(&s_snapshots,NULL);
    else for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++)if(previously_ready[i]&&!s_state.clients[i].ready)
        keyvalet_diagnostic_release(&s_snapshots,s_state.clients[i].session_id);
    return count;
}
esp_err_t keyvalet_readiness_service_init(void)
{
    if(s_lock)return ESP_ERR_INVALID_STATE;
    s_lock=xSemaphoreCreateMutex();return s_lock?ESP_OK:ESP_ERR_NO_MEM;
}
void keyvalet_readiness_service_network(bool connected)
{
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);s_connected=connected;
    /* First Wi-Fi connection guarantees the ESP32-C6 RF entropy source is on. */
    if(connected&&!s_state.random)keyvalet_readiness_init(&s_state,esp_fill_random);
    if(!connected){keyvalet_readiness_revoke(&s_state);keyvalet_diagnostic_release(&s_snapshots,NULL);}
    xSemaphoreGive(s_lock);
}
void keyvalet_readiness_service_revoke(void)
{
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_readiness_revoke(&s_state);keyvalet_diagnostic_release(&s_snapshots,NULL);xSemaphoreGive(s_lock);
}
bool keyvalet_readiness_service_connect(int fd,const char *origin)
{
    if(!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    bool ok=s_connected&&keyvalet_readiness_connect(&s_state,fd,origin);xSemaphoreGive(s_lock);return ok;
}
void keyvalet_readiness_service_disconnect(int fd)
{
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_ready_client_t *c=keyvalet_readiness_client(&s_state,fd);
    if(c)keyvalet_diagnostic_release(&s_snapshots,c->session_id);
    keyvalet_readiness_disconnect(&s_state,fd);xSemaphoreGive(s_lock);
}
size_t keyvalet_readiness_service_count(void)
{
    if(!s_lock)return 0;
    keyvalet_ready_environment_t e;xSemaphoreTake(s_lock,portMAX_DELAY);size_t count=refresh(&e);xSemaphoreGive(s_lock);return count;
}
bool keyvalet_readiness_service_authorized(int fd)
{
    if(!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_ready_environment_t e;refresh(&e);
    keyvalet_ready_client_t *c=keyvalet_readiness_client(&s_state,fd);bool ready=c&&c->ready;
    xSemaphoreGive(s_lock);return ready;
}
int keyvalet_readiness_service_identity(int fd,const char *type,char *out,size_t capacity)
{
    if(!s_lock)return -1;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_ready_client_t *c=keyvalet_readiness_client(&s_state,fd);
    int n=snprintf(out,capacity,"{\"type\":\"%s\",\"protocol_version\":1,\"device_uid\":\"%s\",\"firmware\":\"%s\",\"boot_id\":\"%s\",\"session_id\":\"%s\",\"connection_state\":\"CONNECTED_UNVERIFIED\",\"capabilities\":{\"readiness_v1\":true,\"diagnostics_v1\":true,\"maintenance_diagnostics\":true,\"admin_v1\":true}}",
        type,keyvalet_tls_device_uid(),esp_app_get_description()->version,s_state.boot_id,c?c->session_id:"");
    xSemaphoreGive(s_lock);return n;
}
static int capture(const keyvalet_ready_environment_t *e,size_t ready_count)
{
    keyvalet_diagnostic_sample_t d={0};strcpy(d.uid,keyvalet_tls_device_uid());strcpy(d.boot_id,s_state.boot_id);
    d.hardware=keyvalet_hardware_profile()->name;d.firmware=esp_app_get_description()->version;
    d.build=keyvalet_build_identity();d.variant=keyvalet_build_variant();d.recovery=e->recovery;
    d.uptime_ms=(uint64_t)e->monotonic_us/1000;d.reset_reason=(unsigned)esp_reset_reason();
    d.trust_healthy=e->trust_healthy;d.lifecycle_present=e->lifecycle_present;d.lifecycle=e->lifecycle;
    d.settings_healthy=e->settings_healthy&&keyvalet_settings_get(&d.settings)==ESP_OK;
    d.runtime_valid=keyvalet_device_status_get(&d.runtime)==ESP_OK&&d.settings_healthy&&
        d.runtime.configuration_revision==d.settings.revision;
    d.clock_valid=e->clock_valid;
    d.network_valid=keyvalet_network_status_get(&d.network)==ESP_OK;
    d.tls_valid=keyvalet_tls_public_status_get(&d.tls)==ESP_OK;
    d.journal_valid=keyvalet_journal_get_stats(&d.journal)==ESP_OK;
    d.ack_valid=keyvalet_journal_sync_get_status(&d.ack)==ESP_OK;
    d.app_hash_valid=esp_partition_get_sha256(esp_ota_get_running_partition(),d.app_sha256)==ESP_OK;
    d.ready_clients=ready_count;
    for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++)d.connected_clients+=s_state.clients[i].occupied;
    return keyvalet_device_diagnostics_json(&d,s_workspace,sizeof(s_workspace));
}
const char *keyvalet_readiness_maintenance_snapshot(const char *owner,const char *receipt,size_t length,keyvalet_snapshot_info_t *info){
    if(!s_lock||!info)return "UNAVAILABLE";
    xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_ready_environment_t e;size_t count=refresh(&e);
    if(!receipt){int n=capture(&e,count);if(n<=0){xSemaphoreGive(s_lock);return "UNAVAILABLE";}receipt=s_workspace;length=(size_t)n;}
    keyvalet_diagnostic_snapshot_t *snapshot=NULL;
    const char *code=keyvalet_diagnostic_create(&s_snapshots,owner,e.monotonic_us,receipt,length,esp_fill_random,&snapshot);
    if(snapshot){strcpy(info->id,snapshot->id);strcpy(info->sha256,snapshot->sha256);info->length=snapshot->length;}
    xSemaphoreGive(s_lock);return code;
}
const char *keyvalet_readiness_maintenance_read(const char *owner,const char *id,size_t offset,size_t length,char hex[1025]){
    if(!s_lock||!hex)return "UNAVAILABLE";
    xSemaphoreTake(s_lock,portMAX_DELAY);
    /* Do not refresh READY here: an owned, short-lived final result receipt
     * must remain readable after the mutation that disabled/deauthorized it. */
    const char *bytes;const char *code=keyvalet_diagnostic_read(&s_snapshots,owner,esp_timer_get_time(),id,offset,length,&bytes);
    if(!strcmp(code,"OK")){const char *d="0123456789abcdef";for(size_t i=0;i<length;i++){uint8_t b=bytes[i];hex[i*2]=d[b>>4];hex[i*2+1]=d[b&15];}hex[length*2]=0;}
    xSemaphoreGive(s_lock);return code;
}
int keyvalet_readiness_service_handle(int fd,const char *json,size_t length,char *out,size_t capacity)
{
    if(!s_lock)return -1;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_ready_environment_t e;size_t ready_count=refresh(&e);
    cJSON *root=keyvalet_protocol_parse(json,length);const char *type=keyvalet_protocol_string(root,"type");
    if(!type||strncmp(type,"diagnostics_",12)){
        cJSON_Delete(root);int n=keyvalet_readiness_handle(&s_state,fd,&e,json,length,out,capacity);
        keyvalet_ready_environment_t after;refresh(&after);
        keyvalet_ready_client_t *client=keyvalet_readiness_client(&s_state,fd);
        if(n>0&&(size_t)n<capacity&&strstr(out,"\"code\":\"READY\"")&&(!client||!client->ready))
            n=snprintf(out,capacity,"{\"type\":\"readiness_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"session_id\":\"%s\",\"authorization_id\":\"\",\"accepted\":false,\"code\":\"POLICY_CHANGED\",\"expires_at\":0}",client?client->request_id:"",client?client->session_id:"");
        xSemaphoreGive(s_lock);return n;
    }
    const char *code="MALFORMED",*id=keyvalet_protocol_string(root,"request_id");
    if(!keyvalet_protocol_hex(id,16))id="";
    keyvalet_ready_client_t *c=keyvalet_readiness_client(&s_state,fd);
    int64_t version;
    if(!c||!c->ready){code="NOT_AUTHORIZED";goto failure;}
    if(!id[0]||!keyvalet_protocol_number(root,"protocol_version",&version)||version!=1)goto failure;
    char owner[66];snprintf(owner,sizeof(owner),"%s:%s",c->session_id,c->authorization_id);
    if(!strcmp(type,"diagnostics_begin")){
        const char *const fields[]={"type","protocol_version","request_id"};
        if(!keyvalet_protocol_fields(root,fields,3))goto failure;
        if(e.monotonic_us<c->next_diagnostic){code="RATE_LIMITED";goto failure;}
        c->next_diagnostic=e.monotonic_us+1000000;
        int length=capture(&e,ready_count);if(length<0){code="UNAVAILABLE";goto failure;}
        keyvalet_ready_environment_t after;refresh(&after);
        if(!c->ready){code="NOT_AUTHORIZED";goto failure;}
        keyvalet_diagnostic_snapshot_t *snapshot;
        code=keyvalet_diagnostic_create(&s_snapshots,owner,after.monotonic_us,s_workspace,(size_t)length,esp_fill_random,&snapshot);
        if(strcmp(code,"OK"))goto failure;
        int n=snprintf(out,capacity,"{\"type\":\"diagnostics_snapshot\",\"protocol_version\":1,\"request_id\":\"%s\",\"snapshot_id\":\"%s\",\"sha256\":\"%s\",\"bytes\":%u,\"expires_in_s\":30,\"max_chunk_bytes\":512}",id,snapshot->id,snapshot->sha256,(unsigned)snapshot->length);
        cJSON_Delete(root);xSemaphoreGive(s_lock);return n;
    }
    if(!strcmp(type,"diagnostics_read")){
        const char *const fields[]={"type","protocol_version","request_id","snapshot_id","offset","length"};
        int64_t offset,count;const char *snapshot=keyvalet_protocol_string(root,"snapshot_id"),*bytes;
        if(!keyvalet_protocol_fields(root,fields,6)||!keyvalet_protocol_number(root,"offset",&offset)||!keyvalet_protocol_number(root,"length",&count))goto failure;
        code=keyvalet_diagnostic_read(&s_snapshots,owner,e.monotonic_us,snapshot,(size_t)offset,(size_t)count,&bytes);
        if(strcmp(code,"OK"))goto failure;
        char hex[KEYVALET_DIAGNOSTIC_CHUNK*2+1];const char *digits="0123456789abcdef";
        for(size_t i=0;i<(size_t)count;i++){uint8_t b=bytes[i];hex[i*2]=digits[b>>4];hex[i*2+1]=digits[b&15];}hex[count*2]=0;
        int n=snprintf(out,capacity,"{\"type\":\"diagnostics_chunk\",\"protocol_version\":1,\"request_id\":\"%s\",\"snapshot_id\":\"%s\",\"offset\":%u,\"hex\":\"%s\"}",id,snapshot,(unsigned)offset,hex);
        cJSON_Delete(root);xSemaphoreGive(s_lock);return n;
    }
failure:;
    int n=snprintf(out,capacity,"{\"type\":\"diagnostics_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"accepted\":false,\"code\":\"%s\"}",id,code);
    cJSON_Delete(root);xSemaphoreGive(s_lock);return n;
}

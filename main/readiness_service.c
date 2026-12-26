#include "readiness_service.h"
#include "readiness.h"
#include "device_diagnostics.h"
#include "protocol_json.h"
#include "admin_service.h"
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
#include "device_controller.h"
#include "image_role.h"
#include "bootstrap.h"

static SemaphoreHandle_t s_lock;
static keyvalet_readiness_t s_state;
static size_t refresh(keyvalet_ready_environment_t *);

#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
static bool unlock_context(int fd,const keyvalet_unlock_authorization_payload_t *p){
    keyvalet_ready_environment_t e;refresh(&e);
    keyvalet_ready_client_t *c=keyvalet_readiness_client(&s_state,fd);
    char generation[65],context[65];
    if(!c||!c->ready||!p||!p->device_id||!p->ready_context_sha256||!p->lifecycle_sha256)return false;
    for(unsigned i=0;i<32;i++){
        snprintf(generation+i*2,3,"%02x",s_state.generation[i]);
        snprintf(context+i*2,3,"%02x",c->ready_context_sha256[i]);
    }
    return !strcmp(p->device_id,e.lifecycle.uid)&&!strcmp(p->ready_context_sha256,context)&&
        !strcmp(p->lifecycle_sha256,generation);
}
#endif

esp_err_t keyvalet_readiness_service_unlock(int fd,const keyvalet_authorization_t *a,
    const keyvalet_unlock_authorization_payload_t *p,uint32_t *operation_ref){
    if(!operation_ref)return ESP_ERR_INVALID_ARG;
    *operation_ref=0;
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    (void)fd;(void)a;(void)p;return ESP_ERR_NOT_ALLOWED;
#else
    char valid;
    if(!s_lock||!a||!p||keyvalet_unlock_v4_canonical(&valid,1,p)<0||
       keyvalet_device_operation_begin()!=ESP_OK)return ESP_ERR_NOT_ALLOWED;
    /* Same transition owner as ADMIN configuration/lifecycle changes. READY is
     * locked through final recheck/start, never while waiting for a pulse cutoff. */
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_NOT_ALLOWED;
    bool reserved=false;
    if(!unlock_context(fd,p))goto done;
    uint32_t reference=keyvalet_journal_operation(p->operation_id);
    if(!reference)goto done;
    keyvalet_journal_post(KEYVALET_EVENT_UNLOCK_RECEIVED,0,p->lock+1,reference,0);
    e=keyvalet_device_unlock_reserve(p->lock,p->timeout_present,p->door_open_timeout_s,
                                     p->expected_open_s);
    if(e!=ESP_OK)goto done;
    reserved=true;e=keyvalet_security_unlock_v4_consume(a,p);
    keyvalet_journal_post(KEYVALET_EVENT_UNLOCK_AUTHORIZATION,0,p->lock+1,reference,e==ESP_OK?0:2);
    if(e==ESP_OK)e=keyvalet_journal_append(KEYVALET_EVENT_LOCK_UNLOCK_AUTHORIZED,0,p->lock+1);
    int64_t now;
    if(e==ESP_OK&&(!unlock_context(fd,p)||!keyvalet_time_get_utc(&now)||now>=p->expires_at))e=ESP_ERR_NOT_ALLOWED;
    if(e==ESP_OK)e=keyvalet_device_unlock_commit_reference(p->lock,reference);
    if(e==ESP_OK)*operation_ref=reference;
    if(e!=ESP_OK)keyvalet_journal_post(KEYVALET_EVENT_UNLOCK_REJECTED,0,p->lock+1,reference,3);
done:
    if(reserved&&e!=ESP_OK)keyvalet_device_unlock_cancel(p->lock);
    xSemaphoreGive(s_lock);keyvalet_device_operation_end();return e;
#endif
}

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
void keyvalet_readiness_maintenance_cleanup(const char *session){
    if(!s_lock||!session)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_diagnostic_cleanup(&s_snapshots,session,KEYVALET_MAINTENANCE_OWNER);xSemaphoreGive(s_lock);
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
    /* refresh() callers hold s_lock. Keep these full status snapshots off the
     * 2 KiB connectivity task stack, including while SDK OTA reads are nested.
     * They are overwritten on every refresh, never cached authorization. */
    static keyvalet_journal_stats_t journal;
    static keyvalet_tls_status_t tls;
    memset(e,0,sizeof(*e));e->trust_healthy=keyvalet_security_is_available();
    e->settings_healthy=keyvalet_settings_healthy();e->lifecycle_present=keyvalet_security_lifecycle_get(&e->lifecycle);
    e->channels_approved=keyvalet_settings_channels_approved();
    e->administration_healthy=keyvalet_admin_service_operational_safe()&&keyvalet_maintenance_operational_safe()&&keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.history_healthy&&keyvalet_history_bound(&journal.history)&&journal.health!=KEYVALET_JOURNAL_UNAVAILABLE;
    const esp_partition_t *run=esp_ota_get_running_partition();esp_ota_img_states_t ota;
    e->administration_healthy=e->administration_healthy&&keyvalet_bootstrap_local_health_confirmed()&&
        run&&run==esp_ota_get_boot_partition()&&esp_ota_get_state_partition(run,&ota)==ESP_OK&&ota==ESP_OTA_IMG_VALID;
    e->clock_valid=keyvalet_time_get_utc(&e->utc_s);e->monotonic_us=esp_timer_get_time();
    keyvalet_tls_status_get(&tls);e->connected=s_connected&&tls.ready&&!keyvalet_web_server_tls_activation_pending();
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
        keyvalet_diagnostic_cleanup(&s_snapshots,NULL,0);
    else for(unsigned i=0;i<KEYVALET_READY_CLIENTS;i++)if(previously_ready[i]&&!s_state.clients[i].ready)
        keyvalet_diagnostic_cleanup(&s_snapshots,s_state.clients[i].session_id,KEYVALET_READY_OWNER);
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
    if(!connected){keyvalet_readiness_revoke(&s_state);keyvalet_diagnostic_cleanup(&s_snapshots,NULL,0);}
    xSemaphoreGive(s_lock);
}
void keyvalet_readiness_service_revoke(void)
{
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_readiness_revoke(&s_state);keyvalet_diagnostic_cleanup(&s_snapshots,NULL,0);xSemaphoreGive(s_lock);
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
    if(c)keyvalet_diagnostic_cleanup(&s_snapshots,c->session_id,0);
    keyvalet_readiness_disconnect(&s_state,fd);xSemaphoreGive(s_lock);
}
size_t keyvalet_readiness_service_count(void)
{
    if(!s_lock)return 0;
    /* Private poll scratch, accessed only while s_lock is held. Other service
     * calls retain their invocation-owned environment and the same fresh gates. */
    static keyvalet_ready_environment_t e;
    xSemaphoreTake(s_lock,portMAX_DELAY);size_t count=refresh(&e);xSemaphoreGive(s_lock);return count;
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
    int n=snprintf(out,capacity,"{\"type\":\"%s\",\"protocol_version\":1,\"device_uid\":\"%s\",\"firmware\":\"%s\",\"boot_id\":\"%s\",\"session_id\":\"%s\",\"connection_state\":\"CONNECTED_UNVERIFIED\",\"capabilities\":{\"readiness_v1\":true,\"diagnostics_v1\":true,\"snapshot_release_v1\":true,\"journal_batch_signature_v1\":true,\"ack_preserves_ready_v1\":true,\"maintenance_diagnostics\":true,\"admin_v1\":true,\"unlock_v4\":" KEYVALET_ACTUATION_CAPABLE_JSON ",\"actuation_capable\":" KEYVALET_ACTUATION_CAPABLE_JSON "}}",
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
const char *keyvalet_readiness_maintenance_snapshot(const char *owner,keyvalet_snapshot_info_t *info){
    if(!s_lock||!info)return "UNAVAILABLE";
    xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_ready_environment_t e;size_t count=refresh(&e);
    int length=capture(&e,count);
    if(length<=0){xSemaphoreGive(s_lock);return "UNAVAILABLE";}
    keyvalet_diagnostic_snapshot_t *snapshot=NULL;
    const char *code=keyvalet_diagnostic_create(&s_snapshots,owner,esp_timer_get_time(),s_workspace,(size_t)length,esp_fill_random,&snapshot);
    if(snapshot){strcpy(info->id,snapshot->id);strcpy(info->sha256,snapshot->sha256);info->length=snapshot->length;}
    xSemaphoreGive(s_lock);return code;
}
const char *keyvalet_readiness_maintenance_read(const char *owner,const char *id,size_t offset,size_t length,char hex[1025]){
    if(!s_lock||!hex)return "UNAVAILABLE";
    xSemaphoreTake(s_lock,portMAX_DELAY);
    const char *bytes;const char *code=keyvalet_diagnostic_read(&s_snapshots,owner,esp_timer_get_time(),id,offset,length,&bytes);
    if(!strcmp(code,"OK")){const char *d="0123456789abcdef";for(size_t i=0;i<length;i++){uint8_t b=bytes[i];hex[i*2]=d[b>>4];hex[i*2+1]=d[b&15];}hex[length*2]=0;}
    xSemaphoreGive(s_lock);return code;
}
const char *keyvalet_readiness_maintenance_release(const char *owner,const char *id)
{
    if(!s_lock)return "UNAVAILABLE";
    xSemaphoreTake(s_lock,portMAX_DELAY);
    const char *code=keyvalet_diagnostic_release(&s_snapshots,owner,esp_timer_get_time(),id);
    xSemaphoreGive(s_lock);
    return code;
}
int keyvalet_readiness_service_handle(int fd,const char *json,size_t length,char *out,size_t capacity)
{
    if(!s_lock)return -1;
    xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_ready_environment_t e;size_t ready_count=refresh(&e);
    cJSON *root=keyvalet_protocol_parse(json,length);const char *type=keyvalet_protocol_string(root,"type");
    if(!type||strncmp(type,"diagnostics_",12)){
        keyvalet_ready_client_t *client=keyvalet_readiness_client(&s_state,fd);
        char previous[33]="";
        if(client&&client->ready)strcpy(previous,client->authorization_id);
        cJSON_Delete(root);int n=keyvalet_readiness_handle(&s_state,fd,&e,json,length,out,capacity);
        keyvalet_ready_environment_t after;refresh(&after);
        if(client&&previous[0]&&strcmp(previous,client->authorization_id))
            keyvalet_diagnostic_cleanup(&s_snapshots,client->session_id,KEYVALET_READY_OWNER);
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
    char owner[66];snprintf(owner,sizeof(owner),"%s%c%s",c->session_id,KEYVALET_READY_OWNER,c->authorization_id);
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
    if(!strcmp(type,"diagnostics_release")){
        const char *const fields[]={"type","protocol_version","request_id","snapshot_id"};
        if(!keyvalet_protocol_fields(root,fields,4))goto failure;
        const char *snapshot=keyvalet_protocol_string(root,"snapshot_id");
        code=keyvalet_diagnostic_release(&s_snapshots,owner,e.monotonic_us,snapshot);
        if(strcmp(code,"RELEASED"))goto failure;
        int n=snprintf(out,capacity,"{\"type\":\"diagnostics_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"snapshot_id\":\"%s\",\"accepted\":true,\"code\":\"RELEASED\"}",id,snapshot);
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

#include "device_diagnostics.h"
#include "image_role.h"
#include "cJSON.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
static void hash(cJSON *o,const char *name,const uint8_t *bytes,size_t n){
    char text[65];const char *digits="0123456789abcdef";
    for(size_t i=0;i<n;i++){text[i*2]=digits[bytes[i]>>4];text[i*2+1]=digits[bytes[i]&15];}text[n*2]=0;
    cJSON_AddStringToObject(o,name,text);
}
static void integer(cJSON *o,const char *name,uint64_t n){char text[24];snprintf(text,sizeof(text),"%" PRIu64,n);cJSON_AddStringToObject(o,name,text);}
static cJSON *runtime_json(const keyvalet_diagnostic_sample_t *s)
{
    cJSON *o=cJSON_CreateObject();if(!o)return NULL;
    bool ok=cJSON_AddBoolToObject(o,"available",s->runtime_valid)!=NULL;
    if(s->runtime_valid){
        const keyvalet_device_status_t *d=&s->runtime;
        integer(o,"sampled_uptime_ms",d->sampled_uptime_ms);
        integer(o,"configuration_revision",d->configuration_revision);
        ok=ok&&cJSON_AddBoolToObject(o,"ack_storage_healthy",d->ack_healthy);
        ok=ok&&cJSON_AddBoolToObject(o,"outputs_known",d->outputs_known);
        ok=ok&&cJSON_AddBoolToObject(o,"inputs_current",d->inputs_current);
        if(d->outputs_known){
            ok=ok&&cJSON_AddNumberToObject(o,"arbiter_phase",d->outputs.phase);
            ok=ok&&cJSON_AddNumberToObject(o,"selected_lock",d->outputs.selected+1);
            ok=ok&&cJSON_AddNumberToObject(o,"recovery_remaining_ms",d->outputs.recovery_remaining_ms);
        }
        cJSON *sensors=cJSON_AddArrayToObject(o,"sensors"),*locks=cJSON_AddArrayToObject(o,"locks");
        ok=ok&&sensors&&locks;
        for(unsigned i=0;i<4&&ok;i++){
            cJSON *r=cJSON_CreateObject();if(!r){ok=false;break;}
            if(!cJSON_AddItemToArray(sensors,r)){cJSON_Delete(r);ok=false;break;}
            ok=cJSON_AddNumberToObject(r,"sensor",i+1)&&
                cJSON_AddBoolToObject(r,"enabled",d->sensor_enabled[i])&&
                cJSON_AddBoolToObject(r,"known",d->sensor_known[i])&&
                cJSON_AddStringToObject(r,"state",!d->sensor_known[i]?"UNKNOWN":d->sensor_open[i]?"OPEN":"CLOSED")&&
                cJSON_AddBoolToObject(r,"monitoring",d->sensor_monitoring_enabled[i])&&
                cJSON_AddBoolToObject(r,"alarm_active",d->sensor_alarm_active[i])&&
                cJSON_AddNumberToObject(r,"alarm_reason",d->alarm_reason[i])&&
                cJSON_AddBoolToObject(r,"silenced",d->sensor_alarm_silenced[i])&&
                cJSON_AddNumberToObject(r,"ack_used",d->ack_used[i])&&
                cJSON_AddNumberToObject(r,"ack_remaining",3-d->ack_used[i]);
            integer(r,"silence_until_uptime_ms",d->silence_until_ms[i]>0?(uint64_t)d->silence_until_ms[i]:0);
            ok=ok&&cJSON_GetArraySize(r)==11;
        }
        for(unsigned i=0;i<2&&ok;i++){
            cJSON *r=cJSON_CreateObject();if(!r){ok=false;break;}
            if(!cJSON_AddItemToArray(locks,r)){cJSON_Delete(r);ok=false;break;}
            ok=cJSON_AddNumberToObject(r,"lock",i+1)&&
                cJSON_AddBoolToObject(r,"enabled",d->lock_enabled[i])&&
                cJSON_AddBoolToObject(r,"sensor_required",d->lock_sensor_required[i])&&
                cJSON_AddBoolToObject(r,"guard_active",d->lock_operation_active[i])&&
                cJSON_AddBoolToObject(r,"guard_started",d->guard_started[i]);
            if(d->outputs_known)ok=ok&&cJSON_AddBoolToObject(r,"output_active",d->outputs.active[i]);
            integer(r,"authorized_open_until_uptime_ms",d->authorized_open_until_ms[i]>0?(uint64_t)d->authorized_open_until_ms[i]:0);
            integer(r,"expected_open_until_uptime_ms",d->expected_open_until_ms[i]>0?(uint64_t)d->expected_open_until_ms[i]:0);
            integer(r,"guard_until_uptime_ms",d->guard_until_ms[i]>0?(uint64_t)d->guard_until_ms[i]:0);
            ok=ok&&cJSON_GetArraySize(r)==8+(int)d->outputs_known;
        }
        ok=ok&&cJSON_GetArraySize(o)==8+3*(int)d->outputs_known;
    }
    if(!ok){cJSON_Delete(o);return NULL;}return o;
}
int keyvalet_device_diagnostics_json(const keyvalet_diagnostic_sample_t *s,char *out,size_t capacity)
{
    if(!s||!out||capacity<128||capacity>KEYVALET_DIAGNOSTIC_MAX)return -1;
    cJSON *root=cJSON_CreateObject();if(!root)return -1;
    cJSON_AddNumberToObject(root,"protocol_version",1);
    cJSON *runtime=runtime_json(s);
    if(!runtime||!cJSON_AddItemToObject(root,"runtime",runtime)){cJSON_Delete(runtime);cJSON_Delete(root);return -1;}
    cJSON *device=cJSON_AddObjectToObject(root,"device"),*network=cJSON_AddObjectToObject(root,"network"),
        *trust=cJSON_AddObjectToObject(root,"trust"),*tls=cJSON_AddObjectToObject(root,"tls"),
        *hardware=cJSON_AddObjectToObject(root,"hardware"),*wss=cJSON_AddObjectToObject(root,"wss"),
        *journal=cJSON_AddObjectToObject(root,"journal"),*caps=cJSON_AddObjectToObject(root,"capabilities");
    if(!device||!network||!trust||!tls||!hardware||!wss||!journal||!caps){cJSON_Delete(root);return -1;}
    cJSON_AddStringToObject(device,"device_uid",s->uid);cJSON_AddStringToObject(device,"hardware_profile",s->hardware);
    cJSON_AddStringToObject(device,"firmware",s->firmware);cJSON_AddStringToObject(device,"build",s->build);
    cJSON_AddStringToObject(device,"variant",s->variant);cJSON_AddBoolToObject(device,"recovery",s->recovery);
    cJSON_AddStringToObject(device,"boot_id",s->boot_id);integer(device,"uptime_ms",s->uptime_ms);
    cJSON_AddNumberToObject(device,"reset_reason_code",s->reset_reason);
    if(s->app_hash_valid)hash(device,"running_app_sdk_sha256",s->app_sha256,32);
    cJSON_AddBoolToObject(network,"available",s->network_valid&&s->network.available);
    cJSON_AddBoolToObject(network,"connected",s->network_valid&&s->network.connected);
    if(s->network_valid&&s->network.connected)cJSON_AddStringToObject(network,"ipv4",s->network.ip_address);
    else cJSON_AddNullToObject(network,"ipv4");
    cJSON_AddBoolToObject(network,"persistence_uncertain",s->network_valid&&s->network.persistence_uncertain);
    cJSON_AddBoolToObject(network,"clock_valid",s->clock_valid);
    cJSON_AddBoolToObject(trust,"healthy",s->trust_healthy);cJSON_AddBoolToObject(trust,"lifecycle_available",s->lifecycle_present);
    if(s->lifecycle_present){
        cJSON_AddNumberToObject(trust,"lifecycle_state",s->lifecycle.state);
        cJSON_AddBoolToObject(trust,"enabled",s->lifecycle.enabled);
        hash(trust,"authority_sha256",s->lifecycle.active_fingerprint,32);hash(trust,"lifecycle_epoch",s->lifecycle.lifecycle_epoch,16);
        integer(trust,"authority_epoch",s->lifecycle.authority_epoch);integer(trust,"device_policy_revision",s->lifecycle.policy_revision);
    }
    cJSON_AddBoolToObject(tls,"available",s->tls_valid&&s->tls.available);cJSON_AddBoolToObject(tls,"active",s->tls.active);
    cJSON_AddBoolToObject(tls,"ready",s->tls.ready);cJSON_AddBoolToObject(tls,"writable",s->tls.writable);
    cJSON_AddNumberToObject(tls,"generation",s->tls.generation);cJSON_AddBoolToObject(tls,"candidate",s->tls.candidate);
    if(s->tls.candidate){cJSON_AddNumberToObject(tls,"candidate_generation",s->tls.candidate_generation);cJSON_AddBoolToObject(tls,"candidate_has_chain",s->tls.candidate_has_chain);}
    if(s->tls.active){cJSON_AddStringToObject(tls,"hostname",s->tls.hostname);cJSON_AddNumberToObject(tls,"not_before",(double)s->tls.not_before);cJSON_AddNumberToObject(tls,"not_after",(double)s->tls.not_after);}
    if(s->tls.fingerprints_valid){hash(tls,"spki_sha256",s->tls.spki_sha256,32);hash(tls,"leaf_certificate_sha256",s->tls.leaf_sha256,32);hash(tls,"ordered_chain_sha256",s->tls.chain_sha256,32);}
    cJSON_AddBoolToObject(hardware,"settings_healthy",s->settings_healthy);
    bool channels_complete=true;
    if(s->settings_healthy){
        cJSON_AddNumberToObject(hardware,"settings_schema",s->settings.schema_version);integer(hardware,"settings_revision",s->settings.revision);
        cJSON *locks=cJSON_AddObjectToObject(hardware,"locks"),*sensors=cJSON_AddObjectToObject(hardware,"sensors");
        if(!locks||!sensors){cJSON_Delete(root);return -1;}
        for(unsigned i=0;i<2;i++){char name[16];snprintf(name,sizeof(name),"lock_%u",i+1);cJSON *l=cJSON_AddObjectToObject(locks,name);
            if(!l){channels_complete=false;break;}cJSON_AddBoolToObject(l,"enabled",s->settings.lock_enabled[i]);cJSON_AddBoolToObject(l,"sensor_required",s->settings.lock_sensor_required[i]);channels_complete&=cJSON_GetArraySize(l)==2;}
        for(unsigned i=0;i<4;i++){char name[16];snprintf(name,sizeof(name),"sensor_%u",i+1);cJSON *r=cJSON_AddObjectToObject(sensors,name);
            if(!r){channels_complete=false;break;}cJSON_AddBoolToObject(r,"enabled",s->settings.sensor_enabled[i]);cJSON_AddBoolToObject(r,"monitoring_enabled",s->settings.sensor_monitoring_enabled[i]);cJSON_AddStringToObject(r,"configuration_state",s->settings.sensor_enabled[i]?"ENABLED":"DISABLED");channels_complete&=cJSON_GetArraySize(r)==3;}
        channels_complete&=cJSON_GetArraySize(locks)==2&&cJSON_GetArraySize(sensors)==4;
    }
    cJSON_AddBoolToObject(hardware,"actuation_capable",KEYVALET_ACTUATION_CAPABLE);
    bool target_available=false;
    for(unsigned i=0;i<2;i++)target_available|=s->runtime_valid&&s->settings.lock_enabled[i]&&
        !s->runtime.lock_operation_active[i]&&(!s->settings.lock_sensor_required[i]||
        (s->settings.sensor_enabled[i]&&s->runtime.sensor_known[i]&&!s->runtime.sensor_open[i]));
    cJSON_AddBoolToObject(hardware,"actuation_inhibited",!KEYVALET_ACTUATION_CAPABLE||
        !s->trust_healthy||!s->lifecycle_present||s->lifecycle.state!=KEYVALET_LC_ENROLLED||
        !s->lifecycle.enabled||s->lifecycle.successor_present||!s->settings_healthy||
        !s->settings.channels_approved||!s->ready_clients||!s->runtime_valid||
        !s->runtime.inputs_current||!s->runtime.ack_healthy||!s->runtime.outputs_known||
        s->runtime.outputs.phase!=KEYVALET_LOCK_PHASE_READY||!target_available);
    cJSON_AddStringToObject(hardware,"channel_configuration",!s->settings_healthy?"SETTINGS_UNAVAILABLE":s->settings.channels_approved?"APPROVED":"AWAITING_CHANNEL_APPROVAL");
    cJSON_AddNumberToObject(wss,"connected_clients",s->connected_clients);cJSON_AddNumberToObject(wss,"ready_clients",s->ready_clients);
    cJSON_AddNumberToObject(wss,"readiness_protocol_version",1);
    cJSON_AddBoolToObject(journal,"available",s->journal_valid);
    if(s->journal_valid){
        cJSON_AddNumberToObject(journal,"health_code",s->journal.health);
        integer(journal,"earliest_sequence",s->journal.oldest_sequence);integer(journal,"latest_sequence",s->journal.latest_sequence);
        integer(journal,"capacity",s->journal.record_capacity);integer(journal,"occupancy",s->journal.valid_record_count);
        integer(journal,"corrupt_records",s->journal.corrupt_record_count);integer(journal,"gap_count",s->journal.gap_count);
        cJSON_AddBoolToObject(journal,"epoch_bound",keyvalet_history_bound(&s->journal.history));
        hash(journal,"epoch",s->journal.history.epoch,16);
        cJSON_AddBoolToObject(journal,"metadata_healthy",s->journal.history_healthy);
        integer(journal,"queue_capture_loss",s->journal.history.queue_loss);integer(journal,"append_capture_loss",s->journal.history.append_loss);
        cJSON_AddBoolToObject(journal,"degraded_evidence",s->journal.history.degraded);
        cJSON_AddBoolToObject(journal,"loss_counters_durable",s->journal.loss_durable);
        cJSON_AddBoolToObject(journal,"coverage_unknown",s->journal.history.coverage_unknown);
    }
    if(s->ack_valid)integer(journal,"ack_cursor",s->ack.acknowledged_sequence);
    cJSON_AddBoolToObject(caps,"readiness_v1",true);cJSON_AddBoolToObject(caps,"diagnostics_v1",true);
    cJSON_AddBoolToObject(caps,"journal_epoch",true);cJSON_AddBoolToObject(caps,"event_capture_loss",true);
    cJSON_AddBoolToObject(caps,"independent_channel_configuration",true);cJSON_AddBoolToObject(caps,"maintenance_diagnostic_transport",true);
    cJSON_AddBoolToObject(caps,"admin_v1",true);
    cJSON_AddBoolToObject(caps,"operational_diagnostics",!s->recovery);
    cJSON_AddNumberToObject(caps,"event_schema_version",KEYVALET_EVENT_SCHEMA_VERSION);
    cJSON_AddBoolToObject(caps,"maintenance_journal",true);
    /* Allocation failures must not publish a valid-looking partial schema. */
    bool complete=channels_complete&&cJSON_GetArraySize(root)==10&&cJSON_GetArraySize(device)==9+(int)s->app_hash_valid
        &&cJSON_GetArraySize(network)==5&&cJSON_GetArraySize(trust)==2+6*(int)s->lifecycle_present
        &&cJSON_GetArraySize(tls)==6+2*(int)s->tls.candidate+3*(int)s->tls.active+3*(int)s->tls.fingerprints_valid
        &&cJSON_GetArraySize(hardware)==4+4*(int)s->settings_healthy&&cJSON_GetArraySize(wss)==3
        &&cJSON_GetArraySize(journal)==1+15*(int)s->journal_valid+(int)s->ack_valid&&cJSON_GetArraySize(caps)==10;
    int n=complete&&cJSON_PrintPreallocated(root,out,(int)capacity,false)?(int)strlen(out):-1;
    cJSON_Delete(root);return n;
}

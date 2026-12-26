/* Actual lifecycle/READY/P-256/replay/journal/controller/GPIO path. Only SDK
 * peripherals and persistent media use the existing host adapters. */
static unsigned operational_case;
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
static unsigned ack_failure;
static cJSON *advance_ack(void)
{
    keyvalet_journal_stats_t journal;
    CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK && journal.produced_sequence>journal.history.ack);
    uint8_t payload[112];
    common(payload,sizeof(payload));
    memcpy(payload+40,journal.history.epoch,16);
    keyvalet_admin_put(payload+56,journal.history.ack,8);
    keyvalet_admin_put(payload+64,journal.produced_sequence,8);
    memset(payload+80,4,32);
    if(ack_failure){
        disk->ack_target=journal.produced_sequence;
        if(ack_failure==4)receipt_available=false;
        else {fault_key="history_v2";fault_mode=ack_failure;}
    }
    check_ack_ready=!ack_failure;
    cJSON *result=operate(KV_ADMIN_ACK,payload,sizeof(payload),0);
    check_ack_ready=false;
    return result;
}

static void ack_failure_attempt(void)
{
    initialize();
    maintenance_ready();
    operational_ready_fd=11;operational_ready();operational_ready_fd=10;
    cJSON *r=advance_ack();
    code(r,ack_failure==4?"RECONCILIATION_REQUIRED":"PERSISTENCE_UNCERTAIN");
    cJSON_Delete(r);
    CHECK(!keyvalet_admin_service_operational_safe());
    CHECK(!keyvalet_readiness_service_count()&&!keyvalet_status_led_is_on());
    CHECK(!keyvalet_readiness_service_authorized(11)&&!pulse_requests);
}
static void ack_failure_reboot(void)
{
    counter=100;utc+=20;initialize();
    keyvalet_journal_stats_t journal;
    CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK && journal.history_healthy);
    CHECK(journal.history.ack==(ack_failure==1?0:disk->ack_target));
    CHECK(keyvalet_admin_store_latest()->outcome==
          (ack_failure==1?KV_ADMIN_NOT_APPLIED_RECOVERED:KV_ADMIN_APPLIED_RECOVERED));
    CHECK(keyvalet_admin_service_operational_safe()&&!keyvalet_readiness_service_count());
    CHECK(!pulse_requests);
    printf("PASS ACK failure and reboot %u\n",ack_failure);
}
#endif
static void operational_cases(void){
    cell_t *c=find("keyvalet","trust_v1",false);keyvalet_lifecycle_t lc;
    CHECK(c&&keyvalet_lifecycle_decode(c->bytes,c->size,&lc));
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    lc.enabled=true;
#endif
    uint8_t raw[512];CHECK(keyvalet_lifecycle_encode(&lc,raw));seed("keyvalet","trust_v1",raw,512);
    keyvalet_settings_t cfg={.schema_version=5,.revision=1,.default_door_open_timeout_s=90,
        .channels_approved=true,.lock_enabled={false,true},.sensor_enabled={false,true,false,false},
        .lock_sensor_required={true,true},.sensor_monitoring_enabled={false,true,false,false}};
    uint8_t settings[48];CHECK(keyvalet_settings_v5_encode(&cfg,settings));seed("keyvalet","settings",settings,48);
    initialize();CHECK(!gpio[10]&&!gpio[3]);CHECK(keyvalet_journal_start_telemetry()==ESP_OK);
    char welcome[1024];
    CHECK(keyvalet_readiness_service_identity(10,"welcome",welcome,sizeof(welcome))>0);
    CHECK(!strstr(welcome,"unlock_v3"));
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(strstr(welcome,"\"unlock_v4\":false"));
#else
    CHECK(strstr(welcome,"\"unlock_v4\":true"));
#endif
    keyvalet_journal_stats_t journal;CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    uint8_t bind[112];common(bind,112);bind[40]=1;
    keyvalet_admin_put(bind+56,journal.produced_sequence,8);keyvalet_admin_put(bind+64,0,8);
    CHECK(!mbedtls_sha256(disk->flash,8192,bind+80,0));cJSON *r=operate(KV_ADMIN_BIND,bind,112,0);code(r,"APPLIED");finish_result(r,10);
    uint8_t enable[41];common(enable,41);enable[40]=1;r=operate(KV_ADMIN_ENABLED,enable,41,0);code(r,"APPLIED");finish_result(r,10);
#endif
    ++utc;micros+=1000000; /* Existing replay store admits at most one accept/UTC second. */
    uint32_t reference=0;
    char hash[65],context[65],signature[129],text[768];uint8_t digest[32];
    CHECK(keyvalet_security_lifecycle_get(&lc)&&keyvalet_admin_lifecycle_hash(&lc,digest));keyvalet_admin_hex(digest,32,hash);
    memset(context,'1',64);context[64]=0;
    keyvalet_unlock_authorization_payload_t p={.device_id=lc.uid,.lifecycle_sha256=hash,.ready_context_sha256=context,
        .lock=KEYVALET_LOCK_2,.expected_open_s=60,.operation_id="abababababababababababababababab",
        .nonce_hex="abababababababababababababababababababababababababababababababab",
        .issued_at=utc,.expires_at=utc+60};
    CHECK(keyvalet_unlock_v4_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);
    keyvalet_authorization_t a={.operation_id=p.operation_id,.nonce_hex=p.nonce_hex,.issued_at=p.issued_at,
        .expires_at=p.expires_at,.signature_hex=signature};
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK&&!pulse_requests); /* no READY */
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    operational_ready();
    operational_ready_fd=11;operational_ready();operational_ready_fd=10;
    CHECK(strcmp(operational_ready_context[0],operational_ready_context[1]));
    strcpy(context,operational_ready_context[0]);
    CHECK(keyvalet_unlock_v4_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);
#endif
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(keyvalet_security_unlock_v4_consume(&a,&p)==ESP_ERR_NOT_ALLOWED);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);
    CHECK(keyvalet_lock_reserve(&profile,1)!=ESP_OK&&keyvalet_lock_pulse(&profile,1)!=ESP_OK);
    CHECK(keyvalet_lock_pulse_reserved_reference(&profile,1,1)!=ESP_OK&&!gpio[3]&&!gpio[10]);
#else
    CHECK(keyvalet_readiness_service_unlock(11,&a,&p,&reference)!=ESP_OK&&!pulse_requests);
    const char *saved=p.lifecycle_sha256;p.lifecycle_sha256="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);p.lifecycle_sha256=saved;
    saved=p.device_id;p.device_id="keyvalet-001122abcdee";CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);p.device_id=saved;
    saved=p.ready_context_sha256;p.ready_context_sha256="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);p.ready_context_sha256=saved;
    ++utc;micros+=1000000;operational_ready(); /* Same authorization ID, fresh proof. */
    CHECK(strcmp(context,operational_ready_context[0]));
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK); /* Superseded context. */
    strcpy(context,operational_ready_context[0]);CHECK(keyvalet_unlock_v4_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK); /* unknown reed */
    paired_sensor_state(1,true,true,now_ms());CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);
    paired_sensor_state(1,false,false,now_ms());
    sign(1,text,signature);CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK&&!pulse_requests);sign(0,text,signature);
    s_settings.lock_enabled[1]=false;CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);s_settings.lock_enabled[1]=true;
    s_status.ack_healthy=false;CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);s_status.ack_healthy=true;
    s_settings.channels_approved=false;CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);s_settings.channels_approved=true;
    atomic_store(&s_pending_inputs,1);CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);atomic_store(&s_pending_inputs,0);
    atomic_store(&s_input_fault,true);CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK);atomic_store(&s_input_fault,false);
    if(operational_case && operational_case<=10){
        if(operational_case==1)fail_journal=true;
        if(operational_case==2){micros+=61000000;utc+=61;}
        if(operational_case==3){uint8_t off[41];common(off,41);off[40]=0;r=operate(KV_ADMIN_ENABLED,off,41,0);code(r,"APPLIED");finish_result(r,10);}
        if(operational_case==4)CHECK(keyvalet_lock_maintenance_begin()==ESP_OK);
        if(operational_case==5){p.expires_at=utc;a.expires_at=utc;CHECK(keyvalet_unlock_v4_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);}
        if(operational_case==6)fail_pulse_timer=true;
        if(operational_case==7)expire_during_journal=true;
        if(operational_case==8)current_health(false);
        if(operational_case==9)ota_state=ESP_OTA_IMG_PENDING_VERIFY;
        if(operational_case==10)input_during_journal=true;
        CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK&&!pulse_requests&&!gpio[3]&&!gpio[10]);
        printf("PASS operational rejection %u\n",operational_case);return;
    }
    char json[1800];snprintf(json,sizeof(json),
        "{\"type\":\"unlock\",\"protocol_version\":4,\"device_id\":\"%s\",\"action\":\"UNLOCK\",\"lock_id\":\"lock_2\",\"expected_open_s\":60,"
        "\"operation_id\":\"%s\",\"nonce\":\"%s\",\"issued_at\":%" PRId64 ",\"expires_at\":%" PRId64 ",\"signature\":\"%s\","
        "\"lifecycle_sha256\":\"%s\",\"ready_context_sha256\":\"%s\"}",
        p.device_id,p.operation_id,p.nonce_hex,p.issued_at,p.expires_at,signature,p.lifecycle_sha256,p.ready_context_sha256);
    r=keyvalet_protocol_parse(json,strlen(json));CHECK(r);httpd_req_t request={.fd=10};
    cJSON_ReplaceItemInObjectCaseSensitive(r,"protocol_version",cJSON_CreateNumber(2));
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&!request.accepted&&!pulse_requests);
    cJSON_ReplaceItemInObjectCaseSensitive(r,"protocol_version",cJSON_CreateNumber(3));
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&!request.accepted&&!pulse_requests);
    cJSON_ReplaceItemInObjectCaseSensitive(r,"protocol_version",cJSON_CreateNumber(4));
    cJSON_DeleteItemFromObjectCaseSensitive(r,"expected_open_s");
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&!request.accepted&&!pulse_requests);
    const double invalid[]={0,121,-1,1.5,61};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);++i){
        cJSON_AddNumberToObject(r,"expected_open_s",invalid[i]);
        CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&!request.accepted&&!pulse_requests);
        cJSON_DeleteItemFromObjectCaseSensitive(r,"expected_open_s");
    }
    cJSON_AddNumberToObject(r,"expected_open_s",60);
    cJSON_AddStringToObject(r,"device_id",p.device_id); /* Duplicate field. */
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&!request.accepted&&!pulse_requests);cJSON_Delete(r);
    r=keyvalet_protocol_parse(json,strlen(json));CHECK(r);
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&request.accepted&&!strcmp(request.code,"PULSE_STARTED"));cJSON_Delete(r);
    CHECK(request.reference&&request.reference==s_operation_guard[1].operation_ref);
    CHECK(pulse_requests==1&&gpio[3]&&!gpio[10]);
    CHECK(keyvalet_readiness_service_unlock(11,&a,&p,&reference)!=ESP_OK&&
          !reference&&s_operation_guard[1].operation_ref==request.reference);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK&&pulse_requests==1);
    micros+=350000;pulse_timer.callback(pulse_timer.arg);
    CHECK(!gpio[3]&&!gpio[10]);micros+=2000000;pulse_timer.callback(pulse_timer.arg);
    CHECK(s_operation_guard[1].operation_ref==request.reference);
    if(operational_case==0){
        cJSON *ack=advance_ack();code(ack,"APPLIED");finish_result(ack,10);
        CHECK(keyvalet_readiness_service_count()==2&&keyvalet_status_led_is_on());
        CHECK(keyvalet_readiness_service_authorized(10)&&keyvalet_readiness_service_authorized(11));
        CHECK(s_operation_guard[1].operation_ref==request.reference&&pulse_requests==1);
        CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.history.ack>0);
        printf("PASS ACK preserved both READY contexts and active opening allowance\n");
    }
    keyvalet_readiness_service_disconnect(10);
    /* A different READY browser with its own valid command cannot replace
     * this allowance after the shared output has recovered. */
    keyvalet_unlock_authorization_payload_t other=p;
    other.ready_context_sha256=operational_ready_context[1];
    other.operation_id="cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    other.nonce_hex="cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    other.issued_at=++utc;other.expires_at=utc+60;
    char other_signature[129];
    CHECK(keyvalet_unlock_v4_canonical(text,sizeof(text),&other)>0);
    sign(0,text,other_signature);
    keyvalet_authorization_t second={.operation_id=other.operation_id,.nonce_hex=other.nonce_hex,
        .issued_at=other.issued_at,.expires_at=other.expires_at,.signature_hex=other_signature};
    CHECK(keyvalet_readiness_service_unlock(11,&second,&other,&reference)==ESP_ERR_INVALID_STATE);
    CHECK(!reference&&pulse_requests==1&&s_operation_guard[1].operation_ref==request.reference);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p,&reference)!=ESP_OK&&pulse_requests==1);
    CHECK(keyvalet_security_unlock_v4_consume(&a,&p)!=ESP_OK); /* durable replay independent of controller */
    CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.produced_sequence);
    keyvalet_journal_record_t recent[8];size_t count=0;bool durable=false,started=false,completed=false;
    CHECK(keyvalet_journal_read_recent(recent,8,&count)==ESP_OK);
    for(size_t i=0;i<count;i++)if(recent[i].type==KEYVALET_EVENT_LOCK_UNLOCK_AUTHORIZED){CHECK(recent[i].detail==2);durable=true;}
    for(unsigned i=0;i<telemetry_count;i++){
        if(telemetry[i].type==KEYVALET_EVENT_ACTUATOR_STARTED){CHECK(telemetry[i].detail==2&&telemetry[i].metadata[8]==(350&255)&&telemetry[i].metadata[9]==(350>>8));started=true;}
        if(telemetry[i].type==KEYVALET_EVENT_ACTUATOR_COMPLETED){CHECK(telemetry[i].detail==2);completed=true;}
    }
    CHECK(durable&&started&&completed);
    if(operational_case==11){
        CHECK(keyvalet_readiness_service_connect(10,"https://staff.example.com"));
        uint8_t off[41];common(off,41);off[40]=0;
        r=operate(KV_ADMIN_ENABLED,off,41,0);code(r,"APPLIED");finish_result(r,10);
        CHECK(!s_operation_guard[1].reserved&&!s_operation_guard[1].operation_ref);
        paired_sensor_state(1,true,false,now_ms());
        CHECK(s_status.sensor_unexpected_open[1]&&s_status.sensor_alarm_active[1]);
        return;
    }
    if(operational_case==12)return; /* Reboot with an unexpired opening allowance. */
    if(operational_case==13){
        micros+=60000000;
        update_timers(now_ms());
        CHECK(keyvalet_journal_read_recent(recent,8,&count)==ESP_OK&&count);
        CHECK(recent[count-1].type==KEYVALET_EVENT_UNLOCK_NO_OPEN&&
              keyvalet_admin_le(recent[count-1].metadata,8)==request.reference);
        CHECK(!s_status.lock_operation_active[1]&&!s_status.sensor_alarm_active[1]);
        return;
    }
    micros+=30000000;
    paired_sensor_state(1,true,false,now_ms());
    CHECK(keyvalet_journal_read_recent(recent,8,&count)==ESP_OK&&count);
    const keyvalet_journal_record_t *edge=&recent[count-1];
    CHECK(edge->type==KEYVALET_EVENT_SENSOR_OPEN&&edge->detail==2&&
          (edge->flags&KEYVALET_EVENT_FLAG_OPEN_EXPECTED)&&
          keyvalet_admin_le(edge->metadata+8,4)==request.reference);
    CHECK(!s_status.sensor_unexpected_open[1]&&!s_operation_guard[1].deadline_ms);
#endif
    CHECK(!gpio[3]&&!gpio[10]);printf("PASS operational V4 lifecycle/READY/Lock2/Recovery: %u checks\n",checks);
}

#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
static void operational_reboot(void)
{
    initialize();
    CHECK(!s_operation_guard[1].reserved&&!s_status.sensor_known[1]);
    CHECK(keyvalet_journal_append(KEYVALET_EVENT_DEVICE_BOOT,0,0)==ESP_OK);
    paired_sensor_state(1,true,true,now_ms());
    CHECK(s_status.sensor_unexpected_open[1]&&s_status.sensor_alarm_active[1]);
    paired_sensor_state(1,false,false,now_ms());
    paired_sensor_state(1,true,false,now_ms());
    CHECK(s_status.sensor_unexpected_open[1]&&!pulse_requests);
    keyvalet_journal_record_t recent[8];size_t count=0;
    CHECK(keyvalet_journal_read_recent(recent,8,&count)==ESP_OK&&count>=2);
    CHECK(recent[count-2].type==KEYVALET_EVENT_SENSOR_OPEN&&
          (recent[count-2].flags&KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED)&&
          !keyvalet_admin_le(recent[count-2].metadata+8,4));
    CHECK(recent[count-1].type==KEYVALET_EVENT_SENSOR_UNEXPECTED_OPEN);
    puts("PASS V4 reboot: no restored authority, open baseline and reopen remain urgent");
}
#endif

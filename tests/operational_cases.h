/* Actual lifecycle/READY/P-256/replay/journal/controller/GPIO path. Only SDK
 * peripherals and persistent media use the existing host adapters. */
static unsigned operational_case;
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
    keyvalet_journal_stats_t journal;CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    uint8_t bind[112];common(bind,112);bind[40]=1;
    keyvalet_admin_put(bind+56,journal.produced_sequence,8);keyvalet_admin_put(bind+64,0,8);
    CHECK(!mbedtls_sha256(disk->flash,8192,bind+80,0));cJSON *r=operate(KV_ADMIN_BIND,bind,112,0);code(r,"APPLIED");cJSON_Delete(r);
    uint8_t enable[41];common(enable,41);enable[40]=1;r=operate(KV_ADMIN_ENABLED,enable,41,0);code(r,"APPLIED");cJSON_Delete(r);
#endif
    ++utc;micros+=1000000; /* Existing replay store admits at most one accept/UTC second. */
    char hash[65],context[65],signature[129],text[768];uint8_t digest[32];
    CHECK(keyvalet_security_lifecycle_get(&lc)&&keyvalet_admin_lifecycle_hash(&lc,digest));keyvalet_admin_hex(digest,32,hash);
    memset(context,'1',64);context[64]=0;
    keyvalet_unlock_authorization_payload_t p={.device_id=lc.uid,.lifecycle_sha256=hash,.ready_context_sha256=context,
        .lock=KEYVALET_LOCK_2,.operation_id="abababababababababababababababab",
        .nonce_hex="abababababababababababababababababababababababababababababababab",
        .issued_at=utc,.expires_at=utc+60};
    CHECK(keyvalet_unlock_v3_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);
    keyvalet_authorization_t a={.operation_id=p.operation_id,.nonce_hex=p.nonce_hex,.issued_at=p.issued_at,
        .expires_at=p.expires_at,.signature_hex=signature};
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK&&!pulse_requests); /* no READY */
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    operational_ready();
    operational_ready_fd=11;operational_ready();operational_ready_fd=10;
    CHECK(strcmp(operational_ready_context[0],operational_ready_context[1]));
    strcpy(context,operational_ready_context[0]);
    CHECK(keyvalet_unlock_v3_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);
#endif
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(keyvalet_security_unlock_v3_consume(&a,&p)==ESP_ERR_NOT_ALLOWED);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);
    CHECK(keyvalet_lock_reserve(&profile,1)!=ESP_OK&&keyvalet_lock_pulse(&profile,1)!=ESP_OK);
    CHECK(keyvalet_lock_pulse_reserved_reference(&profile,1,1)!=ESP_OK&&!gpio[3]&&!gpio[10]);
#else
    CHECK(keyvalet_readiness_service_unlock(11,&a,&p)!=ESP_OK&&!pulse_requests);
    const char *saved=p.lifecycle_sha256;p.lifecycle_sha256="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);p.lifecycle_sha256=saved;
    saved=p.device_id;p.device_id="keyvalet-001122abcdee";CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);p.device_id=saved;
    saved=p.ready_context_sha256;p.ready_context_sha256="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);p.ready_context_sha256=saved;
    ++utc;micros+=1000000;operational_ready(); /* Same authorization ID, fresh proof. */
    CHECK(strcmp(context,operational_ready_context[0]));
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK); /* Superseded context. */
    strcpy(context,operational_ready_context[0]);CHECK(keyvalet_unlock_v3_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK); /* unknown reed */
    paired_sensor_state(1,true,true,now_ms());CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);
    paired_sensor_state(1,false,false,now_ms());
    sign(1,text,signature);CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK&&!pulse_requests);sign(0,text,signature);
    s_settings.lock_enabled[1]=false;CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);s_settings.lock_enabled[1]=true;
    s_status.ack_healthy=false;CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);s_status.ack_healthy=true;
    s_settings.channels_approved=false;CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);s_settings.channels_approved=true;
    atomic_store(&s_pending_inputs,1);CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);atomic_store(&s_pending_inputs,0);
    atomic_store(&s_input_fault,true);CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK);atomic_store(&s_input_fault,false);
    if(operational_case){
        if(operational_case==1)fail_journal=true;
        if(operational_case==2){micros+=61000000;utc+=61;}
        if(operational_case==3){uint8_t off[41];common(off,41);off[40]=0;r=operate(KV_ADMIN_ENABLED,off,41,0);code(r,"APPLIED");cJSON_Delete(r);}
        if(operational_case==4)CHECK(keyvalet_lock_maintenance_begin()==ESP_OK);
        if(operational_case==5){p.expires_at=utc;a.expires_at=utc;CHECK(keyvalet_unlock_v3_canonical(text,sizeof(text),&p)>0);sign(0,text,signature);}
        if(operational_case==6)fail_pulse_timer=true;
        if(operational_case==7)expire_during_journal=true;
        if(operational_case==8)current_health(false);
        if(operational_case==9)ota_state=ESP_OTA_IMG_PENDING_VERIFY;
        if(operational_case==10)input_during_journal=true;
        CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK&&!pulse_requests&&!gpio[3]&&!gpio[10]);
        printf("PASS operational rejection %u\n",operational_case);return;
    }
    char json[1800];snprintf(json,sizeof(json),
        "{\"type\":\"unlock\",\"protocol_version\":3,\"device_id\":\"%s\",\"action\":\"UNLOCK\",\"lock_id\":\"lock_2\","
        "\"operation_id\":\"%s\",\"nonce\":\"%s\",\"issued_at\":%" PRId64 ",\"expires_at\":%" PRId64 ",\"signature\":\"%s\","
        "\"lifecycle_sha256\":\"%s\",\"ready_context_sha256\":\"%s\"}",
        p.device_id,p.operation_id,p.nonce_hex,p.issued_at,p.expires_at,signature,p.lifecycle_sha256,p.ready_context_sha256);
    r=cJSON_Parse(json);CHECK(r);httpd_req_t request={.fd=10};
    cJSON_ReplaceItemInObjectCaseSensitive(r,"protocol_version",cJSON_CreateNumber(2));
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&!request.accepted&&!pulse_requests);
    cJSON_ReplaceItemInObjectCaseSensitive(r,"protocol_version",cJSON_CreateNumber(3));
    cJSON_AddStringToObject(r,"device_id",p.device_id); /* Duplicate field. */
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&!request.accepted&&!pulse_requests);cJSON_Delete(r);
    r=cJSON_Parse(json);CHECK(r);
    CHECK(handle_targeted_unlock(&request,r)==ESP_OK&&request.accepted&&!strcmp(request.code,"PULSE_STARTED"));cJSON_Delete(r);
    CHECK(pulse_requests==1&&gpio[3]&&!gpio[10]);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK&&pulse_requests==1);
    keyvalet_readiness_service_disconnect(10);micros+=350000;pulse_timer.callback(pulse_timer.arg);
    CHECK(!gpio[3]&&!gpio[10]);micros+=2000000;pulse_timer.callback(pulse_timer.arg);
    CHECK(keyvalet_readiness_service_unlock(10,&a,&p)!=ESP_OK&&pulse_requests==1);
    CHECK(keyvalet_security_unlock_v3_consume(&a,&p)!=ESP_OK); /* durable replay independent of controller */
    CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.produced_sequence);
    keyvalet_journal_record_t recent[8];size_t count=0;bool durable=false,started=false,completed=false;
    CHECK(keyvalet_journal_read_recent(recent,8,&count)==ESP_OK);
    for(size_t i=0;i<count;i++)if(recent[i].type==KEYVALET_EVENT_LOCK_UNLOCK_AUTHORIZED){CHECK(recent[i].detail==2);durable=true;}
    for(unsigned i=0;i<telemetry_count;i++){
        if(telemetry[i].type==KEYVALET_EVENT_ACTUATOR_STARTED){CHECK(telemetry[i].detail==2&&telemetry[i].metadata[8]==(350&255)&&telemetry[i].metadata[9]==(350>>8));started=true;}
        if(telemetry[i].type==KEYVALET_EVENT_ACTUATOR_COMPLETED){CHECK(telemetry[i].detail==2);completed=true;}
    }
    CHECK(durable&&started&&completed);
#endif
    CHECK(!gpio[3]&&!gpio[10]);printf("PASS operational V3 lifecycle/READY/Lock2/Recovery: %u checks\n",checks);
}

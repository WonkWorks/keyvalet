/* Same production ADMIN/OTA fixture, persisted between independently compiled
 * normal/recovery processes. Only synthetic storage and test scalar keys. */
static void dual_hash(uint8_t out[32]){
    uint8_t text[221];memcpy(text,"KEYVALET-OTA-PAIR-V1\n",21);memcpy(text+21,disk->dual_metadata,200);
    CHECK(!mbedtls_sha256(text,sizeof(text),out,0));
}
static void dual_binding(uint8_t *p,size_t n){common(p,n);memset(p+40,0x77,16);dual_hash(p+56);}
static void dual_result(cJSON *r,const char *expected){code(r,expected);finish_result(r,10);}
static void dual_preserved(void){
    cell_t *trust=find("keyvalet","trust_v1",false);
    CHECK(trust&&!memcmp(trust->bytes,disk->dual_baseline_trust,512));
    CHECK(!memcmp(&disk->tls_model,disk->dual_baseline_tls,sizeof(disk->tls_model)));
    CHECK(!memcmp(disk->flash,disk->dual_baseline_journal,8192));
    /* Corrupt-maintenance inspection intentionally never initializes journal.
     * Raw retained record bytes are still compared above in that case. */
    if(strcmp(dual_step,"corrupt-inspect")){
        keyvalet_journal_stats_t stats;CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK);
        memcpy(dual_epoch,stats.history.epoch,16);cell_t *epoch=find("test_fixture","epoch",false);
        CHECK(epoch&&epoch->size==16&&!memcmp(dual_epoch,epoch->bytes,16));
    }
    cell_t *settings_cell=find("keyvalet","settings",false),*wifi=find("keyvalet_wifi","station",false);
    CHECK(settings_cell&&settings_cell->size==48&&!memcmp(settings_cell->bytes,disk->dual_baseline_settings,48));
    CHECK(wifi&&wifi->size==17&&!memcmp(wifi->bytes,"synthetic-network",17));
    CHECK(!find("kv_release","r0",false)&&!find("kv_release","r1",false));
    CHECK(!gpio[10]&&!gpio[3]);
}
static void dual_setup(void){
    fresh();uint8_t swap[8192];memcpy(swap,disk->apps[0],8192);memcpy(disk->apps[0],disk->apps[1],8192);memcpy(disk->apps[1],swap,8192);
    disk->running=disk->boot=1;disk->states[0]=disk->states[1]=ESP_OTA_IMG_VALID;
    uint8_t marker[32]={'K','V','D','U','A','L','0','1',1,1,7};memcpy(disk->apps[1]+256,marker,32);
    memcpy(disk->dual_normal,disk->apps[1],1024);
    memcpy(disk->dual_recovery,disk->apps[0],1024);marker[8]=2;marker[10]=6;memcpy(disk->dual_recovery+256,marker,32);
    maintenance_manifest(disk->dual_normal_manifest,false,disk->apps[1]);
    maintenance_manifest(disk->dual_recovery_manifest,true,disk->dual_recovery);
    uint8_t *m=disk->dual_metadata;keyvalet_admin_put(m,1024,4);mbedtls_sha256(disk->apps[1],1024,m+4,0);
    mbedtls_sha256(disk->dual_normal_manifest,384,m+36,0);keyvalet_admin_put(m+68,1024,4);
    mbedtls_sha256(disk->dual_recovery,1024,m+72,0);mbedtls_sha256(disk->dual_recovery_manifest,384,m+104,0);
    memcpy(m+136,disk->dual_normal_manifest+28,64);
    memcpy(disk->dual_baseline_trust,find("keyvalet","trust_v1",false)->bytes,512);
    memcpy(disk->dual_baseline_tls,&disk->tls_model,sizeof(disk->tls_model));memcpy(disk->dual_baseline_journal,disk->flash,8192);
    keyvalet_settings_t settings_fixture={.schema_version=5,.revision=1,.default_door_open_timeout_s=90,
        .lock_sensor_required={true,true}};
    CHECK(keyvalet_settings_v5_encode(&settings_fixture,disk->dual_baseline_settings));
    seed("keyvalet","settings",disk->dual_baseline_settings,48);seed("keyvalet_wifi","station","synthetic-network",17);
    initialize();CHECK(keyvalet_journal_append(KEYVALET_EVENT_SENSOR_OPEN,0,1)==ESP_OK);
    keyvalet_journal_stats_t stats;CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK);
    if(strcmp(dual_step,"factory2-init")){
        uint8_t bind[112];common(bind,112);bind[40]=1;keyvalet_admin_put(bind+56,stats.produced_sequence,8);
        mbedtls_sha256(disk->flash,8192,bind+80,0);dual_result(operate(KV_ADMIN_BIND,bind,112,0),"APPLIED");
    }
    CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK);seed("test_fixture","epoch",stats.history.epoch,16);
    memcpy(disk->dual_baseline_journal,disk->flash,8192);
}
static void dual_boot(void){
    unsigned next=disk->boot;
    if(disk->states[next]==ESP_OTA_IMG_PENDING_VERIFY){disk->states[next]=ESP_OTA_IMG_ABORTED;next^=1;CHECK(disk->states[next]==ESP_OTA_IMG_VALID);disk->boot=next;}
    disk->running=next;if(disk->states[next]==ESP_OTA_IMG_NEW)disk->states[next]=ESP_OTA_IMG_PENDING_VERIFY;
}
static void factory2_trial_startup(void){
    /* Real persistent adapters and SDK trial-confirmation function, not the
     * fixture's all-healthy current_health(). RF/TLS/RTOS remain host models;
     * this does not execute app_main or measure the physical task stack. */
    CHECK(!find("kv_release","r0",false)&&!find("kv_release","r1",false));
    CHECK(!find("kv_maintenance","pair0",false)&&!find("kv_maintenance","pair1",false));
    CHECK(!find("keyvalet","alarm_ack_v1",false));
    cell_t *queued=find("kv_maintenance","fw_v1",false);
    CHECK(queued&&queued->size==512&&queued->bytes[6]==3);
    CHECK(disk->states[disk->running]==ESP_OTA_IMG_PENDING_VERIFY);
    CHECK(!keyvalet_bootstrap_local_health_confirmed());
    CHECK(keyvalet_hardware_io_init(&profile)==ESP_OK);
    esp_err_t settings_result=keyvalet_settings_init(),security_result=keyvalet_security_init();
    esp_err_t journal_result=keyvalet_journal_init(),sync_result=keyvalet_journal_sync_init();
    CHECK(keyvalet_device_controller_start(&profile)==ESP_OK);
    esp_err_t apply_result=keyvalet_device_controller_apply_settings();
    CHECK(keyvalet_admin_service_init()==ESP_OK); /* restores queued maintenance */
    keyvalet_settings_t config;keyvalet_lifecycle_t lc;keyvalet_journal_stats_t stats;
    CHECK(keyvalet_settings_get(&config)==ESP_OK&&config.schema_version==5&&config.revision==1&&!config.channels_approved);
    CHECK(keyvalet_security_lifecycle_get(&lc)&&lc.state==KEYVALET_LC_ENROLLED&&!lc.enabled);
    CHECK(keyvalet_journal_get_stats(&stats)==ESP_OK&&!keyvalet_history_bound(&stats.history));
    uint8_t zero_epoch[16]={0};CHECK(!memcmp(stats.history.epoch,zero_epoch,16));
    keyvalet_device_status_t device;CHECK(keyvalet_device_status_get(&device)==ESP_OK&&device.ack_healthy);
    keyvalet_lock_status_t outputs={0};keyvalet_tls_status_t identity;keyvalet_tls_status_get(&identity);
    keyvalet_trial_health_t health={
        .security=security_result==ESP_OK,.replay=security_result==ESP_OK,
        .settings=settings_result==ESP_OK&&keyvalet_settings_healthy(),
        .journal=journal_result==ESP_OK&&stats.health!=KEYVALET_JOURNAL_UNAVAILABLE,
        .tls=identity.available&&identity.active,.controller=apply_result==ESP_OK,
        .compatible=sync_result==ESP_OK&&keyvalet_maintenance_healthy(),
        .outputs_inactive=keyvalet_lock_status_get(&outputs)==ESP_OK&&outputs.phase==KEYVALET_LOCK_PHASE_READY&&!outputs.active[0]&&!outputs.active[1],
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        .recovery=true,
#endif
    };
    CHECK(keyvalet_trial_confirm(&health)==ESP_OK&&keyvalet_bootstrap_local_health_confirmed());
    CHECK(disk->states[disk->running]==ESP_OTA_IMG_VALID&&!boot_selections&&!ota_begin_calls&&!restarts);
    CHECK(!find("keyvalet","alarm_ack_v1",false));
    CHECK(!find("kv_maintenance","pair0",false)&&!find("kv_maintenance","pair1",false));
    dual_preserved();
    printf("PASS Factory2 startup: actual component health, unbound journal, unapproved channels, absent new keys, queued activation -> SDK VALID; identities preserved\n");
}
static void dual_run(void){
    if(!strcmp(dual_step,"init")||!strcmp(dual_step,"factory2-init")){dual_setup();printf("DUAL init\n");return;}
    ++disk->dual_sequence;counter=disk->dual_sequence*1000;utc+=disk->dual_sequence*100;
    if(!strcmp(dual_step,"boot")||!strcmp(dual_step,"factory2-boot")||!strcmp(dual_step,"unconfirmed")){dual_boot();initial_unhealthy=!strcmp(dual_step,"unconfirmed");}
    if(!strcmp(dual_step,"corrupt")){cell_t *c=find("kv_maintenance","pair0",false);CHECK(c);c->bytes[104]^=1;return;}
    if(!strcmp(dual_step,"corrupt-inspect")){
        CHECK(keyvalet_hardware_io_init(&profile)==ESP_OK);CHECK(keyvalet_maintenance_init()!=ESP_OK);
        CHECK(!keyvalet_maintenance_pair_release_allowed());dual_preserved();return;
    }
    if(!strcmp(dual_step,"owner-mismatch")||!strcmp(dual_step,"rotated")){
        cell_t *trust=find("keyvalet","trust_v1",false);keyvalet_lifecycle_t lc;
        CHECK(trust&&keyvalet_lifecycle_decode(trust->bytes,512,&lc));
        if(!strcmp(dual_step,"owner-mismatch"))lc.lifecycle_epoch[0]^=1;
        else{point(1,lc.active_key);mbedtls_sha256(lc.active_key,65,lc.active_fingerprint,0);lc.authority_epoch++;lc.policy_revision++;}
        CHECK(keyvalet_lifecycle_encode(&lc,trust->bytes));
    }
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(disk->running==0);
#else
    CHECK(disk->running==1);
#endif
    if(!strcmp(dual_step,"factory2-boot")){factory2_trial_startup();return;}
    initialize();CHECK(!gpio[10]&&!gpio[3]);
    if(!strcmp(dual_step,"owner-mismatch")){CHECK(!keyvalet_maintenance_pair_release_allowed());return;}
    if(!strcmp(dual_step,"rotated")){CHECK(keyvalet_maintenance_pair_release_allowed());return;}
    uint8_t p[256];cJSON *r;
    if(!strcmp(dual_step,"begin")){
        maintenance_verify();dual_result(maintenance_submit_manifest(disk->dual_normal_manifest),"MANIFEST_INSPECTED_NOT_AUTHORIZED");
        common(p,256);memset(p+40,0x77,16);memcpy(p+56,disk->dual_metadata,200);
        p[60]^=1;dual_result(operate(KV_ADMIN_PAIR_BEGIN,p,256,0),"INVALID_TARGET");p[60]^=1;
        dual_result(operate(KV_ADMIN_PAIR_BEGIN,p,256,1),"INVALID_SIGNATURE");
        dual_result(operate(KV_ADMIN_PAIR_BEGIN,p,256,0),"APPLIED");
        dual_result(send(10,last_proof),"CHALLENGE_USED");CHECK(!keyvalet_maintenance_pair_release_allowed());
    }else if(!strcmp(dual_step,"enter")){
        maintenance_verify();uint8_t manifest[384];maintenance_manifest(manifest,true,disk->apps[0]);
        dual_result(maintenance_submit_manifest(manifest),"MANIFEST_INSPECTED_NOT_AUTHORIZED");maintenance_payload(p,manifest);
        dual_result(operate(KV_ADMIN_FW_RECOVERY,p,156,0),"APPLIED");CHECK(disk->boot==0);
    }else if(!strcmp(dual_step,"legacy-stage")){
        uint8_t target_image[1024];memcpy(target_image,disk->dual_normal,1024);
        maintenance_verify();dual_result(maintenance_submit_manifest(disk->dual_normal_manifest),"MANIFEST_INSPECTED_NOT_AUTHORIZED");
        maintenance_payload(p,disk->dual_normal_manifest);dual_result(operate(KV_ADMIN_FW_STAGE,p,156,0),"APPLIED");
        dual_result(maintenance_chunk_at(target_image,512,0,10),"CHUNK_ACCEPTED");dual_result(maintenance_chunk_at(target_image+512,512,512,10),"CHUNK_ACCEPTED");
        r=maintenance_finish();maintenance_evidence(r,1);cJSON_Delete(r);CHECK(disk->boot==0);
    }else if(!strcmp(dual_step,"legacy-activate")){
        common(p,88);memset(p+40,0x77,16);maintenance_record_digest(p+56);
        dual_result(operate(KV_ADMIN_FW_ACTIVATE,p,88,0),"APPLIED");CHECK(disk->boot==1);
    }else if(!strcmp(dual_step,"stage")||!strcmp(dual_step,"stage-corrupt")){
        maintenance_verify();dual_result(maintenance_submit_manifest(disk->dual_recovery_manifest),"MANIFEST_INSPECTED_NOT_AUTHORIZED");
        maintenance_payload(p,disk->dual_recovery_manifest);dual_hash(p+156);
        p[156]^=1;dual_result(operate(KV_ADMIN_RECOVERY_STAGE,p,188,0),"INVALID_TARGET");p[156]^=1;
        dual_result(operate(KV_ADMIN_RECOVERY_STAGE,p,188,0),"APPLIED");
        dual_result(send(10,last_proof),"CHALLENGE_USED");
        dual_result(maintenance_chunk_at(disk->dual_recovery,512,0,11),"TRANSFER_NOT_AUTHORIZED");
        dual_result(maintenance_chunk_at(disk->dual_recovery,512,0,10),"CHUNK_ACCEPTED");
        dual_result(operate(KV_ADMIN_RECOVERY_STAGE,p,188,0),"APPLIED");CHECK(ota_offset==512&&ota_begin_calls==1);
        uint8_t tail[512];memcpy(tail,disk->dual_recovery+512,512);if(!strcmp(dual_step,"stage-corrupt"))tail[100]^=1;
        dual_result(maintenance_chunk_at(tail,512,512,10),"CHUNK_ACCEPTED");
        r=maintenance_finish();if(!strcmp(dual_step,"stage-corrupt"))code(r,"VALIDATION_OR_PERSISTENCE_FAILED");else maintenance_evidence(r,1);
        cJSON_Delete(r);CHECK(!keyvalet_maintenance_pair_release_allowed());
    }else if(!strcmp(dual_step,"activate")){
        dual_binding(p,120);maintenance_record_digest(p+56);dual_hash(p+88);
        dual_result(operate(KV_ADMIN_RECOVERY_ACTIVATE,p,120,0),"APPLIED");CHECK(disk->boot==0&&disk->running==1);
    }else if(!strcmp(dual_step,"return")){
        dual_binding(p,88);dual_result(operate(KV_ADMIN_PAIR_RETURN,p,88,0),"APPLIED");CHECK(disk->boot==1&&disk->running==0);
    }else if(!strcmp(dual_step,"complete")){
        dual_binding(p,88);dual_result(operate(KV_ADMIN_PAIR_COMPLETE,p,88,0),"APPLIED");CHECK(keyvalet_maintenance_pair_release_allowed());
    }else if(!strcmp(dual_step,"denied")){
        dual_binding(p,88);dual_result(operate(KV_ADMIN_PAIR_COMPLETE,p,88,0),"INVALID_TARGET");
        CHECK(!keyvalet_maintenance_pair_release_allowed());
    }else if(!strcmp(dual_step,"release-blocked")){
        unsigned before=disk->writes;release_gate_fixture=true;dual_binding(p,88);
        dual_result(begin(KV_ADMIN_PAIR_COMPLETE,p,88,10),"RELEASE_GATE_ACTIVE");
        CHECK(keyvalet_maintenance_apply(NULL,NULL,NULL)!=ESP_OK&&disk->writes==before&&!ota_begin_calls);
    }else if(!strcmp(dual_step,"wrong-role")){
        maintenance_verify();dual_result(maintenance_submit_manifest(disk->dual_normal_manifest),"MANIFEST_INSPECTED_NOT_AUTHORIZED");
        maintenance_payload(p,disk->dual_normal_manifest);dual_hash(p+156);
        dual_result(operate(KV_ADMIN_RECOVERY_STAGE,p,188,0),"INVALID_TARGET");CHECK(!ota_begin_calls);
    }else if(!strcmp(dual_step,"inspect")||!strcmp(dual_step,"boot")||!strcmp(dual_step,"unconfirmed")){
        unsigned writes=disk->writes;maintenance_verify();
        r=send(10,"{\"type\":\"admin_maintenance_status\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"kind\":\"pair\",\"verification_nonce\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"operation_id\":\"22222222222222222222222222222222\"}");
        maintenance_evidence(r,3);
        uint8_t raw[1024];size_t count;char public_hex[2049];const char *encoded=str(r,"snapshot_base64");
        CHECK(!mbedtls_base64_decode(raw,sizeof(raw),&count,(const uint8_t*)encoded,strlen(encoded))&&count==1024);
        keyvalet_admin_hex(raw,1024,public_hex);printf("DUAL_STATUS %s\n",public_hex);
        cJSON_Delete(r);CHECK(writes==disk->writes&&!ota_begin_calls&&!boot_selections);
    }else CHECK(false);
    dual_preserved();printf("PASS DUAL %s: %u checks; running=%u selected=%u\n",dual_step,checks,disk->running,disk->boot);
}

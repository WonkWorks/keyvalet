/* Production ADMIN, maintenance, manifest, replay/NVS and controller paths.
 * SDK flash/boot and TLS adapter state are explicit host models. The separate
 * TLS suite tests real slot persistence, keys, certificates and activation. */
static unsigned maintenance_failure;
static void maintenance_ready(void){
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    uint8_t p[112];keyvalet_settings_t settings;CHECK(keyvalet_settings_get(&settings)==ESP_OK);settings.channels_approved=true;
    common(p,88);CHECK(keyvalet_settings_v5_encode(&settings,p+40));cJSON *r=operate(KV_ADMIN_CONFIG,p,88,0);code(r,"APPLIED");finish_result(r,10);
    keyvalet_journal_stats_t journal;CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK);common(p,112);p[40]=1;keyvalet_admin_put(p+56,journal.produced_sequence,8);mbedtls_sha256(disk->flash,8192,p+80,0);r=operate(KV_ADMIN_BIND,p,112,0);code(r,"APPLIED");finish_result(r,10);
    common(p,41);p[40]=1;r=operate(KV_ADMIN_ENABLED,p,41,0);code(r,"APPLIED");finish_result(r,10);operational_ready();
#endif
}
static void maintenance_verify(void){uint8_t p[40];common(p,40);cJSON *r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"VERIFIED");finish_result(r,10);}
static void maintenance_manifest(uint8_t raw[384],bool target_recovery,const uint8_t *bytes){
    memset(raw,0,384);memcpy(raw,"KVM6OTA1",8);keyvalet_admin_put(raw+8,1,2);keyvalet_admin_put(raw+10,384,2);raw[12]=target_recovery?2:1;memcpy(raw+13,(uint8_t[]){2,5,1,2,1,1,6},7);keyvalet_admin_put(raw+20,13,2);keyvalet_admin_put(raw+24,1024,4);
    strcpy((char*)raw+28,"keyvalet-v0.6.0-offline-test");strcpy((char*)raw+92,target_recovery?"0.6.0-m6-recovery":"0.6.0-m6-normal");strcpy((char*)raw+124,"v5.5.5");strcpy((char*)raw+156,"keyvalet-v0.4.2");mbedtls_sha256(bytes,1024,raw+188,0);
    CHECK(keyvalet_admin_unhex("ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad",raw+220,32));uint8_t cap[64];keyvalet_capability_for_variant(target_recovery,cap);mbedtls_sha256(cap,64,raw+252,0);keyvalet_capability_for_variant(!target_recovery,cap);mbedtls_sha256(cap,64,raw+284,0);keyvalet_capability_for_variant(true,cap);mbedtls_sha256(cap,64,raw+316,0);
}
static cJSON *maintenance_submit_manifest(const uint8_t raw[384]){char hex[769],query[1024];keyvalet_admin_hex(raw,384,hex);snprintf(query,sizeof(query),"{\"type\":\"admin_maintenance_manifest\",\"protocol_version\":1,\"request_id\":\"%032x\",\"manifest_hex\":\"%s\"}",counter++,hex);return send(10,query);}
static void maintenance_payload(uint8_t p[156],const uint8_t manifest[384]){common(p,156);memset(p+40,0x77,16);memcpy(p+56,manifest+188,32);memcpy(p+88,manifest+24,4);mbedtls_sha256(manifest,384,p+92,0);mbedtls_sha256(disk->apps[disk->running],1024,p+124,0);}
static cJSON *maintenance_chunk_at(const uint8_t *bytes,size_t length,unsigned offset,int fd){char hex[1537],query[1900];keyvalet_admin_hex(bytes,length,hex);snprintf(query,sizeof(query),"{\"type\":\"admin_maintenance_chunk\",\"protocol_version\":1,\"request_id\":\"%032x\",\"transfer_id\":\"77777777777777777777777777777777\",\"offset\":%u,\"hex\":\"%s\"}",counter++,offset,hex);return send(fd,query);}
static cJSON *maintenance_finish(void){return send(10,"{\"type\":\"admin_maintenance_finish\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"transfer_id\":\"77777777777777777777777777777777\"}");}
static void maintenance_evidence(cJSON *r,unsigned kind){
    code(r,"STATE_EVIDENCE");uint8_t bytes[1024],digest[32],pub[65];size_t n;char hex[65],canonical[256];const char *encoded=str(r,"snapshot_base64");
    CHECK(!mbedtls_base64_decode(bytes,1024,&n,(const uint8_t*)encoded,strlen(encoded))&&n==1024&&!memcmp(bytes,"KVMSTAT2",8)&&bytes[8]==kind);
    CHECK(((bytes[10]&2)!=0)==keyvalet_bootstrap_local_health_confirmed());
    mbedtls_sha256(bytes,n,digest,0);keyvalet_admin_hex(digest,32,hex);CHECK(!strcmp(hex,str(r,"snapshot_sha256")));snprintf(canonical,sizeof(canonical),"KEYVALET-STATE-RECEIPT-V1\n%s\n%s\n%s\n%s\n",keyvalet_tls_device_uid(),str(r,"backend_nonce"),str(r,"operation_id"),hex);point(2,pub);CHECK(keyvalet_admin_signature(pub,canonical,str(r,"receipt_signature")));canonical[0]='X';CHECK(!keyvalet_admin_signature(pub,canonical,str(r,"receipt_signature")));
    CHECK(!memmem(bytes,n,"PRIVATE",7)&&!memmem(bytes,n,"ssid",4));
}
static void maintenance_admin_receipt(cJSON *r,unsigned kind){
    char bytes[1537]={0},query[512],snapshot[33],operation[33],nonce[65],signature[129],expected[65];strcpy(snapshot,str(r,"snapshot_id"));strcpy(operation,str(r,"operation_id"));strcpy(nonce,str(r,"backend_nonce"));strcpy(signature,str(r,"receipt_signature"));strcpy(expected,str(r,"snapshot_sha256"));size_t length=cJSON_GetObjectItemCaseSensitive(r,"snapshot_bytes")->valueint;
    CHECK(length<sizeof(bytes));for(size_t offset=0;offset<length;offset+=512){size_t count=length-offset;if(count>512)count=512;snprintf(query,sizeof(query),"{\"type\":\"admin_read\",\"protocol_version\":1,\"request_id\":\"%032x\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"offset\":%u,\"length\":%u}",counter++,operation,snapshot,(unsigned)offset,(unsigned)count);cJSON *part=send(10,query);CHECK(keyvalet_admin_unhex(str(part,"hex"),(uint8_t*)bytes+offset,count));cJSON_Delete(part);}
    uint8_t digest[32],pub[65],view[1024];char actual[65],text[256];size_t n;mbedtls_sha256((uint8_t*)bytes,length,digest,0);keyvalet_admin_hex(digest,32,actual);CHECK(!strcmp(actual,expected));snprintf(text,sizeof(text),"KEYVALET-STATE-RECEIPT-V1\n%s\n%s\n%s\n%s\n",keyvalet_tls_device_uid(),nonce,operation,actual);point(2,pub);CHECK(keyvalet_admin_signature(pub,text,signature));
    cJSON *state=cJSON_Parse(bytes);CHECK(state);const char *encoded=str(state,"maintenance_v2");CHECK(!mbedtls_base64_decode(view,sizeof(view),&n,(uint8_t*)encoded,strlen(encoded))&&n==1024&&!memcmp(view,"KVMSTAT2",8)&&view[8]==kind);cJSON_Delete(state);
}
static void maintenance_record_digest(uint8_t out[32]){cell_t *c=find("kv_maintenance","fw_v1",false);CHECK(c&&c->size==512);uint8_t raw[512];memcpy(raw,c->bytes,512);memset(raw+72,0,8);memset(raw+508,0,4);mbedtls_sha256(raw,512,out,0);}
static void maintenance_firmware(void){
    initialize();maintenance_ready();uint8_t manifest[384],p[156],next[1024],preserved[32],after[32];cJSON *r;
    memcpy(next,disk->apps[0],1024);next[700]^=0x22;maintenance_manifest(manifest,false,next);
    r=maintenance_submit_manifest(manifest);code(r,"MAINTENANCE_AUTHORIZATION_REQUIRED");cJSON_Delete(r);maintenance_verify();
    uint8_t alias[384];memcpy(alias,manifest,384);memset(alias+28,0,64);strcpy((char*)alias+28,"LaTeSt");r=maintenance_submit_manifest(alias);code(r,"INVALID_MANIFEST");cJSON_Delete(r);
    const unsigned invalid_offsets[]={12,13,20,156,348};for(unsigned i=0;i<5;i++){manifest[invalid_offsets[i]]^=0x7f;r=maintenance_submit_manifest(manifest);code(r,"INVALID_MANIFEST");cJSON_Delete(r);manifest[invalid_offsets[i]]^=0x7f;}
    r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);
    r=maintenance_chunk_at(next,512,0,10);code(r,"TRANSFER_NOT_AUTHORIZED");cJSON_Delete(r);
    maintenance_payload(p,manifest);mbedtls_sha256(disk->apps[1],1024,preserved,0);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"STATE_CONFLICT");finish_result(r,10);CHECK(!ota_begin_calls);
    maintenance_verify();maintenance_manifest(manifest,true,disk->apps[1]);r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);
    r=operate(KV_ADMIN_FW_RECOVERY,p,156,1);code(r,"INVALID_SIGNATURE");cJSON_Delete(r);CHECK(!boot_selections);
    disk->apps[1][128+25]=1;maintenance_payload(p,manifest);r=operate(KV_ADMIN_FW_RECOVERY,p,156,0);code(r,"STATE_CONFLICT");finish_result(r,10);CHECK(!boot_selections);disk->apps[1][128+25]=3;maintenance_payload(p,manifest);
    disk->apps[1][128]^=1;r=operate(KV_ADMIN_FW_RECOVERY,p,156,0);code(r,"STATE_CONFLICT");finish_result(r,10);disk->apps[1][128]^=1;CHECK(!boot_selections&&!ota_begin_calls);
    r=operate(KV_ADMIN_FW_RECOVERY,p,156,0);code(r,"APPLIED");maintenance_admin_receipt(r,1);finish_result(r,10);CHECK(disk->boot==1&&disk->running==0&&boot_selections==1&&!ota_begin_calls);uint8_t record_digest[32];maintenance_record_digest(record_digest);CHECK(memcmp(record_digest,(uint8_t[32]){0},32));
    mbedtls_sha256(disk->apps[1],1024,after,0);CHECK(!memcmp(preserved,after,32));micros+=2000000;keyvalet_maintenance_tick();CHECK(restarts==1);
#else
    uint8_t journal[8192],trust[512];memcpy(journal,disk->flash,8192);memcpy(trust,find("keyvalet","trust_v1",false)->bytes,512);
    p[56]^=1;r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"INVALID_TARGET");cJSON_Delete(r);p[56]^=1;
    r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"APPLIED");maintenance_admin_receipt(r,1);finish_result(r,10);CHECK(ota_begin_calls==1&&disk->boot==disk->running&&!keyvalet_maintenance_operational_safe());
    r=send(10,last_proof);code(r,"CHALLENGE_USED");cJSON_Delete(r);CHECK(ota_begin_calls==1);
    r=maintenance_chunk_at(next,512,0,11);code(r,"TRANSFER_NOT_AUTHORIZED");cJSON_Delete(r);
    r=maintenance_chunk_at(next,512,0,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);r=maintenance_chunk_at(next,512,0,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);CHECK(ota_offset==512);
    r=maintenance_chunk_at(next,512,1,10);code(r,"OFFSET_REJECTED");cJSON_Delete(r);
    keyvalet_admin_service_disconnect(10);keyvalet_readiness_service_disconnect(10);CHECK(keyvalet_readiness_service_connect(10,"https://staff.example.com"));r=maintenance_chunk_at(next+512,512,512,10);code(r,"TRANSFER_NOT_AUTHORIZED");cJSON_Delete(r);
    r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"APPLIED");finish_result(r,10);CHECK(ota_begin_calls==1&&ota_offset==512);r=maintenance_chunk_at(next+512,512,512,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);
    r=maintenance_finish();maintenance_evidence(r,1);cJSON_Delete(r);CHECK(!ota_open&&disk->boot==disk->running&&keyvalet_maintenance_operational_safe());CHECK(!memcmp(disk->apps[0],next,1024)&&!memcmp(journal,disk->flash,8192)&&!memcmp(trust,find("keyvalet","trust_v1",false)->bytes,512));
    mbedtls_sha256(disk->apps[1],1024,after,0);CHECK(!memcmp(preserved,after,32));
    uint8_t activation[88];common(activation,88);memset(activation+40,0x77,16);maintenance_record_digest(activation+56);activation[56]^=1;r=operate(KV_ADMIN_FW_ACTIVATE,activation,88,0);code(r,"STATE_CONFLICT");finish_result(r,10);activation[56]^=1;
    disk->apps[0][700]^=1;r=operate(KV_ADMIN_FW_ACTIVATE,activation,88,0);code(r,"STATE_CONFLICT");finish_result(r,10);CHECK(!boot_selections);disk->apps[0][700]^=1;
    r=operate(KV_ADMIN_FW_ACTIVATE,activation,88,0);code(r,"APPLIED");maintenance_admin_receipt(r,1);finish_result(r,10);CHECK(disk->boot==0&&disk->running==1&&boot_selections==1);micros+=2000000;keyvalet_maintenance_tick();CHECK(restarts==1);
#endif
    CHECK(!gpio[10]&&!gpio[3]&&!keyvalet_status_led_is_on());printf("M6 recovery-first OTA: %u assertions passed\n",checks);
}
static void maintenance_tls(void){
    initialize();maintenance_ready();maintenance_verify();uint8_t p[156];common(p,124);memset(p+40,0x77,16);keyvalet_admin_put(p+56,1,4);mbedtls_sha256((uint8_t*)disk->tls_model.hostname,strlen(disk->tls_model.hostname),p+60,0);memcpy(p+92,disk->tls_model.spki_sha256,32);
    cJSON *r=operate(KV_ADMIN_TLS_PREPARE,p,124,0);code(r,"APPLIED");maintenance_admin_receipt(r,2);finish_result(r,10);CHECK(disk->tls_model.generation==1&&disk->tls_model.candidate_generation==2&&keyvalet_readiness_service_count()==0&&!keyvalet_status_led_is_on());
    maintenance_verify();r=send(10,"{\"type\":\"admin_tls_csr\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"candidate_generation\":\"2\",\"offset\":0,\"length\":64}");CHECK(!strcmp(str(r,"type"),"admin_tls_csr_chunk"));cJSON_Delete(r);
    const char certificate[]="HOST PLATFORM CERTIFICATE MODEL; actual chain/key validation is in tls_identity_test";size_t length=strlen(certificate);common(p,132);memset(p+40,0x77,16);keyvalet_admin_put(p+56,1,4);keyvalet_admin_put(p+60,2,4);keyvalet_admin_put(p+64,length,4);mbedtls_sha256((uint8_t*)certificate,length,p+68,0);mbedtls_sha256((uint8_t*)disk->tls_model.hostname,strlen(disk->tls_model.hostname),p+100,0);
    r=operate(KV_ADMIN_TLS_INSTALL,p,132,0);code(r,"APPLIED");finish_result(r,10);r=maintenance_chunk_at((uint8_t*)certificate,length,0,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);r=maintenance_finish();maintenance_evidence(r,2);cJSON_Delete(r);CHECK(disk->tls_model.generation==1&&disk->tls_model.candidate_has_chain);
    common(p,128);memset(p+40,0x77,16);keyvalet_admin_put(p+56,1,4);keyvalet_admin_put(p+60,2,4);memcpy(p+64,disk->tls_model.candidate_leaf_sha256,32);memcpy(p+96,disk->tls_model.candidate_chain_sha256,32);
    r=operate(KV_ADMIN_TLS_ACTIVATE,p,128,0);code(r,"ACTIVATION_PENDING");maintenance_admin_receipt(r,2);finish_result(r,10);CHECK(keyvalet_maintenance_pending()&&disk->tls_model.generation==1&&!keyvalet_maintenance_operational_safe()&&!keyvalet_status_led_is_on());
    CHECK(keyvalet_maintenance_tls_handoff()==ESP_OK&&disk->tls_model.generation==2);
    if(maintenance_failure){CHECK(keyvalet_maintenance_tls_restore()==ESP_OK&&disk->tls_model.generation==1);}
    keyvalet_lock_maintenance_end();keyvalet_maintenance_tls_done(!maintenance_failure);keyvalet_admin_service_connected();CHECK(!keyvalet_maintenance_pending()&&keyvalet_admin_store_latest()->outcome==(maintenance_failure?KV_ADMIN_NOT_APPLIED_RECOVERED:KV_ADMIN_APPLIED_RECOVERED));
    printf("M6 authorized TLS maintenance: %u assertions passed\n",checks);
}
static void maintenance_transfer_failure(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    initialize();maintenance_verify();uint8_t image[1024],manifest[384],p[156];memcpy(image,disk->apps[0],1024);image[500]^=1;
    if(maintenance_failure==8)image[128+10]=1; /* Incompatible trust reader despite backend approval. */
    if(maintenance_failure==9)image[8]=2; /* Wrong actual application descriptor. */
    if(maintenance_failure==10)image[128+9]=0; /* Approved file but inhibited Normal declaration. */
    if(maintenance_failure==11)image[128+25]=2; /* Old reader cannot support the operational pair. */
    maintenance_manifest(manifest,false,image);cJSON *r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"APPLIED");finish_result(r,10);
    if(maintenance_failure==0)image[600]^=1;
    if(maintenance_failure==1)ota_fail_write=true;
    if(maintenance_failure==2)ota_fail_end=true;
    if(maintenance_failure==3){utc+=61;micros+=61000000;keyvalet_maintenance_tick();r=maintenance_chunk_at(image,512,0,10);code(r,"TRANSFER_NOT_AUTHORIZED");cJSON_Delete(r);goto failure_end;}
    if(maintenance_failure==6||maintenance_failure==7){if(maintenance_failure==6)micros+=61000000;else utc+=61;keyvalet_maintenance_tick();r=maintenance_chunk_at(image,512,0,10);code(r,"TRANSFER_NOT_AUTHORIZED");cJSON_Delete(r);goto failure_end;}
    r=maintenance_chunk_at(image,512,0,10);if(maintenance_failure==1){code(r,"WRITE_UNCERTAIN_RESTART_REQUIRED");cJSON_Delete(r);goto failure_end;}code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);
    if(maintenance_failure==4){image[0]^=1;r=maintenance_chunk_at(image,512,0,10);code(r,"CONFLICTING_RETRANSMISSION");cJSON_Delete(r);goto failure_end;}
    if(maintenance_failure==5){r=maintenance_chunk_at(image,768,768,10);code(r,"OFFSET_REJECTED");cJSON_Delete(r);utc+=61;micros+=61000000;keyvalet_maintenance_tick();goto failure_end;}
    r=maintenance_chunk_at(image+512,512,512,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);r=maintenance_finish();code(r,"VALIDATION_OR_PERSISTENCE_FAILED");cJSON_Delete(r);
failure_end:CHECK(!ota_open&&disk->boot==disk->running&&!boot_selections&&keyvalet_maintenance_operational_safe()&&!gpio[10]&&!gpio[3]);printf("M6 interrupted OTA scenario %u: %u assertions passed\n",maintenance_failure,checks);
#endif
}
static void maintenance_storage_failure(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    initialize();maintenance_verify();uint8_t manifest[384],p[156];maintenance_manifest(manifest,false,disk->apps[0]);cJSON *r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);fault_key="fw_v1";fault_mode=maintenance_failure;r=operate(KV_ADMIN_FW_STAGE,p,156,0);CHECK(!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(r,"accepted")));cJSON_Delete(r);CHECK(!ota_begin_calls&&!keyvalet_maintenance_healthy());
#endif
}
static void maintenance_storage_reboot(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    fault_key=NULL;fault_mode=0;counter=100;utc+=20;initialize();CHECK(keyvalet_maintenance_healthy()&&!ota_open&&!ota_begin_calls&&!boot_selections);const keyvalet_admin_log_t *r=keyvalet_admin_store_latest();CHECK(r->outcome==(maintenance_failure==1?KV_ADMIN_NOT_APPLIED_RECOVERED:KV_ADMIN_APPLIED_RECOVERED));
    printf("M6 OTA durable authorization reboot %u: %u assertions passed\n",maintenance_failure,checks);
#endif
}
static void maintenance_selection_uncertain(void){
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    initialize();maintenance_verify();uint8_t manifest[384],p[156];maintenance_manifest(manifest,true,disk->apps[1]);cJSON *r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);selection_error_after=true;r=operate(KV_ADMIN_FW_RECOVERY,p,156,0);code(r,"PERSISTENCE_UNCERTAIN");finish_result(r,10);CHECK(disk->boot==1&&boot_selections==1&&!restarts);
    micros+=3000000;keyvalet_maintenance_tick();CHECK(!restarts);keyvalet_admin_service_connected();CHECK(keyvalet_admin_store_latest()->outcome==KV_ADMIN_APPLIED_RECOVERED);selection_error_after=false;
    r=operate(KV_ADMIN_FW_RECOVERY,p,156,0);code(r,"APPLIED");finish_result(r,10);CHECK(boot_selections==1);micros+=2000000;keyvalet_maintenance_tick();CHECK(restarts==1);
    printf("M6 uncertain selection/reconciliation: %u assertions passed\n",checks);
#endif
}
static void maintenance_auth_matrix(void){
    initialize();maintenance_verify();uint8_t manifest[384],p[156];
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    maintenance_manifest(manifest,false,disk->apps[0]);keyvalet_admin_action_t action=KV_ADMIN_FW_STAGE;
#else
    maintenance_manifest(manifest,true,disk->apps[1]);keyvalet_admin_action_t action=KV_ADMIN_FW_RECOVERY;
#endif
    cJSON *r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);
    const char *fields[]={"device_uid","installation_id_sha256","lifecycle_epoch","active_authority_epoch","device_policy_revision","boot_id","session_id","operation","payload_sha256"};
    for(unsigned i=0;i<9;i++){micros+=2000000;cJSON *c=begin(action,p,156,10);r=proof(c,0,10,fields[i],"wrong-binding");code(r,"BINDING_MISMATCH");cJSON_Delete(r);CHECK(!ota_begin_calls&&!boot_selections);}
    expires_offset=0;r=operate(action,p,156,0);code(r,"PROOF_EXPIRED");cJSON_Delete(r);expires_offset=60;
    r=operate(action,p,156,1);code(r,"INVALID_SIGNATURE");cJSON_Delete(r);CHECK(!ota_begin_calls&&!boot_selections);
    printf("M6 maintenance ADMIN binding matrix: %u assertions passed\n",checks);
}
static void maintenance_completed_stage(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    initialize();maintenance_verify();uint8_t manifest[384],p[156];maintenance_manifest(manifest,false,disk->apps[0]);cJSON *r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);uint8_t approved[1024];memcpy(approved,disk->apps[0],1024);
    r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"APPLIED");finish_result(r,10);r=maintenance_chunk_at(approved,512,0,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);r=maintenance_chunk_at(approved+512,512,512,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);r=maintenance_finish();code(r,"STATE_EVIDENCE");cJSON_Delete(r);CHECK(!boot_selections); /* Lose acknowledgment, then reboot. */
#endif
}
static void maintenance_completed_stage_reboot(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    counter=100;utc+=20;initialize();CHECK(!ota_open&&!ota_begin_calls&&!boot_selections&&disk->boot==disk->running);cell_t *record=find("kv_maintenance","fw_v1",false);CHECK(record&&record->bytes[6]==2);
    maintenance_verify();cJSON *r=send(10,"{\"type\":\"admin_maintenance_status\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"kind\":\"firmware\",\"verification_nonce\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"operation_id\":\"11111111111111111111111111111111\"}");maintenance_evidence(r,1);cJSON_Delete(r);CHECK(!boot_selections);
    uint8_t p[88];common(p,88);memset(p+40,0x77,16);maintenance_record_digest(p+56);r=operate(KV_ADMIN_FW_ACTIVATE,p,88,0);code(r,"APPLIED");finish_result(r,10);CHECK(boot_selections==1&&!ota_begin_calls&&disk->boot==0);printf("M6 staged reboot/lost acknowledgment: %u assertions passed\n",checks);
#endif
}
static void maintenance_partial_stage(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    initialize();maintenance_verify();uint8_t manifest[384],p[156],image[1024];memcpy(image,disk->apps[0],1024);maintenance_manifest(manifest,false,image);cJSON *r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);
    r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"APPLIED");finish_result(r,10);r=maintenance_chunk_at(image,512,0,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);CHECK(ota_offset==512&&!boot_selections);
#endif
}
static void maintenance_partial_stage_reboot(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    counter=100;utc+=20;initialize();CHECK(!ota_open&&!ota_begin_calls&&!boot_selections);cell_t *record=find("kv_maintenance","fw_v1",false);CHECK(record&&record->bytes[6]==1);
    uint8_t image[1024]={0},manifest[384],p[156];image[0]=0xe9;keyvalet_admin_put(image+4,1024,4);image[8]=1;keyvalet_capability_for_variant(false,image+128);maintenance_manifest(manifest,false,image);
    cJSON *r=maintenance_chunk_at(image,512,0,10);code(r,"TRANSFER_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_verify();r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);
    r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"APPLIED");finish_result(r,10);CHECK(ota_begin_calls==1&&ota_offset==0);r=maintenance_chunk_at(image,512,0,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);r=maintenance_chunk_at(image+512,512,512,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);r=maintenance_finish();maintenance_evidence(r,1);cJSON_Delete(r);CHECK(!boot_selections&&disk->boot==disk->running);printf("M6 partial-transfer reboot/authorized clean restart: %u assertions passed\n",checks);
#endif
}

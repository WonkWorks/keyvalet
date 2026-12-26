/* Real bootstrap startup gate, ADMIN signatures/leases, TLS receipts and OTA
 * maintenance paths. Only SDK flash/state and physical IO are host models. */
static unsigned boot_health_case;
static void maintenance_boot_health(void){
    if(boot_health_case==3){
        cell_t *saved=find("keyvalet","trust_v1",false);keyvalet_lifecycle_t lc;CHECK(saved&&keyvalet_lifecycle_decode(saved->bytes,saved->size,&lc));
        lc.authority_epoch=lc.policy_revision=UINT64_MAX;CHECK(keyvalet_lifecycle_encode(&lc,saved->bytes));
    }
    initialize();
    if(boot_health_case==2)ota_state=ESP_OTA_IMG_PENDING_VERIFY;
    const bool unhealthy=boot_health_case==1||boot_health_case==2;
    if(unhealthy)current_health(false);
    CHECK(ota_state==(boot_health_case==2?ESP_OTA_IMG_PENDING_VERIFY:ESP_OTA_IMG_VALID));
    uint8_t p[156],manifest[384];common(p,40);
    cJSON *r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"VERIFIED");verify_receipt(r);finish_result(r,10);
    r=send(10,"{\"type\":\"admin_maintenance_status\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"kind\":\"firmware\",\"verification_nonce\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"operation_id\":\"22222222222222222222222222222222\"}");
    maintenance_evidence(r,1);uint8_t raw[1024];size_t n;const char *encoded=str(r,"snapshot_base64");
    CHECK(!mbedtls_base64_decode(raw,sizeof(raw),&n,(const uint8_t*)encoded,strlen(encoded)));
    CHECK(raw[10]==(unhealthy?1:3)&&keyvalet_admin_le(raw+20,4)==ota_state);
    char boot[33],session[33],boot_hex[33];CHECK(keyvalet_readiness_service_binding(10,boot,session));
    keyvalet_admin_hex(raw+32,16,boot_hex);CHECK(!strcmp(boot,boot_hex));
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(raw[11]==1);
#else
    CHECK(raw[11]==0);
#endif
    /* An altered health bit, even with its hash recomputed, is not signed. */
    raw[10]^=2;uint8_t digest[32],pub[65];char hash[65],message[256];
    mbedtls_sha256(raw,n,digest,0);keyvalet_admin_hex(digest,32,hash);point(2,pub);
    snprintf(message,sizeof(message),"KEYVALET-STATE-RECEIPT-V1\n%s\n%s\n%s\n%s\n",keyvalet_tls_device_uid(),str(r,"backend_nonce"),str(r,"operation_id"),hash);
    CHECK(!keyvalet_admin_signature(pub,message,str(r,"receipt_signature")));cJSON_Delete(r);
    /* A new WSS session cannot reuse the old session's VERIFY lease. */
    keyvalet_admin_service_disconnect(10);keyvalet_readiness_service_disconnect(10);
    CHECK(keyvalet_readiness_service_connect(10,"https://staff.example.com"));
    r=send(10,"{\"type\":\"admin_maintenance_status\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"kind\":\"firmware\",\"verification_nonce\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"operation_id\":\"22222222222222222222222222222222\"}");
    code(r,"MAINTENANCE_AUTHORIZATION_REQUIRED");cJSON_Delete(r);
    {
        maintenance_verify();
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        maintenance_manifest(manifest,false,disk->apps[0]);
#else
        maintenance_manifest(manifest,true,disk->apps[1]);
#endif
        r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);maintenance_payload(p,manifest);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        r=operate(KV_ADMIN_FW_STAGE,p,156,0);
#else
        r=operate(KV_ADMIN_FW_RECOVERY,p,156,0);
#endif
        code(r,unhealthy?"STATE_CONFLICT":"APPLIED");finish_result(r,10);
        if(unhealthy)CHECK(!ota_begin_calls&&!boot_selections&&!ota_open);
        else {
            keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc)&&!lc.enabled);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
            CHECK(ota_begin_calls==1&&ota_open&&!boot_selections);
#else
            CHECK(boot_selections==1&&!ota_begin_calls&&!ota_open);
#endif
        }
    }
    CHECK(!keyvalet_readiness_service_count()&&!keyvalet_status_led_is_on()&&!gpio[10]&&!gpio[3]);
    printf("M6 authenticated boot-health case %u: %u assertions passed\n",boot_health_case,checks);
}
static void maintenance_health_loss(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    initialize();maintenance_verify();uint8_t image[1024],manifest[384],p[156];memcpy(image,disk->apps[0],sizeof(image));
    maintenance_manifest(manifest,false,image);cJSON *r=maintenance_submit_manifest(manifest);code(r,"MANIFEST_INSPECTED_NOT_AUTHORIZED");cJSON_Delete(r);
    maintenance_payload(p,manifest);r=operate(KV_ADMIN_FW_STAGE,p,156,0);code(r,"APPLIED");finish_result(r,10);
    CHECK(ota_begin_calls==1&&ota_open);
    if(boot_health_case){
        r=maintenance_chunk_at(image,512,0,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);
        r=maintenance_chunk_at(image+512,512,512,10);code(r,"CHUNK_ACCEPTED");cJSON_Delete(r);
        if(boot_health_case==2){r=maintenance_finish();maintenance_evidence(r,1);cJSON_Delete(r);}
    }
    current_health(false);CHECK(ota_state==ESP_OTA_IMG_VALID);
    if(!boot_health_case){r=maintenance_chunk_at(image,512,0,10);code(r,"TRANSFER_NOT_AUTHORIZED");CHECK(!ota_offset);}
    else if(boot_health_case==1){r=maintenance_finish();code(r,"TRANSFER_NOT_AUTHORIZED");}
    else {uint8_t activate[88];common(activate,88);memset(activate+40,0x77,16);maintenance_record_digest(activate+56);r=operate(KV_ADMIN_FW_ACTIVATE,activate,88,0);code(r,"STATE_CONFLICT");}
    cJSON_Delete(r);CHECK(!ota_open&&!boot_selections&&!gpio[10]&&!gpio[3]);
    cell_t *saved=find("kv_maintenance","fw_v1",false);CHECK(saved&&saved->bytes[6]==(boot_health_case==2?2:1));
    printf("M6 health-loss stage/chunk/finish/activation case %u: %u assertions passed\n",boot_health_case,checks);
#endif
}

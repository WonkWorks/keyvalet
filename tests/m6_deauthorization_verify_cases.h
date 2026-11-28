/* Included in the production-adapter fixture. All credentials/storage are fake. */
static cJSON *deauthorization_request(const keyvalet_lifecycle_t *lc){
    char install[65],epoch[33],operation[33],authority[21],policy[21],nonce[65],id[33];
    keyvalet_admin_hex(lc->installation,32,install);keyvalet_admin_hex(lc->lifecycle_epoch,16,epoch);keyvalet_admin_hex(lc->transition,16,operation);
    snprintf(authority,sizeof(authority),"%" PRIu64,lc->authority_epoch);snprintf(policy,sizeof(policy),"%" PRIu64,lc->policy_revision);
    snprintf(nonce,sizeof(nonce),"%064x",counter++);snprintf(id,sizeof(id),"%032x",counter++);
    cJSON *r=cJSON_CreateObject();CHECK(r);cJSON_AddStringToObject(r,"type","deauthorization_verify");cJSON_AddNumberToObject(r,"protocol_version",1);
    cJSON_AddStringToObject(r,"request_id",id);cJSON_AddStringToObject(r,"device_uid",lc->uid);cJSON_AddStringToObject(r,"installation_id_sha256",install);
    cJSON_AddStringToObject(r,"lifecycle_epoch",epoch);cJSON_AddStringToObject(r,"operation_id",operation);cJSON_AddStringToObject(r,"expected_authority_epoch",authority);
    cJSON_AddStringToObject(r,"expected_policy_revision",policy);cJSON_AddStringToObject(r,"verification_nonce",nonce);return r;
}
static cJSON *deauthorization_raw(const char *json,size_t length,int fd,bool advance){
    if(advance)micros+=1000000;
    uint8_t before[32],after[32];unsigned pins[32];memcpy(pins,gpio,sizeof(pins));
    CHECK(!mbedtls_sha256((const uint8_t*)disk,sizeof(*disk),before,0));
    int n=keyvalet_deauthorization_verify_handle(fd,json,length,response,sizeof(response));CHECK(n>0&&(size_t)n<sizeof(response));
    CHECK(!mbedtls_sha256((const uint8_t*)disk,sizeof(*disk),after,0)&&!memcmp(before,after,32));CHECK(!memcmp(pins,gpio,sizeof(pins)));
    cJSON *r=cJSON_Parse(response);CHECK(r&&!strcmp(str(r,"type"),"deauthorization_verify_result"));return r;
}
static cJSON *deauthorization_query(cJSON *request,int fd,bool advance){
    char *json=cJSON_PrintUnformatted(request);CHECK(json);cJSON *r=deauthorization_raw(json,strlen(json),fd,advance);free(json);
    if(keyvalet_protocol_hex(keyvalet_protocol_string(request,"request_id"),16)&&strcmp(str(r,"code"),"UNAVAILABLE")&&strcmp(str(r,"code"),"MALFORMED"))CHECK(!strcmp(str(r,"request_id"),str(request,"request_id")));
    return r;
}
static bool deauthorization_signature(cJSON *r,const char *nonce,const char *operation,unsigned key){
    char canonical[256];uint8_t point_bytes[65];point(key,point_bytes);
    snprintf(canonical,sizeof(canonical),"KEYVALET-STATE-RECEIPT-V1\n%s\n%s\n%s\n%s\n",keyvalet_tls_device_uid(),nonce,operation,str(r,"snapshot_sha256"));
    return keyvalet_admin_signature(point_bytes,canonical,str(r,"receipt_signature"));
}
static void deauthorization_evidence(cJSON *r,cJSON *request){
    code(r,"VERIFIED");CHECK(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(r,"accepted")));CHECK(strlen(str(r,"receipt_signature"))==128);
    uint8_t bytes[1024],digest[32];size_t length;char hex[65];const char *encoded=str(r,"snapshot_base64");
    CHECK(!mbedtls_base64_decode(bytes,sizeof(bytes)-1,&length,(const uint8_t*)encoded,strlen(encoded)));bytes[length]=0;
    CHECK(!mbedtls_sha256(bytes,length,digest,0));keyvalet_admin_hex(digest,32,hex);CHECK(!strcmp(hex,str(r,"snapshot_sha256")));
    CHECK(deauthorization_signature(r,str(request,"verification_nonce"),str(request,"operation_id"),2));
    CHECK(!deauthorization_signature(r,str(request,"verification_nonce"),str(request,"operation_id"),1));
    CHECK(!deauthorization_signature(r,"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",str(request,"operation_id"),2));
    CHECK(!deauthorization_signature(r,str(request,"verification_nonce"),"ffffffffffffffffffffffffffffffff",2));
    char saved[65];strcpy(saved,str(r,"snapshot_sha256"));bytes[0]^=1;mbedtls_sha256(bytes,length,digest,0);keyvalet_admin_hex(digest,32,hex);
    cJSON_ReplaceItemInObjectCaseSensitive(r,"snapshot_sha256",cJSON_CreateString(hex));CHECK(!deauthorization_signature(r,str(request,"verification_nonce"),str(request,"operation_id"),2));
    cJSON_ReplaceItemInObjectCaseSensitive(r,"snapshot_sha256",cJSON_CreateString(saved));bytes[0]^=1;
    cJSON *s=cJSON_Parse((char*)bytes);CHECK(s&&cJSON_GetArraySize(s)==15);CHECK(!strcmp(str(s,"evidence_kind"),"deauthorization-state-v1"));
    const char *fields[]={"device_uid","installation_id_sha256","lifecycle_epoch","operation_id"};for(unsigned i=0;i<4;i++)CHECK(!strcmp(str(s,fields[i]),str(request,fields[i])));
    CHECK(!strcmp(str(s,"authority_epoch"),str(request,"expected_authority_epoch"))&&!strcmp(str(s,"policy_revision"),str(request,"expected_policy_revision")));
    CHECK(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(s,"deauthorized"))&&cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(s,"device_enabled")));
    CHECK(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(s,"active_authority_present"))&&cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(s,"staged_successor_present")));
    cell_t *trust=find("keyvalet","trust_v1",false);CHECK(trust);mbedtls_sha256(trust->bytes,trust->size,digest,0);keyvalet_admin_hex(digest,32,hex);CHECK(!strcmp(hex,str(s,"lifecycle_record_sha256")));
    CHECK(!strstr((char*)bytes,"ssid")&&!strstr((char*)bytes,"PRIVATE")&&!strstr((char*)bytes,"journal")&&!strstr((char*)bytes,"channels")&&!strstr((char*)bytes,"signature"));
    cJSON_Delete(s);CHECK(keyvalet_readiness_service_count()==0&&!keyvalet_status_led_is_on()&&!gpio[10]&&!gpio[3]);
}
static void deauthorization_reboot_check(bool applied){
    CHECK(keyvalet_deauthorization_verify_init()==ESP_OK);keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc));
    if(!applied){lc.authority_epoch++;lc.policy_revision++;memset(lc.transition,0,16);lc.transition[15]=1;}
    cJSON *request=deauthorization_request(&lc),*r=deauthorization_query(request,10,true);
    if(applied)deauthorization_evidence(r,request);else code(r,"NOT_VERIFIED");cJSON_Delete(r);cJSON_Delete(request);
}
static void post_deauthorization_lost_receipt(void){
    initialize();CHECK(keyvalet_deauthorization_verify_init()==ESP_OK);uint8_t p[40];common(p,40);cJSON *r=operate(KV_ADMIN_DEAUTHORIZE,p,40,0);code(r,"APPLIED");cJSON_Delete(r);
    keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc));cJSON *request=deauthorization_request(&lc);
    /* Lost completion response: no original snapshot was read. New connection. */
    keyvalet_admin_service_disconnect(10);keyvalet_readiness_service_disconnect(10);CHECK(keyvalet_readiness_service_connect(20,"https://staff.example.com"));
    r=deauthorization_query(request,20,true);deauthorization_evidence(r,request);
    cJSON *next=deauthorization_request(&lc);CHECK(!deauthorization_signature(r,str(next,"verification_nonce"),str(next,"operation_id"),2));cJSON_Delete(next);cJSON_Delete(r);
    unsigned signatures=receipt_signatures;r=deauthorization_query(request,11,false);code(r,"RATE_LIMITED");CHECK(receipt_signatures==signatures);cJSON_Delete(r);
    keyvalet_readiness_service_disconnect(20);CHECK(keyvalet_readiness_service_connect(21,"https://staff.example.com"));r=deauthorization_query(request,21,false);code(r,"RATE_LIMITED");cJSON_Delete(r);
    const char *bad_fields[]={"device_uid","installation_id_sha256","lifecycle_epoch","operation_id","expected_authority_epoch","expected_policy_revision"};
    for(unsigned i=0;i<6;i++){cJSON *bad=cJSON_Duplicate(request,true);cJSON_ReplaceItemInObjectCaseSensitive(bad,bad_fields[i],cJSON_CreateString(i==0?"keyvalet-ffffffffffff":i==1?"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff":i<4?"ffffffffffffffffffffffffffffffff":"999"));
        r=deauthorization_query(bad,21,true);code(r,"NOT_VERIFIED");CHECK(cJSON_GetArraySize(r)==5&&receipt_signatures==signatures);cJSON_Delete(r);cJSON_Delete(bad);}
    const char *invalid[]={"00","00","01","0000000000000000000000000000000000000000000000000000000000000000"};
    const char *invalid_fields[]={"operation_id","verification_nonce","expected_authority_epoch","verification_nonce"};
    for(unsigned i=0;i<4;i++){cJSON *bad=cJSON_Duplicate(request,true);cJSON_ReplaceItemInObjectCaseSensitive(bad,invalid_fields[i],cJSON_CreateString(invalid[i]));r=deauthorization_query(bad,21,true);code(r,"MALFORMED");cJSON_Delete(r);cJSON_Delete(bad);}
    cJSON *bad=cJSON_Duplicate(request,true);cJSON_AddStringToObject(bad,"cursor","0");r=deauthorization_query(bad,21,true);code(r,"MALFORMED");cJSON_Delete(r);cJSON_Delete(bad);
    bad=cJSON_Duplicate(request,true);cJSON_AddStringToObject(bad,"operation_id",str(request,"operation_id"));r=deauthorization_query(bad,21,true);code(r,"MALFORMED");cJSON_Delete(r);cJSON_Delete(bad);
    bad=cJSON_Duplicate(request,true);cJSON_ReplaceItemInObjectCaseSensitive(bad,"protocol_version",cJSON_CreateNumber(2));r=deauthorization_query(bad,21,true);code(r,"UNSUPPORTED_PROTOCOL");cJSON_Delete(r);cJSON_Delete(bad);
    char oversized[2048];memset(oversized,' ',sizeof(oversized));r=deauthorization_raw(oversized,sizeof(oversized),21,true);code(r,"MALFORMED");cJSON_Delete(r);
    const char *malformed="{\"type\":\"deauthorization_verify\",\"x\":true}";r=deauthorization_raw(malformed,strlen(malformed),21,true);code(r,"MALFORMED");cJSON_Delete(r);
    cell_t *trust=find("keyvalet","trust_v1",false);CHECK(trust);uint8_t saved[512];memcpy(saved,trust->bytes,512);
    trust->bytes[200]^=1;r=deauthorization_query(request,21,true);code(r,"NOT_VERIFIED");cJSON_Delete(r);memcpy(trust->bytes,saved,512);
    keyvalet_lifecycle_t other=lc;other.policy_revision++;CHECK(keyvalet_lifecycle_encode(&other,trust->bytes));r=deauthorization_query(request,21,true);code(r,"NOT_VERIFIED");cJSON_Delete(r);memcpy(trust->bytes,saved,512);
    receipt_available=false;r=deauthorization_query(request,21,true);code(r,"UNAVAILABLE");cJSON_Delete(r);receipt_available=true;
    size_t saved_key_length=tls_length;tls_length=0;r=deauthorization_query(request,21,true);code(r,"UNAVAILABLE");cJSON_Delete(r);tls_length=saved_key_length;signatures++;
    connected=false;r=deauthorization_query(request,21,true);code(r,"UNAVAILABLE");cJSON_Delete(r);connected=true;
    r=deauthorization_query(request,999,true);code(r,"UNAVAILABLE");cJSON_Delete(r);CHECK(receipt_signatures==signatures);
    /* Verifying the tombstone never opens ADMIN or a diagnostic lease. */
    r=send(21,"{\"type\":\"admin_diagnostics_begin\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\"}");code(r,"MAINTENANCE_AUTHORIZATION_REQUIRED");cJSON_Delete(r);
    common(p,40);r=begin(KV_ADMIN_VERIFY,p,40,21);code(r,"NOT_ENROLLED");cJSON_Delete(r);
    cJSON_Delete(request);printf("Post-deauthorization disconnect/security: %u assertions passed\n",checks);
}
static void post_deauthorization_missing_receipt(void){
    /* Simulate persisted commit followed by power loss before receipt issuance. */
    cell_t *trust=find("keyvalet","trust_v1",false);keyvalet_lifecycle_t lc;CHECK(trust&&keyvalet_lifecycle_decode(trust->bytes,512,&lc));
    lc.state=KEYVALET_LC_DEAUTHORIZED;lc.authority_epoch=lc.policy_revision=UINT64_MAX;memset(lc.active_key,0,65);memset(lc.active_fingerprint,0,32);CHECK(keyvalet_lifecycle_encode(&lc,trust->bytes));
    initialize();CHECK(keyvalet_deauthorization_verify_init()==ESP_OK);CHECK(!keyvalet_admin_store_latest()->sequence&&receipt_signatures==0);
    char maximum_build[128];memset(maximum_build,'a',127);maximum_build[127]=0;receipt_build=maximum_build;
    cJSON *request=deauthorization_request(&lc),*r=deauthorization_query(request,10,true);deauthorization_evidence(r,request);cJSON_Delete(r);cJSON_Delete(request);receipt_build="host-only";
    printf("Post-deauthorization missing historical receipt: %u assertions passed\n",checks);
}
static void post_deauthorization_enrolled(void){
    initialize();CHECK(keyvalet_deauthorization_verify_init()==ESP_OK);keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc));
    cJSON *request=deauthorization_request(&lc),*r=deauthorization_query(request,10,true);code(r,"NOT_VERIFIED");cJSON_Delete(r);
    cJSON_ReplaceItemInObjectCaseSensitive(request,"lifecycle_epoch",cJSON_CreateString("ffffffffffffffffffffffffffffffff"));
    r=deauthorization_query(request,10,true);code(r,"NOT_VERIFIED");cJSON_Delete(r);CHECK(!receipt_signatures);cJSON_Delete(request);
    printf("Post-deauthorization enrolled/re-enrollment boundary: %u assertions passed\n",checks);
}
static void post_deauthorization_uncertain(void){
    initialize();CHECK(keyvalet_deauthorization_verify_init()==ESP_OK);fault_key="trust_v1";fault_mode=2;uint8_t p[40];common(p,40);
    cJSON *r=operate(KV_ADMIN_DEAUTHORIZE,p,40,0);CHECK(!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(r,"accepted")));cJSON_Delete(r);fault_key=NULL;fault_mode=0;
    cell_t *trust=find("keyvalet","trust_v1",false);keyvalet_lifecycle_t lc;CHECK(trust&&keyvalet_lifecycle_decode(trust->bytes,512,&lc)&&lc.state==KEYVALET_LC_DEAUTHORIZED);
    cJSON *request=deauthorization_request(&lc);r=deauthorization_query(request,10,true);code(r,"NOT_VERIFIED");cJSON_Delete(r);cJSON_Delete(request);
    printf("Post-deauthorization latched uncertainty: %u assertions passed\n",checks);
}
static void post_deauthorization_reenrolled(void){
    cell_t *trust=find("keyvalet","trust_v1",false);keyvalet_lifecycle_t old;CHECK(trust&&keyvalet_lifecycle_decode(trust->bytes,512,&old));
    keyvalet_lifecycle_t newer=old;memset(newer.lifecycle_epoch,9,16);memset(newer.installation,8,32);CHECK(keyvalet_lifecycle_encode(&newer,trust->bytes));
    old.authority_epoch++;old.policy_revision++;cJSON *request=deauthorization_request(&old);
    initialize();CHECK(keyvalet_deauthorization_verify_init()==ESP_OK);cJSON *r=deauthorization_query(request,10,true);code(r,"NOT_VERIFIED");CHECK(!receipt_signatures);cJSON_Delete(r);cJSON_Delete(request);
    printf("Post-deauthorization distinct re-enrollment: %u assertions passed\n",checks);
}

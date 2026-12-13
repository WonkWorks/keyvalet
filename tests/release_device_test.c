/* Real release state machine, codec, ADMIN parser/crypto, and physical gate.
 * All platform calls below are bounded in-memory fixtures; never a device. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "mbedtls/ecdsa.h"
/* Interpose only the production file's owned scratch allocations, not
 * libc/mbedTLS allocations. Every release must erase the entire allocation. */
static bool fail_workspace;
static unsigned workspace_allocations;
static unsigned fail_workspace_at,workspace_live;
static struct { void *pointer;size_t size; } workspaces[8];
static void *workspace_calloc(size_t count,size_t size){
    assert(count==1 && size>0 && size<=3072);
    ++workspace_allocations;
    if(fail_workspace||workspace_allocations==fail_workspace_at)return NULL;
    for(unsigned i=0;i<8;i++)if(!workspaces[i].pointer){
        workspaces[i].pointer=calloc(count,size);assert(workspaces[i].pointer);
        workspaces[i].size=size;++workspace_live;return workspaces[i].pointer;
    }
    abort();
}
static void workspace_free(void *p){
    assert(p);
    for(unsigned i=0;i<8;i++)if(workspaces[i].pointer==p){
        for(size_t j=0;j<workspaces[i].size;j++)assert(((uint8_t *)p)[j]==0);
        free(p);workspaces[i].pointer=NULL;--workspace_live;return;
    }
    abort();
}
#define calloc workspace_calloc
#define free workspace_free
#include "../main/release_device.c"
#undef calloc
#undef free

static unsigned checks;
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL %s:%u: %s\n",__FILE__,__LINE__,#x);abort();}++checks; } while(0)
static uint8_t flash_bytes[0x800000],table_bytes[3072];
static const esp_partition_t parts[]={
    {.type=0,.subtype=16,.address=0x10000,.size=0x280000},
    {.type=0,.subtype=17,.address=0x290000,.size=0x280000},
    {.type=1,.address=0x9000,.size=0x4000},
    {.type=1,.address=0xd000,.size=0x2000},
    {.type=1,.address=0xf000,.size=0x1000},
    {.type=1,.address=0x510000,.size=0x280000},
    {.type=1,.address=0x790000,.size=0x10000},
    {.type=1,.address=0x7a0000,.size=0x10000}};
static const char *const labels[]={"ota_0","ota_1","nvs","otadata","phy_init","journal","replay_nvs","tls_nvs"};
typedef struct {char ns[16],key[16];size_t n;uint8_t raw[1536];} cell_t;
static cell_t cells[32];
static char spaces[16][16];static unsigned space_count;
static unsigned nvs_opens,nvs_closes;
static unsigned running,selected,erases,selections,commits,fail_commit,fail_erase,entropy_depth;
static bool fail_after_commit,fail_after_erase,receipt_available=true,inputs_safe=true,image_compatible=true;
static esp_ota_img_states_t ota=ESP_OTA_IMG_VALID;
static int64_t clock_us=1000000;
static char answers[5][256];static unsigned answer_count;
static keyvalet_lifecycle_t old_lc,new_lc;
static keyvalet_settings_t settings;
static keyvalet_tls_public_status_t tls;
static mbedtls_ecp_keypair key;
static uint8_t stable_intent[1536];
static uint8_t clean_checkpoint[1536],adopting_checkpoint[1536];
static bool corrupt_readback;
static unsigned seed_value=7;
static int rng(void *ctx,unsigned char *p,size_t n){(void)ctx;while(n--){seed_value=seed_value*1664525U+1013904223U;*p++=(uint8_t)(seed_value>>24);}return 0;}
void esp_fill_random(void *p,size_t n){(void)rng(NULL,p,n);}
void keyvalet_status_led_confirm(keyvalet_led_confirmation_t state,uint32_t ms){(void)state;(void)ms;}
void bootloader_random_enable(void){CHECK(!entropy_depth);entropy_depth++;}
void bootloader_random_disable(void){CHECK(entropy_depth==1);entropy_depth--;}
int64_t esp_timer_get_time(void){return clock_us;}
SemaphoreHandle_t xSemaphoreCreateMutex(void){return (void *)1;}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned t){(void)t;CHECK(m);return 1;}
int xSemaphoreGive(SemaphoreHandle_t m){CHECK(m);return 1;}
esp_err_t keyvalet_lock_flash_begin(void){return ESP_OK;}
void keyvalet_lock_flash_end(void){}
esp_err_t keyvalet_device_maintenance_begin(void){return ESP_OK;}
void keyvalet_device_maintenance_end(void){}
esp_err_t keyvalet_device_status_get(keyvalet_device_status_t *st){
    memset(st,0,sizeof(*st));st->outputs_known=true;st->outputs.phase=KEYVALET_LOCK_PHASE_READY;
    for(unsigned i=0;i<4;i++){st->sensor_known[i]=true;st->sensor_monitoring_enabled[i]=true;}
    st->sensor_open[0]=!inputs_safe;st->sensor_alarm_active[0]=!inputs_safe;return ESP_OK;
}
esp_err_t keyvalet_settings_get(keyvalet_settings_t *out){*out=settings;return ESP_OK;}
bool keyvalet_settings_healthy(void){return true;}
bool keyvalet_bootstrap_local_health_confirmed(void){return true;}
bool keyvalet_maintenance_operational_safe(void){return true;}
static bool pair_qualified=true;
bool keyvalet_maintenance_pair_release_allowed(void){return pair_qualified;}
void keyvalet_readiness_service_revoke(void){}
bool keyvalet_security_lifecycle_get(keyvalet_lifecycle_t *out){
    nvs_handle_t h;keyvalet_trust_storage_t kind;
    if(nvs_open("keyvalet",NVS_READONLY,&h)!=ESP_OK)return false;
    bool ok=keyvalet_lifecycle_read(h,"keyvalet-001122abcdef",&kind,out)==ESP_OK&&kind==KEYVALET_TRUST_LIFECYCLE;
    nvs_close(h);return ok;
}
esp_err_t keyvalet_tls_public_status_get(keyvalet_tls_public_status_t *out){*out=tls;return ESP_OK;}
const char *keyvalet_tls_device_uid(void){return "keyvalet-001122abcdef";}
esp_err_t keyvalet_tls_state_receipt(const char *nonce,const char *operation,const char *hash,const uint8_t fp[32],char sig[129]){
    (void)nonce;(void)operation;(void)hash;CHECK(!memcmp(fp,tls.spki_sha256,32));
    memset(sig,'1',128);sig[128]=0;return receipt_available?ESP_OK:ESP_FAIL;
}
esp_err_t esp_read_mac(uint8_t *mac,int kind){(void)kind;uint8_t m[]={0,0x11,0x22,0xab,0xcd,0xef};memcpy(mac,m,6);return ESP_OK;}
void *esp_flash_default_chip=(void *)1;
esp_err_t esp_flash_read(void *chip,void *out,uint32_t at,size_t n){CHECK(chip&&at+n<=sizeof(flash_bytes));memcpy(out,flash_bytes+at,n);return ESP_OK;}
esp_err_t esp_flash_get_size(void *chip,uint32_t *n){CHECK(chip);*n=sizeof(flash_bytes);return ESP_OK;}
const esp_partition_t *esp_partition_find_first(int type,esp_partition_subtype_t sub,const char *name){
    for(unsigned i=0;i<8;i++)if(parts[i].type==(unsigned)type&&
        (name?!strcmp(name,labels[i]):parts[i].subtype==sub))return &parts[i];
    return NULL;
}
esp_err_t esp_partition_read(const esp_partition_t *p,size_t at,void *out,size_t n){CHECK(at+n<=p->size);memcpy(out,flash_bytes+p->address+at,n);return ESP_OK;}
esp_err_t esp_partition_erase_range(const esp_partition_t *p,size_t at,size_t n){
    CHECK((p==&parts[5]||p==&parts[6]||p==&parts[7])&&n==4096&&!(at%4096)&&at+n<=p->size);
    ++erases;if(fail_erase==erases&&!fail_after_erase)return ESP_FAIL;
    memset(flash_bytes+p->address+at,255,n);
    return fail_erase==erases?ESP_FAIL:ESP_OK;
}
const esp_partition_t *esp_ota_get_running_partition(void){return &parts[running];}
const esp_partition_t *esp_ota_get_boot_partition(void){return &parts[selected];}
esp_err_t esp_ota_get_state_partition(const esp_partition_t *p,esp_ota_img_states_t *out){(void)p;*out=ota;return ESP_OK;}
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *p){CHECK(p==&parts[1]&&keyvalet_release_adopting());selected=1;selections++;return ESP_OK;}
esp_err_t esp_image_verify(int mode,const esp_partition_pos_t *p,esp_image_metadata_t *out){(void)mode;out->image_len=p->offset?4096:2048;return image_compatible?ESP_OK:ESP_FAIL;}
esp_err_t esp_ota_get_partition_description(const esp_partition_t *p,esp_app_desc_t *out){
    memset(out,0,sizeof(*out));strcpy(out->project_name,"keyvalet");strcpy(out->idf_ver,"v5.5.5");
    strcpy(out->version,p==&parts[0]?"0.6.0-m6-recovery":"0.6.0-m6-normal");return ESP_OK;
}
static cell_t *cell(const char *ns,const char *k,bool create){
    cell_t *empty=NULL;for(unsigned i=0;i<32;i++){
        if(cells[i].n&&!strcmp(cells[i].ns,ns)&&!strcmp(cells[i].key,k))return &cells[i];
        if(!cells[i].n&&!empty)empty=&cells[i];
    }
    CHECK(!create||empty);if(create){strcpy(empty->ns,ns);strcpy(empty->key,k);}return create?empty:NULL;
}
esp_err_t nvs_open(const char *ns,int mode,nvs_handle_t *h){
    for(unsigned i=0;i<space_count;i++)if(!strcmp(spaces[i],ns)){*h=i+1;++nvs_opens;return ESP_OK;}
    if(mode==NVS_READONLY)return ESP_ERR_NVS_NOT_FOUND;
    CHECK(space_count<16);strcpy(spaces[space_count],ns);*h=++space_count;++nvs_opens;return ESP_OK;
}
void nvs_close(nvs_handle_t h){CHECK(h>0&&(unsigned)h<=space_count);++nvs_closes;}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *k,void *out,size_t *n){
    cell_t *c=cell(spaces[h-1],k,false);if(!c)return ESP_ERR_NVS_NOT_FOUND;
    size_t cap=*n;*n=c->n;if(!out)return ESP_OK;if(cap<c->n)return ESP_ERR_NVS_INVALID_LENGTH;
    memcpy(out,c->raw,c->n);
    if(corrupt_readback&&(!strcmp(k,"r0")||!strcmp(k,"r1"))){((uint8_t *)out)[0]^=1;corrupt_readback=false;}
    return ESP_OK;
}
static cell_t pending;
esp_err_t nvs_set_blob(nvs_handle_t h,const char *k,const void *p,size_t n){
    CHECK(n<=1536);memset(&pending,0,sizeof(pending));strcpy(pending.ns,spaces[h-1]);strcpy(pending.key,k);
    pending.n=n;memcpy(pending.raw,p,n);return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h){
    (void)h;++commits;if(fail_commit==commits&&!fail_after_commit)return ESP_FAIL;
    if(pending.n){*cell(pending.ns,pending.key,true)=pending;pending.n=0;}
    return fail_commit==commits?ESP_FAIL:ESP_OK;
}
esp_err_t nvs_erase_all(nvs_handle_t h){
    CHECK(owned_name(spaces[h-1]));for(unsigned i=0;i<32;i++)if(!strcmp(cells[i].ns,spaces[h-1]))cells[i].n=0;return ESP_OK;
}
esp_err_t nvs_get_stats(const char *ns,nvs_stats_t *s){CHECK(!strcmp(ns,"nvs"));s->free_entries=300;return ESP_OK;}
struct test_iterator {unsigned index;};static struct test_iterator iterator;
esp_err_t nvs_entry_find(const char *part,const char *ns,unsigned type,nvs_iterator_t *it){
    CHECK(!strcmp(part,"nvs")&&!ns&&type==NVS_TYPE_ANY);iterator.index=0;
    while(iterator.index<32&&!cells[iterator.index].n)iterator.index++;
    *it=iterator.index<32?&iterator:NULL;return *it?ESP_OK:ESP_ERR_NVS_NOT_FOUND;
}
esp_err_t nvs_entry_next(nvs_iterator_t *it){
    ++(*it)->index;while((*it)->index<32&&!cells[(*it)->index].n)++(*it)->index;
    if((*it)->index==32){*it=NULL;return ESP_ERR_NVS_NOT_FOUND;}return ESP_OK;
}
esp_err_t nvs_entry_info(nvs_iterator_t it,nvs_entry_info_t *out){
    strcpy(out->namespace_name,cells[it->index].ns);strcpy(out->key,cells[it->index].key);return ESP_OK;
}
void nvs_release_iterator(nvs_iterator_t it){(void)it;}
static void seed(const char *ns,const char *k,const uint8_t *p,size_t n){nvs_handle_t h;CHECK(nvs_open(ns,NVS_READWRITE,&h)==ESP_OK);CHECK(nvs_set_blob(h,k,p,n)==ESP_OK&&nvs_commit(h)==ESP_OK);}
static void ram_reset(void){
    memset(s_record,0,sizeof(s_record));memset(s_export,0,sizeof(s_export));
    s_present=s_restricted=s_authorized=false;s_lock=NULL;s_sector=s_arm_action=0;s_deadline=0;s_target_used=0;
    atomic_store(&s_blocked,false);atomic_store(&s_quarantine,false);atomic_store(&s_reboot,false);
    keyvalet_admin_usb_bootstrap_cancel();
    fail_commit=fail_erase=0;pending.n=0;corrupt_readback=false;
    unsigned opened=nvs_opens,closed=nvs_closes;
    keyvalet_release_init(ESP_OK);
    CHECK(nvs_opens-opened==nvs_closes-closed);
    CHECK(!workspace_live);
}
static void initialize(void){
    memset(cells,0,sizeof(cells));memset(spaces,0,sizeof(spaces));space_count=0;
    memset(flash_bytes,0x5a,sizeof(flash_bytes));memcpy(flash_bytes+0x8000,table_bytes,3072);
    uint8_t marker[16]={'K','V','R','E','L','E','A','S','E','1',1,2,0,0,0,0};
    memcpy(flash_bytes+0x10000+32,marker,16);marker[11]=1;memcpy(flash_bytes+0x290000+32,marker,16);
    running=selected=0;selections=erases=commits=0;inputs_safe=receipt_available=image_compatible=true;
    settings=(keyvalet_settings_t){.schema_version=5,.revision=1,.channels_approved=true,
        .default_door_open_timeout_s=90,.sensor_enabled={true,true,true,true},
        .sensor_monitoring_enabled={true,true,true,true},.lock_sensor_required={true,true}};
    tls=(keyvalet_tls_public_status_t){.active=true,.ready=true,.fingerprints_valid=true};
    memset(tls.spki_sha256,0x66,32);memset(tls.leaf_sha256,0x77,32);
    uint8_t raw[512];CHECK(keyvalet_lifecycle_encode(&old_lc,raw));seed("keyvalet","trust_v1",raw,512);
    seed("phy","cal_data",(const uint8_t *)"calibration",11);
    seed("keyvalet_wifi","station",(const uint8_t *)"test-data",9);
    ram_reset();CHECK(!keyvalet_release_blocked()&&!s_restricted&&!s_present);
}
static void existing_m6_upgrade(void){
    /* Accepted schema-2 installation, no RELEASE ever initiated. The early
     * gate must neither create a namespace nor touch any commissioned bytes.
     * These are synthetic fixtures, never exported device credentials. */
    initialize();
    uint8_t encoded[48];CHECK(keyvalet_settings_v5_encode(&settings,encoded));
    seed("keyvalet","settings_v5",encoded,sizeof(encoded));
    seed("kv_maintenance","firmware",(const uint8_t *)"existing",8);
    static cell_t saved_cells[32];static uint8_t saved_flash[0x800000];
    memcpy(saved_cells,cells,sizeof(cells));memcpy(saved_flash,flash_bytes,sizeof(flash_bytes));
    unsigned saved_commits=commits,saved_spaces=space_count,saved_allocations=workspace_allocations;
    for(unsigned boot=0;boot<3;boot++){
        ram_reset();
        CHECK(!s_present&&!s_restricted&&!keyvalet_release_blocked()&&!atomic_load(&s_quarantine));
        CHECK(commits==saved_commits&&space_count==saved_spaces&&!erases&&!selections);
        CHECK(!memcmp(cells,saved_cells,sizeof(cells))&&!memcmp(flash_bytes,saved_flash,sizeof(flash_bytes)));
        keyvalet_lifecycle_t actual;uint8_t expected[512],readback[512];
        CHECK(keyvalet_security_lifecycle_get(&actual));
        CHECK(keyvalet_lifecycle_encode(&old_lc,expected)&&keyvalet_lifecycle_encode(&actual,readback));
        CHECK(!memcmp(expected,readback,512));
        CHECK(workspace_allocations==saved_allocations);
    }
    /* An allocated but empty control namespace is NOT the no-transaction case. */
    nvs_handle_t handle;CHECK(nvs_open("kv_release",NVS_READWRITE,&handle)==ESP_OK);
    ram_reset();CHECK(s_restricted&&keyvalet_release_blocked()&&atomic_load(&s_quarantine));
    CHECK(commits==saved_commits&&!erases&&!selections&&!memcmp(cells,saved_cells,sizeof(cells)));
    fail_workspace=true;
    ram_reset();CHECK(s_restricted&&keyvalet_release_blocked()&&atomic_load(&s_quarantine));
    CHECK(workspace_allocations==saved_allocations+2&&!workspace_live);
    CHECK(commits==saved_commits&&!erases&&!selections&&!memcmp(cells,saved_cells,sizeof(cells)));
    fail_workspace=false;
    printf("PASS existing M6 upgrade: absent control preserves all fixture storage; empty control quarantines\n");
}
static void reply(const char *const *a,size_t n){CHECK(n<=5);answer_count=n;for(unsigned i=0;i<n;i++){CHECK(strlen(a[i])<256);strcpy(answers[i],a[i]);}}
static bool usb(const uint8_t *p,size_t n){answer_count=0;return keyvalet_release_usb(p,n,reply);}
static void arm_release(unsigned action,const uint8_t target_hash[32]){
    uint8_t p[120]={1,1,0};p[2]=(uint8_t)action;memcpy(p+3,s_uid,21);memcpy(p+24,s_record+KVR_DIGEST,32);
    if(target_hash)memcpy(p+56,target_hash,32);
    memset(p+88,0x44,32);
    CHECK(usb(p,sizeof(p))&&answer_count==5&&!strcmp(answers[0],"ARMED"));
}
static void physical(void){clock_us+=6000000;keyvalet_admin_usb_button_release(6000);}
static void authorize_cleanup(void){
    arm_release(1,NULL);physical();CHECK(usb((uint8_t[]){2},1)&&!strcmp(answers[0],"CLEANUP_AUTHORIZED"));
}
static void cleanup(void){
    authorize_cleanup();unsigned limit=1000;
    while(stage()!=KV_RELEASE_CLEAN&&--limit)CHECK(usb((uint8_t[]){3},1)&&
        (!strcmp(answers[0],"PROGRESS")||!strcmp(answers[0],"RELEASED_CLEAN")));
    CHECK(limit&&verify_clean()&&!selections);
}
static keyvalet_admin_challenge_t challenge(void){
    keyvalet_admin_challenge_t c={.action=KV_ADMIN_RELEASE,.length=104,.lifecycle=old_lc};
    memset(c.payload,0x11,32);keyvalet_release_put(c.payload+32,1,8);
    CHECK(keyvalet_release_profile_hash(c.payload+40));uint8_t set[160];
    CHECK(images(set)&&keyvalet_release_images_hash(set,c.payload+72));return c;
}
static void intent(void){
    keyvalet_admin_challenge_t c=challenge();
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    pair_qualified=false;CHECK(!strcmp(keyvalet_release_preflight(&c),"RELEASE_VERIFIED_PAIR_REQUIRED"));pair_qualified=true;
    CHECK(!strcmp(keyvalet_release_preflight(&c),"OK"));
    CHECK(!strcmp(keyvalet_release_begin(&c,"00000000000000000000000000000001"),"RELEASE_INTENT_DURABLE_REBOOT_REQUIRED"));
    CHECK(stage()==KV_RELEASE_INTENT&&s_present&&keyvalet_release_blocked()&&!erases&&!selections);
    memcpy(stable_intent,s_record,1536);
#else
    CHECK(!strcmp(keyvalet_release_preflight(&c),"RECOVERY_IMAGE_REQUIRED"));
    /* Feed a release-aware normal boot the same recovery-created control record. */
    uint8_t raw[1536]={0};memcpy(raw,"KVREL001",8);keyvalet_release_put(raw+12,1536,4);
    keyvalet_release_put(raw+KVR_STAGE,1,4);keyvalet_release_put(raw+KVR_GENERATION,1,8);
    memcpy(raw+KVR_UID,s_uid,21);raw[KVR_OPERATION+15]=1;memset(raw+KVR_NONCE,0x11,32);
    CHECK(keyvalet_admin_lifecycle_hash(&old_lc,raw+KVR_TRUST_HASH));memcpy(raw+KVR_INSTALLATION,old_lc.installation,32);
    memcpy(raw+KVR_EPOCH,old_lc.lifecycle_epoch,16);memcpy(raw+KVR_AUTHORITY,old_lc.active_fingerprint,32);
    memcpy(raw+KVR_SPKI,tls.spki_sha256,32);memcpy(raw+KVR_LEAF,tls.leaf_sha256,32);
    memcpy(raw+KVR_PROFILE,c.payload+40,32);CHECK(images(raw+KVR_IMAGES));
    CHECK(keyvalet_release_images_hash(raw+KVR_IMAGES,raw+KVR_IMAGE_SET));
    CHECK(keyvalet_settings_v5_encode(&settings,raw+KVR_SETTINGS));memset(raw+KVR_SIGNATURE,0x11,64);
    CHECK(save(raw));memcpy(stable_intent,s_record,1536);
#endif
    ram_reset();CHECK(s_restricted&&keyvalet_release_blocked()&&!atomic_load(&s_quarantine));
}
static void crypto_setup(void){
    mbedtls_ecp_keypair_init(&key);CHECK(!mbedtls_ecp_group_load(&key.MBEDTLS_PRIVATE(grp),MBEDTLS_ECP_DP_SECP256R1));
    CHECK(!mbedtls_mpi_lset(&key.MBEDTLS_PRIVATE(d),2));
    CHECK(!mbedtls_ecp_mul(&key.MBEDTLS_PRIVATE(grp),&key.MBEDTLS_PRIVATE(Q),&key.MBEDTLS_PRIVATE(d),&key.MBEDTLS_PRIVATE(grp).G,rng,NULL));
    memset(&old_lc,0,sizeof(old_lc));strcpy(old_lc.uid,"keyvalet-001122abcdef");
    old_lc.state=KEYVALET_LC_ENROLLED;old_lc.policy_revision=old_lc.authority_epoch=1;
    memset(old_lc.installation,0x22,32);memset(old_lc.lifecycle_epoch,0x33,16);memset(old_lc.transition,0x44,16);
    size_t n;CHECK(!mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp),&key.MBEDTLS_PRIVATE(grp).G,
        MBEDTLS_ECP_PF_UNCOMPRESSED,&n,old_lc.active_key,65));
    CHECK(digest(old_lc.active_key,65,old_lc.active_fingerprint));
    new_lc=old_lc;memset(new_lc.installation,0x88,32);memset(new_lc.lifecycle_epoch,0x99,16);memset(new_lc.transition,0xaa,16);
    CHECK(!mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp),&key.MBEDTLS_PRIVATE(Q),MBEDTLS_ECP_PF_UNCOMPRESSED,&n,new_lc.active_key,65));
    CHECK(digest(new_lc.active_key,65,new_lc.active_fingerprint));
}
static void sign_text(const char *text,uint8_t sig[64]){
    uint8_t hash[32];mbedtls_mpi r,s;mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);CHECK(digest(text,strlen(text),hash));
    CHECK(!mbedtls_ecdsa_sign(&key.MBEDTLS_PRIVATE(grp),&r,&s,&key.MBEDTLS_PRIVATE(d),hash,32,rng,NULL));
    CHECK(!mbedtls_mpi_write_binary(&r,sig,32)&&!mbedtls_mpi_write_binary(&s,sig+32,32));
    mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);
}
static void canonical_random(void *p,size_t n){memset(p,0x33,n);}
static void protocol_tests(void){
    keyvalet_admin_challenge_t c={0};uint8_t payload[104];memset(payload,0x11,32);
    keyvalet_release_put(payload+32,1,8);CHECK(keyvalet_release_profile_hash(payload+40));
    CHECK(keyvalet_admin_unhex("a012680334259eb4960ce5ac47766dbed43db4116e56de0a662dd8e715b99fce",payload+72,32));
    char ph[209],text[2048],canonical[1024],signature[129],install[65],epoch[33],opid[33],actual[1024];
    keyvalet_admin_hex(payload,104,ph);keyvalet_admin_hex(new_lc.installation,32,install);keyvalet_admin_hex(new_lc.lifecycle_epoch,16,epoch);
    snprintf(text,sizeof(text),"{\"type\":\"admin_begin\",\"protocol_version\":1,\"request_id\":\"00000000000000000000000000000001\",\"operation\":\"RELEASE_DEVICE\",\"payload_hex\":\"%s\"}",ph);
    cJSON *r=keyvalet_protocol_parse(text,strlen(text));CHECK(r);
    keyvalet_lifecycle_t lc=new_lc;lc.enabled=true;
    CHECK(!strcmp(keyvalet_admin_begin(&c,r,&lc,"11111111111111111111111111111111","22222222222222222222222222222222",1000000,esp_fill_random),"RELEASE_DISABLED_BINDING_REQUIRED"));
    lc=new_lc;lc.state=KEYVALET_LC_DEAUTHORIZED;
    CHECK(!strcmp(keyvalet_admin_begin(&c,r,&lc,"11111111111111111111111111111111","22222222222222222222222222222222",1000000,esp_fill_random),"NOT_ENROLLED"));
    CHECK(!strcmp(keyvalet_admin_begin(&c,r,&new_lc,"11111111111111111111111111111111","22222222222222222222222222222222",1000000,canonical_random),"CHALLENGE"));cJSON_Delete(r);
    snprintf(canonical,sizeof(canonical),"KEYVALET-ADMIN-V1\n%s\n%s\n%s\n1\n1\n%s\n%s\n%s\n00000000000000000000000000000002\n1800000000\n1800000060\nRELEASE_DEVICE\n%s\n",
        new_lc.uid,install,epoch,c.boot,c.session,c.challenge,c.payload_hash);
    uint8_t sig[64];sign_text(canonical,sig);keyvalet_admin_hex(sig,64,signature);
    snprintf(text,sizeof(text),"{\"type\":\"admin_proof\",\"protocol_version\":1,\"request_id\":\"%s\",\"device_uid\":\"%s\",\"installation_id_sha256\":\"%s\",\"lifecycle_epoch\":\"%s\",\"active_authority_epoch\":\"1\",\"device_policy_revision\":\"1\",\"boot_id\":\"%s\",\"session_id\":\"%s\",\"challenge\":\"%s\",\"operation_id\":\"00000000000000000000000000000002\",\"issued_at\":1800000000,\"expires_at\":1800000060,\"operation\":\"RELEASE_DEVICE\",\"payload_sha256\":\"%s\",\"signature\":\"%s\"}",
        c.request_id,new_lc.uid,install,epoch,c.boot,c.session,c.challenge,c.payload_hash,signature);
    r=keyvalet_protocol_parse(text,strlen(text));CHECK(r);
    keyvalet_admin_challenge_t bad=c;
    CHECK(!strcmp(keyvalet_admin_proof(&bad,r,&old_lc,2000000,1800000001,opid,actual),"POLICY_CHANGED"));
    bad=c;CHECK(!strcmp(keyvalet_admin_proof(&bad,r,&new_lc,31000000,1800000001,opid,actual),"CHALLENGE_EXPIRED"));
    bad=c;CHECK(!strcmp(keyvalet_admin_proof(&bad,r,&new_lc,2000000,1800000060,opid,actual),"PROOF_EXPIRED"));
    cJSON *uid=cJSON_GetObjectItemCaseSensitive(r,"device_uid");uid->valuestring[20]^=1;
    bad=c;CHECK(!strcmp(keyvalet_admin_proof(&bad,r,&new_lc,2000000,1800000001,opid,actual),"BINDING_MISMATCH"));uid->valuestring[20]^=1;
    cJSON *sig_value=cJSON_GetObjectItemCaseSensitive(r,"signature");char first=sig_value->valuestring[0];sig_value->valuestring[0]=first=='0'?'1':'0';
    bad=c;CHECK(!strcmp(keyvalet_admin_proof(&bad,r,&new_lc,2000000,1800000001,opid,actual),"INVALID_SIGNATURE"));sig_value->valuestring[0]=first;
    CHECK(!strcmp(keyvalet_admin_proof(&c,r,&new_lc,2000000,1800000001,opid,actual),"AUTHORIZED")&&!strcmp(actual,canonical));
    CHECK(!strcmp(keyvalet_admin_proof(&c,r,&new_lc,2000000,1800000001,opid,actual),"CHALLENGE_USED"));cJSON_Delete(r);
    uint8_t hash[32];char ch[65];CHECK(digest(canonical,strlen(canonical),hash));keyvalet_admin_hex(hash,32,ch);
    printf("ADMIN_VECTOR payload=%s canonical=%s\n",c.payload_hash,ch);
}
static void adoption(void){
    uint8_t target[512],h[32];CHECK(keyvalet_lifecycle_encode(&new_lc,target));CHECK(digest(target,512,h));
    arm_release(3,h);
    for(unsigned at=0;at<512;){unsigned n=512-at;if(n>220)n=220;uint8_t p[223]={5};
        keyvalet_release_put(p+1,at,2);memcpy(p+3,target+at,n);CHECK(usb(p,n+3));at+=n;}
    char record[65],th[65],nonce[65],client[65],canonical[512];
    keyvalet_admin_hex(s_record+KVR_DIGEST,32,record);keyvalet_admin_hex(h,32,th);keyvalet_admin_hex(s_nonce,32,nonce);keyvalet_admin_hex(s_client_nonce,32,client);
    snprintf(canonical,sizeof(canonical),"KEYVALET-RELEASE-ADOPT-V1\n%s\n%s\n%s\n%s\n%s\n%s\n",s_uid,record,th,s_boot,nonce,client);
    uint8_t proof[65]={2};sign_text(canonical,proof+1);physical();
    CHECK(usb(proof,65)&&!strcmp(answers[0],"ADOPTING_NORMAL_SELECTED_REBOOT_REQUIRED"));
    CHECK(stage()==KV_RELEASE_ADOPTING&&selected==1&&selections==1);
    memcpy(adopting_checkpoint,s_record,1536);
    CHECK(!usb(proof,65)||strcmp(answers[0],"ADOPTING_NORMAL_SELECTED_REBOOT_REQUIRED"));
    running=1;ram_reset();
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(s_restricted); /* The recovery binary never admits ordinary init. */
#else
    CHECK(!s_restricted&&keyvalet_release_adopting()&&keyvalet_release_blocked());
    CHECK(keyvalet_release_target(&new_lc)&&!keyvalet_release_target(&old_lc));
    uint8_t request_hash[32];memset(request_hash,0x12,32);
    CHECK(keyvalet_release_fresh_intent(&new_lc,tls.spki_sha256,tls.leaf_sha256,request_hash)!=ESP_OK);
    memset(tls.spki_sha256,0xbb,32);memset(tls.leaf_sha256,0xcc,32);
    CHECK(keyvalet_release_fresh_intent(&new_lc,tls.spki_sha256,tls.leaf_sha256,request_hash)==ESP_OK);
    ram_reset();CHECK(keyvalet_release_fresh_bound()&&keyvalet_release_adopting()&&!s_restricted);
    CHECK(keyvalet_release_fresh_intent(&new_lc,tls.spki_sha256,tls.leaf_sha256,request_hash)==ESP_OK);
    request_hash[0]^=1;CHECK(keyvalet_release_fresh_intent(&new_lc,tls.spki_sha256,tls.leaf_sha256,request_hash)==ESP_OK);
    CHECK(!memcmp(s_record+KVR_FRESH_REQUEST,request_hash,32)); /* Reauthorized complete FRESH request only. */
    uint8_t raw[512];CHECK(keyvalet_lifecycle_encode(&new_lc,raw));seed("keyvalet","trust_v1",raw,512);
    memset(tls.spki_sha256,0x66,32);memset(tls.leaf_sha256,0x77,32);
    CHECK(keyvalet_release_finish_adoption()!=ESP_OK); /* Old TLS identity cannot complete adoption. */
    memset(tls.spki_sha256,0xbb,32);memset(tls.leaf_sha256,0xcc,32);
    uint8_t retry[1536];memcpy(retry,s_record,sizeof(retry));
    for(unsigned cut=1;cut<=6;cut++){
        seed("kv_release","r0",retry,1536);seed("kv_release","r1",retry,1536);ram_reset();
        unsigned before_opens=nvs_opens,before_closes=nvs_closes;
        fail_workspace_at=workspace_allocations+cut;
        CHECK(keyvalet_release_finish_adoption()!=ESP_OK);fail_workspace_at=0;
        CHECK(!workspace_live&&keyvalet_release_blocked()&&atomic_load(&s_quarantine));
        CHECK(nvs_opens-before_opens==nvs_closes-before_closes);
        /* Readback allocation may fail after one mirror committed PAIRED.
         * Boot reconciliation must accept only the verified adjacent states. */
        ram_reset();CHECK(!atomic_load(&s_quarantine));
        CHECK(stage()==KV_RELEASE_ADOPTING||stage()==KV_RELEASE_PAIRED);
    }
    seed("kv_release","r0",retry,1536);seed("kv_release","r1",retry,1536);ram_reset();
    CHECK(keyvalet_release_finish_adoption()==ESP_OK&&!keyvalet_release_blocked());
    ram_reset();CHECK(stage()==KV_RELEASE_PAIRED&&!s_restricted&&!keyvalet_release_blocked());
    CHECK(!keyvalet_release_target(&old_lc));
#endif
}
static void fault_tests(void){
    /* Every byte of a committed record, including its digest, is protected. */
    uint8_t raw[1536];for(unsigned i=0;i<1536;i++){memcpy(raw,stable_intent,1536);raw[i]^=1;CHECK(!keyvalet_release_record_valid(raw,"keyvalet-001122abcdef"));}
    CHECK(keyvalet_release_choose(stable_intent,1,stable_intent,0,"keyvalet-001122abcdef")==0);
    CHECK(keyvalet_release_choose(stable_intent,0,stable_intent,0,"keyvalet-001122abcdef")==-1);
    CHECK(keyvalet_release_choose(stable_intent,1,stable_intent,-1,"keyvalet-001122abcdef")==-1);
    /* A real transaction cannot become ordinary startup on allocation failure.
     * Persistence is untouched, and the next boot can validate the same bytes. */
    initialize();seed("kv_release","r0",stable_intent,1536);seed("kv_release","r1",stable_intent,1536);
    unsigned before=commits;
    fail_workspace=true;ram_reset();fail_workspace=false;
    CHECK(atomic_load(&s_quarantine)&&s_restricted&&keyvalet_release_blocked()&&!s_present);
    CHECK(commits==before&&!erases&&!selections);
    CHECK(!memcmp(cell("kv_release","r0",false)->raw,stable_intent,1536));
    CHECK(!memcmp(cell("kv_release","r1",false)->raw,stable_intent,1536));
    ram_reset();CHECK(!atomic_load(&s_quarantine)&&s_present&&s_restricted);
    /* Before/after each mirror commit, including repair before a later generation. */
    for(unsigned after=0;after<2;after++)for(unsigned cut=1;cut<=4;cut++){
        initialize();seed("kv_release","r0",stable_intent,1536);seed("kv_release","r1",stable_intent,1536);ram_reset();
        fail_after_commit=after;fail_commit=commits+cut;CHECK(!advance(KV_RELEASE_DEFAULT,NULL));
        CHECK(keyvalet_release_blocked());ram_reset();CHECK(!atomic_load(&s_quarantine)&&s_restricted&&keyvalet_release_blocked());
        CHECK(stage()==KV_RELEASE_INTENT||stage()==KV_RELEASE_DEFAULT);
    }
    /* A cut in each dedicated erase stage, before and after the physical erase.
     * A reboot deliberately starts that stage at sector zero (idempotence). */
    for(unsigned st=KV_RELEASE_REPLAY;st<=KV_RELEASE_TLS;st++)for(unsigned after=0;after<2;after++){
        initialize();seed("kv_release","r0",stable_intent,1536);seed("kv_release","r1",stable_intent,1536);ram_reset();
        authorize_cleanup();while(stage()<st)CHECK(!strcmp(step(),"PROGRESS"));
        fail_after_erase=after;fail_erase=erases+1;CHECK(!strcmp(step(),"RELEASE_STORAGE_ERROR"));
        ram_reset();CHECK(stage()==st&&s_sector==0&&s_restricted&&keyvalet_release_blocked());cleanup();
        CHECK(!memcmp(s_record+KVR_UID,stable_intent+KVR_UID,KVR_TARGET-KVR_UID));
    }
    initialize();seed("kv_release","r0",stable_intent,1536);seed("kv_release","r1",stable_intent,1536);
    cell("kv_release","r0",false)->raw[100]^=1;ram_reset();CHECK(atomic_load(&s_quarantine)&&s_restricted);
    initialize();seed("kv_release","r0",stable_intent,1536);seed("kv_release","r1",stable_intent,1536);
    image_compatible=false;ram_reset();CHECK(atomic_load(&s_quarantine)&&s_restricted);image_compatible=true;
    initialize();nvs_handle_t h;CHECK(nvs_open("kv_release",NVS_READWRITE,&h)==ESP_OK);ram_reset();CHECK(atomic_load(&s_quarantine));
    /* Unknown namespace never gets deleted or accepted as clean. */
    initialize();seed("unclassified","key",(uint8_t *)"retain",6);CHECK(!inventory(false));
    CHECK(cell("unclassified","key",false));
    /* Default-NVS cleanup is restartable even when its commit outcome is unknown. */
    for(unsigned after=0;after<2;after++){
        initialize();seed("kv_release","r0",stable_intent,1536);seed("kv_release","r1",stable_intent,1536);ram_reset();
        authorize_cleanup();CHECK(!strcmp(step(),"PROGRESS"));fail_commit=commits+1;fail_after_commit=after;
        CHECK(!strcmp(step(),"RELEASE_STORAGE_ERROR"));ram_reset();CHECK(stage()==KV_RELEASE_DEFAULT&&s_restricted);
        cleanup();CHECK(cell("phy","cal_data",false));
    }
    /* Conflicting valid copies are not majority-voted or silently repaired. */
    memcpy(raw,stable_intent,1536);raw[KVR_OPERATION]^=1;CHECK(keyvalet_release_seal(raw));
    CHECK(keyvalet_release_choose(raw,1,stable_intent,1,"keyvalet-001122abcdef")==-1);
    initialize();seed("kv_release","r0",raw,1536);seed("kv_release","r1",stable_intent,1536);
    ram_reset();CHECK(s_restricted&&keyvalet_release_blocked()&&atomic_load(&s_quarantine));
    /* NVS init failure still permits bounded quarantine evidence, not normal startup. */
    keyvalet_release_init(ESP_FAIL);CHECK(s_restricted&&atomic_load(&s_quarantine));
    /* Stage adoption / bind FRESH / finalize PAIRED at every mirror commit. */
    for(unsigned phase=0;phase<3;phase++)for(unsigned after=0;after<2;after++)for(unsigned cut=1;cut<=4;cut++){
        initialize();
        for(unsigned i=0;i<32;i++)if(owned_name(cells[i].ns))cells[i].n=0;
        memset(flash_bytes+0x510000,255,0x280000);memset(flash_bytes+0x790000,255,0x20000);
        uint8_t old[1536],next[1536],target[512];CHECK(keyvalet_lifecycle_encode(&new_lc,target));
        memcpy(old,phase?adopting_checkpoint:clean_checkpoint,1536);
        if(phase==2){memset(old+KVR_FRESH_SPKI,0xbb,32);memset(old+KVR_FRESH_LEAF,0xcc,32);memset(old+KVR_FRESH_REQUEST,0x12,32);CHECK(keyvalet_release_seal(old));seed("keyvalet","trust_v1",target,512);}
        seed("kv_release","r0",old,1536);seed("kv_release","r1",old,1536);ram_reset();CHECK(!atomic_load(&s_quarantine));
        memcpy(next,old,1536);keyvalet_release_put(next+KVR_GENERATION,keyvalet_release_get(old+KVR_GENERATION,8)+1,8);
        memcpy(next+KVR_PREVIOUS,old+KVR_DIGEST,32);
        if(phase==0){keyvalet_release_put(next+KVR_STAGE,KV_RELEASE_ADOPTING,4);memcpy(next+KVR_TARGET,target,512);}
        if(phase==1){memset(next+KVR_FRESH_SPKI,0xbb,32);memset(next+KVR_FRESH_LEAF,0xcc,32);memset(next+KVR_FRESH_REQUEST,0x12,32);}
        if(phase==2)keyvalet_release_put(next+KVR_STAGE,KV_RELEASE_PAIRED,4);
        fail_after_commit=after;fail_commit=commits+cut;CHECK(!save(next));CHECK(keyvalet_release_blocked());
        ram_reset();CHECK(!atomic_load(&s_quarantine));
        CHECK(phase==2?(stage()==KV_RELEASE_ADOPTING||stage()==KV_RELEASE_PAIRED):keyvalet_release_blocked());
    }
    initialize();seed("kv_release","r0",stable_intent,1536);seed("kv_release","r1",stable_intent,1536);ram_reset();
    corrupt_readback=true;CHECK(!advance(KV_RELEASE_DEFAULT,NULL)&&atomic_load(&s_quarantine));
    ram_reset();CHECK(s_restricted&&keyvalet_release_blocked()&&!atomic_load(&s_quarantine));
    flash_bytes[0x290000+100]^=1;ram_reset();CHECK(atomic_load(&s_quarantine));
}
int main(int argc,char **argv){
    CHECK(argc==2);FILE *f=fopen(argv[1],"rb");CHECK(f&&fread(table_bytes,1,3072,f)==3072);fclose(f);
    crypto_setup();protocol_tests();existing_m6_upgrade();initialize();keyvalet_admin_challenge_t c=challenge();
    CHECK(keyvalet_admin_payload_valid(KV_ADMIN_RELEASE,c.payload,104));
    CHECK(!keyvalet_admin_payload_valid(KV_ADMIN_RELEASE,c.payload,103));c.payload[40]^=1;
    CHECK(!keyvalet_admin_payload_valid(KV_ADMIN_RELEASE,c.payload,104));
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    receipt_available=false;c=challenge();unsigned saved=commits;
    CHECK(!strcmp(keyvalet_release_begin(&c,"00000000000000000000000000000001"),"RELEASE_RECEIPT_UNAVAILABLE"));
    CHECK(commits==saved&&!s_present&&!keyvalet_release_blocked());receipt_available=true;
#endif
    intent();
    CHECK(!strcmp(step(),"RELEASE_PAUSED_NOT_SAFE"));
    arm_release(1,NULL);CHECK(usb((uint8_t[]){2},1)&&!strcmp(answers[0],"PHYSICAL_CONFIRMATION_OR_SAFE_INPUTS_REQUIRED"));
    arm_release(1,NULL);physical();clock_us+=16000000;
    CHECK(usb((uint8_t[]){2},1)&&!strcmp(answers[0],"PHYSICAL_CONFIRMATION_OR_SAFE_INPUTS_REQUIRED"));
    authorize_cleanup();inputs_safe=false;unsigned before=erases;
    CHECK(!strcmp(step(),"RELEASE_PAUSED_NOT_SAFE")&&erases==before);inputs_safe=true;
    s_authorized=false;cleanup();
    memcpy(clean_checkpoint,s_record,1536);
    CHECK(cell("phy","cal_data",false)&&!memcmp(cell("phy","cal_data",false)->raw,"calibration",11));
    CHECK(!memcmp(flash_bytes+0x8000,table_bytes,3072)&&flash_bytes[0xd000]==0x5a&&flash_bytes[0x7b0000]==0x5a);
    uint8_t query[33]={0};memset(query+1,0x33,32);CHECK(usb(query,33));
    CHECK(strstr(s_export,"\"released_clean\":true")&&strstr(s_export,"AUTHORIZED_INTENT_NOT_ERASE_COMPLETION"));
    CHECK(!memcmp(s_record+KVR_SIGNATURE,stable_intent+KVR_SIGNATURE,64));
    flash_bytes[0x7a0000]=0;CHECK(!verify_clean());flash_bytes[0x7a0000]=255;
    /* Same UID cannot reuse the old key, installation or epoch. */
    uint8_t target[512];CHECK(keyvalet_lifecycle_encode(&old_lc,target));
    CHECK(!advance(KV_RELEASE_ADOPTING,target)&&stage()==KV_RELEASE_CLEAN);atomic_store(&s_blocked,true);
    adoption();fault_tests();
    char ph[65],ih[65],rh[65];uint8_t h[32];keyvalet_release_profile_hash(h);keyvalet_admin_hex(h,32,ph);
    keyvalet_release_images_hash(stable_intent+KVR_IMAGES,h);keyvalet_admin_hex(h,32,ih);
    keyvalet_release_receipt_hash(stable_intent,h);keyvalet_admin_hex(h,32,rh);
    printf("VECTORS profile=%s image_set=%s receipt=%s\n",ph,ih,rh);
    CHECK(!workspace_live);
    printf("PASS RELEASE_DEVICE %s: %u checks\n",
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        "recovery",
#else
        "normal",
#endif
        checks);mbedtls_ecp_keypair_free(&key);return 0;
}

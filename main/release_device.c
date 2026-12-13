#include "release_device.h"
#include "admin_protocol.h"
#include "release_record.h"
#include "admin_usb.h"
#include "bootstrap.h"
#include "device_controller.h"
#include "hardware_io.h"
#include "input_monitor.h"
#include "journal.h"
#include "maintenance.h"
#include "piezo.h"
#include "readiness_service.h"
#include "security.h"
#include "tls_identity.h"
#include "usb_provision.h"
#include "esp_flash.h"
#include "esp_image_format.h"
#include "esp_mac.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "bootloader_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "mbedtls/sha256.h"
#include "mbedtls/platform_util.h"
#include "sdkconfig.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Both applications must contain the role-specific capability. The approved
 * image-set digest binds the entire verified binary, not just this marker. */
const volatile uint8_t keyvalet_release_capability[16] __attribute__((used)) =
    {'K','V','R','E','L','E','A','S','E','1',1,
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    2,
#else
    1,
#endif
    0,0,0,0};
static const char *const owned[]={"keyvalet","keyvalet_wifi","kv_maintenance",
    "keyvalet_jrnl","keyvalet_sync","nvs.net80211"};
static uint8_t s_record[KV_RELEASE_BYTES];
static char s_uid[22],s_export[4096];
static atomic_bool s_blocked,s_quarantine,s_reboot;
static bool s_present,s_restricted,s_authorized;
static SemaphoreHandle_t s_lock;
static size_t s_sector;
static unsigned s_arm_action;
static int64_t s_deadline;
static uint8_t s_nonce[32],s_target[512],s_target_hash[32];
static uint8_t s_client_nonce[32];
static size_t s_target_used;
static char s_boot[33];

static unsigned stage(void){return (unsigned)keyvalet_release_get(s_record+KVR_STAGE,4);}
bool keyvalet_release_blocked(void){return atomic_load(&s_blocked);}
bool keyvalet_release_restricted_boot(void){return s_restricted;}
bool keyvalet_release_adopting(void){return s_present&&!atomic_load(&s_quarantine)&&stage()==KV_RELEASE_ADOPTING;}
static bool digest(const void *p,size_t n,uint8_t out[32]){return !mbedtls_sha256(p,n,out,0);}
static bool identity(void){
    uint8_t mac[6];if(esp_read_mac(mac,ESP_MAC_WIFI_STA)!=ESP_OK)return false;
    snprintf(s_uid,sizeof(s_uid),"keyvalet-%02x%02x%02x%02x%02x%02x",mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);return true;
}
static int read_record(nvs_handle_t h,const char *key,uint8_t raw[1536]){
    size_t n=1536;esp_err_t e=nvs_get_blob(h,key,raw,&n);
    return e==ESP_ERR_NVS_NOT_FOUND?0:e==ESP_OK&&n==1536?1:-1;
}
static bool write_record(nvs_handle_t h,const char *key,const uint8_t raw[1536]){
    uint8_t *readback=calloc(1,KV_RELEASE_BYTES);size_t n=KV_RELEASE_BYTES;
    if(!readback)return false;
    bool ok=false;
    if(keyvalet_lock_flash_begin()!=ESP_OK)goto done;
    ok=nvs_set_blob(h,key,raw,1536)==ESP_OK&&nvs_commit(h)==ESP_OK&&
        nvs_get_blob(h,key,readback,&n)==ESP_OK&&n==1536&&!memcmp(raw,readback,1536);
    keyvalet_lock_flash_end();
done:
    mbedtls_platform_zeroize(readback,KV_RELEASE_BYTES);free(readback);return ok;
}
static bool save(uint8_t next[1536]){
    /* Latch before attempting persistence: never fall back to cached authority
     * after a write/commit/readback with an uncertain result. */
    atomic_store(&s_blocked,true);
    if(!keyvalet_release_seal(next)||!keyvalet_release_record_valid(next,s_uid))return false;
    if(s_present&&!keyvalet_release_successor(s_record,next))return false;
    nvs_handle_t h;
    if(nvs_open("kv_release",NVS_READWRITE,&h)!=ESP_OK)goto failed;
    bool ok=true;
    /* First repair a power-cut mirror, so no interrupted update can leave a
     * two-generation gap. Never use this to repair an invalid/corrupt record. */
    if(s_present)ok=write_record(h,"r0",s_record)&&write_record(h,"r1",s_record);
    if(ok)ok=write_record(h,"r0",next)&&write_record(h,"r1",next);
    nvs_close(h);
    if(!ok)goto failed;
    memcpy(s_record,next,1536);s_present=true;return true;
failed:
    atomic_store(&s_quarantine,true);return false;
}
static bool advance(unsigned next_stage,const uint8_t *target){
    uint8_t *next=calloc(1,KV_RELEASE_BYTES);
    if(!next){atomic_store(&s_blocked,true);atomic_store(&s_quarantine,true);return false;}
    memcpy(next,s_record,KV_RELEASE_BYTES);
    uint64_t gen=keyvalet_release_get(next+KVR_GENERATION,8);
    bool ok=false;
    if(gen!=UINT64_MAX){
        keyvalet_release_put(next+KVR_GENERATION,gen+1,8);
        keyvalet_release_put(next+KVR_STAGE,next_stage,4);
        memcpy(next+KVR_PREVIOUS,s_record+KVR_DIGEST,32);
        if(target)memcpy(next+KVR_TARGET,target,512);
        ok=save(next);
    }
    mbedtls_platform_zeroize(next,KV_RELEASE_BYTES);free(next);return ok;
}
static const esp_partition_t *data_partition(const char *name,uint32_t address,size_t size){
    const esp_partition_t *p=esp_partition_find_first(ESP_PARTITION_TYPE_DATA,ESP_PARTITION_SUBTYPE_ANY,name);
    return p&&p->address==address&&p->size==size&&!p->encrypted?p:NULL;
}
static bool layout(void){
    uint32_t flash=0;
    return esp_flash_get_size(esp_flash_default_chip,&flash)==ESP_OK&&flash==0x800000&&
        data_partition("nvs",0x9000,0x4000)&&data_partition("otadata",0xd000,0x2000)&&
        data_partition("phy_init",0xf000,0x1000)&&data_partition("journal",0x510000,0x280000)&&
        data_partition("replay_nvs",0x790000,0x10000)&&data_partition("tls_nvs",0x7a0000,0x10000);
}
static bool flash_hash(uint32_t address,size_t size,uint8_t out[32]){
    uint8_t bytes[512];mbedtls_sha256_context c;mbedtls_sha256_init(&c);
    bool ok=!mbedtls_sha256_starts(&c,0);
    for(size_t at=0;ok&&at<size;){size_t n=size-at;if(n>sizeof(bytes))n=sizeof(bytes);
        ok=esp_flash_read(esp_flash_default_chip,bytes,address+at,n)==ESP_OK&&
            !mbedtls_sha256_update(&c,bytes,n);at+=n;}
    if(ok)ok=!mbedtls_sha256_finish(&c,out);
    mbedtls_sha256_free(&c);return ok;
}
static bool capability(const esp_partition_t *p,size_t size,unsigned role){
    uint8_t bytes[527],needle[16]={'K','V','R','E','L','E','A','S','E','1',1,0,0,0,0,0};
    needle[11]=(uint8_t)role;
    for(size_t at=0;at<size;at+=512){size_t n=size-at;if(n>sizeof(bytes))n=sizeof(bytes);
        if(esp_partition_read(p,at,bytes,n)!=ESP_OK)return false;
        for(size_t i=0;i+16<=n;i++)if(!memcmp(bytes+i,needle,16))return true;
    }return false;
}
static bool images(uint8_t out[160]){
#ifndef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    (void)out;return false;
#endif
    if(!layout()||keyvalet_release_capability[10]!=1)return false;
    memset(out,0,160);const esp_partition_t *run=esp_ota_get_running_partition();
    if(!run||esp_ota_get_boot_partition()!=run)return false;
    const esp_partition_t *slots[]={esp_partition_find_first(ESP_PARTITION_TYPE_APP,ESP_PARTITION_SUBTYPE_APP_OTA_0,NULL),
        esp_partition_find_first(ESP_PARTITION_TYPE_APP,ESP_PARTITION_SUBTYPE_APP_OTA_1,NULL)};
    bool found[2]={false,false};
    for(unsigned i=0;i<2;i++){
        const esp_partition_t *p=slots[i];esp_app_desc_t desc;esp_image_metadata_t m={0};
        if(!p||p->address!=(i?0x290000:0x10000)||p->size!=0x280000||p->encrypted||
           esp_ota_get_partition_description(p,&desc)!=ESP_OK||strcmp(desc.project_name,"keyvalet")||
           strcmp(desc.idf_ver,"v5.5.5"))return false;
        unsigned role=!strcmp(desc.version,"0.6.0-m6-normal")?1:!strcmp(desc.version,"0.6.0-m6-recovery")?2:0;
        esp_partition_pos_t pos={.offset=p->address,.size=p->size};
        if(!role||found[role-1]||esp_image_verify(ESP_IMAGE_VERIFY,&pos,&m)!=ESP_OK||!m.image_len||
           m.image_len>p->size||!capability(p,m.image_len,role))return false;
        found[role-1]=true;unsigned at=(role-1)*40;
        keyvalet_release_put(out+at,p->address,4);keyvalet_release_put(out+at+4,m.image_len,4);
        if(!flash_hash(p->address,m.image_len,out+at+8))return false;
    }
    esp_image_metadata_t loader={0};esp_partition_pos_t pos={.offset=0,.size=0x8000};
    if(esp_image_verify(ESP_IMAGE_VERIFY,&pos,&loader)!=ESP_OK||!loader.image_len||loader.image_len>0x8000)return false;
    keyvalet_release_put(out+80,loader.image_len,4);keyvalet_release_put(out+148,1,4);
    uint8_t table[32];
    return keyvalet_admin_unhex("ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad",table,32)&&
        flash_hash(0,loader.image_len,out+84)&&flash_hash(0x8000,3072,out+116)&&!memcmp(table,out+116,32);
}
static bool images_unchanged(void){
    uint8_t actual[160];return images(actual)&&!memcmp(actual,s_record+KVR_IMAGES,160);
}
static bool owned_name(const char *name){
    for(unsigned i=0;i<sizeof(owned)/sizeof(owned[0]);i++)if(!strcmp(name,owned[i]))return true;
    return false;
}
static bool inventory(bool clean){
    nvs_iterator_t it=NULL;esp_err_t e=nvs_entry_find("nvs",NULL,NVS_TYPE_ANY,&it);bool ok=true;
    while(e==ESP_OK){nvs_entry_info_t info;
        if(nvs_entry_info(it,&info)!=ESP_OK){ok=false;break;}
        if(owned_name(info.namespace_name)){if(clean){ok=false;break;}}
        else if(!strcmp(info.namespace_name,"phy")){
            if(strcmp(info.key,"cal_version")&&strcmp(info.key,"cal_mac")&&strcmp(info.key,"cal_data")){ok=false;break;}
        }else if(strcmp(info.namespace_name,"kv_release")||
                 (strcmp(info.key,"r0")&&strcmp(info.key,"r1"))){ok=false;break;}
        e=nvs_entry_next(&it);
    }
    if(it)nvs_release_iterator(it);
    return ok&&(e==ESP_OK||e==ESP_ERR_NVS_NOT_FOUND);
}
static bool no_credentials(void){return inventory(true);}
static bool safe_inputs(void){
    keyvalet_device_status_t st;
    if(keyvalet_device_status_get(&st)!=ESP_OK||!st.outputs_known||st.outputs.active[0]||
       st.outputs.active[1]||st.outputs.phase!=KEYVALET_LOCK_PHASE_READY)return false;
    for(unsigned i=0;i<4;i++)if(st.sensor_monitoring_enabled[i]&&
        (!st.sensor_known[i]||st.sensor_open[i]||st.sensor_alarm_active[i]))return false;
    return true;
}
static bool erased(const esp_partition_t *p){
    if(!p)return false;
    uint8_t bytes[512];
    for(size_t at=0;at<p->size;at+=sizeof(bytes)){
        if(esp_partition_read(p,at,bytes,sizeof(bytes))!=ESP_OK)return false;
        for(unsigned i=0;i<sizeof(bytes);i++)if(bytes[i]!=255)return false;
    }return true;
}
static bool verify_clean(void){
    return layout()&&images_unchanged()&&no_credentials()&&
        erased(data_partition("replay_nvs",0x790000,0x10000))&&
        erased(data_partition("journal",0x510000,0x280000))&&
        erased(data_partition("tls_nvs",0x7a0000,0x10000));
}
void keyvalet_release_init(esp_err_t nvs_result){
    atomic_store(&s_blocked,true);s_restricted=true;
    bool uid_ok=identity();s_lock=xSemaphoreCreateMutex();
    if(nvs_result!=ESP_OK||!uid_ok||!s_lock){atomic_store(&s_quarantine,true);return;}
    nvs_handle_t h;esp_err_t e=nvs_open("kv_release",NVS_READONLY,&h);
    if(e==ESP_ERR_NVS_NOT_FOUND){s_restricted=false;atomic_store(&s_blocked,false);return;}
    if(e!=ESP_OK){atomic_store(&s_quarantine,true);return;}
    /* Startup runs on the small IDF main stack. These scratch lifetimes do
     * not overlap: retain the chosen record before reusing the workspace.
     * No shared scratch state or allocation is needed for an absent namespace. */
    union {
        uint8_t records[2][KV_RELEASE_BYTES];
        struct { keyvalet_lifecycle_t current,target; } paired;
        uint8_t raw[KEYVALET_LIFECYCLE_BYTES];
    } *work=calloc(1,sizeof(*work));
    if(!work){nvs_close(h);atomic_store(&s_quarantine,true);return;}
    int ar=read_record(h,"r0",work->records[0]),br=read_record(h,"r1",work->records[1]);nvs_close(h);
    int selected=keyvalet_release_choose(work->records[0],ar,work->records[1],br,s_uid);
    if(selected<0){atomic_store(&s_quarantine,true);goto done;}
    memcpy(s_record,work->records[selected],KV_RELEASE_BYTES);s_present=true;
    if(stage()!=KV_RELEASE_PAIRED&&!images_unchanged()){atomic_store(&s_quarantine,true);goto done;}
    if(stage()==KV_RELEASE_CLEAN&&!verify_clean()){atomic_store(&s_quarantine,true);goto done;}
    if(stage()==KV_RELEASE_PAIRED){
        keyvalet_trust_storage_t kind;
        if(nvs_open("keyvalet",NVS_READONLY,&h)!=ESP_OK){atomic_store(&s_quarantine,true);goto done;}
        e=keyvalet_lifecycle_read(h,s_uid,&kind,&work->paired.current);nvs_close(h);
        if(e!=ESP_OK||kind!=KEYVALET_TRUST_LIFECYCLE||
           !keyvalet_lifecycle_decode(s_record+KVR_TARGET,512,&work->paired.target)||
           memcmp(work->paired.current.lifecycle_epoch,work->paired.target.lifecycle_epoch,16)){
            atomic_store(&s_quarantine,true);goto done;}
        s_restricted=false;atomic_store(&s_blocked,false);
    }
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    else if(stage()==KV_RELEASE_ADOPTING){
        /* New credentials may be initialized only after a durable, physically
         * and new-key-authorized target exists. All ordinary authority stays gated. */
        size_t size=sizeof(work->raw);
        e=nvs_open("keyvalet",NVS_READONLY,&h);
        if(e==ESP_OK){e=nvs_get_blob(h,"trust_v1",work->raw,&size);nvs_close(h);}
        if(e!=ESP_ERR_NVS_NOT_FOUND&&(e!=ESP_OK||size!=512||memcmp(work->raw,s_record+KVR_TARGET,512))){
            atomic_store(&s_quarantine,true);goto done;
        }
        if(e==ESP_OK&&!keyvalet_release_fresh_bound()){atomic_store(&s_quarantine,true);goto done;}
        s_restricted=false;
    }
#endif
done:
    mbedtls_platform_zeroize(work,sizeof(*work));
    free(work);
}
bool keyvalet_release_settings(keyvalet_settings_t *settings){
    if(!settings||!s_present||atomic_load(&s_quarantine)||
       !keyvalet_settings_v5_decode(s_record+KVR_SETTINGS,48,settings))return false;
    settings->revision=1;settings->default_door_open_timeout_s=90;
    settings->lock_enabled[0]=settings->lock_enabled[1]=false;
    return true; /* Retained physical monitoring is safety hardware configuration. */
}
bool keyvalet_release_target(const keyvalet_lifecycle_t *target){
    if(!s_present)return !atomic_load(&s_quarantine);
    if(!keyvalet_release_adopting()||!target)return false;
    uint8_t raw[512];return keyvalet_lifecycle_encode(target,raw)&&!memcmp(raw,s_record+KVR_TARGET,512);
}
bool keyvalet_release_fresh_bound(void){
    return keyvalet_release_adopting()&&keyvalet_release_nonzero(s_record+KVR_FRESH_REQUEST,32);
}
bool keyvalet_release_fresh_bindings(const uint8_t spki[32],const uint8_t leaf[32],const uint8_t request_hash[32]){
    if(!s_present)return !atomic_load(&s_quarantine);
    if(!keyvalet_release_adopting()||s_restricted||!spki||!leaf||!request_hash||
       !keyvalet_release_nonzero(spki,32)||!keyvalet_release_nonzero(leaf,32)||!keyvalet_release_nonzero(request_hash,32)||
       !memcmp(spki,s_record+KVR_SPKI,32)||!memcmp(leaf,s_record+KVR_LEAF,32))return false;
    return true; /* Updating this binding still requires a new complete FRESH proof/physical gate. */
}
esp_err_t keyvalet_release_fresh_intent(const keyvalet_lifecycle_t *target,
    const uint8_t spki[32],const uint8_t leaf[32],const uint8_t request_hash[32]){
    if(!s_present)return atomic_load(&s_quarantine)?ESP_ERR_NOT_ALLOWED:ESP_OK;
    if(!s_lock||!keyvalet_release_target(target)||!keyvalet_release_fresh_bindings(spki,leaf,request_hash))return ESP_ERR_NOT_ALLOWED;
    xSemaphoreTake(s_lock,portMAX_DELAY);bool ok=false;
    if(keyvalet_release_fresh_bound()&&!memcmp(spki,s_record+KVR_FRESH_SPKI,32)&&
       !memcmp(leaf,s_record+KVR_FRESH_LEAF,32)&&!memcmp(request_hash,s_record+KVR_FRESH_REQUEST,32))ok=true;
    else{
        uint8_t next[1536];memcpy(next,s_record,1536);uint64_t gen=keyvalet_release_get(next+KVR_GENERATION,8);
        if(gen!=UINT64_MAX){
            keyvalet_release_put(next+KVR_GENERATION,gen+1,8);memcpy(next+KVR_PREVIOUS,s_record+KVR_DIGEST,32);
            memcpy(next+KVR_FRESH_SPKI,spki,32);memcpy(next+KVR_FRESH_LEAF,leaf,32);memcpy(next+KVR_FRESH_REQUEST,request_hash,32);
            ok=save(next);
        }
    }
    xSemaphoreGive(s_lock);return ok?ESP_OK:ESP_FAIL;
}
esp_err_t keyvalet_release_finish_adoption(void){
    if(!keyvalet_release_adopting()||s_restricted||!s_lock)return ESP_ERR_INVALID_STATE;
    /* This also runs from app_main after a physically authorized adoption. */
    struct { keyvalet_lifecycle_t lc;keyvalet_tls_public_status_t tls; } *work=calloc(1,sizeof(*work));
    if(!work){atomic_store(&s_blocked,true);atomic_store(&s_quarantine,true);return ESP_ERR_NO_MEM;}
    esp_err_t result=ESP_ERR_INVALID_STATE;
    if(!keyvalet_release_fresh_bound()||!keyvalet_bootstrap_local_health_confirmed()||!keyvalet_security_lifecycle_get(&work->lc)||
       !keyvalet_release_target(&work->lc)||!images_unchanged()||
       keyvalet_tls_public_status_get(&work->tls)!=ESP_OK||!work->tls.ready||!work->tls.active||!work->tls.fingerprints_valid||
       work->tls.candidate||memcmp(work->tls.spki_sha256,s_record+KVR_FRESH_SPKI,32)||
       memcmp(work->tls.leaf_sha256,s_record+KVR_FRESH_LEAF,32))goto done;
    xSemaphoreTake(s_lock,portMAX_DELAY);bool ok=advance(KV_RELEASE_PAIRED,NULL);
    if(ok)atomic_store(&s_blocked,false);
    xSemaphoreGive(s_lock);result=ok?ESP_OK:ESP_FAIL;
done:
    mbedtls_platform_zeroize(work,sizeof(*work));free(work);return result;
}
const char *keyvalet_release_preflight(const keyvalet_admin_challenge_t *c){
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    (void)c;return "RECOVERY_IMAGE_REQUIRED";
#else
    if(!s_lock||atomic_load(&s_blocked)||atomic_load(&s_quarantine)||!c||
       c->action!=KV_ADMIN_RELEASE||!keyvalet_release_payload(c->payload,c->length)||
       c->lifecycle.state!=KEYVALET_LC_ENROLLED||c->lifecycle.enabled||c->lifecycle.successor_present||
       strcmp(c->lifecycle.uid,s_uid))return "RELEASE_DISABLED_BINDING_REQUIRED";
    esp_ota_img_states_t ota;const esp_partition_t *run=esp_ota_get_running_partition();
    uint8_t set[160],hash[32];nvs_stats_t stats;
    if(!keyvalet_bootstrap_local_health_confirmed()||!keyvalet_maintenance_operational_safe()||
       !keyvalet_settings_healthy()||!safe_inputs()||esp_ota_get_state_partition(run,&ota)!=ESP_OK||
       ota!=ESP_OTA_IMG_VALID)return "RELEASE_LOCAL_HEALTH_REQUIRED";
    if(!keyvalet_maintenance_pair_release_allowed())return "RELEASE_VERIFIED_PAIR_REQUIRED";
    if(!inventory(false))return "RELEASE_UNKNOWN_STORAGE";
    /* Space for two durable records and one copy-on-write replacement, plus
     * namespace/blob indices. No automatic erase, formatting or GC assumptions. */
    if(nvs_get_stats("nvs",&stats)!=ESP_OK||stats.free_entries<164)return "RELEASE_STORAGE_CAPACITY";
    if(!images(set)||!keyvalet_release_images_hash(set,hash)||memcmp(hash,c->payload+72,32))return "RELEASE_IMAGE_SET_MISMATCH";
    keyvalet_tls_public_status_t tls;
    if(keyvalet_tls_public_status_get(&tls)!=ESP_OK||!tls.active||!tls.ready||!tls.fingerprints_valid||tls.candidate)return "RELEASE_RECEIPT_UNAVAILABLE";
    return "OK";
#endif
}
const char *keyvalet_release_begin(const keyvalet_admin_challenge_t *c,const char operation[33]){
    const char *code=keyvalet_release_preflight(c);if(strcmp(code,"OK"))return code;
    uint8_t next[1536]={0},hash[32];keyvalet_tls_public_status_t tls;keyvalet_settings_t settings;
    if(keyvalet_tls_public_status_get(&tls)!=ESP_OK||keyvalet_settings_get(&settings)!=ESP_OK||
       !keyvalet_admin_unhex(operation,next+KVR_OPERATION,16))return "RELEASE_PREPARE_FAILED";
    memcpy(next,"KVREL001",8);keyvalet_release_put(next+12,1536,4);
    keyvalet_release_put(next+KVR_STAGE,KV_RELEASE_INTENT,4);
    uint64_t generation=s_present?keyvalet_release_get(s_record+KVR_GENERATION,8):0;
    if(generation==UINT64_MAX)return "RELEASE_GENERATION_EXHAUSTED";
    keyvalet_release_put(next+KVR_GENERATION,generation+1,8);
    if(s_present)memcpy(next+KVR_PREVIOUS,s_record+KVR_DIGEST,32);
    memcpy(next+KVR_UID,s_uid,21);memcpy(next+KVR_NONCE,c->payload,32);
    if(!keyvalet_admin_lifecycle_hash(&c->lifecycle,next+KVR_TRUST_HASH)||
       !keyvalet_settings_v5_encode(&settings,next+KVR_SETTINGS)||!images(next+KVR_IMAGES)||
       !keyvalet_release_images_hash(next+KVR_IMAGES,next+KVR_IMAGE_SET))return "RELEASE_PREPARE_FAILED";
    memcpy(next+KVR_INSTALLATION,c->lifecycle.installation,32);memcpy(next+KVR_EPOCH,c->lifecycle.lifecycle_epoch,16);
    memcpy(next+KVR_AUTHORITY,c->lifecycle.active_fingerprint,32);memcpy(next+KVR_SPKI,tls.spki_sha256,32);
    memcpy(next+KVR_LEAF,tls.leaf_sha256,32);memcpy(next+KVR_PROFILE,c->payload+40,32);
    char nonce[65],snapshot[65],signature[129];
    if(!keyvalet_release_receipt_hash(next,hash))return "RELEASE_PREPARE_FAILED";
    keyvalet_admin_hex(next+KVR_NONCE,32,nonce);keyvalet_admin_hex(hash,32,snapshot);
    /* The signed statement is an authorized INTENT, never a claim that erase
     * has completed. It is exposed only after durable retirement readback. */
    if(keyvalet_tls_state_receipt(nonce,operation,snapshot,tls.spki_sha256,signature)!=ESP_OK||
       !keyvalet_admin_unhex(signature,next+KVR_SIGNATURE,64))return "RELEASE_RECEIPT_UNAVAILABLE";
    if(keyvalet_device_maintenance_begin()!=ESP_OK)return "RELEASE_QUIESCENCE_REQUIRED";
    bool ok=safe_inputs();
    if(ok){xSemaphoreTake(s_lock,portMAX_DELAY);ok=save(next);xSemaphoreGive(s_lock);}
    keyvalet_device_maintenance_end();
    if(!ok)return atomic_load(&s_blocked)?"RELEASE_UNCERTAIN_REBOOT_REQUIRED":"RELEASE_INPUTS_NOT_SAFE";
    atomic_store(&s_reboot,true);keyvalet_readiness_service_revoke();
    keyvalet_journal_post(KEYVALET_EVENT_LIFECYCLE_TRANSITION,0,16,keyvalet_journal_operation(operation),KV_RELEASE_INTENT);
    return "RELEASE_INTENT_DURABLE_REBOOT_REQUIRED";
}
static const char *step_once(void){
    if(!s_authorized||!s_restricted||atomic_load(&s_quarantine)||!safe_inputs())return "RELEASE_PAUSED_NOT_SAFE";
    if(!layout()||!inventory(false)){atomic_store(&s_quarantine,true);return "RELEASE_QUARANTINE";}
    unsigned st=stage();
    if(st==KV_RELEASE_INTENT){return images_unchanged()&&advance(KV_RELEASE_DEFAULT,NULL)?"PROGRESS":"RELEASE_QUARANTINE";}
    if(st==KV_RELEASE_DEFAULT){
        for(unsigned i=0;i<sizeof(owned)/sizeof(owned[0]);i++){
            nvs_handle_t h;esp_err_t e=nvs_open(owned[i],NVS_READWRITE,&h);
            if(e!=ESP_OK)return "RELEASE_STORAGE_ERROR";
            if(keyvalet_lock_flash_begin()!=ESP_OK){nvs_close(h);return "RELEASE_STORAGE_ERROR";}
            e=nvs_erase_all(h);if(e==ESP_OK)e=nvs_commit(h);
            keyvalet_lock_flash_end();nvs_close(h);
            if(e!=ESP_OK)return "RELEASE_STORAGE_ERROR";
        }
        return no_credentials()&&advance(KV_RELEASE_REPLAY,NULL)?"PROGRESS":"RELEASE_STORAGE_ERROR";
    }
    if(st>=KV_RELEASE_REPLAY&&st<=KV_RELEASE_TLS){
        const char *name=st==KV_RELEASE_REPLAY?"replay_nvs":st==KV_RELEASE_JOURNAL?"journal":"tls_nvs";
        uint32_t address=st==KV_RELEASE_REPLAY?0x790000:st==KV_RELEASE_JOURNAL?0x510000:0x7a0000;
        size_t size=st==KV_RELEASE_JOURNAL?0x280000:0x10000;
        const esp_partition_t *p=data_partition(name,address,size);
        if(!p||s_sector>=size||s_sector%4096)return "RELEASE_QUARANTINE";
        /* TLS always last; immutable signed intent survives in default NVS. */
        if(keyvalet_lock_flash_begin()!=ESP_OK)return "RELEASE_STORAGE_ERROR";
        esp_err_t erase_result=esp_partition_erase_range(p,s_sector,4096);
        keyvalet_lock_flash_end();
        if(erase_result!=ESP_OK)return "RELEASE_STORAGE_ERROR";
        uint8_t bytes[256];
        for(size_t at=0;at<4096;at+=sizeof(bytes)){
            if(esp_partition_read(p,s_sector+at,bytes,sizeof(bytes))!=ESP_OK)return "RELEASE_STORAGE_ERROR";
            for(unsigned i=0;i<sizeof(bytes);i++)if(bytes[i]!=255)return "RELEASE_READBACK_FAILED";
        }
        s_sector+=4096;
        if(s_sector==size){if(!advance(st+1,NULL))return "RELEASE_QUARANTINE";s_sector=0;}
        return "PROGRESS";
    }
    if(st==KV_RELEASE_VERIFY){
        if(!verify_clean())return "RELEASE_VERIFICATION_FAILED";
        if(!advance(KV_RELEASE_CLEAN,NULL))return "RELEASE_QUARANTINE";
        s_authorized=false;return "RELEASED_CLEAN";
    }
    return "RELEASE_NOT_CLEANING";
}
static const char *step(void){
    const char *code=step_once();
    if(strcmp(code,"PROGRESS")&&strcmp(code,"RELEASED_CLEAN")&&
       strcmp(code,"RELEASE_PAUSED_NOT_SAFE")&&strcmp(code,"RELEASE_NOT_CLEANING")){
        s_authorized=false;atomic_store(&s_quarantine,true);
    }
    return code;
}
static bool status(const uint8_t nonce[32]){
    char nh[65],record[65],profile[65],set[65],receipt[1041],signature[129],rh[65],image_hex[321],target_hash[65],fresh_spki[65],fresh_leaf[65],fresh_request[65];uint8_t hash[32];
    keyvalet_admin_hex(nonce,32,nh);keyvalet_admin_hex(s_record+KVR_DIGEST,32,record);
    keyvalet_release_profile_hash(hash);keyvalet_admin_hex(hash,32,profile);
    uint8_t actual[160];bool image_ok=images(actual)&&keyvalet_release_images_hash(actual,hash);
    keyvalet_admin_hex(image_ok?hash:(uint8_t[32]){0},32,set);
    keyvalet_admin_hex(image_ok?actual:(uint8_t[160]){0},160,image_hex);
    digest(s_record+KVR_TARGET,512,hash);keyvalet_admin_hex(hash,32,target_hash);
    keyvalet_admin_hex(s_record+KVR_FRESH_SPKI,32,fresh_spki);keyvalet_admin_hex(s_record+KVR_FRESH_LEAF,32,fresh_leaf);
    keyvalet_admin_hex(s_record+KVR_FRESH_REQUEST,32,fresh_request);
    keyvalet_admin_hex(s_record+KVR_UID,KVR_SIGNATURE-KVR_UID,receipt);
    keyvalet_admin_hex(s_record+KVR_SIGNATURE,64,signature);
    keyvalet_release_receipt_hash(s_record,hash);keyvalet_admin_hex(hash,32,rh);
    bool owned_empty=no_credentials();
    bool replay_erased=erased(data_partition("replay_nvs",0x790000,0x10000));
    bool journal_erased=erased(data_partition("journal",0x510000,0x280000));
    bool tls_erased=erased(data_partition("tls_nvs",0x7a0000,0x10000));
    bool approved=image_ok&&s_present&&!memcmp(actual,s_record+KVR_IMAGES,160);
    bool clean=s_present&&!atomic_load(&s_quarantine)&&stage()==KV_RELEASE_CLEAN&&
        owned_empty&&replay_erased&&journal_erased&&tls_erased&&approved;
    const esp_partition_t *run=esp_ota_get_running_partition();esp_ota_img_states_t ota;
    bool ota_known=run&&esp_ota_get_state_partition(run,&ota)==ESP_OK;
    int n=snprintf(s_export,sizeof(s_export),
        "{\"protocol\":\"RELEASE-USB-V1\",\"uid\":\"%s\",\"nonce\":\"%s\",\"stage\":%u,"
        "\"quarantine\":%s,\"released_clean\":%s,\"unsigned_physical_evidence\":true,"
        "\"old_authority_retired\":%s,\"owned_nvs_empty\":%s,\"replay_erased\":%s,"
        "\"journal_erased\":%s,\"tls_erased\":%s,\"approved_images_match\":%s,\"receipt_present\":%s,"
        "\"ordinary_authority_blocked\":%s,\"variant\":\"%s\",\"running_offset\":%u,\"ota_state\":%d,"
        "\"image_identity_hex\":\"%s\",\"target_lifecycle_sha256\":\"%s\","
        "\"fresh_spki_sha256\":\"%s\",\"fresh_leaf_sha256\":\"%s\",\"fresh_request_sha256\":\"%s\","
        "\"generation\":\"%llu\",\"record_sha256\":\"%s\",\"profile_sha256\":\"%s\","
        "\"actual_image_set_sha256\":\"%s\",\"images_verified\":%s,\"inputs_safe\":%s,"
        "\"reboot_required\":%s,\"receipt_kind\":\"AUTHORIZED_INTENT_NOT_ERASE_COMPLETION\","
        "\"receipt_body_hex\":\"%s\",\"receipt_sha256\":\"%s\",\"receipt_signature\":\"%s\"}",
        s_uid,nh,s_present?stage():0,atomic_load(&s_quarantine)?"true":"false",clean?"true":"false",
        s_present?"true":"false",owned_empty?"true":"false",replay_erased?"true":"false",
        journal_erased?"true":"false",tls_erased?"true":"false",approved?"true":"false",s_present?"true":"false",
        keyvalet_release_blocked()?"true":"false",
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        "recovery",
#else
        "normal",
#endif
        run?(unsigned)run->address:0,ota_known?(int)ota:-1,image_hex,target_hash,fresh_spki,fresh_leaf,fresh_request,
        (unsigned long long)keyvalet_release_get(s_record+KVR_GENERATION,8),record,profile,set,
        image_ok?"true":"false",safe_inputs()?"true":"false",atomic_load(&s_reboot)?"true":"false",receipt,rh,signature);
    return n>0&&(size_t)n<sizeof(s_export);
}
static void cancel(void){
    if(s_arm_action)keyvalet_admin_usb_bootstrap_cancel();
    s_arm_action=0;s_deadline=0;s_target_used=0;memset(s_target,0,sizeof(s_target));
}
static bool handoff(void){
    if(!keyvalet_release_adopting()||!images_unchanged()||!safe_inputs())return false;
    const esp_partition_t *normal=esp_partition_find_first(ESP_PARTITION_TYPE_APP,
        keyvalet_release_get(s_record+KVR_IMAGES,4)==0x10000?ESP_PARTITION_SUBTYPE_APP_OTA_0:ESP_PARTITION_SUBTYPE_APP_OTA_1,NULL);
    if(!normal)return false;
    if(normal==esp_ota_get_running_partition())return true;
    return esp_ota_set_boot_partition(normal)==ESP_OK&&esp_ota_get_boot_partition()==normal;
}
bool keyvalet_release_usb(const uint8_t *p,size_t n,keyvalet_tls_usb_reply_t reply){
    if(!p||!n||!reply||!s_lock)return false;
    if(p[0]==7&&n==1){
        const char *items[]={keyvalet_release_finish_adoption()==ESP_OK?"PAIRED_NEW_LIFECYCLE":"ADOPTION_NOT_CONFIRMED"};
        reply(items,1);return true;
    }
    xSemaphoreTake(s_lock,portMAX_DELAY);bool ok=false;const char *code=NULL;
    if(s_deadline&&esp_timer_get_time()>=s_deadline)cancel();
    if(p[0]==0&&n==33&&keyvalet_release_nonzero(p+1,32)&&status(p+1)){
        char len[12],hash[65];uint8_t h[32];digest(s_export,strlen(s_export),h);keyvalet_admin_hex(h,32,hash);
        snprintf(len,sizeof(len),"%u",(unsigned)strlen(s_export));const char *items[]={"RELEASE-USB-V1",len,hash};reply(items,3);ok=true;
    }else if(p[0]==4&&n==4){
        size_t at=p[1]|((size_t)p[2]<<8),count=p[3],total=strlen(s_export);
        if(count&&count<=100&&at<=total&&count<=total-at){char hex[201];keyvalet_admin_hex((uint8_t *)s_export+at,count,hex);const char *items[]={hex};reply(items,1);ok=true;}
    }else if(atomic_load(&s_quarantine)||!s_present||atomic_load(&s_reboot))code="RELEASE_QUARANTINE_OR_REBOOT_REQUIRED";
    else if(p[0]==1&&n==120&&p[1]==1&&p[2]>=1&&p[2]<=3&&
            !memcmp(p+3,s_uid,21)&&!memcmp(p+24,s_record+KVR_DIGEST,32)&&keyvalet_release_nonzero(p+88,32)){
        unsigned action=p[2];
        if((action==1&&(!s_restricted||stage()>KV_RELEASE_VERIFY))||
           (action==2&&(!s_restricted||stage()!=KV_RELEASE_ADOPTING))||
           (action==3&&(stage()!=KV_RELEASE_CLEAN||!verify_clean()))||
           (action!=3&&keyvalet_release_nonzero(p+56,32))||
           (action==3&&!keyvalet_release_nonzero(p+56,32)))goto done;
        cancel();if(keyvalet_admin_usb_physical_armed()||!keyvalet_admin_usb_bootstrap_arm())goto done;
        s_arm_action=action;memcpy(s_target_hash,p+56,32);memcpy(s_client_nonce,p+88,32);
        /* Restricted boot has not started Wi-Fi. Enable the pinned SDK's
         * internal ADC entropy source only here, never alongside RF/TLS. */
        uint8_t boot[16];bootloader_random_enable();
        esp_fill_random(s_nonce,32);esp_fill_random(boot,16);
        bootloader_random_disable();keyvalet_admin_hex(boot,16,s_boot);
        s_deadline=esp_timer_get_time()+60000000;
        char nonce[65];keyvalet_admin_hex(s_nonce,32,nonce);
        const char *items[]={"ARMED",s_boot,nonce,"60","FIVE_SECOND_RELEASE_BEFORE_TEN_REQUIRED"};reply(items,5);ok=true;
    }else if(p[0]==5&&n>3&&n<=223&&s_arm_action==3){
        size_t at=p[1]|((size_t)p[2]<<8),count=n-3;
        if(at==s_target_used&&count<=512-at){memcpy(s_target+at,p+3,count);s_target_used+=count;code="OK";}else cancel();
    }else if(p[0]==2&&s_arm_action){
        unsigned action=s_arm_action;bool physical=keyvalet_admin_usb_bootstrap_consume();
        s_arm_action=0;
        if(!physical||!safe_inputs()){code="PHYSICAL_CONFIRMATION_OR_SAFE_INPUTS_REQUIRED";goto done;}
        if(action==1&&n==1){s_authorized=true;code="CLEANUP_AUTHORIZED";}
        else if(action==2&&n==1){code=handoff()?"NORMAL_SELECTED_REBOOT_REQUIRED":"HANDOFF_FAILED_RECONCILE";atomic_store(&s_reboot,true);}
        else if(action==3&&n==65&&s_target_used==512&&stage()==KV_RELEASE_CLEAN&&verify_clean()){
            uint8_t h[32];keyvalet_lifecycle_t target;char record[65],target_hash[65],nonce[65],client_nonce[65],signature[129],canonical[512];
            if(!digest(s_target,512,h)||memcmp(h,s_target_hash,32)||!keyvalet_lifecycle_decode(s_target,512,&target))goto done;
            keyvalet_admin_hex(s_record+KVR_DIGEST,32,record);keyvalet_admin_hex(h,32,target_hash);
            keyvalet_admin_hex(s_nonce,32,nonce);keyvalet_admin_hex(p+1,64,signature);
            keyvalet_admin_hex(s_client_nonce,32,client_nonce);
            int len=snprintf(canonical,sizeof(canonical),"KEYVALET-RELEASE-ADOPT-V1\n%s\n%s\n%s\n%s\n%s\n%s\n",s_uid,record,target_hash,s_boot,nonce,client_nonce);
            if(len<=0||(size_t)len>=sizeof(canonical)||!keyvalet_admin_signature(target.active_key,canonical,signature))goto done;
            if(!advance(KV_RELEASE_ADOPTING,s_target)){code="ADOPTION_UNCERTAIN_REBOOT_AND_RECONCILE";goto done;}
            code=handoff()?"ADOPTING_NORMAL_SELECTED_REBOOT_REQUIRED":"ADOPTING_HANDOFF_REQUIRED";atomic_store(&s_reboot,true);
        }
        cancel();
    }else if(p[0]==3&&n==1)code=step();
    else if(p[0]==6&&n==1){cancel();s_authorized=false;code="CANCELLED";}
done:
    if(code){const char *items[]={code};reply(items,1);ok=true;}
    xSemaphoreGive(s_lock);return ok;
}
esp_err_t keyvalet_release_start_restricted(const keyvalet_hardware_profile_t *profile){
    if(!s_restricted)return ESP_ERR_INVALID_STATE;
    keyvalet_settings_t settings={.schema_version=5,.revision=1,.default_door_open_timeout_s=90,
        .channels_approved=true,.sensor_enabled={true,true,true,true},
        .sensor_monitoring_enabled={true,true,true,true},.lock_sensor_required={true,true}};
    if(s_present&&!atomic_load(&s_quarantine)&&!keyvalet_release_settings(&settings))return ESP_FAIL;
    esp_err_t e=keyvalet_piezo_init(profile);if(e!=ESP_OK)return e;
    e=keyvalet_device_controller_start_release(profile,&settings);if(e!=ESP_OK)return e;
    e=keyvalet_input_monitor_start(profile,keyvalet_device_input_callbacks());if(e!=ESP_OK)return e;
    return keyvalet_usb_provision_start(profile);
}

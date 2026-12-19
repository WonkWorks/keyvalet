#include "factory_usb.h"
#include "image_role.h"
#include "admin_usb.h"
#include "admin_protocol.h"
#include "bootstrap.h"
#include "bootstrap_usb.h"
#include "security.h"
#include "settings.h"
#include "maintenance.h"
#include "hardware_io.h"
#include "journal.h"
#include "network_manager.h"
#include "tls_identity.h"
#include "readiness_service.h"
#include "esp_flash.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/sha256.h"
#include "sdkconfig.h"
#include "release_device.h"
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

/* Fresh commissioning remains absent-trust only; release adds an exact target. */
const volatile uint8_t keyvalet_factory_capability[16] __attribute__((used)) =
    {'K','V','M','6','F','R','E','S','H',1,1,2,0,0,0,0};
static SemaphoreHandle_t s_lock;
static uint8_t s_request[KEYVALET_FRESH_REQUEST_BYTES],s_nonce[32];
static size_t s_used;
static int64_t s_deadline;
static bool s_armed;
static atomic_bool s_busy,s_reboot;
static char s_export[1536];
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
static uint8_t s_transfer_hash[32];
static char s_boot[33];
static keyvalet_lifecycle_t s_proposed;
#endif
enum { UID=2, INSTALL=23, KEY=55, FP=120, PACKAGE=152, NORMAL=184,
       RECOVERY=216, LOADER=248, TABLE=280, SIZES=312, SPKI=324,
       LEAF=356, EPOCH=388, TRANSITION=404 };
static bool nonzero(const uint8_t *p,size_t n){while(n--)if(*p++)return true;return false;}
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
static uint32_t le32(const uint8_t *p){return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
#endif
static void clear(void){
    if(s_armed)keyvalet_admin_usb_bootstrap_cancel();
    s_armed=false;s_deadline=0;s_used=0;atomic_store(&s_busy,false);
    memset(s_request,0,sizeof(s_request));memset(s_nonce,0,sizeof(s_nonce));
}
bool keyvalet_factory_usb_mutation_blocked(void){return atomic_load(&s_busy)||atomic_load(&s_reboot);}
void keyvalet_factory_usb_expire(void){
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    if(s_deadline&&esp_timer_get_time()>=s_deadline)clear();
    xSemaphoreGive(s_lock);
}
static bool actual_image(uint8_t hash[32],size_t *length){
    const esp_partition_t *p=esp_ota_get_running_partition();
    if(!p||p->size!=0x280000||(p->address!=0x10000&&p->address!=0x290000))return false;
    esp_partition_pos_t pos={.offset=p->address,.size=p->size};esp_image_metadata_t m={0};
    if(esp_image_verify(ESP_IMAGE_VERIFY,&pos,&m)!=ESP_OK||!m.image_len||m.image_len>p->size)return false;
    mbedtls_sha256_context ctx;mbedtls_sha256_init(&ctx);uint8_t bytes[512];
    bool ok=mbedtls_sha256_starts(&ctx,0)==0;
    for(size_t at=0;ok&&at<m.image_len;){size_t n=m.image_len-at;if(n>sizeof(bytes))n=sizeof(bytes);
        ok=esp_partition_read(p,at,bytes,n)==ESP_OK&&!mbedtls_sha256_update(&ctx,bytes,n);at+=n;}
    if(ok)ok=!mbedtls_sha256_finish(&ctx,hash);
    mbedtls_sha256_free(&ctx);*length=m.image_len;return ok;
}
static bool startup_status(const uint8_t nonce[32]){
    char nh[65],ih[65],boot[33],fp[65],installation[65],epoch[33];
    uint8_t image[32];size_t length=0;keyvalet_lifecycle_t lc={0};
    const esp_partition_t *p=esp_ota_get_running_partition();esp_ota_img_states_t ota;
    bool image_ok=actual_image(image,&length),known=p&&esp_ota_get_state_partition(p,&ota)==ESP_OK;
    bool lifecycle=keyvalet_security_lifecycle_get(&lc);
    keyvalet_trust_storage_t trust=keyvalet_security_trust_storage();
    const char *classification=trust==KEYVALET_TRUST_EMPTY?"FRESH":
        trust==KEYVALET_TRUST_M5_IMPORT_REQUIRED?"LEGACY_INELIGIBLE":
        trust==KEYVALET_TRUST_LIFECYCLE&&lifecycle?(lc.state==KEYVALET_LC_DEAUTHORIZED?"DEAUTHORIZED":"ENROLLED"):"INVALID";
    if(!keyvalet_readiness_service_boot(boot))return false;
    keyvalet_admin_hex(nonce,32,nh);keyvalet_admin_hex(image_ok?image:(uint8_t[32]){0},32,ih);
    keyvalet_admin_hex(lc.active_fingerprint,32,fp);keyvalet_admin_hex(lc.installation,32,installation);keyvalet_admin_hex(lc.lifecycle_epoch,16,epoch);
    int n=snprintf(s_export,sizeof(s_export),
        "{\"protocol\":\"FACTORY-USB-V1\",\"nonce\":\"%s\",\"uid\":\"%s\",\"boot\":\"%s\","
        "\"variant\":\"%s\",\"offset\":%u,\"image_sha256\":\"%s\",\"image_bytes\":%u,\"image_verified\":%s,"
        "\"boot_health\":%s,\"ota_state\":%d,\"trust\":\"%s\",\"enabled\":%s,\"actuation_inhibited\":" KEYVALET_ACTUATION_INHIBITED_JSON ","
        "\"installation_sha256\":\"%s\",\"authority_sha256\":\"%s\",\"lifecycle_epoch\":\"%s\",\"reboot_required\":%s}",
        nh,keyvalet_tls_device_uid(),boot,
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        "recovery",
#else
        "normal",
#endif
        p?(unsigned)p->address:0,ih,(unsigned)length,image_ok?"true":"false",
        keyvalet_bootstrap_local_health_confirmed()?"true":"false",known?(int)ota:-1,classification,
        lifecycle&&lc.enabled?"true":"false",installation,fp,epoch,atomic_load(&s_reboot)?"true":"false");
    return n>0&&(size_t)n<sizeof(s_export);
}
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
static bool table_matches(void){
    uint8_t bytes[256],digest[32],expected[32];
    if(!keyvalet_admin_unhex("ad5968bd80275039f52efe875ee6ce7d765ab27b74b79bae8406de9383c5dfad",expected,32)||
       memcmp(expected,s_request+TABLE,32))return false;
    mbedtls_sha256_context ctx;mbedtls_sha256_init(&ctx);
    bool ok=!mbedtls_sha256_starts(&ctx,0);
    for(unsigned at=0;ok&&at<3072;at+=sizeof(bytes)){
        ok=esp_flash_read(esp_flash_default_chip,bytes,0x8000+at,sizeof(bytes))==ESP_OK&&
            !mbedtls_sha256_update(&ctx,bytes,sizeof(bytes));
    }
    if(ok)ok=!mbedtls_sha256_finish(&ctx,digest)&&!memcmp(digest,expected,32);
    mbedtls_sha256_free(&ctx);return ok;
}
static bool bindings(bool check_security){
    keyvalet_tls_public_status_t tls={0};char boot[33];
    keyvalet_lock_status_t outputs={0};keyvalet_journal_stats_t journal={0};
    keyvalet_network_status_t network={0};
    bool trust_ok=true;
    if(check_security){
        keyvalet_lifecycle_t current;
        trust_ok=keyvalet_security_is_available()&&(keyvalet_security_trust_storage()==KEYVALET_TRUST_EMPTY||
            (keyvalet_release_fresh_bound()&&keyvalet_security_lifecycle_get(&current)&&keyvalet_release_target(&current)));
    }
    if(!trust_ok||
       !keyvalet_bootstrap_local_health_confirmed()||!keyvalet_settings_healthy()||!keyvalet_maintenance_healthy()||!keyvalet_bootstrap_pair_validated()||
       keyvalet_lock_status_get(&outputs)!=ESP_OK||outputs.active[0]||outputs.active[1]||
       outputs.phase!=KEYVALET_LOCK_PHASE_READY||keyvalet_journal_get_stats(&journal)!=ESP_OK||journal.health==KEYVALET_JOURNAL_UNAVAILABLE||
       keyvalet_network_status_get(&network)!=ESP_OK||!network.connected||
       !keyvalet_readiness_service_boot(boot)||strcmp(boot,s_boot)||
       keyvalet_tls_public_status_get(&tls)!=ESP_OK||!tls.active||!tls.ready||!tls.writable||tls.candidate||!tls.fingerprints_valid||
       memcmp(tls.spki_sha256,s_request+SPKI,32)||memcmp(tls.leaf_sha256,s_request+LEAF,32))return false;
    const esp_partition_t *run=esp_ota_get_running_partition(),*recovery=esp_ota_get_next_update_partition(run);
    if(!table_matches())return false;
    return keyvalet_bootstrap_image_hash(run,le32(s_request+SIZES),s_request+NORMAL,"0.6.0-m6-normal")&&
        keyvalet_bootstrap_image_hash(recovery,le32(s_request+SIZES+4),s_request+RECOVERY,"0.6.0-m6-recovery")&&
        keyvalet_bootstrap_loader_hash(le32(s_request+SIZES+8),s_request+LOADER);
}
static bool authorize(const keyvalet_lifecycle_t *proposed,void *context){
    (void)context;uint8_t a[512],b[512];
    return keyvalet_lifecycle_encode(proposed,a)&&keyvalet_lifecycle_encode(&s_proposed,b)&&!memcmp(a,b,512)&&bindings(false);
}
static bool arm(keyvalet_tls_usb_reply_t reply){
    uint8_t digest[32],encoded[512];
    if(s_used!=sizeof(s_request)||mbedtls_sha256(s_request,sizeof(s_request),digest,0)||memcmp(digest,s_transfer_hash,32)||
       s_request[0]!=1||s_request[1]!=1||memcmp(s_request+UID,keyvalet_tls_device_uid(),21)||
       !nonzero(s_request+PACKAGE,32)||!nonzero(s_request+SPKI,32)||!nonzero(s_request+LEAF,32))return false;
    memset(&s_proposed,0,sizeof(s_proposed));memcpy(s_proposed.uid,s_request+UID,21);
    memcpy(s_proposed.installation,s_request+INSTALL,32);memcpy(s_proposed.active_key,s_request+KEY,65);
    memcpy(s_proposed.active_fingerprint,s_request+FP,32);memcpy(s_proposed.lifecycle_epoch,s_request+EPOCH,16);
    memcpy(s_proposed.transition,s_request+TRANSITION,16);s_proposed.state=KEYVALET_LC_ENROLLED;
    s_proposed.authority_epoch=s_proposed.policy_revision=1;
    if(!keyvalet_lifecycle_encode(&s_proposed,encoded)||!keyvalet_readiness_service_boot(s_boot)||!bindings(true)||
       !keyvalet_release_target(&s_proposed)||
       !keyvalet_release_fresh_bindings(s_request+SPKI,s_request+LEAF,digest)||
       keyvalet_admin_usb_physical_armed()||!keyvalet_admin_usb_bootstrap_arm())return false;
    s_armed=true;esp_fill_random(s_nonce,sizeof(s_nonce));s_deadline=esp_timer_get_time()+60000000;
    char nonce[65];keyvalet_admin_hex(s_nonce,32,nonce);
    const char *items[]={"CHALLENGE",nonce,s_boot,"60","FIVE_SECOND_RELEASE_BEFORE_TEN_REQUIRED"};reply(items,5);return true;
}
static bool proof(const uint8_t signature[64],keyvalet_tls_usb_reply_t reply){
    char request[841],nonce[65],sig[129],canonical[1024];
    keyvalet_admin_hex(s_request,sizeof(s_request),request);keyvalet_admin_hex(s_nonce,32,nonce);keyvalet_admin_hex(signature,64,sig);
    int n=snprintf(canonical,sizeof(canonical),"KEYVALET-FRESH-ENROLL-V1\nFRESH\n%s\n%s\n%s\n",request,s_boot,nonce);
    bool confirmed=keyvalet_admin_usb_bootstrap_consume();s_armed=false;
    if(n<=0||(size_t)n>=sizeof(canonical)||!confirmed||!bindings(true)||
       !keyvalet_admin_signature(s_proposed.active_key,canonical,sig))return false;
    /* Any attempt at persistence is terminal for mutations this boot. */
    atomic_store(&s_reboot,true);
    uint8_t request_hash[32];
    esp_err_t e=mbedtls_sha256(s_request,sizeof(s_request),request_hash,0)?ESP_FAIL:
        keyvalet_release_fresh_intent(&s_proposed,s_request+SPKI,s_request+LEAF,request_hash);
    if(e==ESP_OK)e=keyvalet_security_create_lifecycle(&s_proposed,authorize,NULL);
    keyvalet_journal_post(KEYVALET_EVENT_LIFECYCLE_TRANSITION,0,1,0,e==ESP_OK?1:2);
    const char *items[]={e==ESP_OK?"APPLIED_REBOOT_REQUIRED":"UNCERTAIN_REBOOT_AND_RECONCILE"};reply(items,1);return true;
}
#endif
bool keyvalet_factory_usb_handle(const uint8_t *body,size_t length,keyvalet_tls_usb_reply_t reply){
    if(!body||!length||!reply||keyvalet_factory_capability[9]!=1)return false;
    if(!s_lock)s_lock=xSemaphoreCreateMutex();
    if(!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    if(s_deadline&&esp_timer_get_time()>=s_deadline)clear();
    bool ok=false;
    if(body[0]==0&&length==33&&nonzero(body+1,32)&&startup_status(body+1)){
        char total[8],hash[65];uint8_t digest[32];
        mbedtls_sha256((const uint8_t*)s_export,strlen(s_export),digest,0);keyvalet_admin_hex(digest,32,hash);
        snprintf(total,sizeof(total),"%u",(unsigned)strlen(s_export));const char *items[]={"FACTORY-USB-V1",total,hash};reply(items,3);ok=true;
    }else if(body[0]==4&&length==4){size_t offset=body[1]|((size_t)body[2]<<8),n=body[3],total=strlen(s_export);
        if(n&&n<=100&&offset<=total&&n<=total-offset){char hex[201];keyvalet_admin_hex((const uint8_t*)s_export+offset,n,hex);const char *items[]={hex};reply(items,1);ok=true;}
    }
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    else if(body[0]==1&&length==35&&!atomic_load(&s_reboot)&&!atomic_load(&s_busy)&&
            body[1]==(sizeof(s_request)&255)&&body[2]==(sizeof(s_request)>>8)){
        keyvalet_lifecycle_t current;
        if(keyvalet_security_trust_storage()==KEYVALET_TRUST_EMPTY||
           (keyvalet_release_fresh_bound()&&keyvalet_security_lifecycle_get(&current)&&keyvalet_release_target(&current))){clear();memcpy(s_transfer_hash,body+3,32);s_deadline=esp_timer_get_time()+30000000;atomic_store(&s_busy,true);ok=true;}
    }else if(body[0]==2&&length>3&&length<=223&&s_deadline&&!s_armed){
        size_t offset=body[1]|((size_t)body[2]<<8),n=length-3;
        if(offset==s_used&&n<=sizeof(s_request)-s_used){memcpy(s_request+s_used,body+3,n);s_used+=n;ok=true;}else clear();
    }else if(body[0]==3&&length==1&&s_deadline&&!s_armed){ok=arm(reply);if(!ok)clear();goto finish;
    }else if(body[0]==5&&s_deadline&&s_armed){ok=length==65&&proof(body+1,reply);clear();goto finish;
    }else if(body[0]==6&&length==1){clear();ok=true;}
    if(ok&&body[0]!=0&&body[0]!=4){const char *items[]={"OK"};reply(items,1);}
finish:
#endif
    xSemaphoreGive(s_lock);return ok;
}

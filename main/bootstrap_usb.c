#include "bootstrap_usb.h"
#include "admin_usb.h"
#include "bootstrap.h"
#include "hardware_io.h"
#include "lifecycle.h"
#include "security.h"
#include "tls_identity.h"
#include "readiness_service.h"
#include "settings.h"
#include "maintenance.h"
#include "journal.h"
#include "esp_app_desc.h"
#include "esp_flash.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/sha256.h"
#include "sdkconfig.h"
#include <stdio.h>
#include <string.h>

/* Package-time compatibility evidence, one exact declaration per image. */
const volatile uint8_t keyvalet_bootstrap_usb_capability[32] __attribute__((used))={
    'K','V','M','6','U','S','B','1',
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    2,
#else
    1,
#endif
    1,1,1,1,1,1}; /* byte 14: nonce-bound read-only recovery health v1 */

/* Deliberately separate from ADMIN and LAN enrollment. Physical USB custody,
 * the old P-256 association signature, and exact ROM-installed images are all
 * required. No private association key, credential, or arbitrary write enters. */
enum { BEGIN_BYTES=195, PROOF_BYTES=129, NONCE_BYTES=32 };
static SemaphoreHandle_t s_lock;
static uint8_t s_begin[BEGIN_BYTES],s_nonce[NONCE_BYTES];
static int64_t s_deadline;
static bool s_live;

static void hex(const uint8_t *bytes,size_t n,char *out){
    static const char digits[]="0123456789abcdef";
    for(size_t i=0;i<n;i++){out[2*i]=digits[bytes[i]>>4];out[2*i+1]=digits[bytes[i]&15];}
    out[2*n]=0;
}
static uint32_t le32(const uint8_t *p){
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
static bool unhex16(const char *text,uint8_t out[16]){
    if(strlen(text)!=32)return false;
    for(size_t i=0;i<16;i++){
        const char *digits="0123456789abcdef";
        const char *a=strchr(digits,text[2*i]),*b=strchr(digits,text[2*i+1]);
        if(!a||!b)return false;
        out[i]=(uint8_t)((a-digits)*16+(b-digits));
    }
    return true;
}
#endif
static void clear(void){
    keyvalet_admin_usb_bootstrap_cancel();
    memset(s_begin,0,sizeof(s_begin));memset(s_nonce,0,sizeof(s_nonce));
    s_deadline=0;s_live=false;
}
void keyvalet_bootstrap_usb_expire(void){
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    if(s_live&&esp_timer_get_time()>=s_deadline)clear();
    xSemaphoreGive(s_lock);
}
bool keyvalet_bootstrap_image_hash(const esp_partition_t *partition,size_t size,
    const uint8_t expected[32],const char *version){
    if(!partition||partition->type!=ESP_PARTITION_TYPE_APP||partition->size!=0x280000||
        (partition->address!=0x10000&&partition->address!=0x290000)||!size||size>partition->size)
        return false;
    esp_partition_pos_t position={.offset=partition->address,.size=partition->size};
    esp_image_metadata_t metadata={0};esp_app_desc_t desc;
    if(esp_image_verify(ESP_IMAGE_VERIFY,&position,&metadata)!=ESP_OK||metadata.image_len!=size||
        esp_ota_get_partition_description(partition,&desc)!=ESP_OK||
        strcmp(desc.version,version)||strcmp(desc.project_name,"keyvalet")||strcmp(desc.idf_ver,"v5.5.5"))
        return false;
    mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);
    bool ok=mbedtls_sha256_starts(&sha,0)==0;
    uint8_t buffer[512],actual[32];
    for(size_t at=0;ok&&at<size;){
        size_t n=size-at;if(n>sizeof(buffer))n=sizeof(buffer);
        ok=esp_partition_read(partition,at,buffer,n)==ESP_OK&&
           mbedtls_sha256_update(&sha,buffer,n)==0;
        at+=n;
    }
    if(ok)ok=mbedtls_sha256_finish(&sha,actual)==0&&!memcmp(actual,expected,32);
    mbedtls_sha256_free(&sha);return ok;
}
bool keyvalet_bootstrap_loader_hash(size_t size,const uint8_t expected[32]){
    if(!size||size>0x8000)return false;
    mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);
    bool ok=mbedtls_sha256_starts(&sha,0)==0;
    uint8_t buffer[512],actual[32];
    for(size_t at=0;ok&&at<size;){
        size_t n=size-at;if(n>sizeof(buffer))n=sizeof(buffer);
        ok=esp_flash_read(esp_flash_default_chip,buffer,at,n)==ESP_OK&&
           mbedtls_sha256_update(&sha,buffer,n)==0;
        at+=n;
    }
    if(ok)ok=mbedtls_sha256_finish(&sha,actual)==0&&!memcmp(actual,expected,32);
    mbedtls_sha256_free(&sha);return ok;
}
/* Fixed-size, public, read-only evidence. This does not arm a button or create
 * a bootstrap session. USB custody is the channel trust boundary; this is not
 * hardware attestation. The ROM installer obtains it live, never from a file. */
static bool recovery_health(const uint8_t *body,size_t length,keyvalet_tls_usb_reply_t reply){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    keyvalet_journal_stats_t journal={0};keyvalet_lock_status_t outputs={0};
    if(length!=85||!keyvalet_bootstrap_local_health_confirmed()||
       !keyvalet_settings_healthy()||!keyvalet_maintenance_healthy()||
       keyvalet_journal_get_stats(&journal)!=ESP_OK||journal.health==KEYVALET_JOURNAL_UNAVAILABLE||
       keyvalet_lock_status_get(&outputs)!=ESP_OK||outputs.phase!=KEYVALET_LOCK_PHASE_READY||
       outputs.active[0]||outputs.active[1])return false;
    const esp_partition_t *running=esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    keyvalet_trust_storage_t trust=keyvalet_security_trust_storage();
    if(trust==KEYVALET_TRUST_INVALID||!running||esp_ota_get_boot_partition()!=running||
       esp_ota_get_state_partition(running,&state)!=ESP_OK||state!=ESP_OTA_IMG_VALID||
       !keyvalet_bootstrap_image_hash(running,le32(body+81),body+49,"0.6.0-m6-recovery"))return false;
    uint8_t evidence[125]={1,0x0f};char boot[33],encoded[251];
    const char *uid=keyvalet_tls_device_uid();
    if(strlen(uid)!=21||!keyvalet_readiness_service_boot(boot)||
       !unhex16(boot,evidence+23))return false;
    memcpy(evidence+2,uid,21);memcpy(evidence+39,body+1,16);
    memcpy(evidence+55,body+17,32);memcpy(evidence+87,body+49,32);
    for(unsigned i=0;i<4;i++)evidence[119+i]=(uint8_t)(running->address>>(8*i));
    evidence[123]=(uint8_t)state;evidence[124]=(uint8_t)trust;
    hex(evidence,sizeof(evidence),encoded);const char *items[]={encoded};reply(items,1);
    return true;
#else
    (void)body;(void)length;(void)reply;return false;
#endif
}
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
static bool accept_image(const uint8_t actual[32],size_t size,void *context){
    const uint8_t *begin=context;
    return size==le32(begin+183)&&!memcmp(actual,begin+87,32);
}
#else
static bool accept_migration(const uint8_t old[32],const keyvalet_lifecycle_t *proposal,
    void *context){
    const uint8_t *begin=context;
    return !memcmp(old,begin+55,32)&&!memcmp(proposal->active_fingerprint,begin+23,32)&&
        !memcmp(proposal->uid,begin+2,21)&&proposal->uid[21]==0&&!proposal->enabled&&
        proposal->authority_epoch==1&&proposal->policy_revision==1;
}
#endif
static bool valid_begin(const uint8_t *body){
    uint8_t key[65],fingerprint[32],record[32];
    const char *uid=keyvalet_tls_device_uid();
    if(body[1]<1||body[1]>2||strlen(uid)!=21||memcmp(body+2,uid,21)||
       keyvalet_security_bootstrap_legacy(key,fingerprint,record)!=ESP_OK||
       memcmp(body+23,fingerprint,32)||memcmp(body+55,record,32)||
       !le32(body+183)||le32(body+183)>0x280000||
       !le32(body+187)||le32(body+187)>0x280000||
       !le32(body+191)||le32(body+191)>0x8000)return false;
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    return body[1]==1&&keyvalet_bootstrap_usb_capability[8]==2;
#else
    return body[1]==2&&keyvalet_bootstrap_usb_capability[8]==1;
#endif
}
static bool canonical(const uint8_t proof[PROOF_BYTES],char out[640]){
    char begin_hex[BEGIN_BYTES*2+1],nonce_hex[NONCE_BYTES*2+1],params_hex[128+1];
    hex(s_begin,sizeof(s_begin),begin_hex);hex(s_nonce,sizeof(s_nonce),nonce_hex);
    hex(proof+65,64,params_hex);
    int n=snprintf(out,640,"KEYVALET-BOOTSTRAP-V1\n%s\n%s\n%s\n",
                   begin_hex,nonce_hex,params_hex);
    return n>0&&n<640;
}
static bool apply_select(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    const esp_partition_t *running=esp_ota_get_running_partition();
    const esp_partition_t *target=esp_ota_get_next_update_partition(NULL);
    esp_ota_img_states_t state;
    if(!keyvalet_bootstrap_local_health_confirmed()||!running||!target||
       esp_ota_get_state_partition(running,&state)!=ESP_OK||
       state!=ESP_OTA_IMG_VALID||!keyvalet_bootstrap_loader_hash(le32(s_begin+191),s_begin+151)||
       !keyvalet_bootstrap_image_hash(running,le32(s_begin+187),s_begin+119,"0.6.0-m6-recovery")||
       !keyvalet_bootstrap_image_hash(target,le32(s_begin+183),s_begin+87,"0.6.0-m6-normal"))return false;
    return keyvalet_bootstrap_select_trial(target,le32(s_begin+183),s_begin+87,
        accept_image,s_begin)==ESP_OK && esp_ota_get_boot_partition()==target;
#else
    return false;
#endif
}
static bool apply_adopt(const uint8_t proof[PROOF_BYTES]){
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    const esp_partition_t *running=esp_ota_get_running_partition();
    const esp_partition_t *other=esp_ota_get_next_update_partition(running);
    if(!keyvalet_bootstrap_local_health_confirmed()||!keyvalet_bootstrap_pair_validated()||
       !keyvalet_bootstrap_loader_hash(le32(s_begin+191),s_begin+151)||
       !keyvalet_bootstrap_image_hash(running,le32(s_begin+183),s_begin+87,"0.6.0-m6-normal")||
       !keyvalet_bootstrap_image_hash(other,le32(s_begin+187),s_begin+119,"0.6.0-m6-recovery"))return false;
    uint8_t key[65],fp[32],old[32];
    if(keyvalet_security_bootstrap_legacy(key,fp,old)!=ESP_OK||
       memcmp(fp,s_begin+23,32)||memcmp(old,s_begin+55,32))return false;
    keyvalet_lifecycle_t next={0};
    memcpy(next.uid,s_begin+2,21);next.uid[21]=0;
    memcpy(next.installation,proof+65,32);
    memcpy(next.lifecycle_epoch,proof+97,16);
    memcpy(next.transition,proof+113,16);
    memcpy(next.active_key,key,65);memcpy(next.active_fingerprint,fp,32);
    next.state=KEYVALET_LC_ENROLLED;next.authority_epoch=1;next.policy_revision=1;
    return keyvalet_security_migrate_lifecycle(&next,accept_migration,s_begin)==ESP_OK;
#else
    (void)proof;return false;
#endif
}
bool keyvalet_bootstrap_usb_handle(const uint8_t *body,size_t length,
    keyvalet_tls_usb_reply_t reply){
#ifndef CONFIG_KEYVALET_FOUNDATION
    (void)body;(void)length;(void)reply;return false;
#else
    if(!body||!length||!reply)return false;
    if(!s_lock)s_lock=xSemaphoreCreateMutex();
    if(!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    if(s_live&&esp_timer_get_time()>=s_deadline)clear();
    bool ok=false;
    if(body[0]==4){ok=recovery_health(body,length,reply);}
    else if(body[0]==0&&length==1){
        uint8_t key[65],fp[32],old[32];char fingerprint[65],record[65];
        if(keyvalet_security_bootstrap_legacy(key,fp,old)!=ESP_OK){
            keyvalet_lifecycle_t adopted;
            if(!keyvalet_bootstrap_local_health_confirmed()||
               keyvalet_security_bootstrap_adopted(&adopted)!=ESP_OK)goto done;
            hex(adopted.active_fingerprint,32,fingerprint);
            hex(adopted.installation,32,record);
            const char *items[]={"M6_LIFECYCLE_PRESENT",keyvalet_tls_device_uid(),fingerprint,
                record,"DISABLED_DURABLE"};
            reply(items,5);ok=true;goto done;
        }
        esp_ota_img_states_t state;
        if(esp_ota_get_state_partition(esp_ota_get_running_partition(),&state)!=ESP_OK)goto done;
        hex(fp,32,fingerprint);hex(old,32,record);
        const char *items[]={"BOOTSTRAP-USB-V1",keyvalet_tls_device_uid(),fingerprint,record,
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
            "RECOVERY_SELECT"
#else
            "NORMAL_ADOPT"
#endif
            ,state==ESP_OTA_IMG_VALID&&keyvalet_bootstrap_local_health_confirmed()?"VALID":"NOT_VALID"
        };reply(items,6);ok=true;
    }else if(body[0]==1&&length==BEGIN_BYTES){
        if(!valid_begin(body))goto done;
        clear();
        memcpy(s_begin,body,length);esp_fill_random(s_nonce,sizeof(s_nonce));
        if(!keyvalet_admin_usb_bootstrap_arm()){clear();goto done;}
        s_deadline=esp_timer_get_time()+60000000;s_live=true;
        char nonce[65];hex(s_nonce,sizeof(s_nonce),nonce);
        const char *items[]={"CHALLENGE",nonce,"60","FIVE_SECOND_RELEASE_BEFORE_TEN_REQUIRED"};
        reply(items,4);ok=true;
    }else if(body[0]==2&&length==PROOF_BYTES&&s_live){
        uint8_t fp[32],old[32];memcpy(fp,s_begin+23,32);memcpy(old,s_begin+55,32);
        char message[640],signature[129];hex(body+1,64,signature);
        bool physical=keyvalet_admin_usb_bootstrap_consume();
        if(!physical||!canonical(body,message)||
           keyvalet_security_bootstrap_verify(fp,old,message,signature)!=ESP_OK){
            clear();goto done;
        }
        uint8_t intent=s_begin[1];
        bool applied=intent==1?apply_select():apply_adopt(body);
        keyvalet_journal_post(KEYVALET_EVENT_LIFECYCLE_TRANSITION,0,intent==1?3:2,0,applied?1:2);
        clear();
        const char *items[]={applied?(intent==1?"TRIAL_SELECTED":"APPLIED_REBOOT_REQUIRED"):
                            "UNCERTAIN_STOP_AND_INSPECT"};
        reply(items,1);ok=true;
    }else if(body[0]==3&&length==1){clear();const char *items[]={"CANCELLED"};reply(items,1);ok=true;}
done:xSemaphoreGive(s_lock);return ok;
#endif
}

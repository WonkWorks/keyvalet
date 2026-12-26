#include "admin_usb.h"
#include "admin_protocol.h"
#include "admin_service.h"
#include "readiness_service.h"
#include "security.h"
#include "tls_identity.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/sha256.h"
#include "sdkconfig.h"
#include "hardware_io.h"
#include "journal.h"
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
static atomic_uint s_arm_generation,s_confirm_generation,s_confirm_second;
static atomic_uint s_bootstrap_generation,s_bootstrap_confirm,s_bootstrap_release_us;
static atomic_uint s_bootstrap_arm_ms;
static atomic_uint s_admin_arm_ms;
bool keyvalet_admin_usb_physical_armed(void){return atomic_load(&s_arm_generation)!=0||atomic_load(&s_bootstrap_generation)!=0;}
void keyvalet_admin_usb_button_release(uint32_t held){
    unsigned generation=atomic_load(&s_arm_generation);
    unsigned bootstrap=atomic_load(&s_bootstrap_generation);
    if(held>=10000){atomic_store(&s_confirm_generation,0);atomic_store(&s_bootstrap_confirm,0);return;}
    unsigned now_ms=(unsigned)(esp_timer_get_time()/1000);
    if(generation&&held>=5000&&(int32_t)(now_ms-held-atomic_load(&s_admin_arm_ms))>=0){atomic_store(&s_confirm_second,(unsigned)(esp_timer_get_time()/1000000));atomic_store(&s_confirm_generation,generation);keyvalet_status_led_confirm(KV_LED_CONFIRM_SUCCESS,600);}
    if(bootstrap&&held>=5000&&(int32_t)(now_ms-held-atomic_load(&s_bootstrap_arm_ms))>=0){
        atomic_store(&s_bootstrap_release_us,(unsigned)esp_timer_get_time());
        atomic_store(&s_bootstrap_confirm,bootstrap);
        keyvalet_status_led_confirm(KV_LED_CONFIRM_SUCCESS,600);
    }
}
bool keyvalet_admin_usb_bootstrap_arm(void){
    if(atomic_load(&s_bootstrap_generation))return false;
    atomic_store(&s_bootstrap_confirm,0);
    atomic_store(&s_bootstrap_arm_ms,(unsigned)(esp_timer_get_time()/1000));
    atomic_store(&s_bootstrap_generation,1);
    keyvalet_status_led_confirm(KV_LED_CONFIRM_WAITING,60000);
    return true;
}
bool keyvalet_admin_usb_bootstrap_consume(void){
    unsigned generation=atomic_exchange(&s_bootstrap_generation,0);
    unsigned confirmed=atomic_exchange(&s_bootstrap_confirm,0);
    unsigned now=(unsigned)esp_timer_get_time();
    bool valid=generation&&confirmed==generation&&now-atomic_load(&s_bootstrap_release_us)<=15000000;
    if(!valid)keyvalet_status_led_confirm(KV_LED_CONFIRM_NONE,0);
    if(valid)keyvalet_journal_post(KEYVALET_EVENT_PHYSICAL_CONFIRMATION,0,1,0,0);
    return valid;
}
void keyvalet_admin_usb_bootstrap_cancel(void){
    unsigned armed=atomic_exchange(&s_bootstrap_generation,0);
    atomic_store(&s_bootstrap_confirm,0);
    /* Cleanup after a consumed proof is not cancellation of physical success.
     * Let its bounded pulses finish; never cancel another gate's indication. */
    if(armed)keyvalet_status_led_confirm(KV_LED_CONFIRM_NONE,0);
}
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
static SemaphoreHandle_t s_lock;
static unsigned s_generation,s_intent;
static int64_t s_deadline;
static char s_boot[33],s_session[33],s_request[2048],s_response[2048];
static uint8_t s_hash[32];static size_t s_total,s_used;
static uint8_t s_backend_nonce[32];
static void clear(void){atomic_store(&s_arm_generation,0);atomic_store(&s_confirm_generation,0);keyvalet_status_led_confirm(KV_LED_CONFIRM_NONE,0);memset(s_request,0,sizeof(s_request));memset(s_response,0,sizeof(s_response));s_total=s_used=s_intent=0;s_deadline=0;keyvalet_admin_service_disconnect(-83);}
static void expire(void){if(s_deadline&&esp_timer_get_time()>=s_deadline)clear();}
static bool operation_allowed(const cJSON *r){
    const char *type=keyvalet_protocol_string(r,"type");if(!type)return false;
    if(!strcmp(type,"admin_begin")){
        const char *payload=keyvalet_protocol_string(r,"payload_hex");uint8_t nonce[32];char prefix[65];
        if(!payload||strlen(payload)<64)return false;
        memcpy(prefix,payload,64);prefix[64]=0;
        if(!keyvalet_admin_unhex(prefix,nonce,32)||memcmp(nonce,s_backend_nonce,32))return false;
    }
    if(!strcmp(type,"admin_read")||!strcmp(type,"admin_diagnostics_begin")||!strcmp(type,"admin_diagnostics_read")||!strcmp(type,"admin_receipt_release")||!strcmp(type,"admin_diagnostics_release"))return true;
    if(strcmp(type,"admin_begin")&&strcmp(type,"admin_proof"))return false;
    const char *op=keyvalet_protocol_string(r,"operation");if(!op)return false;
    if(!strcmp(op,"VERIFY_STATE"))return true;
    if(s_intent==2)return !strcmp(op,"AUTHORITY_STAGE")||!strcmp(op,"AUTHORITY_COMMIT")||!strcmp(op,"AUTHORITY_ABORT");
    if(s_intent==4)return !strcmp(op,"RELEASE_DEVICE");
    return s_intent==3&&!strcmp(op,"DEAUTHORIZE");
}
#endif
void keyvalet_admin_usb_expire(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);expire();xSemaphoreGive(s_lock);
#endif
}
bool keyvalet_admin_usb_handle(const uint8_t *body,size_t length,keyvalet_tls_usb_reply_t reply){
    if(!body||!length||!reply)return false;
    if(body[0]==0&&length==1){const char *items[]={"ADMIN-USB-V1",keyvalet_tls_device_uid(),
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        "CURRENT_AUTHORITY_AND_PHYSICAL_CONFIRMATION_REQUIRED"
#else
        "RECOVERY_IMAGE_REQUIRED"
#endif
    };reply(items,3);return true;}
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    return false;
#else
    if(!s_lock)s_lock=xSemaphoreCreateMutex();
    if(!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);expire();bool ok=false;
    if(body[0]==1&&length==56&&body[1]==1&&body[2]>=1&&body[2]<=4){
        keyvalet_lifecycle_t lc;bool nonce=false;for(unsigned i=24;i<56;i++)nonce|=body[i]!=0;
        if(!nonce||memcmp(body+3,keyvalet_tls_device_uid(),21)||!keyvalet_readiness_service_boot(s_boot)||!keyvalet_security_lifecycle_get(&lc)||lc.state==KEYVALET_LC_DEAUTHORIZED||s_generation==UINT32_MAX)goto finish;
        clear();s_intent=body[2];memcpy(s_backend_nonce,body+24,32);s_generation++;uint8_t random[16];esp_fill_random(random,16);keyvalet_admin_hex(random,16,s_session);s_deadline=esp_timer_get_time()+60000000;
        atomic_store(&s_arm_generation,s_generation);
        atomic_store(&s_admin_arm_ms,(unsigned)(esp_timer_get_time()/1000));
        keyvalet_status_led_confirm(KV_LED_CONFIRM_WAITING,60000);
        /* The USB backend nonce is session intent, not replacement trust. */
        const char *items[]={"ARMED",s_boot,s_session,"60","FIVE_SECOND_RELEASE_BEFORE_TEN_REQUIRED"};reply(items,5);ok=true;goto finish;
    }
    if(!s_deadline)goto finish;
    if(body[0]==2&&length==35){size_t total=body[1]|((size_t)body[2]<<8);if(!total||total>=sizeof(s_request)||s_total)goto finish;s_total=total;s_used=0;memcpy(s_hash,body+3,32);memset(s_request,0,sizeof(s_request));ok=true;}
    else if(body[0]==3&&length>3&&length<=103&&s_total){size_t offset=body[1]|((size_t)body[2]<<8),count=length-3;if(offset!=s_used||count>s_total-s_used){s_total=s_used=0;goto finish;}memcpy(s_request+s_used,body+3,count);s_used+=count;ok=true;}
    else if(body[0]==4&&length==1&&s_total){uint8_t hash[32];
        if(s_used!=s_total||memchr(s_request,0,s_total)||mbedtls_sha256((const uint8_t*)s_request,s_total,hash,0)||memcmp(hash,s_hash,32)){s_total=s_used=0;goto finish;}
        cJSON *r=keyvalet_protocol_parse(s_request,s_total);if(!operation_allowed(r)){cJSON_Delete(r);s_total=s_used=0;goto finish;}
        const char *type=keyvalet_protocol_string(r,"type");bool proof=!strcmp(type,"admin_proof");
        unsigned second=(unsigned)(esp_timer_get_time()/1000000);bool confirmed=atomic_load(&s_confirm_generation)==s_generation&&second-atomic_load(&s_confirm_second)<=15;
        int n=keyvalet_admin_service_usb(s_request,s_total,s_boot,s_session,confirmed,s_response,sizeof(s_response));
        if(proof)atomic_store(&s_confirm_generation,0);
        cJSON_Delete(r);s_total=s_used=0;ok=n>0&&(size_t)n<sizeof(s_response);
    }else if(body[0]==5&&length==4){size_t offset=body[1]|((size_t)body[2]<<8),count=body[3],total=strlen(s_response);if(!count||count>100||offset>total||count>total-offset)goto finish;
        char hex[201],total_text[8],offset_text[8];keyvalet_admin_hex((const uint8_t*)s_response+offset,count,hex);snprintf(total_text,sizeof(total_text),"%u",(unsigned)total);snprintf(offset_text,sizeof(offset_text),"%u",(unsigned)offset);const char *items[]={total_text,offset_text,hex};reply(items,3);ok=true;goto finish;
    }else if(body[0]==6&&length==1){clear();ok=true;}
    if(ok){const char *items[]={"OK"};reply(items,1);}
finish:xSemaphoreGive(s_lock);return ok;
#endif
}

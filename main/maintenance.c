#include "maintenance.h"
#include "journal.h"
#include "bootstrap.h"
#include "release_device.h"
#include "admin_store.h"
#include "build_identity.h"
#include "device_controller.h"
#include "hardware_io.h"
#include "hardware_profile.h"
#include "readiness_service.h"
#include "replay_record.h"
#include "security.h"
#include "tls_identity.h"
#include "time_sync.h"
#include "esp_app_desc.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"
#include "nvs.h"
#include "sdkconfig.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

enum { AUTHORIZED=1,STAGED=2,QUEUED=3 };
static SemaphoreHandle_t s_lock;
static nvs_handle_t s_nvs;
static atomic_bool s_healthy,s_inhibit;
static uint8_t s_fw[512],s_tls[512],s_manifest[384];
static bool s_manifest_valid;
static int s_live; /* 1 OTA, 2 certificate; no arbitrary destinations */
static char s_owner[33];static int64_t s_deadline,s_restart;
static uint32_t s_offset,s_last_offset,s_last_length;
static uint8_t s_live_lifecycle[32];
static uint8_t s_nonce[32];
static esp_ota_handle_t s_ota;static bool s_ota_open;
static char *s_chain;
static atomic_bool s_tls_pending;
static bool s_tls_applied;
static uint32_t s_error;
/* Appended capability; KVM6CAP1 remains unchanged for the installed M6 reader. */
const volatile uint8_t keyvalet_dual_capability[32] __attribute__((used))={
    'K','V','D','U','A','L','0','1',
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    2,1,6
#else
    1,1,7
#endif
};
static uint8_t s_pair[512];static bool s_pair_present,s_pair_ok;
enum { PAIR_NORMAL=1,PAIR_RETURN=2,PAIR_COMPLETE=3 };
static void maintenance_fact(unsigned action,const uint8_t *record,unsigned outcome)
{
    char id[33];keyvalet_admin_hex(record+24,16,id);
    keyvalet_journal_post(KEYVALET_EVENT_MAINTENANCE_OUTCOME,0x100,action,
        keyvalet_journal_operation(id),outcome);
}
/* One public-evidence workspace, always under s_lock. Keep nested TLS/OTA calls
 * off the fixed HTTPS stack; no private credential material enters this area. */
static uint8_t s_public_view[1024];
static char s_public_encoded[1369];
static const uint8_t layout_hash[32]={0xad,0x59,0x68,0xbd,0x80,0x27,0x50,0x39,0xf5,0x2e,0xfe,0x87,0x5e,0xe6,0xce,0x7d,0x76,0x5a,0xb2,0x7b,0x74,0xb7,0x9b,0xae,0x84,0x06,0xde,0x93,0x83,0xc5,0xdf,0xad};
static bool hash(const void *p,size_t n,uint8_t out[32]){return mbedtls_sha256(p,n,out,0)==0;}
static bool nonzero(const uint8_t *p,size_t n){while(n--)if(*p++)return true;return false;}
static bool recovery(void){
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    return true;
#else
    return false;
#endif
}
static bool slot(const esp_partition_t *p){
    return p&&p->type==ESP_PARTITION_TYPE_APP&&p->size==0x280000&&
        ((p->address==0x10000&&p->subtype==ESP_PARTITION_SUBTYPE_APP_OTA_0)||(p->address==0x290000&&p->subtype==ESP_PARTITION_SUBTYPE_APP_OTA_1));
}
static const esp_partition_t *target(const uint8_t record[512]){
    const esp_partition_t *run=esp_ota_get_running_partition(),*next=esp_ota_get_next_update_partition(run);
    if(slot(next)&&next->address==keyvalet_admin_le(record+80,4))return next;
    if(slot(run)&&run->address==keyvalet_admin_le(record+80,4))return run; /* readback after reboot only */
    return NULL;
}
static bool record_valid(const uint8_t r[512]){
    if(memcmp(r,"KVMT",4)||r[4]!=1||(r[5]!=1&&r[5]!=2)||r[6]<AUTHORIZED||r[6]>QUEUED||r[7]||!nonzero(r+8,16)||!nonzero(r+24,16)||!nonzero(r+40,32)||keyvalet_admin_le(r+508,4)!=keyvalet_replay_crc32(r,508))return false;
    for(unsigned i=r[5]==1?504:472;i<508;i++)if(r[i])return false;
    if(r[5]==1&&!nonzero(r+472,32))return false;
    return r[5]!=1||keyvalet_maintenance_manifest_valid(r+88);
}
static bool save(const char *key,uint8_t r[512]){
    if(!s_healthy)return false;
    /* Legacy maintenance uses CRC32; the pair aggregate is already SHA-sealed. */
    if(!memcmp(r,"KVMT",4))keyvalet_admin_put(r+508,keyvalet_replay_crc32(r,508),4);
    uint8_t check[512];size_t n=512;esp_err_t e=keyvalet_lock_flash_begin();
    if(e!=ESP_OK)return false;
    e=nvs_set_blob(s_nvs,key,r,512);if(e==ESP_OK)e=nvs_commit(s_nvs);
    if(e==ESP_OK)e=nvs_get_blob(s_nvs,key,check,&n);
    if(e==ESP_OK&&(n!=512||memcmp(r,check,512)))e=ESP_FAIL;
    keyvalet_lock_flash_end();if(e!=ESP_OK)s_healthy=false;return e==ESP_OK;
}
static void close_transfer(void){
    if(s_ota_open)(void)esp_ota_abort(s_ota);
    s_ota_open=false;free(s_chain);s_chain=NULL;
    if(s_live)keyvalet_lock_maintenance_end();
    s_live=0;s_owner[0]=0;s_offset=s_last_offset=s_last_length=0;s_deadline=0;s_inhibit=s_tls_pending||s_restart;
}
static bool identity(const uint8_t expected[32]){
    keyvalet_lifecycle_t lc;uint8_t digest[32];
    return keyvalet_security_lifecycle_get(&lc)&&lc.state==KEYVALET_LC_ENROLLED&&!lc.successor_present&&keyvalet_admin_lifecycle_hash(&lc,digest)&&!memcmp(digest,expected,32);
}
static void expire(void){
    if(s_live==1&&((s_fw[100]==2?recovery():!recovery())||!keyvalet_bootstrap_local_health_confirmed())){
        maintenance_fact(KV_ADMIN_FW_STAGE,s_fw,2);
        s_error=ESP_ERR_INVALID_STATE;close_transfer();return;
    }
    int64_t now;if(s_live&&(esp_timer_get_time()>=s_deadline||!keyvalet_time_get_utc(&now)||now>=(int64_t)keyvalet_admin_le((s_live==1?s_fw:s_tls)+72,8)||!identity(s_live_lifecycle))){maintenance_fact(s_live==1?KV_ADMIN_FW_STAGE:KV_ADMIN_TLS_INSTALL,s_live==1?s_fw:s_tls,2);s_error=ESP_ERR_TIMEOUT;close_transfer();}
}
static bool image(const esp_partition_t *p,uint32_t expected_size,const uint8_t expected_hash[32],const uint8_t *manifest,bool is_recovery){
    if(!slot(p))return false;
    esp_image_metadata_t metadata={0};esp_partition_pos_t pos={.offset=p->address,.size=p->size};esp_app_desc_t desc;
    if(esp_image_verify(ESP_IMAGE_VERIFY,&pos,&metadata)!=ESP_OK||!metadata.image_len||metadata.image_len>p->size||esp_ota_get_partition_description(p,&desc)!=ESP_OK||strcmp(desc.project_name,"keyvalet")||strcmp(desc.idf_ver,"v5.5.5")||strncmp(desc.version,"0.6.",4)||
       (expected_size&&metadata.image_len!=expected_size)||(manifest&&strcmp(desc.version,(const char*)manifest+92)))return false;
    /* Exactly one matching embedded reader/non-actuation descriptor. Whole image
     * hash remains authoritative; this declaration is not an independent key. */
    uint8_t capability[64],bytes[575],digest[32];keyvalet_capability_for_variant(is_recovery,capability);
    mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);bool ok=!mbedtls_sha256_starts(&sha,0);size_t carry=0;unsigned found=0;
    for(size_t off=0;ok&&off<metadata.image_len;){size_t n=metadata.image_len-off;if(n>512)n=512;
        ok=esp_partition_read(p,off,bytes+carry,n)==ESP_OK&&!mbedtls_sha256_update(&sha,bytes+carry,n);
        for(size_t i=0;ok&&i+64<=carry+n;i++)if(!memcmp(bytes+i,capability,64))found++;
        size_t total=carry+n;carry=total<63?total:63;memmove(bytes,bytes+total-carry,carry);off+=n;
    }
    if(ok)ok=!mbedtls_sha256_finish(&sha,digest);
    mbedtls_sha256_free(&sha);
    if(!ok||found!=1||(expected_hash&&memcmp(digest,expected_hash,32)))return false;
    if(manifest){if(!hash(capability,64,digest)||memcmp(digest,manifest+252,32))return false;}
    return true;
}
static bool selected_hash(uint8_t out[32]){
    const esp_partition_t *p=esp_ota_get_boot_partition();if(!slot(p))return false;
    esp_image_metadata_t m={0};esp_partition_pos_t pos={.offset=p->address,.size=p->size};uint8_t bytes[512],view[40],digest[32];
    if(esp_image_verify(ESP_IMAGE_VERIFY,&pos,&m)!=ESP_OK||!m.image_len||m.image_len>p->size)return false;
    mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);bool ok=!mbedtls_sha256_starts(&sha,0);
    for(size_t at=0;ok&&at<m.image_len;){size_t n=m.image_len-at;if(n>512)n=512;ok=esp_partition_read(p,at,bytes,n)==ESP_OK&&!mbedtls_sha256_update(&sha,bytes,n);at+=n;}
    if(ok)ok=!mbedtls_sha256_finish(&sha,digest);
    mbedtls_sha256_free(&sha);
    if(!ok)return false;
    keyvalet_admin_put(view,p->address,4);keyvalet_admin_put(view+4,m.image_len,4);memcpy(view+8,digest,32);return hash(view,sizeof(view),out);
}
/* Pair record: magic8, phase1/pad7, generation8, previous32, LC32, tx16,
 * approved metadata200, normal/recovery/final boot IDs16 each, owner32,
 * reserved96,
 * SHA256(prefix480). The metadata is normal size/hash/manifest (68), recovery
 * size/hash/manifest (68), immutable release ID64. No credentials are stored. */
static bool pair_seal(uint8_t r[512]){return hash(r,480,r+480);}
static bool pair_meta(const uint8_t *m){
    if(!keyvalet_admin_le(m,4)||keyvalet_admin_le(m,4)>0x280000||
       !keyvalet_admin_le(m+68,4)||keyvalet_admin_le(m+68,4)>0x280000||
       !nonzero(m+4,32)||!nonzero(m+36,32)||!nonzero(m+72,32)||!nonzero(m+104,32)||
       !memcmp(m+4,m+72,32))return false;
    size_t n=strnlen((const char*)m+136,64);if(!n||n==64)return false;
    for(size_t i=0;i<n;i++){uint8_t c=m[136+i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'))return false;}
    if(!nonzero(m+136+n,64-n)){
        char lower[64];for(size_t i=0;i<=n;i++){char c=m[136+i];lower[i]=c>='A'&&c<='Z'?c+32:c;}
        return strcmp(lower,"latest")&&strcmp(lower,"main")&&strcmp(lower,"head")&&strcmp(lower,"stable")&&strcmp(lower,"nightly");
    }return false;
}
static bool pair_valid(const uint8_t r[512]){
    uint8_t digest[32];uint64_t gen=keyvalet_admin_le(r+16,8);
    return !memcmp(r,"KVDUAL01",8)&&r[8]>=PAIR_NORMAL&&r[8]<=PAIR_COMPLETE&&
        !nonzero(r+9,7)&&gen&&((gen==1)==!nonzero(r+24,32))&&nonzero(r+56,32)&&
        nonzero(r+88,16)&&pair_meta(r+104)&&nonzero(r+304,16)&&
        ((r[8]>=PAIR_RETURN)==nonzero(r+320,16))&&((r[8]==PAIR_COMPLETE)==nonzero(r+336,16))&&
        nonzero(r+352,32)&&!nonzero(r+384,96)&&hash(r,480,digest)&&!memcmp(digest,r+480,32);
}
static bool pair_next(const uint8_t a[512],const uint8_t b[512]){
    uint64_t gen=keyvalet_admin_le(a+16,8);
    if(gen==UINT64_MAX||keyvalet_admin_le(b+16,8)!=gen+1||memcmp(a+480,b+24,32))return false;
    if(a[8]==PAIR_COMPLETE)return b[8]==PAIR_NORMAL;
    return (b[8]==a[8]||b[8]==a[8]+1)&&!memcmp(a+56,b+56,264)&&!memcmp(a+352,b+352,32)&&
        (a[8]!=PAIR_RETURN||!memcmp(a+320,b+320,16)||b[8]==PAIR_RETURN);
}
static int pair_read(const char *key,uint8_t out[512]){
    size_t n=512;esp_err_t e=nvs_get_blob(s_nvs,key,out,&n);
    return e==ESP_ERR_NVS_NOT_FOUND?0:e==ESP_OK&&n==512&&pair_valid(out)?1:-1;
}
static bool pair_init(void){
    uint8_t a[512],b[512];int x=pair_read("pair0",a),y=pair_read("pair1",b);
    s_pair_ok=false;s_pair_present=false;memset(s_pair,0,512);
    if(x<0||y<0)return false;
    if(!x&&!y){s_pair_ok=true;return true;}
    if(x&&y){
        if(memcmp(a,b,512)){
            if(pair_next(a,b))memcpy(a,b,512);
            else if(!pair_next(b,a))return false;
        }
    }else{
        if(y)memcpy(a,b,512);
        if(keyvalet_admin_le(a+16,8)!=1||a[8]!=PAIR_NORMAL)return false;
    }
    memcpy(s_pair,a,512);s_pair_present=s_pair_ok=true;return true;
}
static bool pair_save(uint8_t r[512]){
    if(!s_pair_ok||!pair_valid(r)||(s_pair_present&&!pair_next(s_pair,r)))return false;
    /* Repair the current generation before advancing; consecutive interrupted
     * mirror writes can never create an unexplained generation gap. */
    if(s_pair_present&&(!save("pair0",s_pair)||!save("pair1",s_pair)))goto failed;
    if(!save("pair0",r)||!save("pair1",r))goto failed;
    memcpy(s_pair,r,512);s_pair_present=true;return true;
failed:s_pair_ok=false;return false;
}
static bool dual_marker(const esp_partition_t *p,size_t size,bool rec){
    uint8_t needle[32]={ 'K','V','D','U','A','L','0','1',rec?2:1,1,rec?6:7 },bytes[543];
    size_t carry=0;unsigned count=0;
    for(size_t at=0;at<size;){size_t n=size-at;if(n>512)n=512;
        if(esp_partition_read(p,at,bytes+carry,n)!=ESP_OK)return false;
        for(size_t i=0;i+32<=carry+n;i++)if(!memcmp(bytes+i,needle,32))count++;
        size_t total=carry+n;carry=total<31?total:31;memmove(bytes,bytes+total-carry,carry);at+=n;
    }return count==1;
}
static const esp_partition_t *pair_slot(bool rec){
    const esp_partition_t *run=esp_ota_get_running_partition(),*next=esp_ota_get_next_update_partition(run);
    const esp_partition_t *p=run&&run->address==(rec?0x10000:0x290000)?run:next;
    return slot(p)&&p->address==(rec?0x10000:0x290000)?p:NULL;
}
static bool pair_image(const uint8_t *meta,bool rec){
    const uint8_t *m=meta+(rec?68:0);const esp_partition_t *p=pair_slot(rec);
    esp_app_desc_t desc;
    return p&&esp_ota_get_partition_description(p,&desc)==ESP_OK&&
        !strcmp(desc.version,rec?"0.6.0-m6-recovery":"0.6.0-m6-normal")&&
        image(p,keyvalet_admin_le(m,4),m+4,NULL,rec)&&dual_marker(p,keyvalet_admin_le(m,4),rec);
}
static bool pair_current(void){
    const esp_partition_t *run=esp_ota_get_running_partition();esp_ota_img_states_t state;
    return run&&run==esp_ota_get_boot_partition()&&keyvalet_bootstrap_local_health_confirmed()&&
        esp_ota_get_state_partition(run,&state)==ESP_OK&&state==ESP_OTA_IMG_VALID;
}
static bool pair_both_valid(void){
    esp_ota_img_states_t a,b;const esp_partition_t *normal=pair_slot(false),*rec=pair_slot(true);
    return normal&&rec&&esp_ota_get_state_partition(normal,&a)==ESP_OK&&a==ESP_OTA_IMG_VALID&&
        esp_ota_get_state_partition(rec,&b)==ESP_OK&&b==ESP_OTA_IMG_VALID;
}
static bool pair_owner(uint8_t out[32]){
    keyvalet_lifecycle_t lc;uint8_t identity_bytes[69];
    if(!keyvalet_security_lifecycle_get(&lc)||lc.state!=KEYVALET_LC_ENROLLED)return false;
    memcpy(identity_bytes,lc.uid,21);memcpy(identity_bytes+21,lc.installation,32);memcpy(identity_bytes+53,lc.lifecycle_epoch,16);
    return hash(identity_bytes,sizeof(identity_bytes),out);
}
static bool pair_owned(void){uint8_t owner[32];return pair_owner(owner)&&!memcmp(owner,s_pair+352,32);}
static bool pair_digest(const uint8_t *meta,uint8_t out[32]){
    uint8_t bytes[221];memcpy(bytes,"KEYVALET-OTA-PAIR-V1\n",21);memcpy(bytes+21,meta,200);
    return hash(bytes,sizeof(bytes),out);
}
static bool pair_bound(const keyvalet_admin_challenge_t *c,size_t at){
    uint8_t digest[32];return s_pair_ok&&s_pair_present&&identity(s_pair+56)&&
        !memcmp(c->payload+40,s_pair+88,16)&&pair_digest(s_pair+104,digest)&&!memcmp(c->payload+at,digest,32);
}
static bool pair_propose(const keyvalet_admin_challenge_t *c,uint8_t r[512]){
    char boot[33];uint8_t boot_bytes[16];
    if(!s_pair_ok||s_live||s_restart||s_tls_pending||!pair_current()||
       !keyvalet_readiness_service_boot(boot)||!keyvalet_admin_unhex(boot,boot_bytes,16))return false;
    memset(r,0,512);memcpy(r,"KVDUAL01",8);
    uint64_t gen=s_pair_present?keyvalet_admin_le(s_pair+16,8):0;if(gen==UINT64_MAX)return false;
    keyvalet_admin_put(r+16,gen+1,8);if(s_pair_present)memcpy(r+24,s_pair+480,32);
    if(c->action==KV_ADMIN_PAIR_BEGIN){
        if(recovery()||(s_pair_present&&s_pair[8]!=PAIR_COMPLETE)||!pair_meta(c->payload+56)||
           !pair_image(c->payload+56,false))return false;
        uint8_t mh[32];if(!s_manifest_valid||s_manifest[12]!=1||
           !hash(s_manifest,384,mh)||memcmp(mh,c->payload+92,32)||
           memcmp(s_manifest+28,c->payload+192,64)||memcmp(s_manifest+188,c->payload+60,32)||
           keyvalet_admin_le(s_manifest+24,4)!=keyvalet_admin_le(c->payload+56,4))return false;
        r[8]=PAIR_NORMAL;if(!keyvalet_admin_lifecycle_hash(&c->lifecycle,r+56)||!pair_owner(r+352))return false;
        memcpy(r+88,c->payload+40,16);memcpy(r+104,c->payload+56,200);memcpy(r+304,boot_bytes,16);
    }else{
        if(!pair_bound(c,56)||!pair_image(s_pair+104,false)||!pair_image(s_pair+104,true))return false;
        memcpy(r+56,s_pair+56,296);
        memcpy(r+352,s_pair+352,32);
        if(c->action==KV_ADMIN_PAIR_RETURN){
            if(!recovery()||s_pair[8]>PAIR_RETURN)return false;
            esp_ota_img_states_t normal_state;
            if(esp_ota_get_state_partition(pair_slot(false),&normal_state)!=ESP_OK||
               (normal_state!=ESP_OTA_IMG_VALID&&!(s_pair[8]==PAIR_RETURN&&normal_state==ESP_OTA_IMG_ABORTED)))return false;
            r[8]=PAIR_RETURN;memcpy(r+320,boot_bytes,16);
        }else if(c->action==KV_ADMIN_PAIR_COMPLETE){
            if(recovery()||s_pair[8]!=PAIR_RETURN||!memcmp(boot_bytes,s_pair+304,16)||!pair_both_valid())return false;
            r[8]=PAIR_COMPLETE;memcpy(r+336,boot_bytes,16);
        }else return false;
    }return pair_seal(r)&&pair_valid(r);
}
bool keyvalet_maintenance_pair_release_allowed(void){
    if(!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    bool ok=s_healthy&&s_pair_ok&&s_pair_present&&s_pair[8]==PAIR_COMPLETE&&!s_live&&!s_restart&&
        pair_owned()&&pair_current()&&pair_both_valid()&&pair_image(s_pair+104,false)&&pair_image(s_pair+104,true);
    xSemaphoreGive(s_lock);return ok;
}
static bool tls_hash(keyvalet_admin_action_t a,uint8_t out[32],const uint8_t *payload){
    keyvalet_tls_public_status_t t;if(keyvalet_tls_public_status_get(&t)!=ESP_OK||!t.available||!t.writable||!t.active||!t.fingerprints_valid)return false;
    uint8_t view[104]={0};
    if(a==KV_ADMIN_TLS_PREPARE){
        keyvalet_admin_put(view,t.generation,4);keyvalet_admin_put(view+4,payload?keyvalet_admin_le(payload+56,4)+1:t.candidate_generation,4);
        view[8]=payload?1:t.candidate_same_key;view[9]=payload?0:t.candidate_has_chain;memcpy(view+10,t.spki_sha256,32);
        if(!hash(t.hostname,strlen(t.hostname),view+42))return false;
        return hash(view,74,out);
    }
    keyvalet_admin_put(view,payload?keyvalet_admin_le(payload+60,4):t.generation,4);
    memcpy(view+4,payload?payload+64:t.leaf_sha256,32);memcpy(view+36,payload?payload+96:t.chain_sha256,32);memcpy(view+68,t.spki_sha256,32);return hash(view,100,out);
}
static bool make(const keyvalet_admin_challenge_t *c,const char *op,uint8_t r[512]){
    const uint8_t *p=c->payload;
    if(c->action==KV_ADMIN_PAIR_BEGIN||c->action==KV_ADMIN_PAIR_RETURN||c->action==KV_ADMIN_PAIR_COMPLETE)return pair_propose(c,r);
    if((c->action==KV_ADMIN_RECOVERY_STAGE||c->action==KV_ADMIN_RECOVERY_ACTIVATE)&&
       (!pair_bound(c,c->action==KV_ADMIN_RECOVERY_STAGE?156:88)||s_pair[8]>PAIR_RETURN))return false;
    if((c->action==KV_ADMIN_FW_RECOVERY||c->action==KV_ADMIN_FW_STAGE||c->action==KV_ADMIN_FW_ACTIVATE)&&
       (!s_pair_ok||(s_pair_present&&s_pair[8]!=PAIR_COMPLETE)))return false;
    memset(r,0,512);memcpy(r,"KVMT",4);r[4]=1;r[5]=KV_ADMIN_FIRMWARE(c->action)?1:2;r[6]=AUTHORIZED;
    memcpy(r+8,p+40,16);if(!keyvalet_admin_unhex(op,r+24,16)||!keyvalet_admin_lifecycle_hash(&c->lifecycle,r+40))return false;
    /* Expiry filled in apply, not record identity: target hash normalizes it. */
    if(r[5]==1){
        if(c->action==KV_ADMIN_FW_ACTIVATE||c->action==KV_ADMIN_RECOVERY_ACTIVATE){if(!s_fw[0]||(s_fw[6]!=STAGED&&s_fw[6]!=QUEUED)||memcmp(s_fw+8,p+40,16)||s_fw[100]!=(c->action==KV_ADMIN_RECOVERY_ACTIVATE?2:1))return false;memcpy(r+80,s_fw+80,424);r[6]=QUEUED;}
        else{uint8_t digest[32];if(!s_manifest_valid||!hash(s_manifest,384,digest)||memcmp(digest,p+92,32)||memcmp(s_manifest+188,p+56,32)||keyvalet_admin_le(s_manifest+24,4)!=keyvalet_admin_le(p+88,4)||s_manifest[12]!=((c->action==KV_ADMIN_FW_RECOVERY||c->action==KV_ADMIN_RECOVERY_STAGE)?2:1))return false;
            const esp_partition_t *next=esp_ota_get_next_update_partition(NULL);if(!slot(next))return false;keyvalet_admin_put(r+80,next->address,4);memcpy(r+88,s_manifest,384);memcpy(r+84,s_manifest+24,4);memcpy(r+472,p+124,32);if(c->action==KV_ADMIN_FW_RECOVERY)r[6]=QUEUED;}
    }else{memcpy(r+88,p+56,c->length-56);if(c->action==KV_ADMIN_TLS_PREPARE)r[6]=STAGED;else if(c->action==KV_ADMIN_TLS_ACTIVATE)r[6]=QUEUED;else keyvalet_admin_put(r+84,keyvalet_admin_le(p+64,4),4);}
    keyvalet_admin_put(r+508,keyvalet_replay_crc32(r,508),4);return true;
}
static bool record_hash(const uint8_t r[512],uint8_t out[32]){uint8_t copy[512];memcpy(copy,r,512);memset(copy+72,0,8);memset(copy+508,0,4);return hash(copy,512,out);}
esp_err_t keyvalet_maintenance_init(void){
    if(s_lock)return ESP_ERR_INVALID_STATE;
    s_lock=xSemaphoreCreateMutex();if(!s_lock)return ESP_ERR_NO_MEM;
    esp_err_t e=nvs_open("kv_maintenance",NVS_READWRITE,&s_nvs);if(e!=ESP_OK)return e;
    uint8_t *records[]={s_fw,s_tls};const char *keys[]={"fw_v1","tls_v1"};
    for(unsigned i=0;i<2;i++){size_t n=512;e=nvs_get_blob(s_nvs,keys[i],records[i],&n);if(e==ESP_ERR_NVS_NOT_FOUND){memset(records[i],0,512);continue;}if(e!=ESP_OK||n!=512||!record_valid(records[i])||records[i][5]!=i+1)return ESP_ERR_INVALID_CRC;}
    s_healthy=true;if(!pair_init()){s_healthy=false;return ESP_ERR_INVALID_CRC;}
    return ESP_OK; /* No queue/OTA handle is recreated at boot. */
}
bool keyvalet_maintenance_healthy(void){return s_healthy;}
bool keyvalet_maintenance_operational_safe(void){return s_healthy&&!s_inhibit;}
bool keyvalet_maintenance_action_allowed(keyvalet_admin_action_t a){
    if(!s_lock||!s_healthy)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);expire();
    bool ok=s_live?(a==(s_live==1?(s_fw[100]==2?KV_ADMIN_RECOVERY_STAGE:KV_ADMIN_FW_STAGE):KV_ADMIN_TLS_INSTALL)):!s_inhibit;
    xSemaphoreGive(s_lock);return ok;
}
bool keyvalet_maintenance_state_hash(keyvalet_admin_action_t a,uint8_t out[32]){
    if(!s_lock||!s_healthy)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);bool ok;
    if(a==KV_ADMIN_PAIR_BEGIN||a==KV_ADMIN_PAIR_COMPLETE)ok=hash(s_pair,512,out);
    else if(a==KV_ADMIN_FW_RECOVERY||a==KV_ADMIN_FW_ACTIVATE||a==KV_ADMIN_RECOVERY_ACTIVATE||a==KV_ADMIN_PAIR_RETURN)ok=selected_hash(out);
    else if(a==KV_ADMIN_TLS_PREPARE||a==KV_ADMIN_TLS_ACTIVATE)ok=tls_hash(a,out,NULL);
    else ok=record_hash((a==KV_ADMIN_FW_STAGE||a==KV_ADMIN_RECOVERY_STAGE)?s_fw:s_tls,out);
    xSemaphoreGive(s_lock);return ok;
}
bool keyvalet_maintenance_target_hash(const keyvalet_admin_challenge_t *c,const char *op,uint8_t out[32]){
    if(!s_lock||!s_healthy)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);uint8_t record[512];bool ok=make(c,op,record);
    if(ok&&(c->action==KV_ADMIN_PAIR_BEGIN||c->action==KV_ADMIN_PAIR_COMPLETE))ok=hash(record,512,out);
    else if(ok&&c->action==KV_ADMIN_PAIR_RETURN){uint8_t view[40];keyvalet_admin_put(view,0x290000,4);memcpy(view+4,s_pair+104,4);memcpy(view+8,s_pair+108,32);ok=hash(view,40,out);}
    else if(ok&&(c->action==KV_ADMIN_FW_RECOVERY||c->action==KV_ADMIN_FW_ACTIVATE||c->action==KV_ADMIN_RECOVERY_ACTIVATE)){uint8_t view[40];memcpy(view,record+80,8);memcpy(view+8,record+88+188,32);ok=hash(view,40,out);}
    else if(ok&&(c->action==KV_ADMIN_TLS_PREPARE||c->action==KV_ADMIN_TLS_ACTIVATE))ok=tls_hash(c->action,out,c->payload);
    else if(ok)ok=record_hash(record,out);
    xSemaphoreGive(s_lock);return ok;
}
static bool preflight(const uint8_t r[512],bool enter,bool selecting){
    if(!keyvalet_bootstrap_local_health_confirmed())return false;
    const esp_partition_t *run=esp_ota_get_running_partition(),*next=target(r);esp_ota_img_states_t state;
    const esp_partition_t *selected=esp_ota_get_boot_partition();
    if(!slot(run)||!slot(next)||run==next||(selected!=run&&(!selecting||selected!=next))||esp_ota_get_state_partition(run,&state)!=ESP_OK||state!=ESP_OTA_IMG_VALID||memcmp(r+88+220,layout_hash,32))return false;
    uint8_t capability[64],digest[32];keyvalet_capability_for_variant(!enter,capability);
    if(!hash(capability,64,digest)||memcmp(digest,r+88+284,32)||!image(run,0,r+472,NULL,!enter))return false;
    keyvalet_capability_for_variant(true,capability);if(!hash(capability,64,digest)||memcmp(digest,r+88+316,32))return false;
    if(enter)return !recovery()&&image(next,keyvalet_admin_le(r+84,4),r+88+188,r+88,true);
    return recovery();
}
static bool recovery_preflight(const uint8_t r[512],bool staged){
    if(recovery()||!pair_current()||!s_pair_ok||!s_pair_present||s_pair[8]>PAIR_RETURN||
       !identity(s_pair+56)||!pair_image(s_pair+104,false)||
       memcmp(r+8,s_pair+88,16)||memcmp(r+472,s_pair+108,32)||r[100]!=2||
       keyvalet_admin_le(r+80,4)!=0x10000||keyvalet_admin_le(r+84,4)!=keyvalet_admin_le(s_pair+172,4)||
       memcmp(r+276,s_pair+176,32)||memcmp(r+116,s_pair+240,64))return false;
    uint8_t digest[32];
    if(!hash(r+88,384,digest)||memcmp(digest,s_pair+208,32))return false;
    const esp_partition_t *p=target(r);
    return p&&p!=esp_ota_get_running_partition()&&p==pair_slot(true)&&
        (!staged||pair_image(s_pair+104,true));
}
esp_err_t keyvalet_maintenance_apply(const keyvalet_admin_challenge_t *c,const cJSON *proof,const char *op){
    if(!s_lock||!s_healthy||keyvalet_release_blocked())return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock,portMAX_DELAY);expire();
    esp_err_t e=ESP_ERR_INVALID_STATE;uint8_t r[512];int64_t expires;
    uint8_t lc[32];if(!keyvalet_admin_lifecycle_hash(&c->lifecycle,lc)||!identity(lc)||c->lifecycle.state!=KEYVALET_LC_ENROLLED||c->lifecycle.successor_present||s_tls_pending||s_restart||!make(c,op,r)||!keyvalet_protocol_number(proof,"expires_at",&expires))goto applied;
    if(c->action==KV_ADMIN_PAIR_BEGIN||c->action==KV_ADMIN_PAIR_COMPLETE||c->action==KV_ADMIN_PAIR_RETURN){
        e=keyvalet_device_maintenance_begin();if(e!=ESP_OK)goto applied;
        keyvalet_readiness_service_revoke();
        if(!pair_save(r))e=ESP_FAIL;
        else if(c->action==KV_ADMIN_PAIR_RETURN){
            const esp_partition_t *normal=pair_slot(false);
            e=normal?esp_ota_set_boot_partition(normal):ESP_FAIL;
            if(e==ESP_OK&&esp_ota_get_boot_partition()!=normal)e=ESP_FAIL;
            if(e==ESP_OK){s_restart=esp_timer_get_time()+2000000;s_inhibit=true;}
        }
        keyvalet_device_maintenance_end();goto applied;
    }
    keyvalet_admin_put(r+72,expires,8);const uint8_t *p=c->payload;
    if(c->action==KV_ADMIN_FW_RECOVERY||c->action==KV_ADMIN_FW_ACTIVATE||c->action==KV_ADMIN_RECOVERY_ACTIVATE){
        const esp_partition_t *p_target=target(r),*run=esp_ota_get_running_partition();esp_ota_img_states_t state;
        uint8_t digest[32];
        if(s_live||!p_target||p_target==run||!slot(run)||esp_ota_get_state_partition(run,&state)!=ESP_OK||state!=ESP_OTA_IMG_VALID)goto applied;
        if(c->action==KV_ADMIN_FW_RECOVERY){if(!preflight(r,true,true))goto applied;}
        else if(!record_hash(s_fw,digest)||memcmp(digest,p+56,32)||
            (c->action==KV_ADMIN_RECOVERY_ACTIVATE?!recovery_preflight(r,true):
             (!recovery()||!preflight(r,false,true)||!image(p_target,keyvalet_admin_le(r+84,4),r+88+188,r+88,false))))goto applied;
        e=keyvalet_device_maintenance_begin();if(e!=ESP_OK)goto applied;
        keyvalet_readiness_service_revoke();(void)keyvalet_status_led_set_automatic(keyvalet_hardware_profile(),false);
        if(!save("fw_v1",r))e=ESP_FAIL;
        else{memcpy(s_fw,r,512);e=esp_ota_get_boot_partition()==p_target?ESP_OK:esp_ota_set_boot_partition(p_target);
            if(e==ESP_OK&&esp_ota_get_boot_partition()!=p_target)e=ESP_FAIL;
            if(e==ESP_OK){s_restart=esp_timer_get_time()+2000000;s_inhibit=true;}}
        keyvalet_device_maintenance_end();goto applied;
    }
    if(c->action==KV_ADMIN_TLS_PREPARE){
        if(s_live)goto applied;
        e=keyvalet_device_maintenance_begin();if(e!=ESP_OK)goto applied;
        keyvalet_readiness_service_revoke();(void)keyvalet_status_led_set_automatic(keyvalet_hardware_profile(),false);
        e=keyvalet_tls_renew_prepare(keyvalet_admin_le(p+56,4),p+60,p+92);
        if(e==ESP_OK){if(!save("tls_v1",r))e=ESP_FAIL;else memcpy(s_tls,r,512);}keyvalet_device_maintenance_end();goto applied;
    }
    if(c->action==KV_ADMIN_TLS_ACTIVATE){
        keyvalet_tls_public_status_t t;
        if(s_live||keyvalet_tls_public_status_get(&t)!=ESP_OK||!t.writable||!t.candidate_same_key||!t.candidate_has_chain||t.generation!=keyvalet_admin_le(p+56,4)||t.candidate_generation!=keyvalet_admin_le(p+60,4)||memcmp(t.candidate_leaf_sha256,p+64,32)||memcmp(t.candidate_chain_sha256,p+96,32))goto applied;
        e=keyvalet_device_transfer_begin();if(e!=ESP_OK)goto applied;
        keyvalet_readiness_service_revoke();(void)keyvalet_status_led_set_automatic(keyvalet_hardware_profile(),false);
        if(!save("tls_v1",r)){e=ESP_FAIL;keyvalet_lock_maintenance_end();goto applied;}
        memcpy(s_tls,r,512);s_tls_pending=true;s_inhibit=true;e=ESP_ERR_NOT_FINISHED;goto applied;
    }
    bool fw_stage=c->action==KV_ADMIN_FW_STAGE||c->action==KV_ADMIN_RECOVERY_STAGE;
    bool resume=s_live&&(fw_stage?s_live==1:s_live==2)&&!memcmp((s_live==1?s_fw:s_tls)+8,p+40,16)&&!memcmp(s_live_lifecycle,lc,32);
    if(s_live&&!resume)goto applied;
    if(fw_stage){
        if(c->action==KV_ADMIN_RECOVERY_STAGE?!recovery_preflight(r,false):!preflight(r,false,false))goto applied;
        if(resume&&memcmp(s_fw+88,r+88,384))goto applied;
    }else{
        keyvalet_tls_public_status_t t;uint8_t host[32];
        if(keyvalet_tls_public_status_get(&t)!=ESP_OK||!t.writable||!t.candidate_same_key||t.generation!=keyvalet_admin_le(p+56,4)||t.candidate_generation!=keyvalet_admin_le(p+60,4)||keyvalet_admin_le(p+64,4)>KEYVALET_TLS_CHAIN_MAX||!hash(t.hostname,strlen(t.hostname),host)||memcmp(host,p+100,32))goto applied;
        if(resume&&memcmp(s_tls+88,r+88,76))goto applied;
    }
    if(!resume){e=keyvalet_device_transfer_begin();if(e!=ESP_OK)goto applied;s_live=fw_stage?1:2;s_inhibit=true;}
    keyvalet_readiness_service_revoke();(void)keyvalet_status_led_set_automatic(keyvalet_hardware_profile(),false);
    if(!save(s_live==1?"fw_v1":"tls_v1",r)){e=ESP_FAIL;close_transfer();goto applied;}
    memcpy(s_live==1?s_fw:s_tls,r,512);
    if(!resume){s_offset=s_last_offset=s_last_length=0;
        if(s_live==1){e=esp_ota_begin(target(s_fw),keyvalet_admin_le(s_fw+84,4),&s_ota);s_ota_open=e==ESP_OK;}
        else{s_chain=calloc(1,KEYVALET_TLS_CHAIN_MAX+1);e=s_chain?ESP_OK:ESP_ERR_NO_MEM;}
        if(e!=ESP_OK){close_transfer();goto applied;}
    }
    strcpy(s_owner,c->session);memcpy(s_live_lifecycle,lc,32);memcpy(s_nonce,p,32);s_deadline=esp_timer_get_time()+60000000;e=ESP_OK;
applied:if(e!=ESP_OK&&e!=ESP_ERR_NOT_FINISHED)s_error=e;xSemaphoreGive(s_lock);return e;
}
bool keyvalet_maintenance_pending(void){return s_tls_pending;}
bool keyvalet_maintenance_tls_pending(void){return s_tls_pending;}
void keyvalet_maintenance_disconnect(const char *session){if(!s_lock)return;xSemaphoreTake(s_lock,portMAX_DELAY);if(!strcmp(session,s_owner))s_owner[0]=0;xSemaphoreGive(s_lock);}
void keyvalet_maintenance_tick(void){
    if(!s_lock)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);expire();bool restart=s_restart&&esp_timer_get_time()>=s_restart;s_restart=restart?0:s_restart;xSemaphoreGive(s_lock);
    if(restart)esp_restart(); /* Queue is RAM only: never repeat an uncertain boot selection. */
}
esp_err_t keyvalet_maintenance_tls_handoff(void){
    if(!s_lock)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;
    int64_t now;
    if(s_tls_pending&&s_healthy&&identity(s_tls+40)&&keyvalet_time_get_utc(&now)&&now<(int64_t)keyvalet_admin_le(s_tls+72,8)){const uint8_t *p=s_tls+88;e=keyvalet_tls_renew_activate(keyvalet_admin_le(p,4),keyvalet_admin_le(p+4,4),p+8,p+40);s_tls_applied=e==ESP_OK;}
    if(e!=ESP_OK)s_error=e;
    xSemaphoreGive(s_lock);return e;
}
esp_err_t keyvalet_maintenance_tls_restore(void){
    if(!s_lock)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;
    if(s_tls_pending&&s_tls_applied)e=keyvalet_tls_renew_restore(keyvalet_admin_le(s_tls+92,4),keyvalet_admin_le(s_tls+88,4));
    s_error=e==ESP_OK?ESP_FAIL:e;xSemaphoreGive(s_lock);return e;
}
void keyvalet_maintenance_tls_done(bool ok){if(!s_lock)return;xSemaphoreTake(s_lock,portMAX_DELAY);keyvalet_tls_public_status_t t;bool healthy=keyvalet_tls_public_status_get(&t)==ESP_OK&&t.available&&t.writable;s_tls_pending=false;s_tls_applied=false;s_inhibit=s_live||s_restart||!healthy;if(!ok)s_error=ESP_FAIL;maintenance_fact(KV_ADMIN_TLS_ACTIVATE,s_tls,ok&&healthy?1:2);xSemaphoreGive(s_lock);}

/* Canonical public evidence block. No key blobs, SSID, raw journal or caller
 * supplied bytes. Fixed offsets are documented and independently host-decoded. */
static bool view(unsigned kind,uint8_t out[1024]){
    memset(out,0,1024);memcpy(out,"KVMSTAT2",8);out[8]=kind;out[9]=(kind==1?s_fw:s_tls)[0]!=0;
    /* Format 2: independent storage-health and current-boot-health bits. */
    out[10]=(s_healthy?1:0)|(keyvalet_bootstrap_local_health_confirmed()?2:0);out[11]=recovery();
    const esp_partition_t *run=esp_ota_get_running_partition(),*boot=esp_ota_get_boot_partition();esp_ota_img_states_t state;
    keyvalet_admin_put(out+20,UINT32_MAX,4);
    if(slot(run)){keyvalet_admin_put(out+12,run->address,4);if(esp_ota_get_state_partition(run,&state)==ESP_OK)keyvalet_admin_put(out+20,state,4);}
    if(slot(boot))keyvalet_admin_put(out+16,boot->address,4);
    keyvalet_admin_put(out+24,s_offset,4);keyvalet_admin_put(out+28,s_error,4);char boot_id[33];
    if(!keyvalet_readiness_service_boot(boot_id)||!keyvalet_admin_unhex(boot_id,out+32,16))return false;
    snprintf((char*)out+48,32,"%s",esp_app_get_description()->version);snprintf((char*)out+80,128,"%s",keyvalet_build_identity());
    if(slot(run))(void)esp_partition_get_sha256(run,out+208);
    memcpy(out+240,kind==1?s_fw:s_tls,512);
    if(kind==1||kind==3){out[752]=s_live==1;out[753]=s_restart!=0;
        /* Staged means a durable completed validation record, not an implicit
         * activation. Activation independently hashes/verifies it again. */
        out[754]=s_fw[0]&&s_fw[6]==STAGED;out[755]=s_ota_open;
        if(kind==3){
            out[9]=s_pair_present;memcpy(out+240,s_pair,512);
            for(unsigned i=0;i<32;i++)out[756+i]=keyvalet_dual_capability[i];
            if(s_pair_present){(void)pair_digest(s_pair+104,out+788);memcpy(out+820,s_pair+480,32);}
            out[852]=s_pair_present?s_pair[8]:0;out[853]=s_pair_ok;out[854]=s_pair_present;
            out[855]=s_pair_ok&&s_pair_present&&s_pair[8]==PAIR_COMPLETE&&!s_live&&!s_restart&&
                pair_owned()&&pair_current()&&pair_both_valid()&&pair_image(s_pair+104,false)&&pair_image(s_pair+104,true);
            (void)record_hash(s_fw,out+856);
        }
    }else{
        keyvalet_tls_public_status_t t;if(keyvalet_tls_public_status_get(&t)!=ESP_OK)return false;
        keyvalet_admin_put(out+752,t.generation,4);keyvalet_admin_put(out+756,t.candidate_generation,4);
        out[760]=t.available;out[761]=t.writable;out[762]=t.active;out[763]=t.candidate_has_chain;out[764]=t.candidate_same_key;out[765]=s_live==2;out[766]=s_tls_pending;out[767]=s_tls_applied;
        if(!hash(t.hostname,strlen(t.hostname),out+768))return false;
        memcpy(out+800,t.spki_sha256,32);memcpy(out+832,t.leaf_sha256,32);memcpy(out+864,t.chain_sha256,32);
        memcpy(out+896,t.candidate_pem_sha256,32);memcpy(out+928,t.candidate_leaf_sha256,32);memcpy(out+960,t.candidate_chain_sha256,32);keyvalet_admin_put(out+992,t.not_after,8);
    }return true;
}
static int failure(char *out,size_t size,const char *request,const char *code){return snprintf(out,size,"{\"type\":\"admin_maintenance_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"accepted\":false,\"code\":\"%s\"}",request,code);}
static int evidence(unsigned kind,const char *request,const char *nonce,const char *op,char *out,size_t size){
    uint8_t digest[32];char hex[65],signature[129];size_t n;keyvalet_tls_public_status_t t;
    if(!view(kind,s_public_view)||!hash(s_public_view,sizeof(s_public_view),digest)||mbedtls_base64_encode((uint8_t*)s_public_encoded,sizeof(s_public_encoded),&n,s_public_view,sizeof(s_public_view))||keyvalet_tls_public_status_get(&t)!=ESP_OK||!t.active||!t.fingerprints_valid)return failure(out,size,request,"EVIDENCE_UNAVAILABLE");
    s_public_encoded[n]=0;keyvalet_admin_hex(digest,32,hex);
    if(keyvalet_tls_state_receipt(nonce,op,hex,t.spki_sha256,signature)!=ESP_OK)return failure(out,size,request,"EVIDENCE_UNAVAILABLE");
    return snprintf(out,size,"{\"type\":\"admin_maintenance_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"accepted\":true,\"code\":\"STATE_EVIDENCE\",\"operation_id\":\"%s\",\"backend_nonce\":\"%s\",\"snapshot_base64\":\"%s\",\"snapshot_sha256\":\"%s\",\"receipt_signature\":\"%s\"}",request,op,nonce,s_public_encoded,hex,signature);
}
bool keyvalet_maintenance_receipt(keyvalet_admin_action_t a,unsigned outcome,char *out,size_t capacity){
    if(!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);size_t length;
    bool ok=view((a==KV_ADMIN_PAIR_BEGIN||a==KV_ADMIN_PAIR_RETURN||a==KV_ADMIN_PAIR_COMPLETE)?3:KV_ADMIN_FIRMWARE(a)?1:2,s_public_view)&&!mbedtls_base64_encode((uint8_t*)s_public_encoded,sizeof(s_public_encoded),&length,s_public_view,sizeof(s_public_view));
    if(ok){s_public_encoded[length]=0;int n=snprintf(out,capacity,"{\"maintenance_v2\":\"%s\",\"outcome\":%u}",s_public_encoded,outcome);ok=n>0&&(size_t)n<capacity;}
    xSemaphoreGive(s_lock);return ok;
}
int keyvalet_maintenance_read(const char *type,const cJSON *r,char *out,size_t size){
    const char *request=keyvalet_protocol_string(r,"request_id");if(!request)request="";
    if(!s_lock)return failure(out,size,request,"MAINTENANCE_UNAVAILABLE");
    xSemaphoreTake(s_lock,portMAX_DELAY);expire();int n;
    if(!strcmp(type,"admin_maintenance_manifest")){
        const char *const fields[]={"type","protocol_version","request_id","manifest_hex"};const char *hex=keyvalet_protocol_string(r,"manifest_hex");uint8_t raw[384];
        if(!keyvalet_protocol_fields(r,fields,4)||!keyvalet_admin_unhex(hex,raw,384)||!keyvalet_maintenance_manifest_valid(raw)){n=failure(out,size,request,"INVALID_MANIFEST");goto read_done;}
        memcpy(s_manifest,raw,384);s_manifest_valid=true;n=snprintf(out,size,"{\"type\":\"admin_maintenance_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"accepted\":true,\"code\":\"MANIFEST_INSPECTED_NOT_AUTHORIZED\"}",request);goto read_done;
    }
    if(!strcmp(type,"admin_maintenance_status")){
        const char *const fields[]={"type","protocol_version","request_id","kind","verification_nonce","operation_id"};const char *kind=keyvalet_protocol_string(r,"kind"),*nonce=keyvalet_protocol_string(r,"verification_nonce"),*op=keyvalet_protocol_string(r,"operation_id");
        static int64_t next;if(!keyvalet_protocol_fields(r,fields,6)||!kind||(strcmp(kind,"firmware")&&strcmp(kind,"tls")&&strcmp(kind,"pair"))||!keyvalet_protocol_hex(nonce,32)||!keyvalet_protocol_hex(op,16)){n=failure(out,size,request,"MALFORMED");goto read_done;}
        if(esp_timer_get_time()<next){n=failure(out,size,request,"RATE_LIMITED");goto read_done;}next=esp_timer_get_time()+1000000;
        n=evidence(!strcmp(kind,"firmware")?1:!strcmp(kind,"pair")?3:2,request,nonce,op,out,size);goto read_done;
    }
    if(!strcmp(type,"admin_tls_csr")){
        const char *const fields[]={"type","protocol_version","request_id","candidate_generation","offset","length"};uint64_t generation;int64_t offset,length;
        keyvalet_tls_public_status_t t;char csr[KEYVALET_TLS_CSR_MAX+1],hex[1025];
        if(!keyvalet_protocol_fields(r,fields,6)||!keyvalet_protocol_u64(keyvalet_protocol_string(r,"candidate_generation"),&generation)||generation>UINT32_MAX||!keyvalet_protocol_number(r,"offset",&offset)||!keyvalet_protocol_number(r,"length",&length)||!length||length>512||keyvalet_tls_public_status_get(&t)!=ESP_OK||!t.candidate_same_key||t.candidate_generation!=generation||keyvalet_tls_renew_export(generation,csr,sizeof(csr))!=ESP_OK||(size_t)offset>strlen(csr)||(size_t)length>strlen(csr)-(size_t)offset){n=failure(out,size,request,"CSR_UNAVAILABLE");goto read_done;}
        keyvalet_admin_hex((const uint8_t*)csr+offset,length,hex);n=snprintf(out,size,"{\"type\":\"admin_tls_csr_chunk\",\"protocol_version\":1,\"request_id\":\"%s\",\"candidate_generation\":\"%u\",\"total\":%u,\"offset\":%u,\"hex\":\"%s\"}",request,(unsigned)generation,(unsigned)strlen(csr),(unsigned)offset,hex);goto read_done;
    }
    n=failure(out,size,request,"UNSUPPORTED_OPERATION");
read_done:xSemaphoreGive(s_lock);return n;
}
int keyvalet_maintenance_transfer(const cJSON *r,const char *session,char *out,size_t size){
    const char *request=keyvalet_protocol_string(r,"request_id"),*type=keyvalet_protocol_string(r,"type"),*transfer=keyvalet_protocol_string(r,"transfer_id");if(!request)request="";
    if(!s_lock)return failure(out,size,request,"TRANSFER_UNAVAILABLE");
    xSemaphoreTake(s_lock,portMAX_DELAY);expire();int n;uint8_t id[16];
    if(!s_healthy||!s_live||!session||strcmp(session,s_owner)||!type||!keyvalet_admin_unhex(transfer,id,16)||memcmp(id,(s_live==1?s_fw:s_tls)+8,16)){n=failure(out,size,request,"TRANSFER_NOT_AUTHORIZED");goto transfer_done;}
    uint8_t *record=s_live==1?s_fw:s_tls;uint32_t total=keyvalet_admin_le(record+84,4);
    if(!strcmp(type,"admin_maintenance_chunk")){
        const char *const fields[]={"type","protocol_version","request_id","transfer_id","offset","hex"};int64_t offset;const char *hex=keyvalet_protocol_string(r,"hex");uint8_t bytes[768],old[768];
        if(!keyvalet_protocol_fields(r,fields,6)||!keyvalet_protocol_number(r,"offset",&offset)||!hex||!strlen(hex)||strlen(hex)>1536||strlen(hex)%2||!keyvalet_admin_unhex(hex,bytes,strlen(hex)/2)){n=failure(out,size,request,"MALFORMED");goto transfer_done;}
        uint32_t length=strlen(hex)/2;
        if((uint64_t)offset+length>total){n=failure(out,size,request,"OFFSET_REJECTED");goto transfer_done;}
        if((uint32_t)offset==s_last_offset&&s_last_length==length&&s_offset){
            bool same=s_live==1?esp_partition_read(target(s_fw),offset,old,length)==ESP_OK&&!memcmp(bytes,old,length):!memcmp(bytes,s_chain+offset,length);
            if(!same){maintenance_fact(s_live==1?KV_ADMIN_FW_STAGE:KV_ADMIN_TLS_INSTALL,record,2);s_error=ESP_ERR_INVALID_CRC;close_transfer();n=failure(out,size,request,"CONFLICTING_RETRANSMISSION");goto transfer_done;}
        }else{
            if((uint32_t)offset!=s_offset){n=failure(out,size,request,"OFFSET_REJECTED");goto transfer_done;}
            esp_err_t e=ESP_OK;if(s_live==1)e=esp_ota_write(s_ota,bytes,length);else memcpy(s_chain+offset,bytes,length);
            if(e!=ESP_OK){maintenance_fact(s_live==1?KV_ADMIN_FW_STAGE:KV_ADMIN_TLS_INSTALL,record,3);s_error=e;close_transfer();n=failure(out,size,request,"WRITE_UNCERTAIN_RESTART_REQUIRED");goto transfer_done;}
            s_last_offset=offset;s_last_length=length;s_offset+=length;
        }
        n=snprintf(out,size,"{\"type\":\"admin_maintenance_result\",\"protocol_version\":1,\"request_id\":\"%s\",\"accepted\":true,\"code\":\"CHUNK_ACCEPTED\",\"offset\":%u}",request,(unsigned)s_offset);goto transfer_done;
    }
    if(!strcmp(type,"admin_maintenance_finish")){
        const char *const fields[]={"type","protocol_version","request_id","transfer_id"};
        if(!keyvalet_protocol_fields(r,fields,4)||s_offset!=total){n=failure(out,size,request,"TRANSFER_INCOMPLETE");goto transfer_done;}
        esp_err_t e=ESP_OK;unsigned kind=s_live;
        if(kind==1){s_ota_open=false;e=esp_ota_end(s_ota);if(e==ESP_OK&&(!image(target(record),total,record+88+188,record+88,record[100]==2)||
            (record[100]==2&&!recovery_preflight(record,true))))e=ESP_ERR_INVALID_CRC;}
        else e=keyvalet_tls_renew_install(keyvalet_admin_le(record+88,4),keyvalet_admin_le(record+92,4),record+100,s_chain,total);
        if(e==ESP_OK){uint8_t complete[512];memcpy(complete,record,512);complete[6]=STAGED;if(!save(kind==1?"fw_v1":"tls_v1",complete))e=ESP_FAIL;else memcpy(record,complete,512);}
        maintenance_fact(kind==1?KV_ADMIN_FW_STAGE:KV_ADMIN_TLS_INSTALL,record,e==ESP_OK?1:2);
        char nonce[65],operation[33];keyvalet_admin_hex(s_nonce,32,nonce);keyvalet_admin_hex(record+24,16,operation);close_transfer();
        if(e!=ESP_OK){s_error=e;n=failure(out,size,request,"VALIDATION_OR_PERSISTENCE_FAILED");goto transfer_done;}
        n=evidence(kind,request,nonce,operation,out,size);goto transfer_done;
    }
    n=failure(out,size,request,"UNSUPPORTED_OPERATION");
transfer_done:xSemaphoreGive(s_lock);return n;
}

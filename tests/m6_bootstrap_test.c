#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "bootstrap.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_image_format.h"
#include "mbedtls/sha256.h"
static esp_partition_t a={0,0x10000,0x280000},b={0,0x290000,0x280000};
static const esp_partition_t *running=&a;static unsigned confirmed,selected;static bool image_ok=true;
static esp_ota_img_states_t state=ESP_OTA_IMG_PENDING_VERIFY;
const esp_partition_t *esp_ota_get_running_partition(void){return running;}
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t*p){(void)p;return running==&a?&b:&a;}
esp_err_t esp_ota_get_state_partition(const esp_partition_t*p,esp_ota_img_states_t*s){(void)p;*s=state;return ESP_OK;}
esp_err_t esp_ota_get_partition_description(const esp_partition_t*p,esp_app_desc_t*d){memset(d,0,sizeof(*d));strcpy(d->project_name,"keyvalet");strcpy(d->idf_ver,"v5.5.5");strcpy(d->version,p==&a?"0.6.0-m6-normal":"0.6.0-m6-recovery");return ESP_OK;}
esp_err_t esp_image_verify(int m,const esp_partition_pos_t*p,esp_image_metadata_t*d){(void)m;(void)p;d->image_len=16;return image_ok?ESP_OK:ESP_FAIL;}
esp_err_t esp_ota_mark_app_valid_cancel_rollback(void){confirmed++;state=ESP_OTA_IMG_VALID;return ESP_OK;}
esp_err_t esp_ota_set_boot_partition(const esp_partition_t*p){assert(p==&a);selected++;return ESP_OK;}
esp_err_t esp_partition_read(const esp_partition_t*p,size_t o,void*bfr,size_t n){assert(p==&a&&o+n<=16);memset(bfr,7,n);return ESP_OK;}
static bool allow(const uint8_t*h,size_t n,void*c){(void)h;return n==16&&c;}
int main(void){
    keyvalet_trial_health_t h={true,true,true,true,true,true,true,true,false};
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    h.recovery=true;
#endif
    bool *checks[]={&h.security,&h.settings,&h.journal,&h.replay,&h.tls,&h.controller,&h.outputs_inactive,&h.compatible};
    for(unsigned i=0;i<8;i++){*checks[i]=false;assert(keyvalet_trial_confirm(&h)!=ESP_OK&&confirmed==0);assert(!keyvalet_bootstrap_local_health_confirmed());*checks[i]=true;}
    assert(keyvalet_trial_confirm(&h)==ESP_OK&&confirmed==1&&keyvalet_bootstrap_local_health_confirmed());h.recovery=!h.recovery;assert(keyvalet_trial_confirm(&h)!=ESP_OK&& !keyvalet_bootstrap_local_health_confirmed());
    h.recovery=!h.recovery;
    state=ESP_OTA_IMG_NEW;
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    assert(keyvalet_trial_confirm(&h)==ESP_OK&&confirmed==2);
#else
    assert(keyvalet_trial_confirm(&h)!=ESP_OK&&confirmed==1);
#endif
    state=ESP_OTA_IMG_INVALID;assert(keyvalet_trial_confirm(&h)!=ESP_OK);
    state=ESP_OTA_IMG_VALID;
    for(unsigned i=0;i<8;i++){
        *checks[i]=false;assert(keyvalet_trial_confirm(&h)!=ESP_OK);
        assert(state==ESP_OTA_IMG_VALID&&!keyvalet_bootstrap_local_health_confirmed());*checks[i]=true;
    }
    assert(keyvalet_trial_confirm(&h)==ESP_OK&&keyvalet_bootstrap_local_health_confirmed());
    assert(keyvalet_bootstrap_pair_validated());image_ok=false;assert(!keyvalet_bootstrap_pair_validated());image_ok=true;
    running=&b;uint8_t bytes[16],hash[32];memset(bytes,7,16);assert(!mbedtls_sha256(bytes,16,hash,0));
    assert(keyvalet_bootstrap_select_trial(&a,16,hash,NULL,NULL)!=ESP_OK&&selected==0);
    assert(keyvalet_bootstrap_select_trial(&a,15,hash,allow,&h)!=ESP_OK&&selected==0);
    assert(keyvalet_bootstrap_select_trial(&b,16,hash,allow,&h)!=ESP_OK&&selected==0);
    assert(keyvalet_bootstrap_select_trial(&a,16,hash,allow,NULL)!=ESP_OK&&selected==0);
    hash[0]^=1;assert(keyvalet_bootstrap_select_trial(&a,16,hash,allow,&h)!=ESP_OK);hash[0]^=1;
    assert(keyvalet_bootstrap_select_trial(&a,16,hash,allow,&h)==ESP_OK&&selected==1);
    image_ok=false;assert(keyvalet_bootstrap_select_trial(&a,16,hash,allow,&h)!=ESP_OK&&selected==1);
    puts("M6 trial: every local health gate, no early confirmation, valid compatible pair, exact digest authorization, SDK selection boundary passed");
}

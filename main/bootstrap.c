#include "bootstrap.h"
#include <string.h>
#include "sdkconfig.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_image_format.h"
#include "mbedtls/sha256.h"
#include <stdatomic.h>
#include "journal.h"

static atomic_bool s_local_health_confirmed;
bool keyvalet_bootstrap_local_health_confirmed(void) { return atomic_load(&s_local_health_confirmed); }

bool keyvalet_trial_health_valid(const keyvalet_trial_health_t *h) {
    return h && h->security && h->settings && h->journal && h->replay && h->tls
        && h->controller && h->outputs_inactive && h->compatible;
}
esp_err_t keyvalet_trial_confirm(const keyvalet_trial_health_t *h) {
    s_local_health_confirmed=false;
    if (!keyvalet_trial_health_valid(h)) {
        keyvalet_journal_post(KEYVALET_EVENT_MAINTENANCE_OUTCOME,0,0,0,2);
        return ESP_ERR_INVALID_STATE;
    }
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    if (h->recovery !=
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
        true
#else
        false
#endif
    ) return ESP_ERR_INVALID_STATE;
    esp_ota_img_states_t state;
    esp_err_t e=esp_ota_get_state_partition(esp_ota_get_running_partition(),&state);
    if(e!=ESP_OK)return e;
    if(state==ESP_OTA_IMG_PENDING_VERIFY){
        e=esp_ota_mark_app_valid_cancel_rollback();
        s_local_health_confirmed=e==ESP_OK&&
            esp_ota_get_state_partition(esp_ota_get_running_partition(),&state)==ESP_OK&&
            state==ESP_OTA_IMG_VALID;
        if(e==ESP_OK&&!s_local_health_confirmed)e=ESP_ERR_INVALID_STATE;
        keyvalet_journal_post(KEYVALET_EVENT_MAINTENANCE_OUTCOME,0,1,0,e==ESP_OK?1:2);
        return e;
    }
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    /* Bootstrap health can establish recovery VALID under the old loader;
     * normal firmware must see a real pending-verification trial. */
    if(state==ESP_OTA_IMG_NEW || state==ESP_OTA_IMG_UNDEFINED){
        e=esp_ota_mark_app_valid_cancel_rollback();
        s_local_health_confirmed=e==ESP_OK&&
            esp_ota_get_state_partition(esp_ota_get_running_partition(),&state)==ESP_OK&&
            state==ESP_OTA_IMG_VALID;
        if(e==ESP_OK&&!s_local_health_confirmed)e=ESP_ERR_INVALID_STATE;
        return e;
    }
#endif
    s_local_health_confirmed=state==ESP_OTA_IMG_VALID;
    return s_local_health_confirmed?ESP_OK:ESP_ERR_INVALID_STATE;
#else
    s_local_health_confirmed=true;
    return ESP_OK;
#endif
}
static bool image_valid(const esp_partition_t *p, const char *version) {
    if(!p||p->type!=ESP_PARTITION_TYPE_APP||p->size!=0x280000)return false;
    esp_app_desc_t d; esp_image_metadata_t m={0};
    esp_partition_pos_t pos={.offset=p->address,.size=p->size};
    return esp_ota_get_partition_description(p,&d)==ESP_OK && !strcmp(d.project_name,"keyvalet")
        && !strcmp(d.version,version) && !strcmp(d.idf_ver,"v5.5.5") && esp_image_verify(ESP_IMAGE_VERIFY,&pos,&m)==ESP_OK;
}
bool keyvalet_bootstrap_pair_validated(void) {
    const esp_partition_t *run=esp_ota_get_running_partition(); esp_ota_img_states_t state;
    if(!image_valid(run,"0.6.0-m6-normal")||esp_ota_get_state_partition(run,&state)!=ESP_OK||state!=ESP_OTA_IMG_VALID)return false;
    const esp_partition_t *other=esp_ota_get_next_update_partition(run);
    return image_valid(other,"0.6.0-m6-recovery");
}
esp_err_t keyvalet_bootstrap_select_trial(const esp_partition_t *target, size_t size,
    const uint8_t approved[32], keyvalet_image_authorizer_t authorize, void *context) {
    if(!authorize||!approved||!target||!size||size>target->size||target!=esp_ota_get_next_update_partition(NULL)
        ||!image_valid(esp_ota_get_running_partition(),"0.6.0-m6-recovery")
        ||!image_valid(target,"0.6.0-m6-normal"))return ESP_ERR_INVALID_ARG;
    esp_ota_img_states_t state;
    if(esp_ota_get_state_partition(esp_ota_get_running_partition(),&state)!=ESP_OK||state!=ESP_OTA_IMG_VALID)return ESP_ERR_INVALID_STATE;
    esp_image_metadata_t metadata={0}; esp_partition_pos_t position={.offset=target->address,.size=target->size};
    if(esp_image_verify(ESP_IMAGE_VERIFY,&position,&metadata)!=ESP_OK||metadata.image_len!=size)return ESP_ERR_INVALID_SIZE;
    uint8_t bytes[1024],hash[32]; mbedtls_sha256_context digest; mbedtls_sha256_init(&digest);
    esp_err_t e=ESP_OK;
    if(mbedtls_sha256_starts(&digest,0))e=ESP_FAIL;
    for(size_t at=0;e==ESP_OK&&at<size;){size_t count=size-at; if(count>sizeof(bytes))count=sizeof(bytes);
        e=esp_partition_read(target,at,bytes,count);
        if(e==ESP_OK&&mbedtls_sha256_update(&digest,bytes,count))e=ESP_FAIL;
        at+=count;
    }
    if(e==ESP_OK&&mbedtls_sha256_finish(&digest,hash))e=ESP_FAIL;
    mbedtls_sha256_free(&digest);
    if(e!=ESP_OK)return e;
    if(memcmp(hash,approved,32)||!authorize(hash,size,context))return ESP_ERR_NOT_ALLOWED;
    return esp_ota_set_boot_partition(target); /* SDK handles redundant otadata. */
}

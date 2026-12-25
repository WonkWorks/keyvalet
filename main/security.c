#include "security.h"
#include "release_device.h"
#include "sdkconfig.h"
#ifdef CONFIG_KEYVALET_FOUNDATION
#include "bootstrap.h"
#include "hardware_io.h"
#include "settings.h"
#endif

#include <ctype.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_check.h"
#include "esp_crc.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/sha256.h"
#include "network_manager.h"
#include "nvs.h"
#include "replay_window.h"
#include "replay_store.h"
#include "time_sync.h"

#define SECURITY_NAMESPACE "keyvalet"
#define TRUST_KEY "trust_v1"
#define TRUST_MAGIC 0x4b565452U
#define TRUST_FORMAT_VERSION 1U
#define PAIRING_WINDOW_SECONDS 600U
#define CHALLENGE_LIFETIME_SECONDS 300U
#define AUTH_MAX_LIFETIME_SECONDS 120U
#define AUTH_CLOCK_SKEW_SECONDS 15U

typedef struct {
    uint32_t magic;
    uint32_t version;
    char device_id[KEYVALET_DEVICE_ID_MAX];
    uint8_t operational_public_key[65];
    uint8_t reserved[3];
    uint32_t crc32;
} trust_blob_t;

_Static_assert(sizeof(trust_blob_t) == 104, "unexpected trust layout");
_Static_assert(offsetof(trust_blob_t, crc32) == 100, "unexpected trust CRC");

static const char *TAG = "security";
static SemaphoreHandle_t s_lock;
static nvs_handle_t s_nvs;
static trust_blob_t s_trust;
static keyvalet_replay_window_t s_replay;
static bool s_enrolled;
#ifdef CONFIG_KEYVALET_FOUNDATION
static keyvalet_lifecycle_t s_lifecycle;
static bool s_lifecycle_loaded;
static bool s_admin_consumed;
static char s_admin_operation[33];
static uint8_t s_admin_before[32];
static keyvalet_trust_storage_t s_trust_storage;

static esp_err_t hardware_uid(char uid[22])
{
    uint8_t mac[6];
    esp_err_t e=esp_read_mac(mac,ESP_MAC_WIFI_STA);
    if(e!=ESP_OK)return e;
    snprintf(uid,22,"keyvalet-%02x%02x%02x%02x%02x%02x",mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
    return ESP_OK;
}
#endif
static int64_t s_pairing_deadline_us;
static uint8_t s_challenge[32];
static int64_t s_challenge_deadline_us;
static bool s_challenge_active;
static bool s_ready;
static uint8_t s_enrollment_key[65];
static int64_t s_enrollment_key_deadline_us;

static esp_err_t derive_device_id(char output[KEYVALET_DEVICE_ID_MAX])
{
    uint8_t mac[6];
    const esp_err_t result = esp_read_mac(mac, ESP_MAC_WIFI_STA);
    if (result != ESP_OK) return result;
    snprintf(output, KEYVALET_DEVICE_ID_MAX, "keyvalet-%02x%02x%02x",
             mac[3], mac[4], mac[5]);
    return ESP_OK;
}

static uint32_t blob_crc(const void *blob, size_t crc_offset)
{
    return esp_crc32_le(0, blob, crc_offset);
}

static int hex_nibble(char value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    return value >= 'a' && value <= 'f' ? value - 'a' + 10 : -1;
}

static bool valid_operation_id(const char *value)
{
    if (value == NULL || value[0] == '\0' ||
        strlen(value) >= KEYVALET_OPERATION_ID_MAX) return false;
    for (const unsigned char *cursor = (const unsigned char *)value;
         *cursor != '\0'; ++cursor) {
        if (!(isalnum(*cursor) || *cursor == '-' || *cursor == '_' ||
              *cursor == '.' || *cursor == ':')) return false;
    }
    return true;
}

static bool decode_hex_exact(const char *hex, uint8_t *output, size_t size)
{
    if (hex == NULL || strlen(hex) != size * 2U) {
        return false;
    }
    for (size_t index = 0; index < size; ++index) {
        const int high = hex_nibble(hex[index * 2U]);
        const int low = hex_nibble(hex[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            return false;
        }
        output[index] = (uint8_t)((high << 4) | low);
    }
    return true;
}

static void encode_hex(const uint8_t *input, size_t size, char *output)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t index = 0; index < size; ++index) {
        output[index * 2U] = digits[input[index] >> 4];
        output[index * 2U + 1U] = digits[input[index] & 0x0f];
    }
    output[size * 2U] = '\0';
}

static esp_err_t verify_signature(const uint8_t public_key[65],
                                  const char *message, const char *signature_hex)
{
    uint8_t signature[64];
    uint8_t digest[32];
    if (!decode_hex_exact(signature_hex, signature, sizeof(signature))) {
        return ESP_ERR_INVALID_ARG;
    }
    if (mbedtls_sha256((const unsigned char *)message, strlen(message), digest, 0) != 0) {
        return ESP_FAIL;
    }
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (result == 0) {
        result = mbedtls_ecp_point_read_binary(&group, &point, public_key, 65);
    }
    if (result == 0) {
        result = mbedtls_mpi_read_binary(&r, signature, 32);
    }
    if (result == 0) {
        result = mbedtls_mpi_read_binary(&s, signature + 32, 32);
    }
    if (result == 0) {
        result = mbedtls_ecdsa_verify(&group, digest, sizeof(digest), &point, &r, &s);
    }
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return result == 0 ? ESP_OK : ESP_ERR_INVALID_RESPONSE;
}

static bool valid_public_key(const uint8_t public_key[65])
{
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (result == 0 && public_key[0] == 0x04)
        result = mbedtls_ecp_point_read_binary(&group, &point, public_key, 65);
    else result = -1;
    if (result == 0) result = mbedtls_ecp_check_pubkey(&group, &point);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return result == 0;
}

static void clear_enrollment_locked(void)
{
    memset(s_enrollment_key, 0, sizeof(s_enrollment_key));
    s_enrollment_key_deadline_us = 0;
    s_challenge_active = false;
    s_challenge_deadline_us = 0;
    memset(s_challenge, 0, sizeof(s_challenge));
}

static bool enrollment_key_active_locked(void)
{
    if (!s_enrollment_key_deadline_us || esp_timer_get_time() >= s_enrollment_key_deadline_us) {
        clear_enrollment_locked();
        return false;
    }
    return true;
}

static bool pairing_active_locked(void)
{
    if (s_enrollment_key_deadline_us) (void)enrollment_key_active_locked();
    if (s_pairing_deadline_us == 0 || esp_timer_get_time() >= s_pairing_deadline_us) {
        if (s_pairing_deadline_us) clear_enrollment_locked();
        s_pairing_deadline_us = 0;
        return false;
    }
    return true;
}

static esp_err_t load_state(void)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    char uid[22];
    ESP_RETURN_ON_ERROR(hardware_uid(uid),TAG,"Unable to derive full trust identity");
    esp_err_t e=keyvalet_lifecycle_read(s_nvs,uid,&s_trust_storage,&s_lifecycle);
    if(e!=ESP_OK)return e;
    s_lifecycle_loaded=s_trust_storage==KEYVALET_TRUST_LIFECYCLE;
    s_enrolled=s_lifecycle_loaded&&s_lifecycle.state!=KEYVALET_LC_DEAUTHORIZED;
    /* M5 is bounded adoption input, not an enrolled runtime authority. Preserve
     * its replay requirements; never initialize an empty replacement marker. */
    return keyvalet_replay_store_init(s_trust_storage!=KEYVALET_TRUST_EMPTY,&s_replay);
#else
    char device_id[KEYVALET_DEVICE_ID_MAX];
    ESP_RETURN_ON_ERROR(derive_device_id(device_id), TAG,
                        "Unable to derive trust-bound device identity");
    size_t size = sizeof(s_trust);
    esp_err_t result = nvs_get_blob(s_nvs, TRUST_KEY, &s_trust, &size);
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        memset(&s_trust, 0, sizeof(s_trust));
        s_enrolled = false;
    } else if (result != ESP_OK || size != sizeof(s_trust) ||
               s_trust.magic != TRUST_MAGIC ||
               s_trust.version != TRUST_FORMAT_VERSION ||
               s_trust.crc32 != blob_crc(&s_trust, offsetof(trust_blob_t, crc32)) ||
               strncmp(s_trust.device_id, device_id, sizeof(s_trust.device_id)) != 0 ||
               !valid_public_key(s_trust.operational_public_key)) {
        ESP_LOGE(TAG, "Trust storage is corrupt or unsupported; control disabled");
        return ESP_ERR_INVALID_CRC;
    } else {
        s_enrolled = true;
    }

    return keyvalet_replay_store_init(s_enrolled, &s_replay);
#endif
}

#ifndef CONFIG_KEYVALET_FOUNDATION
static esp_err_t confirm_running_application(void)
{
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    esp_err_t result = esp_ota_get_state_partition(running, &state);
    if (result != ESP_OK) return result;
    if (state == ESP_OTA_IMG_PENDING_VERIFY) {
        result = esp_ota_mark_app_valid_cancel_rollback();
        if (result != ESP_OK) {
            ESP_LOGE(TAG, "Unable to validate replay-aware application: %s",
                     esp_err_to_name(result));
            return result;
        }
        ESP_LOGW(TAG, "Replay-aware application validated; automatic rollback cancelled");
    } else if (state == ESP_OTA_IMG_INVALID || state == ESP_OTA_IMG_ABORTED) {
        return ESP_ERR_INVALID_STATE;
    }
#else
    ESP_LOGW(TAG, "OTA rollback is disabled; replay-aware downgrade protection depends on production provisioning");
#endif
    return ESP_OK;
}
#endif

esp_err_t keyvalet_security_init(void)
{
    if (s_lock != NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    s_lock = xSemaphoreCreateMutex();
    if (s_lock == NULL) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t result = nvs_open(SECURITY_NAMESPACE, NVS_READWRITE, &s_nvs);
    if (result == ESP_OK) {
        result = load_state();
    }
    if (result == ESP_OK) {
#ifndef CONFIG_KEYVALET_FOUNDATION
        result = confirm_running_application();
#endif
    }
    s_ready = result == ESP_OK;
    return result;
}

bool keyvalet_security_lifecycle_get(keyvalet_lifecycle_t *state) {
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!state||!s_lock)return false;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    bool ok=s_ready&&s_lifecycle_loaded; if(ok)*state=s_lifecycle;
    xSemaphoreGive(s_lock); return ok;
#else
    (void)state; return false;
#endif
}
esp_err_t keyvalet_security_deauthorization_read(keyvalet_lifecycle_t *state,uint8_t digest[32]){
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!state||!digest||!s_lock)return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;
    uint8_t raw[512],cached[512];size_t n=sizeof(raw);keyvalet_lifecycle_t durable;
    if(!s_ready||!s_lifecycle_loaded||s_enrolled||s_lifecycle.state!=KEYVALET_LC_DEAUTHORIZED)goto observed;
    if(nvs_get_blob(s_nvs,TRUST_KEY,raw,&n)!=ESP_OK||n!=sizeof(raw)||!keyvalet_lifecycle_decode(raw,n,&durable)||
       strcmp(durable.uid,s_lifecycle.uid)||durable.state!=KEYVALET_LC_DEAUTHORIZED||
       !keyvalet_lifecycle_encode(&s_lifecycle,cached)||memcmp(cached,raw,sizeof(raw)))goto observed;
    if(!mbedtls_sha256(raw,sizeof(raw),digest,0)){*state=durable;e=ESP_OK;}
observed:xSemaphoreGive(s_lock);return e;
#else
    (void)state;(void)digest;return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_security_admin_consume(const keyvalet_lifecycle_t *expected,const char *operation,
    const char *challenge,const char *canonical,const char *signature,int64_t issued,int64_t expires){
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    uint8_t nonce[32],operation_hash[32],nonce_hash[32],before[512],current[512];int64_t now;
    if(!s_lock||!expected||!operation||strlen(operation)!=32||!canonical||strncmp(canonical,"KEYVALET-ADMIN-V1\n",18)||
       !decode_hex_exact(challenge,nonce,32)||!keyvalet_time_get_utc(&now)||issued<=0||issued>now+15||expires<=now||expires<=issued||expires-issued>60||
       !keyvalet_lifecycle_encode(expected,before))return ESP_ERR_NOT_ALLOWED;
    for(unsigned i=0;i<32;i++)if(hex_nibble(operation[i])<0)return ESP_ERR_INVALID_ARG;
    mbedtls_sha256((const uint8_t*)operation,32,operation_hash,0);mbedtls_sha256(nonce,32,nonce_hash,0);
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t result=ESP_ERR_NOT_ALLOWED;s_admin_consumed=false;
    if(!s_ready||!s_lifecycle_loaded||!s_enrolled||!keyvalet_lifecycle_encode(&s_lifecycle,current)||memcmp(before,current,512)||
       keyvalet_replay_window_contains(&s_replay,operation_hash,nonce_hash)||verify_signature(s_lifecycle.active_key,canonical,signature)!=ESP_OK)goto consumed;
    keyvalet_replay_window_t *next=malloc(sizeof(*next));if(!next){result=ESP_ERR_NO_MEM;goto consumed;}*next=s_replay;
    if(!keyvalet_replay_window_add(next,operation_hash,nonce_hash,now)){free(next);result=ESP_ERR_TIMEOUT;goto consumed;}
    result=keyvalet_lock_flash_begin();
    if(result==ESP_OK){result=keyvalet_replay_store_append(operation_hash,nonce_hash,now);keyvalet_lock_flash_end();}
    if(result==ESP_OK){s_replay=*next;strcpy(s_admin_operation,operation);mbedtls_sha256(before,512,s_admin_before,0);s_admin_consumed=true;}
    else s_ready=false;
    free(next);
consumed:xSemaphoreGive(s_lock);return result;
#else
    (void)expected;(void)operation;(void)challenge;(void)canonical;(void)signature;(void)issued;(void)expires;return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_security_admin_cas(const keyvalet_lifecycle_t *expected,const keyvalet_lifecycle_t *proposed,const char *operation){
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    uint8_t before[512],next[512],current[512],hash[32];
    if(!s_lock||!expected||!proposed||!operation||expected->policy_revision==UINT64_MAX||proposed->policy_revision!=expected->policy_revision+1||
       strcmp(expected->uid,proposed->uid)||memcmp(expected->installation,proposed->installation,32)||memcmp(expected->lifecycle_epoch,proposed->lifecycle_epoch,16)||
       !keyvalet_lifecycle_encode(expected,before)||!keyvalet_lifecycle_encode(proposed,next))return ESP_ERR_INVALID_ARG;
    mbedtls_sha256(before,512,hash,0);xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t result=ESP_ERR_NOT_ALLOWED;
    if(!s_ready||!s_lifecycle_loaded||!s_admin_consumed||strcmp(operation,s_admin_operation)||memcmp(hash,s_admin_before,32)||!keyvalet_lifecycle_encode(&s_lifecycle,current)||memcmp(current,before,512))goto cas_done;
    s_admin_consumed=false;result=keyvalet_lock_flash_begin();
    if(result==ESP_OK){result=nvs_set_blob(s_nvs,TRUST_KEY,next,512);if(result==ESP_OK)result=nvs_commit(s_nvs);
        size_t n=512;if(result==ESP_OK)result=nvs_get_blob(s_nvs,TRUST_KEY,current,&n);if(result==ESP_OK&&(n!=512||memcmp(next,current,512)))result=ESP_FAIL;keyvalet_lock_flash_end();}
    if(result==ESP_OK){s_lifecycle=*proposed;s_enrolled=proposed->state!=KEYVALET_LC_DEAUTHORIZED;}else s_ready=false;
cas_done:xSemaphoreGive(s_lock);return result;
#else
    (void)expected;(void)proposed;(void)operation;return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_security_migrate_lifecycle(const keyvalet_lifecycle_t *state,
    keyvalet_migration_authorizer_t authorize,void *context) {
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!s_lock||!state||!authorize||!keyvalet_settings_healthy()||!keyvalet_bootstrap_pair_validated())return ESP_ERR_INVALID_STATE;
    char uid[22];
    if(hardware_uid(uid)!=ESP_OK)return ESP_FAIL;
    if(strcmp(uid,state->uid)||keyvalet_lock_maintenance_begin()!=ESP_OK)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    if(!s_ready||s_trust_storage!=KEYVALET_TRUST_M5_IMPORT_REQUIRED){xSemaphoreGive(s_lock);keyvalet_lock_maintenance_end();return ESP_ERR_INVALID_STATE;}
    /* Any attempted persistence failure latches security off until reboot. */
    esp_err_t e=keyvalet_lifecycle_migrate(s_nvs,state,authorize,context);
    s_ready=false;
    xSemaphoreGive(s_lock); keyvalet_lock_maintenance_end(); return e;
#else
    (void)state;(void)authorize;(void)context;return ESP_ERR_NOT_ALLOWED;
#endif
}

esp_err_t keyvalet_security_bootstrap_legacy(uint8_t public_key[65],
    uint8_t fingerprint[32], uint8_t record_sha256[32]) {
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (!s_lock || !public_key || !fingerprint || !record_sha256)
        return ESP_ERR_INVALID_ARG;
    uint8_t raw[104]; size_t size=sizeof(raw); char uid[22];
    if (hardware_uid(uid)!=ESP_OK) return ESP_FAIL;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    esp_err_t e=ESP_ERR_NOT_ALLOWED;
    if (s_ready && s_trust_storage==KEYVALET_TRUST_M5_IMPORT_REQUIRED &&
        nvs_get_blob(s_nvs,TRUST_KEY,raw,&size)==ESP_OK && size==sizeof(raw) &&
        keyvalet_lifecycle_legacy(raw,size,uid,public_key) &&
        !mbedtls_sha256(public_key,65,fingerprint,0) &&
        !mbedtls_sha256(raw,size,record_sha256,0)) e=ESP_OK;
    xSemaphoreGive(s_lock);
    return e;
#else
    (void)public_key;(void)fingerprint;(void)record_sha256;
    return ESP_ERR_NOT_ALLOWED;
#endif
}

esp_err_t keyvalet_security_bootstrap_verify(const uint8_t fingerprint[32],
    const uint8_t record_sha256[32], const char *canonical,
    const char *signature_hex) {
#ifdef CONFIG_KEYVALET_FOUNDATION
    uint8_t key[65],actual_fp[32],actual_record[32];
    if (!fingerprint || !record_sha256 || !canonical || !signature_hex ||
        strncmp(canonical,"KEYVALET-BOOTSTRAP-V1\n",
                sizeof("KEYVALET-BOOTSTRAP-V1\n")-1) ||
        keyvalet_security_bootstrap_legacy(key,actual_fp,actual_record)!=ESP_OK ||
        memcmp(fingerprint,actual_fp,32) || memcmp(record_sha256,actual_record,32))
        return ESP_ERR_NOT_ALLOWED;
    return verify_signature(key,canonical,signature_hex);
#else
    (void)fingerprint;(void)record_sha256;(void)canonical;(void)signature_hex;
    return ESP_ERR_NOT_ALLOWED;
#endif
}

esp_err_t keyvalet_security_bootstrap_adopted(keyvalet_lifecycle_t *state) {
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (!state || !s_lock) return ESP_ERR_INVALID_ARG;
    uint8_t raw[512],cached[512]; size_t size=sizeof(raw);
    xSemaphoreTake(s_lock,portMAX_DELAY);
    esp_err_t e=ESP_ERR_NOT_ALLOWED;
    if (s_ready && s_lifecycle_loaded && s_lifecycle.state==KEYVALET_LC_ENROLLED &&
        s_lifecycle.authority_epoch==1 && s_lifecycle.policy_revision==1 &&
        !s_lifecycle.enabled && keyvalet_lifecycle_encode(&s_lifecycle,cached) &&
        nvs_get_blob(s_nvs,TRUST_KEY,raw,&size)==ESP_OK && size==sizeof(raw) &&
        !memcmp(raw,cached,sizeof(raw))) {*state=s_lifecycle;e=ESP_OK;}
    xSemaphoreGive(s_lock);
    return e;
#else
    (void)state; return ESP_ERR_NOT_ALLOWED;
#endif
}

keyvalet_trust_storage_t keyvalet_security_trust_storage(void) {
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!s_lock)return KEYVALET_TRUST_INVALID;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_trust_storage_t kind=s_ready?s_trust_storage:KEYVALET_TRUST_INVALID;
    xSemaphoreGive(s_lock);return kind;
#else
    return KEYVALET_TRUST_INVALID;
#endif
}

esp_err_t keyvalet_security_create_lifecycle(const keyvalet_lifecycle_t *state,
    keyvalet_fresh_authorizer_t authorize,void *context) {
    if(!keyvalet_release_target(state)||(keyvalet_release_adopting()&&!keyvalet_release_fresh_bound()))return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    char uid[22];
    if(!s_lock||!state||!authorize||!keyvalet_settings_healthy()||hardware_uid(uid)!=ESP_OK
        ||strcmp(uid,state->uid)||keyvalet_lock_maintenance_begin()!=ESP_OK)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    esp_err_t e=ESP_ERR_INVALID_STATE;
    if(s_ready&&s_trust_storage==KEYVALET_TRUST_EMPTY)e=keyvalet_lifecycle_create(s_nvs,state,authorize,context);
    else if(s_ready&&s_trust_storage==KEYVALET_TRUST_LIFECYCLE&&keyvalet_release_fresh_bound()&&s_lifecycle_loaded){
        /* Interrupted release adoption only: no replacement and no trust write.
         * Repeat full new-key/physical FRESH proof to bind a renewed certificate
         * to the already committed exact disabled target. PAIRED never enters. */
        uint8_t expected[512],cached[512],stored[512];size_t n=sizeof(stored);
        if(keyvalet_lifecycle_encode(state,expected)&&keyvalet_lifecycle_encode(&s_lifecycle,cached)&&
           !memcmp(expected,cached,512)&&nvs_get_blob(s_nvs,TRUST_KEY,stored,&n)==ESP_OK&&n==512&&
           !memcmp(expected,stored,512)&&authorize(state,context))e=ESP_OK;
    }
    s_ready=false;
    xSemaphoreGive(s_lock);keyvalet_lock_maintenance_end();return e;
#else
    (void)state;(void)authorize;(void)context;return ESP_ERR_NOT_ALLOWED;
#endif
}

bool keyvalet_security_is_available(void)
{
    if (!s_lock) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool ready = s_ready;
    xSemaphoreGive(s_lock);
    return ready;
}

bool keyvalet_security_is_enrolled(void)
{
    if(keyvalet_release_blocked())return false;
    if (s_lock == NULL || !s_ready) {
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool enrolled = s_enrolled;
    xSemaphoreGive(s_lock);
    return enrolled;
}

esp_err_t keyvalet_security_stage_enrollment_key(const char *public_key_hex,
    char fingerprint_hex[65], uint32_t *seconds_remaining)
{
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    return ESP_ERR_NOT_ALLOWED;
#endif
    uint8_t key[65], fingerprint[32];
    if (!s_lock || !s_ready) return ESP_ERR_INVALID_STATE;
    if (!fingerprint_hex || !seconds_remaining ||
        !decode_hex_exact(public_key_hex, key, sizeof(key)) || !valid_public_key(key) ||
        mbedtls_sha256(key, sizeof(key), fingerprint, 0) != 0) return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t result = ESP_OK;
    if (!s_ready || s_enrolled) result = ESP_ERR_NOT_ALLOWED;
    else {
        (void)pairing_active_locked(); /* Retire an expired prior button window first. */
        if (enrollment_key_active_locked()) {
            /* Retry a lost USB response without replacing/extending the key.
             * The existing short-button cancellation clears it explicitly. */
            if (memcmp(s_enrollment_key, key, sizeof(key))) result = ESP_ERR_INVALID_STATE;
        } else {
            memcpy(s_enrollment_key, key, sizeof(key));
            s_enrollment_key_deadline_us = esp_timer_get_time() +
                (int64_t)CHALLENGE_LIFETIME_SECONDS * 1000000LL;
        }
    }
    if (result == ESP_OK) {
        encode_hex(fingerprint, sizeof(fingerprint), fingerprint_hex);
        *seconds_remaining = (uint32_t)((s_enrollment_key_deadline_us - esp_timer_get_time() + 999999) / 1000000);
    }
    xSemaphoreGive(s_lock);
    return result;
}

esp_err_t keyvalet_security_open_pairing_window(void)
{
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    return ESP_ERR_NOT_ALLOWED; /* No legacy enrollment ceremony in M6. */
#endif
    if (s_lock == NULL || !s_ready) {
        return ESP_ERR_INVALID_STATE;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_enrolled) {
        xSemaphoreGive(s_lock);
        return ESP_ERR_NOT_ALLOWED;
    }
    (void)pairing_active_locked();
    s_pairing_deadline_us = esp_timer_get_time() +
                            (int64_t)PAIRING_WINDOW_SECONDS * 1000000LL;
    /* Preserve a USB-staged candidate and any live challenge. Another hold
     * cannot extend their deadlines or substitute an enrollment request. */
    xSemaphoreGive(s_lock);
    ESP_LOGW(TAG, "Physical pairing window opened for %u seconds",
             PAIRING_WINDOW_SECONDS);
    return ESP_OK;
}

bool keyvalet_security_pairing_active(void)
{
    if (s_lock == NULL) {
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool active = pairing_active_locked();
    xSemaphoreGive(s_lock);
    return active;
}

uint32_t keyvalet_security_pairing_seconds_remaining(void)
{
    if (s_lock == NULL) {
        return 0;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    uint32_t remaining = 0;
    if (pairing_active_locked()) {
        remaining = (uint32_t)((s_pairing_deadline_us - esp_timer_get_time() + 999999) /
                               1000000);
    }
    xSemaphoreGive(s_lock);
    return remaining;
}

void keyvalet_security_close_pairing_window(void)
{
    if (s_lock == NULL) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_pairing_deadline_us = 0;
    clear_enrollment_locked();
    xSemaphoreGive(s_lock);
}

esp_err_t keyvalet_security_begin_enrollment(char challenge_hex[65], uint32_t *seconds_remaining)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    return ESP_ERR_NOT_ALLOWED;
#endif
    if (challenge_hex == NULL || seconds_remaining == NULL || s_lock == NULL || !s_ready) {
        return ESP_ERR_INVALID_STATE;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (!s_ready || s_enrolled || !pairing_active_locked() || !enrollment_key_active_locked()) {
        xSemaphoreGive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }
    if (s_challenge_active) {
        /* A competing begin must not invalidate the intended client's proof. */
        if (esp_timer_get_time() >= s_challenge_deadline_us) clear_enrollment_locked();
        xSemaphoreGive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }
    esp_fill_random(s_challenge, sizeof(s_challenge));
    s_challenge_deadline_us = esp_timer_get_time() +
                              (int64_t)CHALLENGE_LIFETIME_SECONDS * 1000000LL;
    if (s_challenge_deadline_us > s_pairing_deadline_us) {
        s_challenge_deadline_us = s_pairing_deadline_us;
    }
    if (s_challenge_deadline_us > s_enrollment_key_deadline_us)
        s_challenge_deadline_us = s_enrollment_key_deadline_us;
    s_challenge_active = true;
    encode_hex(s_challenge, sizeof(s_challenge), challenge_hex);
    *seconds_remaining = (uint32_t)((s_challenge_deadline_us - esp_timer_get_time() + 999999) / 1000000);
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t keyvalet_security_complete_enrollment(
    const char *challenge_hex, const char *operational_public_key_hex,
    int64_t expires_at, const char *signature_hex)
{
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    return ESP_ERR_NOT_ALLOWED;
#endif
    uint8_t challenge[32];
    uint8_t public_key[65];
    char device_id[KEYVALET_DEVICE_ID_MAX];
    int64_t now;
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t result = ESP_ERR_INVALID_STATE;
    if (!s_ready || s_enrolled) goto done;
    result = ESP_ERR_INVALID_ARG;
    if (!decode_hex_exact(challenge_hex, challenge, sizeof(challenge)) ||
        !decode_hex_exact(operational_public_key_hex, public_key, sizeof(public_key)) ||
        derive_device_id(device_id) != ESP_OK ||
        !keyvalet_time_get_utc(&now) || expires_at < now ||
        expires_at > now + CHALLENGE_LIFETIME_SECONDS) {
        goto failed;
    }
    result = ESP_ERR_INVALID_STATE;
    if (!pairing_active_locked() || !enrollment_key_active_locked() || !s_challenge_active ||
        esp_timer_get_time() >= s_challenge_deadline_us ||
        memcmp(challenge, s_challenge, sizeof(challenge)) ||
        memcmp(public_key, s_enrollment_key, sizeof(public_key))) goto failed;
    char message[512];
    const int length = snprintf(message, sizeof(message),
        "KEYVALET-ENROLL-V1\n%s\n%s\n%s\nENROLL_FIRST\n%" PRId64 "\n",
        device_id, challenge_hex,
        operational_public_key_hex, expires_at);
    if (length < 0 || (size_t)length >= sizeof(message)) {
        result = ESP_ERR_INVALID_SIZE;
        goto failed;
    }
    /* Existing ENROLL-V1 bytes, now proving possession of the exact USB-pinned
     * candidate rather than authority granted by a compiled master root. */
    result = verify_signature(s_enrollment_key, message, signature_hex);
    if (result != ESP_OK) goto failed;
    if (esp_timer_get_time() >= s_challenge_deadline_us) {
        result = ESP_ERR_TIMEOUT;
        goto failed;
    }
    trust_blob_t pending = {.magic = TRUST_MAGIC, .version = TRUST_FORMAT_VERSION};
    snprintf(pending.device_id, sizeof(pending.device_id), "%s", device_id);
    memcpy(pending.operational_public_key, public_key, sizeof(public_key));
    pending.crc32 = blob_crc(&pending, offsetof(trust_blob_t, crc32));
    result = nvs_set_blob(s_nvs, TRUST_KEY, &pending, sizeof(pending));
    if (result == ESP_OK) {
        result = nvs_commit(s_nvs);
    }
    if (result == ESP_OK) {
        s_trust = pending;
        s_enrolled = true;
        s_pairing_deadline_us = 0;
        clear_enrollment_locked();
        ESP_LOGW(TAG, "First enrollment accepted; pairing window closed");
        goto done;
    }
    s_ready = false;
    ESP_LOGE(TAG, "Enrollment persistence uncertain; reboot required before further authorization");
failed:
    clear_enrollment_locked();
done:
    xSemaphoreGive(s_lock);
    return result;
}

esp_err_t keyvalet_security_authorize_and_consume(
    keyvalet_auth_action_t action, const keyvalet_authorization_t *authorization,
    const keyvalet_config_v3_payload_t *config_payload,
    const keyvalet_unlock_authorization_payload_t *unlock_payload,
    const keyvalet_journal_ack_payload_t *journal_ack_payload)
{
    if(keyvalet_release_blocked())return ESP_ERR_NOT_ALLOWED;
#ifdef CONFIG_KEYVALET_FOUNDATION
    return ESP_ERR_NOT_ALLOWED; /* No operational enablement/commands in M6. */
#endif
    if (!s_ready || authorization == NULL ||
        authorization->nonce_hex == NULL || authorization->signature_hex == NULL ||
        !valid_operation_id(authorization->operation_id)) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t nonce[32];
    int64_t now;
    if (!decode_hex_exact(authorization->nonce_hex, nonce, sizeof(nonce)) ||
        !keyvalet_time_get_utc(&now) ||
        authorization->issued_at > now + AUTH_CLOCK_SKEW_SECONDS ||
        authorization->expires_at < now ||
        authorization->expires_at <= authorization->issued_at ||
        authorization->expires_at - authorization->issued_at > AUTH_MAX_LIFETIME_SECONDS) {
        return ESP_ERR_INVALID_ARG;
    }
    char message[768];
    int length;
    if (action == KEYVALET_AUTH_UPDATE_CONFIG) {
        if (config_payload == NULL) {
            return ESP_ERR_INVALID_ARG;
        }
        if (config_payload->device_id == NULL ||
            strcmp(config_payload->device_id, keyvalet_network_device_id()) != 0 ||
            config_payload->operation_id == NULL ||
            strcmp(config_payload->operation_id, authorization->operation_id) != 0 ||
            config_payload->nonce_hex == NULL ||
            strcmp(config_payload->nonce_hex, authorization->nonce_hex) != 0 ||
            config_payload->issued_at != authorization->issued_at ||
            config_payload->expires_at != authorization->expires_at) {
            return ESP_ERR_INVALID_ARG;
        }
        length = keyvalet_config_v3_canonical(
            message, sizeof(message), config_payload);
    } else if (action == KEYVALET_AUTH_UNLOCK) {
        if (unlock_payload == NULL || unlock_payload->device_id == NULL ||
            strcmp(unlock_payload->device_id, keyvalet_network_device_id()) != 0 ||
            unlock_payload->operation_id == NULL ||
            unlock_payload->nonce_hex == NULL ||
            strcmp(unlock_payload->operation_id, authorization->operation_id) != 0 ||
            strcmp(unlock_payload->nonce_hex, authorization->nonce_hex) != 0 ||
            unlock_payload->issued_at != authorization->issued_at ||
            unlock_payload->expires_at != authorization->expires_at) {
            return ESP_ERR_INVALID_ARG;
        }
        length = keyvalet_unlock_v2_canonical(
            message, sizeof(message), unlock_payload);
    } else if (action == KEYVALET_AUTH_JOURNAL_ACK) {
        if (journal_ack_payload == NULL ||
            journal_ack_payload->device_id == NULL ||
            strcmp(journal_ack_payload->device_id,
                   keyvalet_network_device_id()) != 0 ||
            journal_ack_payload->operation_id == NULL ||
            journal_ack_payload->nonce_hex == NULL ||
            strcmp(journal_ack_payload->operation_id,
                   authorization->operation_id) != 0 ||
            strcmp(journal_ack_payload->nonce_hex,
                   authorization->nonce_hex) != 0 ||
            journal_ack_payload->issued_at != authorization->issued_at ||
            journal_ack_payload->expires_at != authorization->expires_at) {
            return ESP_ERR_INVALID_ARG;
        }
        length = keyvalet_journal_ack_canonical(
            message, sizeof(message), journal_ack_payload);
    } else return ESP_ERR_INVALID_ARG;
    if (length < 0 || (size_t)length >= sizeof(message)) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t operation_digest[32];
    uint8_t nonce_digest[32];
    if (mbedtls_sha256((const unsigned char *)authorization->operation_id,
                       strlen(authorization->operation_id), operation_digest, 0) != 0 ||
        mbedtls_sha256(nonce, sizeof(nonce), nonce_digest, 0) != 0) {
        return ESP_FAIL;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (!s_enrolled) {
        xSemaphoreGive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }
    if (keyvalet_replay_window_contains(&s_replay, operation_digest,
                                        nonce_digest)) {
        xSemaphoreGive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t result = verify_signature(s_trust.operational_public_key, message,
                                        authorization->signature_hex);
    if (result == ESP_OK) {
        keyvalet_replay_window_t *updated = malloc(sizeof(*updated));
        if (updated == NULL) {
            result = ESP_ERR_NO_MEM;
        } else {
            *updated = s_replay;
            if (!keyvalet_replay_window_add(updated, operation_digest,
                                            nonce_digest, now)) {
                result = ESP_ERR_TIMEOUT;
            } else {
                result = keyvalet_replay_store_append(
                    operation_digest, nonce_digest, now);
                if (result == ESP_OK) {
                    s_replay = *updated;
                }
            }
            free(updated);
        }
    }
    xSemaphoreGive(s_lock);
    return result;
}

esp_err_t keyvalet_security_unlock_v4_consume(const keyvalet_authorization_t *a,
    const keyvalet_unlock_authorization_payload_t *p){
#if !defined(CONFIG_KEYVALET_FOUNDATION) || defined(CONFIG_KEYVALET_RECOVERY_ONLY)
    (void)a;(void)p;return ESP_ERR_NOT_ALLOWED;
#else
    if(keyvalet_release_blocked()||!s_lock||!a||!p||!a->operation_id||!a->nonce_hex||
       !p->operation_id||!p->nonce_hex||strcmp(a->operation_id,p->operation_id)||
       strcmp(a->nonce_hex,p->nonce_hex)||a->issued_at!=p->issued_at||a->expires_at!=p->expires_at)
        return ESP_ERR_NOT_ALLOWED;
    char canonical[768];int n=keyvalet_unlock_v4_canonical(canonical,sizeof(canonical),p);
    uint8_t record[512],digest[32],expected[32],nonce[32],op_hash[32],nonce_hash[32];int64_t now;
    if(n<0||(size_t)n>=sizeof(canonical)||!decode_hex_exact(p->lifecycle_sha256,expected,32)||
       !decode_hex_exact(a->nonce_hex,nonce,32)||!keyvalet_time_get_utc(&now)||
       a->issued_at<=0||a->issued_at>now+AUTH_CLOCK_SKEW_SECONDS||a->expires_at<=now||
       a->expires_at<=a->issued_at||a->expires_at-a->issued_at>AUTH_MAX_LIFETIME_SECONDS)
        return ESP_ERR_NOT_ALLOWED;
    if(mbedtls_sha256((const uint8_t*)a->operation_id,32,op_hash,0)||mbedtls_sha256(nonce,32,nonce_hash,0))return ESP_FAIL;
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_NOT_ALLOWED;
    if(!s_ready||!s_lifecycle_loaded||!s_enrolled||s_lifecycle.state!=KEYVALET_LC_ENROLLED||
       !s_lifecycle.enabled||s_lifecycle.successor_present||strcmp(p->device_id,s_lifecycle.uid)||
       !keyvalet_lifecycle_encode(&s_lifecycle,record)||mbedtls_sha256(record,512,digest,0)||
       memcmp(digest,expected,32)||keyvalet_replay_window_contains(&s_replay,op_hash,nonce_hash)||
       verify_signature(s_lifecycle.active_key,canonical,a->signature_hex)!=ESP_OK)goto finished;
    keyvalet_replay_window_t *next=malloc(sizeof(*next));
    if(!next){e=ESP_ERR_NO_MEM;goto finished;}*next=s_replay;
    if(!keyvalet_replay_window_add(next,op_hash,nonce_hash,now))e=ESP_ERR_TIMEOUT;
    else{
        e=keyvalet_lock_flash_begin();
        if(e==ESP_OK){e=keyvalet_replay_store_append(op_hash,nonce_hash,now);keyvalet_lock_flash_end();}
        if(e==ESP_OK)s_replay=*next;else s_ready=false;
    }
    free(next);
finished:xSemaphoreGive(s_lock);return e;
#endif
}

#include "tls_identity.h"

#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "hardware_io.h"
#include "journal.h"
#include "network_manager.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "time_sync.h"
#include "esp_mac.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

static SemaphoreHandle_t s_lock;
static nvs_handle_t s_nvs;
static keyvalet_tls_status_t s_status;
static int s_active = -1, s_candidate = -1;
static uint32_t s_generation;
static void identity_event(unsigned action,esp_err_t result)
{
    if(result==ESP_OK||!s_status.writable)
        keyvalet_journal_post(KEYVALET_EVENT_TLS_IDENTITY,0,action,s_generation,result==ESP_OK?1:2);
}
static char s_device_uid[22];
static const char *const slots[] = {"identity0", "identity1"};
_Static_assert(sizeof(keyvalet_tls_credentials_t) < 8192, "Bounded TLS slot exceeds storage budget");

void keyvalet_tls_credentials_free(keyvalet_tls_credentials_t *credentials)
{
    if (credentials) { mbedtls_platform_zeroize(credentials, sizeof(*credentials)); free(credentials); }
}

static esp_err_t read_slot(int slot, keyvalet_tls_credentials_t *record)
{
    size_t length = sizeof(*record);
    esp_err_t result = nvs_get_blob(s_nvs, slots[slot], record, &length);
    if (result != ESP_OK) return result;
    uint8_t digest[32];
    mbedtls_sha256((const uint8_t *)record, offsetof(keyvalet_tls_credentials_t, digest), digest, 0);
    if (length != sizeof(*record) || record->schema != 1 || !record->generation ||
        memcmp(record->digest, digest, sizeof(digest)) || record->hostname[KEYVALET_TLS_HOST_MAX] ||
        !keyvalet_tls_hostname_valid(record->hostname) || !record->key_length ||
        record->key_length > KEYVALET_TLS_KEY_MAX || record->chain_length > KEYVALET_TLS_CHAIN_MAX ||
        record->chain[record->chain_length]) return ESP_ERR_INVALID_CRC;
    for (unsigned i = 0; i < KEYVALET_TLS_ORIGIN_COUNT; ++i)
        if (record->origins[i][KEYVALET_TLS_ORIGIN_MAX - 1] ||
            (record->origins[i][0] && !keyvalet_tls_origin_valid(record->origins[i]))) return ESP_ERR_INVALID_CRC;
    if (!record->origins[0][0]) return ESP_ERR_INVALID_CRC;
    if (record->chain_length)
        return keyvalet_tls_material_validate(record->key, record->key_length,
            record->chain, record->chain_length, record->hostname, 0, NULL, NULL);
    return keyvalet_tls_public_material(record->key, record->key_length, record->hostname, NULL, 0, NULL);
}

static esp_err_t persist(const char *key, const void *bytes, size_t length)
{
    if (!s_status.writable) return ESP_ERR_INVALID_STATE;
    esp_err_t result = keyvalet_lock_flash_begin();
    if (result == ESP_OK) {
        result = nvs_set_blob(s_nvs, key, bytes, length);
        if (result == ESP_OK) result = nvs_commit(s_nvs);
        if(result==ESP_OK){
            void *check=malloc(length);size_t n=length;
            if(!check)result=ESP_ERR_NO_MEM;
            else{result=nvs_get_blob(s_nvs,key,check,&n);if(result==ESP_OK&&(n!=length||memcmp(check,bytes,length)))result=ESP_FAIL;mbedtls_platform_zeroize(check,length);free(check);}
        }
        keyvalet_lock_flash_end();
        /* Any error may follow a durable write. Do not mutate again this boot
         * or infer which selector/slot won. Existing in-RAM server stays valid. */
        if (result != ESP_OK) s_status.writable = false;
    }
    return result;
}

static esp_err_t write_slot(int slot, keyvalet_tls_credentials_t *record)
{
    mbedtls_sha256((const uint8_t *)record, offsetof(keyvalet_tls_credentials_t, digest), record->digest, 0);
    return persist(slots[slot], record, sizeof(*record));
}

static void adopt_metadata(const keyvalet_tls_credentials_t *record)
{
    s_status.active = true; s_status.generation = record->generation;
    memcpy(s_status.hostname, record->hostname, sizeof(s_status.hostname));
    memcpy(s_status.origins, record->origins, sizeof(s_status.origins));
    (void)keyvalet_tls_material_validate(record->key, record->key_length, record->chain,
        record->chain_length, record->hostname, 0, &s_status.not_before, &s_status.not_after);
}

esp_err_t keyvalet_tls_identity_init(void)
{
    if (s_lock) return ESP_ERR_INVALID_STATE;
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;
    uint8_t mac[6];
    if (esp_read_mac(mac, ESP_MAC_WIFI_STA) != ESP_OK) return ESP_FAIL;
    snprintf(s_device_uid, sizeof(s_device_uid), "keyvalet-%02x%02x%02x%02x%02x%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    esp_err_t result = nvs_flash_init_partition("tls_nvs");
    if (result != ESP_OK) return result; /* Never erase/reformat on error. */
    result = nvs_open_from_partition("tls_nvs", "tls_identity", NVS_READWRITE, &s_nvs);
    if (result != ESP_OK) return result;
    keyvalet_tls_credentials_t *record = calloc(1, sizeof(*record));
    if (!record) return ESP_ERR_NO_MEM;
    uint8_t selected;
    size_t length = sizeof(selected);
    result = nvs_get_blob(s_nvs, "selected", &selected, &length);
    if (result == ESP_OK) {
        if (length != 1 || selected > 1 || read_slot(selected, record) != ESP_OK || !record->chain_length) result = ESP_ERR_INVALID_CRC;
        else { s_active = selected; adopt_metadata(record); s_generation = record->generation; }
    } else if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    if (result == ESP_OK) {
        const int candidate = s_active == 0 ? 1 : 0;
        esp_err_t pending = read_slot(candidate, record);
        if (pending == ESP_OK) { if (record->generation > s_generation) { s_candidate = candidate; s_generation = record->generation; } }
        else if (pending != ESP_ERR_NVS_NOT_FOUND) result = pending;
    }
    keyvalet_tls_credentials_free(record);
    s_status.available = result == ESP_OK;
    s_status.writable = result == ESP_OK;
    return result;
}

const char *keyvalet_tls_device_uid(void) { return s_device_uid; }
static esp_err_t sign_active(const char *nonce, const char *operation, const char *snapshot,
    const uint8_t expected_spki[32], const keyvalet_journal_batch_t *batch, char signature[129])
{
    /* Same RF-entropy prerequisite as existing commissioned TLS generation.
     * No key generation, export, candidate selection or persistent writes. */
    keyvalet_network_status_t network;
    if(!s_lock||keyvalet_network_status_get(&network)!=ESP_OK||!network.connected)return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *record=calloc(1,sizeof(*record));if(!record)return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    esp_err_t e=s_active<0||!s_status.available?ESP_ERR_INVALID_STATE:read_slot(s_active,record);
    if(e==ESP_OK && batch){
        int64_t now;
        if(!s_status.active || record->generation != s_status.generation ||
           !keyvalet_time_get_utc(&now) || now < s_status.not_before || now >= s_status.not_after)
            e=ESP_ERR_INVALID_STATE;
        else e=keyvalet_tls_material_journal_batch(record->key,record->key_length,s_device_uid,batch,signature);
    }else if(e==ESP_OK){
        uint8_t spki[32],leaf[32],chain[32];
        e=keyvalet_tls_fingerprints(record->chain,record->chain_length,spki,leaf,chain);
        if(e==ESP_OK&&memcmp(spki,expected_spki,32))e=ESP_ERR_INVALID_STATE;
        if(e==ESP_OK)e=keyvalet_tls_material_receipt(record->key,record->key_length,s_device_uid,nonce,operation,snapshot,signature);
    }
    xSemaphoreGive(s_lock);keyvalet_tls_credentials_free(record);return e;
}

esp_err_t keyvalet_tls_state_receipt(const char *nonce,const char *operation,const char *snapshot,const uint8_t expected_spki[32],char signature[129]){
    if(!expected_spki)return ESP_ERR_INVALID_STATE;
    return sign_active(nonce,operation,snapshot,expected_spki,NULL,signature);
}

esp_err_t keyvalet_tls_journal_batch(const keyvalet_journal_batch_t *batch, char signature[129])
{
    if(!batch)return ESP_ERR_INVALID_ARG;
    return sign_active(NULL,NULL,NULL,NULL,batch,signature);
}

esp_err_t keyvalet_tls_public_status_get(keyvalet_tls_public_status_t *out)
{
    if(!out)return ESP_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));if(!s_lock)return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *record=calloc(1,sizeof(*record));
    if(!record)return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    out->available=s_status.available;out->active=s_status.active;out->writable=s_status.writable;
    out->generation=s_status.generation;out->not_before=s_status.not_before;out->not_after=s_status.not_after;
    memcpy(out->hostname,s_status.hostname,sizeof(out->hostname));
    int64_t now=0;out->ready=out->active&&keyvalet_time_get_utc(&now)&&now>=out->not_before&&now<out->not_after;
    esp_err_t e=ESP_OK;
    if(s_active>=0){
        e=read_slot(s_active,record);
        if(e==ESP_OK)e=keyvalet_tls_fingerprints(record->chain,record->chain_length,out->spki_sha256,out->leaf_sha256,out->chain_sha256);
        if(e==ESP_OK)e=mbedtls_sha256((const uint8_t*)record->chain,record->chain_length,out->active_pem_sha256,0)?ESP_FAIL:ESP_OK;
        out->fingerprints_valid=e==ESP_OK;
    }
    out->candidate=s_candidate>=0;
    if(s_candidate>=0){
        esp_err_t candidate=read_slot(s_candidate,record);
        if(candidate==ESP_OK){
            out->candidate_generation=record->generation;out->candidate_has_chain=record->chain_length>0;
            keyvalet_tls_credentials_t *active=calloc(1,sizeof(*active));
            if(active){if(s_active>=0&&read_slot(s_active,active)==ESP_OK)out->candidate_same_key=record->key_length==active->key_length&&!memcmp(record->key,active->key,record->key_length)&&!strcmp(record->hostname,active->hostname)&&!memcmp(record->origins,active->origins,sizeof(record->origins));keyvalet_tls_credentials_free(active);}
            if(record->chain_length){uint8_t spki[32];candidate=keyvalet_tls_fingerprints(record->chain,record->chain_length,spki,out->candidate_leaf_sha256,out->candidate_chain_sha256);if(candidate==ESP_OK&&mbedtls_sha256((const uint8_t*)record->chain,record->chain_length,out->candidate_pem_sha256,0))candidate=ESP_FAIL;}
            if(candidate!=ESP_OK)e=candidate;
        }
        else e=candidate;
    }
    xSemaphoreGive(s_lock);keyvalet_tls_credentials_free(record);return e;
}

void keyvalet_tls_status_get(keyvalet_tls_status_t *status)
{
    if (!s_lock) { memset(status, 0, sizeof(*status)); status->state = "UNAVAILABLE"; return; }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *status = s_status; status->candidate = s_candidate >= 0;
    int64_t now = 0;
    const bool clock_valid = keyvalet_time_get_utc(&now);
    status->ready = status->active && clock_valid &&
        now >= status->not_before && now < status->not_after;
    status->state = !status->available ? "UNAVAILABLE" : !status->writable ? "STORAGE_UNCERTAIN" :
        !status->active ? "UNCOMMISSIONED" : !clock_valid ? "CLOCK_REQUIRED" :
        now < status->not_before ? "NOT_YET_VALID" : now >= status->not_after ? "EXPIRED" : "READY";
    xSemaphoreGive(s_lock);
}

esp_err_t keyvalet_tls_prepare(const char *hostname,
    const char origins[KEYVALET_TLS_ORIGIN_COUNT][KEYVALET_TLS_ORIGIN_MAX], bool rotate_key)
{
    if (!s_lock || !keyvalet_tls_hostname_valid(hostname) || !origins || !origins[0][0]) return ESP_ERR_INVALID_ARG;
    for (unsigned i = 0; i < KEYVALET_TLS_ORIGIN_COUNT; ++i)
        if (strnlen(origins[i], KEYVALET_TLS_ORIGIN_MAX) == KEYVALET_TLS_ORIGIN_MAX ||
            (origins[i][0] && !keyvalet_tls_origin_valid(origins[i]))) return ESP_ERR_INVALID_ARG;
    /* RF must be active for the ESP32-C6's guaranteed entropy source. */
    keyvalet_network_status_t network;
    if (keyvalet_network_status_get(&network) != ESP_OK || !network.connected) return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *record = calloc(1, sizeof(*record));
    if (!record) return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t result = !s_status.writable || s_generation == UINT32_MAX ? ESP_ERR_INVALID_STATE : ESP_OK;
    if (result == ESP_OK && !rotate_key) {
        if (s_candidate >= 0) result = read_slot(s_candidate, record);
        else if (s_active >= 0) result = read_slot(s_active, record);
    }
    if (result == ESP_OK && (rotate_key || !record->key_length)) {
        size_t length = 0;
        result = keyvalet_tls_key_generate(record->key, &length);
        record->key_length = (uint32_t)length;
    }
    if (result == ESP_OK) {
        record->schema = 1; record->generation = s_generation + 1;
        record->chain_length = 0; memset(record->chain, 0, sizeof(record->chain));
        memset(record->hostname, 0, sizeof(record->hostname)); strcpy(record->hostname, hostname);
        memcpy(record->origins, origins, sizeof(record->origins));
        const int slot = s_active == 0 ? 1 : 0;
        result = write_slot(slot, record);
        if (result == ESP_OK) { s_candidate = slot; s_generation = record->generation; }
    }
    identity_event(1,result);
    xSemaphoreGive(s_lock); keyvalet_tls_credentials_free(record); return result;
}

esp_err_t keyvalet_tls_install(const char *chain, size_t length)
{
    if (!s_lock || !chain || !length || length > KEYVALET_TLS_CHAIN_MAX || memchr(chain, 0, length)) return ESP_ERR_INVALID_ARG;
    int64_t now;
    if (!keyvalet_time_get_utc(&now)) return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *record = calloc(1, sizeof(*record));
    if (!record) return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t result = s_candidate < 0 ? ESP_ERR_INVALID_STATE : read_slot(s_candidate, record);
    if (result == ESP_OK) {
        memset(record->chain, 0, sizeof(record->chain)); memcpy(record->chain, chain, length);
        record->chain_length = (uint32_t)length;
        result = keyvalet_tls_material_validate(record->key, record->key_length, record->chain,
            length, record->hostname, now, NULL, NULL);
        if (result == ESP_OK) result = write_slot(s_candidate, record);
    }
    identity_event(2,result);
    xSemaphoreGive(s_lock); keyvalet_tls_credentials_free(record); return result;
}

esp_err_t keyvalet_tls_activate(void)
{
    /* Caller is the web worker with lock actuation inhibited and old server
     * stopped. Selector commit is the only activation point. */
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *record = calloc(1, sizeof(*record));
    if (!record) return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int64_t now;
    esp_err_t result = s_candidate < 0 || !keyvalet_time_get_utc(&now) ? ESP_ERR_INVALID_STATE : read_slot(s_candidate, record);
    if (result == ESP_OK) result = keyvalet_tls_material_validate(record->key, record->key_length,
        record->chain, record->chain_length, record->hostname, now, NULL, NULL);
    if (result == ESP_OK) {
        uint8_t selected = (uint8_t)s_candidate;
        result = persist("selected", &selected, sizeof(selected));
        if (result == ESP_OK) { s_active = selected; s_candidate = -1; adopt_metadata(record); }
    }
    identity_event(3,result);
    xSemaphoreGive(s_lock); keyvalet_tls_credentials_free(record); return result;
}

esp_err_t keyvalet_tls_discard_candidate(void)
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t result = !s_status.writable ? ESP_ERR_INVALID_STATE : ESP_OK;
    if (result == ESP_OK && s_candidate >= 0) {
        result = keyvalet_lock_flash_begin();
        if (result == ESP_OK) {
            result = nvs_erase_key(s_nvs, slots[s_candidate]);
            if (result == ESP_OK) result = nvs_commit(s_nvs);
            keyvalet_lock_flash_end();
            if (result == ESP_OK) { s_candidate = -1;identity_event(4,result); }
            else s_status.writable = false;
        }
    }
    xSemaphoreGive(s_lock); return result;
}

esp_err_t keyvalet_tls_export(bool candidate, char *csr, size_t capacity, char public_key_hex[131])
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *record = calloc(1, sizeof(*record));
    if (!record) return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const int slot = candidate ? s_candidate : s_active;
    esp_err_t result = slot < 0 ? ESP_ERR_INVALID_STATE : read_slot(slot, record);
    if (result == ESP_OK) result = keyvalet_tls_public_material(record->key, record->key_length, record->hostname, csr, capacity, public_key_hex);
    xSemaphoreGive(s_lock); keyvalet_tls_credentials_free(record); return result;
}

static bool same_identity(const keyvalet_tls_credentials_t *a,const keyvalet_tls_credentials_t *b){
    return a->key_length==b->key_length&&!memcmp(a->key,b->key,a->key_length)&&!strcmp(a->hostname,b->hostname)&&!memcmp(a->origins,b->origins,sizeof(a->origins));
}
esp_err_t keyvalet_tls_renew_prepare(uint32_t generation,const uint8_t hostname[32],const uint8_t expected_spki[32]){
    if(!s_lock||!hostname||!expected_spki||generation==UINT32_MAX)return ESP_ERR_INVALID_ARG;
    keyvalet_tls_credentials_t *active=calloc(1,sizeof(*active)),*candidate=calloc(1,sizeof(*candidate));
    if(!active||!candidate){keyvalet_tls_credentials_free(active);keyvalet_tls_credentials_free(candidate);return ESP_ERR_NO_MEM;}
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;uint8_t hash[32],spki[32],leaf[32],chain[32];
    if(!s_status.available||!s_status.writable||s_active<0||s_status.generation!=generation||read_slot(s_active,active)!=ESP_OK)goto prepared;
    if(mbedtls_sha256((const uint8_t*)active->hostname,strlen(active->hostname),hash,0)||memcmp(hash,hostname,32)||keyvalet_tls_fingerprints(active->chain,active->chain_length,spki,leaf,chain)!=ESP_OK||memcmp(spki,expected_spki,32))goto prepared;
    if(s_candidate>=0){
        if(read_slot(s_candidate,candidate)==ESP_OK&&!candidate->chain_length&&candidate->generation==generation+1&&same_identity(active,candidate))e=ESP_OK;
        goto prepared; /* Never replace another candidate or discard an installed chain. */
    }
    if(s_generation!=generation)goto prepared;
    *candidate=*active;candidate->generation=generation+1;candidate->chain_length=0;memset(candidate->chain,0,sizeof(candidate->chain));
    int slot=s_active==0?1:0;e=write_slot(slot,candidate);
    if(e==ESP_OK){s_candidate=slot;s_generation=candidate->generation;}
prepared:xSemaphoreGive(s_lock);keyvalet_tls_credentials_free(active);keyvalet_tls_credentials_free(candidate);return e;
}
esp_err_t keyvalet_tls_renew_install(uint32_t generation,uint32_t pending,const uint8_t expected[32],const char *chain,size_t length){
    if(!s_lock||!expected||!chain||!length||length>KEYVALET_TLS_CHAIN_MAX||memchr(chain,0,length))return ESP_ERR_INVALID_ARG;
    uint8_t hash[32];if(mbedtls_sha256((const uint8_t*)chain,length,hash,0)||memcmp(hash,expected,32))return ESP_ERR_INVALID_CRC;
    keyvalet_tls_credentials_t *a=calloc(1,sizeof(*a)),*c=calloc(1,sizeof(*c));if(!a||!c){keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(c);return ESP_ERR_NO_MEM;}
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;int64_t now;
    if(!s_status.writable||s_active<0||s_candidate<0||!keyvalet_time_get_utc(&now)||read_slot(s_active,a)!=ESP_OK||read_slot(s_candidate,c)!=ESP_OK||a->generation!=generation||c->generation!=pending||pending!=generation+1||!same_identity(a,c))goto installed;
    memset(c->chain,0,sizeof(c->chain));memcpy(c->chain,chain,length);c->chain_length=length;
    e=keyvalet_tls_material_validate(c->key,c->key_length,c->chain,length,c->hostname,now,NULL,NULL);
    if(e==ESP_OK)e=write_slot(s_candidate,c);
installed:xSemaphoreGive(s_lock);keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(c);return e;
}
esp_err_t keyvalet_tls_renew_activate(uint32_t generation,uint32_t pending,const uint8_t leaf[32],const uint8_t chain[32]){
    if(!s_lock||!leaf||!chain)return ESP_ERR_INVALID_ARG;
    keyvalet_tls_credentials_t *a=calloc(1,sizeof(*a)),*c=calloc(1,sizeof(*c));if(!a||!c){keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(c);return ESP_ERR_NO_MEM;}
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;int64_t now;uint8_t spki[32],actual_leaf[32],actual_chain[32];
    if(!s_status.writable||s_active<0||s_candidate<0||!keyvalet_time_get_utc(&now)||read_slot(s_active,a)!=ESP_OK||read_slot(s_candidate,c)!=ESP_OK||a->generation!=generation||c->generation!=pending||pending!=generation+1||!same_identity(a,c))goto activated;
    if(keyvalet_tls_fingerprints(c->chain,c->chain_length,spki,actual_leaf,actual_chain)!=ESP_OK||memcmp(actual_leaf,leaf,32)||memcmp(actual_chain,chain,32)||keyvalet_tls_material_validate(c->key,c->key_length,c->chain,c->chain_length,c->hostname,now,NULL,NULL)!=ESP_OK)goto activated;
    uint8_t selected=s_candidate;e=persist("selected",&selected,1);
    if(e==ESP_OK){s_active=selected;s_candidate=-1;adopt_metadata(c);}
activated:xSemaphoreGive(s_lock);keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(c);return e;
}
esp_err_t keyvalet_tls_renew_restore(uint32_t failed,uint32_t prior){
    if(!s_lock)return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *a=calloc(1,sizeof(*a)),*old=calloc(1,sizeof(*old));if(!a||!old){keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(old);return ESP_ERR_NO_MEM;}
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;int64_t now;
    if(!s_status.writable||s_active<0||!keyvalet_time_get_utc(&now)||read_slot(s_active,a)!=ESP_OK||a->generation!=failed||failed!=prior+1)goto restored;
    int previous=s_active==0?1:0;
    if(read_slot(previous,old)!=ESP_OK||old->generation!=prior||!same_identity(a,old)||keyvalet_tls_material_validate(old->key,old->key_length,old->chain,old->chain_length,old->hostname,now,NULL,NULL)!=ESP_OK)goto restored;
    uint8_t selected=previous;e=persist("selected",&selected,1);
    if(e==ESP_OK){s_candidate=s_active;s_active=selected;adopt_metadata(old);}
restored:xSemaphoreGive(s_lock);keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(old);return e;
}

esp_err_t keyvalet_tls_renew_export(uint32_t generation,char *csr,size_t capacity){
    if(!s_lock||!csr)return ESP_ERR_INVALID_ARG;
    keyvalet_tls_credentials_t *a=calloc(1,sizeof(*a)),*c=calloc(1,sizeof(*c));if(!a||!c){keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(c);return ESP_ERR_NO_MEM;}
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;
    if(s_status.available&&s_active>=0&&s_candidate>=0&&read_slot(s_active,a)==ESP_OK&&read_slot(s_candidate,c)==ESP_OK&&c->generation==generation&&same_identity(a,c))e=keyvalet_tls_public_material(c->key,c->key_length,c->hostname,csr,capacity,NULL);
    xSemaphoreGive(s_lock);keyvalet_tls_credentials_free(a);keyvalet_tls_credentials_free(c);return e;
}

esp_err_t keyvalet_tls_credentials_load(keyvalet_tls_credentials_t **credentials)
{
    *credentials = NULL;
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    keyvalet_tls_credentials_t *record = calloc(1, sizeof(*record));
    if (!record) return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t result = s_active < 0 ? ESP_ERR_INVALID_STATE : read_slot(s_active, record);
    xSemaphoreGive(s_lock);
    if (result != ESP_OK) keyvalet_tls_credentials_free(record);
    else *credentials = record;
    return result;
}

const char *keyvalet_tls_allowed_origin(const char *origin)
{
    if (!s_lock || !origin || !strcmp(origin, "null")) return NULL;
    const char *allowed = NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (unsigned i = 0; s_status.active && i < KEYVALET_TLS_ORIGIN_COUNT; ++i)
        if (s_status.origins[i][0] && !strcmp(origin, s_status.origins[i])) allowed = s_status.origins[i];
    xSemaphoreGive(s_lock); return allowed;
}

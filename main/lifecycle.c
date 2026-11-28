#include "lifecycle.h"
#include <stdio.h>
#include <string.h>
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "replay_record.h"

static bool nonzero(const uint8_t *p, size_t n) { while (n--) if (*p++) return true; return false; }
static uint64_t get(const uint8_t *p, size_t n) { uint64_t v = 0; for (size_t i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8*i); return v; }
static void put(uint8_t *p, uint64_t v, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(v >> (8*i)); }
static bool uid_valid(const char *uid) {
    if (strnlen(uid,22) != 21 || memcmp(uid,"keyvalet-",9)) return false;
    for (size_t i=9;i<21;i++) if (!((uid[i]>='0'&&uid[i]<='9')||(uid[i]>='a'&&uid[i]<='f'))) return false;
    return true;
}
static bool key_valid(const uint8_t key[65], const uint8_t fingerprint[32]) {
    uint8_t hash[32]; mbedtls_ecp_group g; mbedtls_ecp_point p;
    mbedtls_ecp_group_init(&g); mbedtls_ecp_point_init(&p);
    bool ok = key[0] == 4 && !mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256R1)
        && !mbedtls_ecp_point_read_binary(&g,&p,key,65) && !mbedtls_ecp_check_pubkey(&g,&p)
        && !mbedtls_sha256(key,65,hash,0) && !memcmp(hash,fingerprint,32);
    mbedtls_ecp_point_free(&p); mbedtls_ecp_group_free(&g); return ok;
}
static bool valid(const keyvalet_lifecycle_t *s) {
    if(s->state==KEYVALET_LC_STAGED&&s->enabled)return false;
    if (!uid_valid(s->uid) || !nonzero(s->installation,32) || !nonzero(s->lifecycle_epoch,16)
        || !s->authority_epoch || !s->policy_revision || !nonzero(s->transition,16)) return false;
    if (s->state == KEYVALET_LC_DEAUTHORIZED) {
        if (s->enabled||nonzero(s->active_key,65)||nonzero(s->active_fingerprint,32)||s->successor_present) return false;
    } else if ((s->state != KEYVALET_LC_ENROLLED && s->state != KEYVALET_LC_STAGED)
        || !key_valid(s->active_key,s->active_fingerprint)) return false;
    if (s->successor_present) return s->state == KEYVALET_LC_STAGED && s->authority_epoch != UINT64_MAX
        && s->successor_epoch == s->authority_epoch+1 && key_valid(s->successor_key,s->successor_fingerprint)
        && memcmp(s->active_fingerprint,s->successor_fingerprint,32);
    return s->state != KEYVALET_LC_STAGED && !s->successor_epoch && !nonzero(s->successor_key,65) && !nonzero(s->successor_fingerprint,32);
}
bool keyvalet_lifecycle_encode(const keyvalet_lifecycle_t *s, uint8_t raw[512]) {
    if (!s || !raw || !valid(s)) return false;
    memset(raw,0,512); memcpy(raw,"KVLC",4); put(raw+4,2,2); put(raw+6,512,2);
    memcpy(raw+8,s->uid,22); memcpy(raw+30,s->installation,32); memcpy(raw+62,s->lifecycle_epoch,16);
    put(raw+78,s->authority_epoch,8); memcpy(raw+86,s->active_key,65); memcpy(raw+151,s->active_fingerprint,32);
    raw[183]=(uint8_t)s->state; raw[184]=s->enabled; put(raw+185,s->policy_revision,8); raw[193]=s->successor_present;
    memcpy(raw+194,s->successor_key,65); memcpy(raw+259,s->successor_fingerprint,32); put(raw+291,s->successor_epoch,8);
    memcpy(raw+299,s->transition,16); put(raw+315,6,4);
    put(raw+508,keyvalet_replay_crc32(raw,508),4); return true;
}
bool keyvalet_lifecycle_decode(const uint8_t *r, size_t n, keyvalet_lifecycle_t *s) {
    if (!r||!s||n!=512||memcmp(r,"KVLC",4)||get(r+4,2)!=2||get(r+6,2)!=512||get(r+315,4)!=6
        ||r[184]>1||r[193]>1||nonzero(r+319,189)||get(r+508,4)!=keyvalet_replay_crc32(r,508)) return false;
    keyvalet_lifecycle_t v={0}; memcpy(v.uid,r+8,22); memcpy(v.installation,r+30,32); memcpy(v.lifecycle_epoch,r+62,16);
    v.authority_epoch=get(r+78,8); memcpy(v.active_key,r+86,65); memcpy(v.active_fingerprint,r+151,32);
    v.state=(keyvalet_lifecycle_state_t)r[183]; v.enabled=r[184]; v.policy_revision=get(r+185,8); v.successor_present=r[193];
    memcpy(v.successor_key,r+194,65); memcpy(v.successor_fingerprint,r+259,32); v.successor_epoch=get(r+291,8); memcpy(v.transition,r+299,16);
    if (!valid(&v)) return false;
    *s=v; return true;
}
bool keyvalet_lifecycle_legacy(const uint8_t *r, size_t n, const char *uid, uint8_t key[65]) {
    if (!r||!uid||!key||!uid_valid(uid)||n!=104||get(r,4)!=0x4b565452||get(r+4,4)!=1
        ||get(r+100,4)!=keyvalet_replay_crc32(r,100)||nonzero(r+97,3)) return false;
    char short_id[24]={0}; snprintf(short_id,sizeof(short_id),"keyvalet-%s",uid+15);
    uint8_t hash[32]; if (memcmp(short_id,r+8,24)||mbedtls_sha256(r+32,65,hash,0)||!key_valid(r+32,hash)) return false;
    memcpy(key,r+32,65); return true;
}
esp_err_t keyvalet_lifecycle_read(nvs_handle_t h, const char *uid,
    keyvalet_trust_storage_t *kind, keyvalet_lifecycle_t *state) {
    if (!kind || !state || !uid || !uid_valid(uid)) return ESP_ERR_INVALID_ARG;
    *kind = KEYVALET_TRUST_INVALID;
    memset(state, 0, sizeof(*state));
    uint8_t raw[KEYVALET_LIFECYCLE_BYTES], key[65];
    size_t size = sizeof(raw);
    esp_err_t e = nvs_get_blob(h, "trust_v1", raw, &size);
    if (e == ESP_ERR_NVS_NOT_FOUND) {
        *kind = KEYVALET_TRUST_EMPTY;
        return ESP_OK;
    }
    if (e != ESP_OK) return e;
    if (size == 104 && keyvalet_lifecycle_legacy(raw, size, uid, key)) {
        *kind = KEYVALET_TRUST_M5_IMPORT_REQUIRED;
        return ESP_OK; /* Do not expose an M5 operational authority. */
    }
    keyvalet_lifecycle_t decoded;
    if (!keyvalet_lifecycle_decode(raw, size, &decoded) || strcmp(decoded.uid, uid))
        return ESP_ERR_INVALID_CRC;
    *state = decoded;
    *kind = KEYVALET_TRUST_LIFECYCLE;
    return ESP_OK;
}
static bool initial_disabled(const keyvalet_lifecycle_t *s) {
    return s && !s->enabled && s->state == KEYVALET_LC_ENROLLED && !s->successor_present
        && s->authority_epoch == 1 && s->policy_revision == 1;
}
static esp_err_t commit_verified(nvs_handle_t h, const uint8_t raw[512]) {
    uint8_t readback[512];
    esp_err_t e=nvs_set_blob(h,"trust_v1",raw,512);
    if(e==ESP_OK)e=nvs_commit(h);
    if(e!=ESP_OK)return e; /* Caller latches uncertainty even if commit was durable. */
    size_t size=sizeof(readback); e=nvs_get_blob(h,"trust_v1",readback,&size);
    return e==ESP_OK&&size==512&&!memcmp(raw,readback,size)?ESP_OK:ESP_FAIL;
}
esp_err_t keyvalet_lifecycle_create(nvs_handle_t h, const keyvalet_lifecycle_t *s,
    keyvalet_fresh_authorizer_t authorize, void *context) {
    uint8_t raw[512];
    if (!authorize || !initial_disabled(s) || !keyvalet_lifecycle_encode(s, raw))
        return ESP_ERR_INVALID_ARG;
    size_t size=0;
    if (nvs_get_blob(h,"trust_v1",NULL,&size)!=ESP_ERR_NVS_NOT_FOUND)
        return ESP_ERR_INVALID_STATE; /* Includes tombstone, corrupt and M5 input. */
    if (!authorize(s,context)) return ESP_ERR_NOT_ALLOWED;
    return commit_verified(h,raw);
}
esp_err_t keyvalet_lifecycle_migrate(nvs_handle_t h, const keyvalet_lifecycle_t *s,
    keyvalet_migration_authorizer_t authorize, void *context) {
    uint8_t old[104], raw[512], key[65], hash[32]; size_t size=sizeof(old);
    if (!authorize||!initial_disabled(s)||!keyvalet_lifecycle_encode(s,raw)) return ESP_ERR_INVALID_ARG;
    esp_err_t e=nvs_get_blob(h,"trust_v1",old,&size);
    if(e!=ESP_OK||!keyvalet_lifecycle_legacy(old,size,s->uid,key)||memcmp(key,s->active_key,65)) return ESP_ERR_INVALID_STATE;
    if(mbedtls_sha256(old,size,hash,0)||!authorize(hash,s,context)) return ESP_ERR_NOT_ALLOWED;
    return commit_verified(h,raw);
}

#pragma once

#include "tls_material.h"

typedef struct {
    bool available, active, candidate, writable, ready;
    uint32_t generation;
    int64_t not_before, not_after;
    char hostname[KEYVALET_TLS_HOST_MAX + 1];
    char origins[KEYVALET_TLS_ORIGIN_COUNT][KEYVALET_TLS_ORIGIN_MAX];
    const char *state;
} keyvalet_tls_status_t;

typedef struct {
    bool available, active, ready, writable, candidate, candidate_has_chain, fingerprints_valid;
    uint32_t generation, candidate_generation;
    char hostname[KEYVALET_TLS_HOST_MAX + 1];
    int64_t not_before, not_after;
    uint8_t spki_sha256[32], leaf_sha256[32], chain_sha256[32];
    bool candidate_same_key;
    uint8_t active_pem_sha256[32],candidate_pem_sha256[32],candidate_leaf_sha256[32],candidate_chain_sha256[32];
} keyvalet_tls_public_status_t;
esp_err_t keyvalet_tls_public_status_get(keyvalet_tls_public_status_t *status);
esp_err_t keyvalet_tls_state_receipt(const char *backend_nonce,const char *operation_id,
    const char *snapshot_sha256,const uint8_t expected_spki[32],char signature_hex[129]);
/* Only assembled journal reads. No caller-supplied message or digest. */
esp_err_t keyvalet_tls_journal_batch(const keyvalet_journal_batch_t *batch,
    char signature_hex[129]);

typedef struct {
    uint32_t schema, generation, key_length, chain_length;
    char hostname[KEYVALET_TLS_HOST_MAX + 1];
    char origins[KEYVALET_TLS_ORIGIN_COUNT][KEYVALET_TLS_ORIGIN_MAX];
    uint8_t key[KEYVALET_TLS_KEY_MAX];
    char chain[KEYVALET_TLS_CHAIN_MAX + 1];
    uint8_t digest[32];
} keyvalet_tls_credentials_t;

esp_err_t keyvalet_tls_identity_init(void);
/* Full station MAC, stable across TLS rotations; not hardware attestation. */
const char *keyvalet_tls_device_uid(void);
void keyvalet_tls_status_get(keyvalet_tls_status_t *status);
/* USB-only mutation; no HTTP/WebSocket handler may call these functions. */
esp_err_t keyvalet_tls_prepare(const char *hostname,
    const char origins[KEYVALET_TLS_ORIGIN_COUNT][KEYVALET_TLS_ORIGIN_MAX], bool rotate_key);
esp_err_t keyvalet_tls_install(const char *chain, size_t length);
esp_err_t keyvalet_tls_activate(void);
esp_err_t keyvalet_tls_discard_candidate(void);
esp_err_t keyvalet_tls_export(bool candidate, char *csr, size_t capacity, char public_key_hex[131]);
/* Internal authenticated-maintenance adapters. Never accept a WSS private key,
 * replacement hostname/origins, or implicit re-key. Checked under the TLS lock. */
esp_err_t keyvalet_tls_renew_prepare(uint32_t active_generation,const uint8_t hostname_sha256[32],const uint8_t spki[32]);
esp_err_t keyvalet_tls_renew_install(uint32_t active_generation,uint32_t candidate_generation,const uint8_t pem_sha256[32],const char *chain,size_t length);
esp_err_t keyvalet_tls_renew_activate(uint32_t active_generation,uint32_t candidate_generation,const uint8_t leaf[32],const uint8_t chain[32]);
esp_err_t keyvalet_tls_renew_restore(uint32_t failed_generation,uint32_t prior_generation);
esp_err_t keyvalet_tls_renew_export(uint32_t candidate_generation,char *csr,size_t capacity);
esp_err_t keyvalet_tls_credentials_load(keyvalet_tls_credentials_t **credentials);
void keyvalet_tls_credentials_free(keyvalet_tls_credentials_t *credentials);
/* Returned stored string stays valid until activation (old HTTPS already stopped). */
const char *keyvalet_tls_allowed_origin(const char *origin);

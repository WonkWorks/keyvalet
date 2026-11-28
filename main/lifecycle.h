#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "nvs.h"

#define KEYVALET_LIFECYCLE_BYTES 512U
#define KEYVALET_LIFECYCLE_VERSION 2U
/* State 1 is enrolled; enabled is a separate policy. Migration always disables. */
typedef enum { KEYVALET_LC_ENROLLED = 1, KEYVALET_LC_STAGED = 2, KEYVALET_LC_DEAUTHORIZED = 3 } keyvalet_lifecycle_state_t;
typedef struct {
    char uid[22];
    uint8_t installation[32], lifecycle_epoch[16];
    uint64_t authority_epoch, policy_revision;
    uint8_t active_key[65], active_fingerprint[32];
    keyvalet_lifecycle_state_t state;
    bool enabled, successor_present;
    uint8_t successor_key[65], successor_fingerprint[32];
    uint64_t successor_epoch;
    uint8_t transition[16];
} keyvalet_lifecycle_t;
bool keyvalet_lifecycle_encode(const keyvalet_lifecycle_t *state, uint8_t raw[KEYVALET_LIFECYCLE_BYTES]);
bool keyvalet_lifecycle_decode(const uint8_t *raw, size_t size, keyvalet_lifecycle_t *state);
bool keyvalet_lifecycle_legacy(const uint8_t *raw, size_t size, const char *uid, uint8_t key[65]);
/* M5 is import input only, never an operational authority or rollback format. */
typedef enum {
    KEYVALET_TRUST_INVALID = 0,
    KEYVALET_TRUST_EMPTY,
    KEYVALET_TRUST_M5_IMPORT_REQUIRED,
    KEYVALET_TRUST_LIFECYCLE,
} keyvalet_trust_storage_t;
esp_err_t keyvalet_lifecycle_read(nvs_handle_t handle, const char *hardware_uid,
    keyvalet_trust_storage_t *kind, keyvalet_lifecycle_t *state);
/* Internal boundary only. No USB/LAN caller is installed in M6. The verifier must
 * authorize this exact old-record hash and proposed aggregate, not a boolean UI claim. */
typedef bool (*keyvalet_migration_authorizer_t)(const uint8_t old_sha256[32],
    const keyvalet_lifecycle_t *proposed, void *context);
esp_err_t keyvalet_lifecycle_migrate(nvs_handle_t handle, const keyvalet_lifecycle_t *proposed,
    keyvalet_migration_authorizer_t authorize, void *context);
/* Future fresh-enrollment storage boundary; absent key only. Not a ceremony or
 * transport. Caller must verify hardware UID and explicit enrollment authority. */
typedef bool (*keyvalet_fresh_authorizer_t)(const keyvalet_lifecycle_t *proposed, void *context);
esp_err_t keyvalet_lifecycle_create(nvs_handle_t handle, const keyvalet_lifecycle_t *proposed,
    keyvalet_fresh_authorizer_t authorize, void *context);

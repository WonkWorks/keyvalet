#pragma once
#include "settings.h"
#include "lifecycle.h"

/* Internal, operation-specific boundary. No transport installs a verifier.
 * The future verifier MUST verify P-256 and durably consume operation_id/nonce
 * for these exact canonical bytes BEFORE returning true. READY is not proof. */
typedef bool (*keyvalet_admin_verifier_t)(const char *canonical, size_t length,
    const char signature[129], void *context);
typedef struct {
    char uid[22], installation[65], lifecycle_epoch[33], authority_fingerprint[65];
    uint64_t authority_epoch;
    char operation_id[33], nonce[65], signature[129];
    int64_t issued_at, expires_at;
    uint64_t expected_revision, cursor;
    char journal_epoch[33];
    keyvalet_settings_t settings;
    bool ack;
} keyvalet_admin_operation_t;
bool keyvalet_admin_parse(const char *json,size_t length,keyvalet_admin_operation_t *operation);
/* Checks complete current identity, time, bounds and operation-specific domain.
 * No cryptographic/replay claim is made unless the non-null verifier succeeds. */
bool keyvalet_admin_authorize(const keyvalet_admin_operation_t *operation,
    const keyvalet_lifecycle_t *current,int64_t utc,
    keyvalet_admin_verifier_t verifier,void *context);
int keyvalet_admin_canonical(const keyvalet_admin_operation_t *,char *,size_t);

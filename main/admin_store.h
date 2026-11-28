#pragma once
#include "admin_protocol.h"
#define KEYVALET_ADMIN_LOG_BYTES 2048U
#define KEYVALET_ADMIN_LOG_SLOTS 8U
typedef enum {KV_ADMIN_PENDING=1,KV_ADMIN_APPLIED,KV_ADMIN_REJECTED,KV_ADMIN_UNCERTAIN,
    KV_ADMIN_APPLIED_RECOVERED,KV_ADMIN_NOT_APPLIED_RECOVERED} keyvalet_admin_outcome_t;
typedef struct {
    uint64_t sequence;keyvalet_admin_outcome_t outcome;keyvalet_admin_action_t action;
    uint8_t payload[256],operation_id[16],request_id[16],before[32],target[32],signature[64],snapshot_hash[32];
    size_t payload_length,snapshot_length;char snapshot[KEYVALET_ADMIN_STATE_MAX+1];
} keyvalet_admin_log_t;
bool keyvalet_admin_log_encode(const keyvalet_admin_log_t *,uint8_t raw[2048]);
bool keyvalet_admin_log_decode(const uint8_t *,size_t,keyvalet_admin_log_t *);
esp_err_t keyvalet_admin_store_init(void);
bool keyvalet_admin_store_healthy(void);
const keyvalet_admin_log_t *keyvalet_admin_store_latest(void);
bool keyvalet_admin_store_seen(const uint8_t operation_id[16]);
/* Serialized by ADMIN service; one verified aggregate per slot. No trust,
 * journal or replay reset on missing/corrupt records. */
esp_err_t keyvalet_admin_store_save(keyvalet_admin_log_t *,bool new_operation);

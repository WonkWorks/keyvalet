#pragma once
#include "lifecycle.h"
#include "protocol_json.h"
#define KEYVALET_ADMIN_PAYLOAD_MAX 256U
#define KEYVALET_ADMIN_STATE_MAX 1536U
typedef enum {
    KV_ADMIN_VERIFY=1,KV_ADMIN_ENABLED,KV_ADMIN_CONFIG,KV_ADMIN_BIND,KV_ADMIN_ACK,
    KV_ADMIN_STAGE,KV_ADMIN_COMMIT,KV_ADMIN_ABORT,KV_ADMIN_DEAUTHORIZE,
    KV_ADMIN_FW_RECOVERY,KV_ADMIN_FW_STAGE,KV_ADMIN_FW_ACTIVATE,
    KV_ADMIN_TLS_PREPARE,KV_ADMIN_TLS_INSTALL,KV_ADMIN_TLS_ACTIVATE,
    KV_ADMIN_RELEASE = 16,
    KV_ADMIN_PAIR_BEGIN,KV_ADMIN_RECOVERY_STAGE,KV_ADMIN_RECOVERY_ACTIVATE,
    KV_ADMIN_PAIR_RETURN,KV_ADMIN_PAIR_COMPLETE
} keyvalet_admin_action_t;
#define KV_ADMIN_PAIR(a) ((a)>=KV_ADMIN_PAIR_BEGIN&&(a)<=KV_ADMIN_PAIR_COMPLETE)
#define KV_ADMIN_FIRMWARE(a) (((a)>=KV_ADMIN_FW_RECOVERY&&(a)<=KV_ADMIN_FW_ACTIVATE)||KV_ADMIN_PAIR(a))
#define KV_ADMIN_MAINTENANCE(a) (KV_ADMIN_FIRMWARE(a)||((a)>=KV_ADMIN_TLS_PREPARE&&(a)<=KV_ADMIN_TLS_ACTIVATE))
typedef struct keyvalet_admin_challenge {
    keyvalet_admin_action_t action;
    uint8_t payload[KEYVALET_ADMIN_PAYLOAD_MAX];size_t length;
    char request_id[33],challenge[65],payload_hash[65],boot[33],session[33];
    keyvalet_lifecycle_t lifecycle;
    int64_t deadline_us;bool live;
} keyvalet_admin_challenge_t;
const char *keyvalet_admin_action_name(keyvalet_admin_action_t action);
void keyvalet_admin_hex(const uint8_t *,size_t,char *);
bool keyvalet_admin_unhex(const char *,uint8_t *,size_t);
uint64_t keyvalet_admin_le(const uint8_t *,unsigned);
void keyvalet_admin_put(uint8_t *,uint64_t,unsigned);
bool keyvalet_admin_signature(const uint8_t key[65],const char *,const char signature[129]);
bool keyvalet_admin_lifecycle_hash(const keyvalet_lifecycle_t *,uint8_t hash[32]);
bool keyvalet_admin_payload_valid(keyvalet_admin_action_t,const uint8_t *,size_t);
const char *keyvalet_admin_begin(keyvalet_admin_challenge_t *,const cJSON *,
    const keyvalet_lifecycle_t *,const char *boot,const char *session,int64_t monotonic_us,
    void (*random)(void *,size_t));
int keyvalet_admin_challenge_json(const keyvalet_admin_challenge_t *,char *,size_t);
/* A proof is consumed in RAM even on signature failure. Persistent mutations
 * additionally require security's durable replay consume before any effects. */
const char *keyvalet_admin_proof(keyvalet_admin_challenge_t *,const cJSON *,
    const keyvalet_lifecycle_t *,int64_t monotonic_us,int64_t utc,
    char operation_id[33],char canonical[1024]);
/* Complete deterministic target validation; no writes. Successor signature is
 * separately domain-bound to the exact staged record and current ADMIN proof. */
bool keyvalet_admin_lifecycle_target(const keyvalet_admin_challenge_t *,
    const char operation_id[33],keyvalet_lifecycle_t *target);
int keyvalet_admin_successor_canonical(const keyvalet_admin_challenge_t *,char *,size_t);

#pragma once
#include "admin_protocol.h"
#include "maintenance_manifest.h"
#include "esp_err.h"
esp_err_t keyvalet_maintenance_init(void);
bool keyvalet_maintenance_healthy(void);
bool keyvalet_maintenance_operational_safe(void);
/* Full approved image pair, including boot evidence; never descriptor-only. */
bool keyvalet_maintenance_pair_release_allowed(void);
bool keyvalet_maintenance_action_allowed(keyvalet_admin_action_t);
/* Called only within serialized ADMIN after exact proof validation/consumption. */
bool keyvalet_maintenance_state_hash(keyvalet_admin_action_t,uint8_t out[32]);
bool keyvalet_maintenance_target_hash(const keyvalet_admin_challenge_t *,const char *opid,uint8_t out[32]);
esp_err_t keyvalet_maintenance_apply(const keyvalet_admin_challenge_t *,const cJSON *proof,const char *opid);
bool keyvalet_maintenance_pending(void);
void keyvalet_maintenance_disconnect(const char *session);
/* Existing worker only: expiry/restart; never resumes a queued action at boot. */
void keyvalet_maintenance_tick(void);
bool keyvalet_maintenance_tls_pending(void);
esp_err_t keyvalet_maintenance_tls_handoff(void);
esp_err_t keyvalet_maintenance_tls_restore(void);
void keyvalet_maintenance_tls_done(bool listener_ok);
/* Authenticated maintenance lease enforced by ADMIN caller. */
int keyvalet_maintenance_read(const char *type,const cJSON *,char *out,size_t capacity);
/* Transfer ownership is original ADMIN session, exact LC hash and expiry. */
int keyvalet_maintenance_transfer(const cJSON *,const char *session,char *out,size_t capacity);
bool keyvalet_maintenance_receipt(keyvalet_admin_action_t,unsigned outcome,char *out,size_t capacity);

#pragma once
#include "esp_err.h"
#include <stdbool.h>
#include <stddef.h>
#include "security.h"
esp_err_t keyvalet_readiness_service_unlock(int fd,
    const keyvalet_authorization_t *,const keyvalet_unlock_authorization_payload_t *,
    uint32_t *operation_ref);
esp_err_t keyvalet_readiness_service_init(void);
bool keyvalet_readiness_service_connect(int fd,const char *origin);
void keyvalet_readiness_service_disconnect(int fd);
void keyvalet_readiness_service_network(bool connected);
void keyvalet_readiness_service_revoke(void);
size_t keyvalet_readiness_service_count(void);
bool keyvalet_readiness_service_authorized(int fd);
int keyvalet_readiness_service_identity(int fd,const char *type,char *output,size_t capacity);
int keyvalet_readiness_service_handle(int fd,const char *json,size_t length,char *output,size_t capacity);
/* Connection/boot binding, not READY or administrative authorization. */
bool keyvalet_readiness_service_binding(int fd,char boot[33],char session[33]);
bool keyvalet_readiness_service_boot(char boot[33]);
void keyvalet_readiness_maintenance_cleanup(const char *session);
const char *keyvalet_readiness_maintenance_release(const char *owner,const char *id);
typedef struct {char id[33],sha256[65];size_t length;} keyvalet_snapshot_info_t;
/* Internal ADMIN-only wrappers, sharing the existing TWO snapshot slots. */
const char *keyvalet_readiness_maintenance_snapshot(const char *owner,
    keyvalet_snapshot_info_t *info);
const char *keyvalet_readiness_maintenance_read(const char *owner,const char *id,
    size_t offset,size_t length,char hex[1025]);

#pragma once
#include "esp_err.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
esp_err_t keyvalet_admin_service_init(void);
void keyvalet_admin_service_connected(void);
void keyvalet_admin_service_disconnect(int fd);
/* Lock-free check for READY while the ADMIN handler owns its mutex. */
bool keyvalet_admin_service_operational_safe(void);
/* Existing signed VERIFY_STATE lease only; never creates operational READY. */
bool keyvalet_admin_service_journal_authorized(int fd);
int keyvalet_admin_service_handle(int fd,const char *json,size_t length,char *out,size_t capacity);
/* Protected USB transport only, never routed from LAN. */
int keyvalet_admin_service_usb(const char *json,size_t length,const char boot[33],const char session[33],bool physical_confirmed,char *out,size_t capacity);

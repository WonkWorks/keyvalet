#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "esp_err.h"
#include "hardware_channels.h"
#include "settings_schema.h"

typedef struct {
    uint32_t schema_version;
    keyvalet_settings_revision_t revision;
    uint32_t default_door_open_timeout_s;
    bool lock_sensor_required[KEYVALET_LOCK_COUNT];
    bool sensor_monitoring_enabled[KEYVALET_SENSOR_COUNT];
    bool lock_enabled[KEYVALET_LOCK_COUNT];
    bool sensor_enabled[KEYVALET_SENSOR_COUNT];
    bool channels_approved;
} keyvalet_settings_t;

esp_err_t keyvalet_settings_init(void);
esp_err_t keyvalet_settings_get(keyvalet_settings_t *settings);
esp_err_t keyvalet_settings_update(const keyvalet_settings_t *settings,
                                   keyvalet_settings_revision_t expected_revision);
bool keyvalet_settings_validate(const keyvalet_settings_t *settings);
bool keyvalet_settings_healthy(void);
bool keyvalet_settings_operational_allowed(void);
bool keyvalet_settings_channels_approved(void);
#define KEYVALET_SETTINGS_V5_BYTES 48U
bool keyvalet_settings_v5_encode(const keyvalet_settings_t *settings,uint8_t raw[48]);
bool keyvalet_settings_v5_decode(const uint8_t *raw,size_t length,keyvalet_settings_t *settings);
/* Storage boundary only; caller must serialize controller/config transitions.
 * No transport invokes this without the future administrative verifier. */
typedef bool (*keyvalet_settings_authorizer_t)(const keyvalet_settings_t *,keyvalet_settings_revision_t,void *);
esp_err_t keyvalet_settings_commit_channels(const keyvalet_settings_t *,keyvalet_settings_revision_t,
    keyvalet_settings_authorizer_t,void *);

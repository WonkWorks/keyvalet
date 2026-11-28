#pragma once

#include <stdbool.h>
#include "esp_err.h"
#include "hardware_profile.h"
#include "input_monitor.h"
#include "admin_contract.h"

typedef struct {
    bool sensor_known[KEYVALET_SENSOR_COUNT];
    bool sensor_open[KEYVALET_SENSOR_COUNT];
    bool sensor_monitoring_enabled[KEYVALET_SENSOR_COUNT];
    bool sensor_alarm_active[KEYVALET_SENSOR_COUNT];
    bool sensor_alarm_silenced[KEYVALET_SENSOR_COUNT];
    bool sensor_unexpected_open[KEYVALET_SENSOR_COUNT];
    bool lock_operation_active[KEYVALET_LOCK_COUNT];
    bool lock_sensor_required[KEYVALET_LOCK_COUNT];
    bool button_known, button_pressed;
    bool lock_enabled[KEYVALET_LOCK_COUNT],sensor_enabled[KEYVALET_SENSOR_COUNT];
    uint64_t configuration_revision;
} keyvalet_device_status_t;
/* Internal-only; no transport invokes this until admin signing/replay exists. */
esp_err_t keyvalet_device_configure(const keyvalet_admin_operation_t *,keyvalet_admin_verifier_t,void *);
esp_err_t keyvalet_device_maintenance_begin(void);
void keyvalet_device_maintenance_end(void);
/* Begin quiescence, then release task-owned controller mutex while retaining
 * the output maintenance gate across bounded WSS chunks. End via output gate. */
esp_err_t keyvalet_device_transfer_begin(void);

esp_err_t keyvalet_device_controller_start(const keyvalet_hardware_profile_t *profile);
const keyvalet_input_callbacks_t *keyvalet_device_input_callbacks(void);
esp_err_t keyvalet_device_status_get(keyvalet_device_status_t *status);
esp_err_t keyvalet_device_controller_apply_settings(void);
esp_err_t keyvalet_device_unlock_reserve(keyvalet_lock_id_t lock,
                                         bool timeout_present,
                                         uint32_t door_open_timeout_s);
void keyvalet_device_unlock_cancel(keyvalet_lock_id_t lock);
esp_err_t keyvalet_device_unlock_commit(keyvalet_lock_id_t lock);
void keyvalet_device_note_solenoid_activation(keyvalet_lock_id_t lock);

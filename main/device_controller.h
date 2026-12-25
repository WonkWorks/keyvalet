#pragma once
#include "esp_err.h"
/* Serialize operational dispatch with existing administrative transitions.
 * Not a maintenance gate: only the authorized dispatcher may start pulses. */
esp_err_t keyvalet_device_operation_begin(void);
void keyvalet_device_operation_end(void);

#include <stdbool.h>
#include "hardware_profile.h"
#include "input_monitor.h"
#include "admin_contract.h"
#include "hardware_io.h"
#include "settings.h"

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
    uint64_t sampled_uptime_ms;
    uint8_t alarm_reason[KEYVALET_SENSOR_COUNT],ack_used[KEYVALET_SENSOR_COUNT];
    bool ack_healthy;
    int64_t silence_until_ms[KEYVALET_SENSOR_COUNT];
    int64_t authorized_open_until_ms[KEYVALET_LOCK_COUNT];
    int64_t expected_open_until_ms[KEYVALET_LOCK_COUNT],guard_until_ms[KEYVALET_LOCK_COUNT];
    bool guard_started[KEYVALET_LOCK_COUNT];
    bool outputs_known,inputs_current;
    keyvalet_lock_status_t outputs;
} keyvalet_device_status_t;
/* Internal-only; no transport invokes this until admin signing/replay exists. */
esp_err_t keyvalet_device_configure(const keyvalet_admin_operation_t *,keyvalet_admin_verifier_t,void *);
esp_err_t keyvalet_device_maintenance_begin(void);
void keyvalet_device_maintenance_end(void);
/* Begin quiescence, then release task-owned controller mutex while retaining
 * the output maintenance gate across bounded WSS chunks. End via output gate. */
esp_err_t keyvalet_device_transfer_begin(void);

esp_err_t keyvalet_device_controller_start(const keyvalet_hardware_profile_t *profile);
/* Release gate only: retain monitoring/feedback, never initialize/write ACK NVS
 * or offer legacy pairing/restart/acknowledgment behavior. */
esp_err_t keyvalet_device_controller_start_release(const keyvalet_hardware_profile_t *,const keyvalet_settings_t *);
const keyvalet_input_callbacks_t *keyvalet_device_input_callbacks(void);
esp_err_t keyvalet_device_status_get(keyvalet_device_status_t *status);
esp_err_t keyvalet_device_controller_apply_settings(void);
esp_err_t keyvalet_device_unlock_reserve(keyvalet_lock_id_t lock,
                                         bool timeout_present,
                                         uint32_t door_open_timeout_s,
                                         uint32_t expected_open_s);
void keyvalet_device_unlock_cancel(keyvalet_lock_id_t lock);
esp_err_t keyvalet_device_unlock_commit(keyvalet_lock_id_t lock);
esp_err_t keyvalet_device_unlock_commit_reference(keyvalet_lock_id_t lock,uint32_t reference);
void keyvalet_device_note_solenoid_activation(keyvalet_lock_id_t lock);

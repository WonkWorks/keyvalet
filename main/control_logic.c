#include "control_logic.h"

#include <stddef.h>

bool keyvalet_open_is_expected(const keyvalet_operation_guard_t *guard, int64_t open_time_ms)
{
    return guard && guard->started && !guard->door_open &&
           open_time_ms >= guard->activation_ms && open_time_ms <= guard->deadline_ms;
}

bool keyvalet_operation_guard_reserve(keyvalet_operation_guard_t *guard,
                                      bool sensor_required,
                                      bool door_known, bool door_open,
                                      uint32_t expected_open_s)
{
    if (guard == NULL || guard->reserved || !expected_open_s ||
        (sensor_required && (!door_known || door_open))) return false;
    *guard = (keyvalet_operation_guard_t){
        .reserved = true, .sensor_required = sensor_required,
        .expected_open_s = expected_open_s,
    };
    return true;
}

bool keyvalet_operation_guard_start(keyvalet_operation_guard_t *guard,
                                    int64_t activation_time_ms, uint32_t operation_ref)
{
    if (guard == NULL || !guard->reserved || guard->started ||
        (guard->sensor_required && guard->door_open))
        return false;
    if (!guard->sensor_required) {
        /* The shared output arbiter owns pulse/recovery. No door lifecycle. */
        *guard = (keyvalet_operation_guard_t){0};
        return true;
    }
    guard->started = true;
    guard->activation_ms = activation_time_ms;
    guard->deadline_ms = activation_time_ms + guard->expected_open_s * 1000LL;
    guard->operation_ref = operation_ref;
    return true;
}

void keyvalet_operation_guard_cancel(keyvalet_operation_guard_t *guard)
{
    if (guard != NULL && guard->reserved && !guard->started)
        *guard = (keyvalet_operation_guard_t){0};
}

void keyvalet_operation_guard_observe(keyvalet_operation_guard_t *guard,
                                      bool door_open)
{
    if (guard == NULL || !guard->sensor_required) return;
    if (door_open) {
        guard->door_open = true;
        guard->deadline_ms = 0;
        guard->operation_ref = 0;
        return;
    }
    if (guard->reserved && guard->started) {
        *guard = (keyvalet_operation_guard_t){0};
    } else if (!guard->reserved) {
        guard->door_open = false;
    }
}

bool keyvalet_operation_guard_tick(keyvalet_operation_guard_t *guard,
                                   int64_t now_ms)
{
    if (guard != NULL && guard->reserved && guard->started && !guard->door_open &&
        now_ms > guard->deadline_ms) {
        *guard = (keyvalet_operation_guard_t){0};
        return true;
    }
    return false;
}

bool keyvalet_operation_guard_active(const keyvalet_operation_guard_t *guard)
{
    return guard != NULL && guard->reserved;
}

bool keyvalet_sensor_reminder_due(bool sensor_open, bool alarm_active,
                                  bool unexpected_open, int64_t deadline_ms,
                                  int64_t now_ms)
{
    return sensor_open && !alarm_active && !unexpected_open && deadline_ms > 0 &&
           now_ms >= deadline_ms;
}

keyvalet_alarm_output_t keyvalet_alarm_output_select_many(
    bool ordinary_active, bool ordinary_silenced,
    const bool *urgent_active, const bool *urgent_silenced, size_t count)
{
    if (urgent_active != NULL && urgent_silenced != NULL) {
        for (size_t index = 0; index < count; ++index)
            if (urgent_active[index] && !urgent_silenced[index])
                return KEYVALET_ALARM_OUTPUT_URGENT;
    }
    return ordinary_active && !ordinary_silenced
               ? KEYVALET_ALARM_OUTPUT_REMINDER : KEYVALET_ALARM_OUTPUT_NONE;
}

keyvalet_button_action_t keyvalet_button_release_action(
    bool restart_hold, bool alarm_active, bool pairing_hold,
    bool pairing_active)
{
    if (restart_hold) return KEYVALET_BUTTON_ACTION_RESTART;
    if (pairing_hold) return KEYVALET_BUTTON_ACTION_NONE;
    if (alarm_active) return KEYVALET_BUTTON_ACTION_SILENCE_ALARM;
    if (pairing_active) return KEYVALET_BUTTON_ACTION_CANCEL_PAIRING;
    return KEYVALET_BUTTON_ACTION_NONE;
}

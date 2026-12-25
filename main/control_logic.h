#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CONFIG_KEYVALET_FOUNDATION
/* Historical diagnostic builds only. */
#define KEYVALET_LEGACY_EXPECTED_OPEN_MS 5000LL
#define KEYVALET_LEGACY_GUARD_S 15U
#endif

typedef struct {
    bool reserved;
    bool started;
    bool door_open;
    bool sensor_required;
    uint32_t expected_open_s;
    uint32_t operation_ref;
    int64_t activation_ms;
    int64_t deadline_ms;
} keyvalet_operation_guard_t;

typedef enum {
    KEYVALET_ALARM_OUTPUT_NONE,
    KEYVALET_ALARM_OUTPUT_REMINDER,
    KEYVALET_ALARM_OUTPUT_URGENT,
} keyvalet_alarm_output_t;

typedef enum {
    KEYVALET_BUTTON_ACTION_NONE,
    KEYVALET_BUTTON_ACTION_RESTART,
    KEYVALET_BUTTON_ACTION_SILENCE_ALARM,
    KEYVALET_BUTTON_ACTION_CANCEL_PAIRING,
} keyvalet_button_action_t;

bool keyvalet_open_is_expected(const keyvalet_operation_guard_t *guard, int64_t open_time_ms);
bool keyvalet_operation_guard_reserve(keyvalet_operation_guard_t *guard,
                                      bool sensor_required,
                                      bool door_known, bool door_open,
                                      uint32_t expected_open_s);
bool keyvalet_operation_guard_start(keyvalet_operation_guard_t *guard,
                                    int64_t activation_time_ms, uint32_t operation_ref);
void keyvalet_operation_guard_cancel(keyvalet_operation_guard_t *guard);
void keyvalet_operation_guard_observe(keyvalet_operation_guard_t *guard,
                                      bool door_open);
bool keyvalet_operation_guard_tick(keyvalet_operation_guard_t *guard,
                                   int64_t now_ms);
bool keyvalet_operation_guard_active(const keyvalet_operation_guard_t *guard);
bool keyvalet_sensor_reminder_due(bool sensor_open, bool alarm_active,
                                  bool unexpected_open, int64_t deadline_ms,
                                  int64_t now_ms);
keyvalet_alarm_output_t keyvalet_alarm_output_select_many(
    bool ordinary_active, bool ordinary_silenced,
    const bool *urgent_active, const bool *urgent_silenced, size_t count);
keyvalet_button_action_t keyvalet_button_release_action(
    bool restart_hold, bool alarm_active, bool pairing_hold,
    bool pairing_active);

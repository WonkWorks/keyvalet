#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define KEYVALET_ALARM_SENSORS 4
typedef struct {
    uint8_t used[KEYVALET_ALARM_SENSORS];
    int64_t closed_since[KEYVALET_ALARM_SENSORS];
    bool healthy;
} keyvalet_alarm_ack_t;

/* Controller-owned. Persistence always precedes granting audible silence. */
esp_err_t keyvalet_alarm_ack_init(keyvalet_alarm_ack_t *s);
uint32_t keyvalet_alarm_ack_take(keyvalet_alarm_ack_t *s, unsigned sensor);
void keyvalet_alarm_ack_observe(keyvalet_alarm_ack_t *s, unsigned sensor,
                              bool confirmed_closed, int64_t now);

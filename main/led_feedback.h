#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum { KV_LED_CONFIRM_NONE, KV_LED_CONFIRM_WAITING,
               KV_LED_CONFIRM_SUCCESS } keyvalet_led_confirmation_t;
typedef struct {
    keyvalet_led_confirmation_t confirmation;
    uint32_t confirmation_start, confirmation_deadline, alarm_start;
    bool alarm;
} keyvalet_led_feedback_t;

/* All times are monotonic milliseconds; intervals are shorter than INT32_MAX. */
void keyvalet_led_confirmation(keyvalet_led_feedback_t *s,
    keyvalet_led_confirmation_t state, uint32_t now, uint32_t lifetime);
uint8_t keyvalet_led_brightness(keyvalet_led_feedback_t *s, uint32_t now,
                               bool alarm, bool underlying);

#include "led_feedback.h"

void keyvalet_led_confirmation(keyvalet_led_feedback_t *s,
    keyvalet_led_confirmation_t state, uint32_t now, uint32_t lifetime)
{
    if (state == KV_LED_CONFIRM_SUCCESS &&
        (s->confirmation != KV_LED_CONFIRM_WAITING ||
         (int32_t)(now - s->confirmation_deadline) >= 0 || s->alarm)) {
        s->confirmation = KV_LED_CONFIRM_NONE;
        return;
    }
    s->confirmation = state;
    s->confirmation_start = now;
    s->confirmation_deadline = now + lifetime;
}

uint8_t keyvalet_led_brightness(keyvalet_led_feedback_t *s, uint32_t now,
                               bool alarm, bool underlying)
{
    if (s->confirmation != KV_LED_CONFIRM_NONE &&
        (int32_t)(now - s->confirmation_deadline) >= 0)
        s->confirmation = KV_LED_CONFIRM_NONE;
    if (alarm && !s->alarm) s->alarm_start = now;
    s->alarm = alarm;
    if (alarm) {
        /* Never replay a success indication hidden by an alarm. */
        if (s->confirmation == KV_LED_CONFIRM_SUCCESS)
            s->confirmation = KV_LED_CONFIRM_NONE;
        uint32_t phase = (now - s->alarm_start) % 1800;
        return phase < 600 && phase % 200 < 100 ? 255 : 0;
    }
    if (s->confirmation == KV_LED_CONFIRM_SUCCESS)
        return (now - s->confirmation_start) % 200 < 100 ? 255 : 0;
    if (s->confirmation == KV_LED_CONFIRM_WAITING) {
        uint32_t phase = (now - s->confirmation_start) % 1800;
        uint32_t ramp = phase <= 900 ? phase : 1800 - phase;
        /* Restrained quadratic brightness curve; hardware supplies the carrier. */
        return 8 + (ramp * ramp * 172U) / 810000U;
    }
    return underlying ? 255 : 0;
}

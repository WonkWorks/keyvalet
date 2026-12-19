#include "hardware_io.h"

#include <stdint.h>
#include <stdatomic.h>

#include "driver/gpio.h"
#include "driver/ledc.h"
#include "esp_check.h"
#include "esp_timer.h"
#include "journal.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lock_arbiter.h"
#include "sdkconfig.h"

static SemaphoreHandle_t s_output_lock;
static bool s_led_on;
static keyvalet_led_feedback_t s_led_feedback;
static portMUX_TYPE s_led_feedback_lock = portMUX_INITIALIZER_UNLOCKED;
static atomic_bool s_led_alarm;
static bool s_led_underlying;
static uint32_t s_led_diagnostic_until;
static bool s_led_diagnostic_on;
static esp_timer_handle_t s_solenoid_timer;
static uint32_t s_pulse_reference;
static bool s_safe_outputs_ready;
static bool s_maintenance;
static const keyvalet_hardware_profile_t *s_profile;
static keyvalet_lock_arbiter_t s_arbiter;
static int64_t s_recovery_deadline_us;

esp_err_t keyvalet_lock_flash_begin(void)
{
    if (s_output_lock == NULL) return ESP_ERR_INVALID_STATE;
    for (;;) {
        xSemaphoreTake(s_output_lock, portMAX_DELAY);
        if (s_arbiter.phase != KEYVALET_LOCK_PHASE_ACTIVE) return ESP_OK;
        xSemaphoreGive(s_output_lock);
        /* The timer task can acquire s_output_lock and drive both outputs LOW. */
        vTaskDelay(1);
    }
}

void keyvalet_lock_flash_end(void)
{
    xSemaphoreGive(s_output_lock);
}

esp_err_t keyvalet_lock_maintenance_begin(void)
{
    if (!s_output_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    const bool allowed = !s_maintenance && s_arbiter.phase != KEYVALET_LOCK_PHASE_ACTIVE &&
        s_arbiter.phase != KEYVALET_LOCK_PHASE_RESERVED;
    if (allowed) s_maintenance = true;
    xSemaphoreGive(s_output_lock);
    return allowed ? ESP_OK : ESP_ERR_INVALID_STATE;
}

void keyvalet_lock_maintenance_end(void)
{
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    s_maintenance = false;
    xSemaphoreGive(s_output_lock);
}
esp_err_t keyvalet_lock_configuration_begin(void)
{
    if(!s_output_lock)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_output_lock,portMAX_DELAY);
    bool allowed=!s_maintenance&&s_arbiter.phase!=KEYVALET_LOCK_PHASE_ACTIVE;
    if(allowed){
        if(s_arbiter.phase==KEYVALET_LOCK_PHASE_RESERVED)
            (void)keyvalet_lock_arbiter_cancel_reservation(&s_arbiter,s_arbiter.selected);
        s_maintenance=true;
    }
    xSemaphoreGive(s_output_lock);return allowed?ESP_OK:ESP_ERR_INVALID_STATE;
}

static uint32_t output_level(bool active_high, bool active)
{
    return active == active_high ? 1U : 0U;
}

static esp_err_t preload_solenoids_inactive(
    const keyvalet_hardware_profile_t *profile)
{
    const uint32_t inactive = output_level(profile->solenoid_active_high, false);
    esp_err_t first_error = ESP_OK;
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index) {
        const esp_err_t result = gpio_set_level(profile->lock_gpio[index], inactive);
        if (first_error == ESP_OK && result != ESP_OK) first_error = result;
    }
    return first_error;
}

static esp_err_t force_solenoids_inactive_locked(
    const keyvalet_hardware_profile_t *profile)
{
    const esp_err_t result = preload_solenoids_inactive(profile);
    if (result != ESP_OK) {
        unsigned scope=(s_arbiter.phase==KEYVALET_LOCK_PHASE_ACTIVE||s_arbiter.phase==KEYVALET_LOCK_PHASE_RESERVED)?s_arbiter.selected+1U:0;
        keyvalet_journal_post(KEYVALET_EVENT_ACTUATOR_UNCERTAIN,0,scope,s_pulse_reference,2);
        s_safe_outputs_ready = false;
        keyvalet_lock_arbiter_fault(&s_arbiter);
    }
    return result;
}

/* GPIO4 has a single owner. All callers publish state; only this renderer
 * touches PWM. No fades, timer callbacks, or lock held across an animation. */
static esp_err_t render_led_locked(void)
{
    uint32_t now = (uint32_t)(esp_timer_get_time() / 1000);
    bool base = (int32_t)(s_led_diagnostic_until - now) > 0 ?
        s_led_diagnostic_on : s_led_underlying;
    portENTER_CRITICAL(&s_led_feedback_lock);
    uint8_t level = keyvalet_led_brightness(&s_led_feedback, now, atomic_load(&s_led_alarm), base);
    portEXIT_CRITICAL(&s_led_feedback_lock);
    esp_err_t result = ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_1, level);
    if (result == ESP_OK) result = ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_1);
    if (result == ESP_OK) s_led_on = level != 0;
    return result;
}

esp_err_t keyvalet_status_led_set(const keyvalet_hardware_profile_t *profile, bool on)
{
    if (profile == NULL || profile != s_profile || s_output_lock == NULL)
        return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    s_led_underlying = on;
    esp_err_t result = render_led_locked();
    xSemaphoreGive(s_output_lock);
    return result;
}

esp_err_t keyvalet_status_led_set_automatic(
    const keyvalet_hardware_profile_t *profile, bool on)
{
    return keyvalet_status_led_set(profile, on);
}

void keyvalet_status_led_alarm(bool active)
{
    atomic_store(&s_led_alarm, active);
    keyvalet_status_led_tick();
}

void keyvalet_status_led_tick(void)
{
    if (!s_output_lock) return;
    if (xSemaphoreTake(s_output_lock, 0) != pdTRUE) return;
    (void)render_led_locked();
    xSemaphoreGive(s_output_lock);
}

void keyvalet_status_led_confirm(keyvalet_led_confirmation_t state, uint32_t lifetime_ms)
{
    if (!s_output_lock) return;
    uint32_t now = (uint32_t)(esp_timer_get_time() / 1000);
    /* Publish only. Security/button callers never acquire the flash/output
     * mutex or touch LEDC. The existing owner renders within its next tick. */
    portENTER_CRITICAL(&s_led_feedback_lock);
    keyvalet_led_confirmation(&s_led_feedback, state,
        now, lifetime_ms);
    portEXIT_CRITICAL(&s_led_feedback_lock);
}

esp_err_t keyvalet_status_led_toggle(const keyvalet_hardware_profile_t *profile, bool *is_on)
{
    if (profile == NULL || is_on == NULL || s_output_lock == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    const bool next_state = !s_led_on;
    s_led_diagnostic_on = next_state;
    s_led_diagnostic_until = (uint32_t)(esp_timer_get_time() / 1000) + 1000;
    const esp_err_t result = render_led_locked();
    if (result == ESP_OK) {
        *is_on = s_led_on;
    }
    xSemaphoreGive(s_output_lock);
    return result;
}

bool keyvalet_status_led_is_on(void)
{
    if (s_output_lock == NULL) {
        return false;
    }
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    const bool is_on = s_led_on;
    xSemaphoreGive(s_output_lock);
    return is_on;
}

esp_err_t keyvalet_solenoid_force_inactive(const keyvalet_hardware_profile_t *profile)
{
    if (profile == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_output_lock == NULL || profile != s_profile) {
        return ESP_ERR_INVALID_STATE;
    }
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    const esp_err_t result = force_solenoids_inactive_locked(profile);
    xSemaphoreGive(s_output_lock);
    return result;
}

static void solenoid_timer_callback(void *context)
{
    (void)context;
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    if (s_arbiter.phase == KEYVALET_LOCK_PHASE_ACTIVE) {
        unsigned selected=s_arbiter.selected;
        if (force_solenoids_inactive_locked(s_profile) != ESP_OK) {
            xSemaphoreGive(s_output_lock);
            return;
        }
        keyvalet_journal_post(KEYVALET_EVENT_ACTUATOR_COMPLETED,0,selected+1,s_pulse_reference,0);
        keyvalet_lock_arbiter_pulse_complete(&s_arbiter, s_profile->lock_recovery_ms);
        if (s_arbiter.phase == KEYVALET_LOCK_PHASE_RECOVERY &&
            s_profile->lock_recovery_ms > 0) {
            s_recovery_deadline_us = esp_timer_get_time() +
                                     s_profile->lock_recovery_ms * 1000LL;
            if (esp_timer_start_once(s_solenoid_timer,
                                     s_profile->lock_recovery_ms * 1000ULL) != ESP_OK) {
                s_recovery_deadline_us = 0;
                keyvalet_lock_arbiter_fault(&s_arbiter);
                s_safe_outputs_ready = false;
                keyvalet_journal_post(KEYVALET_EVENT_ACTUATOR_FAILED,0,selected+1,s_pulse_reference,3);
            }
        }
    } else if (s_arbiter.phase == KEYVALET_LOCK_PHASE_RECOVERY) {
        keyvalet_lock_arbiter_recovery_complete(&s_arbiter);
        s_recovery_deadline_us = 0;
    }
    xSemaphoreGive(s_output_lock);
}

static bool lock_request_valid(const keyvalet_hardware_profile_t *profile,
                               keyvalet_lock_id_t lock)
{
    return profile != NULL && profile == s_profile && s_output_lock != NULL &&
           s_solenoid_timer != NULL && lock < KEYVALET_LOCK_COUNT &&
           profile->lock_gpio[lock] != GPIO_NUM_NC;
}

static esp_err_t start_lock_pulse_locked(
    const keyvalet_hardware_profile_t *profile, keyvalet_lock_id_t lock)
{
#if defined(CONFIG_KEYVALET_RECOVERY_ONLY)
    (void)profile; (void)lock;
    return ESP_ERR_NOT_ALLOWED;
#else
    esp_err_t result = force_solenoids_inactive_locked(profile);
    if (result == ESP_OK)
        result = gpio_set_level(
            profile->lock_gpio[lock], output_level(profile->solenoid_active_high, true));
    if (result == ESP_OK)
        result = esp_timer_start_once(s_solenoid_timer,
                                      profile->solenoid_pulse_ms * 1000ULL);
    if (result != ESP_OK) {
        (void)force_solenoids_inactive_locked(profile);
        s_safe_outputs_ready = false;
        keyvalet_lock_arbiter_fault(&s_arbiter);
    }
    return result;
#endif
}

esp_err_t keyvalet_lock_pulse(const keyvalet_hardware_profile_t *profile,
                             keyvalet_lock_id_t lock)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    /* Operational M6 uses only the controller's authorized reservation path. */
    (void)profile;(void)lock;return ESP_ERR_NOT_ALLOWED;
#endif
    if (!lock_request_valid(profile, lock)) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    if (s_maintenance || !s_safe_outputs_ready || !keyvalet_lock_arbiter_request(&s_arbiter, lock)) {
        xSemaphoreGive(s_output_lock);
        return ESP_ERR_INVALID_STATE;
    }
    s_pulse_reference=0;
    const esp_err_t result = start_lock_pulse_locked(profile, lock);
    keyvalet_journal_post(result==ESP_OK?KEYVALET_EVENT_ACTUATOR_STARTED:KEYVALET_EVENT_ACTUATOR_FAILED,0,lock+1,0,result==ESP_OK?profile->solenoid_pulse_ms:1);
    xSemaphoreGive(s_output_lock);
    return result;
}

esp_err_t keyvalet_lock_reserve(const keyvalet_hardware_profile_t *profile,
                               keyvalet_lock_id_t lock)
{
#if defined(CONFIG_KEYVALET_RECOVERY_ONLY)
    (void)profile; (void)lock; return ESP_ERR_NOT_ALLOWED;
#endif
    if (!lock_request_valid(profile, lock)) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    const bool reserved = !s_maintenance && s_safe_outputs_ready &&
                          keyvalet_lock_arbiter_reserve(&s_arbiter, lock);
    xSemaphoreGive(s_output_lock);
    return reserved ? ESP_OK : ESP_ERR_INVALID_STATE;
}

esp_err_t keyvalet_lock_pulse_reserved(
    const keyvalet_hardware_profile_t *profile, keyvalet_lock_id_t lock)
{ return keyvalet_lock_pulse_reserved_reference(profile,lock,0); }
esp_err_t keyvalet_lock_pulse_reserved_reference(
    const keyvalet_hardware_profile_t *profile,keyvalet_lock_id_t lock,uint32_t reference)
{
    if (!lock_request_valid(profile, lock)) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    if (s_maintenance || !s_safe_outputs_ready ||
        !keyvalet_lock_arbiter_start_reserved(&s_arbiter, lock)) {
        xSemaphoreGive(s_output_lock);
        return ESP_ERR_INVALID_STATE;
    }
    s_pulse_reference=reference;
    const esp_err_t result = start_lock_pulse_locked(profile, lock);
    keyvalet_journal_post(result==ESP_OK?KEYVALET_EVENT_ACTUATOR_STARTED:KEYVALET_EVENT_ACTUATOR_FAILED,0,lock+1,reference,result==ESP_OK?profile->solenoid_pulse_ms:1);
    xSemaphoreGive(s_output_lock);
    return result;
}

esp_err_t keyvalet_lock_cancel_reservation(
    const keyvalet_hardware_profile_t *profile, keyvalet_lock_id_t lock)
{
    if (!lock_request_valid(profile, lock)) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_output_lock, portMAX_DELAY);
    const bool cancelled =
        keyvalet_lock_arbiter_cancel_reservation(&s_arbiter, lock);
    xSemaphoreGive(s_output_lock);
    return cancelled ? ESP_OK : ESP_ERR_INVALID_STATE;
}

static esp_err_t lock_status(keyvalet_lock_status_t *status,TickType_t wait)
{
    if (status == NULL || s_output_lock == NULL) return ESP_ERR_INVALID_STATE;
    if(xSemaphoreTake(s_output_lock,wait)!=pdTRUE)return ESP_ERR_INVALID_STATE;
    status->phase = s_arbiter.phase;
    status->selected = s_arbiter.selected;
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index)
        status->active[index] = s_arbiter.phase == KEYVALET_LOCK_PHASE_ACTIVE &&
                                s_arbiter.selected == index;
    const int64_t remaining_us = s_recovery_deadline_us - esp_timer_get_time();
    status->recovery_remaining_ms =
        s_arbiter.phase == KEYVALET_LOCK_PHASE_RECOVERY && remaining_us > 0
            ? (uint32_t)((remaining_us + 999) / 1000) : 0;
    xSemaphoreGive(s_output_lock);
    return ESP_OK;
}
esp_err_t keyvalet_lock_status_get(keyvalet_lock_status_t *status)
{return lock_status(status,portMAX_DELAY);}
esp_err_t keyvalet_lock_status_try_get(keyvalet_lock_status_t *status)
{return lock_status(status,0);}

esp_err_t keyvalet_sensor_configure(const keyvalet_hardware_profile_t *profile,
                                   keyvalet_sensor_id_t sensor)
{
    if (profile == NULL || sensor >= KEYVALET_SENSOR_COUNT) {
        return ESP_ERR_INVALID_ARG;
    }
    const gpio_config_t config = {
        .pin_bit_mask = 1ULL << profile->sensor_gpio[sensor],
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = profile->sensor_internal_pullup[sensor]
                          ? GPIO_PULLUP_ENABLE
                          : GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    return gpio_config(&config);
}

esp_err_t keyvalet_hardware_io_init(const keyvalet_hardware_profile_t *profile)
{
    if (profile == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_output_lock != NULL ||
        profile->lock_gpio[KEYVALET_LOCK_1] == GPIO_NUM_NC ||
        profile->lock_gpio[KEYVALET_LOCK_2] == GPIO_NUM_NC ||
        profile->lock_gpio[KEYVALET_LOCK_1] == profile->lock_gpio[KEYVALET_LOCK_2]) {
        return ESP_ERR_INVALID_STATE;
    }

    s_output_lock = xSemaphoreCreateMutex();
    if (s_output_lock == NULL) {
        return ESP_ERR_NO_MEM;
    }
    s_profile = profile;
    s_safe_outputs_ready = false;
    keyvalet_lock_arbiter_init(&s_arbiter);

    // Preload every lock latch before enabling either output driver.
    ESP_RETURN_ON_ERROR(preload_solenoids_inactive(profile), "hardware_io",
                        "Unable to preload lock outputs");

    uint64_t lock_mask = 0;
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index)
        lock_mask |= 1ULL << profile->lock_gpio[index];
    const gpio_config_t solenoid_config = {
        .pin_bit_mask = lock_mask,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&solenoid_config), "hardware_io",
                        "Unable to configure lock outputs");
    ESP_RETURN_ON_ERROR(force_solenoids_inactive_locked(profile), "hardware_io",
                        "Unable to hold lock outputs inactive");

    const esp_timer_create_args_t solenoid_timer_config = {
        .callback = solenoid_timer_callback,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "solenoid_off",
        .skip_unhandled_events = true,
    };
    ESP_RETURN_ON_ERROR(esp_timer_create(&solenoid_timer_config, &s_solenoid_timer),
                        "hardware_io", "Unable to create solenoid timer");

    ESP_RETURN_ON_ERROR(gpio_set_level(profile->status_led_gpio,
                                       output_level(profile->status_led_active_high, false)),
                        "hardware_io", "Unable to preload status LED output");
    const gpio_config_t led_config = {
        .pin_bit_mask = 1ULL << profile->status_led_gpio,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&led_config), "hardware_io",
                        "Unable to configure status LED output");
    const ledc_timer_config_t led_timer = {
        .speed_mode = LEDC_LOW_SPEED_MODE, .duty_resolution = LEDC_TIMER_8_BIT,
        .timer_num = LEDC_TIMER_1, .freq_hz = 4000, .clk_cfg = LEDC_USE_XTAL_CLK,
    };
    ESP_RETURN_ON_ERROR(ledc_timer_config(&led_timer), "hardware_io", "LED PWM timer");
    const ledc_channel_config_t led_channel = {
        .gpio_num = profile->status_led_gpio, .speed_mode = LEDC_LOW_SPEED_MODE,
        .channel = LEDC_CHANNEL_1, .timer_sel = LEDC_TIMER_1,
        .duty = 0, .flags.output_invert = !profile->status_led_active_high,
    };
    ESP_RETURN_ON_ERROR(ledc_channel_config(&led_channel), "hardware_io", "LED PWM channel");
    ESP_RETURN_ON_ERROR(keyvalet_status_led_set(profile, false), "hardware_io",
                        "Unable to hold status LED inactive");

    const gpio_config_t input_config = {
        .pin_bit_mask = 1ULL << profile->button_gpio,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = profile->button_internal_pullup
                          ? GPIO_PULLUP_ENABLE
                          : GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&input_config), "hardware_io",
                        "Unable to configure button input");
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index) {
        ESP_RETURN_ON_ERROR(keyvalet_sensor_configure(profile, index),
                            "hardware_io", "Unable to configure sensor input");
    }

    s_safe_outputs_ready = true;
    return ESP_OK;
}

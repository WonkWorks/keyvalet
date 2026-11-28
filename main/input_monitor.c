#include "input_monitor.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include "sdkconfig.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sensor_debounce.h"

static const char *TAG = "inputs";

typedef struct {
    gpio_num_t gpio;
    keyvalet_sensor_debounce_t debounce;
} debounced_input_t;

static const keyvalet_hardware_profile_t *s_profile;
static keyvalet_input_callbacks_t s_callbacks;
static atomic_uint s_channel_policy;
uint32_t keyvalet_input_monitor_set_channels(uint8_t mask)
{
    unsigned old=atomic_load(&s_channel_policy);
    /* Called only by the controller's serialized configuration writer. */
    unsigned generation=(old>>4)+1;
    if(generation>=0x0fffffffU)mask=0; /* fail closed before token reuse */
    if(generation>0x0fffffffU)generation=0x0fffffffU;
    unsigned policy=(generation<<4)|(mask&15U);atomic_store(&s_channel_policy,policy);return policy;
}

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static bool debounce_sample(debounced_input_t *input, int64_t sample_time_ms,
                            uint32_t debounce_ms)
{
    return keyvalet_sensor_debounce_sample(
        &input->debounce, gpio_get_level(input->gpio), sample_time_ms, debounce_ms);
}

static void report_button_change(int level)
{
    const bool is_pressed = (level == 0) == s_profile->button_active_low;
    ESP_LOGI(TAG, "Physical button changed: %s", is_pressed ? "PRESSED" : "RELEASED");
    s_callbacks.button_state(is_pressed, false);
}

static void report_sensor_change(keyvalet_sensor_id_t sensor, int level, bool initial,uint32_t generation)
{
    const bool is_open = (level != 0) == s_profile->sensor_open_high;
    ESP_LOGI(TAG, "sensor_%u changed: %s", (unsigned)sensor + 1U,
             is_open ? "OPEN" : "CLOSED");
    if(s_callbacks.sensor_observed)s_callbacks.sensor_observed(sensor,is_open,initial,generation);
    else s_callbacks.sensor_state(sensor, is_open, initial);
}

static void input_monitor_task(void *context)
{
    const keyvalet_hardware_profile_t *profile = context;
    const int64_t initial_time_ms = now_ms();
    debounced_input_t button = {
        .gpio = profile->button_gpio,
    };
    keyvalet_sensor_debounce_init(&button.debounce,
                                  gpio_get_level(profile->button_gpio),
                                  initial_time_ms);

    const bool button_pressed =
        (button.debounce.stable_level == 0) == profile->button_active_low;
    ESP_LOGI(TAG, "Physical button initial observed state: %s",
             button_pressed ? "PRESSED" : "RELEASED");
    s_callbacks.button_state(button_pressed, true);

    debounced_input_t sensors[KEYVALET_SENSOR_COUNT] = {0};
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index) {
        sensors[index].gpio = profile->sensor_gpio[index];
        keyvalet_sensor_debounce_init(
            &sensors[index].debounce, gpio_get_level(sensors[index].gpio),
            initial_time_ms);
#ifndef CONFIG_KEYVALET_FOUNDATION
        report_sensor_change(index, sensors[index].debounce.stable_level, true,0);
#endif
    }
#ifdef CONFIG_KEYVALET_FOUNDATION
    unsigned previous=0;bool baseline[KEYVALET_SENSOR_COUNT]={0};
#endif

    while (true) {
        const int64_t sample_time_ms = now_ms();
        if (debounce_sample(&button, sample_time_ms, profile->input_debounce_ms))
            report_button_change(button.debounce.stable_level);
        for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index) {
#ifdef CONFIG_KEYVALET_FOUNDATION
            unsigned policy=atomic_load(&s_channel_policy);
            if(policy!=previous){
                for(unsigned i=0;i<KEYVALET_SENSOR_COUNT;i++){
                    keyvalet_sensor_debounce_init(&sensors[i].debounce,gpio_get_level(sensors[i].gpio),sample_time_ms);
                    baseline[i]=false;
                }previous=policy;
            }
            if(!(policy&(1U<<index)))continue;
            bool changed=debounce_sample(&sensors[index],sample_time_ms,profile->input_debounce_ms);
            if(!baseline[index]){
                if(sample_time_ms-sensors[index].debounce.candidate_since_ms>=profile->input_debounce_ms){
                    baseline[index]=true;report_sensor_change(index,sensors[index].debounce.stable_level,true,policy);
                }
                continue;
            }
            if(changed)report_sensor_change(index,sensors[index].debounce.stable_level,false,policy);
#else
            if (debounce_sample(&sensors[index], sample_time_ms,
                                profile->input_debounce_ms)) {
                report_sensor_change(index,
                                     sensors[index].debounce.stable_level, false,0);
            }
#endif
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

esp_err_t keyvalet_input_monitor_start(const keyvalet_hardware_profile_t *profile,
                                       const keyvalet_input_callbacks_t *callbacks)
{
    if (profile == NULL || callbacks == NULL || callbacks->sensor_state == NULL ||
        callbacks->button_state == NULL ||
        s_profile != NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    s_profile = profile;
    s_callbacks = *callbacks;
    if (xTaskCreate(input_monitor_task, "input_monitor", 3072, (void *)profile, 5, NULL) != pdPASS) {
        s_profile = NULL;
        return ESP_ERR_NO_MEM;
    }

    return ESP_OK;
}

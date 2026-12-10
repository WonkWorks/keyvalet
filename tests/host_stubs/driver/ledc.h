#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"
typedef int ledc_mode_t;
typedef int ledc_timer_t;
typedef int ledc_channel_t;
enum { LEDC_LOW_SPEED_MODE, LEDC_TIMER_0=0, LEDC_TIMER_1=1,
       LEDC_CHANNEL_0=0, LEDC_CHANNEL_1=1, LEDC_TIMER_8_BIT=8,
       LEDC_USE_XTAL_CLK=2, LEDC_AUTO_CLK=0, LEDC_INTR_DISABLE=0,
       LEDC_SLEEP_MODE_NO_ALIVE_NO_PD=0 };
typedef struct {int speed_mode,duty_resolution,timer_num,freq_hz,clk_cfg;bool deconfigure;} ledc_timer_config_t;
typedef struct {int gpio_num,speed_mode,channel,intr_type,timer_sel;uint32_t duty,hpoint;
    int sleep_mode;struct {unsigned output_invert;} flags;} ledc_channel_config_t;
#ifdef KEYVALET_TEST_LEDC_EXTERN
esp_err_t ledc_timer_config(const ledc_timer_config_t *c);
esp_err_t ledc_channel_config(const ledc_channel_config_t *c);
esp_err_t ledc_set_freq(ledc_mode_t m,ledc_timer_t t,uint32_t f);
esp_err_t ledc_set_duty(ledc_mode_t m,ledc_channel_t c,uint32_t d);
esp_err_t ledc_update_duty(ledc_mode_t m,ledc_channel_t c);
esp_err_t ledc_stop(ledc_mode_t m,ledc_channel_t c,uint32_t d);
#else
static inline esp_err_t ledc_timer_config(const ledc_timer_config_t *c){(void)c;return ESP_OK;}
static inline esp_err_t ledc_channel_config(const ledc_channel_config_t *c){(void)c;return ESP_OK;}
static inline esp_err_t ledc_set_freq(ledc_mode_t m,ledc_timer_t t,uint32_t f){(void)m;(void)t;(void)f;return ESP_OK;}
static inline esp_err_t ledc_set_duty(ledc_mode_t m,ledc_channel_t c,uint32_t d){(void)m;(void)c;(void)d;return ESP_OK;}
static inline esp_err_t ledc_update_duty(ledc_mode_t m,ledc_channel_t c){(void)m;(void)c;return ESP_OK;}
static inline esp_err_t ledc_stop(ledc_mode_t m,ledc_channel_t c,uint32_t d){(void)m;(void)c;(void)d;return ESP_OK;}
#endif

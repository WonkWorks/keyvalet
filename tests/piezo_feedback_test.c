#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hardware_io.h"
#include "piezo.h"
#include "driver/ledc.h"
#include "esp_timer.h"
#include "freertos/semphr.h"

static int64_t now=1000000;
typedef struct {esp_timer_create_args_t args;int64_t due;} timer_tst;
static timer_tst timers[2];static unsigned timer_count;
static unsigned frequencies[4],duties[6],bindings[6],pins[6],clocks[4];
static unsigned gpio[32],completions;
static SemaphoreHandle_t mutexes[2];static unsigned mutex_count;
SemaphoreHandle_t xSemaphoreCreateMutex(void){
    SemaphoreHandle_t m=malloc(sizeof(*m));assert(m&&!pthread_mutex_init(m,NULL));
    assert(mutex_count<2);mutexes[mutex_count++]=m;return m;
}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned timeout){return !(timeout?pthread_mutex_lock(m):pthread_mutex_trylock(m));}
int xSemaphoreGive(SemaphoreHandle_t m){return !pthread_mutex_unlock(m);}
int64_t esp_timer_get_time(void){return now;}
esp_err_t esp_timer_create(const esp_timer_create_args_t *args,esp_timer_handle_t *h){
    assert(timer_count<2);timers[timer_count].args=*args;*h=&timers[timer_count++];return ESP_OK;
}
esp_err_t esp_timer_start_once(esp_timer_handle_t h,uint64_t us){
    timer_tst *t=h;if(t->due)return ESP_ERR_INVALID_STATE;t->due=now+us;return ESP_OK;
}
esp_err_t esp_timer_stop(esp_timer_handle_t h){timer_tst *t=h;t->due=0;return ESP_OK;}
static void advance(unsigned ms){
    int64_t target=now+ms*1000LL;
    for(;;){timer_tst *next=NULL;
        for(unsigned i=0;i<timer_count;i++)
            if(timers[i].due&&timers[i].due<=target&&(!next||timers[i].due<next->due))next=&timers[i];
        if(!next)break;
        now=next->due;next->due=0;next->args.callback(next->args.arg);
    }now=target;
}
void vTaskDelay(unsigned ticks){advance(ticks);}
esp_err_t gpio_config(const gpio_config_t *c){(void)c;return ESP_OK;}
esp_err_t gpio_set_level(gpio_num_t pin,uint32_t value){gpio[pin]=value;return ESP_OK;}
esp_err_t ledc_timer_config(const ledc_timer_config_t *c){frequencies[c->timer_num]=c->freq_hz;clocks[c->timer_num]=c->clk_cfg;return ESP_OK;}
esp_err_t ledc_channel_config(const ledc_channel_config_t *c){bindings[c->channel]=c->timer_sel;pins[c->channel]=c->gpio_num;duties[c->channel]=c->duty;return ESP_OK;}
esp_err_t ledc_set_freq(ledc_mode_t m,ledc_timer_t t,uint32_t f){(void)m;frequencies[t]=f;return ESP_OK;}
esp_err_t ledc_set_duty(ledc_mode_t m,ledc_channel_t c,uint32_t d){(void)m;duties[c]=d;return ESP_OK;}
esp_err_t ledc_update_duty(ledc_mode_t m,ledc_channel_t c){(void)m;(void)c;return ESP_OK;}
esp_err_t ledc_stop(ledc_mode_t m,ledc_channel_t c,uint32_t d){(void)m;duties[c]=d;return ESP_OK;}
static void completed(keyvalet_piezo_activity_t a,void *context){(void)a;(void)context;completions++;}
int main(void){
    const keyvalet_hardware_profile_t p={.lock_gpio={10,3},.status_led_gpio=4,.piezo_gpio=11,
        .status_led_active_high=true,.solenoid_active_high=true,.solenoid_pulse_ms=350,
        .startup_tone_1_hz=2600,.startup_tone_1_ms=70,.startup_tone_gap_ms=25,
        .startup_tone_2_hz=3400,.startup_tone_2_ms=90,.alarm_tone_hz=2200,
        .alarm_tone_ms=200,.alarm_tone_gap_ms=150,.hold_tone_hz=1000,.hold_tone_ms=120};
    assert(keyvalet_hardware_io_init(&p)==ESP_OK);
    assert(keyvalet_piezo_init(&p)==ESP_OK);
    assert(bindings[0]==0&&bindings[1]==1&&pins[0]==11&&pins[1]==4);
    assert(clocks[0]==LEDC_USE_XTAL_CLK&&clocks[1]==LEDC_USE_XTAL_CLK);
    assert(xSemaphoreTake(mutexes[0],1));
    keyvalet_status_led_confirm(KV_LED_CONFIRM_WAITING,60000);
    keyvalet_status_led_tick(); /* output busy: publication/rendering must not wait */
    xSemaphoreGive(mutexes[0]);keyvalet_status_led_tick();assert(duties[1]==8);
    keyvalet_status_led_confirm(KV_LED_CONFIRM_NONE,0);keyvalet_status_led_tick();
    assert(keyvalet_piezo_play_startup(KEYVALET_PIEZO_STARTUP,completed,NULL)==ESP_OK);
    assert(frequencies[0]==2600&&duties[0]==128);
    assert(keyvalet_piezo_play_wifi_connected()!=ESP_OK); /* preserve startup */
    advance(70);assert(!duties[0]);advance(25);assert(frequencies[0]==3400);
    advance(90);assert(completions==1&&!duties[0]);
    assert(keyvalet_piezo_play_wifi_connected()==ESP_OK&&frequencies[0]==1800);
    advance(65);assert(!keyvalet_piezo_is_active());
    assert(keyvalet_piezo_play_wifi_connected()==ESP_OK&&!keyvalet_piezo_is_active());
    keyvalet_status_led_confirm(KV_LED_CONFIRM_WAITING,60000);
    advance(900);assert(keyvalet_status_led_set_automatic(&p,false)==ESP_OK&&duties[1]==180);
    keyvalet_piezo_note_unlock();keyvalet_piezo_service();
    assert(keyvalet_piezo_activity()==KEYVALET_PIEZO_UNLOCK&&frequencies[0]==2400);
    assert(frequencies[1]==4000&&duties[1]==180);
    advance(45);assert(!duties[0]);advance(45);assert(frequencies[0]==2800);
    assert(keyvalet_piezo_play_hold_indication()==ESP_OK); /* confirmation > unlock */
    timers[1].args.callback(timers[1].args.arg); /* stale preemption callback */
    assert(keyvalet_piezo_activity()==KEYVALET_PIEZO_HOLD_INDICATION&&frequencies[0]==1000);
    assert(keyvalet_piezo_play_alarm_chirp()==ESP_OK);
    assert(keyvalet_piezo_play_urgent_alarm()==ESP_OK);
    assert(keyvalet_piezo_play_hold_indication()!=ESP_OK);
    assert(keyvalet_piezo_play_alarm_chirp()!=ESP_OK);
    keyvalet_status_led_alarm(true);assert(duties[1]==255);
    bool on;assert(keyvalet_status_led_toggle(&p,&on)==ESP_OK&&on);
    advance(100);keyvalet_status_led_set_automatic(&p,true);assert(duties[1]==0);
    advance(360);assert(!keyvalet_piezo_is_active());
    keyvalet_piezo_note_unlock();advance(101);keyvalet_piezo_service();assert(!keyvalet_piezo_is_active());
    /* No sharing the esp_timer task's blocking mutex wait. */
    assert(keyvalet_piezo_play_hold_indication()==ESP_OK);
    assert(xSemaphoreTake(mutexes[1],1));advance(120);
    assert(timers[1].due==now+1000);xSemaphoreGive(mutexes[1]);advance(1);
    assert(!keyvalet_piezo_is_active());
    assert(keyvalet_piezo_play_pairing_accepted()==ESP_OK&&frequencies[0]==1500);
    advance(150);assert(frequencies[0]==2000);advance(100);advance(60);assert(frequencies[0]==2100);
    advance(220);assert(!keyvalet_piezo_is_active());
    keyvalet_status_led_confirm(KV_LED_CONFIRM_NONE,0);keyvalet_status_led_alarm(false);
    advance(1001);keyvalet_status_led_set_automatic(&p,false);assert(!duties[1]);
    assert(!gpio[10]&&!gpio[3]);
    puts("actual PWM/piezo: independent timers/clock, startup, once/boot Wi-Fi, priority, unlock overlap, no timer-task wait, diagnostic expiry passed");
}

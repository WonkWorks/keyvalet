#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include "../main/input_monitor.c"
static jmp_buf done;static unsigned ticks,count;static int reed;
static void (*task_entry)(void *);static void *task_argument;
static struct {bool open,initial;unsigned tick;} observed[8];
int64_t esp_timer_get_time(void){return (int64_t)ticks*10000;}
int gpio_get_level(gpio_num_t gpio){return gpio==6?reed:1;}
int xTaskCreate(void (*task)(void*),const char *name,unsigned stack,void *arg,unsigned priority,void *handle){(void)name;(void)stack;(void)priority;(void)handle;task_entry=task;task_argument=arg;return pdPASS;}
void vTaskDelay(unsigned t){(void)t;ticks++;
    if(ticks==8)reed=1;
    if(ticks==14)keyvalet_input_monitor_set_channels(0);
    if(ticks==18)keyvalet_input_monitor_set_channels(1);
    if(ticks==28)reed=0;
    if(ticks==40)longjmp(done,1);
}
static void sensor(keyvalet_sensor_id_t s,bool open,bool initial){assert(s==0&&count<8);observed[count].open=open;observed[count].initial=initial;observed[count++].tick=ticks;}
static void button(bool down,bool initial){(void)down;(void)initial;}
int main(void){
    const keyvalet_hardware_profile_t p={.sensor_gpio={6,7,18,19},.button_gpio=2,.sensor_open_high=true,.input_debounce_ms=30};
    const keyvalet_input_callbacks_t callbacks={.sensor_state=sensor,.button_state=button};
    keyvalet_input_monitor_set_channels(1);assert(keyvalet_input_monitor_start(&p,&callbacks)==ESP_OK);
    if(!setjmp(done))task_entry(task_argument);
    assert(count==4);assert(!observed[0].open&&observed[0].initial&&observed[0].tick==3);
    assert(observed[1].open&&!observed[1].initial&&observed[1].tick==11);
    assert(observed[2].open&&observed[2].initial&&observed[2].tick==21);
    assert(!observed[3].open&&!observed[3].initial&&observed[3].tick==31);
    puts("M6 inputs: actual task, disabled channels, debounced initial/re-enable baselines and real transitions passed");return 0;
}

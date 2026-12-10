#include <assert.h>
#include <stdio.h>
#include "led_feedback.h"
#include "connectivity_state.h"

int main(void)
{
    keyvalet_led_feedback_t s = {0};
    assert(keyvalet_led_brightness(&s,0,false,false)==0);
    assert(keyvalet_led_brightness(&s,0,false,true)==255);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_WAITING,1000,60000);
    assert(keyvalet_led_brightness(&s,1000,false,true)==8);
    assert(keyvalet_led_brightness(&s,1900,false,false)==180);
    assert(keyvalet_led_brightness(&s,2800,false,false)==8);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_SUCCESS,6000,600);
    for(unsigned i=0;i<6;i++)
        assert(keyvalet_led_brightness(&s,6000+i*100,false,false)==(i%2?0:255));
    assert(keyvalet_led_brightness(&s,6600,false,true)==255);
    assert(s.confirmation==KV_LED_CONFIRM_NONE);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_WAITING,7000,60000);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_NONE,7100,0);
    assert(keyvalet_led_brightness(&s,7100,false,false)==0);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_WAITING,8000,60000);
    assert(keyvalet_led_brightness(&s,68000,false,false)==0);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_SUCCESS,68000,600);
    assert(s.confirmation==KV_LED_CONFIRM_NONE);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_WAITING,70000,60000);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_SUCCESS,75000,600);
    assert(keyvalet_led_brightness(&s,75001,true,false)==255);
    assert(s.confirmation==KV_LED_CONFIRM_NONE);
    assert(keyvalet_led_brightness(&s,75101,true,true)==0);
    assert(keyvalet_led_brightness(&s,75201,true,false)==255);
    assert(keyvalet_led_brightness(&s,75301,true,true)==0);
    assert(keyvalet_led_brightness(&s,75401,true,false)==255);
    assert(keyvalet_led_brightness(&s,75601,true,true)==0);
    assert(keyvalet_led_brightness(&s,76801,true,false)==255);
    assert(keyvalet_led_brightness(&s,76802,false,false)==0);
    keyvalet_led_confirmation(&s,KV_LED_CONFIRM_WAITING,UINT32_MAX-100,1000);
    assert(keyvalet_led_brightness(&s,898,false,false)!=0);
    assert(keyvalet_led_brightness(&s,899,false,false)==0);
    assert(keyvalet_connectivity_led_on(true,true,true,1,7));
    assert(!keyvalet_connectivity_led_on(true,true,true,0,0));
    assert(!keyvalet_connectivity_led_on(false,false,false,0,0));
    assert(keyvalet_connectivity_led_on(false,false,true,0,0));
    assert(!keyvalet_connectivity_led_on(false,true,true,0,4));
    puts("LED feedback: priorities, pulses, expiry/cancel, alarm preemption, wrap and READY semantics passed");
}

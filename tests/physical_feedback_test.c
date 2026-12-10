/* Actual physical gate; no USB, credentials, or device calls. */
#include <assert.h>
#include <stdio.h>
#include "admin_usb.h"
#include "hardware_io.h"
#include "esp_timer.h"
static int64_t now_us=1000000;
static keyvalet_led_feedback_t led;
int64_t esp_timer_get_time(void){return now_us;}
void keyvalet_status_led_confirm(keyvalet_led_confirmation_t state,uint32_t lifetime)
{keyvalet_led_confirmation(&led,state,(uint32_t)(now_us/1000),lifetime);}
int main(void)
{
    unsigned holds[]={4999,5000,9999,10000};
    for(unsigned i=0;i<4;i++) {
        now_us+=20000000;
        assert(keyvalet_admin_usb_bootstrap_arm());
        assert(led.confirmation==KV_LED_CONFIRM_WAITING);
        now_us+=(int64_t)holds[i]*1000;
        keyvalet_admin_usb_button_release(holds[i]);
        bool valid=holds[i]>=5000&&holds[i]<10000;
        assert((led.confirmation==KV_LED_CONFIRM_SUCCESS)==valid);
        assert(keyvalet_admin_usb_bootstrap_consume()==valid);
        keyvalet_admin_usb_bootstrap_cancel();
        if(valid)assert(led.confirmation==KV_LED_CONFIRM_SUCCESS);
        now_us+=600000;keyvalet_led_brightness(&led,now_us/1000,false,false);
        assert(led.confirmation==KV_LED_CONFIRM_NONE);
    }
    assert(keyvalet_admin_usb_bootstrap_arm());
    now_us+=4000000;keyvalet_admin_usb_button_release(5000); /* preheld */
    assert(led.confirmation!=KV_LED_CONFIRM_SUCCESS);
    assert(!keyvalet_admin_usb_bootstrap_consume());
    assert(keyvalet_admin_usb_bootstrap_arm());
    now_us+=5000000;keyvalet_admin_usb_button_release(5000);
    now_us+=15000001;assert(!keyvalet_admin_usb_bootstrap_consume());
    assert(led.confirmation==KV_LED_CONFIRM_NONE);
    assert(keyvalet_admin_usb_bootstrap_arm());now_us+=60000000;
    assert(keyvalet_led_brightness(&led,now_us/1000,false,false)==0);
    keyvalet_admin_usb_bootstrap_cancel();
    assert(keyvalet_admin_usb_bootstrap_arm());now_us+=5000000;
    keyvalet_admin_usb_button_release(5000);assert(led.confirmation==KV_LED_CONFIRM_SUCCESS);
    keyvalet_admin_usb_bootstrap_cancel();assert(led.confirmation==KV_LED_CONFIRM_NONE);
    puts("physical feedback: actual 4999/5000/9999/10000 gate, prehold, cancel and expiry passed");
}

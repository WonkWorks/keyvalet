/* Exercise the real restricted controller, not a second alarm implementation. */
#define main original_controller_main
#include "controller_configuration_test.c"
#undef main

bool keyvalet_settings_validate(const keyvalet_settings_t *s)
{return s&&s->schema_version==KEYVALET_SETTINGS_SCHEMA_VERSION&&s->revision&&s->default_door_open_timeout_s==90;}

int main(void)
{
    assert(keyvalet_hardware_io_init(&profile)==ESP_OK);
    ack_fail=true; /* Any accidental NVS persistence would fail this fixture. */
    assert(keyvalet_device_controller_start_release(&profile,&configuration)==ESP_OK);
    assert(!ack_present&&!s_alarm_ack.healthy&&s_release_only);
    state(0,true,true);update_timers(now_ms());
    assert(s_status.sensor_alarm_active[0]&&urgent_count==1&&keyvalet_status_led_is_on());
    button_state(true,false,now_ms());advance(1000);button_state(false,false,now_ms());
    assert(!s_status.sensor_alarm_silenced[0]&&!ack_present);
    button_state(true,false,now_ms());advance(6000);update_timers(now_ms());button_state(false,false,now_ms());
    assert(!s_status.sensor_alarm_silenced[0]&&!ack_present);
    button_state(true,false,now_ms());advance(11000);update_timers(now_ms());button_state(false,false,now_ms());
    assert(!s_status.sensor_alarm_silenced[0]&&!ack_present); /* No esp_restart (fixture aborts). */
    state(0,false,false);advance(6000);update_timers(now_ms());
    assert(!s_status.sensor_alarm_active[0]&&!ack_present);
    state(0,true,false);update_timers(now_ms());assert(s_status.sensor_alarm_active[0]);
    assert(keyvalet_device_unlock_reserve(0,true,5,60)!=ESP_OK);
    assert(keyvalet_device_unlock_commit(0)!=ESP_OK&&!gpio[10]&&!gpio[3]);
    puts("release feedback: actual startup-open/LED/piezo, no ACK NVS/pairing/restart, no actuation passed");
    return 0;
}

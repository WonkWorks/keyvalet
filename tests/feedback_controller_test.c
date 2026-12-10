#define main old_controller_main
#include "controller_configuration_test.c"
#undef main
extern keyvalet_journal_record_t test_telemetry[1024];
extern unsigned test_telemetry_count;
static unsigned facts(keyvalet_event_type_t type,unsigned sensor)
{unsigned count=0;for(unsigned i=0;i<test_telemetry_count;i++)if(test_telemetry[i].type==type&&test_telemetry[i].detail==sensor)count++;return count;}

int main(void)
{
    assert(keyvalet_hardware_io_init(&profile)==ESP_OK);
    assert(keyvalet_device_controller_start(&profile)==ESP_OK);
    state(0,true,true); /* No reboot-based quiet baseline. */
    update_timers(now_ms());
    assert(s_status.sensor_alarm_active[0] && urgent_count==1);
    assert(facts(KEYVALET_EVENT_SENSOR_BASELINE,1)==1);
    assert(facts(KEYVALET_EVENT_ALARM_STARTED,1)==1);
    state(0,true,true);assert(facts(KEYVALET_EVENT_ALARM_STARTED,1)==1);
    unsigned windows[]={45000,30000,15000};
    for(unsigned i=0;i<3;i++) {
        silence_alarms(now_ms());
        assert(s_status.sensor_alarm_active[0] && s_status.sensor_alarm_silenced[0]);
        assert(s_sensor_silence_deadline[0]==now_ms()+windows[i]);
        int64_t deadline=s_sensor_silence_deadline[0];
        assert(facts(KEYVALET_EVENT_ALARM_ACK_GRANTED,1)==i+1);
        unsigned telemetry_before=test_telemetry_count;
        silence_alarms(now_ms());
        assert(test_telemetry_count==telemetry_before);
        assert(s_sensor_silence_deadline[0]==deadline && s_alarm_ack.used[0]==i+1);
        if(i==0) {
            update_timers(now_ms());
            assert(keyvalet_status_led_is_on()); /* audio silence is not LED silence */
            unsigned before=urgent_count;
            sensor_only_state(KEYVALET_SENSOR_3,true,false,now_ms());
            update_timers(now_ms());assert(!s_status.sensor_alarm_silenced[2]&&urgent_count==before+1);
            sensor_only_state(KEYVALET_SENSOR_3,false,false,now_ms());
        }
        advance(windows[i]); update_timers(now_ms());
        assert(!s_status.sensor_alarm_silenced[0]);
    }
    silence_alarms(now_ms()); assert(!s_status.sensor_alarm_silenced[0]);
    assert(facts(KEYVALET_EVENT_ALARM_ACK_GRANTED,1)==3);
    assert(facts(KEYVALET_EVENT_ALARM_ACK_EXHAUSTED,1)==1);
    for(unsigned i=0;i<test_telemetry_count;i++)if(test_telemetry[i].type==KEYVALET_EVENT_ALARM_ACK_GRANTED&&test_telemetry[i].detail==1){
        unsigned value=(unsigned)test_telemetry[i].metadata[8]|((unsigned)test_telemetry[i].metadata[11]<<24);
        assert((value&0xffffff)==(value>>24==1?45:value>>24==2?30:15));
    }
    keyvalet_alarm_ack_t reboot;
    assert(keyvalet_alarm_ack_init(&reboot)==ESP_OK && reboot.used[0]==3);
    assert(!keyvalet_alarm_ack_take(&reboot,0));
    state(0,false,false);advance(4999);update_timers(now_ms());
    assert(s_alarm_ack.used[0]==3);
    state(0,true,false);assert(s_alarm_ack.used[0]==3);
    state(0,false,false);pending_inputs=1;advance(5000);update_timers(now_ms());
    assert(s_alarm_ack.used[0]==3); /* queued reopen cannot replenish early */
    pending_inputs=0;update_timers(now_ms());advance(4999);update_timers(now_ms());
    assert(s_alarm_ack.used[0]==3);
    advance(1);update_timers(now_ms());
    assert(!s_alarm_ack.used[0]);
    assert(facts(KEYVALET_EVENT_ALARM_ACK_RESTORED,1)==1);
    assert(keyvalet_alarm_ack_init(&reboot)==ESP_OK && !reboot.used[0]);
    state(0,true,false);silence_alarms(now_ms());assert(s_alarm_ack.used[0]==1);
    assert(keyvalet_alarm_ack_init(&reboot)==ESP_OK && reboot.used[0]==1);
    /* Configuration cannot replenish counters. */
    configuration.sensor_monitoring_enabled[0]=false;apply();
    configuration.sensor_monitoring_enabled[0]=true;apply();
    assert(s_alarm_ack.used[0]==1);
    state(0,true,true);assert(s_status.sensor_alarm_active[0]);
    ack_fail=true;silence_alarms(now_ms());
    assert(!s_alarm_ack.healthy && !s_status.sensor_alarm_silenced[0]);
    assert(s_alarm_ack.used[0]==3);
    assert(facts(KEYVALET_EVENT_ALARM_ACK_STORAGE_FAULT,1)==1);
    unsigned faults=test_telemetry_count;silence_alarms(now_ms());assert(test_telemetry_count==faults);
    ack_fail=false;ack_blob[0]^=1;
    assert(keyvalet_alarm_ack_init(&reboot)!=ESP_OK && reboot.used[0]==3);
    /* No accepted pulse => no cue; successful real host GPIO start => one. */
    assert(!unlock_cues);
    assert(keyvalet_device_unlock_commit(0)!=ESP_OK && !unlock_cues);
    state(0,false,false);start(0,true,5);assert(unlock_cues==1);
    assert(keyvalet_device_unlock_commit(0)!=ESP_OK && unlock_cues==1);
    assert(facts(KEYVALET_EVENT_ACTUATOR_STARTED,1)==1);
    assert(!facts(KEYVALET_EVENT_ACTUATOR_COMPLETED,1));
    advance(350);assert(facts(KEYVALET_EVENT_ACTUATOR_COMPLETED,1)==1&&!gpio[10]);
    assert(facts(KEYVALET_EVENT_ALARM_CLEARED,1)>=1);
    state(1,false,true);sensor_only_state(2,false,true,now_ms());sensor_only_state(3,true,true,now_ms());
    for(unsigned sensor=1;sensor<=4;sensor++)assert(facts(KEYVALET_EVENT_SENSOR_BASELINE,sensor));
    sensor_only_state(3,false,false,now_ms());assert(facts(KEYVALET_EVENT_ALARM_CLEARED,4)==1);
    keyvalet_device_status_t snapshot;assert(keyvalet_device_status_get(&snapshot)==ESP_OK);
    assert(snapshot.outputs_known&&!snapshot.outputs.active[0]&&!snapshot.ack_healthy);
    assert(!snapshot.sensor_open[3]&&!snapshot.sensor_alarm_active[3]);
    assert(keyvalet_lock_flash_begin()==ESP_OK);
    assert(keyvalet_device_status_get(&snapshot)==ESP_OK&&!snapshot.outputs_known);
    keyvalet_lock_flash_end();
    puts("feedback controller: bounded durable per-sensor silence, reboot/corruption, episodes and actuator cue passed");
}

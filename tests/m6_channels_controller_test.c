/* Actual M6 controller policy with real host GPIO/arbiter. This test fixture's
 * settings_operational_allowed stub permits actuation so both policy gates are
 * exercised. Separate normal/recovery tests enforce production's hard inhibit. */
#define M6_CHANNEL_CONTROLLER_TEST 1
#define main legacy_main
#include "controller_configuration_test.c"
#undef main
static unsigned lost_queue,lost_append,policy,verified;
static keyvalet_lifecycle_t lc;
static bool confirmation_armed;
static uint32_t confirmation_held;
void keyvalet_admin_usb_button_release(uint32_t held){confirmation_held=held;}
bool keyvalet_admin_usb_physical_armed(void){return confirmation_armed;}
bool keyvalet_settings_healthy(void){return settings_health;}
bool keyvalet_time_get_utc(int64_t *utc){*utc=1800000000;return true;}
bool keyvalet_security_lifecycle_get(keyvalet_lifecycle_t *out){*out=lc;return true;}
uint32_t keyvalet_input_monitor_set_channels(uint8_t mask){return policy=((policy>>4)+1)*16+mask;}
void keyvalet_journal_capture_lost(bool queue){if(queue)lost_queue++;else lost_append++;}
esp_err_t keyvalet_journal_append_observed(keyvalet_event_type_t t,uint16_t f,uint32_t d,uint64_t ms,int64_t utc,bool valid,uint64_t revision,uint32_t value){
    esp_err_t e=keyvalet_journal_append(t,f,d);events[event_count-1].uptime_ms=ms;events[event_count-1].wall_time_s=valid?utc:0;events[event_count-1].metadata[0]=(uint8_t)revision;
    for(unsigned i=0;i<4;i++)events[event_count-1].metadata[8+i]=(uint8_t)(value>>(8*i));
    return e;
}
esp_err_t keyvalet_settings_commit_channels(const keyvalet_settings_t *s,keyvalet_settings_revision_t revision,keyvalet_settings_authorizer_t auth,void *context){
    if(revision!=configuration.revision||!auth||!auth(s,revision,context))return ESP_ERR_NOT_ALLOWED;
    configuration=*s;configuration.revision++;return ESP_OK;
}
static bool verify(const char *text,size_t n,const char sig[129],void *context){(void)sig;assert(n==strlen(text)&&strstr(text,"KEYVALET-CONFIG-V4\n")==text);if(context)verified++;return context!=NULL;}
static keyvalet_admin_operation_t operation(void){
    keyvalet_admin_operation_t op={.settings=configuration,.expected_revision=configuration.revision,.authority_epoch=1,.issued_at=1800000000,.expires_at=1800000060};
    strcpy(op.uid,lc.uid);memset(op.installation,'0',64);memset(op.lifecycle_epoch,'0',32);memset(op.authority_fingerprint,'0',64);memset(op.operation_id,'1',32);memset(op.nonce,'2',64);memset(op.signature,'3',128);op.settings.channels_approved=true;return op;
}
static void start_window(unsigned lock, uint32_t reference)
{
    assert(keyvalet_device_unlock_reserve(lock, true, 5, 60) == ESP_OK);
    assert(keyvalet_device_unlock_commit_reference(lock, reference) == ESP_OK);
    assert(gpio[profile.lock_gpio[lock]] && !gpio[profile.lock_gpio[1-lock]]);
    advance(349);
    assert(gpio[profile.lock_gpio[lock]]);
    advance(1);
    assert(!gpio[3] && !gpio[10]);
    advance(2000);
    assert(keyvalet_device_unlock_reserve(lock, false, 0, 60) != ESP_OK);
}

static void test_opening_windows(void)
{
    keyvalet_admin_operation_t op = operation();
    for (unsigned i=0; i<2; ++i) {
        op.settings.lock_enabled[i] = op.settings.sensor_enabled[i] = true;
        op.settings.sensor_monitoring_enabled[i] = true;
    }
    assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);
    for (unsigned lock=0; lock<2; ++lock) {
        paired_sensor_state(lock,false,true,now_ms());
        assert(keyvalet_device_unlock_reserve(lock,false,0,0)!=ESP_OK);
        assert(keyvalet_device_unlock_reserve(lock,false,0,121)!=ESP_OK);
        start_window(lock,42);
        keyvalet_device_status_t snapshot;
        assert(keyvalet_device_status_get(&snapshot)==ESP_OK);
        int64_t end=snapshot.guard_until_ms[lock];
        assert(end==snapshot.expected_open_until_ms[lock] && end==now_ms()+57650);
        advance(57650);
        update_timers(now_ms());
        assert(s_status.lock_operation_active[lock]);
        sensor_observed(lock,true,false,s_input_generation);
        assert(queued==1);
        queued=0; /* Dequeued, still awaiting the transition owner. */
        advance(1000);
        size_t before=event_count;
        update_timers(now_ms());
        assert(event_count==before && s_status.lock_operation_active[lock]);
        process_input(captured[0]);
        assert(event_count==before+1 && events[before].type==KEYVALET_EVENT_SENSOR_OPEN);
        assert(events[before].uptime_ms==(uint64_t)end && events[before].detail==lock+1);
        assert(events[before].flags==KEYVALET_EVENT_FLAG_OPEN_EXPECTED);
        assert(events[before].metadata[8]==42 && s_reminder_deadline[lock]==end+5000);
        assert(!s_operation_guard[lock].deadline_ms && s_status.lock_operation_active[lock]);
        advance(4000);
        update_timers(now_ms());
        assert(s_status.sensor_alarm_active[lock] && s_status.lock_operation_active[lock]);
        paired_sensor_state(lock,false,false,now_ms());
        assert(!s_status.lock_operation_active[lock]);
        paired_sensor_state(lock,true,false,now_ms());
        assert(s_status.sensor_unexpected_open[lock] && s_status.sensor_alarm_active[lock]);
        assert(events[event_count-2].flags==KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED);
        assert(events[event_count-2].metadata[8]==0);
        assert(events[event_count-1].type==KEYVALET_EVENT_SENSOR_UNEXPECTED_OPEN);
        paired_sensor_state(lock,false,false,now_ms());

        start_window(lock,43);
        advance(57651);
        before=event_count;
        if (lock==0) update_timers(now_ms()); /* Timer wins. */
        paired_sensor_state(lock,true,false,now_ms()); /* Edge wins on lock 2. */
        update_timers(now_ms());
        assert(event_count==before+3);
        assert(events[before].type==KEYVALET_EVENT_UNLOCK_NO_OPEN &&
               events[before].detail==lock+1 && events[before].metadata[0]==43);
        assert(events[before+1].type==KEYVALET_EVENT_SENSOR_OPEN &&
               events[before+1].flags==KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED);
        assert(events[before+2].type==KEYVALET_EVENT_SENSOR_UNEXPECTED_OPEN);
        assert(!s_status.lock_operation_active[lock] && !s_reminder_deadline[lock]);
        paired_sensor_state(lock,false,false,now_ms());
    }
    start_window(0,44);
    start_window(1,45);
    paired_sensor_state(0,true,false,now_ms());
    assert(keyvalet_device_maintenance_begin()==ESP_OK);
    keyvalet_device_maintenance_end();
    assert(s_status.lock_operation_active[0] && s_reminder_deadline[0]);
    assert(!s_status.lock_operation_active[1] && !s_operation_guard[1].operation_ref);
    paired_sensor_state(1,true,false,now_ms());
    assert(s_status.sensor_unexpected_open[1] && !s_status.sensor_unexpected_open[0]);
    paired_sensor_state(1,false,false,now_ms());
    paired_sensor_state(0,false,false,now_ms());
    start_window(0,46);
    sensor_observed(0,true,false,s_input_generation);
    op=operation();
    assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);
    assert(!s_operation_guard[0].deadline_ms && !s_operation_timeout_s[0]);
    process_input(captured[0]);
    queued=0;
    assert(events[event_count-1].flags==(KEYVALET_EVENT_FLAG_DELAYED_CONFIG_BOUNDARY |
                                        KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED));
    assert(!s_status.sensor_known[0] && !events[event_count-1].metadata[8]);
    paired_sensor_state(0,true,true,now_ms());
    assert(s_status.sensor_unexpected_open[0] && s_status.sensor_alarm_active[0]);
}

int main(void){
    configuration=(keyvalet_settings_t){.schema_version=5,.revision=1,.default_door_open_timeout_s=90,.lock_sensor_required={true,true}};
    strcpy(lc.uid,"keyvalet-001122abcdef");lc.authority_epoch=1;lc.state=KEYVALET_LC_ENROLLED;
    assert(keyvalet_hardware_io_init(&profile)==ESP_OK);assert(keyvalet_device_controller_start(&profile)==ESP_OK);
    assert(keyvalet_device_controller_apply_settings()==ESP_OK); /* app_main trial-health hook */
    configuration.revision++;assert(keyvalet_device_controller_apply_settings()!=ESP_OK);configuration.revision--;
    assert(keyvalet_device_unlock_reserve(0,false,0,60)!=ESP_OK&&!gpio[10]&&!gpio[3]);
    size_t before=event_count;paired_sensor_state(0,true,false,now_ms());assert(!s_status.sensor_known[0]&&event_count==before);
    keyvalet_admin_operation_t op=operation();op.settings.lock_enabled[0]=true;op.settings.sensor_enabled[0]=true;op.settings.sensor_monitoring_enabled[0]=true;
    assert(keyvalet_device_configure(&op,NULL,NULL)!=ESP_OK);assert(keyvalet_device_configure(&op,verify,NULL)!=ESP_OK);
    assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK&&verified==1&&configuration.revision==2);
    assert(keyvalet_device_unlock_reserve(0,false,0,60)!=ESP_OK); /* unknown */
    paired_sensor_state(0,true,true,now_ms());assert(keyvalet_device_unlock_reserve(0,false,0,60)!=ESP_OK);assert(!s_reminder_deadline[0]&&s_status.sensor_alarm_active[0]);
    confirmation_armed=true;button_state(true,false,now_ms());advance(6000);
    update_timers(now_ms());button_state(false,false,now_ms());
    assert(confirmation_held==6000&&!s_status.sensor_alarm_silenced[0]&&!s_alarm_ack.used[0]);
    button_state(true,false,now_ms());confirmation_armed=false;advance(100);
    button_state(false,false,now_ms());assert(!s_status.sensor_alarm_silenced[0]);
    paired_sensor_state(0,false,false,now_ms());assert(keyvalet_device_unlock_reserve(0,false,0,60)==ESP_OK);
    /* Disabling cancels an unstarted reservation, clears timers and alarms. */
    op=operation();op.settings.lock_enabled[0]=false;op.settings.sensor_enabled[0]=false;op.settings.sensor_monitoring_enabled[0]=false;
    assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);assert(keyvalet_device_unlock_commit_reference(0,1)!=ESP_OK&&!gpio[10]);assert(!s_status.sensor_known[0]&&!s_reminder_deadline[0]);
    /* Explicit sensor-independent configuration does not require a fake reed. */
    op=operation();op.settings.lock_enabled[0]=true;op.settings.lock_sensor_required[0]=false;
    assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);assert(keyvalet_device_unlock_reserve(0,false,0,60)==ESP_OK);assert(keyvalet_device_unlock_commit_reference(0,1)==ESP_OK&&gpio[10]);
    assert(!s_operation_guard[0].reserved && !s_operation_guard[0].deadline_ms);
    op=operation();op.settings.lock_enabled[0]=false;assert(keyvalet_device_configure(&op,verify,&op)!=ESP_OK&&gpio[10]); /* never truncate active finite pulse */
    advance(350);assert(!gpio[10]&&!gpio[3]);advance(2000);
    /* Queue saturation is bounded and distinct from journal append loss. */
    for(unsigned i=0;i<17;i++)button_cb(false,false);
    assert(queued==16&&lost_queue==1&&!lost_append);queued=0;atomic_store(&s_pending_inputs,0); /* Fixture discards captured button queue. */
    op=operation();op.settings.sensor_enabled[2]=true;op.settings.sensor_monitoring_enabled[2]=true;
    assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);
    sensor_observed(2,false,true,s_input_generation);assert(queued==1);process_input(captured[0]);queued=0;
    before=event_count;advance(123);uint64_t observed=now_ms();sensor_observed(2,true,false,s_input_generation);assert(queued==1);
    op=operation();op.settings.sensor_enabled[2]=false;op.settings.sensor_monitoring_enabled[2]=false;unsigned old_generation=s_input_generation;
    assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);advance(300);process_input(captured[0]);queued=0;
    assert(event_count==before+2&&events[event_count-1].type==KEYVALET_EVENT_SENSOR_OPEN&&events[event_count-1].uptime_ms==observed&&(events[event_count-1].flags&KEYVALET_EVENT_FLAG_DELAYED_CONFIG_BOUNDARY));
    assert(!s_status.sensor_known[2]&&!s_status.sensor_alarm_active[2]);sensor_observed(2,true,false,old_generation);assert(lost_queue==2);
    /* Re-enable OPEN is conservatively alarming, without fabricated edge history. */
    op=operation();op.settings.sensor_enabled[2]=true;op.settings.sensor_monitoring_enabled[2]=true;assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);before=event_count;
    sensor_observed(2,true,true,s_input_generation);process_input(captured[0]);assert(s_status.sensor_known[2]&&s_status.sensor_open[2]&&s_status.sensor_alarm_active[2]&&event_count==before);
    sensor_only_state(2,false,false,now_ms());
    sensor_only_state(2,true,false,now_ms());
    assert(events[event_count-2].type==KEYVALET_EVENT_SENSOR_OPEN &&
           events[event_count-2].flags==KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED &&
           !events[event_count-2].metadata[8]);
    assert(events[event_count-1].type==KEYVALET_EVENT_SENSOR_ALARM && s_status.sensor_alarm_active[2]);
    /* Final commit independently rechecks disabled / required known-closed. */
    queued=0;op=operation();op.settings.lock_sensor_required[0]=true;op.settings.sensor_enabled[0]=true;assert(keyvalet_device_configure(&op,verify,&op)==ESP_OK);paired_sensor_state(0,false,true,now_ms());assert(keyvalet_device_unlock_reserve(0,false,0,60)==ESP_OK);
    s_settings.sensor_enabled[0]=false;assert(keyvalet_device_unlock_commit_reference(0,1)!=ESP_OK);s_settings.sensor_enabled[0]=true;s_status.sensor_known[0]=false;assert(keyvalet_device_unlock_commit_reference(0,1)!=ESP_OK);s_status.sensor_known[0]=true;s_settings.lock_enabled[0]=false;assert(keyvalet_device_unlock_commit_reference(0,1)!=ESP_OK&&!gpio[10]);
    keyvalet_device_unlock_cancel(0);
    test_opening_windows();
    puts("M6 controller: channel policy, configuration, queue saturation and both V4 opening windows passed");return 0;
}

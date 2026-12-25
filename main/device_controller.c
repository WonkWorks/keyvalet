#include "device_controller.h"

#include <stdint.h>
#include <stdatomic.h>
#include <string.h>
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "control_logic.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "hardware_io.h"
#include "journal.h"
#include "network_manager.h"
#include "piezo.h"
#include "security.h"
#include "settings.h"
#include "web_server.h"
#include "time_sync.h"
#include "sdkconfig.h"
#include "admin_usb.h"
#include "alarm_ack.h"

#define PAIRING_CUE_REPEAT_MS 5000LL
static const char *TAG = "controller";

typedef enum { INPUT_SENSOR_1, INPUT_SENSOR_2, INPUT_SENSOR_3, INPUT_SENSOR_4,
               INPUT_BUTTON } input_type_t;
typedef struct { input_type_t type; bool active; bool initial;
    uint64_t observed_ms,revision;int64_t utc;bool utc_valid,enabled;
} input_event_t;

static const keyvalet_hardware_profile_t *s_profile;
static QueueHandle_t s_queue;
static SemaphoreHandle_t s_lock;
#ifdef CONFIG_KEYVALET_FOUNDATION
static SemaphoreHandle_t s_transition_lock;
static unsigned s_input_generation;
/* Includes an event already dequeued by the task but waiting for transition
 * ownership; queue depth alone would miss that in-flight observation. */
static atomic_uint s_pending_inputs;
static atomic_bool s_input_fault;
static const input_event_t *s_observation;
#endif
static keyvalet_device_status_t s_status;
static keyvalet_settings_t s_settings;
static int64_t s_reminder_deadline[KEYVALET_LOCK_COUNT];
static int64_t s_sensor_silence_deadline[KEYVALET_SENSOR_COUNT];
static int64_t s_next_alarm, s_next_pairing, s_button_pressed;
#ifndef CONFIG_KEYVALET_FOUNDATION
static int64_t s_last_solenoid[KEYVALET_LOCK_COUNT];
#endif
static uint32_t s_operation_timeout_s[KEYVALET_LOCK_COUNT];
static bool s_pairing_hold, s_restart_hold;
static keyvalet_operation_guard_t s_operation_guard[KEYVALET_LOCK_COUNT];
static keyvalet_alarm_ack_t s_alarm_ack;
static bool s_release_only;
#ifdef CONFIG_KEYVALET_FOUNDATION
static bool s_button_confirmation_owned;
#endif

static void observe_alarm_episode(unsigned sensor, bool open, int64_t time_ms)
{
    /* A transition invalidates continuous closure immediately. Reset writes
     * are performed by the controller outside s_lock, never in input callbacks. */
    if (open) s_alarm_ack.closed_since[sensor] = 0;
    else if (!s_alarm_ack.closed_since[sensor])
        s_alarm_ack.closed_since[sensor] = time_ms ? time_ms : 1;
}

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static void sensor_fact(keyvalet_event_type_t type,unsigned sensor,unsigned value)
{
    keyvalet_journal_record_t r={.type=type,.detail=sensor+1U};
    r.uptime_ms=(uint64_t)now_ms();
    int64_t utc=0;bool valid=keyvalet_time_get_utc(&utc);
#ifndef CONFIG_KEYVALET_FOUNDATION
    uint64_t revision=s_settings.revision;
#else
    uint64_t revision=s_observation?s_observation->revision:s_settings.revision;
    if(s_observation){r.uptime_ms=s_observation->observed_ms;utc=s_observation->utc;valid=s_observation->utc_valid;}
#endif
    if(valid){r.flags|=KEYVALET_EVENT_FLAG_WALL_TIME_VALID;r.wall_time_s=utc;}
    for(unsigned i=0;i<8;i++)r.metadata[i]=(uint8_t)(revision>>(8*i));
    for(unsigned i=0;i<4;i++)r.metadata[8+i]=(uint8_t)(value>>(8*i));
    (void)keyvalet_journal_post_record(&r);
}

static void record_sensor_event(keyvalet_event_type_t type, uint16_t flags,
                                keyvalet_sensor_id_t sensor, uint32_t reference)
{
    esp_err_t result;
#ifdef CONFIG_KEYVALET_FOUNDATION
    int64_t utc=0;bool valid=keyvalet_time_get_utc(&utc);
    result=keyvalet_journal_append_observed(type,flags,(uint32_t)sensor+1U,
        s_observation?s_observation->observed_ms:(uint64_t)now_ms(),
        s_observation?s_observation->utc:utc,s_observation?s_observation->utc_valid:valid,
        s_observation?s_observation->revision:s_settings.revision,reference);
    if(result!=ESP_OK)keyvalet_journal_capture_lost(false);
#else
    (void)reference;
    result = keyvalet_journal_append(type, flags, (uint32_t)sensor + 1U);
#endif
    if (result != ESP_OK) ESP_LOGE(TAG, "Unable to persist %s for sensor_%u: %s",
        keyvalet_event_type_name(type), (unsigned)sensor + 1U,
        esp_err_to_name(result));
}

static void post(input_type_t type, bool active, bool initial)
{
    input_event_t event = {.type=type,.active=active,.initial=initial};
#ifdef CONFIG_KEYVALET_FOUNDATION
    event.observed_ms=now_ms();event.utc_valid=keyvalet_time_get_utc(&event.utc);
    event.revision=s_settings.revision;event.enabled=type==INPUT_BUTTON||s_settings.sensor_enabled[type];
    if(!event.enabled)return;
    atomic_fetch_add(&s_pending_inputs,1);
#endif
    if (s_queue == NULL || xQueueSend(s_queue, &event, 0) != pdTRUE){
#ifdef CONFIG_KEYVALET_FOUNDATION
        atomic_fetch_sub(&s_pending_inputs,1);
        if(type!=INPUT_BUTTON)atomic_store(&s_input_fault,true);
        keyvalet_journal_capture_lost(true);
#endif
        ESP_LOGE(TAG, "Input event queue full; type=%d", type);
    }
}
static void sensor_cb(keyvalet_sensor_id_t sensor, bool active, bool initial)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    xSemaphoreTake(s_lock,portMAX_DELAY);
#endif
    post((input_type_t)(INPUT_SENSOR_1 + sensor), active, initial);
#ifdef CONFIG_KEYVALET_FOUNDATION
    xSemaphoreGive(s_lock);
#endif
}
static void button_cb(bool active, bool initial) {
#ifdef CONFIG_KEYVALET_FOUNDATION
    xSemaphoreTake(s_lock,portMAX_DELAY);
#endif
    post(INPUT_BUTTON, active, initial);
#ifdef CONFIG_KEYVALET_FOUNDATION
    xSemaphoreGive(s_lock);
#endif
}
#ifdef CONFIG_KEYVALET_FOUNDATION
static void revoke_pending_openings_locked(void)
{
    for (unsigned i = 0; i < KEYVALET_LOCK_COUNT; ++i) {
        /* An already observed opening keeps its reminder and close guard. */
        if (s_operation_guard[i].started && s_operation_guard[i].door_open) continue;
        s_operation_guard[i] = (keyvalet_operation_guard_t){0};
        s_status.lock_operation_active[i] = false;
        s_operation_timeout_s[i] = 0;
    }
}

static void sensor_observed(keyvalet_sensor_id_t sensor,bool active,bool initial,uint32_t generation){
    if(sensor>=KEYVALET_SENSOR_COUNT)return;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    if(generation==s_input_generation)post((input_type_t)sensor,active,initial);
    else keyvalet_journal_capture_lost(true); /* Configuration raced physical sample. */
    xSemaphoreGive(s_lock);
}
#endif
static const keyvalet_input_callbacks_t CALLBACKS = {
    .sensor_state = sensor_cb,
    .button_state = button_cb,
#ifdef CONFIG_KEYVALET_FOUNDATION
    .sensor_observed=sensor_observed,
#endif
};

static keyvalet_alarm_output_t alarm_output_locked(void)
{
    bool ordinary = false;
    bool urgent_active[KEYVALET_SENSOR_COUNT] = {0};
    bool urgent_silenced[KEYVALET_SENSOR_COUNT] = {0};
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index) {
        const bool paired = index < KEYVALET_LOCK_COUNT;
        ordinary = ordinary ||
            (paired && s_status.sensor_alarm_active[index] &&
             !s_status.sensor_unexpected_open[index] &&
             !s_status.sensor_alarm_silenced[index]);
        urgent_active[index] = s_status.sensor_alarm_active[index] &&
            (!paired || s_status.sensor_unexpected_open[index]);
        urgent_silenced[index] = s_status.sensor_alarm_silenced[index];
    }
    return keyvalet_alarm_output_select_many(
        ordinary, false, urgent_active,
        urgent_silenced, KEYVALET_SENSOR_COUNT);
}

static void reconcile_alarm_tone(keyvalet_alarm_output_t output)
{
    const keyvalet_piezo_activity_t activity = keyvalet_piezo_activity();
    if (activity != KEYVALET_PIEZO_REMINDER_ALARM &&
        activity != KEYVALET_PIEZO_URGENT_ALARM) return;
    const keyvalet_piezo_activity_t desired =
        output == KEYVALET_ALARM_OUTPUT_URGENT ? KEYVALET_PIEZO_URGENT_ALARM :
        output == KEYVALET_ALARM_OUTPUT_REMINDER ? KEYVALET_PIEZO_REMINDER_ALARM :
        KEYVALET_PIEZO_NONE;
    if (activity != desired) (void)keyvalet_piezo_stop(activity);
}

/* The transition owner serializes expiry and edge handling. Capture the
 * reference before clearing the guard, then journal outside the state mutex. */
static uint32_t expire_no_open_locked(unsigned lock, int64_t time_ms)
{
    uint32_t reference = s_operation_guard[lock].operation_ref;
    if (!keyvalet_operation_guard_tick(&s_operation_guard[lock], time_ms)) return 0;
    s_status.lock_operation_active[lock] = false;
    s_operation_timeout_s[lock] = 0;
    s_reminder_deadline[lock] = 0;
    return reference;
}

static void record_no_open(unsigned lock, int64_t time_ms, uint32_t reference)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (!reference) return;
    int64_t utc = 0;
    bool valid = keyvalet_time_get_utc(&utc);
    if (s_observation) {
        utc = s_observation->utc;
        valid = s_observation->utc_valid;
    }
    if (keyvalet_journal_append_observed(KEYVALET_EVENT_UNLOCK_NO_OPEN, 0, lock + 1U,
            time_ms, utc, valid, reference, 0) != ESP_OK)
        keyvalet_journal_capture_lost(false);
#else
    (void)lock;
    (void)time_ms;
    (void)reference;
#endif
}

static void paired_sensor_state(keyvalet_lock_id_t lock, bool open, bool initial,
                                int64_t time_ms)
{
    const keyvalet_sensor_id_t sensor = (keyvalet_sensor_id_t)lock;
    uint32_t expired = 0, reference = 0;
    bool unexpected = false;
    bool alarm_requested = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!s_settings.sensor_enabled[sensor]){xSemaphoreGive(s_lock);return;}
#endif
    s_status.sensor_known[sensor] = true;
    bool was_alarm=s_status.sensor_alarm_active[sensor];
    s_status.sensor_open[sensor] = open;
    observe_alarm_episode(sensor, open, time_ms);
    if (open) {
#ifdef CONFIG_KEYVALET_FOUNDATION
        expired = expire_no_open_locked(lock, time_ms);
        const bool expected = !initial &&
            keyvalet_open_is_expected(&s_operation_guard[lock], time_ms);
        if (expected) reference = s_operation_guard[lock].operation_ref;
#else
        const bool expected = s_settings.lock_sensor_required[lock] && !initial &&
            s_last_solenoid[lock] > 0 && time_ms >= s_last_solenoid[lock] &&
            time_ms - s_last_solenoid[lock] <= KEYVALET_LEGACY_EXPECTED_OPEN_MS;
#endif
        /* An already-open monitored door at boot/reconfiguration must not
         * bypass an unresolved audible alarm by resetting the processor. */
        unexpected = !expected;
        s_status.sensor_unexpected_open[sensor] = unexpected;
        s_status.sensor_alarm_active[sensor] = unexpected &&
            s_settings.sensor_monitoring_enabled[sensor];
        s_status.alarm_reason[sensor]=s_status.sensor_alarm_active[sensor]?(initial?4:1):0;
        alarm_requested = s_status.sensor_alarm_active[sensor];
        s_status.sensor_alarm_silenced[sensor] = false;
        const uint32_t reminder_s =
            expected
                ? s_operation_timeout_s[lock]
                : s_settings.default_door_open_timeout_s;
        s_reminder_deadline[lock] = initial || !s_settings.lock_sensor_required[lock] ||
            reminder_s == 0 || unexpected ||
            !s_settings.sensor_monitoring_enabled[sensor] ? 0 : time_ms +
            (int64_t)reminder_s * 1000LL;
        s_sensor_silence_deadline[sensor] = 0;
        s_next_alarm = s_status.sensor_alarm_active[sensor] ? time_ms : 0;
    } else {
        const bool alarm = s_status.sensor_alarm_active[sensor];
        s_status.sensor_alarm_active[sensor] = false;
        s_status.sensor_alarm_silenced[sensor] = false;
        s_status.sensor_unexpected_open[sensor] = false;
        s_status.alarm_reason[sensor]=0;
        s_operation_timeout_s[lock] = 0;
#ifndef CONFIG_KEYVALET_FOUNDATION
        s_last_solenoid[lock] = 0;
#endif
        s_reminder_deadline[lock] = 0;
        s_sensor_silence_deadline[sensor] = 0;
        keyvalet_operation_guard_observe(&s_operation_guard[lock], false);
        s_status.lock_operation_active[lock] =
            keyvalet_operation_guard_active(&s_operation_guard[lock]);
        const keyvalet_alarm_output_t remaining = alarm_output_locked();
        s_next_alarm = remaining != KEYVALET_ALARM_OUTPUT_NONE ? time_ms : 0;
        xSemaphoreGive(s_lock);
        reconcile_alarm_tone(remaining);
        if (alarm) ESP_LOGW(TAG, "Sensor %u alarm cleared", (unsigned)sensor + 1U);
        if(alarm)sensor_fact(KEYVALET_EVENT_ALARM_CLEARED,sensor,1);
        if(initial)sensor_fact(KEYVALET_EVENT_SENSOR_BASELINE,sensor,0);
        if (!initial) record_sensor_event(
            KEYVALET_EVENT_SENSOR_CLOSED, 0, sensor, 0);
        return;
    }
    keyvalet_operation_guard_observe(&s_operation_guard[lock], true);
    s_status.lock_operation_active[lock] =
        keyvalet_operation_guard_active(&s_operation_guard[lock]);
    xSemaphoreGive(s_lock);
    record_no_open(lock, time_ms, expired);
    if(initial)sensor_fact(KEYVALET_EVENT_SENSOR_BASELINE,sensor,1);
    if(alarm_requested&&!was_alarm)sensor_fact(KEYVALET_EVENT_ALARM_STARTED,sensor,initial?4:1);
    if (!initial) {
        record_sensor_event(KEYVALET_EVENT_SENSOR_OPEN,
            unexpected ? KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED : KEYVALET_EVENT_FLAG_OPEN_EXPECTED,
            sensor, reference);
        if (unexpected) {
            record_sensor_event(KEYVALET_EVENT_SENSOR_UNEXPECTED_OPEN, 0,
                                sensor, 0);
            if (alarm_requested) (void)keyvalet_piezo_preempt_for_alarm();
            ESP_LOGW(TAG, "Sensor %u unexpected opening detected",
                     (unsigned)sensor + 1U);
        }
    }
}

static keyvalet_event_type_t sensor_event(bool open, bool alarm, bool silenced)
{
    if (silenced) return KEYVALET_EVENT_SENSOR_ALARM_SILENCED;
    if (alarm) return KEYVALET_EVENT_SENSOR_ALARM;
    return open ? KEYVALET_EVENT_SENSOR_OPEN : KEYVALET_EVENT_SENSOR_CLOSED;
}

static void sensor_only_state(keyvalet_sensor_id_t sensor, bool open, bool initial,
                              int64_t time_ms)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!s_settings.sensor_enabled[sensor]){xSemaphoreGive(s_lock);return;}
#endif
    bool was_alarm=s_status.sensor_alarm_active[sensor];
    s_status.sensor_known[sensor] = true;
    s_status.sensor_open[sensor] = open;
    observe_alarm_episode(sensor, open, time_ms);
    s_status.sensor_alarm_active[sensor] = open &&
        s_settings.sensor_monitoring_enabled[sensor];
    s_status.alarm_reason[sensor]=s_status.sensor_alarm_active[sensor]?(initial?4:3):0;
    bool is_alarm=s_status.sensor_alarm_active[sensor];
    s_status.sensor_alarm_silenced[sensor] = false;
    s_sensor_silence_deadline[sensor] = 0;
    const keyvalet_alarm_output_t remaining = alarm_output_locked();
    s_next_alarm = remaining != KEYVALET_ALARM_OUTPUT_NONE ? time_ms : 0;
    xSemaphoreGive(s_lock);
    reconcile_alarm_tone(remaining);
    if(initial)sensor_fact(KEYVALET_EVENT_SENSOR_BASELINE,sensor,open?1:0);
    if(is_alarm&&!was_alarm)sensor_fact(KEYVALET_EVENT_ALARM_STARTED,sensor,initial?4:3);
    if(was_alarm&&!is_alarm)sensor_fact(KEYVALET_EVENT_ALARM_CLEARED,sensor,1);
    if (!initial) {
        record_sensor_event(sensor_event(open, false, false),
            open ? KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED : 0, sensor, 0);
        if (open && s_settings.sensor_monitoring_enabled[sensor]) {
            record_sensor_event(sensor_event(true, true, false), 0, sensor, 0);
            (void)keyvalet_piezo_preempt_for_alarm();
        }
    }
}

static bool alarm_active_locked(void)
{
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index)
        if (s_status.sensor_alarm_active[index]) return true;
    return false;
}

static void silence_alarms(int64_t time_ms)
{
    bool silenced[KEYVALET_SENSOR_COUNT] = {0};
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        bool eligible = s_status.sensor_alarm_active[index] && s_status.sensor_open[index] &&
                        !s_status.sensor_alarm_silenced[index];
        xSemaphoreGive(s_lock);
        /* No controller-state mutex across NVS. The existing flash gate
         * excludes pulse start. Refuse silence on uncertain persistence. */
        bool was_healthy=s_alarm_ack.healthy;
        uint32_t window = eligible ? keyvalet_alarm_ack_take(&s_alarm_ack, index) : 0;
        if(was_healthy&&!s_alarm_ack.healthy)sensor_fact(KEYVALET_EVENT_ALARM_ACK_STORAGE_FAULT,index,1);
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_status.ack_healthy=s_alarm_ack.healthy;
        memcpy(s_status.ack_used,s_alarm_ack.used,sizeof(s_status.ack_used));
        if (window) {
            silenced[index] = s_status.sensor_alarm_silenced[index] = true;
            s_sensor_silence_deadline[index] = time_ms + window;
        }
        xSemaphoreGive(s_lock);
        if(window){
            sensor_fact(KEYVALET_EVENT_ALARM_ACK_GRANTED,index,
                (s_alarm_ack.used[index]<<24)|(window/1000));
            if(s_alarm_ack.used[index]==3)sensor_fact(KEYVALET_EVENT_ALARM_ACK_EXHAUSTED,index,3);
        }
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool any = false;
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index)
        any = any || silenced[index];
    if (any) s_next_alarm = 0;
    xSemaphoreGive(s_lock);
    if (any) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        keyvalet_alarm_output_t remaining = alarm_output_locked();
        xSemaphoreGive(s_lock);
        reconcile_alarm_tone(remaining);
    }
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index)
        if (silenced[index]) record_sensor_event(
            sensor_event(true, false, true), 0, index, 0);
}

static void cancel_pairing(void)
{
    keyvalet_security_close_pairing_window();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_next_pairing = 0;
    xSemaphoreGive(s_lock);
    if (keyvalet_piezo_activity() == KEYVALET_PIEZO_PAIRING)
        (void)keyvalet_piezo_stop(KEYVALET_PIEZO_PAIRING);
    ESP_LOGI(TAG, "Physical pairing window cancelled by short button press");
}

static void button_state(bool pressed, bool initial, int64_t time_ms)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_status.button_known = true;
    s_status.button_pressed = pressed;
    if (pressed) {
        s_button_pressed = time_ms; s_pairing_hold = s_restart_hold = false;
#ifdef CONFIG_KEYVALET_FOUNDATION
        s_button_confirmation_owned = keyvalet_admin_usb_physical_armed();
#endif
        xSemaphoreGive(s_lock); return;
    }
    bool paired_hold = s_pairing_hold, restart = s_restart_hold;
    uint32_t held_ms=(uint32_t)(time_ms-s_button_pressed);
    bool alarm = alarm_active_locked();
    s_button_pressed = 0; s_pairing_hold = s_restart_hold = false;
    xSemaphoreGive(s_lock);
    if (initial) return;
#ifdef CONFIG_KEYVALET_FOUNDATION
    bool owned = s_button_confirmation_owned || keyvalet_admin_usb_physical_armed();
    s_button_confirmation_owned = false;
    keyvalet_admin_usb_button_release(held_ms);
    if (owned) return;
#else
    (void)held_ms;
#endif
    if(s_release_only)return;
    const keyvalet_button_action_t action = keyvalet_button_release_action(
        restart, alarm, paired_hold || held_ms >= s_profile->button_pairing_hold_ms,
        keyvalet_security_pairing_active());
    if (action == KEYVALET_BUTTON_ACTION_RESTART) {
        ESP_LOGW(TAG, "Restart hold released; restarting safely");
        ESP_ERROR_CHECK(keyvalet_solenoid_force_inactive(s_profile));
        vTaskDelay(pdMS_TO_TICKS(100)); esp_restart();
    }
    if (action == KEYVALET_BUTTON_ACTION_SILENCE_ALARM) silence_alarms(time_ms);
    else if (action == KEYVALET_BUTTON_ACTION_CANCEL_PAIRING) cancel_pairing();
}

static void update_timers(int64_t time_ms)
{
    for (unsigned i = 0; i < KEYVALET_SENSOR_COUNT; ++i) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        bool closed = s_status.sensor_known[i] && !s_status.sensor_open[i];
#ifdef CONFIG_KEYVALET_FOUNDATION
        closed = closed && s_settings.sensor_enabled[i];
#endif
        xSemaphoreGive(s_lock);
        /* Do not replenish allowances ahead of an already queued reopen. */
        closed = closed && uxQueueMessagesWaiting(s_queue) == 0;
        unsigned before=s_alarm_ack.used[i];bool healthy=s_alarm_ack.healthy;
        if(!s_release_only)keyvalet_alarm_ack_observe(&s_alarm_ack, i, closed, time_ms);
        if(before&&!s_alarm_ack.used[i])sensor_fact(KEYVALET_EVENT_ALARM_ACK_RESTORED,i,0);
        if(healthy&&!s_alarm_ack.healthy)sensor_fact(KEYVALET_EVENT_ALARM_ACK_STORAGE_FAULT,i,1);
        xSemaphoreTake(s_lock,portMAX_DELAY);
        s_status.ack_healthy=s_alarm_ack.healthy;
        memcpy(s_status.ack_used,s_alarm_ack.used,sizeof(s_status.ack_used));
        xSemaphoreGive(s_lock);
    }
    uint32_t expired[KEYVALET_LOCK_COUNT] = {0};
    bool alarm_started[KEYVALET_LOCK_COUNT] = {0};
    bool sensor_resumed[KEYVALET_SENSOR_COUNT] = {0};
    bool play = false, urgent = false, pair = false, restart = false, cue = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (s_status.button_pressed && keyvalet_admin_usb_physical_armed())
        s_button_confirmation_owned = true;
#endif
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index) {
        if (keyvalet_sensor_reminder_due(
                s_status.sensor_open[index],
                s_status.sensor_alarm_active[index],
                s_status.sensor_unexpected_open[index],
                s_reminder_deadline[index], time_ms)) {
            s_status.sensor_alarm_active[index] = true;
            s_status.alarm_reason[index]=2;
            alarm_started[index] = true;
            s_next_alarm = time_ms;
        }
    }
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index) {
        if (s_sensor_silence_deadline[index] > 0 &&
            time_ms >= s_sensor_silence_deadline[index]) {
            s_sensor_silence_deadline[index] = 0;
            if (s_status.sensor_alarm_active[index] &&
                s_status.sensor_alarm_silenced[index]) {
                s_status.sensor_alarm_silenced[index] = false;
                sensor_resumed[index] = true;
                s_next_alarm = time_ms;
            }
        }
    }
    const keyvalet_alarm_output_t selected_output = alarm_output_locked();
    bool visual_alarm = alarm_active_locked();
    if (selected_output != KEYVALET_ALARM_OUTPUT_NONE && time_ms >= s_next_alarm) {
        play = true; urgent = selected_output == KEYVALET_ALARM_OUTPUT_URGENT;
    }
    if (s_status.button_pressed && !s_pairing_hold &&
        time_ms - s_button_pressed >= s_profile->button_pairing_hold_ms)
        pair = s_pairing_hold = true;
    if (s_status.button_pressed && !s_restart_hold &&
        time_ms - s_button_pressed >= s_profile->button_restart_hold_ms)
        restart = s_restart_hold = true;
    /* Posting a reed sample and incrementing the pending count share s_lock.
     * Drain queued and in-flight observations before expiring by wall passage. */
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (!atomic_load(&s_pending_inputs))
#endif
        for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index)
            expired[index] = expire_no_open_locked(index, time_ms);
    if (!play && keyvalet_security_pairing_active() && time_ms >= s_next_pairing) {
        cue = true; s_next_pairing = time_ms + PAIRING_CUE_REPEAT_MS;
    }
    xSemaphoreGive(s_lock);
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index)
        record_no_open(index, time_ms, expired[index]);
    keyvalet_status_led_alarm(visual_alarm);
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index)
        if (alarm_started[index]) {
            sensor_fact(KEYVALET_EVENT_ALARM_STARTED,index,2);
            record_sensor_event(KEYVALET_EVENT_SENSOR_ALARM, 0, index, 0);
        }
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index)
        if (sensor_resumed[index])
            record_sensor_event(sensor_event(true, true, false),
                KEYVALET_EVENT_FLAG_ALARM_RESUMED, index, 0);
    if (play) {
        reconcile_alarm_tone(selected_output);
        (void)keyvalet_piezo_preempt_for_alarm();
        esp_err_t result = urgent ? keyvalet_piezo_play_urgent_alarm() : keyvalet_piezo_play_alarm_chirp();
        if (result == ESP_OK) { xSemaphoreTake(s_lock, portMAX_DELAY); s_next_alarm = time_ms + s_profile->alarm_repeat_ms; xSemaphoreGive(s_lock); }
    } else if (cue && !keyvalet_piezo_is_active()) (void)keyvalet_piezo_play_pairing_cue();
    bool pair_allowed=!s_release_only;
#ifdef CONFIG_KEYVALET_FOUNDATION
    pair_allowed=pair_allowed||keyvalet_admin_usb_physical_armed();
#endif
    if (pair && pair_allowed) {
#ifdef CONFIG_KEYVALET_FOUNDATION
        if(keyvalet_admin_usb_physical_armed()){
            (void)keyvalet_piezo_play_hold_indication();
        }else
#endif
        {
        esp_err_t result = keyvalet_security_open_pairing_window();
        if (result == ESP_OK) s_next_pairing = 0;
        else ESP_LOGW(TAG, "Pairing window not opened: %s", esp_err_to_name(result));
        }
    }
    if (restart && !keyvalet_piezo_is_active()) (void)keyvalet_piezo_play_hold_indication();
    if (selected_output == KEYVALET_ALARM_OUTPUT_NONE) keyvalet_piezo_service();
    if(s_release_only)keyvalet_status_led_tick(); /* No ordinary connectivity task in release quarantine. */
}

static void process_input(input_event_t event)
{
    int64_t time_ms = now_ms();
#ifdef CONFIG_KEYVALET_FOUNDATION
    xSemaphoreTake(s_transition_lock,portMAX_DELAY);
    s_observation=&event;time_ms=event.observed_ms;
    if(event.type!=INPUT_BUTTON&&event.revision!=s_settings.revision){
        if(event.enabled&&!event.initial)
            record_sensor_event(event.active?KEYVALET_EVENT_SENSOR_OPEN:KEYVALET_EVENT_SENSOR_CLOSED,
                KEYVALET_EVENT_FLAG_DELAYED_CONFIG_BOUNDARY |
                (event.active ? KEYVALET_EVENT_FLAG_OPEN_UNEXPECTED : 0),
                (keyvalet_sensor_id_t)event.type, 0);
    }else
#endif
    if (event.type == INPUT_SENSOR_1 || event.type == INPUT_SENSOR_2)
        paired_sensor_state((keyvalet_lock_id_t)(event.type-INPUT_SENSOR_1),
            event.active,event.initial,time_ms);
    else if (event.type == INPUT_SENSOR_3 || event.type == INPUT_SENSOR_4)
        sensor_only_state((keyvalet_sensor_id_t)(event.type-INPUT_SENSOR_1),
            event.active,event.initial,time_ms);
    else button_state(event.active,event.initial,time_ms);
#ifdef CONFIG_KEYVALET_FOUNDATION
    s_observation=NULL;
    if(atomic_load(&s_pending_inputs))atomic_fetch_sub(&s_pending_inputs,1);
    xSemaphoreGive(s_transition_lock);
#endif
}
static void controller_task(void *context)
{
    (void)context; input_event_t event;
    while (true) {
        if (xQueueReceive(s_queue, &event, pdMS_TO_TICKS(25)) == pdTRUE)
            process_input(event);
#ifdef CONFIG_KEYVALET_FOUNDATION
        xSemaphoreTake(s_transition_lock,portMAX_DELAY);
#endif
        update_timers(now_ms());
#ifdef CONFIG_KEYVALET_FOUNDATION
        xSemaphoreGive(s_transition_lock);
#endif
    }
}

esp_err_t keyvalet_device_controller_start(const keyvalet_hardware_profile_t *profile)
{
    if (!profile || s_profile || (!s_release_only&&keyvalet_settings_get(&s_settings) != ESP_OK)) return ESP_ERR_INVALID_STATE;
    s_queue = xQueueCreate(16, sizeof(input_event_t)); s_lock = xSemaphoreCreateMutex();
    if (!s_queue || !s_lock) return ESP_ERR_NO_MEM;
#ifdef CONFIG_KEYVALET_FOUNDATION
    s_transition_lock=xSemaphoreCreateMutex();if(!s_transition_lock)return ESP_ERR_NO_MEM;
    uint8_t mask=0;for(unsigned i=0;i<4;i++)if(s_settings.sensor_enabled[i])mask|=1U<<i;
    s_input_generation=keyvalet_input_monitor_set_channels(mask);
#endif
    s_profile = profile;
    if (!s_release_only&&keyvalet_alarm_ack_init(&s_alarm_ack) != ESP_OK) {
        ESP_LOGE(TAG, "Alarm acknowledgment storage unavailable; audible suppression disabled");
        keyvalet_journal_post(KEYVALET_EVENT_ALARM_ACK_STORAGE_FAULT,0,0,0,1);
    }
    s_status.ack_healthy=s_alarm_ack.healthy;
    memcpy(s_status.ack_used,s_alarm_ack.used,sizeof(s_status.ack_used));
    s_status.configuration_revision=s_settings.revision;
    for(unsigned i=0;i<2;i++)s_status.lock_enabled[i]=s_settings.lock_enabled[i];
    for(unsigned i=0;i<4;i++)s_status.sensor_enabled[i]=s_settings.sensor_enabled[i];
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index)
        s_status.lock_sensor_required[index] = s_settings.lock_sensor_required[index];
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index)
        s_status.sensor_monitoring_enabled[index] =
            s_settings.sensor_monitoring_enabled[index];
    if (xTaskCreate(controller_task, "device_controller", 6144, NULL, 6, NULL) != pdPASS) { s_profile = NULL; return ESP_ERR_NO_MEM; }
    return ESP_OK;
}
esp_err_t keyvalet_device_controller_start_release(const keyvalet_hardware_profile_t *profile,const keyvalet_settings_t *settings)
{
    if(s_profile||!settings||!keyvalet_settings_validate(settings))return ESP_ERR_INVALID_STATE;
    s_settings=*settings;s_release_only=true;
    memset(&s_alarm_ack,0,sizeof(s_alarm_ack)); /* Suppression unavailable; no ACK NVS access. */
    return keyvalet_device_controller_start(profile);
}
const keyvalet_input_callbacks_t *keyvalet_device_input_callbacks(void) { return &CALLBACKS; }
esp_err_t keyvalet_device_status_get(keyvalet_device_status_t *status)
{
    if (!status || !s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *status = s_status;status->sampled_uptime_ms=(uint64_t)now_ms();
#ifdef CONFIG_KEYVALET_FOUNDATION
    status->inputs_current=!atomic_load(&s_input_fault)&&!atomic_load(&s_pending_inputs);
#else
    status->inputs_current=true;
#endif
    memcpy(status->silence_until_ms,s_sensor_silence_deadline,sizeof(status->silence_until_ms));
    memcpy(status->authorized_open_until_ms,s_reminder_deadline,sizeof(status->authorized_open_until_ms));
    for(unsigned i=0;i<KEYVALET_LOCK_COUNT;i++){
        status->guard_started[i]=s_operation_guard[i].started;
        status->guard_until_ms[i]=s_operation_guard[i].deadline_ms;
#ifdef CONFIG_KEYVALET_FOUNDATION
        status->expected_open_until_ms[i] = status->guard_until_ms[i];
#else
        status->expected_open_until_ms[i]=s_last_solenoid[i]>0&&!s_status.sensor_open[i]?
            s_last_solenoid[i]+KEYVALET_LEGACY_EXPECTED_OPEN_MS:0;
#endif
    }
    status->outputs_known=keyvalet_lock_status_try_get(&status->outputs)==ESP_OK;
    xSemaphoreGive(s_lock); return ESP_OK;
}
static void apply_settings_locked(keyvalet_settings_t settings)
{
    bool prior_alarm[KEYVALET_SENSOR_COUNT];
    memcpy(prior_alarm,s_status.sensor_alarm_active,sizeof(prior_alarm));
#ifdef CONFIG_KEYVALET_FOUNDATION
    for(unsigned i=0;i<2;i++){
        /* A new revision requires fresh sensor baselines and fresh authority. */
        s_operation_guard[i] = (keyvalet_operation_guard_t){0};
        s_status.lock_operation_active[i] = false;
        s_operation_timeout_s[i] = 0;
        s_status.lock_enabled[i]=settings.lock_enabled[i];
    }
    uint8_t mask=0;
    for(unsigned i=0;i<4;i++){
        s_alarm_ack.closed_since[i]=0; /* Configuration never replenishes allowances. */
        if(settings.sensor_enabled[i])mask|=1U<<i;
        s_status.sensor_enabled[i]=settings.sensor_enabled[i];s_status.sensor_known[i]=false;
        s_status.sensor_open[i]=false;
        /* A configuration refresh is not evidence that an alarm has closed. */
        s_status.sensor_alarm_active[i] = s_status.sensor_alarm_active[i] &&
            settings.sensor_enabled[i] && settings.sensor_monitoring_enabled[i];
        if (!s_status.sensor_alarm_active[i]) s_status.sensor_unexpected_open[i]=false;
        s_status.sensor_alarm_silenced[i]=false;
        s_sensor_silence_deadline[i]=0;
        if(i<2)s_reminder_deadline[i]=0;
    }
    s_input_generation=keyvalet_input_monitor_set_channels(mask);
#endif
    s_status.configuration_revision=settings.revision;
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index) {
        if (settings.lock_sensor_required[index] != s_settings.lock_sensor_required[index]) {
            /* Administrative dependency changes invalidate old door bookkeeping,
             * including any not-yet-actuated reservation. Never alter a pulse. */
            s_operation_guard[index] = (keyvalet_operation_guard_t){0};
            s_status.lock_operation_active[index] = false;
#ifndef CONFIG_KEYVALET_FOUNDATION
            s_last_solenoid[index] = 0;
#endif
            s_operation_timeout_s[index] = 0;
            s_reminder_deadline[index] = 0;
            if (!s_status.sensor_unexpected_open[index]) {
                s_status.sensor_alarm_active[index] = false;
                s_status.sensor_alarm_silenced[index] = false;
            }
        }
        s_status.lock_sensor_required[index] = settings.lock_sensor_required[index];
    }
    s_settings = settings;
    for (size_t index = 0; index < KEYVALET_SENSOR_COUNT; ++index) {
        s_status.sensor_monitoring_enabled[index] =
            settings.sensor_monitoring_enabled[index];
        if (!settings.sensor_monitoring_enabled[index]) {
            s_status.sensor_alarm_active[index] = false;
            s_status.sensor_alarm_silenced[index] = false;
        }
    }
    for (size_t index = 0; index < KEYVALET_LOCK_COUNT; ++index)
        if (!settings.sensor_monitoring_enabled[index])
            s_reminder_deadline[index] = 0;
    const keyvalet_alarm_output_t remaining = alarm_output_locked();
    for(unsigned i=0;i<KEYVALET_SENSOR_COUNT;i++)if(prior_alarm[i]&&!s_status.sensor_alarm_active[i]){
        s_status.alarm_reason[i]=0;sensor_fact(KEYVALET_EVENT_ALARM_CLEARED,i,2);
    }
    reconcile_alarm_tone(remaining);
}
esp_err_t keyvalet_device_maintenance_begin(void){
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!s_transition_lock||!s_lock)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_transition_lock,portMAX_DELAY);xSemaphoreTake(s_lock,portMAX_DELAY);
    /* Wait for a finite active pulse without taking its timer's output mutex. */
    esp_err_t e=keyvalet_lock_flash_begin();if(e==ESP_OK){keyvalet_lock_flash_end();e=keyvalet_lock_configuration_begin();}
    if(e==ESP_OK)revoke_pending_openings_locked();
    xSemaphoreGive(s_lock);if(e!=ESP_OK)xSemaphoreGive(s_transition_lock);return e;
#else
    return ESP_ERR_NOT_ALLOWED;
#endif
}
void keyvalet_device_maintenance_end(void){
#ifdef CONFIG_KEYVALET_FOUNDATION
    keyvalet_lock_maintenance_end();xSemaphoreGive(s_transition_lock);
#endif
}
esp_err_t keyvalet_device_transfer_begin(void){
#ifdef CONFIG_KEYVALET_FOUNDATION
    esp_err_t e=keyvalet_device_maintenance_begin();if(e==ESP_OK)xSemaphoreGive(s_transition_lock);return e;
#else
    return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_device_controller_apply_settings(void)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    /* Startup health/readback only. The sole M6 writer is configure() below;
     * this legacy hook must not become a second policy-publication path. */
    if(!s_transition_lock||!keyvalet_settings_healthy())return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_transition_lock,portMAX_DELAY);xSemaphoreTake(s_lock,portMAX_DELAY);
    keyvalet_settings_t actual;uint8_t stored[48],applied[48];
    bool same=keyvalet_settings_get(&actual)==ESP_OK&&keyvalet_settings_v5_encode(&actual,stored)&&
        keyvalet_settings_v5_encode(&s_settings,applied)&&!memcmp(stored,applied,48);
    xSemaphoreGive(s_lock);xSemaphoreGive(s_transition_lock);
    return same?ESP_OK:ESP_ERR_NOT_ALLOWED;
#else
    keyvalet_settings_t settings;
    if(keyvalet_settings_get(&settings)!=ESP_OK||!s_lock)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock,portMAX_DELAY);apply_settings_locked(settings);xSemaphoreGive(s_lock);
    return ESP_OK;
#endif
}
#ifdef CONFIG_KEYVALET_FOUNDATION
typedef struct {const keyvalet_admin_operation_t *op;keyvalet_admin_verifier_t verify;void *context;bool maintenance;} config_authorization_t;
static bool config_authorize(const keyvalet_settings_t *settings,keyvalet_settings_revision_t revision,void *opaque){
    config_authorization_t *a=opaque;keyvalet_lifecycle_t lc;int64_t utc;
    uint8_t proposed[48],intended[48];
    if(revision!=a->op->expected_revision||!keyvalet_settings_v5_encode(settings,proposed)||!keyvalet_settings_v5_encode(&a->op->settings,intended)||memcmp(proposed,intended,48)||
       !keyvalet_security_lifecycle_get(&lc)||!keyvalet_time_get_utc(&utc)||!keyvalet_admin_authorize(a->op,&lc,utc,a->verify,a->context))return false;
    a->maintenance=keyvalet_lock_configuration_begin()==ESP_OK;return a->maintenance;
}
#endif
esp_err_t keyvalet_device_configure(const keyvalet_admin_operation_t *op,keyvalet_admin_verifier_t verify,void *context){
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!op||op->ack||!verify||!s_transition_lock)return ESP_ERR_NOT_ALLOWED;
    xSemaphoreTake(s_transition_lock,portMAX_DELAY);xSemaphoreTake(s_lock,portMAX_DELAY);
    config_authorization_t a={.op=op,.verify=verify,.context=context};
    esp_err_t e=keyvalet_settings_commit_channels(&op->settings,op->expected_revision,config_authorize,&a);
    if(e==ESP_OK){keyvalet_settings_t actual;if(keyvalet_settings_get(&actual)==ESP_OK)apply_settings_locked(actual);else e=ESP_FAIL;}
    if(a.maintenance){
        /* An authorized write with uncertain readback cannot retain authority. */
        if(e!=ESP_OK)revoke_pending_openings_locked();
        keyvalet_lock_maintenance_end();
    }
    xSemaphoreGive(s_lock);
    if(e==ESP_OK){int64_t utc=0;bool valid=keyvalet_time_get_utc(&utc);if(keyvalet_journal_append_observed(KEYVALET_EVENT_CONFIG_UPDATED,0,5,now_ms(),utc,valid,s_settings.revision,0)!=ESP_OK)keyvalet_journal_capture_lost(false);}
    xSemaphoreGive(s_transition_lock);return e;
#else
    (void)op;(void)verify;(void)context;return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_device_unlock_reserve(keyvalet_lock_id_t lock,
                                         bool timeout_present,
                                         uint32_t door_open_timeout_s,
                                         uint32_t expected_open_s)
{
    if (s_release_only || !keyvalet_settings_operational_allowed() || !s_lock || lock >= KEYVALET_LOCK_COUNT ||
        !keyvalet_expected_open_valid(expected_open_s) ||
        !keyvalet_unlock_timeout_valid(timeout_present, door_open_timeout_s)) {
        return ESP_ERR_INVALID_STATE;
    }
    if (keyvalet_lock_reserve(s_profile, lock) != ESP_OK)
        return ESP_ERR_INVALID_STATE;
    const keyvalet_sensor_id_t sensor = (keyvalet_sensor_id_t)lock;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (
#ifdef CONFIG_KEYVALET_FOUNDATION
        !keyvalet_settings_operational_allowed()||atomic_load(&s_input_fault)||atomic_load(&s_pending_inputs)||!s_status.ack_healthy||!s_settings.channels_approved||!s_settings.lock_enabled[lock]||
        (s_settings.lock_sensor_required[lock]&&!s_settings.sensor_enabled[sensor])||
#endif
        !keyvalet_operation_guard_reserve(
            &s_operation_guard[lock], s_settings.lock_sensor_required[lock],
            s_status.sensor_known[sensor],
            s_status.sensor_open[sensor], expected_open_s)) {
        xSemaphoreGive(s_lock);
        (void)keyvalet_lock_cancel_reservation(s_profile, lock);
        return ESP_ERR_INVALID_STATE;
    }
    s_operation_timeout_s[lock] =
        timeout_present ? door_open_timeout_s
                        : s_settings.default_door_open_timeout_s;
    s_status.lock_operation_active[lock] = true;
    xSemaphoreGive(s_lock); return ESP_OK;
}
esp_err_t keyvalet_device_operation_begin(void){
#if defined(CONFIG_KEYVALET_FOUNDATION) && !defined(CONFIG_KEYVALET_RECOVERY_ONLY)
    if(!s_transition_lock||s_release_only)return ESP_ERR_NOT_ALLOWED;
    xSemaphoreTake(s_transition_lock,portMAX_DELAY);return ESP_OK;
#else
    return ESP_ERR_NOT_ALLOWED;
#endif
}
void keyvalet_device_operation_end(void){
#if defined(CONFIG_KEYVALET_FOUNDATION) && !defined(CONFIG_KEYVALET_RECOVERY_ONLY)
    xSemaphoreGive(s_transition_lock);
#endif
}
void keyvalet_device_unlock_cancel(keyvalet_lock_id_t lock)
{
    if (!s_lock || lock >= KEYVALET_LOCK_COUNT) return;
    if (keyvalet_lock_cancel_reservation(s_profile, lock) != ESP_OK) {
        const esp_err_t inactive = keyvalet_solenoid_force_inactive(s_profile);
        if (inactive != ESP_OK)
            ESP_LOGE(TAG, "Unable to force lock outputs inactive: %s",
                     esp_err_to_name(inactive));
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    keyvalet_operation_guard_cancel(&s_operation_guard[lock]);
    s_operation_timeout_s[lock] = 0;
    s_status.lock_operation_active[lock] =
        keyvalet_operation_guard_active(&s_operation_guard[lock]);
    xSemaphoreGive(s_lock);
}
esp_err_t keyvalet_device_unlock_commit(keyvalet_lock_id_t lock)
{ return keyvalet_device_unlock_commit_reference(lock,0); }
esp_err_t keyvalet_device_unlock_commit_reference(keyvalet_lock_id_t lock,uint32_t reference)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (!reference) return ESP_ERR_INVALID_ARG;
#endif
    if (s_release_only || !keyvalet_settings_operational_allowed() || !s_lock || lock >= KEYVALET_LOCK_COUNT) return ESP_ERR_INVALID_STATE;
    const keyvalet_sensor_id_t sensor = (keyvalet_sensor_id_t)lock;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (
#ifdef CONFIG_KEYVALET_FOUNDATION
        !keyvalet_settings_operational_allowed()||atomic_load(&s_input_fault)||atomic_load(&s_pending_inputs)||!s_status.ack_healthy||!s_settings.channels_approved||!s_settings.lock_enabled[lock]||
        (s_settings.lock_sensor_required[lock]&&(!s_settings.sensor_enabled[sensor]||!s_status.sensor_known[sensor]))||
#endif
        !keyvalet_operation_guard_active(&s_operation_guard[lock]) ||
        s_operation_guard[lock].started ||
        s_operation_guard[lock].door_open ||
        (s_operation_guard[lock].sensor_required && s_status.sensor_open[sensor])) {
        xSemaphoreGive(s_lock); return ESP_ERR_INVALID_STATE;
    }
    esp_err_t result = keyvalet_lock_pulse_reserved_reference(s_profile, lock,reference);
    if (result == ESP_OK) {
        keyvalet_piezo_note_unlock(); /* Atomic only: no audio mutex before cutoff. */
        const int64_t activation_ms = now_ms();
        const bool sensor_required = s_operation_guard[lock].sensor_required;
#ifndef CONFIG_KEYVALET_FOUNDATION
        s_last_solenoid[lock] = sensor_required ? activation_ms : 0;
#endif
        if (!sensor_required) s_operation_timeout_s[lock] = 0;
        if (!keyvalet_operation_guard_start(
                &s_operation_guard[lock], activation_ms, reference))
            { result = ESP_FAIL;keyvalet_journal_post(KEYVALET_EVENT_ACTUATOR_UNCERTAIN,0,lock+1,reference,1); }
        s_status.lock_operation_active[lock] =
            keyvalet_operation_guard_active(&s_operation_guard[lock]);
    }
    xSemaphoreGive(s_lock); return result;
}
#ifndef CONFIG_KEYVALET_FOUNDATION
void keyvalet_device_note_solenoid_activation(keyvalet_lock_id_t lock)
{
    if (!s_lock || lock >= KEYVALET_LOCK_COUNT) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_last_solenoid[lock] = s_settings.lock_sensor_required[lock] ? now_ms() : 0;
    s_operation_timeout_s[lock] = s_settings.default_door_open_timeout_s;
    xSemaphoreGive(s_lock);
}
#endif

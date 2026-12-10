/* Peripheral fixture only. Production always links journal.c's strong API.
 * Separate capture leaves legacy journal assertions unchanged. */
#include "journal.h"
#include "device_controller.h"
#include "esp_timer.h"
#include "freertos/queue.h"
#include "release_device.h"
#include <string.h>
#define WEAK __attribute__((weak))
keyvalet_journal_record_t test_telemetry[1024];
unsigned test_telemetry_count;
extern int64_t esp_timer_get_time(void) WEAK;
WEAK int xQueueSend(QueueHandle_t q,const void *r,unsigned timeout)
{(void)q;(void)r;(void)timeout;return 0;}
WEAK bool keyvalet_time_get_utc(int64_t *utc){*utc=0;return false;}
WEAK bool keyvalet_journal_post_record(const keyvalet_journal_record_t *r)
{if(test_telemetry_count==1024)return false;test_telemetry[test_telemetry_count++]=*r;return true;}
WEAK void keyvalet_journal_post(keyvalet_event_type_t t,uint16_t f,uint32_t d,uint64_t c,uint32_t v)
{
    keyvalet_journal_record_t r={.type=t,.flags=f,.detail=d};
    if(esp_timer_get_time)r.uptime_ms=esp_timer_get_time()/1000;
    if(keyvalet_time_get_utc(&r.wall_time_s))r.flags|=KEYVALET_EVENT_FLAG_WALL_TIME_VALID;
    for(unsigned i=0;i<8;i++)r.metadata[i]=(uint8_t)(c>>(8*i));
    for(unsigned i=0;i<4;i++)r.metadata[8+i]=(uint8_t)(v>>(8*i));
    (void)keyvalet_journal_post_record(&r);
}
WEAK void keyvalet_journal_state(keyvalet_event_type_t t,uint32_t d,uint32_t v)
{keyvalet_journal_post(t,0,d,0,v);}
WEAK uint32_t keyvalet_journal_operation(const char *id)
{static uint32_t n;return id&&*id?++n:0;}
WEAK esp_err_t keyvalet_device_status_get(keyvalet_device_status_t *s)
{(void)s;return ESP_ERR_INVALID_STATE;}
/* Peripheral suites do not link the release platform. The release suite links
 * the real strong implementation and faults its storage/OTA boundaries. */
WEAK bool keyvalet_release_blocked(void){return false;}
WEAK bool keyvalet_release_adopting(void){return false;}
WEAK bool keyvalet_release_fresh_bound(void){return false;}
WEAK bool keyvalet_release_fresh_bindings(const uint8_t spki[32],const uint8_t leaf[32],const uint8_t hash[32]){(void)spki;(void)leaf;(void)hash;return true;}
WEAK esp_err_t keyvalet_release_fresh_intent(const keyvalet_lifecycle_t *s,const uint8_t spki[32],const uint8_t leaf[32],const uint8_t hash[32]){(void)s;(void)spki;(void)leaf;(void)hash;return ESP_OK;}
WEAK bool keyvalet_release_restricted_boot(void){return false;}
WEAK bool keyvalet_release_usb(const uint8_t *p,size_t n,keyvalet_tls_usb_reply_t reply){(void)p;(void)n;(void)reply;return false;}
WEAK bool keyvalet_release_settings(keyvalet_settings_t *s){(void)s;return false;}
WEAK bool keyvalet_release_target(const keyvalet_lifecycle_t *s){(void)s;return true;}
WEAK const char *keyvalet_release_preflight(const keyvalet_admin_challenge_t *c){(void)c;return "RELEASE_TEST_UNAVAILABLE";}
WEAK const char *keyvalet_release_begin(const keyvalet_admin_challenge_t *c,const char id[33]){(void)c;(void)id;return "RELEASE_TEST_UNAVAILABLE";}

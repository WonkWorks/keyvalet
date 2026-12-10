/* Exercise real validity transitions without changing the host's clock. */
#define time fixture_time
#define settimeofday fixture_settimeofday
#include "../main/time_sync.c"
#undef time
#undef settimeofday
#include <assert.h>
#include <stdio.h>
static time_t wall=1800000000;
time_t fixture_time(time_t *out){if(out)*out=wall;return wall;}
int fixture_settimeofday(const struct timeval *tv,const struct timezone *tz)
{(void)tz;wall=tv->tv_sec;return 0;}
esp_err_t esp_netif_sntp_init(const esp_sntp_config_t *c)
{assert(c->sync_cb==time_sync_notification);return ESP_OK;}
extern unsigned test_telemetry_count;
extern keyvalet_journal_record_t test_telemetry[1024];
int main(void)
{
    int64_t utc;assert(!keyvalet_time_get_utc(&utc));
    assert(keyvalet_time_sync_init()==ESP_OK&&keyvalet_time_sync_init()!=ESP_OK);
    struct timeval tv={.tv_sec=wall};time_sync_notification(&tv);
    assert(test_telemetry_count==1&&keyvalet_time_get_utc(&utc)&&utc==wall);
    for(unsigned i=0;i<1000;i++)time_sync_notification(&tv);
    assert(test_telemetry_count==1);
    time_sync_notification(NULL);assert(test_telemetry_count==2&&!keyvalet_time_get_utc(&utc));
    time_sync_notification(NULL);assert(test_telemetry_count==2);
    assert(keyvalet_time_set_usb_utc(1)!=ESP_OK&&test_telemetry_count==2);
    assert(keyvalet_time_set_usb_utc(1800000000)==ESP_OK&&test_telemetry_count==3);
    assert(test_telemetry[2].type==KEYVALET_EVENT_CLOCK_STATE&&test_telemetry[2].detail==1&&test_telemetry[2].metadata[8]==2);
    wall=1;assert(!keyvalet_time_get_utc(&utc)&&test_telemetry_count==4);
    assert(!keyvalet_time_get_utc(&utc)&&test_telemetry_count==4);
    puts("clock events: actual SNTP/USB/invalid-time transitions, no repeat chatter or host clock changes passed");
}

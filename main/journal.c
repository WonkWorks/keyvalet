#include "journal.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <stdio.h>
#include "mbedtls/sha256.h"
#include "security.h"
#include "sdkconfig.h"

#include "esp_log.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "hardware_io.h"
#include "journal_ring.h"
#include "journal_sync_contract.h"
#include "nvs.h"
#include "time_sync.h"

#define JOURNAL_PARTITION_SUBTYPE ((esp_partition_subtype_t)0x40)
#define HEARTBEAT_INTERVAL_MS (60ULL * 60ULL * 1000ULL)

static const char *TAG = "journal";
static const esp_partition_t *s_partition;
static SemaphoreHandle_t s_lock;
static nvs_handle_t s_metadata_nvs;
static keyvalet_journal_ring_t s_ring;
static bool s_heartbeat_started;
static uint64_t s_max_append_us, s_max_erase_us;
static keyvalet_journal_commit_listener_t s_commit_listener;
static void *s_commit_listener_context;
static QueueHandle_t s_telemetry;
static atomic_uint s_operation_reference;
static struct {uint32_t state,value,changes;} s_state_events[5];
static portMUX_TYPE s_state_mux=portMUX_INITIALIZER_UNLOCKED;
void keyvalet_journal_state(keyvalet_event_type_t type,uint32_t state,uint32_t value)
{
    if((type<KEYVALET_EVENT_NETWORK_STATE||type>KEYVALET_EVENT_HEALTH_STATE)&&type!=KEYVALET_EVENT_SECURITY_SUMMARY)return;
    unsigned i=type==KEYVALET_EVENT_SECURITY_SUMMARY?4:(unsigned)(type-KEYVALET_EVENT_NETWORK_STATE);
    portENTER_CRITICAL(&s_state_mux);
    s_state_events[i].value=value;s_state_events[i].state=state;
    if(s_state_events[i].changes!=UINT32_MAX)++s_state_events[i].changes;
    portEXIT_CRITICAL(&s_state_mux);
}
static void telemetry_task(void *unused);
esp_err_t keyvalet_journal_start_telemetry(void)
{
    if(!s_partition||s_telemetry)return ESP_ERR_INVALID_STATE;
    s_telemetry=xQueueCreate(32,sizeof(keyvalet_journal_record_t));
    if(!s_telemetry)return ESP_ERR_NO_MEM;
    if(xTaskCreate(telemetry_task,"event_journal",4096,NULL,3,NULL)!=pdPASS){
        /* Never publish a queue without a consumer. */
        vQueueDelete(s_telemetry);s_telemetry=NULL;return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

bool keyvalet_journal_post_record(const keyvalet_journal_record_t *record)
{
    if (!record || !s_telemetry || xQueueSend(s_telemetry,record,0)!=pdTRUE) {
        keyvalet_journal_capture_lost(true);
        return false;
    }
    return true;
}
void keyvalet_journal_post(keyvalet_event_type_t type,uint16_t flags,
    uint32_t detail,uint64_t context,uint32_t value)
{
    keyvalet_journal_record_t r={.type=type,.flags=flags,.detail=detail,
        .uptime_ms=(uint64_t)esp_timer_get_time()/1000};
    if(keyvalet_time_get_utc(&r.wall_time_s))r.flags|=KEYVALET_EVENT_FLAG_WALL_TIME_VALID;
    else r.wall_time_s=0;
    for(unsigned i=0;i<8;i++)r.metadata[i]=(uint8_t)(context>>(8*i));
    for(unsigned i=0;i<4;i++)r.metadata[8+i]=(uint8_t)(value>>(8*i));
    (void)keyvalet_journal_post_record(&r);
}
uint32_t keyvalet_journal_operation(const char *id)
{
    if(!id)return 0;
    size_t n=strnlen(id,64);
    if(!n||n>63)return 0;
    for(size_t i=0;i<n;i++)if((unsigned char)id[i]<33||(unsigned char)id[i]>126)return 0;
    unsigned ref=atomic_load(&s_operation_reference);
    do { if(ref==UINT32_MAX)return 0; }
    while(!atomic_compare_exchange_weak(&s_operation_reference,&ref,ref+1));
    ++ref;
    for(size_t at=0;at<n;at+=12){
        keyvalet_journal_record_t r={.type=KEYVALET_EVENT_OPERATION_ID,.detail=ref,
            .flags=(uint16_t)(((at/12)<<8)|(n<<1)),.uptime_ms=(uint64_t)esp_timer_get_time()/1000};
        size_t take=n-at;if(take>12)take=12;
        memcpy(r.metadata,id+at,take);
        if(keyvalet_time_get_utc(&r.wall_time_s))r.flags|=KEYVALET_EVENT_FLAG_WALL_TIME_VALID;
        else r.wall_time_s=0;
        if(!keyvalet_journal_post_record(&r))return 0;
    }
    return ref;
}
#ifdef CONFIG_KEYVALET_FOUNDATION
static keyvalet_history_t s_history;
static bool s_history_healthy;
static atomic_uint s_queue_loss,s_append_loss;
static uint32_t s_queue_flushed,s_append_flushed;
/* Serialized by journal lock. One aggregate NVS key, verified after commit.
 * An ambiguous write latches unhealthy: no retry from stale RAM. */
static bool history_store(keyvalet_history_t *next)
{
    uint8_t raw[96],check[96];size_t n=sizeof(check);
    if(!s_history_healthy||s_history.revision==UINT64_MAX)return false;
    next->revision=s_history.revision+1;
    if(!keyvalet_history_encode(next,raw))return false;
    esp_err_t e=keyvalet_lock_flash_begin();
    if(e!=ESP_OK)return false;
    e=nvs_set_blob(s_metadata_nvs,"history_v2",raw,sizeof(raw));
    if(e==ESP_OK)e=nvs_commit(s_metadata_nvs);
    if(e==ESP_OK)e=nvs_get_blob(s_metadata_nvs,"history_v2",check,&n);
    keyvalet_lock_flash_end();
    if(e!=ESP_OK||n!=96||memcmp(raw,check,96)){s_history_healthy=false;return false;}
    s_history=*next;return true;
}
static void history_load(void)
{
    uint8_t raw[96];size_t n=sizeof(raw);esp_err_t e=nvs_get_blob(s_metadata_nvs,"history_v2",raw,&n);
    if(e==ESP_ERR_NVS_NOT_FOUND){
        /* An unbound metadata record is not a new history identity. Incomplete
         * pre-M6 capture coverage is explicit, including powered-off intervals. */
        s_history=(keyvalet_history_t){.coverage_unknown=true};s_history_healthy=true;
        keyvalet_history_t initial=s_history;(void)history_store(&initial);
    }else s_history_healthy=e==ESP_OK&&keyvalet_history_decode(raw,n,&s_history);
    /* Corrupt metadata is NEVER recreated and never replaces an epoch. */
}
static void saturating_increment(atomic_uint *n){unsigned old=atomic_load(n);while(old!=UINT32_MAX&&!atomic_compare_exchange_weak(n,&old,old+1)){} }
#endif
void keyvalet_journal_capture_lost(bool queue_overflow)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    saturating_increment(queue_overflow?&s_queue_loss:&s_append_loss);
#else
    (void)queue_overflow;
#endif
}

static uint64_t uptime_ms(void)
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static bool storage_read(void *context, size_t offset, void *data, size_t length)
{
    return esp_partition_read(context, offset, data, length) == ESP_OK;
}

static bool storage_write(void *context, size_t offset, const void *data, size_t length)
{
    return esp_partition_write(context, offset, data, length) == ESP_OK;
}

static bool storage_erase_sector(void *context, size_t sector)
{
    const int64_t start = esp_timer_get_time();
    /* Exactly one 4 KiB sector: never trigger the driver's 64 KiB block erase. */
    const esp_err_t result = esp_partition_erase_range(
        context, sector * KEYVALET_JOURNAL_SECTOR_SIZE, KEYVALET_JOURNAL_SECTOR_SIZE);
    const uint64_t elapsed = (uint64_t)(esp_timer_get_time() - start);
    if (elapsed > s_max_erase_us) s_max_erase_us = elapsed;
    return result == ESP_OK;
}

static bool storage_load_meta(void *context, uint8_t *data, size_t length, bool *present)
{
    (void)context;
    size_t size = length;
    const esp_err_t result = nvs_get_blob(s_metadata_nvs, "ring_v1", data, &size);
    *present = result != ESP_ERR_NVS_NOT_FOUND;
    return result == ESP_ERR_NVS_NOT_FOUND || (result == ESP_OK && size == length);
}

static bool storage_save_meta(void *context, const uint8_t *data, size_t length)
{
    (void)context;
    esp_err_t result = nvs_set_blob(s_metadata_nvs, "ring_v1", data, length);
    if (result == ESP_OK) result = nvs_commit(s_metadata_nvs);
    return result == ESP_OK;
}

esp_err_t keyvalet_journal_init(void)
{
    if (s_partition != NULL) return ESP_ERR_INVALID_STATE;
    const esp_partition_t *partition = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, JOURNAL_PARTITION_SUBTYPE, "journal");
    if (partition == NULL || partition->size % KEYVALET_JOURNAL_SECTOR_SIZE != 0)
        return ESP_ERR_NOT_FOUND;
    s_lock = xSemaphoreCreateMutex();
    if (s_lock == NULL) return ESP_ERR_NO_MEM;
    esp_err_t result = nvs_open("keyvalet_jrnl", NVS_READWRITE, &s_metadata_nvs);
    if (result != ESP_OK) return result;
    uint8_t *scratch = malloc(KEYVALET_JOURNAL_SECTOR_SIZE);
    if (scratch == NULL) return ESP_ERR_NO_MEM;
    const keyvalet_journal_storage_t storage = {
        .context = (void *)partition,
        .read = storage_read,
        .write = storage_write,
        .erase_sector = storage_erase_sector,
        .load_meta = storage_load_meta,
        .save_meta = storage_save_meta,
    };
    /* Startup has already initialized both outputs LOW. No network/task owner
     * is allowed to append until recovery (including pending erase) completes. */
    const bool recovered = keyvalet_journal_ring_recover(
        &s_ring, &storage, partition->size / KEYVALET_JOURNAL_SECTOR_SIZE, scratch);
    free(scratch);
    if (!recovered) {
        ESP_LOGE(TAG, "Journal recovery/metadata invalid; storage left fail-closed");
        return ESP_ERR_INVALID_STATE;
    }
    s_partition = partition;
#ifdef CONFIG_KEYVALET_FOUNDATION
    history_load();
#endif
    ESP_LOGI(TAG, "Circular journal recovered: capacity=%u retained=%u "
             "oldest=%" PRIu64 " latest=%" PRIu64 " produced=%" PRIu64,
             (unsigned)(s_ring.sector_count * 64U), (unsigned)s_ring.valid_count,
             s_ring.oldest_sequence, s_ring.latest_sequence, s_ring.next_sequence - 1U);
    return ESP_OK;
}

esp_err_t keyvalet_journal_append(keyvalet_event_type_t type, uint16_t flags,
                                  uint32_t detail)
{
    int64_t utc=0;bool valid=keyvalet_time_get_utc(&utc);
    return keyvalet_journal_append_observed(type,flags,detail,uptime_ms(),utc,valid,0,0);
}
/* The sole asynchronous consumer uses the same commit/CRC/readback path as
 * mandatory evidence, preserving arbitrary public metadata without re-encoding. */
static void telemetry_commit(keyvalet_journal_record_t *r)
{
        xSemaphoreTake(s_lock,portMAX_DELAY);
        bool ok=false;
        if(keyvalet_lock_flash_begin()==ESP_OK){
            int64_t start=esp_timer_get_time();
            ok=keyvalet_journal_ring_append(&s_ring,r);
            uint64_t elapsed=(uint64_t)(esp_timer_get_time()-start);
            if(elapsed>s_max_append_us)s_max_append_us=elapsed;
            keyvalet_lock_flash_end();
        }
        keyvalet_journal_commit_listener_t listener=s_commit_listener;
        void *context=s_commit_listener_context;
        xSemaphoreGive(s_lock);
        if(!ok)keyvalet_journal_capture_lost(false);
        else if(listener)listener(r,context);
}
static void telemetry_poll(uint64_t now)
{
      static uint32_t summarized[5];static uint64_t last[5];
      static unsigned prior_health=UINT32_MAX;
      xSemaphoreTake(s_lock,portMAX_DELAY);
      unsigned health=s_ring.failed?0:1;
#ifdef CONFIG_KEYVALET_FOUNDATION
      if(!s_history_healthy)health|=2;
      if(s_history.degraded)health|=4;
#endif
      xSemaphoreGive(s_lock);
      if(health!=prior_health){prior_health=health;keyvalet_journal_state(KEYVALET_EVENT_HEALTH_STATE,health,0);}
      for(unsigned i=0;i<5;i++){
        portENTER_CRITICAL(&s_state_mux);
        unsigned changes=s_state_events[i].changes,state=s_state_events[i].state,value=s_state_events[i].value;
        portEXIT_CRITICAL(&s_state_mux);
        if(changes!=summarized[i]&&(!last[i]||now-last[i]>=30000)){
            keyvalet_journal_post(i==4?KEYVALET_EVENT_SECURITY_SUMMARY:(keyvalet_event_type_t)(KEYVALET_EVENT_NETWORK_STATE+i),
                changes-summarized[i]>1?0x100:0,state,changes,value);
            summarized[i]=changes;last[i]=now;
        }
      }
}
static void telemetry_task(void *unused)
{
    (void)unused;keyvalet_journal_record_t r;
    for(;;){
        if(xQueueReceive(s_telemetry,&r,pdMS_TO_TICKS(1000))==pdTRUE)telemetry_commit(&r);
        telemetry_poll((uint64_t)esp_timer_get_time()/1000);
    }
}
esp_err_t keyvalet_journal_append_observed(keyvalet_event_type_t type,uint16_t flags,uint32_t detail,
    uint64_t observed_ms,int64_t utc,bool valid,uint64_t context,uint32_t value)
{
    if (s_partition == NULL || s_lock == NULL) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    /* Lock order: journal -> output gate. The gate waits with the output mutex
     * released while a pulse is ACTIVE. Pulse callbacks never acquire journal.
     * Hold it through NVS checkpoints, erase and commit, excluding pulse start. */
    esp_err_t result = keyvalet_lock_flash_begin();
    if (result != ESP_OK) {
        xSemaphoreGive(s_lock);
        return result;
    }
    const int64_t start = esp_timer_get_time();
    keyvalet_journal_record_t record = {
        .uptime_ms = observed_ms,
        .type = type,
        .flags = flags & ~KEYVALET_EVENT_FLAG_WALL_TIME_VALID,
        .detail = detail,
    };
    for(unsigned i=0;i<8;i++)record.metadata[i]=(uint8_t)(context>>(i*8));
    for(unsigned i=0;i<4;i++)record.metadata[8+i]=(uint8_t)(value>>(i*8));
    if (valid) {
        record.wall_time_s = utc;
        record.flags |= KEYVALET_EVENT_FLAG_WALL_TIME_VALID;
    }
    const bool committed = keyvalet_journal_ring_append(&s_ring, &record);
    const uint64_t elapsed = (uint64_t)(esp_timer_get_time() - start);
    if (elapsed > s_max_append_us) s_max_append_us = elapsed;
    keyvalet_lock_flash_end();
    keyvalet_journal_commit_listener_t listener = s_commit_listener;
    void *listener_context = s_commit_listener_context;
    xSemaphoreGive(s_lock);
    if (!committed) {
        ESP_LOGE(TAG, "Journal append failed; reboot recovery required");
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "Recorded seq=%" PRIu64 " type=%s uptime_ms=%" PRIu64,
             record.sequence, keyvalet_event_type_name(type), record.uptime_ms);
    if (listener != NULL) listener(&record, listener_context);
    return ESP_OK;
}

static void stats_locked(keyvalet_journal_stats_t *stats)
{
    const size_t capacity = s_ring.sector_count * 64U;
    const size_t retained_slots = (size_t)(s_ring.next_sequence - 1U -
                                         s_ring.retired_through);
    uint64_t gap_start, gap_end;
    size_t gaps = 0;
    uint64_t cursor = s_ring.retired_through + 1U;
    while (keyvalet_journal_ring_first_gap(&s_ring, cursor, &gap_start, &gap_end)) {
        ++gaps;
        cursor = gap_end + 1U;
    }
    *stats = (keyvalet_journal_stats_t) {
        .format_version = KEYVALET_JOURNAL_FORMAT_VERSION,
        .partition_size = s_partition->size,
        .record_capacity = capacity,
        .valid_record_count = s_ring.valid_count,
        .corrupt_record_count = retained_slots - s_ring.valid_count,
        .gap_count = gaps,
        .used_bytes = retained_slots * 64U,
        .available_bytes = (capacity - retained_slots) * 64U,
        .oldest_sequence = s_ring.oldest_sequence,
        .latest_sequence = s_ring.latest_sequence,
        .produced_sequence = s_ring.next_sequence - 1U,
        .retired_through_sequence = s_ring.retired_through,
        .max_append_us = s_max_append_us,
        .max_erase_us = s_max_erase_us,
        .health = s_ring.failed ? KEYVALET_JOURNAL_UNAVAILABLE :
                  gaps ? KEYVALET_JOURNAL_DEGRADED : KEYVALET_JOURNAL_HEALTHY,
    };
#ifdef CONFIG_KEYVALET_FOUNDATION
    stats->history=s_history;stats->history_healthy=s_history_healthy;
    unsigned q=atomic_load(&s_queue_loss),a=atomic_load(&s_append_loss);
    stats->loss_durable=s_history_healthy&&q==s_queue_flushed&&a==s_append_flushed;
    stats->history.queue_loss=keyvalet_history_add(s_history.queue_loss,q-s_queue_flushed);
    stats->history.append_loss=keyvalet_history_add(s_history.append_loss,a-s_append_flushed);
    stats->history.degraded|=q||a||!s_history_healthy;
#endif
}

esp_err_t keyvalet_journal_flush_loss(void)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!s_partition||!s_lock)return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock,portMAX_DELAY);
    unsigned q=atomic_load(&s_queue_loss),a=atomic_load(&s_append_loss);
    keyvalet_history_t next=s_history;
    next.queue_loss=keyvalet_history_add(next.queue_loss,q-s_queue_flushed);
    next.append_loss=keyvalet_history_add(next.append_loss,a-s_append_flushed);
    next.degraded|=q||a;
    if((q!=s_queue_flushed||a!=s_append_flushed)&&!history_store(&next)){xSemaphoreGive(s_lock);return ESP_FAIL;}
    s_queue_flushed=q;s_append_flushed=a;
    /* At most two summary records per flush, cumulative totals in metadata.
     * Recovery may duplicate a summary after append-before-watermark power cut;
     * consumers must use the cumulative value, not sum duplicate events. */
    bool ok=s_history_healthy;
    for(unsigned i=0;i<2&&ok;i++){
        uint64_t total=i?s_history.append_loss:s_history.queue_loss;
        uint64_t summarized=i?s_history.append_summarized:s_history.queue_summarized;
        if(total==summarized)continue;
        if(keyvalet_lock_flash_begin()!=ESP_OK){ok=false;break;}
        keyvalet_journal_record_t r={.type=i?KEYVALET_EVENT_APPEND_CAPTURE_LOSS:KEYVALET_EVENT_QUEUE_CAPTURE_LOSS,.uptime_ms=uptime_ms()};
        for(unsigned k=0;k<8;k++)r.metadata[k]=(uint8_t)(total>>(k*8));
        ok=keyvalet_journal_ring_append(&s_ring,&r);keyvalet_lock_flash_end();
        if(ok){next=s_history;if(i)next.append_summarized=total;else next.queue_summarized=total;ok=history_store(&next);}
    }
    xSemaphoreGive(s_lock);return ok?ESP_OK:ESP_FAIL;
#else
    return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_journal_bind_epoch(const uint8_t epoch[16],uint64_t produced,
    keyvalet_history_authorizer_t authorize,void *context)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!epoch||!authorize||!s_partition)return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t result=ESP_ERR_INVALID_STATE;
    keyvalet_history_t next=s_history;memcpy(next.epoch,epoch,16);
    if(!s_history_healthy||keyvalet_history_bound(&s_history)||!keyvalet_history_bound(&next)||s_ring.failed||produced!=s_ring.next_sequence-1)goto done;
    nvs_handle_t old;uint64_t ack=0;
    if(nvs_open("keyvalet_sync",NVS_READONLY,&old)!=ESP_OK)goto done;
    keyvalet_journal_cursor_blob_t blob;size_t n=sizeof(blob);esp_err_t e=nvs_get_blob(old,"cursor_v1",&blob,&n);nvs_close(old);
    if(e!=ESP_ERR_NVS_NOT_FOUND&&(e!=ESP_OK||n!=sizeof(blob)||!keyvalet_journal_cursor_decode(&blob,&ack)))goto done;
    if(ack>produced)goto done;
    /* Full raw partition witness, not just the retained range or latest record. */
    uint8_t bytes[512],digest[32];mbedtls_sha256_context hash;mbedtls_sha256_init(&hash);mbedtls_sha256_starts(&hash,0);bool read=true;
    for(size_t off=0;off<s_partition->size;off+=sizeof(bytes)){
        if(esp_partition_read(s_partition,off,bytes,sizeof(bytes))!=ESP_OK||mbedtls_sha256_update(&hash,bytes,sizeof(bytes))!=0){read=false;break;}
    }
    if(mbedtls_sha256_finish(&hash,digest)!=0)read=false;
    mbedtls_sha256_free(&hash);
    if(!read||!authorize(epoch,digest,produced,ack,context)){result=ESP_ERR_NOT_ALLOWED;goto done;}
    next.ack=ack;result=history_store(&next)?ESP_OK:ESP_FAIL;
done:xSemaphoreGive(s_lock);return result;
#else
    (void)epoch;(void)produced;(void)authorize;(void)context;return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_journal_binding_witness(uint8_t digest[32],uint64_t *produced,uint64_t *legacy_ack){
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!s_partition||!digest||!produced||!legacy_ack)return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;
    if(!s_history_healthy||s_ring.failed||keyvalet_history_bound(&s_history))goto witness_done;
    nvs_handle_t old;uint64_t ack=0;if(nvs_open("keyvalet_sync",NVS_READONLY,&old)!=ESP_OK)goto witness_done;
    keyvalet_journal_cursor_blob_t blob;size_t n=sizeof(blob);e=nvs_get_blob(old,"cursor_v1",&blob,&n);nvs_close(old);
    if(e!=ESP_ERR_NVS_NOT_FOUND&&(e!=ESP_OK||n!=sizeof(blob)||!keyvalet_journal_cursor_decode(&blob,&ack))){e=ESP_ERR_INVALID_CRC;goto witness_done;}
    if(ack>=s_ring.next_sequence){e=ESP_ERR_INVALID_STATE;goto witness_done;}
    uint8_t bytes[512];mbedtls_sha256_context hash;mbedtls_sha256_init(&hash);bool ok=!mbedtls_sha256_starts(&hash,0);
    for(size_t off=0;ok&&off<s_partition->size;off+=sizeof(bytes))ok=esp_partition_read(s_partition,off,bytes,sizeof(bytes))==ESP_OK&&!mbedtls_sha256_update(&hash,bytes,sizeof(bytes));
    if(ok)ok=!mbedtls_sha256_finish(&hash,digest);
    mbedtls_sha256_free(&hash);e=ok?ESP_OK:ESP_FAIL;
    if(ok){*produced=s_ring.next_sequence-1;*legacy_ack=ack;}
witness_done:xSemaphoreGive(s_lock);return e;
#else
    (void)digest;(void)produced;(void)legacy_ack;return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_journal_ack_v2(const keyvalet_admin_operation_t *op,keyvalet_admin_verifier_t verify,void *context)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    if(!op||!op->ack||!verify||!s_partition)return ESP_ERR_NOT_ALLOWED;
    xSemaphoreTake(s_lock,portMAX_DELAY);esp_err_t e=ESP_ERR_INVALID_STATE;
    char epoch[33];for(unsigned i=0;i<16;i++)snprintf(epoch+i*2,3,"%02x",s_history.epoch[i]);
    keyvalet_lifecycle_t lc;int64_t utc;
    if(!s_history_healthy||!keyvalet_history_bound(&s_history)||strcmp(op->journal_epoch,epoch)||s_ring.failed||op->cursor<s_history.ack||op->cursor>=s_ring.next_sequence)goto ack_done;
    if(!keyvalet_security_lifecycle_get(&lc)||!keyvalet_time_get_utc(&utc)||!keyvalet_admin_authorize(op,&lc,utc,verify,context)){e=ESP_ERR_NOT_ALLOWED;goto ack_done;}
    if(op->cursor==s_history.ack){e=ESP_OK;goto ack_done;}
    keyvalet_history_t next=s_history;next.ack=op->cursor;e=history_store(&next)?ESP_OK:ESP_FAIL;
ack_done:xSemaphoreGive(s_lock);return e;
#else
    (void)op;(void)verify;(void)context;return ESP_ERR_NOT_ALLOWED;
#endif
}
esp_err_t keyvalet_journal_get_stats(keyvalet_journal_stats_t *stats)
{
    if (stats == NULL) return ESP_ERR_INVALID_ARG;
    if (s_partition == NULL || s_lock == NULL) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    stats_locked(stats);
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t keyvalet_journal_get_sync_view(uint64_t from_sequence,
    keyvalet_journal_stats_t *stats, uint64_t *gap_start, uint64_t *gap_end)
{
    if (from_sequence == 0 || stats == NULL || gap_start == NULL || gap_end == NULL)
        return ESP_ERR_INVALID_ARG;
    if (s_partition == NULL || s_lock == NULL) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    stats_locked(stats);
    (void)keyvalet_journal_ring_first_gap(&s_ring, from_sequence, gap_start, gap_end);
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

static esp_err_t read_batch(const uint8_t *epoch,
    uint64_t start_sequence, keyvalet_journal_record_t *records,
    size_t capacity, size_t *record_count, uint64_t *next_sequence,
    bool *more, uint64_t *gap_start_sequence, uint64_t *gap_end_sequence,
    keyvalet_journal_stats_t *snapshot)
{
    if (records == NULL || capacity == 0 || capacity > KEYVALET_JOURNAL_SYNC_MAX_BATCH ||
        record_count == NULL || next_sequence == NULL || more == NULL ||
        gap_start_sequence == NULL || gap_end_sequence == NULL || start_sequence == 0 ||
        snapshot == NULL)
        return ESP_ERR_INVALID_ARG;
    if (s_partition == NULL || s_lock == NULL) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    /* Check the binding, copy the records and capture the boundaries under
     * one lock. Signing and JSON encoding happen after the lock is released. */
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (epoch && (!s_history_healthy || !keyvalet_history_bound(&s_history) ||
                  memcmp(epoch, s_history.epoch, 16))) {
        xSemaphoreGive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }
#else
    (void)epoch;
#endif
    const bool read = keyvalet_journal_ring_batch(
        &s_ring, start_sequence, records, capacity, record_count,
        next_sequence, more, gap_start_sequence, gap_end_sequence);
    if (read) stats_locked(snapshot);
    xSemaphoreGive(s_lock);
    return read ? ESP_OK : ESP_FAIL;
}

esp_err_t keyvalet_journal_read_epoch(const uint8_t epoch[16], uint64_t start,
    keyvalet_journal_record_t *records, size_t capacity, size_t *count, uint64_t *next,
    bool *more, uint64_t *gs, uint64_t *ge, keyvalet_journal_stats_t *stats)
{
#ifdef CONFIG_KEYVALET_FOUNDATION
    if (!epoch) return ESP_ERR_INVALID_STATE;
    return read_batch(epoch, start, records, capacity, count, next, more, gs, ge, stats);
#else
    (void)epoch;(void)start;(void)records;(void)capacity;(void)count;(void)next;(void)more;(void)gs;(void)ge;(void)stats;return ESP_ERR_NOT_ALLOWED;
#endif
}

esp_err_t keyvalet_journal_read_batch(
    uint64_t start_sequence, keyvalet_journal_record_t *records,
    size_t capacity, size_t *record_count, uint64_t *next_sequence,
    bool *more, uint64_t *gap_start_sequence, uint64_t *gap_end_sequence,
    keyvalet_journal_stats_t *snapshot)
{
    return read_batch(NULL, start_sequence, records, capacity, record_count,
                      next_sequence, more, gap_start_sequence, gap_end_sequence, snapshot);
}

esp_err_t keyvalet_journal_read_recent(keyvalet_journal_record_t *records,
                                       size_t capacity, size_t *record_count)
{
    if (records == NULL || record_count == NULL || capacity == 0)
        return ESP_ERR_INVALID_ARG;
    if (s_partition == NULL || s_lock == NULL) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    size_t count = 0;
    /* Diagnostics request 20; scan at most 64 slots, even in a corrupt log. */
    uint64_t seq = s_ring.next_sequence;
    for (size_t scanned = 0; seq > s_ring.retired_through + 1U &&
         count < capacity && scanned < 64U; ++scanned) {
        --seq;
        if (keyvalet_journal_ring_contains(&s_ring, seq)) {
            if (!keyvalet_journal_ring_read(&s_ring, seq, &records[count])) {
                xSemaphoreGive(s_lock);
                return ESP_FAIL;
            }
            ++count;
        }
    }
    for (size_t left = 0; left < count / 2; ++left) {
        keyvalet_journal_record_t temporary = records[left];
        records[left] = records[count - left - 1U];
        records[count - left - 1U] = temporary;
    }
    *record_count = count;
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t keyvalet_journal_set_commit_listener(
    keyvalet_journal_commit_listener_t listener, void *context)
{
    if (s_partition == NULL || s_lock == NULL) return ESP_ERR_INVALID_STATE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_commit_listener = listener;
    s_commit_listener_context = context;
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

/* Existing hourly heartbeat policy is preserved; retention adds no new task. */
static void heartbeat_task(void *context)
{
    (void)context;
    uint64_t next_heartbeat_ms = uptime_ms() + HEARTBEAT_INTERVAL_MS;
    while (true) {
        vTaskDelay(pdMS_TO_TICKS(60000));
#ifdef CONFIG_KEYVALET_FOUNDATION
        (void)keyvalet_journal_flush_loss();
#endif
        const uint64_t now = uptime_ms();
        if (now >= next_heartbeat_ms) {
            esp_err_t result = keyvalet_journal_append(KEYVALET_EVENT_HEARTBEAT, 0, 0);
            if (result != ESP_OK)
                ESP_LOGE(TAG, "Unable to record heartbeat: %s", esp_err_to_name(result));
            next_heartbeat_ms = now + HEARTBEAT_INTERVAL_MS;
        }
    }
}

esp_err_t keyvalet_journal_start_heartbeat(void)
{
    if (s_partition == NULL || s_heartbeat_started) return ESP_ERR_INVALID_STATE;
    if (xTaskCreate(heartbeat_task, "journal_heartbeat", 3072, NULL, 3, NULL) != pdPASS)
        return ESP_ERR_NO_MEM;
    s_heartbeat_started = true;
    return ESP_OK;
}

const char *keyvalet_journal_health_name(keyvalet_journal_health_t health)
{
    switch (health) {
    case KEYVALET_JOURNAL_HEALTHY: return "HEALTHY";
    case KEYVALET_JOURNAL_DEGRADED: return "DEGRADED";
    default: return "UNAVAILABLE";
    }
}

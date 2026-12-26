/* Host fixture: actual identity/store/USB code and actual mbedTLS. Only IDF
 * services, clock and NVS durability are simulated; never opens a device. */
#include <assert.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "../main/tls_identity.c"
#include "../main/tls_usb.c"
#include <inttypes.h>
#include "journal_sync_contract.h"
#include "protocol_json.h"

/* Real WSS serializer, commissioned TLS signer and public-key verification.
 * Model only the locked read result and the outgoing transport. */
typedef struct { char *reply; } httpd_req_t;
static esp_err_t ws_send_json(httpd_req_t *request, cJSON *response)
{
    request->reply = cJSON_PrintUnformatted(response);
    return request->reply ? ESP_OK : ESP_FAIL;
}
static esp_err_t ws_result(httpd_req_t *req,const char *id,bool accepted,const char *code)
{
    (void)req; (void)id; (void)accepted; (void)code;
    return ESP_FAIL;
}
esp_err_t keyvalet_journal_read_epoch(const uint8_t epoch[16], uint64_t from,
    keyvalet_journal_record_t *records, size_t limit, size_t *count, uint64_t *next,
    bool *more, uint64_t *start, uint64_t *end, keyvalet_journal_stats_t *snapshot)
{
    uint64_t first = UINT64_C(9007199254740993);
    *snapshot = (keyvalet_journal_stats_t){.history_healthy=true, .health=KEYVALET_JOURNAL_HEALTHY,
        .oldest_sequence=first, .latest_sequence=first+7, .produced_sequence=first+7};
    memset(snapshot->history.epoch, 0x12, 16);
    if(memcmp(epoch,snapshot->history.epoch,16) || !from) return ESP_ERR_INVALID_STATE;
    *count=0; *start=*end=0; *next=from;
    if(from<first){
        *start=from; *end=first-1; *next=first;
    }else{
        while(*count<limit && *next<=snapshot->latest_sequence){
            records[*count]=(keyvalet_journal_record_t){.sequence=(*next)++, .type=KEYVALET_EVENT_SENSOR_OPEN,
                .uptime_ms=UINT64_MAX-*count, .detail=UINT32_MAX, .metadata={0xab,0xff},
                .flags=*count ? 9 : 8, .wall_time_s=1800000000};
            ++*count;
        }
    }
    *more=*next<=snapshot->produced_sequence;
    return ESP_OK;
}
#include "batch_handler.h"
const char *test_batch(const char *text)
{
    static httpd_req_t request;
    cJSON_free(request.reply); request.reply=NULL;
    cJSON *root=keyvalet_protocol_parse(text,strlen(text));
    if(root)handle_journal_get(&request,root);
    cJSON_Delete(root);
    return request.reply;
}

typedef struct { bool present; size_t length; uint8_t bytes[8192]; } cell_t;
static cell_t durable[3], pending[3];
static int failure;
static int64_t utc, micros;
static bool connected = true, clock_valid = true;
static char answer[1024];
static unsigned flash_depth;
extern keyvalet_journal_record_t test_telemetry[1024];
extern unsigned test_telemetry_count;
unsigned test_event_count(unsigned type,unsigned detail){
    unsigned n=0;for(unsigned i=0;i<test_telemetry_count;i++)
        if((unsigned)test_telemetry[i].type==type&&test_telemetry[i].detail==detail)n++;
    return n;
}

SemaphoreHandle_t xSemaphoreCreateMutex(void)
{ SemaphoreHandle_t lock = malloc(sizeof(*lock)); assert(lock && !pthread_mutex_init(lock, NULL)); return lock; }
int xSemaphoreTake(SemaphoreHandle_t lock, unsigned timeout)
{ (void)timeout; assert(!pthread_mutex_lock(lock)); return 1; }
int xSemaphoreGive(SemaphoreHandle_t lock) { assert(!pthread_mutex_unlock(lock)); return 1; }
void vSemaphoreDelete(SemaphoreHandle_t lock) { pthread_mutex_destroy(lock); free(lock); }
void esp_fill_random(void *output, size_t length) { assert(getrandom(output, length, 0) == (ssize_t)length); }
bool keyvalet_time_get_utc(int64_t *output) { *output = utc; return clock_valid; }
int64_t esp_timer_get_time(void) { return micros; }
unsigned uxTaskGetStackHighWaterMark(void *task) { (void)task; return 12000; }
esp_err_t keyvalet_time_set_usb_utc(int64_t value) { if (value < 1767225600 || value > 4102444800LL) return ESP_ERR_INVALID_ARG; utc = value; clock_valid = true; return ESP_OK; }
esp_err_t keyvalet_network_status_get(keyvalet_network_status_t *status)
{ memset(status, 0, sizeof(*status)); status->connected = connected; return ESP_OK; }
const char *keyvalet_network_device_id(void) { return "keyvalet-030405"; }
esp_err_t esp_read_mac(uint8_t *bytes, int type)
{ (void)type; const uint8_t mac[] = {0, 1, 2, 3, 4, 5}; memcpy(bytes, mac, 6); return ESP_OK; }
esp_err_t keyvalet_lock_flash_begin(void) { assert(!flash_depth++); return ESP_OK; }
void keyvalet_lock_flash_end(void) { assert(flash_depth-- == 1); }
bool keyvalet_web_server_tls_activation_pending(void) { return false; }
const char *keyvalet_web_server_tls_activation_state(void) { return "IDLE"; }
esp_err_t keyvalet_web_server_request_tls_activation(void) { return ESP_OK; }
esp_err_t nvs_flash_init_partition(const char *partition) { assert(!strcmp(partition, "tls_nvs")); return ESP_OK; }
esp_err_t nvs_open_from_partition(const char *partition, const char *space, int mode, nvs_handle_t *handle)
{ assert(!strcmp(partition, "tls_nvs") && !strcmp(space, "tls_identity") && mode == NVS_READWRITE); *handle = 1; return ESP_OK; }
static unsigned cell(const char *key)
{ if (!strcmp(key, "identity0")) return 0; if (!strcmp(key, "identity1")) return 1; assert(!strcmp(key, "selected")); return 2; }
esp_err_t nvs_get_blob(nvs_handle_t handle, const char *key, void *data, size_t *length)
{ assert(handle == 1); cell_t *c = &durable[cell(key)]; if (!c->present) return ESP_ERR_NVS_NOT_FOUND; assert(*length >= c->length); memcpy(data, c->bytes, c->length); *length = c->length; return ESP_OK; }
esp_err_t nvs_set_blob(nvs_handle_t handle, const char *key, const void *data, size_t length)
{ assert(handle == 1 && flash_depth && length <= 8192); if (failure == 1) return ESP_FAIL; cell_t *c = &pending[cell(key)]; c->present = true; c->length = length; memcpy(c->bytes, data, length); return ESP_OK; }
esp_err_t nvs_erase_key(nvs_handle_t handle, const char *key)
{ assert(handle == 1 && flash_depth); pending[cell(key)].present = false; return ESP_OK; }
esp_err_t nvs_commit(nvs_handle_t handle)
{ assert(handle == 1 && flash_depth); if (failure == 2) return ESP_FAIL; memcpy(durable, pending, sizeof(durable)); return failure == 3 ? ESP_FAIL : ESP_OK; }

int test_reboot(void)
{
    if (s_lock) vSemaphoreDelete(s_lock);
    s_lock = NULL; s_nvs = 0; s_active = s_candidate = -1; s_generation = 0;
    memset(&s_status, 0, sizeof(s_status));
    failure = 0; memcpy(pending, durable, sizeof(pending));
    clear_transfer(); s_export_kind = 0;
    return keyvalet_tls_identity_init();
}
void test_reset(void) { memset(durable, 0, sizeof(durable)); assert(test_reboot() == ESP_OK); }
int test_identity_preserved(void) {
    cell_t before[3]; memcpy(before,durable,sizeof(before));
    int active=s_active; uint32_t generation=s_status.generation;
    return test_reboot()==ESP_OK&&s_active==active&&s_status.generation==generation
        &&!memcmp(before,durable,sizeof(before));
}
int test_fingerprint(unsigned kind,uint8_t out[32]) {
    keyvalet_tls_public_status_t status;
    if(keyvalet_tls_public_status_get(&status)!=ESP_OK||!status.fingerprints_valid)return -1;
    if(kind>2)return -1;
    memcpy(out,kind==0?status.spki_sha256:kind==1?status.leaf_sha256:status.chain_sha256,32);
    return 0;
}
void test_failure(int value) { failure = value; }
void test_clock(int64_t value, int valid) { utc = value; clock_valid = valid; }
void test_micros(int64_t value) { micros = value; }
void test_network(int value) { connected = value; }
int test_prepare(const char *hostname, int rotate)
{
    const char origins[3][192] = {"https://staff.example.com", "http://localhost:8765", "https://localhost:8765"};
    return keyvalet_tls_prepare(hostname, origins, rotate);
}
int test_export(int candidate, char *csr, char *public_key)
{ return keyvalet_tls_export(candidate, csr, 2048, public_key); }
int test_ready(void) { keyvalet_tls_status_t status; keyvalet_tls_status_get(&status); return status.ready; }
int test_writable(void) { keyvalet_tls_status_t status; keyvalet_tls_status_get(&status); return status.writable; }
unsigned test_generation(void) { keyvalet_tls_status_t status; keyvalet_tls_status_get(&status); return status.generation; }
unsigned test_candidate_generation(void){keyvalet_tls_public_status_t s;assert(keyvalet_tls_public_status_get(&s)==ESP_OK);return s.candidate_generation;}
int test_candidate_fingerprint(unsigned kind,uint8_t out[32]){keyvalet_tls_public_status_t s;if(keyvalet_tls_public_status_get(&s)!=ESP_OK||!s.candidate_same_key||!s.candidate_has_chain)return -1;memcpy(out,kind==0?s.candidate_leaf_sha256:kind==1?s.candidate_chain_sha256:s.candidate_pem_sha256,32);return 0;}
static void capture(const char *const *values, size_t count)
{
    cJSON *array = cJSON_CreateStringArray(values, (int)count);
    assert(array && cJSON_PrintPreallocated(array, answer, sizeof(answer), false)); cJSON_Delete(array);
}
const char *test_usb(const uint8_t *body, size_t length)
{ memset(answer, 0, sizeof(answer)); return keyvalet_tls_usb_handle(body, length, capture) ? answer : NULL; }

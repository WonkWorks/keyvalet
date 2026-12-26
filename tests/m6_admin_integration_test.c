/* Production ADMIN/session/lifecycle/settings/replay/journal/controller adapters.
 * Only platform storage, RF/TLS availability, clock and GPIO are host fixtures.
 * Test signing keys are generated in RAM and never access actual credentials. */
#include <assert.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include "admin_service.h"
#include "admin_protocol.h"
#include "admin_store.h"
#include "admin_usb.h"
#include "deauthorization_verify.h"
#include "maintenance.h"
#include "bootstrap.h"
#include "esp_ota_ops.h"
#include "esp_image_format.h"
#include "security.h"
#include "settings.h"
#include "journal.h"
#include "journal_sync.h"
#include "journal_sync_contract.h"
#include "device_controller.h"
#include "hardware_io.h"
#include "readiness_service.h"
#include "tls_identity.h"
#include "network_manager.h"
#include "piezo.h"
#include "replay_record.h"
#include "esp_timer.h"
#include "esp_partition.h"
#include "esp_app_desc.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "mbedtls/pk.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/sha256.h"
#include "mbedtls/base64.h"
typedef struct {char space[64],key[20];size_t size;uint8_t bytes[8192];} cell_t;
static struct {uint64_t ack_target;cell_t cells[220];uint8_t flash[8192],saved_payload[152],apps[2][8192];unsigned writes,running,boot;keyvalet_tls_public_status_t tls_model;unsigned states[2],dual_sequence;uint8_t dual_normal[1024],dual_recovery[1024],dual_normal_manifest[384],dual_recovery_manifest[384],dual_metadata[200],dual_baseline_trust[512],dual_baseline_settings[48],dual_baseline_tls[sizeof(keyvalet_tls_public_status_t)],dual_baseline_journal[8192];} *disk;
static const char *dual_step;
static bool initial_unhealthy;
static unsigned cut_commit;
static uint8_t dual_epoch[16]; /* Per-process comparison uses persisted fixture below. */
static bool release_gate_fixture;
bool keyvalet_release_blocked(void){return release_gate_fixture;}
static char namespaces[16][64];static unsigned handles;
static cell_t pending;
static const char *fault_key;static unsigned fault_mode;
static unsigned fault_hits;
static int64_t issued_offset,expires_offset=60;
static char last_proof[2048];
static char operation_override[33];
static bool usb_mode;
static char usb_answers[5][256];static size_t usb_answer_count;
static int64_t utc=1800000000,micros=1000000;
static unsigned checks,gpio[32],counter=1;
static esp_timer_create_args_t pulse_timer;
static unsigned pulse_requests;
static bool fail_journal;
static bool fail_pulse_timer;
static bool expire_during_journal;
static bool input_during_journal;
static void inject_pending_input(void);
static unsigned telemetry_token,telemetry_count;
static keyvalet_journal_record_t telemetry[128];
static mbedtls_ecp_keypair keys[3];static uint8_t tls_der[256];static size_t tls_length;
static bool connected=true;
static bool receipt_available=true;
static unsigned receipt_signatures;
static const char *receipt_build="host-only";
static const esp_partition_t partition={.size=8192};
static const esp_partition_t applications[2]={{.size=0x280000,.type=0,.subtype=16,.address=0x10000},{.size=0x280000,.type=0,.subtype=17,.address=0x290000}};
static unsigned ota_slot,ota_offset,ota_total,ota_begin_calls,boot_selections,restarts;
static bool ota_open,ota_fail_write,ota_fail_end,selection_error_after;
static esp_ota_img_states_t ota_state=ESP_OTA_IMG_VALID;
static const keyvalet_hardware_profile_t profile={.name="host-only",.lock_gpio={10,3},.sensor_gpio={6,7,18,19},.status_led_gpio=4,.button_gpio=2,.solenoid_active_high=true,.solenoid_pulse_ms=350,.lock_recovery_ms=2000,.input_debounce_ms=30,.button_pairing_hold_ms=5000,.button_restart_hold_ms=10000};
#define CHECK(x) do{if(!(x)){fprintf(stderr,"check failed at %s:%d: %s\n",__FILE__,__LINE__,#x);abort();}checks++;}while(0)
static bool fail_receipt_id;
static bool check_ack_ready;
void esp_fill_random(void *out,size_t n){
    if(fail_receipt_id && n==16){memset(out,0,n);return;}
    assert(getrandom(out,n,0)==(ssize_t)n);
}
static int rng(void *c,uint8_t *out,size_t n){(void)c;esp_fill_random(out,n);return 0;}
SemaphoreHandle_t xSemaphoreCreateMutex(void){SemaphoreHandle_t m=malloc(sizeof(*m));assert(m&&!pthread_mutex_init(m,NULL));return m;}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned t){(void)t;return !pthread_mutex_lock(m);}
int xSemaphoreGive(SemaphoreHandle_t m){return !pthread_mutex_unlock(m);}
void vSemaphoreDelete(SemaphoreHandle_t m){pthread_mutex_destroy(m);free(m);}
QueueHandle_t xQueueCreate(unsigned n,size_t size){(void)size;return n==32?(void*)&telemetry_token:(void*)disk;}
void vQueueDelete(QueueHandle_t q){(void)q;}
int xQueueSend(QueueHandle_t q,const void *p,unsigned t){(void)t;if(q==(void*)&telemetry_token){CHECK(telemetry_count<128);telemetry[telemetry_count++]=*(const keyvalet_journal_record_t*)p;}return 1;}
int xQueueReceive(QueueHandle_t q,void *p,unsigned t){(void)q;(void)p;(void)t;return 0;}
unsigned uxQueueMessagesWaiting(QueueHandle_t q){(void)q;return 0;}
int xTaskCreate(void (*task)(void*),const char *name,unsigned stack,void *p,unsigned priority,void *h){(void)task;(void)name;(void)stack;(void)p;(void)priority;(void)h;return 1;}
void vTaskDelay(unsigned t){micros+=(int64_t)t*1000;}
unsigned uxTaskGetStackHighWaterMark(void *p){(void)p;return 16384;}
int64_t esp_timer_get_time(void){return micros;}
esp_err_t esp_timer_create(const esp_timer_create_args_t *args,esp_timer_handle_t *timer){pulse_timer=*args;*timer=disk;return ESP_OK;}
esp_err_t esp_timer_start_once(esp_timer_handle_t timer,uint64_t us){(void)timer;CHECK(us==350000||us==2000000);if(fail_pulse_timer)return ESP_FAIL;if(us==350000)pulse_requests++;return ESP_OK;}
esp_err_t gpio_set_level(gpio_num_t pin,uint32_t value){gpio[pin]=value;return ESP_OK;}
esp_err_t gpio_config(const gpio_config_t *p){(void)p;return ESP_OK;}int gpio_get_level(int p){(void)p;return 0;}
int esp_reset_reason(void){return 3;}void esp_restart(void){restarts++;}
esp_err_t esp_read_mac(uint8_t *mac,int kind){(void)kind;uint8_t m[]={0,0x11,0x22,0xab,0xcd,0xef};memcpy(mac,m,6);return ESP_OK;}
uint32_t esp_crc32_le(uint32_t c,const uint8_t *p,uint32_t n){CHECK(!c);return keyvalet_replay_crc32(p,n);}
bool keyvalet_time_get_utc(int64_t *t){*t=utc;return true;}
const keyvalet_hardware_profile_t *keyvalet_hardware_profile(void){return &profile;}
uint32_t keyvalet_input_monitor_set_channels(uint8_t mask){return mask;}
esp_err_t keyvalet_network_status_get(keyvalet_network_status_t *s){memset(s,0,sizeof(*s));s->available=true;s->connected=connected;return ESP_OK;}
const char *keyvalet_network_device_id(void){return "keyvalet-abcdef";}
size_t keyvalet_web_server_client_count(void){return 0;}bool keyvalet_web_server_tls_activation_pending(void){return false;}
keyvalet_piezo_activity_t keyvalet_piezo_activity(void){return KEYVALET_PIEZO_NONE;}bool keyvalet_piezo_is_active(void){return false;}
esp_err_t keyvalet_piezo_stop(keyvalet_piezo_activity_t p){(void)p;return ESP_OK;}
esp_err_t keyvalet_piezo_preempt_for_alarm(void){return ESP_OK;}
void keyvalet_piezo_note_unlock(void){}
void keyvalet_piezo_service(void){}
esp_err_t keyvalet_piezo_play_alarm_chirp(void){return ESP_OK;}
esp_err_t keyvalet_piezo_play_hold_indication(void){return ESP_OK;}
esp_err_t keyvalet_piezo_play_pairing_cue(void){return ESP_OK;}
esp_err_t keyvalet_piezo_play_urgent_alarm(void){return ESP_OK;}
const esp_app_desc_t *esp_app_get_description(void){static esp_app_desc_t d={.version="0.6.0-m6-host"};return &d;}
const char *keyvalet_build_identity(void){return receipt_build;}const char *keyvalet_build_variant(void){return "host";}
const esp_partition_t *esp_ota_get_running_partition(void){return &applications[disk->running];}
const esp_partition_t *esp_ota_get_boot_partition(void){return &applications[disk->boot];}
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *p){return &applications[(p?p:&applications[disk->running])==&applications[0]?1:0];}
esp_err_t esp_ota_get_state_partition(const esp_partition_t *p,esp_ota_img_states_t *state){*state=dual_step?disk->states[p==&applications[0]?0:1]:ota_state;return ESP_OK;}
esp_err_t esp_ota_mark_app_valid_cancel_rollback(void){ota_state=ESP_OTA_IMG_VALID;if(dual_step)disk->states[disk->running]=ESP_OTA_IMG_VALID;return ESP_OK;}
esp_err_t esp_ota_get_partition_description(const esp_partition_t *p,esp_app_desc_t *d){unsigned i=p==&applications[0]?0:1;memset(d,0,sizeof(*d));strcpy(d->project_name,"keyvalet");strcpy(d->idf_ver,"v5.5.5");strcpy(d->version,disk->apps[i][8]==2?"0.6.0-m6-recovery":"0.6.0-m6-normal");return ESP_OK;}
esp_err_t esp_image_verify(int mode,const esp_partition_pos_t *p,esp_image_metadata_t *m){(void)mode;unsigned i=p->offset==0x10000?0:1;if(disk->apps[i][0]!=0xe9)return ESP_FAIL;m->image_len=keyvalet_admin_le(disk->apps[i]+4,4);return m->image_len&&m->image_len<=8192?ESP_OK:ESP_FAIL;}
static void dual_cut(const char *point){const char *cut=getenv("KEYVALET_DUAL_CUT");if(dual_step&&cut&&!strcmp(cut,point))_exit(75);}
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *p){CHECK(p!=esp_ota_get_running_partition());dual_cut("before-selection");disk->boot=p==&applications[0]?0:1;if(dual_step)disk->states[disk->boot]=ESP_OTA_IMG_NEW;boot_selections++;dual_cut("after-selection");return selection_error_after?ESP_FAIL:ESP_OK;}
esp_err_t esp_ota_begin(const esp_partition_t *p,size_t n,esp_ota_handle_t *h){CHECK(p!=esp_ota_get_running_partition()&&n<=8192&&!ota_open);ota_slot=p==&applications[0]?0:1;dual_cut("before-erase");memset(disk->apps[ota_slot],255,512);dual_cut("mid-erase");memset(disk->apps[ota_slot],255,8192);if(dual_step)disk->states[ota_slot]=ESP_OTA_IMG_INVALID;dual_cut("after-erase");ota_offset=0;ota_total=n;ota_open=true;ota_begin_calls++;*h=1;return ESP_OK;}
esp_err_t esp_ota_write(esp_ota_handle_t h,const void *bytes,size_t n){CHECK(h==1&&ota_open&&ota_offset+n<=ota_total&&!gpio[10]&&!gpio[3]);if(ota_fail_write)return ESP_FAIL;dual_cut("before-chunk");memcpy(disk->apps[ota_slot]+ota_offset,bytes,n);ota_offset+=n;dual_cut("after-chunk");return ESP_OK;}
esp_err_t esp_ota_end(esp_ota_handle_t h){CHECK(h==1&&ota_open);ota_open=false;return ota_fail_end||ota_offset!=ota_total?ESP_FAIL:ESP_OK;}
esp_err_t esp_ota_abort(esp_ota_handle_t h){CHECK(h==1);ota_open=false;return ESP_OK;}
esp_err_t esp_partition_get_sha256(const esp_partition_t *p,uint8_t *out){(void)p;memset(out,1,32);return ESP_OK;}
const char *keyvalet_tls_device_uid(void){return "keyvalet-001122abcdef";}
void keyvalet_tls_status_get(keyvalet_tls_status_t *s){memset(s,0,sizeof(*s));s->ready=s->available=s->active=true;}
esp_err_t keyvalet_tls_public_status_get(keyvalet_tls_public_status_t *s){*s=disk->tls_model;if(!receipt_available)s->available=s->active=s->ready=s->writable=s->fingerprints_valid=false;return ESP_OK;}
esp_err_t keyvalet_tls_renew_prepare(uint32_t generation,const uint8_t hostname[32],const uint8_t spki[32]){uint8_t hash[32];mbedtls_sha256((uint8_t*)disk->tls_model.hostname,strlen(disk->tls_model.hostname),hash,0);if(generation!=disk->tls_model.generation||memcmp(hash,hostname,32)||memcmp(spki,disk->tls_model.spki_sha256,32))return ESP_FAIL;disk->tls_model.candidate=true;disk->tls_model.candidate_generation=generation+1;disk->tls_model.candidate_same_key=true;return ESP_OK;}
esp_err_t keyvalet_tls_renew_install(uint32_t active,uint32_t pending,const uint8_t expected[32],const char *chain,size_t length){uint8_t hash[32];mbedtls_sha256((const uint8_t*)chain,length,hash,0);if(active!=disk->tls_model.generation||pending!=disk->tls_model.candidate_generation||memcmp(hash,expected,32))return ESP_FAIL;disk->tls_model.candidate_has_chain=true;memcpy(disk->tls_model.candidate_pem_sha256,hash,32);memset(disk->tls_model.candidate_leaf_sha256,0x44,32);memset(disk->tls_model.candidate_chain_sha256,0x55,32);return ESP_OK;}
esp_err_t keyvalet_tls_renew_activate(uint32_t active,uint32_t candidate,const uint8_t leaf[32],const uint8_t chain[32]){if(active!=disk->tls_model.generation||candidate!=disk->tls_model.candidate_generation||!disk->tls_model.candidate_has_chain||memcmp(leaf,disk->tls_model.candidate_leaf_sha256,32)||memcmp(chain,disk->tls_model.candidate_chain_sha256,32))return ESP_FAIL;disk->tls_model.generation=candidate;disk->tls_model.candidate=false;disk->tls_model.candidate_generation=0;memcpy(disk->tls_model.leaf_sha256,leaf,32);memcpy(disk->tls_model.chain_sha256,chain,32);return ESP_OK;}
esp_err_t keyvalet_tls_renew_restore(uint32_t failed,uint32_t prior){if(disk->tls_model.generation!=failed||failed!=prior+1)return ESP_FAIL;disk->tls_model.generation=prior;disk->tls_model.candidate_generation=failed;disk->tls_model.candidate=true;memset(disk->tls_model.leaf_sha256,0x11,32);memset(disk->tls_model.chain_sha256,0x22,32);return ESP_OK;}
esp_err_t keyvalet_tls_export(bool candidate,char *csr,size_t capacity,char public_key[131]){(void)candidate;return keyvalet_tls_public_material(tls_der,tls_length,disk->tls_model.hostname,csr,capacity,public_key);}
esp_err_t keyvalet_tls_renew_export(uint32_t generation,char *csr,size_t capacity){return generation==disk->tls_model.candidate_generation?keyvalet_tls_export(true,csr,capacity,NULL):ESP_FAIL;}
esp_err_t keyvalet_tls_state_receipt(const char *nonce,const char *operation,const char *hash,const uint8_t expected_spki[32],char signature[129]){uint8_t fp[32];memset(fp,1,32);CHECK(!memcmp(fp,expected_spki,32));if(!receipt_available||!connected)return ESP_ERR_INVALID_STATE;receipt_signatures++;return keyvalet_tls_material_receipt(tls_der,tls_length,keyvalet_tls_device_uid(),nonce,operation,hash,signature);}
static cell_t *find(const char *space,const char *key,bool create){cell_t *empty=NULL;for(unsigned i=0;i<220;i++){cell_t *c=&disk->cells[i];if(c->size&&!strcmp(c->space,space)&&!strcmp(c->key,key))return c;if(!c->size&&!empty)empty=c;}assert(!create||empty);return create?empty:NULL;}
static void seed(const char *space,const char *key,const void *p,size_t n){cell_t *c=find(space,key,true);strcpy(c->space,space);strcpy(c->key,key);c->size=n;memcpy(c->bytes,p,n);}
esp_err_t nvs_flash_init_partition(const char *partition_name){(void)partition_name;return ESP_OK;}
static esp_err_t open_space(const char *space,nvs_handle_t *h){for(unsigned i=1;i<=handles;i++)if(!strcmp(namespaces[i],space)){*h=i;return ESP_OK;}assert(handles<15);*h=++handles;strcpy(namespaces[*h],space);return ESP_OK;}
esp_err_t nvs_open(const char *space,int mode,nvs_handle_t *h){(void)mode;return open_space(space,h);}
esp_err_t nvs_open_from_partition(const char *partition_name,const char *space,int mode,nvs_handle_t *h){(void)mode;char s[64];snprintf(s,sizeof(s),"%s/%s",partition_name,space);return open_space(s,h);}
void nvs_close(nvs_handle_t h){(void)h;}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *key,void *p,size_t *n){cell_t *c=find(namespaces[h],key,false);if(!c)return ESP_ERR_NVS_NOT_FOUND;size_t cap=*n;*n=c->size;if(!p)return ESP_OK;if(cap<c->size)return ESP_ERR_NVS_INVALID_LENGTH;memcpy(p,c->bytes,c->size);if(fault_mode==3&&fault_key&&!strcmp(fault_key,key))((uint8_t*)p)[0]^=1;return ESP_OK;}
esp_err_t nvs_set_blob(nvs_handle_t h,const char *key,const void *p,size_t n){assert(!gpio[10]&&!gpio[3]&&n<=8192);memset(&pending,0,sizeof(pending));strcpy(pending.space,namespaces[h]);strcpy(pending.key,key);pending.size=n;memcpy(pending.bytes,p,n);return ESP_OK;}
esp_err_t nvs_commit(nvs_handle_t h){(void)h;bool fault=fault_key&&!strcmp(pending.key,fault_key);if(fault)fault_hits++;if(fault&&(fault_mode==1||(fault_mode==4&&fault_hits==2)))return ESP_FAIL;
    if(check_ack_ready && pending.key[0]=='a'){
        /* Check the lock-free READY gate while ADMIN and flash locks are held. */
        CHECK(keyvalet_admin_service_operational_safe());
    }
    const char *key=getenv("KEYVALET_DUAL_COMMIT_KEY");bool cut=dual_step&&key&&!strcmp(key,pending.key)&&++cut_commit==(unsigned)atoi(getenv("KEYVALET_DUAL_COMMIT_N")?getenv("KEYVALET_DUAL_COMMIT_N"):"1");
    if(cut)dual_cut("before-commit");
    seed(pending.space,pending.key,pending.bytes,pending.size);disk->writes++;
    if(cut)dual_cut("after-commit");
    return fault&&(fault_mode==2||(fault_mode==5&&fault_hits==2))?ESP_FAIL:ESP_OK;}
const esp_partition_t *esp_partition_find_first(int type,esp_partition_subtype_t sub,const char *name){(void)type;(void)sub;CHECK(!strcmp(name,"journal"));return &partition;}
esp_err_t esp_partition_read(const esp_partition_t *p,size_t off,void *out,size_t n){CHECK(off+n<=8192);if(p==&partition)memcpy(out,disk->flash+off,n);else{CHECK(p==&applications[0]||p==&applications[1]);memcpy(out,disk->apps[p==&applications[0]?0:1]+off,n);}return ESP_OK;}
esp_err_t esp_partition_write(const esp_partition_t *p,size_t off,const void *in,size_t n){if(input_during_journal){input_during_journal=false;inject_pending_input();}if(expire_during_journal){expire_during_journal=false;utc+=61;micros+=61000000;}if(fail_journal)return ESP_FAIL;CHECK(p==&partition&&off+n<=8192&&!gpio[10]&&!gpio[3]);for(size_t i=0;i<n;i++){CHECK((disk->flash[off+i]&((uint8_t*)in)[i])==((uint8_t*)in)[i]);disk->flash[off+i]&=((uint8_t*)in)[i];}return ESP_OK;}
esp_err_t esp_partition_erase_range(const esp_partition_t *p,size_t off,size_t n){CHECK(p==&partition&&n==4096&&off+n<=8192&&!gpio[10]&&!gpio[3]);memset(disk->flash+off,255,n);return ESP_OK;}
static void point(unsigned k,uint8_t out[65]){size_t n;CHECK(!mbedtls_ecp_point_write_binary(&keys[k].MBEDTLS_PRIVATE(grp),&keys[k].MBEDTLS_PRIVATE(Q),MBEDTLS_ECP_PF_UNCOMPRESSED,&n,out,65)&&n==65);}
static void sign(unsigned key,const char *text,char out[129]){uint8_t hash[32],raw[64];mbedtls_mpi r,s;mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);CHECK(!mbedtls_sha256((const uint8_t*)text,strlen(text),hash,0));CHECK(!mbedtls_ecdsa_sign(&keys[key].MBEDTLS_PRIVATE(grp),&r,&s,&keys[key].MBEDTLS_PRIVATE(d),hash,32,rng,NULL));CHECK(!mbedtls_mpi_write_binary(&r,raw,32)&&!mbedtls_mpi_write_binary(&s,raw+32,32));keyvalet_admin_hex(raw,64,out);mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);}
static char response[2048];
static void usb_reply(const char *const *values,size_t count){CHECK(count<=5);usb_answer_count=count;for(size_t i=0;i<count;i++){CHECK(strlen(values[i])<sizeof(usb_answers[i]));strcpy(usb_answers[i],values[i]);}}
static bool usb_frame(const uint8_t *p,size_t n){usb_answer_count=0;return keyvalet_admin_usb_handle(p,n,usb_reply);}
static int usb_json(const char *json){size_t n=strlen(json);uint8_t header[35]={2};keyvalet_admin_put(header+1,n,2);mbedtls_sha256((const uint8_t*)json,n,header+3,0);CHECK(usb_frame(header,sizeof(header)));
    for(size_t offset=0;offset<n;offset+=100){size_t count=n-offset;if(count>100)count=100;uint8_t chunk[103]={3};keyvalet_admin_put(chunk+1,offset,2);memcpy(chunk+3,json+offset,count);CHECK(usb_frame(chunk,count+3));}
    const uint8_t execute[]={4};CHECK(usb_frame(execute,1));size_t total=0;
    for(size_t offset=0;!total||offset<total;){size_t count=total?total-offset:100;if(count>100)count=100;uint8_t read[4]={5};keyvalet_admin_put(read+1,offset,2);read[3]=count;CHECK(usb_frame(read,4)&&usb_answer_count==3);total=strtoul(usb_answers[0],NULL,10);CHECK(total<sizeof(response));CHECK(keyvalet_admin_unhex(usb_answers[2],(uint8_t*)response+offset,count));offset+=count;}response[total]=0;return (int)total;
}
static cJSON *send(int fd,const char *json){int n=usb_mode?usb_json(json):keyvalet_admin_service_handle(fd,json,strlen(json),response,sizeof(response));CHECK(n>0&&(size_t)n<sizeof(response));cJSON *r=cJSON_Parse(response);CHECK(r);return r;}
static const char *str(cJSON *r,const char *field){const char *s=keyvalet_protocol_string(r,field);if(!s)fprintf(stderr,"missing field %s\n",field);CHECK(s);return s;}
static void code(cJSON *r,const char *expected){if(strcmp(str(r,"code"),expected))fprintf(stderr,"response: %s\n",response);CHECK(!strcmp(str(r,"code"),expected));}
static void common(uint8_t *p,size_t n){memset(p,0,n);memset(p,usb_mode?0x44:(counter%250)+1,32);keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc));keyvalet_admin_put(p+32,lc.policy_revision,8);}
static cJSON *begin(keyvalet_admin_action_t action,const uint8_t *payload,size_t length,int fd){char hex[513],text[1024];keyvalet_admin_hex(payload,length,hex);snprintf(text,sizeof(text),"{\"type\":\"admin_begin\",\"protocol_version\":1,\"request_id\":\"%032x\",\"operation\":\"%s\",\"payload_hex\":\"%s\"}",counter,keyvalet_admin_action_name(action),hex);return send(fd,text);}
static cJSON *proof(cJSON *challenge,unsigned key,int fd,const char *bad_field,const char *bad_value){
    const char *fields[]={"device_uid","installation_id_sha256","lifecycle_epoch","active_authority_epoch","device_policy_revision","boot_id","session_id","challenge"};char operation[33],canonical[1024],signature[129];snprintf(operation,sizeof(operation),"%032x",counter++);
    if(operation_override[0]){strcpy(operation,operation_override);operation_override[0]=0;}
    snprintf(canonical,sizeof(canonical),"KEYVALET-ADMIN-V1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%" PRId64 "\n%" PRId64 "\n%s\n%s\n",str(challenge,fields[0]),str(challenge,fields[1]),str(challenge,fields[2]),str(challenge,fields[3]),str(challenge,fields[4]),str(challenge,fields[5]),str(challenge,fields[6]),str(challenge,fields[7]),operation,utc+issued_offset,utc+expires_offset,str(challenge,"operation"),str(challenge,"payload_sha256"));sign(key,canonical,signature);
    cJSON *p=cJSON_Duplicate(challenge,true);cJSON_DeleteItemFromObjectCaseSensitive(p,"active_authority_sha256");cJSON_DeleteItemFromObjectCaseSensitive(p,"challenge_expires_in_s");cJSON_ReplaceItemInObjectCaseSensitive(p,"type",cJSON_CreateString("admin_proof"));cJSON_AddStringToObject(p,"operation_id",operation);cJSON_AddNumberToObject(p,"issued_at",(double)(utc+issued_offset));cJSON_AddNumberToObject(p,"expires_at",(double)(utc+expires_offset));cJSON_AddStringToObject(p,"signature",signature);
    if(bad_field)cJSON_ReplaceItemInObjectCaseSensitive(p,bad_field,cJSON_CreateString(bad_value));
    char *json=cJSON_PrintUnformatted(p);CHECK(json&&strlen(json)<sizeof(last_proof));strcpy(last_proof,json);cJSON *result=send(fd,json);free(json);cJSON_Delete(p);cJSON_Delete(challenge);return result;
}
static cJSON *operate(keyvalet_admin_action_t action,const uint8_t *payload,size_t length,unsigned key){micros+=2000000;utc+=2;cJSON *c=begin(action,payload,length,10);CHECK(!strcmp(str(c,"type"),"admin_challenge"));return proof(c,key,10,NULL,NULL);}
static void current_health(bool healthy){
    keyvalet_trial_health_t h={true,true,true,true,true,true,true,healthy,false};
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    h.recovery=true;
#endif
    CHECK((keyvalet_trial_confirm(&h)==ESP_OK)==healthy);
    CHECK(keyvalet_bootstrap_local_health_confirmed()==healthy);
}
static void initialize(void){CHECK(keyvalet_hardware_io_init(&profile)==ESP_OK);CHECK(keyvalet_settings_init()==ESP_OK);CHECK(keyvalet_security_init()==ESP_OK);CHECK(keyvalet_journal_init()==ESP_OK);CHECK(keyvalet_journal_sync_init()==ESP_OK);CHECK(keyvalet_device_controller_start(&profile)==ESP_OK);CHECK(keyvalet_device_controller_apply_settings()==ESP_OK);CHECK(keyvalet_readiness_service_init()==ESP_OK);keyvalet_readiness_service_network(true);CHECK(keyvalet_readiness_service_connect(10,"https://staff.example.com"));CHECK(keyvalet_readiness_service_connect(11,"https://staff.example.com"));CHECK(keyvalet_admin_service_init()==ESP_OK);current_health(!initial_unhealthy);keyvalet_admin_service_connected();}
static void fresh(void){memset(disk,0,sizeof(*disk));memset(disk->flash,255,8192);
    for(unsigned i=0;i<2;i++){disk->apps[i][0]=0xe9;keyvalet_admin_put(disk->apps[i]+4,1024,4);disk->apps[i][8]=i+1;uint8_t cap[64];keyvalet_capability_for_variant(i==1,cap);memcpy(disk->apps[i]+128,cap,64);}
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    disk->running=disk->boot=1;
#endif
    disk->tls_model.available=disk->tls_model.active=disk->tls_model.ready=disk->tls_model.writable=disk->tls_model.fingerprints_valid=true;disk->tls_model.generation=1;strcpy(disk->tls_model.hostname,"keyvalet-abcdef.kv.wonknet.com");memset(disk->tls_model.spki_sha256,1,32);memset(disk->tls_model.leaf_sha256,0x11,32);memset(disk->tls_model.chain_sha256,0x22,32);
    keyvalet_lifecycle_t lc={.uid="keyvalet-001122abcdef",.authority_epoch=1,.policy_revision=1,.state=KEYVALET_LC_ENROLLED};memset(lc.installation,1,32);memset(lc.lifecycle_epoch,2,16);memset(lc.transition,3,16);point(0,lc.active_key);mbedtls_sha256(lc.active_key,65,lc.active_fingerprint,0);uint8_t raw[512];CHECK(keyvalet_lifecycle_encode(&lc,raw));seed("keyvalet","trust_v1",raw,512);
    uint8_t marker[12]={0x4d,0x52,0x56,0x4b,2,0,12,0};keyvalet_admin_put(marker+8,keyvalet_replay_crc32(marker,8),4);seed("replay_nvs/replay","meta",marker,12);
}
static cJSON *release_receipt(cJSON *r,int fd)
{
    char query[384];
    snprintf(query,sizeof(query),"{\"type\":\"admin_receipt_release\",\"protocol_version\":1,"
        "\"request_id\":\"%032x\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\"}",
        counter,str(r,"operation_id"),str(r,"snapshot_id"));
    return send(fd,query);
}

static void finish_result(cJSON *r,int fd)
{
    if(!strcmp(str(r,"type"),"admin_result")&&cJSON_HasObjectItem(r,"snapshot_id")){
        cJSON *released=release_receipt(r,fd);
        code(released,"RELEASED");
        CHECK(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(released,"accepted")));
        CHECK(!strcmp(str(released,"operation_id"),str(r,"operation_id"))&&
              !strcmp(str(released,"snapshot_id"),str(r,"snapshot_id")));
        cJSON_Delete(released);
    }
    cJSON_Delete(r);
}

static void verify_receipt(cJSON *r){
    char bytes[KEYVALET_ADMIN_STATE_MAX+1]={0},query[512],id[33],snapshot[33],expected[65],nonce[65],sig[129];strcpy(id,str(r,"operation_id"));strcpy(snapshot,str(r,"snapshot_id"));strcpy(expected,str(r,"snapshot_sha256"));strcpy(nonce,str(r,"backend_nonce"));strcpy(sig,str(r,"receipt_signature"));
    size_t n=(size_t)cJSON_GetObjectItemCaseSensitive(r,"snapshot_bytes")->valueint;CHECK(n<=KEYVALET_ADMIN_STATE_MAX);
    for(size_t offset=0;offset<n;offset+=512){size_t count=n-offset;if(count>512)count=512;snprintf(query,sizeof(query),"{\"type\":\"admin_read\",\"protocol_version\":1,\"request_id\":\"%032x\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"offset\":%u,\"length\":%u}",counter,id,snapshot,(unsigned)offset,(unsigned)count);cJSON *chunk=send(10,query);CHECK(keyvalet_admin_unhex(str(chunk,"hex"),(uint8_t*)bytes+offset,count));cJSON_Delete(chunk);}
    uint8_t hash[32],public_key[65],wrong_key[65];char actual[65],canonical[256];mbedtls_sha256((const uint8_t*)bytes,n,hash,0);keyvalet_admin_hex(hash,32,actual);CHECK(!strcmp(actual,expected));
    snprintf(canonical,sizeof(canonical),"KEYVALET-STATE-RECEIPT-V1\n%s\n%s\n%s\n%s\n",keyvalet_tls_device_uid(),nonce,id,actual);point(2,public_key);point(1,wrong_key);CHECK(keyvalet_admin_signature(public_key,canonical,sig));CHECK(!keyvalet_admin_signature(wrong_key,canonical,sig));canonical[0]='X';CHECK(!keyvalet_admin_signature(public_key,canonical,sig));
    CHECK(!strstr(bytes,"PRIVATE")&&!strstr(bytes,"password")&&!strstr(bytes,"credential"));cJSON *state=cJSON_Parse(bytes);CHECK(state&&!strcmp(str(state,"device_uid"),keyvalet_tls_device_uid()));
    CHECK(cJSON_GetObjectItemCaseSensitive(state,"state_format")->valueint==2);
    CHECK(cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(state,"boot_health"))&&
        cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(state,"boot_health"))==keyvalet_bootstrap_local_health_confirmed());
    CHECK(cJSON_GetObjectItemCaseSensitive(state,"ota_state")->valuedouble==(double)ota_state);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(state,"recovery")));
#else
    CHECK(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(state,"recovery")));
#endif
    char boot[33],session[33];CHECK(keyvalet_readiness_service_binding(10,boot,session)&&!strcmp(str(state,"boot_id"),boot));
    /* Rehash altered health under the original TLS signature: must fail. */
    cJSON *altered=cJSON_Duplicate(state,true);CHECK(altered);
    cJSON_ReplaceItemInObjectCaseSensitive(altered,"boot_health",cJSON_CreateBool(!keyvalet_bootstrap_local_health_confirmed()));
    char *changed=cJSON_PrintUnformatted(altered);CHECK(changed);
    mbedtls_sha256((const uint8_t*)changed,strlen(changed),hash,0);keyvalet_admin_hex(hash,32,actual);
    snprintf(canonical,sizeof(canonical),"KEYVALET-STATE-RECEIPT-V1\n%s\n%s\n%s\n%s\n",keyvalet_tls_device_uid(),nonce,id,actual);
    CHECK(!keyvalet_admin_signature(public_key,canonical,sig));
    free(changed);cJSON_Delete(altered);
    keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc));
    keyvalet_admin_hex(lc.installation,32,actual);CHECK(!strcmp(str(state,"installation_id_sha256"),actual));
    keyvalet_admin_hex(lc.lifecycle_epoch,16,actual);CHECK(!strcmp(str(state,"lifecycle_epoch"),actual));
    keyvalet_admin_hex(lc.active_fingerprint,32,actual);CHECK(!strcmp(str(state,"authority_sha256"),actual));
    CHECK(strtoull(str(state,"authority_epoch"),NULL,10)==lc.authority_epoch&&strtoull(str(state,"policy_revision"),NULL,10)==lc.policy_revision);
    if(!strcmp(str(r,"code"),"VERIFIED")){
        keyvalet_journal_stats_t journal;CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK);
        CHECK(strtoull(str(state,"produced_sequence"),NULL,10)==journal.produced_sequence);
        if(!keyvalet_history_bound(&journal.history)){
            uint8_t witness[32];uint64_t produced,ack;unsigned writes=disk->writes;
            CHECK(keyvalet_journal_binding_witness(witness,&produced,&ack)==ESP_OK&&disk->writes==writes);
            mbedtls_sha256(disk->flash,8192,hash,0);CHECK(!memcmp(witness,hash,32));keyvalet_admin_hex(hash,32,actual);
            CHECK(!strcmp(str(state,"journal_binding_sha256"),actual));CHECK(strtoull(str(state,"ack_cursor"),NULL,10)==ack);
        }else CHECK(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(state,"journal_binding_sha256")));
    }cJSON_Delete(state);
}
static void security_matrix(void){initialize();uint8_t p[40];common(p,40);
    const char *fields[]={"device_uid","installation_id_sha256","lifecycle_epoch","active_authority_epoch","device_policy_revision","boot_id","session_id","challenge","operation","payload_sha256","request_id"};
    for(unsigned i=0;i<sizeof(fields)/sizeof(fields[0]);i++){micros+=2000000;cJSON *c=begin(KV_ADMIN_VERIFY,p,40,10);cJSON *r=proof(c,0,10,fields[i],!strcmp(fields[i],"request_id")?"ffffffffffffffffffffffffffffffff":"wrong-binding");code(r,"BINDING_MISMATCH");cJSON_Delete(r);}
    cJSON *r=operate(KV_ADMIN_VERIFY,p,40,1);code(r,"INVALID_SIGNATURE");cJSON_Delete(r);
    r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"VERIFIED");verify_receipt(r);finish_result(r,10);r=send(10,last_proof);code(r,"CHALLENGE_USED");cJSON_Delete(r);
    micros+=2000000;cJSON *c=begin(KV_ADMIN_VERIFY,p,40,10);micros+=30000000;r=proof(c,0,10,NULL,NULL);code(r,"CHALLENGE_EXPIRED");cJSON_Delete(r);
    for(unsigned i=0;i<3;i++){issued_offset=i==0?16:0;expires_offset=i==1?0:i==2?61:60;r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"PROOF_EXPIRED");cJSON_Delete(r);}issued_offset=0;expires_offset=60;
    micros+=2000000;unsigned before=disk->writes;r=send(10,"{\"type\":\"admin_begin\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"operation\":\"FACTORY_RESET\",\"payload_hex\":\"00\"}");code(r,"UNSUPPORTED_OPERATION");cJSON_Delete(r);CHECK(before==disk->writes);
    uint8_t enabled[41];common(enabled,41);unsigned original=counter;r=operate(KV_ADMIN_ENABLED,enabled,41,0);code(r,"APPLIED");verify_receipt(r);finish_result(r,10);
    counter=original;common(enabled,41);before=disk->writes;r=operate(KV_ADMIN_ENABLED,enabled,41,0);code(r,"DURABLE_INTENT_REJECTED");cJSON_Delete(r);CHECK(before==disk->writes);counter+=10;
    common(p,40);micros+=2000000;c=begin(KV_ADMIN_VERIFY,p,40,10);common(enabled,41);cJSON *other=begin(KV_ADMIN_ENABLED,enabled,41,11);utc+=2;micros+=2000000;r=proof(other,0,11,NULL,NULL);code(r,"APPLIED");finish_result(r,11);r=proof(c,0,10,NULL,NULL);code(r,"POLICY_CHANGED");cJSON_Delete(r);
    keyvalet_admin_log_t copy=*keyvalet_admin_store_latest();uint8_t raw[2048];CHECK(keyvalet_admin_log_encode(&copy,raw));
    for(unsigned i=0;i<2048;i++){keyvalet_admin_log_t decoded;raw[i]^=128;CHECK(!keyvalet_admin_log_decode(raw,sizeof(raw),&decoded));raw[i]^=128;}
    /* Receipt and maintenance roles stay distinct even if a chosen operation
     * ID exactly equals the challenge-derived maintenance owner token. */
    common(p,40);micros+=2000000;c=begin(KV_ADMIN_VERIFY,p,40,10);memcpy(operation_override,str(c,"challenge"),32);operation_override[32]=0;
    char colliding[33];strcpy(colliding,operation_override);r=proof(c,0,10,NULL,NULL);code(r,"VERIFIED");finish_result(r,10);micros+=50000000;utc+=50;
    r=send(10,"{\"type\":\"admin_diagnostics_begin\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\"}");CHECK(!strcmp(str(r,"type"),"admin_diagnostics_snapshot"));char snapshot_id[33];strcpy(snapshot_id,str(r,"snapshot_id"));cJSON_Delete(r);
    char read[512];snprintf(read,sizeof(read),"{\"type\":\"admin_read\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"offset\":0,\"length\":16}",colliding,snapshot_id);r=send(10,read);code(r,"SNAPSHOT_EXPIRED_OR_UNKNOWN");cJSON_Delete(r);
    micros+=11000000;utc+=11;snprintf(read,sizeof(read),"{\"type\":\"admin_diagnostics_read\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\",\"snapshot_id\":\"%s\",\"offset\":0,\"length\":16}",snapshot_id);r=send(10,read);code(r,"MAINTENANCE_AUTHORIZATION_REQUIRED");cJSON_Delete(r);
    CHECK(!keyvalet_admin_service_journal_authorized(10));
    printf("ADMIN security matrix: %u assertions passed\n",checks);
}
static int operational_ready_fd=10;
static char operational_ready_context[2][65] __attribute__((unused));
static void operational_ready(void){
    char buffer[2048],canonical[1024],signature[129];const char *begin_json="{\"type\":\"readiness_begin\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\"}";
    CHECK(keyvalet_readiness_service_handle(operational_ready_fd,begin_json,strlen(begin_json),buffer,sizeof(buffer))>0);cJSON *challenge=cJSON_Parse(buffer);CHECK(challenge);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(!strcmp(str(challenge,"code"),"DISABLED"));cJSON_Delete(challenge);CHECK(keyvalet_readiness_service_count()==0);
#else
    const char *fields[]={"device_uid","installation_id_sha256","lifecycle_epoch","authority_epoch","authority_sha256","device_policy_revision","boot_id","session_id","challenge"};
    snprintf(canonical,sizeof(canonical),"KEYVALET-READINESS-V1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\nhttps://staff.example.com\n22222222222222222222222222222222\n%" PRId64 "\n%" PRId64 "\nOPERATIONAL_READY\n",str(challenge,fields[0]),str(challenge,fields[1]),str(challenge,fields[2]),str(challenge,fields[3]),str(challenge,fields[4]),str(challenge,fields[5]),str(challenge,fields[6]),str(challenge,fields[7]),str(challenge,fields[8]),utc,utc+60);sign(0,canonical,signature);
    cJSON_DeleteItemFromObjectCaseSensitive(challenge,"challenge_expires_in_s");cJSON_ReplaceItemInObjectCaseSensitive(challenge,"type",cJSON_CreateString("readiness_proof"));cJSON_AddStringToObject(challenge,"origin","https://staff.example.com");cJSON_AddStringToObject(challenge,"authorization_id","22222222222222222222222222222222");cJSON_AddNumberToObject(challenge,"issued_at",(double)utc);cJSON_AddNumberToObject(challenge,"expires_at",(double)(utc+60));cJSON_AddStringToObject(challenge,"signature",signature);char *json=cJSON_PrintUnformatted(challenge);CHECK(json);CHECK(keyvalet_readiness_service_handle(operational_ready_fd,json,strlen(json),buffer,sizeof(buffer))>0);free(json);cJSON_Delete(challenge);cJSON *r=cJSON_Parse(buffer);CHECK(r&&!strcmp(str(r,"code"),"READY"));uint8_t generation[32];char generation_hex[65];keyvalet_lifecycle_t current;CHECK(keyvalet_security_lifecycle_get(&current)&&keyvalet_admin_lifecycle_hash(&current,generation));keyvalet_admin_hex(generation,32,generation_hex);CHECK(!strcmp(str(r,"lifecycle_sha256"),generation_hex));uint8_t ready_digest[32];char ready_hex[65];CHECK(!mbedtls_sha256((const uint8_t*)canonical,strlen(canonical),ready_digest,0));keyvalet_admin_hex(ready_digest,32,ready_hex);CHECK(!strcmp(str(r,"ready_context_sha256"),ready_hex));strcpy(operational_ready_context[operational_ready_fd-10],ready_hex);cJSON_Delete(r);CHECK(keyvalet_readiness_service_count()==(operational_ready_context[1][0]?2:1));CHECK(keyvalet_status_led_set_automatic(&profile,true)==ESP_OK&&keyvalet_status_led_is_on());
#endif
    (void)canonical;(void)signature;
}
static void acceptance(void){initialize();uint8_t p[256];common(p,40);unsigned writes=disk->writes;cJSON *r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"VERIFIED");CHECK(disk->writes==writes&&keyvalet_readiness_service_count()==0);verify_receipt(r);
    CHECK(keyvalet_admin_service_journal_authorized(10));
    CHECK(!keyvalet_admin_service_journal_authorized(11));
    CHECK(!keyvalet_admin_service_journal_authorized(-83));
    CHECK(!keyvalet_settings_operational_allowed());
    char owner[33];strcpy(owner,str(r,"operation_id"));const char *snapshot_id=str(r,"snapshot_id");char request[384];snprintf(request,sizeof(request),"{\"type\":\"admin_read\",\"protocol_version\":1,\"request_id\":\"%032x\",\"operation_id\":\"%s\",\"snapshot_id\":\"%s\",\"offset\":0,\"length\":64}",counter,owner,snapshot_id);cJSON *chunk=send(10,request);CHECK(!strcmp(str(chunk,"type"),"admin_chunk"));cJSON_Delete(chunk);chunk=send(11,request);code(chunk,"NOT_AUTHORIZED");cJSON_Delete(chunk);finish_result(r,10);
    r=send(10,"{\"type\":\"admin_diagnostics_begin\",\"protocol_version\":1,\"request_id\":\"11111111111111111111111111111111\"}");CHECK(!strcmp(str(r,"type"),"admin_diagnostics_snapshot"));cJSON_Delete(r);CHECK(keyvalet_readiness_service_count()==0&&!keyvalet_status_led_is_on());
    /* Unapproved schema-5 defaults cannot be enabled. */
    common(p,41);p[40]=1;r=operate(KV_ADMIN_ENABLED,p,41,0);code(r,"ENABLE_PREREQUISITES_REQUIRED");cJSON_Delete(r);
    keyvalet_settings_t settings;CHECK(keyvalet_settings_get(&settings)==ESP_OK);settings.channels_approved=true;settings.sensor_enabled[2]=true;settings.sensor_monitoring_enabled[2]=true;common(p,88);CHECK(keyvalet_settings_v5_encode(&settings,p+40));r=operate(KV_ADMIN_CONFIG,p,88,0);code(r,"APPLIED");finish_result(r,10);CHECK(keyvalet_settings_get(&settings)==ESP_OK&&settings.revision==2&&settings.sensor_enabled[2]);
    keyvalet_journal_stats_t journal;CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK);common(p,112);p[40]=1;keyvalet_admin_put(p+56,journal.produced_sequence,8);keyvalet_admin_put(p+64,0,8);mbedtls_sha256(disk->flash,8192,p+80,0);r=operate(KV_ADMIN_BIND,p,112,0);code(r,"APPLIED");finish_result(r,10);
    common(p,41);p[40]=1;r=operate(KV_ADMIN_ENABLED,p,41,0);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    code(r,"ENABLE_PREREQUISITES_REQUIRED");
#else
    code(r,"APPLIED");keyvalet_lifecycle_t enabled;CHECK(keyvalet_security_lifecycle_get(&enabled)&&enabled.enabled);CHECK(keyvalet_settings_operational_allowed());
#endif
    finish_result(r,10);operational_ready();common(p,41);r=operate(KV_ADMIN_ENABLED,p,41,1);code(r,"INVALID_SIGNATURE");cJSON_Delete(r); /* READY is not ADMIN */
    r=operate(KV_ADMIN_ENABLED,p,41,0);code(r,"APPLIED");finish_result(r,10);CHECK(!gpio[10]&&!gpio[3]&&keyvalet_readiness_service_count()==0&&!keyvalet_status_led_is_on());
    CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK);common(p,112);memcpy(p+40,journal.history.epoch,16);keyvalet_admin_put(p+56,journal.history.ack,8);keyvalet_admin_put(p+64,journal.produced_sequence,8);memset(p+80,4,32);r=operate(KV_ADMIN_ACK,p,112,0);code(r,"APPLIED");finish_result(r,10);
    CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK);common(p,112);memcpy(p+40,journal.history.epoch,16);keyvalet_admin_put(p+56,journal.history.ack,8);keyvalet_admin_put(p+64,journal.produced_sequence+100,8);memset(p+80,4,32);r=operate(KV_ADMIN_ACK,p,112,0);code(r,"STATE_CONFLICT");finish_result(r,10);
    keyvalet_admin_put(p+64,journal.history.ack,8);p[40]^=128;r=operate(KV_ADMIN_ACK,p,112,0);code(r,"STATE_CONFLICT");finish_result(r,10);
    p[40]^=128;keyvalet_admin_put(p+64,journal.history.ack-1,8);micros+=2000000;r=begin(KV_ADMIN_ACK,p,112,10);code(r,"INVALID_PAYLOAD");cJSON_Delete(r);
    /* Stage preserves current authority, abort preserves it, commit switches once. */
    for(unsigned pass=0;pass<2;pass++){
        common(p,161);memset(p+40,9+pass,16);keyvalet_admin_put(p+56,2,8);point(1,p+64);mbedtls_sha256(p+64,65,p+129,0);r=operate(KV_ADMIN_STAGE,p,161,0);code(r,"APPLIED");finish_result(r,10);
        keyvalet_lifecycle_t staged;CHECK(keyvalet_security_lifecycle_get(&staged)&&staged.state==KEYVALET_LC_STAGED&&!staged.enabled);uint8_t original[65];point(0,original);CHECK(!memcmp(staged.active_key,original,65));
        if(!pass){common(p,88);memcpy(p+40,staged.transition,16);CHECK(keyvalet_admin_lifecycle_hash(&staged,p+56));r=operate(KV_ADMIN_ABORT,p,88,0);code(r,"APPLIED");finish_result(r,10);continue;}
        common(p,152);memcpy(p+40,staged.transition,16);CHECK(keyvalet_admin_lifecycle_hash(&staged,p+56));keyvalet_admin_challenge_t c={.lifecycle=staged};CHECK(keyvalet_readiness_service_binding(10,c.boot,c.session));char text[1024],sig[129];CHECK(keyvalet_admin_successor_canonical(&c,text,sizeof(text))>0);sign(1,text,sig);CHECK(keyvalet_admin_unhex(sig,p+88,64));
        p[88]^=1;r=operate(KV_ADMIN_COMMIT,p,152,0);code(r,"INVALID_TARGET");cJSON_Delete(r);p[88]^=1;
        r=operate(KV_ADMIN_COMMIT,p,152,0);code(r,"APPLIED");finish_result(r,10);
    }
    keyvalet_lifecycle_t rotated;CHECK(keyvalet_security_lifecycle_get(&rotated)&&rotated.authority_epoch==2&&!rotated.successor_present);common(p,40);r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"INVALID_SIGNATURE");cJSON_Delete(r);
    r=operate(KV_ADMIN_VERIFY,p,40,1);code(r,"VERIFIED");finish_result(r,10);
    common(p,40);r=operate(KV_ADMIN_DEAUTHORIZE,p,40,1);code(r,"APPLIED");finish_result(r,10);CHECK(keyvalet_security_lifecycle_get(&rotated)&&rotated.state==KEYVALET_LC_DEAUTHORIZED&&rotated.authority_epoch==3&&!rotated.enabled);CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK&&keyvalet_history_bound(&journal.history));CHECK(!keyvalet_security_is_enrolled());
    common(p,40);micros+=2000000;r=begin(KV_ADMIN_VERIFY,p,40,10);code(r,"NOT_ENROLLED");cJSON_Delete(r);
    printf("ADMIN actual integration normal/recovery: %u assertions passed\n",checks);
}
static unsigned fault_action,expected_recovered;
static void deauthorization_reboot_check(bool applied);
static bool corrupt_admin;
static void fault_attempt(void){const char *selected=fault_key;unsigned mode=fault_mode;fault_key=NULL;initialize();fault_key=selected;fault_mode=mode;uint8_t p[256];common(p,sizeof(p));size_t length=41;keyvalet_admin_action_t action=KV_ADMIN_ENABLED;
    if(fault_action==1){action=KV_ADMIN_STAGE;length=161;memset(p+40,7,16);keyvalet_admin_put(p+56,2,8);point(1,p+64);mbedtls_sha256(p+64,65,p+129,0);}
    if(fault_action==2){action=KV_ADMIN_DEAUTHORIZE;length=40;}
    if(fault_action==3){action=KV_ADMIN_CONFIG;length=88;keyvalet_settings_t settings;CHECK(keyvalet_settings_get(&settings)==ESP_OK);settings.channels_approved=true;settings.sensor_enabled[3]=true;CHECK(keyvalet_settings_v5_encode(&settings,p+40));}
    if(fault_action==4){action=KV_ADMIN_COMMIT;length=152;keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc));memcpy(p+40,lc.transition,16);CHECK(keyvalet_admin_lifecycle_hash(&lc,p+56));keyvalet_admin_challenge_t c={.lifecycle=lc};CHECK(keyvalet_readiness_service_binding(10,c.boot,c.session));char text[1024],signature[129];CHECK(keyvalet_admin_successor_canonical(&c,text,sizeof(text))>0);sign(1,text,signature);CHECK(keyvalet_admin_unhex(signature,p+88,64));}
    cJSON *r=operate(action,p,length,0);
    const char *c=str(r,"code");CHECK(!strcmp(c,"PERSISTENCE_UNCERTAIN")||!strcmp(c,"RECONCILIATION_REQUIRED")||!strcmp(c,"DURABLE_INTENT_REJECTED"));CHECK(!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(r,"accepted")));cJSON_Delete(r);
    CHECK(!gpio[10]&&!gpio[3]&&!keyvalet_settings_operational_allowed());
}
static void fault_reboot(void){fault_key=NULL;fault_mode=0;counter=100;utc+=20;initialize();
    const keyvalet_admin_log_t *last=keyvalet_admin_store_latest();CHECK(last->outcome==expected_recovered);CHECK(keyvalet_admin_store_healthy());
    keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc));
    if(fault_action==2&&expected_recovered==KV_ADMIN_APPLIED_RECOVERED)CHECK(lc.state==KEYVALET_LC_DEAUTHORIZED&&!keyvalet_security_is_enrolled());
    else {uint8_t p[40];common(p,40);unsigned key=fault_action==4&&expected_recovered==KV_ADMIN_APPLIED_RECOVERED?1:0;cJSON *r=operate(KV_ADMIN_VERIFY,p,40,key);code(r,"VERIFIED");verify_receipt(r);finish_result(r,10);
        /* Original operation identity remains consumed even under a new boot. */
        if(lc.state==KEYVALET_LC_ENROLLED){uint8_t policy[41];common(policy,41);counter=1;r=operate(KV_ADMIN_ENABLED,policy,41,key);code(r,"DURABLE_INTENT_REJECTED");cJSON_Delete(r);}
    }
    if(fault_action==2)deauthorization_reboot_check(expected_recovered==KV_ADMIN_APPLIED_RECOVERED);
    CHECK(!gpio[10]&&!gpio[3]);printf("ADMIN interrupted action %u recovery %u passed (%u checks)\n",fault_action,expected_recovered,checks);
}
static void seed_staged(void){keyvalet_lifecycle_t lc;cell_t *c=find("keyvalet","trust_v1",false);CHECK(c&&keyvalet_lifecycle_decode(c->bytes,c->size,&lc));lc.state=KEYVALET_LC_STAGED;lc.successor_present=true;lc.successor_epoch=2;memset(lc.transition,8,16);point(1,lc.successor_key);mbedtls_sha256(lc.successor_key,65,lc.successor_fingerprint,0);uint8_t raw[512];CHECK(keyvalet_lifecycle_encode(&lc,raw));seed("keyvalet","trust_v1",raw,512);}
static void corrupt_store(void){
    /* A corrupt ledger blocks mutations without making VERIFY public or
     * throwing away otherwise valid trust, replay or device configuration. */
    CHECK(keyvalet_hardware_io_init(&profile)==ESP_OK);CHECK(keyvalet_settings_init()==ESP_OK);CHECK(keyvalet_security_init()==ESP_OK);CHECK(keyvalet_journal_init()==ESP_OK);CHECK(keyvalet_journal_sync_init()==ESP_OK);CHECK(keyvalet_device_controller_start(&profile)==ESP_OK);CHECK(keyvalet_readiness_service_init()==ESP_OK);keyvalet_readiness_service_network(true);CHECK(keyvalet_readiness_service_connect(10,"https://staff.example.com"));CHECK(keyvalet_admin_service_init()!=ESP_OK);CHECK(!keyvalet_admin_store_healthy());uint8_t p[41];common(p,41);cJSON *r=operate(KV_ADMIN_ENABLED,p,41,0);code(r,"RECONCILIATION_REQUIRED");cJSON_Delete(r);(void)corrupt_admin;
}
static void physical_recovery(void){initialize();unsigned writes=disk->writes;uint8_t arm[56]={1,1,3};memcpy(arm+3,keyvalet_tls_device_uid(),21);memset(arm+24,0x44,32);
    const uint8_t status[]={0};CHECK(usb_frame(status,1)&&usb_answer_count==3);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    CHECK(!usb_frame(arm,sizeof(arm))&&!keyvalet_admin_usb_physical_armed());CHECK(disk->writes==writes);
#else
    arm[3]='X';CHECK(!usb_frame(arm,sizeof(arm)));arm[3]='k';CHECK(usb_frame(arm,sizeof(arm))&&keyvalet_admin_usb_physical_armed());
    usb_mode=true;uint8_t p[40];common(p,40);cJSON *r=operate(KV_ADMIN_DEAUTHORIZE,p,40,0);code(r,"PHYSICAL_CONFIRMATION_REQUIRED");cJSON_Delete(r);CHECK(disk->writes==writes);
    keyvalet_admin_usb_button_release(10000);r=operate(KV_ADMIN_DEAUTHORIZE,p,40,0);code(r,"PHYSICAL_CONFIRMATION_REQUIRED");cJSON_Delete(r);
    keyvalet_admin_usb_button_release(4999);r=operate(KV_ADMIN_DEAUTHORIZE,p,40,0);code(r,"PHYSICAL_CONFIRMATION_REQUIRED");cJSON_Delete(r);
    keyvalet_admin_usb_button_release(5000);micros+=16000000;r=operate(KV_ADMIN_DEAUTHORIZE,p,40,0);code(r,"PHYSICAL_CONFIRMATION_REQUIRED");cJSON_Delete(r);
    /* Bounded transfer rejects mismatched digest and wrong offsets. */
    uint8_t transfer[35]={2,1};CHECK(usb_frame(transfer,35));const uint8_t bad_offset[]={3,1,0,'{'};CHECK(!usb_frame(bad_offset,sizeof(bad_offset)));CHECK(usb_frame(transfer,35));const uint8_t data[]={3,0,0,'{'};CHECK(usb_frame(data,sizeof(data)));const uint8_t finish[]={4};CHECK(!usb_frame(finish,1));CHECK(disk->writes==writes);
    micros+=60000000;keyvalet_admin_usb_expire();CHECK(!keyvalet_admin_usb_physical_armed()&&!usb_frame(transfer,35));CHECK(usb_frame(arm,sizeof(arm)));
    CHECK(keyvalet_journal_append(KEYVALET_EVENT_SENSOR_OPEN,0,1)==ESP_OK);uint8_t original_record[64],original_tls[256];memcpy(original_record,disk->flash,64);memcpy(original_tls,tls_der,256);
    micros+=5000000;keyvalet_admin_usb_button_release(5000);r=operate(KV_ADMIN_DEAUTHORIZE,p,40,0);code(r,"APPLIED");verify_receipt(r);finish_result(r,10);CHECK(!memcmp(original_record,disk->flash,64)&&!memcmp(original_tls,tls_der,256));
    CHECK(!usb_frame(arm,sizeof(arm))); /* no authority-loss reset shortcut */
#endif
    printf("ADMIN protected USB current-authority boundary: %u assertions passed\n",checks);
}
static void binding_witness(void){
    initialize();CHECK(keyvalet_journal_append(KEYVALET_EVENT_SENSOR_OPEN,0,1)==ESP_OK);
    keyvalet_journal_cursor_blob_t cursor;keyvalet_journal_cursor_encode(&cursor,1);seed("keyvalet_sync","cursor_v1",&cursor,sizeof(cursor));
    uint8_t p[112],digest[32];uint64_t produced,ack;unsigned writes=disk->writes;
    CHECK(keyvalet_journal_binding_witness(digest,&produced,&ack)==ESP_OK&&ack==1&&disk->writes==writes);
    common(p,40);cJSON *r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"VERIFIED");verify_receipt(r);finish_result(r,10);CHECK(disk->writes==writes);
    cell_t *old=find("keyvalet_sync","cursor_v1",false);CHECK(old);old->bytes[0]^=1;
    CHECK(keyvalet_journal_binding_witness(digest,&produced,&ack)!=ESP_OK);old->bytes[0]^=1;
    keyvalet_journal_cursor_encode(&cursor,UINT64_MAX);seed("keyvalet_sync","cursor_v1",&cursor,sizeof(cursor));
    CHECK(keyvalet_journal_binding_witness(digest,&produced,&ack)!=ESP_OK);
    keyvalet_journal_cursor_encode(&cursor,1);seed("keyvalet_sync","cursor_v1",&cursor,sizeof(cursor));
    CHECK(keyvalet_journal_binding_witness(digest,&produced,&ack)==ESP_OK);
    common(p,112);p[40]=1;keyvalet_admin_put(p+56,produced,8);keyvalet_admin_put(p+64,ack,8);memcpy(p+80,digest,32);
    CHECK(keyvalet_journal_append(KEYVALET_EVENT_SENSOR_CLOSED,0,1)==ESP_OK);
    r=operate(KV_ADMIN_BIND,p,112,0);code(r,"STATE_CONFLICT");finish_result(r,10);
    CHECK(keyvalet_journal_binding_witness(digest,&produced,&ack)==ESP_OK);
    common(p,112);p[40]=1;keyvalet_admin_put(p+56,produced,8);keyvalet_admin_put(p+64,ack,8);memcpy(p+80,digest,32);
    r=operate(KV_ADMIN_BIND,p,112,0);code(r,"APPLIED");finish_result(r,10);
    keyvalet_journal_stats_t journal;CHECK(keyvalet_journal_get_stats(&journal)==ESP_OK&&journal.history.ack==1);
    CHECK(keyvalet_journal_binding_witness(digest,&produced,&ack)!=ESP_OK);
    common(p,40);r=operate(KV_ADMIN_VERIFY,p,40,0);code(r,"VERIFIED");verify_receipt(r);finish_result(r,10);
    printf("ADMIN journal witness/legacy ACK: %u assertions passed\n",checks);
}
#include "m6_deauthorization_verify_cases.h"
#include "../main/device_controller.c"
static void inject_pending_input(void){sensor_observed(1,true,false,s_input_generation);}
#include "operational_ws_handler.h"
static void maintenance_ready(void);
#include "operational_cases.h"
#include "m6_maintenance_cases.h"
static cJSON *diagnostic(int fd,const char *type,const char *id)
{
    char query[384],reply[2048];
    snprintf(query,sizeof(query),"{\"type\":\"%s\",\"protocol_version\":1,\"request_id\":\"%032x\""
        "%s%s%s}",type,counter,id?",\"snapshot_id\":\"":"",id?id:"",id?"\"":"");
    if(!strncmp(type,"admin_",6))return send(fd,query);
    int n=keyvalet_readiness_service_handle(fd,query,strlen(query),reply,sizeof(reply));
    CHECK(n>0&&(size_t)n<sizeof(reply));
    cJSON *r=cJSON_Parse(reply);CHECK(r);return r;
}

static void snapshot_contention(void)
{
    initialize();
    maintenance_ready();
    CHECK(keyvalet_readiness_service_connect(12,"https://staff.example.com"));
    CHECK(keyvalet_readiness_service_connect(13,"https://staff.example.com"));
    CHECK(!keyvalet_readiness_service_connect(14,"https://staff.example.com"));
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    operational_ready_fd=11;operational_ready();operational_ready_fd=10;
    cJSON *first=diagnostic(10,"diagnostics_begin",NULL);
    cJSON *second=diagnostic(11,"diagnostics_begin",NULL);
    CHECK(!strcmp(str(first,"type"),"diagnostics_snapshot"));
    CHECK(!strcmp(str(second,"type"),"diagnostics_snapshot"));
    micros+=1000000;utc++;
    operational_ready();operational_ready_fd=11;operational_ready();operational_ready_fd=10;
#endif
    uint8_t verify[40],off[41];common(verify,40);common(off,41);
    cJSON *receipt=operate(KV_ADMIN_VERIFY,verify,40,0);code(receipt,"VERIFIED");
    verify_receipt(receipt);
    cJSON *r=release_receipt(receipt,11);code(r,"NOT_AUTHORIZED");cJSON_Delete(r);
    cJSON *bad=cJSON_Duplicate(receipt,true);
    cJSON_ReplaceItemInObjectCaseSensitive(bad,"operation_id",cJSON_CreateString("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"));
    r=release_receipt(bad,10);code(r,"NOT_AUTHORIZED");cJSON_Delete(r);cJSON_Delete(bad);
    unsigned writes=disk->writes,signatures=receipt_signatures;
    keyvalet_lifecycle_t before,after;
    CHECK(keyvalet_security_lifecycle_get(&before));
    r=operate(KV_ADMIN_ENABLED,off,41,0);code(r,"RECEIPT_OUTSTANDING");cJSON_Delete(r);
    r=operate(KV_ADMIN_VERIFY,verify,40,0);code(r,"RECEIPT_OUTSTANDING");cJSON_Delete(r);
    cJSON *challenge=begin(KV_ADMIN_ENABLED,off,41,12);
    CHECK(!strcmp(str(challenge,"type"),"admin_challenge"));
    r=proof(challenge,0,12,NULL,NULL);code(r,"RECEIPT_BUSY");cJSON_Delete(r);
    CHECK(disk->writes==writes&&receipt_signatures==signatures);
    CHECK(keyvalet_security_lifecycle_get(&after)&&after.policy_revision==before.policy_revision);
    r=send(12,last_proof);code(r,"CHALLENGE_USED");cJSON_Delete(r);
    verify_receipt(receipt);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    r=diagnostic(10,"admin_diagnostics_begin",NULL);code(r,"BUSY");cJSON_Delete(r);
    r=diagnostic(10,"admin_diagnostics_release",str(first,"snapshot_id"));code(r,"NOT_AUTHORIZED");cJSON_Delete(r);
    r=diagnostic(11,"diagnostics_release",str(first,"snapshot_id"));code(r,"NOT_AUTHORIZED");cJSON_Delete(r);
    r=diagnostic(10,"diagnostics_release",str(first,"snapshot_id"));code(r,"RELEASED");cJSON_Delete(r);
    cJSON_Delete(first);
#endif
    cJSON *maintenance=diagnostic(10,"admin_diagnostics_begin",NULL);
    CHECK(!strcmp(str(maintenance,"type"),"admin_diagnostics_snapshot"));
    r=diagnostic(10,"admin_diagnostics_begin",NULL);code(r,"SNAPSHOT_OUTSTANDING");cJSON_Delete(r);
    r=diagnostic(11,"admin_diagnostics_release",str(maintenance,"snapshot_id"));
    code(r,"MAINTENANCE_AUTHORIZATION_REQUIRED");cJSON_Delete(r);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    r=diagnostic(10,"diagnostics_release",str(maintenance,"snapshot_id"));code(r,"NOT_AUTHORIZED");cJSON_Delete(r);
    r=diagnostic(11,"diagnostics_release",str(second,"snapshot_id"));code(r,"RELEASED");cJSON_Delete(r);
    cJSON_Delete(second);
#endif
    r=diagnostic(10,"admin_diagnostics_release",str(maintenance,"snapshot_id"));code(r,"RELEASED");
    CHECK(!strcmp(str(r,"operation_id"),str(maintenance,"operation_id")));cJSON_Delete(r);
    r=diagnostic(10,"admin_diagnostics_release",str(maintenance,"snapshot_id"));code(r,"SNAPSHOT_EXPIRED_OR_UNKNOWN");cJSON_Delete(r);
    cJSON_Delete(maintenance);
    r=release_receipt(receipt,10);code(r,"RELEASED");cJSON_Delete(r);
    fail_receipt_id=true;
    r=operate(KV_ADMIN_ENABLED,off,41,0);code(r,"RECEIPT_UNAVAILABLE");cJSON_Delete(r);
    fail_receipt_id=false;CHECK(disk->writes==writes);
    r=operate(KV_ADMIN_ENABLED,off,41,0);code(r,"APPLIED");
    cJSON *stale=release_receipt(receipt,10);code(stale,"SNAPSHOT_EXPIRED_OR_UNKNOWN");cJSON_Delete(stale);
    cJSON_Delete(receipt);
    verify_receipt(r);
    micros+=29999999;
    verify_receipt(r);
    ++micros;
    stale=release_receipt(r,10);code(stale,"SNAPSHOT_EXPIRED_OR_UNKNOWN");cJSON_Delete(stale);cJSON_Delete(r);
    common(verify,40);receipt=operate(KV_ADMIN_VERIFY,verify,40,0);code(receipt,"VERIFIED");
    maintenance=diagnostic(10,"admin_diagnostics_begin",NULL);
    CHECK(!strcmp(str(maintenance,"type"),"admin_diagnostics_snapshot"));
    keyvalet_readiness_service_disconnect(10);keyvalet_admin_service_disconnect(10);
    CHECK(keyvalet_readiness_service_connect(10,"https://staff.example.com"));
    r=diagnostic(10,"admin_diagnostics_release",str(maintenance,"snapshot_id"));
    code(r,"MAINTENANCE_AUTHORIZATION_REQUIRED");cJSON_Delete(r);cJSON_Delete(maintenance);
    r=release_receipt(receipt,10);code(r,"SNAPSHOT_EXPIRED_OR_UNKNOWN");cJSON_Delete(r);cJSON_Delete(receipt);
    r=operate(KV_ADMIN_VERIFY,verify,40,0);code(r,"VERIFIED");finish_result(r,10);
    printf("PASS snapshot ownership, contention, pre-mutation reservation and cleanup: %u checks\n",checks);
}
#include "m6_boot_health_cases.h"
#include "m6_dual_cases.h"
static void child(void (*test)(void)){pid_t pid=fork();CHECK(pid>=0);if(!pid){test();fflush(stdout);_exit(0);}int status;CHECK(waitpid(pid,&status,0)==pid);CHECK(WIFEXITED(status)&&!WEXITSTATUS(status));}
int main(void){dual_step=getenv("KEYVALET_DUAL_STEP");int fd=-1;if(dual_step){fd=open(getenv("KEYVALET_DUAL_STATE"),O_RDWR|O_CREAT,0600);CHECK(fd>=0&&!ftruncate(fd,sizeof(*disk)));}
    disk=mmap(NULL,sizeof(*disk),PROT_READ|PROT_WRITE,MAP_SHARED|(dual_step?0:MAP_ANONYMOUS),fd,0);if(fd>=0)close(fd);CHECK(disk!=MAP_FAILED);for(unsigned i=0;i<3;i++){mbedtls_ecp_keypair_init(&keys[i]);if(dual_step){CHECK(!mbedtls_ecp_group_load(&keys[i].MBEDTLS_PRIVATE(grp),MBEDTLS_ECP_DP_SECP256R1));CHECK(!mbedtls_mpi_lset(&keys[i].MBEDTLS_PRIVATE(d),i+2));CHECK(!mbedtls_ecp_mul(&keys[i].MBEDTLS_PRIVATE(grp),&keys[i].MBEDTLS_PRIVATE(Q),&keys[i].MBEDTLS_PRIVATE(d),&keys[i].MBEDTLS_PRIVATE(grp).G,rng,NULL));}else CHECK(!mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,&keys[i],rng,NULL));}
    mbedtls_pk_context pk;mbedtls_pk_init(&pk);CHECK(!mbedtls_pk_setup(&pk,mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)));CHECK(!mbedtls_ecp_group_copy(&mbedtls_pk_ec(pk)->MBEDTLS_PRIVATE(grp),&keys[2].MBEDTLS_PRIVATE(grp)));CHECK(!mbedtls_ecp_copy(&mbedtls_pk_ec(pk)->MBEDTLS_PRIVATE(Q),&keys[2].MBEDTLS_PRIVATE(Q)));CHECK(!mbedtls_mpi_copy(&mbedtls_pk_ec(pk)->MBEDTLS_PRIVATE(d),&keys[2].MBEDTLS_PRIVATE(d)));int n=mbedtls_pk_write_key_der(&pk,tls_der,sizeof(tls_der));CHECK(n>0);tls_length=n;memmove(tls_der,tls_der+sizeof(tls_der)-n,(size_t)n);mbedtls_pk_free(&pk);
    if(dual_step){dual_run();return 0;}
    for(operational_case=0;operational_case<11;operational_case++){fresh();child(operational_cases);}
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    for(operational_case=11;operational_case<=13;operational_case++){
        fresh();child(operational_cases);
        if(operational_case==12)child(operational_reboot);
    }
#endif
    fresh();child(snapshot_contention);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
    for(ack_failure=1;ack_failure<=4;++ack_failure){
        fresh();child(ack_failure_attempt);child(ack_failure_reboot);
    }
#endif
    fresh();child(acceptance);fresh();child(security_matrix);fresh();child(physical_recovery);fresh();child(binding_witness);
    fresh();child(post_deauthorization_lost_receipt);fresh();child(post_deauthorization_missing_receipt);
    fresh();child(post_deauthorization_enrolled);fresh();child(post_deauthorization_uncertain);
    fresh();child(post_deauthorization_reenrolled);
    fresh();child(maintenance_firmware);fresh();child(maintenance_tls);maintenance_failure=1;fresh();child(maintenance_tls);maintenance_failure=0;fresh();child(maintenance_auth_matrix);
    for(maintenance_failure=0;maintenance_failure<12;maintenance_failure++){fresh();child(maintenance_transfer_failure);}
    for(maintenance_failure=1;maintenance_failure<=2;maintenance_failure++){fresh();child(maintenance_storage_failure);child(maintenance_storage_reboot);}
    fresh();child(maintenance_selection_uncertain);
    for(boot_health_case=0;boot_health_case<4;boot_health_case++){fresh();child(maintenance_boot_health);}
    for(boot_health_case=0;boot_health_case<3;boot_health_case++){fresh();child(maintenance_health_loss);}
    fresh();child(maintenance_completed_stage);child(maintenance_completed_stage_reboot);
    fresh();child(maintenance_partial_stage);child(maintenance_partial_stage_reboot);
    for(fault_action=0;fault_action<5;fault_action++)for(unsigned mode=1;mode<=2;mode++){
        fresh();if(fault_action==4)seed_staged();fault_key=fault_action==3?"settings":"trust_v1";fault_mode=mode;
        child(fault_attempt);expected_recovered=mode==1?KV_ADMIN_NOT_APPLIED_RECOVERED:KV_ADMIN_APPLIED_RECOVERED;child(fault_reboot);
    }
    fault_action=0;
    for(unsigned mode=2;mode<=5;mode++){
        fresh();fault_key=mode==2?"r000":"a1";fault_mode=mode==3?2:mode;
        child(fault_attempt);expected_recovered=mode==2||mode==3?KV_ADMIN_NOT_APPLIED_RECOVERED:mode==5?KV_ADMIN_APPLIED:KV_ADMIN_APPLIED_RECOVERED;child(fault_reboot);
    }
    fresh();fault_key="trust_v1";fault_mode=2;child(fault_attempt);fault_key=NULL;fault_mode=0;
    cell_t *bad=find("replay_nvs/admin_v1","a1",false);CHECK(bad);bad->bytes[100]^=1;child(corrupt_store);
    return 0;
}

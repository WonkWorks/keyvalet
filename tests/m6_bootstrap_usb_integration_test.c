/* Production USB task/parser/dispatch, bootstrap, physical confirmation,
 * P-256 security and lifecycle persistence. Model serial/ROM/NVS/GPIO only;
 * unrelated TLS/network/ADMIN services are unavailable in this fixture. */
#include <assert.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define TAG security_TAG
#include "../main/security.c"
#undef TAG
#include "../main/usb_provision.c"
#include "bootstrap.h"
#include "bootstrap_usb.h"
#include "admin_usb.h"
#include "factory_usb.h"
#include "admin_protocol.h"
#include "esp_image_format.h"
#include "esp_flash.h"
#include "mbedtls/ecdsa.h"
#include "journal.h"
#include "replay_record.h"

typedef struct {uint8_t trust[512],old_proof[129];size_t size;unsigned writes,selection,boots,checks;int fault;} disk_t;
static disk_t *disk;
static uint8_t pending[512],apps[2][128],loader[128],input[2048],output[4096];
static size_t pending_size,input_size,input_at,output_size;
static jmp_buf drained;
static int64_t micros=1000000;
static unsigned random_counter;
static bool healthy=true,image_ok=true,maintenance,output_active;
static esp_ota_img_states_t ota_state=ESP_OTA_IMG_VALID;
static const esp_partition_t partitions[2]={{.type=0,.subtype=16,.address=0x10000,.size=0x280000},
 {.type=0,.subtype=17,.address=0x290000,.size=0x280000}};
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
#define RUNNING 0
#define INTENT 1
#else
#define RUNNING 1
#define INTENT 2
#endif
static unsigned boot_partition=RUNNING;
static uint8_t key[65],fp[32],legacy_hash[32];
static uint8_t table_bytes[3072];
static uint8_t test_rpc=KEYVALET_BOOTSTRAP_USB_RPC;
static bool tls_ok=true;
static const char uid[]="keyvalet-001122abcdef";
static keyvalet_led_feedback_t led_feedback;
void keyvalet_status_led_confirm(keyvalet_led_confirmation_t state,uint32_t lifetime){
 keyvalet_led_confirmation(&led_feedback,state,(uint32_t)(micros/1000),lifetime);
}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"bootstrap USB line %d: %s\n",__LINE__,#x);abort();}disk->checks++;}while(0)
SemaphoreHandle_t xSemaphoreCreateMutex(void){SemaphoreHandle_t m=malloc(sizeof(*m));assert(m&&!pthread_mutex_init(m,NULL));return m;}
int xSemaphoreTake(SemaphoreHandle_t m,unsigned t){(void)t;return !pthread_mutex_lock(m);}
int xSemaphoreGive(SemaphoreHandle_t m){return !pthread_mutex_unlock(m);}
void esp_fill_random(void *p,size_t n){uint8_t *b=p;for(size_t i=0;i<n;i++)b[i]=(uint8_t)(++random_counter+disk->boots*19);}
int64_t esp_timer_get_time(void){return micros;}
esp_err_t esp_read_mac(uint8_t *m,int t){(void)t;const uint8_t mac[]={0,0x11,0x22,0xab,0xcd,0xef};memcpy(m,mac,6);return ESP_OK;}
esp_err_t nvs_open(const char *name,int mode,nvs_handle_t *h){CHECK(!strcmp(name,"keyvalet")&&mode==NVS_READWRITE);*h=1;return ESP_OK;}
esp_err_t nvs_get_blob(nvs_handle_t h,const char *name,void *p,size_t *n){CHECK(h==1&&!strcmp(name,"trust_v1"));if(!disk->size)return ESP_ERR_NVS_NOT_FOUND;size_t cap=*n;*n=disk->size;if(!p)return ESP_OK;if(cap<disk->size)return ESP_ERR_NVS_INVALID_LENGTH;memcpy(p,disk->trust,disk->size);if(disk->fault==3&&disk->size==512)((uint8_t*)p)[20]^=1;return ESP_OK;}
esp_err_t nvs_set_blob(nvs_handle_t h,const char *name,const void *p,size_t n){CHECK(h==1&&!strcmp(name,"trust_v1")&&n==512);memcpy(pending,p,n);pending_size=n;disk->writes++;return ESP_OK;}
esp_err_t nvs_commit(nvs_handle_t h){CHECK(h==1);if(disk->fault==1)return ESP_FAIL;memcpy(disk->trust,pending,pending_size);disk->size=pending_size;return disk->fault==2?ESP_FAIL:ESP_OK;}
esp_err_t keyvalet_replay_store_init(bool enrolled,keyvalet_replay_window_t *r){CHECK(enrolled||!disk->size);memset(r,0,sizeof(*r));return ESP_OK;}
bool keyvalet_settings_healthy(void){return healthy;}
bool keyvalet_maintenance_healthy(void){return healthy;}
esp_err_t keyvalet_lock_maintenance_begin(void){CHECK(!maintenance);maintenance=true;return ESP_OK;}
void keyvalet_lock_maintenance_end(void){CHECK(maintenance);maintenance=false;}
esp_err_t keyvalet_lock_status_get(keyvalet_lock_status_t *s){memset(s,0,sizeof(*s));s->phase=KEYVALET_LOCK_PHASE_READY;s->active[0]=output_active;return ESP_OK;}
esp_err_t keyvalet_journal_get_stats(keyvalet_journal_stats_t *s){memset(s,0,sizeof(*s));s->health=KEYVALET_JOURNAL_HEALTHY;return ESP_OK;}
bool keyvalet_readiness_service_boot(char boot[33]){snprintf(boot,33,"%032x",disk->boots);return true;}
const char *keyvalet_tls_device_uid(void){return uid;}
void keyvalet_admin_service_disconnect(int fd){(void)fd;}
int keyvalet_admin_service_usb(const char *r,size_t n,const char *b,const char *s,bool p,char *out,size_t cap){(void)r;(void)n;(void)b;(void)s;(void)p;(void)out;(void)cap;return 0;}
const esp_partition_t *esp_ota_get_running_partition(void){return &partitions[RUNNING];}
const esp_partition_t *esp_ota_get_boot_partition(void){return &partitions[boot_partition];}
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *p){(void)p;return &partitions[1-RUNNING];}
esp_err_t esp_ota_get_state_partition(const esp_partition_t *p,esp_ota_img_states_t *s){(void)p;*s=ota_state;return ESP_OK;}
esp_err_t esp_ota_mark_app_valid_cancel_rollback(void){ota_state=ESP_OTA_IMG_VALID;return ESP_OK;}
esp_err_t esp_ota_get_partition_description(const esp_partition_t *p,esp_app_desc_t *d){memset(d,0,sizeof(*d));strcpy(d->project_name,"keyvalet");strcpy(d->idf_ver,"v5.5.5");strcpy(d->version,p==&partitions[0]?"0.6.0-m6-recovery":"0.6.0-m6-normal");return ESP_OK;}
esp_err_t esp_image_verify(int mode,const esp_partition_pos_t *p,esp_image_metadata_t *m){(void)mode;(void)p;m->image_len=128;return image_ok?ESP_OK:ESP_FAIL;}
esp_err_t esp_partition_read(const esp_partition_t *p,size_t at,void *out,size_t n){CHECK(at+n<=128);memcpy(out,apps[p==&partitions[0]?0:1]+at,n);return ESP_OK;}
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *p){CHECK(p==&partitions[1]);boot_partition=1;disk->selection++;return disk->fault==2?ESP_FAIL:ESP_OK;}
void *esp_flash_default_chip;
esp_err_t esp_flash_read(void *chip,void *out,uint32_t at,size_t n){(void)chip;if(at>=0x8000&&at+n<=0x8c00){memcpy(out,table_bytes+at-0x8000,n);return ESP_OK;}CHECK(at+n<=128);memcpy(out,loader+at,n);return ESP_OK;}
esp_err_t keyvalet_tls_public_status_get(keyvalet_tls_public_status_t *s){memset(s,0,sizeof(*s));s->active=s->ready=s->writable=s->fingerprints_valid=tls_ok;memset(s->spki_sha256,0x11,32);memset(s->leaf_sha256,0x22,32);return ESP_OK;}
bool usb_serial_jtag_is_connected(void){return true;}
int usb_serial_jtag_write_bytes(const void *p,size_t n,unsigned t){(void)t;CHECK(output_size+n<=sizeof(output));memcpy(output+output_size,p,n);output_size+=n;return (int)n;}
int usb_serial_jtag_read_bytes(void *p,size_t n,unsigned t){(void)t;CHECK(n==1);if(input_at==input_size)longjmp(drained,1);*(uint8_t*)p=input[input_at++];return 1;}
const esp_app_desc_t *esp_app_get_description(void){static esp_app_desc_t d;return &d;}
const char *keyvalet_network_device_id(void){return "keyvalet-abcdef";}
esp_err_t keyvalet_network_status_get(keyvalet_network_status_t *s){memset(s,0,sizeof(*s));
#ifdef FACTORY_TEST
 s->connected=tls_ok;
#endif
 return ESP_OK;}
esp_err_t keyvalet_network_configure(const keyvalet_wifi_credentials_t *c){(void)c;return ESP_ERR_NOT_ALLOWED;}
esp_err_t keyvalet_network_scan(void){return ESP_ERR_NOT_ALLOWED;}
void keyvalet_tls_status_get(keyvalet_tls_status_t *s){memset(s,0,sizeof(*s));}
bool keyvalet_tls_usb_handle(const uint8_t *b,size_t n,keyvalet_tls_usb_reply_t r){(void)b;(void)n;(void)r;return false;}
void keyvalet_tls_usb_expire(void){}

static char answers[6][256];static unsigned answer_count;
static bool exchange(const uint8_t *body,size_t n,int corruption){
 uint8_t payload[255]={test_rpc,(uint8_t)n};memcpy(payload+2,body,n);
 if(corruption==2)payload[0]=0x85;
 if(corruption==3)payload[1]--;
 input_size=keyvalet_improv_frame(input,3,payload,n+2);input_at=output_size=answer_count=0;
 if(corruption==1)input[input_size-1]^=1;
 if(!setjmp(drained))usb_task(NULL);
 bool success=false;
 for(size_t at=0;at+10<=output_size;at++)if(!memcmp(output+at,"IMPROV",6)){
  size_t length=output[at+8],end=at+10+length;CHECK(end<=output_size);
  uint8_t checksum=0;for(size_t i=at;i<end-1;i++)checksum+=output[i];CHECK(checksum==output[end-1]);
  if(output[at+7]==4&&output[at+9]==test_rpc){
   size_t cursor=at+11;while(cursor<end-1){size_t size=output[cursor++];CHECK(answer_count<6&&size<256&&cursor+size<=end-1);memcpy(answers[answer_count],output+cursor,size);answers[answer_count++][size]=0;cursor+=size;}success=true;
  }
  at=end-1;
 }
 return success;
}
static void put32(uint8_t *p,uint32_t n){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(n>>(8*i));}
static void encode(const uint8_t *p,size_t n,char *out){static const char d[]="0123456789abcdef";for(size_t i=0;i<n;i++){out[2*i]=d[p[i]>>4];out[2*i+1]=d[p[i]&15];}out[2*n]=0;}
static int rng(void *c,unsigned char *out,size_t n){(void)c;memset(out,0,n);out[n-1]=7;return 0;}
static void sign_message(const char *message,bool wrong,uint8_t signature[64]){
 mbedtls_ecp_group g;mbedtls_ecp_group_init(&g);mbedtls_mpi d,r,s;mbedtls_mpi_init(&d);mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);uint8_t h[32];
 CHECK(!mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256R1));CHECK(!mbedtls_mpi_lset(&d,wrong?2:1));CHECK(!mbedtls_sha256((const uint8_t*)message,strlen(message),h,0));
 CHECK(!mbedtls_ecdsa_sign(&g,&r,&s,&d,h,32,rng,NULL));CHECK(!mbedtls_mpi_write_binary(&r,signature,32));CHECK(!mbedtls_mpi_write_binary(&s,signature+32,32));
 mbedtls_mpi_free(&d);mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);mbedtls_ecp_group_free(&g);
}
static void request(uint8_t begin[195]){memset(begin,0,195);begin[0]=1;begin[1]=INTENT;memcpy(begin+2,uid,21);memcpy(begin+23,fp,32);memcpy(begin+55,legacy_hash,32);mbedtls_sha256(apps[1],128,begin+87,0);mbedtls_sha256(apps[0],128,begin+119,0);mbedtls_sha256(loader,128,begin+151,0);put32(begin+183,128);put32(begin+187,128);put32(begin+191,128);}
static void proof(const uint8_t begin[195],const char *nonce,uint8_t p[129],bool wrong){char bh[391],params[129],message[640];memset(p,0,129);p[0]=2;
 if(INTENT==2)memset(p+65,3,64);
 encode(begin,195,bh);encode(p+65,64,params);snprintf(message,sizeof(message),"KEYVALET-BOOTSTRAP-V1\n%s\n%s\n%s\n",bh,nonce,params);sign_message(message,wrong,p+1);
}
static void setup(void){
 CHECK(keyvalet_security_init()==ESP_OK);
 keyvalet_trial_health_t h={true,true,true,true,true,true,true,true,
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
 true
#else
 false
#endif
 };CHECK(keyvalet_trial_confirm(&h)==ESP_OK);
}
static void scenario(unsigned which){
 if(which==9){disk->trust[100]^=1;CHECK(keyvalet_security_init()!=ESP_OK);uint8_t zero=0;CHECK(!exchange(&zero,1,0));return;}
 setup();uint8_t begin[195],p[129];request(begin);
 if(which==0){uint8_t zero=0;CHECK(exchange(&zero,1,0)&&answer_count==6&&!strcmp(answers[0],"BOOTSTRAP-USB-V1"));CHECK(!exchange(&zero,1,1));CHECK(!exchange(&zero,1,2));CHECK(!exchange(&zero,1,3));zero=255;CHECK(!exchange(&zero,1,0));return;}
 if(which==1){begin[11]^=1;CHECK(!exchange(begin,195,0));return;}
 if(which==2){begin[23]^=1;CHECK(!exchange(begin,195,0));return;}
 if(which==3){begin[55]^=1;CHECK(!exchange(begin,195,0));return;}
 if(which==4){begin[1]=3;CHECK(!exchange(begin,195,0));return;}
 if(which==15){uint8_t q[85]={4};memset(q+1,1,48);memcpy(q+49,begin+119,32);put32(q+81,128);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
 CHECK(exchange(q,85,0)&&answer_count==1&&strlen(answers[0])==250);
 CHECK(!strncmp(answers[0],"010f",4));
 char nonce_hex[33];encode(q+1,16,nonce_hex);CHECK(!memcmp(answers[0]+78,nonce_hex,32));
 q[49]^=1;CHECK(!exchange(q,85,0));q[49]^=1;
 ota_state=ESP_OTA_IMG_PENDING_VERIFY;CHECK(!exchange(q,85,0));ota_state=ESP_OTA_IMG_VALID;
 output_active=true;CHECK(!exchange(q,85,0));output_active=false;
 healthy=false;CHECK(!exchange(q,85,0));
#else
 CHECK(!exchange(q,85,0));
#endif
 return;}
 if(which==16){begin[1]=INTENT==1?2:1;CHECK(!exchange(begin,195,0));return;}
 CHECK(exchange(begin,195,0)&&answer_count==4&&!strcmp(answers[0],"CHALLENGE"));char nonce[65];strcpy(nonce,answers[1]);proof(begin,nonce,p,which==5);
 memcpy(disk->old_proof,p,sizeof(p));
 if(which==6){micros+=60000001;CHECK(!exchange(p,129,0));return;}
 if(which!=7){micros+=5000000;keyvalet_admin_usb_button_release(which==8?10000:5000);}
 if(which==5||which==7||which==8){CHECK(!exchange(p,129,0));CHECK(!disk->writes&&!disk->selection);return;}
 if(which==19){micros+=16000000;CHECK(!exchange(p,129,0));CHECK(!disk->writes&&!disk->selection);return;}
 if(which==18){CHECK(exchange(begin,195,0)&&strcmp(answers[1],nonce));micros+=5000000;
  keyvalet_admin_usb_button_release(5000);CHECK(!exchange(p,129,0));CHECK(!disk->writes&&!disk->selection);return;}
 if(which==10)image_ok=false;
 if(which==11)disk->fault=1;
 if(which==12)disk->fault=2;
 if(which==13)disk->fault=3;
 if(which==14)ota_state=ESP_OTA_IMG_PENDING_VERIFY;
 CHECK(exchange(p,129,0)&&answer_count==1);
 bool success=which==17;
 CHECK(!strcmp(answers[0],success?(INTENT==1?"TRIAL_SELECTED":"APPLIED_REBOOT_REQUIRED"):"UNCERTAIN_STOP_AND_INSPECT"));
 CHECK(!exchange(p,129,0)); /* consumed nonce, even after ambiguous commit */
 if(success){CHECK(INTENT==1?disk->selection==1:disk->size==512);}
}
static void reboot_check(void){setup();CHECK(!exchange(disk->old_proof,129,0));uint8_t q=0,begin[195];CHECK(exchange(&q,1,0));
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
 if(disk->size==512){CHECK(!strcmp(answers[0],"M6_LIFECYCLE_PRESENT"));request(begin);CHECK(!exchange(begin,195,0));}
 else {CHECK(!strcmp(answers[0],"BOOTSTRAP-USB-V1"));}
#else
 (void)begin;
#endif
}
static void child(unsigned which,bool reboot){pid_t p=fork();CHECK(p>=0);if(!p){disk->boots++;if(reboot)reboot_check();else scenario(which);_exit(0);}int status;CHECK(waitpid(p,&status,0)==p&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
#ifdef FACTORY_TEST
#include "m6_factory_usb_cases.h"
#endif
int main(void){disk=mmap(NULL,sizeof(*disk),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(disk!=MAP_FAILED);
 mbedtls_ecp_group g;mbedtls_ecp_group_init(&g);CHECK(!mbedtls_ecp_group_load(&g,MBEDTLS_ECP_DP_SECP256R1));size_t n;CHECK(!mbedtls_ecp_point_write_binary(&g,&g.G,MBEDTLS_ECP_PF_UNCOMPRESSED,&n,key,65));mbedtls_ecp_group_free(&g);mbedtls_sha256(key,65,fp,0);
 memset(apps[0],7,128);memset(apps[1],8,128);memset(loader,9,128);
#ifdef FACTORY_TEST
 return factory_main();
#endif
 unsigned scenarios=0;
 for(unsigned which=0;which<=19;which++){
  unsigned checks=disk->checks;memset(disk,0,sizeof(*disk));disk->checks=checks;disk->size=104;put32(disk->trust,0x4b565452);put32(disk->trust+4,1);memcpy(disk->trust+8,"keyvalet-abcdef",15);memcpy(disk->trust+32,key,65);put32(disk->trust+100,keyvalet_replay_crc32(disk->trust,100));mbedtls_sha256(disk->trust,104,legacy_hash,0);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
  if(which==11||which==13)continue;
#endif
  child(which,false);scenarios++;
  if(which==11||which==12||which==13||which==17){disk->fault=0;child(0,true);}
 }
 printf("M6 bootstrap production USB %s: %u scenarios, %u checks passed\n",INTENT==1?"recovery":"normal",scenarios,disk->checks);
}

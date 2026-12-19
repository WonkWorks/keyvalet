/* Included in the production USB/security fixture. No live keys or hardware. */
#include "image_role.h"
/* Release platform persistence is faulted separately by release_device_test.c.
 * These spies test its boundary with actual USB/FRESH/security/trust readback. */
static bool release_model,release_bound,release_target_ok=true,release_intent_ok=true;
static unsigned release_intent_calls;
static uint8_t release_expected[512];
bool keyvalet_release_blocked(void){return release_model;}
bool keyvalet_release_adopting(void){return release_model;}
bool keyvalet_release_fresh_bound(void){return release_model&&release_bound;}
bool keyvalet_release_target(const keyvalet_lifecycle_t *state){
 if(!release_model)return true;
 uint8_t raw[512];return release_target_ok&&keyvalet_lifecycle_encode(state,raw)&&!memcmp(raw,release_expected,512);
}
esp_err_t keyvalet_release_fresh_intent(const keyvalet_lifecycle_t *state,const uint8_t spki[32],const uint8_t leaf[32],const uint8_t hash[32]){
 if(!release_model)return ESP_OK;
 CHECK(keyvalet_release_target(state)&&spki[0]==0x11&&leaf[0]==0x22&&hash[0]);
 ++release_intent_calls;if(!release_intent_ok)return ESP_FAIL;release_bound=true;return ESP_OK;
}
static void fresh_request(uint8_t request[420]){
 memset(request,0,420);request[0]=request[1]=1;memcpy(request+2,uid,21);
 memset(request+23,3,32);memcpy(request+55,key,65);memcpy(request+120,fp,32);
 memset(request+152,4,32);mbedtls_sha256(apps[1],128,request+184,0);
 mbedtls_sha256(apps[0],128,request+216,0);mbedtls_sha256(loader,128,request+248,0);
 mbedtls_sha256(table_bytes,3072,request+280,0);
 put32(request+312,128);put32(request+316,128);put32(request+320,128);
 memset(request+324,0x11,32);memset(request+356,0x22,32);memset(request+388,5,32);
}
static bool upload_fresh(uint8_t request[420]){
 uint8_t start[35]={1,164,1};mbedtls_sha256(request,420,start+3,0);
 if(!exchange(start,sizeof(start),0))return false;
 for(size_t at=0;at<420;){uint8_t chunk[223]={2,(uint8_t)at,(uint8_t)(at>>8)};
  size_t n=420-at;if(n>220)n=220;memcpy(chunk+3,request+at,n);if(!exchange(chunk,n+3,0))return false;at+=n;}
 uint8_t arm=3;return exchange(&arm,1,0);
}
static void fresh_signature(uint8_t request[420],uint8_t proof_bytes[65],bool wrong){
 char rh[841],message[1024],nonce[65],boot[33];strcpy(nonce,answers[1]);strcpy(boot,answers[2]);
 encode(request,420,rh);snprintf(message,sizeof(message),"KEYVALET-FRESH-ENROLL-V1\nFRESH\n%s\n%s\n%s\n",rh,boot,nonce);
 proof_bytes[0]=5;sign_message(message,wrong,proof_bytes+1);
}
static void factory_status(const char *classification){
 unsigned writes=disk->writes,selections=disk->selection;uint8_t q[33]={0};memset(q+1,7,32);
 CHECK(exchange(q,sizeof(q),0)&&answer_count==3&&!strcmp(answers[0],"FACTORY-USB-V1"));
 size_t total=strtoul(answers[1],NULL,10);char digest_hex[65];strcpy(digest_hex,answers[2]);char json[1536]={0};CHECK(total<sizeof(json));
 for(size_t at=0;at<total;){size_t n=total-at;if(n>100)n=100;uint8_t read[4]={4,(uint8_t)at,(uint8_t)(at>>8),(uint8_t)n};
  CHECK(exchange(read,sizeof(read),0)&&answer_count==1);CHECK(keyvalet_admin_unhex(answers[0],(uint8_t*)json+at,n));at+=n;}
 CHECK(strstr(json,classification)&&strstr(json,uid)&&strstr(json,"\"actuation_inhibited\":" KEYVALET_ACTUATION_INHIBITED_JSON));
 uint8_t digest[32];char actual[65];mbedtls_sha256((const uint8_t*)json,total,digest,0);encode(digest,32,actual);CHECK(!strcmp(actual,digest_hex));
 cJSON *status=cJSON_Parse(json);CHECK(status);const cJSON *offset=cJSON_GetObjectItemCaseSensitive(status,"offset");CHECK(cJSON_IsNumber(offset)&&offset->valueint==partitions[RUNNING].address);
 char nh[65];encode(q+1,32,nh);CHECK(!strcmp(cJSON_GetObjectItemCaseSensitive(status,"nonce")->valuestring,nh));
 CHECK(!strcmp(cJSON_GetObjectItemCaseSensitive(status,"variant")->valuestring,RUNNING==1?"normal":"recovery"));
 cJSON_Delete(status);
 CHECK(disk->writes==writes&&disk->selection==selections);
}
static void factory_scenario(unsigned which){
 test_rpc=KEYVALET_FACTORY_USB_RPC;disk->boots=1;
 if(which==30){disk->size=104;memset(disk->trust,0,104);CHECK(keyvalet_security_init()!=ESP_OK);factory_status("INVALID");return;}
 if(which==31||which==32){keyvalet_lifecycle_t lc={0};memcpy(lc.uid,uid,22);memset(lc.installation,3,32);memset(lc.lifecycle_epoch,5,16);memset(lc.transition,5,16);lc.authority_epoch=lc.policy_revision=1;lc.state=which==31?KEYVALET_LC_ENROLLED:KEYVALET_LC_DEAUTHORIZED;
  if(which==31){memcpy(lc.active_key,key,65);memcpy(lc.active_fingerprint,fp,32);}CHECK(keyvalet_lifecycle_encode(&lc,disk->trust));disk->size=512;}
 setup();factory_status(which==31?"ENROLLED":which==32?"DEAUTHORIZED":"FRESH");
 uint8_t request[420],p[65];fresh_request(request);
 if(which>=46){
  release_model=true;release_target_ok=which!=46;release_intent_ok=which!=47;
  keyvalet_lifecycle_t target={.state=KEYVALET_LC_ENROLLED,.authority_epoch=1,.policy_revision=1};
  memcpy(target.uid,uid,22);memcpy(target.installation,request+23,32);memcpy(target.active_key,request+55,65);
  memcpy(target.active_fingerprint,request+120,32);memcpy(target.lifecycle_epoch,request+388,16);memcpy(target.transition,request+404,16);
  CHECK(keyvalet_lifecycle_encode(&target,release_expected));
  if(which==49){memcpy(disk->trust,release_expected,512);disk->size=512;release_bound=true;
   /* Resume a rebooted exact ADOPTING target, not a replacement trust path. */
   s_lifecycle=target;s_lifecycle_loaded=s_enrolled=s_ready=true;s_trust_storage=KEYVALET_TRUST_LIFECYCLE;}
 }
 if(which==39){uint8_t zero[33]={0};CHECK(!exchange(zero,33,0));CHECK(!disk->writes);return;}
 if(which==40||which==41||which==42){uint8_t start[35]={1,164,1};mbedtls_sha256(request,420,start+3,0);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
  CHECK(!exchange(start,35,0));return;
#else
  CHECK(exchange(start,35,0));uint8_t chunk[223]={2};memcpy(chunk+3,request,220);
  if(which==40){chunk[1]=1;CHECK(!exchange(chunk,223,0));}
  if(which==41){micros+=30000001;CHECK(!exchange(chunk,223,0));}
  if(which==42){CHECK(exchange(chunk,223,0));uint8_t arm=3;CHECK(!exchange(&arm,1,0));}
  CHECK(!disk->writes);return;
#endif
 }
 if(which>=1&&which<=13&&which!=4){static const unsigned fields[]={0,0,1,2,23,55,120,184,216,248,280,312,324,356};request[fields[which]]^=1;}
 if(which==14)healthy=false;
 if(which==15)tls_ok=false;
 if(which==16)image_ok=false;
 if(which==17)ota_state=ESP_OTA_IMG_PENDING_VERIFY;
 if(which==18)memset(request+388,0,16);
 if(which==19)memset(request+404,0,16);
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
 CHECK(!upload_fresh(request));CHECK(!disk->writes);return;
#endif
 if((which>=1&&which<=19&&which!=4)||which==31||which==32||which==46){CHECK(!upload_fresh(request));CHECK(!disk->writes);return;}
 CHECK(upload_fresh(request)&&answer_count==5&&!strcmp(answers[0],"CHALLENGE"));
 if(which==20){uint8_t start[35]={1,164,1};CHECK(!exchange(start,sizeof(start),0));}
 if(which==21){request[152]^=1;}
 if(which==4){request[23]^=1;}
 if(which==22){request[388]^=1;}
 if(which==23){request[404]^=1;}
 if(which==43)answers[1][0]=answers[1][0]=='0'?'1':'0';
 if(which==44)answers[2][0]=answers[2][0]=='0'?'1':'0';
 fresh_signature(request,p,which==24);
 if(which==25)micros+=60000001;
 else {micros+=5000000;keyvalet_admin_usb_button_release(which==26?4999:which==27?10000:which==28?6000:5000);}
 if(which==29)micros+=15000001;
 if(which==33)disk->fault=1;
 if(which==34)disk->fault=2;
 if(which==35)disk->fault=3;
 if(which==36)tls_ok=false;
 if(which==37)image_ok=false;
 if(which==38){uint8_t block[2]={1,0};test_rpc=KEYVALET_TLS_USB_RPC;CHECK(!exchange(block,2,0));test_rpc=KEYVALET_FACTORY_USB_RPC;}
 bool expected=which==0||which==20||which==33||which==34||which==35||which==38||which==47||which==48||which==49;
 CHECK(exchange(p,which==45?64:sizeof(p),0)==expected);
 if(expected){CHECK(answer_count==1&&!strcmp(answers[0],(which>=33&&which<=35)||which==47?"UNCERTAIN_REBOOT_AND_RECONCILE":"APPLIED_REBOOT_REQUIRED"));memcpy(disk->old_proof,p,65);}
 CHECK(!exchange(p,sizeof(p),0));
 if(expected){CHECK(answer_count==0);CHECK(keyvalet_factory_usb_mutation_blocked());CHECK(!disk->selection);}
 else CHECK(!disk->writes);
 if(which>=47){CHECK(release_intent_calls==1);if(which==47||which==49)CHECK(!disk->writes);else CHECK(disk->size==512&&!memcmp(disk->trust,release_expected,512));}
}
static int factory_main(void){
 FILE *file=fopen("releases/keyvalet-m11c-p0-closeout-be41564249ab/partition-table.bin","rb");CHECK(file);CHECK(fread(table_bytes,1,sizeof(table_bytes),file)==sizeof(table_bytes));fclose(file);
 for(unsigned which=0;which<=49;which++){
  memset(disk,0,sizeof(*disk));pid_t child_pid=fork();CHECK(child_pid>=0);if(!child_pid){factory_scenario(which);_exit(0);}
  int status;CHECK(waitpid(child_pid,&status,0)==child_pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
#ifndef CONFIG_KEYVALET_RECOVERY_ONLY
  if(which==0||which==20||which==34||which==38){CHECK(disk->size==512);child_pid=fork();CHECK(child_pid>=0);if(!child_pid){test_rpc=KEYVALET_FACTORY_USB_RPC;setup();CHECK(!exchange(disk->old_proof,65,0));keyvalet_lifecycle_t lc;CHECK(keyvalet_security_lifecycle_get(&lc)&&!lc.enabled&&lc.authority_epoch==1&&lc.policy_revision==1&&!memcmp(lc.active_key,key,65));factory_status("ENROLLED");uint8_t request[420];fresh_request(request);CHECK(!upload_fresh(request));_exit(0);}CHECK(waitpid(child_pid,&status,0)==child_pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
#endif
 }
 puts("M6 factory production USB: 50 scenarios passed");return 0;
}

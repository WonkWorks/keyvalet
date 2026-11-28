#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "admin_contract.h"
static unsigned checked,consumed;
#define CHECK(x) do{assert(x);checked++;}while(0)
static bool verifier(const char *bytes,size_t n,const char sig[129],void *context){CHECK(n==strlen(bytes)&&strlen(sig)==128);if(!context||consumed)return false;consumed++;return true;}
int main(void){
    char json[2048];const char *zeros64="0000000000000000000000000000000000000000000000000000000000000000",*zeros32="00000000000000000000000000000000";
    int n=snprintf(json,sizeof(json),"{\"type\":\"config_v4\",\"protocol_version\":4,\"schema_version\":5,\"expected_revision\":\"12\",\"default_door_open_timeout_s\":90,\"locks\":{\"lock_1\":{\"enabled\":false,\"sensor_required\":true},\"lock_2\":{\"enabled\":false,\"sensor_required\":true}},\"sensors\":{\"sensor_1\":{\"enabled\":false,\"monitoring_enabled\":false},\"sensor_2\":{\"enabled\":false,\"monitoring_enabled\":false},\"sensor_3\":{\"enabled\":false,\"monitoring_enabled\":false},\"sensor_4\":{\"enabled\":false,\"monitoring_enabled\":false}},\"device_uid\":\"keyvalet-001122abcdef\",\"installation\":\"%s\",\"lifecycle_epoch\":\"%s\",\"authority_epoch\":\"1\",\"authority_fingerprint\":\"%s\",\"operation_id\":\"%s\",\"nonce\":\"%s\",\"issued_at\":1800000000,\"expires_at\":1800000060,\"signature\":\"%s%s\"}",zeros64,zeros32,zeros64,zeros32,zeros64,zeros64,zeros64);
    keyvalet_admin_operation_t op;CHECK(n>0&&keyvalet_admin_parse(json,n,&op));CHECK(op.expected_revision==12&&op.settings.channels_approved);
    char canonical[768];CHECK(keyvalet_admin_canonical(&op,canonical,sizeof(canonical))>0&&!strncmp(canonical,"KEYVALET-CONFIG-V4\n",18));
    keyvalet_lifecycle_t lc={.uid="keyvalet-001122abcdef",.authority_epoch=1,.state=KEYVALET_LC_ENROLLED};
    CHECK(!keyvalet_admin_authorize(&op,&lc,1800000000,NULL,NULL));CHECK(!keyvalet_admin_authorize(&op,&lc,1800000000,verifier,NULL));
    CHECK(keyvalet_admin_authorize(&op,&lc,1800000000,verifier,&op));CHECK(!keyvalet_admin_authorize(&op,&lc,1800000000,verifier,&op)); /* replay */
    for(unsigned i=0;i<5;i++){keyvalet_lifecycle_t wrong=lc;if(i==0)wrong.uid[20]='0';if(i==1)wrong.installation[0]=1;if(i==2)wrong.lifecycle_epoch[0]=1;if(i==3)wrong.authority_epoch++;if(i==4)wrong.active_fingerprint[0]=1;consumed=0;CHECK(!keyvalet_admin_authorize(&op,&wrong,1800000000,verifier,&op)&&consumed==0);}
    consumed=0;CHECK(!keyvalet_admin_authorize(&op,&lc,1800000060,verifier,&op));CHECK(!keyvalet_admin_authorize(&op,&lc,1799999900,verifier,&op));
    keyvalet_admin_operation_t altered=op;altered.settings.sensor_enabled[3]=true;char second[768];CHECK(keyvalet_admin_canonical(&altered,second,sizeof(second))>0&&strcmp(second,canonical));
    altered=op;altered.expected_revision++;CHECK(keyvalet_admin_canonical(&altered,second,sizeof(second))<0);
    altered=op;altered.ack=true;strcpy(altered.journal_epoch,zeros32);altered.cursor=44;CHECK(keyvalet_admin_canonical(&altered,second,sizeof(second))>0&&strstr(second,"KEYVALET-JOURNAL-ACK-V2\n")==second&&strcmp(second,canonical));
    /* Every truncation and all unknown/duplicate/wrong-type mutations reject. */
    for(int i=1;i<n;i++)CHECK(!keyvalet_admin_parse(json,i,&altered));
    char bad[2048];memcpy(bad,json,n);snprintf(bad+n-1,sizeof(bad)-(size_t)n+1,",\"extra\":true}");CHECK(!keyvalet_admin_parse(bad,strlen(bad),&altered));
    memcpy(bad,json,n);snprintf(bad+n-1,sizeof(bad)-(size_t)n+1,",\"schema_version\":5}");CHECK(!keyvalet_admin_parse(bad,strlen(bad),&altered));
    const char *needles[]={"\"enabled\":false","\"expected_revision\":\"12\"","\"schema_version\":5","\"protocol_version\":4"};
    for(unsigned i=0;i<4;i++){strcpy(bad,json);char *p=strstr(bad,needles[i]);CHECK(p!=NULL);p[strlen(needles[i])-1]='x';CHECK(!keyvalet_admin_parse(bad,strlen(bad),&altered));}
    n=snprintf(json,sizeof(json),"{\"type\":\"journal_ack_v2\",\"protocol_version\":2,\"device_uid\":\"keyvalet-001122abcdef\",\"installation\":\"%s\",\"lifecycle_epoch\":\"%s\",\"authority_epoch\":\"1\",\"authority_fingerprint\":\"%s\",\"operation_id\":\"%s\",\"nonce\":\"%s\",\"issued_at\":1800000000,\"expires_at\":1800000060,\"signature\":\"%s%s\",\"journal_epoch\":\"%s\",\"cursor\":\"18446744073709551615\"}",zeros64,zeros32,zeros64,zeros32,zeros64,zeros64,zeros64,zeros32);
    CHECK(keyvalet_admin_parse(json,n,&op)&&op.ack&&op.cursor==UINT64_MAX);CHECK(keyvalet_admin_canonical(&op,canonical,sizeof(canonical))>0);
    char *version=strstr(json,"\"protocol_version\":2");version[strlen("\"protocol_version\":")]='1';CHECK(!keyvalet_admin_parse(json,n,&op));
    printf("M6 CONFIG-V4 / ACK-V2 parser and disabled admin boundary: %u assertions passed\n",checked);return 0;
}

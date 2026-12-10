/* Real journal/queue consumer/format/ring/NVS adapter; no firmware substitute. */
#define main previous_journal_test
#include "m6_channels_journal_test.c"
#undef main
static keyvalet_journal_record_t queue_records[32];
static unsigned queue_head,queue_count,notifications;
QueueHandle_t xQueueCreate(unsigned length,size_t size)
{CHECK(length==32&&size==sizeof(queue_records[0]));return queue_records;}
void vQueueDelete(QueueHandle_t q){CHECK(q==queue_records);queue_count=0;}
int xQueueSend(QueueHandle_t q,const void *p,unsigned timeout)
{CHECK(q==queue_records&&!timeout);if(queue_count==32)return 0;queue_records[(queue_head+queue_count++)%32]=*(const keyvalet_journal_record_t *)p;return 1;}
int xQueueReceive(QueueHandle_t q,void *p,unsigned timeout)
{(void)timeout;CHECK(q==queue_records);if(!queue_count)return 0;*(keyvalet_journal_record_t *)p=queue_records[queue_head++%32];queue_count--;return 1;}
unsigned uxQueueMessagesWaiting(QueueHandle_t q){CHECK(q==queue_records);return queue_count;}
static void notification(const keyvalet_journal_record_t *r,void *ctx)
{(void)ctx;CHECK(r->sequence);notifications++;}
static void drain(void){keyvalet_journal_record_t r;while(xQueueReceive(s_telemetry,&r,0))telemetry_commit(&r);}
static uint32_t value(const keyvalet_journal_record_t *r)
{uint32_t v=0;for(unsigned i=0;i<4;i++)v|=(uint32_t)r->metadata[8+i]<<(8*i);return v;}
int main(void)
{
    memset(flash,255,sizeof(flash));CHECK(keyvalet_journal_init()==ESP_OK);
    CHECK(keyvalet_journal_append(KEYVALET_EVENT_DEVICE_BOOT,0,3)==ESP_OK);
    CHECK(keyvalet_journal_start_telemetry()==ESP_OK);
    CHECK(keyvalet_journal_start_telemetry()!=ESP_OK);
    CHECK(keyvalet_journal_set_commit_listener(notification,NULL)==ESP_OK);
    keyvalet_journal_stats_t before,after;CHECK(keyvalet_journal_get_stats(&before)==ESP_OK);
    char full[64];memset(full,'x',63);full[63]=0;
    uint32_t ref=keyvalet_journal_operation(full);CHECK(ref==1&&queue_count==6);
    keyvalet_journal_post(KEYVALET_EVENT_ACTUATOR_STARTED,0,2,ref,350);
    CHECK(keyvalet_journal_get_stats(&after)==ESP_OK&&after.produced_sequence==before.produced_sequence);
    drain();CHECK(notifications==7);
    keyvalet_journal_record_t records[8];size_t n;CHECK(keyvalet_journal_read_recent(records,8,&n)==ESP_OK&&n==8);
    char recovered[64]={0};
    for(unsigned i=0;i<6;i++){
        const keyvalet_journal_record_t *r=records+i+1;
        CHECK(r->type==KEYVALET_EVENT_OPERATION_ID&&r->detail==ref);
        CHECK(((r->flags>>1)&63)==63&&(r->flags>>8)==i);
        unsigned take=i==5?3:12;memcpy(recovered+i*12,r->metadata,take);
    }
    CHECK(!strcmp(full,recovered));CHECK(value(records+7)==350&&records[7].detail==2);
    CHECK(!keyvalet_journal_operation(NULL)&&!keyvalet_journal_operation("")&&!keyvalet_journal_operation("bad\nID"));
    char long_id[65];memset(long_id,'y',64);long_id[64]=0;CHECK(!keyvalet_journal_operation(long_id));
    atomic_store(&s_operation_reference,UINT32_MAX);CHECK(!keyvalet_journal_operation("never-wrap"));
    atomic_store(&s_operation_reference,1);
    valid_clock=false;keyvalet_journal_post(KEYVALET_EVENT_ALARM_STARTED,0,4,99,3);drain();
    CHECK(keyvalet_journal_read_recent(records,1,&n)==ESP_OK&&n==1);
    CHECK(!(records[0].flags&KEYVALET_EVENT_FLAG_WALL_TIME_VALID)&&records[0].wall_time_s==0);
    valid_clock=true;
    for(unsigned i=0;i<32;i++)keyvalet_journal_post(KEYVALET_EVENT_SENSOR_BASELINE,0,1,99,i&1);
    CHECK(queue_count==32);CHECK(!keyvalet_journal_operation("incomplete-reference"));
    CHECK(keyvalet_journal_get_stats(&after)==ESP_OK&&after.history.queue_loss>0&&!after.loss_durable);
    drain();CHECK(keyvalet_journal_flush_loss()==ESP_OK);
    telemetry_poll(1000);drain(); /* initial health */
    keyvalet_journal_state(KEYVALET_EVENT_NETWORK_STATE,1,0x010200c0);telemetry_poll(2000);drain();
    CHECK(keyvalet_journal_read_recent(records,1,&n)==ESP_OK&&records[0].type==KEYVALET_EVENT_NETWORK_STATE);
    CHECK(value(records)==0x010200c0);
    for(unsigned i=0;i<1000;i++)keyvalet_journal_state(KEYVALET_EVENT_NETWORK_STATE,i&1,i);
    CHECK(!queue_count);telemetry_poll(31000);CHECK(!queue_count);
    telemetry_poll(32000);CHECK(queue_count==1);drain();
    CHECK(keyvalet_journal_read_recent(records,1,&n)==ESP_OK&&(records[0].flags&0x100)&&value(records)==999);
    uint8_t epoch[16]={1};CHECK(keyvalet_journal_get_stats(&after)==ESP_OK);
    CHECK(keyvalet_journal_bind_epoch(epoch,after.produced_sequence,bind,&after)==ESP_OK);
    uint64_t cursor=records[0].sequence,next,gs,ge;bool more;
    CHECK(keyvalet_journal_read_epoch(epoch,cursor,records,8,&n,&next,&more,&gs,&ge,&after)==ESP_OK&&n==1&&records[0].sequence==cursor);
    uint64_t high=after.produced_sequence;reboot();
    CHECK(keyvalet_journal_get_stats(&after)==ESP_OK&&after.produced_sequence==high&&!memcmp(after.history.epoch,epoch,16));
    CHECK(keyvalet_journal_append(KEYVALET_EVENT_DEVICE_BOOT,0,3)==ESP_OK);
    CHECK(keyvalet_journal_read_epoch(epoch,cursor,records,8,&n,&next,&more,&gs,&ge,&after)==ESP_OK&&n==2&&records[0].sequence==cursor&&records[1].sequence>high);
    write_failure=1;keyvalet_journal_post(KEYVALET_EVENT_ALARM_CLEARED,0,1,99,1);drain();
    CHECK(keyvalet_journal_get_stats(&after)==ESP_OK&&after.health==KEYVALET_JOURNAL_UNAVAILABLE&&after.history.append_loss);
    CHECK(keyvalet_journal_flush_loss()!=ESP_OK); /* NVS count may persist; ring cannot summarize */
    puts("event queue: full IDs, async commit/readback, UTC, saturation, bounded storms, replay/reboot and faults passed");
}

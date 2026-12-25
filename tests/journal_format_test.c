#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "journal_format.h"

int main(void)
{
    const keyvalet_event_type_t added[]={
        KEYVALET_EVENT_IMAGE_IDENTITY,KEYVALET_EVENT_NETWORK_STATE,KEYVALET_EVENT_CLOCK_STATE,
        KEYVALET_EVENT_READINESS_STATE,KEYVALET_EVENT_HEALTH_STATE,KEYVALET_EVENT_OPERATION_ID,
        KEYVALET_EVENT_SECURITY_SUMMARY,KEYVALET_EVENT_NETWORK_CONFIG,KEYVALET_EVENT_TLS_IDENTITY,
        KEYVALET_EVENT_LIFECYCLE_TRANSITION,KEYVALET_EVENT_PHYSICAL_CONFIRMATION,
        KEYVALET_EVENT_MAINTENANCE_OUTCOME,KEYVALET_EVENT_ADMIN_OUTCOME,
        KEYVALET_EVENT_UNLOCK_RECEIVED,KEYVALET_EVENT_UNLOCK_REJECTED,
        KEYVALET_EVENT_ACTUATOR_STARTED,KEYVALET_EVENT_ACTUATOR_COMPLETED,
        KEYVALET_EVENT_ACTUATOR_FAILED,KEYVALET_EVENT_ACTUATOR_UNCERTAIN,
        KEYVALET_EVENT_UNLOCK_AUTHORIZATION,KEYVALET_EVENT_UNLOCK_NO_OPEN,KEYVALET_EVENT_SENSOR_BASELINE,
        KEYVALET_EVENT_ALARM_STARTED,KEYVALET_EVENT_ALARM_CLEARED,
        KEYVALET_EVENT_ALARM_ACK_GRANTED,KEYVALET_EVENT_ALARM_ACK_EXHAUSTED,
        KEYVALET_EVENT_ALARM_ACK_RESTORED,KEYVALET_EVENT_ALARM_ACK_STORAGE_FAULT};
    for(unsigned i=0;i<sizeof(added)/sizeof(added[0]);i++){
        assert(strcmp(keyvalet_event_type_name(added[i]),"UNKNOWN"));
        keyvalet_journal_record_t r={.sequence=UINT64_MAX,.type=added[i],.detail=UINT32_MAX,.flags=UINT16_MAX};
        memset(r.metadata,255,sizeof(r.metadata));uint8_t raw[64];
        keyvalet_journal_record_encode(raw,&r,true);keyvalet_journal_record_t decoded;
        assert(keyvalet_journal_record_decode(raw,&decoded)&&decoded.type==added[i]&&decoded.sequence==UINT64_MAX&&decoded.flags==UINT16_MAX&&decoded.detail==UINT32_MAX&&!memcmp(decoded.metadata,r.metadata,12));
    }
    keyvalet_journal_record_t source = {
        .sequence = 42,
        .uptime_ms = 123456789,
        .wall_time_s = 1730000000,
        .type = KEYVALET_EVENT_SENSOR_ALARM,
        .flags = KEYVALET_EVENT_FLAG_WALL_TIME_VALID |
                 KEYVALET_EVENT_FLAG_ALARM_RESUMED,
        .detail = 7,
        .metadata = {1, 2, 3, 4},
    };
    uint8_t encoded[KEYVALET_JOURNAL_RECORD_SIZE];
    keyvalet_journal_record_encode(encoded, &source, true);
    keyvalet_journal_record_t decoded;
    assert(keyvalet_journal_record_decode(encoded, &decoded));
    assert(decoded.sequence == source.sequence);
    assert(decoded.uptime_ms == source.uptime_ms);
    assert(decoded.wall_time_s == source.wall_time_s);
    assert(decoded.type == source.type);
    assert(decoded.flags == source.flags);
    assert(decoded.detail == source.detail);
    assert(memcmp(decoded.metadata, source.metadata, sizeof(source.metadata)) == 0);

    encoded[40] ^= 1U;
    assert(!keyvalet_journal_record_decode(encoded, NULL));
    encoded[40] ^= 1U;
    encoded[63] = 0xff;
    assert(!keyvalet_journal_record_decode(encoded, NULL));

    keyvalet_journal_record_encode(encoded, &source, false);
    assert(!keyvalet_journal_record_decode(encoded, NULL));
    memset(encoded, 0xff, sizeof(encoded));
    assert(keyvalet_journal_slot_is_erased(encoded));
    encoded[10] = 0xfe;
    assert(!keyvalet_journal_slot_is_erased(encoded));

    assert(strcmp(keyvalet_event_type_name(KEYVALET_EVENT_LOCK_UNLOCK_AUTHORIZED),
                  "LOCK_UNLOCK_AUTHORIZED") == 0);
    assert(strcmp(keyvalet_event_type_name(KEYVALET_EVENT_SENSOR_UNEXPECTED_OPEN),
                  "SENSOR_UNEXPECTED_OPEN") == 0);
    assert(strcmp(keyvalet_event_type_name(KEYVALET_EVENT_SENSOR_OPEN),
                  "SENSOR_OPEN") == 0);
    assert(strcmp(keyvalet_event_type_name(KEYVALET_EVENT_SENSOR_ALARM_SILENCED),
                  "SENSOR_ALARM_SILENCED") == 0);
    puts("journal format tests passed");
    return 0;
}

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "journal_format.h"
#include "journal_history.h"
#include "admin_contract.h"

typedef enum {
    KEYVALET_JOURNAL_UNAVAILABLE,
    KEYVALET_JOURNAL_HEALTHY,
    KEYVALET_JOURNAL_DEGRADED,
} keyvalet_journal_health_t;

typedef struct {
    uint32_t format_version;
    size_t partition_size;
    size_t record_capacity;
    size_t valid_record_count;
    size_t corrupt_record_count;
    size_t gap_count;
    size_t used_bytes;
    size_t available_bytes;
    uint64_t oldest_sequence;
    uint64_t latest_sequence;
    uint64_t produced_sequence;
    uint64_t retired_through_sequence;
    uint64_t max_append_us;
    uint64_t max_erase_us;
    keyvalet_journal_health_t health;
    keyvalet_history_t history;
    bool history_healthy, loss_durable;
} keyvalet_journal_stats_t;

/* One immutable read result. The records and boundaries share the same
 * journal lock acquisition. Their lifetime ends after signing and encoding. */
typedef struct {
    const char *request_id;
    uint64_t from, next, gap_start, gap_end;
    unsigned limit;
    size_t count;
    bool more;
    const keyvalet_journal_stats_t *snapshot;
    const keyvalet_journal_record_t *records;
} keyvalet_journal_batch_t;

typedef void (*keyvalet_journal_commit_listener_t)(
    const keyvalet_journal_record_t *record, void *context);

esp_err_t keyvalet_journal_init(void);
esp_err_t keyvalet_journal_append(keyvalet_event_type_t type, uint16_t flags,
                                  uint32_t detail);
/* Preserve capture time and configuration revision instead of dequeue time. */
esp_err_t keyvalet_journal_append_observed(keyvalet_event_type_t,uint16_t,uint32_t,
    uint64_t uptime_ms,int64_t utc,bool utc_valid,uint64_t context,uint32_t value);
/* Best-effort, zero-wait telemetry. Task context only (including esp_timer
 * callbacks); never writes flash or waits for the journal/output gate. */
bool keyvalet_journal_post_record(const keyvalet_journal_record_t *);
esp_err_t keyvalet_journal_start_telemetry(void);
void keyvalet_journal_post(keyvalet_event_type_t,uint16_t flags,uint32_t detail,
    uint64_t context,uint32_t value);
/* Full 1..63-byte printable operation ID in ordered 12-byte fragments.
 * Reference is boot-local, never wraps; zero means no usable attribution. */
uint32_t keyvalet_journal_operation(const char *operation_id);
/* Coalesced state families 4..7: at most one record/family/30 seconds.
 * Includes cumulative transition count; intermediate states may be coalesced. */
void keyvalet_journal_state(keyvalet_event_type_t,uint32_t state,uint32_t value);
void keyvalet_journal_capture_lost(bool queue_overflow);
esp_err_t keyvalet_journal_flush_loss(void);
/* ADMIN migration verifier must authorize this exact whole
 * retained partition hash, produced cursor, legacy ACK and proposed epoch. */
typedef bool (*keyvalet_history_authorizer_t)(const uint8_t epoch[16],
    const uint8_t partition_sha256[32],uint64_t produced,uint64_t legacy_ack,void *);
esp_err_t keyvalet_journal_bind_epoch(const uint8_t epoch[16],uint64_t expected_produced,
    keyvalet_history_authorizer_t,void *);
/* Public witness only, never raw storage. Unbound healthy history and verified
 * legacy cursor required; exported only in authenticated ADMIN state evidence. */
esp_err_t keyvalet_journal_binding_witness(uint8_t partition_sha256[32],
    uint64_t *produced,uint64_t *legacy_ack);
esp_err_t keyvalet_journal_ack_v2(const keyvalet_admin_operation_t *,
    keyvalet_admin_verifier_t,void *);
esp_err_t keyvalet_journal_read_epoch(const uint8_t epoch[16],uint64_t start,
    keyvalet_journal_record_t *,size_t,size_t *,uint64_t *,bool *,uint64_t *,uint64_t *,keyvalet_journal_stats_t *);
esp_err_t keyvalet_journal_get_stats(keyvalet_journal_stats_t *stats);
esp_err_t keyvalet_journal_get_sync_view(uint64_t from_sequence,
    keyvalet_journal_stats_t *stats, uint64_t *gap_start, uint64_t *gap_end);
esp_err_t keyvalet_journal_read_recent(keyvalet_journal_record_t *records,
                                       size_t capacity, size_t *record_count);
esp_err_t keyvalet_journal_read_batch(
    uint64_t start_sequence, keyvalet_journal_record_t *records,
    size_t capacity, size_t *record_count, uint64_t *next_sequence,
    bool *more, uint64_t *gap_start_sequence, uint64_t *gap_end_sequence,
    keyvalet_journal_stats_t *snapshot);
esp_err_t keyvalet_journal_set_commit_listener(
    keyvalet_journal_commit_listener_t listener, void *context);
esp_err_t keyvalet_journal_start_heartbeat(void);
const char *keyvalet_journal_health_name(keyvalet_journal_health_t health);

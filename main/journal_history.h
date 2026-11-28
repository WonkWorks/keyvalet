#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define KEYVALET_HISTORY_BYTES 96U
typedef struct {
    uint8_t epoch[16];
    uint64_t ack,queue_loss,append_loss,queue_summarized,append_summarized,revision;
    bool degraded,coverage_unknown;
} keyvalet_history_t;
bool keyvalet_history_bound(const keyvalet_history_t *);
bool keyvalet_history_encode(const keyvalet_history_t *,uint8_t raw[96]);
bool keyvalet_history_decode(const uint8_t *,size_t,keyvalet_history_t *);
uint64_t keyvalet_history_add(uint64_t a,uint64_t b);

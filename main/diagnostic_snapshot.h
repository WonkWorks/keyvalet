#pragma once
#include "readiness.h"
#define KEYVALET_DIAGNOSTIC_MAX 8192U
#define KEYVALET_DIAGNOSTIC_SLOTS 2U
#define KEYVALET_DIAGNOSTIC_CHUNK 512U
typedef struct {
    bool used;
    char id[33], sha256[65], owner[66];
    int64_t deadline;
    size_t length;
    char bytes[KEYVALET_DIAGNOSTIC_MAX];
} keyvalet_diagnostic_snapshot_t;
typedef struct {keyvalet_diagnostic_snapshot_t slots[KEYVALET_DIAGNOSTIC_SLOTS];} keyvalet_diagnostic_store_t;
const char *keyvalet_diagnostic_create(keyvalet_diagnostic_store_t *store,const char *owner,
    int64_t now,const char *bytes,size_t length,keyvalet_ready_random_t random,
    keyvalet_diagnostic_snapshot_t **snapshot);
const char *keyvalet_diagnostic_read(keyvalet_diagnostic_store_t *store,const char *owner,
    int64_t now,const char *id,size_t offset,size_t length,const char **bytes);
void keyvalet_diagnostic_release(keyvalet_diagnostic_store_t *store,const char *session_id);

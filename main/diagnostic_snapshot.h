#pragma once
#include "readiness.h"
#define KEYVALET_DIAGNOSTIC_MAX 8192U
#define KEYVALET_DIAGNOSTIC_SLOTS 2U
#define KEYVALET_DIAGNOSTIC_CHUNK 512U
#define KEYVALET_SNAPSHOT_TTL_US 30000000LL
/* The separator is part of the owner key, even if two proofs use the same ID. */
#define KEYVALET_READY_OWNER ':'
#define KEYVALET_MAINTENANCE_OWNER '/'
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
const char *keyvalet_diagnostic_release(keyvalet_diagnostic_store_t *store,
    const char *owner,int64_t now,const char *id);
void keyvalet_diagnostic_cleanup(keyvalet_diagnostic_store_t *store,
    const char *session_id,char scope);

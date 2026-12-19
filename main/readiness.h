#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "lifecycle.h"

#define KEYVALET_READY_CLIENTS 4U
#define KEYVALET_READY_ORIGIN_BYTES 192U
#define KEYVALET_READY_FRAME_BYTES 2048U
typedef void (*keyvalet_ready_random_t)(void *bytes, size_t length);
typedef struct {
    bool trust_healthy, settings_healthy, lifecycle_present, recovery, connected, clock_valid;
    bool channels_approved;
    bool administration_healthy;
    keyvalet_lifecycle_t lifecycle;
    int64_t utc_s, monotonic_us;
} keyvalet_ready_environment_t;
typedef struct {
    bool occupied, challenge_live, challenge_used, ready;
    int fd;
    char session_id[33], origin[KEYVALET_READY_ORIGIN_BYTES];
    char challenge[65], request_id[33], authorization_id[33];
    uint8_t ready_context_sha256[32]; /* Hash of the exact accepted READY canonical proof. */
    int64_t challenge_deadline, lease_deadline, expires_at, next_begin, next_diagnostic;
} keyvalet_ready_client_t;
typedef struct {
    char boot_id[33];
    keyvalet_ready_client_t clients[KEYVALET_READY_CLIENTS];
    keyvalet_ready_random_t random;
    uint8_t generation[32];
    bool generation_valid;
    int64_t rate_window;
    unsigned requests;
} keyvalet_readiness_t;
void keyvalet_readiness_init(keyvalet_readiness_t *state, keyvalet_ready_random_t random);
bool keyvalet_readiness_connect(keyvalet_readiness_t *state, int fd, const char *origin);
void keyvalet_readiness_disconnect(keyvalet_readiness_t *state, int fd);
void keyvalet_readiness_revoke(keyvalet_readiness_t *state);
void keyvalet_readiness_refresh(keyvalet_readiness_t *state, const keyvalet_ready_environment_t *environment);
size_t keyvalet_readiness_count(keyvalet_readiness_t *state, const keyvalet_ready_environment_t *environment);
keyvalet_ready_client_t *keyvalet_readiness_client(keyvalet_readiness_t *state, int fd);
/* Flat, bounded protocol JSON only: rejects duplicate/unknown fields, escapes,
 * embedded NULs, fractional/exponent/leading-zero numbers and trailing input. */
int keyvalet_readiness_handle(keyvalet_readiness_t *state, int fd,
    const keyvalet_ready_environment_t *environment, const char *json, size_t length,
    char *response, size_t capacity);

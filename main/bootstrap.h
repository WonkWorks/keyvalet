#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_partition.h"
typedef struct {
    bool security, settings, journal, replay, tls, controller, outputs_inactive, compatible;
    bool recovery;
} keyvalet_trial_health_t;
bool keyvalet_trial_health_valid(const keyvalet_trial_health_t *health);
esp_err_t keyvalet_trial_confirm(const keyvalet_trial_health_t *health);
/* Volatile evidence that this boot passed the complete local health gate. */
bool keyvalet_bootstrap_local_health_confirmed(void);
bool keyvalet_bootstrap_pair_validated(void);
/* Exact-image authorization is supplied only by the protected bootstrap USB
 * bridge. NULL always denies. */
typedef bool (*keyvalet_image_authorizer_t)(const uint8_t digest[32], size_t size, void *context);
esp_err_t keyvalet_bootstrap_select_trial(const esp_partition_t *target, size_t image_size,
    const uint8_t approved_digest[32], keyvalet_image_authorizer_t authorize, void *context);

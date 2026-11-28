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
bool keyvalet_bootstrap_pair_validated(void);
/* No transport/caller is installed. Exact-image authorization must be supplied
 * by a future reviewed maintenance integration; NULL always denies. */
typedef bool (*keyvalet_image_authorizer_t)(const uint8_t digest[32], size_t size, void *context);
esp_err_t keyvalet_bootstrap_select_trial(const esp_partition_t *target, size_t image_size,
    const uint8_t approved_digest[32], keyvalet_image_authorizer_t authorize, void *context);

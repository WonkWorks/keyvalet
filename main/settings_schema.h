#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sdkconfig.h"

#ifdef CONFIG_KEYVALET_FOUNDATION
#define KEYVALET_SETTINGS_SCHEMA_VERSION 5U
typedef uint64_t keyvalet_settings_revision_t;
#else
#define KEYVALET_SETTINGS_SCHEMA_VERSION 4U
typedef uint32_t keyvalet_settings_revision_t;
#endif
#define KEYVALET_DOOR_OPEN_TIMEOUT_MIN_S 5U
#define KEYVALET_DOOR_OPEN_TIMEOUT_MAX_S 3600U

bool keyvalet_settings_values_valid(uint32_t schema_version,
                                    uint32_t default_door_open_timeout_s);
bool keyvalet_settings_revision_matches(keyvalet_settings_revision_t current_revision,
                                        keyvalet_settings_revision_t expected_revision);

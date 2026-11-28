#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"
cJSON *keyvalet_protocol_parse(const char *json, size_t length);
bool keyvalet_protocol_fields(const cJSON *root, const char *const *fields, size_t count);
const char *keyvalet_protocol_string(const cJSON *root, const char *name);
bool keyvalet_protocol_hex(const char *text, size_t bytes);
bool keyvalet_protocol_u64(const char *text, uint64_t *number);
bool keyvalet_protocol_number(const cJSON *root, const char *name, int64_t *number);

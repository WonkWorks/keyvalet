#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#define ESP_PARTITION_TYPE_APP 0
typedef struct { unsigned type,address; size_t size; } esp_partition_t;
typedef struct { unsigned offset; size_t size; } esp_partition_pos_t;
esp_err_t esp_partition_read(const esp_partition_t*,size_t,void*,size_t);

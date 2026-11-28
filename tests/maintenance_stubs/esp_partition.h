#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
typedef unsigned esp_partition_subtype_t;
typedef struct {size_t size;unsigned type,subtype,address;} esp_partition_t;
typedef struct {unsigned offset;size_t size;} esp_partition_pos_t;
#define ESP_PARTITION_TYPE_APP 0
#define ESP_PARTITION_TYPE_DATA 1
#define ESP_PARTITION_SUBTYPE_APP_OTA_0 16
#define ESP_PARTITION_SUBTYPE_APP_OTA_1 17
const esp_partition_t *esp_partition_find_first(int,esp_partition_subtype_t,const char*);
esp_err_t esp_partition_read(const esp_partition_t*,size_t,void*,size_t);
esp_err_t esp_partition_write(const esp_partition_t*,size_t,const void*,size_t);
esp_err_t esp_partition_erase_range(const esp_partition_t*,size_t,size_t);
esp_err_t esp_partition_get_sha256(const esp_partition_t*,unsigned char*);

#pragma once
#include "esp_partition.h"
#define ESP_IMAGE_VERIFY 0
typedef struct {unsigned image_len;} esp_image_metadata_t;
esp_err_t esp_image_verify(int,const esp_partition_pos_t *,esp_image_metadata_t *);

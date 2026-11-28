#pragma once
#include "esp_partition.h"
const esp_partition_t *esp_ota_get_running_partition(void);
esp_err_t esp_partition_get_sha256(const esp_partition_t *, unsigned char *);

#pragma once
#include "esp_partition.h"
const esp_partition_t *esp_ota_get_running_partition(void);
typedef enum {ESP_OTA_IMG_NEW=0,ESP_OTA_IMG_PENDING_VERIFY=1,ESP_OTA_IMG_VALID=2,
    ESP_OTA_IMG_INVALID=3,ESP_OTA_IMG_ABORTED=4,ESP_OTA_IMG_UNDEFINED=0xffffffff} esp_ota_img_states_t;
const esp_partition_t *esp_ota_get_boot_partition(void);
esp_err_t esp_ota_get_state_partition(const esp_partition_t *,esp_ota_img_states_t *);
esp_err_t esp_partition_get_sha256(const esp_partition_t *, unsigned char *);

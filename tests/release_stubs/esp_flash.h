#pragma once
#include <stdint.h>
#include <stddef.h>
#include "esp_err.h"
extern void *esp_flash_default_chip;
esp_err_t esp_flash_read(void *,void *,uint32_t,size_t);
esp_err_t esp_flash_get_size(void *,uint32_t *);

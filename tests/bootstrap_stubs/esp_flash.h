#pragma once
#include "esp_err.h"
#include <stddef.h>
#include <stdint.h>
extern void *esp_flash_default_chip;
esp_err_t esp_flash_read(void *,void *,uint32_t,size_t);

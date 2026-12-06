#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tls_usb.h"

#define KEYVALET_BOOTSTRAP_USB_RPC 0x84
bool keyvalet_bootstrap_usb_handle(const uint8_t *body, size_t length,
    keyvalet_tls_usb_reply_t reply);
void keyvalet_bootstrap_usb_expire(void);
#include "esp_partition.h"
bool keyvalet_bootstrap_image_hash(const esp_partition_t *,size_t,const uint8_t[32],const char *);
bool keyvalet_bootstrap_loader_hash(size_t,const uint8_t[32]);

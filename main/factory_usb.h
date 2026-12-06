#pragma once
#include "tls_usb.h"
#define KEYVALET_FACTORY_USB_RPC 0x85
#define KEYVALET_FRESH_REQUEST_BYTES 420
bool keyvalet_factory_usb_handle(const uint8_t *, size_t, keyvalet_tls_usb_reply_t);
void keyvalet_factory_usb_expire(void);
/* Includes an active ceremony and any uncertain/committed persistence attempt. */
bool keyvalet_factory_usb_mutation_blocked(void);

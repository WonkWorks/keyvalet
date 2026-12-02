#pragma once
#include "tls_usb.h"
#define KEYVALET_ADMIN_USB_RPC 0x83
bool keyvalet_admin_usb_handle(const uint8_t *,size_t,keyvalet_tls_usb_reply_t);
void keyvalet_admin_usb_expire(void);
/* Controller-only physical observation; never callable from a transport. */
void keyvalet_admin_usb_button_release(uint32_t held_ms);
bool keyvalet_admin_usb_physical_armed(void);
/* One separate, expiring physical confirmation for the M5 bootstrap USB RPC. */
bool keyvalet_admin_usb_bootstrap_arm(void);
bool keyvalet_admin_usb_bootstrap_consume(void);
void keyvalet_admin_usb_bootstrap_cancel(void);

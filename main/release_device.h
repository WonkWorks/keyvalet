#pragma once
#include "lifecycle.h"
#include "hardware_profile.h"
#include "settings.h"
#include "tls_usb.h"
typedef struct keyvalet_admin_challenge keyvalet_admin_challenge_t;

#define KEYVALET_RELEASE_USB_RPC 0x86
/* Must run after default-NVS init and before any ordinary subsystem init. */
void keyvalet_release_init(esp_err_t nvs_result);
bool keyvalet_release_blocked(void);
bool keyvalet_release_restricted_boot(void);
bool keyvalet_release_adopting(void);
bool keyvalet_release_settings(keyvalet_settings_t *);
bool keyvalet_release_target(const keyvalet_lifecycle_t *);
bool keyvalet_release_fresh_bound(void);
bool keyvalet_release_fresh_bindings(const uint8_t spki[32],const uint8_t leaf[32],const uint8_t request_hash[32]);
esp_err_t keyvalet_release_fresh_intent(const keyvalet_lifecycle_t *,
    const uint8_t spki[32],const uint8_t leaf[32],const uint8_t request_hash[32]);
esp_err_t keyvalet_release_finish_adoption(void);
const char *keyvalet_release_preflight(const keyvalet_admin_challenge_t *);
const char *keyvalet_release_begin(const keyvalet_admin_challenge_t *, const char operation[33]);
bool keyvalet_release_usb(const uint8_t *,size_t,keyvalet_tls_usb_reply_t);
/* Restricted mode has no security/TLS/Wi-Fi/journal initialization. */
esp_err_t keyvalet_release_start_restricted(const keyvalet_hardware_profile_t *);

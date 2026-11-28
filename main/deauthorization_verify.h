#pragma once
#include "esp_err.h"
#include <stddef.h>
esp_err_t keyvalet_deauthorization_verify_init(void);
/* WSS dispatcher only, after existing TLS/exact-Origin admission. Never USB. */
int keyvalet_deauthorization_verify_handle(int fd,const char *json,size_t length,char *out,size_t capacity);

#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define KEYVALET_MANIFEST_BYTES 384U
#define KEYVALET_CAPABILITY_BYTES 64U
extern const volatile uint8_t keyvalet_image_capability[64];
void keyvalet_capability_for_variant(bool recovery,uint8_t out[64]);
bool keyvalet_maintenance_manifest_valid(const uint8_t raw[384]);

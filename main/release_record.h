#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Byte arrays, not C structure serialization. See V07_RELEASE_DEVICE.md. */
#define KV_RELEASE_BYTES 1536U
#define KV_RELEASE_PAYLOAD_BYTES 104U
#define KV_RELEASE_IMAGES_BYTES 160U
enum {
    KV_RELEASE_INTENT = 1, KV_RELEASE_DEFAULT, KV_RELEASE_REPLAY,
    KV_RELEASE_JOURNAL, KV_RELEASE_TLS, KV_RELEASE_VERIFY,
    KV_RELEASE_CLEAN, KV_RELEASE_ADOPTING, KV_RELEASE_PAIRED
};
enum {
    KVR_STAGE=8, KVR_GENERATION=16, KVR_PREVIOUS=24, KVR_UID=56,
    KVR_OPERATION=80, KVR_NONCE=96, KVR_TRUST_HASH=128,
    KVR_INSTALLATION=160, KVR_EPOCH=192, KVR_AUTHORITY=208,
    KVR_SPKI=240, KVR_LEAF=272, KVR_PROFILE=304, KVR_IMAGE_SET=336,
    KVR_IMAGES=368, KVR_SETTINGS=528, KVR_SIGNATURE=576,
    KVR_TARGET=640, KVR_FRESH_SPKI=1152, KVR_FRESH_LEAF=1184,
    KVR_FRESH_REQUEST=1216, KVR_DIGEST=1504
};
extern const char keyvalet_release_profile[];
uint64_t keyvalet_release_get(const uint8_t *, unsigned);
void keyvalet_release_put(uint8_t *, uint64_t, unsigned);
bool keyvalet_release_nonzero(const uint8_t *, size_t);
bool keyvalet_release_profile_hash(uint8_t out[32]);
bool keyvalet_release_images_hash(const uint8_t images[160], uint8_t out[32]);
bool keyvalet_release_payload(const uint8_t *, size_t);
bool keyvalet_release_receipt_hash(const uint8_t raw[1536], uint8_t out[32]);
bool keyvalet_release_seal(uint8_t raw[1536]);
bool keyvalet_release_record_valid(const uint8_t raw[1536], const char uid[22]);
bool keyvalet_release_successor(const uint8_t old[1536], const uint8_t next[1536]);
/* missing=0, valid read=1, any read/length error=-1. Corruption never repaired. */
int keyvalet_release_choose(const uint8_t a[1536], int a_read,
    const uint8_t b[1536], int b_read, const char uid[22]);

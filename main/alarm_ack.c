#include "alarm_ack.h"
#include <string.h>
#include "esp_crc.h"
#include "hardware_io.h"
#include "nvs.h"

/* Existing default NVS; one atomic blob, no new partition or periodic writes. */
static esp_err_t persist(keyvalet_alarm_ack_t *s)
{
    uint8_t raw[12] = {'K','A','C',1}, check[12];
    memcpy(raw + 4, s->used, 4);
    uint32_t crc = esp_crc32_le(0, raw, 8);
    memcpy(raw + 8, &crc, 4);
    esp_err_t e = keyvalet_lock_flash_begin();
    if (e != ESP_OK) goto failed;
    nvs_handle_t handle;
    e = nvs_open("keyvalet", NVS_READWRITE, &handle);
    if (e == ESP_OK) {
        e = nvs_set_blob(handle, "alarm_ack_v1", raw, sizeof(raw));
        if (e == ESP_OK) e = nvs_commit(handle);
        size_t n = sizeof(check);
        if (e == ESP_OK) e = nvs_get_blob(handle, "alarm_ack_v1", check, &n);
        if (e == ESP_OK && (n != sizeof(raw) || memcmp(raw, check, n)))
            e = ESP_ERR_INVALID_CRC;
        nvs_close(handle);
    }
    keyvalet_lock_flash_end();
failed:
    if (e != ESP_OK) {
        s->healthy = false;
        memset(s->used, 3, sizeof(s->used));
    }
    return e;
}

esp_err_t keyvalet_alarm_ack_init(keyvalet_alarm_ack_t *s)
{
    memset(s, 0, sizeof(*s));
    nvs_handle_t handle;
    uint8_t raw[12] = {0}; size_t n = sizeof(raw);
    esp_err_t e = nvs_open("keyvalet", NVS_READWRITE, &handle);
    if (e == ESP_OK) {
        e = nvs_get_blob(handle, "alarm_ack_v1", raw, &n);
        nvs_close(handle);
        if (e == ESP_ERR_NVS_NOT_FOUND) e = ESP_OK;
        else if (e == ESP_OK) {
            uint32_t crc;
            memcpy(&crc, raw + 8, 4);
            if (n != sizeof(raw) || memcmp(raw, "KAC\1", 4) ||
                crc != esp_crc32_le(0, raw, 8)) e = ESP_ERR_INVALID_CRC;
            for (unsigned i = 0; i < 4 && e == ESP_OK; ++i)
                if (raw[4+i] > 3) e = ESP_ERR_INVALID_CRC;
            if (e == ESP_OK) memcpy(s->used, raw + 4, 4);
        }
    }
    s->healthy = e == ESP_OK;
    if (!s->healthy) memset(s->used, 3, sizeof(s->used));
    return e;
}

uint32_t keyvalet_alarm_ack_take(keyvalet_alarm_ack_t *s, unsigned sensor)
{
    static const uint32_t windows[] = {45000, 30000, 15000};
    if (sensor >= 4 || !s->healthy || s->used[sensor] >= 3) return 0;
    uint32_t window = windows[s->used[sensor]++];
    return persist(s) == ESP_OK ? window : 0;
}

void keyvalet_alarm_ack_observe(keyvalet_alarm_ack_t *s, unsigned sensor,
                              bool closed, int64_t now)
{
    if (sensor >= 4) return;
    if (!closed) { s->closed_since[sensor] = 0; return; }
    if (!s->closed_since[sensor]) s->closed_since[sensor] = now ? now : 1;
    if (s->healthy && s->used[sensor] && now - s->closed_since[sensor] >= 5000) {
        s->used[sensor] = 0;
        (void)persist(s);
    }
}

#pragma once
#include "../host_stubs/nvs.h"
typedef struct {size_t used_entries,free_entries,total_entries,namespace_count;} nvs_stats_t;
typedef struct {char namespace_name[16],key[16];unsigned type;} nvs_entry_info_t;
typedef struct test_iterator *nvs_iterator_t;
#define NVS_TYPE_ANY 255
esp_err_t nvs_get_stats(const char *,nvs_stats_t *);
esp_err_t nvs_entry_find(const char *,const char *,unsigned,nvs_iterator_t *);
esp_err_t nvs_entry_info(nvs_iterator_t,nvs_entry_info_t *);
esp_err_t nvs_entry_next(nvs_iterator_t *);
void nvs_release_iterator(nvs_iterator_t);
esp_err_t nvs_erase_all(nvs_handle_t);

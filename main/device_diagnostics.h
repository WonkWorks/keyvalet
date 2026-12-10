#pragma once
#include "diagnostic_snapshot.h"
#include "network_manager.h"
#include "tls_identity.h"
#include "settings.h"
#include "journal.h"
#include "journal_sync.h"
#include "device_controller.h"
/* Public-only sample: no credential blobs or private keys can enter serializer. */
typedef struct {
    char uid[22],boot_id[33];
    const char *hardware,*firmware,*build,*variant;
    uint64_t uptime_ms;
    unsigned reset_reason;
    bool recovery,app_hash_valid,trust_healthy,lifecycle_present,settings_healthy,network_valid,tls_valid,journal_valid,ack_valid;
    uint8_t app_sha256[32];
    keyvalet_lifecycle_t lifecycle;
    keyvalet_network_status_t network;
    keyvalet_tls_public_status_t tls;
    keyvalet_settings_t settings;
    keyvalet_journal_stats_t journal;
    keyvalet_journal_sync_status_t ack;
    size_t connected_clients,ready_clients;
    bool runtime_valid,clock_valid;
    keyvalet_device_status_t runtime;
} keyvalet_diagnostic_sample_t;
int keyvalet_device_diagnostics_json(const keyvalet_diagnostic_sample_t *sample,char *output,size_t capacity);

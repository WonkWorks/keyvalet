#pragma once
#include <stdbool.h>
#include <stddef.h>
bool keyvalet_connectivity_led_on(bool wifi,bool previously_connected,bool grace_elapsed,size_t ready_clients,unsigned phase);

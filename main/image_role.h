#pragma once
#include "sdkconfig.h"
/* Image capability, not device enablement, READY or a promise of actuation. */
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
#define KEYVALET_ACTUATION_CAPABLE 0
#define KEYVALET_ACTUATION_CAPABLE_JSON "false"
#define KEYVALET_ACTUATION_INHIBITED_JSON "true"
#else
#define KEYVALET_ACTUATION_CAPABLE 1
#define KEYVALET_ACTUATION_CAPABLE_JSON "true"
#define KEYVALET_ACTUATION_INHIBITED_JSON "false"
#endif

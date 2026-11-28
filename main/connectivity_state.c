#include "connectivity_state.h"
bool keyvalet_connectivity_led_on(bool wifi,bool seen,bool elapsed,size_t ready,unsigned phase)
{
    if(wifi&&ready)return true;
    return !wifi&&(seen||elapsed)&&(phase%8)<4; /* Blinking fault, never steady READY. */
}

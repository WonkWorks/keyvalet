/* Reuse peripheral stubs, but call the actual compiled GPIO owner in inhibited mode. */
#define main legacy_gate_test_main
#include "wifi_flash_gate_test.c"
#undef main
int main(void) {
    assert(keyvalet_hardware_io_init(&profile)==ESP_OK);
    for(unsigned attempt=0;attempt<8;attempt++) for(unsigned lock=0;lock<2;lock++) {
        assert(keyvalet_lock_pulse(&profile,lock)!=ESP_OK);
        assert(keyvalet_lock_reserve(&profile,lock)!=ESP_OK);
        assert(keyvalet_lock_pulse_reserved(&profile,lock)!=ESP_OK);
        assert(!gpio[10]&&!gpio[3]); vTaskDelay(3000);
    }
    puts("M6 actual GPIO owner: direct/reserved/diagnostic-style pulse and reservation permanently denied");
}

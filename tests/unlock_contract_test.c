#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "unlock_contract.h"

int main(void)
{
    keyvalet_lock_id_t lock;
    assert(keyvalet_lock_id_parse("lock_1", &lock) && lock == KEYVALET_LOCK_1);
    assert(keyvalet_lock_id_parse("lock_2", &lock) && lock == KEYVALET_LOCK_2);
    assert(!keyvalet_lock_id_parse("courtesy", &lock));
    assert(!keyvalet_lock_id_parse("LOCK_1", &lock));
    assert(keyvalet_unlock_timeout_valid(false, 0));
    assert(keyvalet_unlock_timeout_valid(true, 0));
    for (unsigned timeout = 1; timeout <= 4; ++timeout)
        assert(!keyvalet_unlock_timeout_valid(true, timeout));
    assert(!keyvalet_unlock_timeout_valid(true, 4));
    assert(keyvalet_unlock_timeout_valid(true, 5));
    assert(keyvalet_unlock_timeout_valid(true, 3600));
    assert(!keyvalet_unlock_timeout_valid(true, 3601));

    keyvalet_unlock_authorization_payload_t payload = {
        .device_id = "keyvalet-001122334455",
        .lock = KEYVALET_LOCK_2,
        .operation_id = "operation-1",
        .nonce_hex = "0123456789abcdef",
        .issued_at = 100,
        .expires_at = 160,
    };
    char message[512];
    int length = keyvalet_unlock_v2_canonical(message, sizeof(message), &payload);
    assert(length > 0);
    assert(strcmp(message,
        "KEYVALET-UNLOCK-V2\nkeyvalet-001122334455\nUNLOCK\nlock_2\nDEFAULT\n"
        "operation-1\n0123456789abcdef\n100\n160\n") == 0);
    payload.timeout_present = true;
    payload.door_open_timeout_s = 0;
    length = keyvalet_unlock_v2_canonical(message, sizeof(message), &payload);
    assert(length > 0 && strstr(message, "\nlock_2\n0\noperation-1\n") != NULL);
    assert(strstr(message, "DEFAULT") == NULL);
    payload.door_open_timeout_s = 240;
    length = keyvalet_unlock_v2_canonical(message, sizeof(message), &payload);
    assert(length > 0);
    assert(strstr(message, "\nlock_2\n240\noperation-1\n") != NULL);
    payload=(keyvalet_unlock_authorization_payload_t){
        .device_id="keyvalet-001122334455",.lock=KEYVALET_LOCK_2,.expected_open_s=60,
        .lifecycle_sha256="1111111111111111111111111111111111111111111111111111111111111111",
        .ready_context_sha256="2222222222222222222222222222222222222222222222222222222222222222",
        .operation_id="55555555555555555555555555555555",
        .nonce_hex="6666666666666666666666666666666666666666666666666666666666666666",
        .issued_at=100,.expires_at=160};
    assert(keyvalet_unlock_v4_canonical(message,sizeof(message),&payload)>0);
    assert(!strcmp(message,"KEYVALET-UNLOCK-V4\nkeyvalet-001122334455\n"
        "1111111111111111111111111111111111111111111111111111111111111111\n"
        "2222222222222222222222222222222222222222222222222222222222222222\nUNLOCK\nlock_2\n60\nDEFAULT\n"
        "55555555555555555555555555555555\n6666666666666666666666666666666666666666666666666666666666666666\n100\n160\n"));
    payload.timeout_present=true;payload.door_open_timeout_s=0;
    assert(keyvalet_unlock_v4_canonical(message,sizeof(message),&payload)>0&&strstr(message,"\nlock_2\n60\n0\n"));
    payload.expected_open_s=0;
    assert(keyvalet_unlock_v4_canonical(message,sizeof(message),&payload)<0);
    payload.expected_open_s=1;
    assert(keyvalet_unlock_v4_canonical(message,sizeof(message),&payload)>0);
    payload.expected_open_s=120;
    assert(keyvalet_unlock_v4_canonical(message,sizeof(message),&payload)>0);
    payload.expected_open_s=121;
    assert(keyvalet_unlock_v4_canonical(message,sizeof(message),&payload)<0);
    payload.expected_open_s=60;
    payload.lifecycle_sha256="wrong";assert(keyvalet_unlock_v4_canonical(message,sizeof(message),&payload)<0);
    puts("unlock V2 historical / V4 operational canonical contract tests passed");
    return 0;
}

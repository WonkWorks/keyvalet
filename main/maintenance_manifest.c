#include "maintenance_manifest.h"
#include "admin_protocol.h"
#include "sdkconfig.h"
#include <string.h>
/* A versioned reader/safety declaration embedded in both application images.
 * SHA-bound approval authenticates the entire image, not this self-declaration
 * alone. This is not Secure Boot or hardware attestation. */
const volatile uint8_t keyvalet_image_capability[64] __attribute__((used))={
    'K','V','M','6','C','A','P','1',
#ifdef CONFIG_KEYVALET_RECOVERY_ONLY
    2,0,
#else
    1,1,
#endif
    2,5,1,2,1,1,13,6,'v','5','.','5','.','5',0x42,3,2,1};
void keyvalet_capability_for_variant(bool recovery,uint8_t out[64]){for(unsigned i=0;i<64;i++)out[i]=keyvalet_image_capability[i];out[8]=recovery?2:1;out[9]=recovery?0:1;}
static bool text(const uint8_t *p,size_t n){
    size_t length=strnlen((const char*)p,n);if(!length||length==n)return false;
    for(size_t i=0;i<length;i++)if(!((p[i]>='a'&&p[i]<='z')||(p[i]>='A'&&p[i]<='Z')||(p[i]>='0'&&p[i]<='9')||p[i]=='.'||p[i]=='-'||p[i]=='_'))return false;
    for(size_t i=length;i<n;i++)if(p[i])return false;
    return true;
}
bool keyvalet_maintenance_manifest_valid(const uint8_t r[384]){
    if(!r||memcmp(r,"KVM6OTA1",8)||keyvalet_admin_le(r+8,2)!=1||keyvalet_admin_le(r+10,2)!=384||(r[12]!=1&&r[12]!=2)||memcmp(r+13,(uint8_t[]){2,5,1,2,1,1,6},7)||keyvalet_admin_le(r+20,2)!=13||r[22]||r[23]||!keyvalet_admin_le(r+24,4)||keyvalet_admin_le(r+24,4)>0x280000||!text(r+28,64)||!text(r+92,32)||!text(r+124,32)||!text(r+156,32))return false;
    bool latest=true;for(unsigned i=0;i<7;i++){uint8_t c=r[28+i];if(c>='A'&&c<='Z')c+='a'-'A';if(c!=(uint8_t)"latest"[i])latest=false;}
    if(latest||strncmp((const char*)r+92,"0.6.",4)||strcmp((const char*)r+124,"v5.5.5")||strcmp((const char*)r+156,"keyvalet-v0.4.2"))return false;
    for(unsigned i=348;i<384;i++)if(r[i])return false;
    return true;
}

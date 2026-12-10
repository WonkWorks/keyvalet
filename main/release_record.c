#include "release_record.h"
#include "lifecycle.h"
#include "settings.h"
#include "mbedtls/sha256.h"
#include <string.h>

/* ASCII, LF only, including final LF; excluding terminating NUL. Fixed policy. */
const char keyvalet_release_profile[] =
    "KEYVALET-RELEASE-PROFILE-V1\n"
    "nvs:00009000:00004000:logical:keyvalet,keyvalet_wifi,kv_maintenance,keyvalet_jrnl,keyvalet_sync,nvs.net80211\n"
    "retain:phy/cal_version,phy/cal_mac,phy/cal_data,kv_release/r0,kv_release/r1\n"
    "replay_nvs:00790000:00010000:erase-ff\n"
    "journal:00510000:00280000:erase-ff\n"
    "tls_nvs:007a0000:00010000:erase-ff-last\n"
    "preserve:bootloader,partition-table,otadata,phy_init,apps,efuses\n"
    "unknown-default-nvs-entry:reject\n"
    "completion:physical-usb-verify;adoption:new-key-new-installation-new-epoch-new-tls\n";

uint64_t keyvalet_release_get(const uint8_t *p,unsigned n) {
    uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)p[i]<<(8*i);return v;
}
void keyvalet_release_put(uint8_t *p,uint64_t v,unsigned n) {
    for(unsigned i=0;i<n;i++)p[i]=(uint8_t)(v>>(8*i));
}
bool keyvalet_release_nonzero(const uint8_t *p,size_t n) {
    while(n--)if(*p++)return true;
    return false;
}
bool keyvalet_release_profile_hash(uint8_t out[32]) {
    return !mbedtls_sha256((const uint8_t *)keyvalet_release_profile,
        strlen(keyvalet_release_profile),out,0);
}
static bool domain_hash(const char *domain,const uint8_t *p,size_t n,uint8_t out[32]) {
    mbedtls_sha256_context c;mbedtls_sha256_init(&c);
    bool ok=!mbedtls_sha256_starts(&c,0)&&
        !mbedtls_sha256_update(&c,(const uint8_t *)domain,strlen(domain))&&
        !mbedtls_sha256_update(&c,p,n)&&!mbedtls_sha256_finish(&c,out);
    mbedtls_sha256_free(&c);return ok;
}
bool keyvalet_release_images_hash(const uint8_t images[160],uint8_t out[32]) {
    if(!images||!out)return false;
    return domain_hash("KEYVALET-RELEASE-IMAGE-SET-V1\n",images,160,out);
}
bool keyvalet_release_payload(const uint8_t *p,size_t n) {
    uint8_t profile[32];
    return p&&n==KV_RELEASE_PAYLOAD_BYTES&&keyvalet_release_nonzero(p,32)&&
        keyvalet_release_get(p+32,8)&&keyvalet_release_profile_hash(profile)&&
        !memcmp(profile,p+40,32)&&keyvalet_release_nonzero(p+72,32);
}
bool keyvalet_release_receipt_hash(const uint8_t raw[1536],uint8_t out[32]) {
    return raw&&out&&domain_hash("KEYVALET-RELEASE-INTENT-V1\n",raw+KVR_UID,
        KVR_SIGNATURE-KVR_UID,out);
}
bool keyvalet_release_seal(uint8_t raw[1536]) {
    return raw&&!mbedtls_sha256(raw,KVR_DIGEST,raw+KVR_DIGEST,0);
}
static bool image_fields(const uint8_t *p) {
    uint32_t n=(uint32_t)keyvalet_release_get(p,4),r=(uint32_t)keyvalet_release_get(p+40,4);
    return ((n==0x10000&&r==0x290000)||(n==0x290000&&r==0x10000))&&
        keyvalet_release_get(p+4,4)>0&&keyvalet_release_get(p+4,4)<=0x280000&&
        keyvalet_release_get(p+44,4)>0&&keyvalet_release_get(p+44,4)<=0x280000&&
        keyvalet_release_get(p+80,4)>0&&keyvalet_release_get(p+80,4)<=0x8000&&
        keyvalet_release_nonzero(p+8,32)&&keyvalet_release_nonzero(p+48,32)&&
        keyvalet_release_nonzero(p+84,32)&&keyvalet_release_nonzero(p+116,32)&&
        keyvalet_release_get(p+148,4)==1&&!keyvalet_release_nonzero(p+152,8);
}
bool keyvalet_release_record_valid(const uint8_t r[1536],const char uid[22]) {
    uint8_t hash[32];keyvalet_settings_t settings;
    if(!r||!uid||strlen(uid)!=21||memcmp(r,"KVREL001",8)||
       keyvalet_release_get(r+12,4)!=1536||!keyvalet_release_get(r+KVR_GENERATION,8)||
       memcmp(r+KVR_UID,uid,21)||keyvalet_release_nonzero(r+77,3)||
       keyvalet_release_get(r+KVR_STAGE,4)<KV_RELEASE_INTENT||
       keyvalet_release_get(r+KVR_STAGE,4)>KV_RELEASE_PAIRED||
       !keyvalet_release_profile_hash(hash)||memcmp(hash,r+KVR_PROFILE,32)||
       !image_fields(r+KVR_IMAGES)||!keyvalet_release_images_hash(r+KVR_IMAGES,hash)||
       memcmp(hash,r+KVR_IMAGE_SET,32)||
       !keyvalet_settings_v5_decode(r+KVR_SETTINGS,48,&settings)||
       !keyvalet_release_nonzero(r+KVR_SIGNATURE,64)||
       keyvalet_release_nonzero(r+1248,KVR_DIGEST-1248)||
       mbedtls_sha256(r,KVR_DIGEST,hash,0)||memcmp(hash,r+KVR_DIGEST,32))return false;
    const unsigned required[]={KVR_OPERATION,KVR_NONCE,KVR_TRUST_HASH,KVR_INSTALLATION,
        KVR_EPOCH,KVR_AUTHORITY,KVR_SPKI,KVR_LEAF};
    for(unsigned i=0;i<sizeof(required)/sizeof(required[0]);i++)
        if(!keyvalet_release_nonzero(r+required[i],required[i]==KVR_OPERATION||required[i]==KVR_EPOCH?16:32))return false;
    unsigned stage=(unsigned)keyvalet_release_get(r+KVR_STAGE,4);
    if(stage<KV_RELEASE_ADOPTING)return !keyvalet_release_nonzero(r+KVR_TARGET,608);
    bool bound=keyvalet_release_nonzero(r+KVR_FRESH_SPKI,32)&&
        keyvalet_release_nonzero(r+KVR_FRESH_LEAF,32)&&keyvalet_release_nonzero(r+KVR_FRESH_REQUEST,32)&&
        memcmp(r+KVR_FRESH_SPKI,r+KVR_SPKI,32)&&memcmp(r+KVR_FRESH_LEAF,r+KVR_LEAF,32);
    if(!bound&&(stage==KV_RELEASE_PAIRED||keyvalet_release_nonzero(r+KVR_FRESH_SPKI,96)))return false;
    keyvalet_lifecycle_t target;
    return keyvalet_lifecycle_decode(r+KVR_TARGET,512,&target)&&!strcmp(target.uid,uid)&&
        target.state==KEYVALET_LC_ENROLLED&&!target.enabled&&!target.successor_present&&
        target.authority_epoch==1&&target.policy_revision==1&&
        memcmp(target.installation,r+KVR_INSTALLATION,32)&&
        memcmp(target.lifecycle_epoch,r+KVR_EPOCH,16)&&
        memcmp(target.active_fingerprint,r+KVR_AUTHORITY,32);
}
bool keyvalet_release_successor(const uint8_t old[1536],const uint8_t next[1536]) {
    uint64_t generation=keyvalet_release_get(old+KVR_GENERATION,8);
    unsigned a=(unsigned)keyvalet_release_get(old+KVR_STAGE,4),b=(unsigned)keyvalet_release_get(next+KVR_STAGE,4);
    if(generation==UINT64_MAX||keyvalet_release_get(next+KVR_GENERATION,8)!=generation+1||
       memcmp(next+KVR_PREVIOUS,old+KVR_DIGEST,32))return false;
    if(a==KV_RELEASE_PAIRED&&b==KV_RELEASE_INTENT)return !memcmp(old+KVR_UID,next+KVR_UID,21);
    if(a==KV_RELEASE_ADOPTING&&b==KV_RELEASE_ADOPTING){
        return !memcmp(old+KVR_UID,next+KVR_UID,KVR_FRESH_SPKI-KVR_UID)&&
            memcmp(old+KVR_FRESH_SPKI,next+KVR_FRESH_SPKI,96)&&
            keyvalet_release_nonzero(next+KVR_FRESH_SPKI,32)&&
            keyvalet_release_nonzero(next+KVR_FRESH_LEAF,32)&&keyvalet_release_nonzero(next+KVR_FRESH_REQUEST,32);
    }
    if(b!=a+1||memcmp(old+KVR_UID,next+KVR_UID,KVR_TARGET-KVR_UID))return false;
    return a==KV_RELEASE_CLEAN?!keyvalet_release_nonzero(next+KVR_FRESH_SPKI,96):
        !memcmp(old+KVR_TARGET,next+KVR_TARGET,608);
}
int keyvalet_release_choose(const uint8_t a[1536],int ar,const uint8_t b[1536],int br,const char uid[22]) {
    if(ar<0||br<0||(ar&& !keyvalet_release_record_valid(a,uid))||
       (br&&!keyvalet_release_record_valid(b,uid)))return -1;
    if(!ar&&!br)return -1; /* Existing empty control namespace is not factory-fresh. */
    if(!ar||!br){const uint8_t *r=ar?a:b;
        return keyvalet_release_get(r+KVR_GENERATION,8)==1&&
            keyvalet_release_get(r+KVR_STAGE,4)==KV_RELEASE_INTENT&&
            !keyvalet_release_nonzero(r+KVR_PREVIOUS,32)?(ar?0:1):-1;}
    if(!memcmp(a,b,1536))return 0;
    if(keyvalet_release_successor(a,b))return 1;
    if(keyvalet_release_successor(b,a))return 0;
    return -1;
}

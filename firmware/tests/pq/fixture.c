// Host-only synthetic keys. Never link this fixture into firmware.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "omv_pq.h"
static int rng(void *ctx,unsigned char *p,size_t n) {
    (void)ctx;
    arc4random_buf(p,n);
    return 0;
}
int main(void) {
    uint8_t seed[64], d[32]={0}, pub[65], pk[OMV_PK], wrap[OMV_WRAP], key[32], zero[64]={0};
    uint8_t record[OMV_RECORD]={0}, restored[64], dek[32]={1};
    size_t n;
    for (size_t i=0;i<64;i++) seed[i]=(uint8_t)i;
    d[31]=7;
    mbedtls_ecp_keypair k;
    mbedtls_ecp_keypair_init(&k);
    assert(!mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1,&k,d,sizeof(d)));
    assert(!mbedtls_ecp_mul(&k.grp,&k.Q,&k.d,&k.grp.G,rng,NULL));
    assert(!mbedtls_ecp_point_write_binary(&k.grp,&k.Q,MBEDTLS_ECP_PF_UNCOMPRESSED,&n,pub,65) && n==65);
    assert(!omv_pq_seed(1,dek,pub,record,seed));
    assert(!omv_pq_seed(0,dek,pub,record,restored) && !memcmp(seed,restored,64));
    for (int i=0;i<OMV_RECORD;i++) {
        record[i]^=1;
        assert(omv_pq_seed(0,dek,pub,record,restored) && !memcmp(restored,zero,64));
        record[i]^=1;
    }
    pub[1]^=1;
    assert(omv_pq_seed(0,dek,pub,record,restored));
    pub[1]^=1;
    assert(!omv_pq_public(seed,pub,pk));
    assert(fwrite(pk,1,sizeof(pk),stdout)==sizeof(pk));
    while ((n=fread(wrap,1,sizeof(wrap),stdin))) {
        assert(n==OMV_WRAP);
        assert(!omv_pq_open(seed,&k,pub,wrap,key,rng));
        assert(fwrite(key,1,32,stdout)==32);
        const int flips[]={0,1087,1088,1100,1153,1185,1200};
        for(size_t j=0;j<sizeof(flips)/sizeof(*flips);j++){
            wrap[flips[j]]^=1;
            assert(omv_pq_open(seed,&k,pub,wrap,key,rng) && !memcmp(key,zero,32));
            wrap[flips[j]]^=1;
        }
        seed[0]^=1;
        assert(omv_pq_open(seed,&k,pub,wrap,key,rng) && !memcmp(key,zero,32));
        seed[0]^=1;
    }
    mbedtls_ecp_keypair_free(&k);
    return 0;
}

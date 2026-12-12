// Experimental OMV v1. HPKE Base MLKEM768-P256 / HKDF-SHA256 / AES-256-GCM.
// Only a single, authenticated 32-byte file key can be returned.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <string.h>
#include <stdlib.h>
#include "omv_pq.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/md.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/gcm.h"
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX omv_mlkem
#define MLK_CONFIG_NO_RANDOMIZED_API
#include "mlkem_native.h"
#ifdef ESP_PLATFORM
#include "esp_heap_caps.h"
#define ALLOC(n) heap_caps_calloc(1,n,MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)
#else
#define ALLOC(n) calloc(1,n)
#endif
extern void omv_mlkem_sha3_256(uint8_t *, const uint8_t *, size_t);
#define WIPE(x) mbedtls_platform_zeroize(&(x),sizeof(x))
#define CHECK(expr) do { if ((expr) != 0) goto done; } while (0)

static int hmac(const uint8_t *key, const void *msg, size_t n, uint8_t *out) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return md ? mbedtls_md_hmac(md,key,32,msg,n,out) : -1;
}

// record = nonce || encrypted seed || tag. Caller generates a fresh nonce and seed.
int omv_pq_seed(int create, const uint8_t dek_key[32], const uint8_t pub[65],
                uint8_t record[OMV_RECORD], uint8_t seed[64]) {
    int r = -1;
    uint8_t key[32];
    static const char label[] = "OMV/PQ/seed/v1";
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    CHECK(hmac(dek_key,label,sizeof(label)-1,key));
    CHECK(mbedtls_gcm_setkey(&g,MBEDTLS_CIPHER_ID_AES,key,256));
    if (create) {
        CHECK(mbedtls_gcm_crypt_and_tag(&g,MBEDTLS_GCM_ENCRYPT,64,record,12,pub,65,
                                        seed,record+12,16,record+76));
    } else {
        CHECK(mbedtls_gcm_auth_decrypt(&g,64,record,12,pub,65,record+76,16,record+12,seed));
    }
    r = 0;
done:
    WIPE(key);
    mbedtls_gcm_free(&g);
    if (r) mbedtls_platform_zeroize(seed,64);
    return r;
}

int omv_pq_public(const uint8_t seed[64], const uint8_t pub[65], uint8_t out[OMV_PK]) {
    uint8_t *sk = ALLOC(2400);
    if (!sk) return -1;
    int r = omv_mlkem_keypair_derand(out, sk, seed);
    if (!r) memcpy(out+1184,pub,65);
    mbedtls_platform_zeroize(sk,2400);
    free(sk);
    return r;
}

// RFC 9180 section 5.1. All expansions fit in one HKDF block.
#define SUITE "HPKE-v1HPKE\x00\x50\x00\x01\x00\x02"
static int open_key(const uint8_t shared[32], const uint8_t *ct, uint8_t *out) {
    static const uint8_t zero[32] = {0};
    static const char psk[] = SUITE "psk_id_hash", info[] = SUITE "info_hashOMV/PQ/file/v1";
    static const char extract[] = SUITE "secret";
    static const char kl[] = "\x00\x20" SUITE "key", nl[] = "\x00\x0c" SUITE "base_nonce";
    uint8_t context[65] = {0}, secret[32], key[32], nonce[32], buf[sizeof(nl)+65];
    int r = -1;
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    CHECK(hmac(zero,psk,sizeof(psk)-1,context+1));
    CHECK(hmac(zero,info,sizeof(info)-1,context+33));
    CHECK(hmac(shared,extract,sizeof(extract)-1,secret));
    memcpy(buf,kl,sizeof(kl)-1);
    memcpy(buf+sizeof(kl)-1,context,65);
    buf[sizeof(kl)+64] = 1;
    CHECK(hmac(secret,buf,sizeof(kl)+65,key));
    memcpy(buf,nl,sizeof(nl)-1);
    memcpy(buf+sizeof(nl)-1,context,65);
    buf[sizeof(nl)+64] = 1;
    CHECK(hmac(secret,buf,sizeof(nl)+65,nonce));
    CHECK(mbedtls_gcm_setkey(&g,MBEDTLS_CIPHER_ID_AES,key,256));
    CHECK(mbedtls_gcm_auth_decrypt(&g,32,nonce,12,NULL,0,ct+32,16,ct,out));
    r = 0;
done:
    mbedtls_gcm_free(&g);
    WIPE(secret); WIPE(key); WIPE(nonce);
    return r;
}

// Same hybrid KEM for file and SD. Only the file path uses HPKE.
static int hybrid(const uint8_t seed[64], mbedtls_ecp_keypair *k, const uint8_t pub[65],
                  const uint8_t *wrap, uint8_t *create, uint8_t out[32],
                  int (*rng)(void *, unsigned char *, size_t)) {
    static const char label[] = "MLKEM768-P256";
    struct work { uint8_t pk[1184], sk[2400], input[194+sizeof(label)-1], shared[32]; };
    struct work *w = ALLOC(sizeof(*w));
    mbedtls_ecp_point p;
    mbedtls_mpi z;
    int r = -1;
    mbedtls_ecp_point_init(&p);
    mbedtls_mpi_init(&z);
    mbedtls_mpi ephemeral;
    mbedtls_mpi_init(&ephemeral);
    if (!w || !rng || k->grp.id != MBEDTLS_ECP_DP_SECP256R1) goto done;
    CHECK(omv_mlkem_keypair_derand(w->pk,w->sk,seed));
    if (create) {
        size_t n = 0;
        wrap = create;
        CHECK(rng(NULL,w->shared,32));
        CHECK(omv_mlkem_enc_derand(create,w->input,w->pk,w->shared));
        CHECK(mbedtls_ecp_gen_keypair(&k->grp,&ephemeral,&p,rng,NULL));
        CHECK(mbedtls_ecp_point_write_binary(&k->grp,&p,MBEDTLS_ECP_PF_UNCOMPRESSED,
                                              &n,create+1088,65));
        if (n != 65) goto done;
        CHECK(mbedtls_ecdh_compute_shared(&k->grp,&z,&k->Q,&ephemeral,rng,NULL));
    } else {
        if (!wrap || wrap[1088] != 4) goto done;
        CHECK(mbedtls_ecp_point_read_binary(&k->grp,&p,wrap+1088,65));
        CHECK(mbedtls_ecp_check_pubkey(&k->grp,&p));
        CHECK(omv_mlkem_dec(w->input,wrap,w->sk));
        CHECK(mbedtls_ecdh_compute_shared(&k->grp,&z,&p,&k->d,rng,NULL));
    }
    CHECK(mbedtls_mpi_write_binary(&z,w->input+32,32));
    memcpy(w->input+64,wrap+1088,65);
    memcpy(w->input+129,pub,65);
    memcpy(w->input+194,label,sizeof(label)-1);
    omv_mlkem_sha3_256(out,w->input,sizeof(w->input));
    r = 0;
done:
    mbedtls_mpi_free(&ephemeral);
    mbedtls_mpi_free(&z);
    mbedtls_ecp_point_free(&p);
    if (w) { WIPE(*w); free(w); }
    if (r) mbedtls_platform_zeroize(out,32);
    return r;
}

int omv_pq_open(const uint8_t seed[64], mbedtls_ecp_keypair *k, const uint8_t pub[65],
                const uint8_t wrap[OMV_WRAP], uint8_t out[32],
                int (*rng)(void *, unsigned char *, size_t)) {
    uint8_t shared[32];
    int r = hybrid(seed,k,pub,wrap,NULL,shared,rng);
    if (!r) r = open_key(shared,wrap+SD_CAPSULE,out);
    WIPE(shared);
    if (r) mbedtls_platform_zeroize(out,32);
    return r;
}

#include "mbedtls/constant_time.h"
int omv_pq_sd(const uint8_t seed[64], mbedtls_ecp_keypair *k, const uint8_t pub[65],
              sd_pq_job_t *job, int (*rng)(void *, unsigned char *, size_t)) {
    static const char journal[] = "OMV/SD/v4/checkpoint";
    static const char data[] = "OMV/SD/v4/XTS/data", tweak[] = "OMV/SD/v4/XTS/tweak";
    const mbedtls_md_info_t *md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int r = -1;
    uint8_t shared[32], verify[32];
    // Independent authentication for the last cleanup markers. Only the
    // hybrid secret derives XTS. No seed, coins or private scalar on SD.
    if (!md) goto done;
    CHECK(mbedtls_md_hmac(md,seed,64,(const uint8_t *)journal,sizeof(journal)-1,job->mac));
    if (job->op != SD_CLEAN) {
        if (job->op == SD_CREATE)
            CHECK(hybrid(seed,k,pub,NULL,job->capsule,verify,rng));
        CHECK(hybrid(seed,k,pub,job->capsule,NULL,shared,rng));
        if (job->op == SD_CREATE) CHECK(mbedtls_ct_memcmp(shared,verify,32));
        CHECK(hmac(shared,data,sizeof(data)-1,job->xts));
        CHECK(hmac(shared,tweak,sizeof(tweak)-1,job->xts+32));
    }
    r=0;
done:
    WIPE(shared); WIPE(verify);
    if (r || job->op==SD_CLEAN) mbedtls_platform_zeroize(job->xts,SD_KEY_SIZE);
    if (r) mbedtls_platform_zeroize(job->mac,32);
    return r;
}

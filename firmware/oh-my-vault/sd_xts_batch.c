#include "sd_xts_batch.h"
#include "sd_convert.h"
#include "mbedtls/platform_util.h"
#include <string.h>

#if defined(ESP_PLATFORM) && defined(CONFIG_IDF_TARGET_ESP32S3) && defined(MBEDTLS_AES_ALT)
#include "esp_aes_internal.h"
#define OMV_AES_DMA
#define XTS_MEMBER(ctx,field) (&(ctx)->field)
#else
#define XTS_MEMBER(ctx,field) (&(ctx)->MBEDTLS_PRIVATE(field))
#endif

enum { UNIT=SD_BLOCK_SIZE, AES_BYTES=16, PAIR=2*UNIT };
_Static_assert(UNIT==512 && OMV_GROUP==16, "XTS batch geometry");

// AES primitive for XTS only. On ESP-IDF 5.5.6 the SDK's single-block
// interface programs DMA again for each 16 bytes. Submit full blocks in
// one call using the same peripheral lock, key loading and fault check.
static bool aes_blocks(mbedtls_aes_context *ctx, int mode, const uint8_t *in,
                       uint8_t *out, size_t size)
{
    if (!size || size%AES_BYTES) return false;
#ifdef OMV_AES_DMA
    if (ctx->key_bytes!=32) return false;
    esp_aes_acquire_hardware();
    ctx->key_in_hardware=0;
    ctx->key_in_hardware=aes_hal_setkey(ctx->key,ctx->key_bytes,mode);
    aes_hal_mode_init(ESP_AES_BLOCK_MODE_ECB);
    int status=esp_aes_process_dma(ctx,in,out,size,NULL);
    esp_aes_release_hardware();
    return status==0;
#else
    for (size_t j=0; j<size; j+=AES_BYTES)
        if (mbedtls_aes_crypt_ecb(ctx,mode,in+j,out+j)) return false;
    return true;
#endif
}

// XTS multiplication by alpha, little-endian polynomial, independently
// restarted for each sector. No lookup tables indexed by secret data.
static inline void advance(uint32_t t[4])
{
    uint32_t carry=t[3]>>31;
    t[3]=(t[3]<<1)|(t[2]>>31);
    t[2]=(t[2]<<1)|(t[1]>>31);
    t[1]=(t[1]<<1)|(t[0]>>31);
    t[0]=(t[0]<<1)^(0x87u & (0u-carry));
}

static void whiten(const uint8_t *src, uint8_t *dst, const uint8_t *seed)
{
    uint32_t t[4],w[4];
    memcpy(t,seed,sizeof(t));
    for (unsigned j=0; j<UNIT; j+=AES_BYTES) {
        memcpy(w,src+j,sizeof(w));
        for (unsigned k=0;k<4;++k) w[k]^=t[k];
        memcpy(dst+j,w,sizeof(w));
        advance(t);
    }
    mbedtls_platform_zeroize(t,sizeof(t));
    mbedtls_platform_zeroize(w,sizeof(w));
}

bool sd_xts_batch(sd_crypto_t *xts, bool enc, uint32_t first, unsigned count, uint8_t *data)
{
    if (!count || count>OMV_GROUP || count-1>UINT32_MAX-first) return false;
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "OMV batch XTS requires little endian word order"
#endif
    // Separate internal buffers keep the AES DMA independent of PSRAM,
    // cache-line alignment, SDMMC DMA, and the USB endpoint buffer.
    _Alignas(16) uint8_t in[PAIR],out[PAIR],seed[AES_BYTES*OMV_GROUP];
    mbedtls_aes_xts_context *ctx=enc ? &xts->write : &xts->read;
    bool ok=false;
    memset(in,0,count*AES_BYTES);
    for (unsigned i=0;i<count;++i) {
        uint32_t lba=first+i;
        memcpy(in+i*AES_BYTES,&lba,sizeof(lba));
    }
    if (!aes_blocks(XTS_MEMBER(ctx,tweak),MBEDTLS_AES_ENCRYPT,in,seed,count*AES_BYTES)) goto done;
    for (unsigned i=0;i<count;i+=2) {
        unsigned n=(count-i>=2) ? 2 : 1;
        for (unsigned k=0;k<n;++k)
            whiten(data+(i+k)*UNIT,in+k*UNIT,seed+(i+k)*AES_BYTES);
        if (!aes_blocks(XTS_MEMBER(ctx,crypt),enc ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                        in,out,n*UNIT)) goto done;
        for (unsigned k=0;k<n;++k)
            whiten(out+k*UNIT,data+(i+k)*UNIT,seed+(i+k)*AES_BYTES);
    }
    ok=true;
done:
    mbedtls_platform_zeroize(in,sizeof(in));
    mbedtls_platform_zeroize(out,sizeof(out));
    mbedtls_platform_zeroize(seed,sizeof(seed));
    return ok;
}

// Prove equivalence with the original library on the actual device and key
// before allowing any journal, payload, or mirrored header update.
bool sd_xts_check(sd_crypto_t *xts,uint8_t *work,uint8_t *ref)
{
    const uint32_t first=0x1020fffa;
    for (unsigned i=0;i<OMV_GROUP*UNIT;++i) work[i]=(uint8_t)(i*29u+(i>>8));
    for (unsigned i=0;i<OMV_GROUP;++i)
        if (sd_crypto_sector(xts,true,first+i,work+i*UNIT,ref+i*UNIT)) return false;
    if (!sd_xts_batch(xts,true,first,OMV_GROUP,work) ||
        memcmp(work,ref,OMV_GROUP*UNIT)) return false;
    if (!sd_xts_batch(xts,false,first,OMV_GROUP-1,work) ||
        !sd_xts_batch(xts,false,first+OMV_GROUP-1,1,work+(OMV_GROUP-1)*UNIT)) return false;
    for (unsigned i=0;i<OMV_GROUP*UNIT;++i)
        if (work[i]!=(uint8_t)(i*29u+(i>>8))) return false;
    return true;
}

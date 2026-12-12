// Differential test against the unchanged per-sector mbedTLS path.
#include "sd_xts_batch.h"
#include "sd_convert.h"
#include "picokeys.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
enum { B=SD_BLOCK_SIZE, CHUNK=OMV_GROUP*B };
static uint8_t input[CHUNK],work[CHUNK+2],expected[CHUNK],key[SD_KEY_SIZE];
int random_fill_buffer(byte_array_t dst) { (void)dst; return -1; }

int main(void)
{
    sd_crypto_t ctx;
    const uint32_t first[]={0,255,65534,249737184,UINT32_MAX-OMV_GROUP+1};
    for (unsigned seed=0;seed<4;seed++) {
        for (size_t j=0;j<sizeof(key);j++) key[j]=(uint8_t)(seed*71+j*97);
        for (size_t j=0;j<sizeof(input);j++) input[j]=(uint8_t)(seed*91+j*19+(j>>5));
        assert(!sd_crypto_open(&ctx,key));
        assert(sd_xts_check(&ctx,work,expected));
        assert(!sd_xts_batch(&ctx,true,UINT32_MAX,2,work));
        assert(!sd_xts_batch(&ctx,true,0,0,work));
        assert(!sd_xts_batch(&ctx,true,0,OMV_GROUP+1,work));
        for (size_t i=0;i<sizeof(first)/sizeof(*first);i++) {
            for (unsigned j=0;j<OMV_GROUP;++j)
                assert(!sd_crypto_sector(&ctx,true,first[i]+j,input+j*B,expected+j*B));
            for (unsigned n=1;n<=OMV_GROUP;n++) {
                memset(work,0xd3,sizeof(work));
                memcpy(work+1,input,n*B);
                assert(sd_xts_batch(&ctx,true,first[i],n,work+1));
                assert(!memcmp(expected,work+1,n*B));
                assert(sd_xts_batch(&ctx,false,first[i],n,work+1));
                assert(!memcmp(input,work+1,n*B));
                assert(work[0]==0xd3 && work[1+n*B]==0xd3);
            }
        }
        sd_crypto_close(&ctx);
    }
    puts("XTS: 320 batches vs mbedTLS, all lengths, unaligned I/O, high LBA, bounds OK");
}

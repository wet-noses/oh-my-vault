#include "sd_convert.h"
#include "picokeys.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
enum { N=256, B=512 };
static unsigned gap=1;
static uint8_t media[N][B], original[N][B], encrypted[N][B], a[B*OMV_GROUP], b[sizeof(a)];
static int writes, stop, torn, fail_rng, fail_read, reads;
static const uint8_t pin[]="0918273645546372";

int random_fill_buffer(byte_array_t dst)
{
    static unsigned k;
    if (fail_rng && !--fail_rng) return -1;
    for (size_t i=0; i<dst.len; ++i) dst.data[i]=++k;
    return 0;
}
static bool rd(uint32_t lba, unsigned n, uint8_t *out)
{
    assert(n && lba+n<=N);
    if (++reads==fail_read) return false;
    memcpy(out, (uint8_t *)media + B*lba, n*B);
    return true;
}
static bool wr(uint32_t lba, unsigned n, const uint8_t *in)
{
    assert(n && lba+n<=N);
    if (++writes==stop) {
        if (torn) memcpy((uint8_t *)media + B*lba, in, n*B/3);
        return false;
    }
    memcpy((uint8_t *)media + B*lba, in, n*B);
    return true;
}
static void progress(unsigned i,unsigned n,unsigned k) { assert(i<=n && k<=OMV_GROUP); }
static omv_disk_t disk={N,rd,wr,progress,a,b,NULL};
static omv_result_t run(void) { return omv_convert(&disk,omv_probe(&disk),pin,16); }
static void recover(bool decrypt, int limit)
{
    for (torn=0; torn<=1; ++torn) for (stop=1; stop<=limit; ++stop) {
        memcpy(media, decrypt ? encrypted : original, sizeof(media));
        writes=0;
        assert(run()==OMV_IO);
        omv_state_t state=omv_probe(&disk);
        if (state==OMV_DAMAGED) {
            assert(torn && stop==(decrypt ? limit : 1));
            // A torn first/last marker fails closed with the entire payload intact.
            assert(!memcmp(media,original,gap*B));
            assert(!memcmp(media+OMV_GAP+gap,original+OMV_GAP+gap,(N-OMV_GAP-gap)*B));
            continue;
        }
        if (state!= (decrypt ? OMV_PLAIN : OMV_SEALED)) assert(run()==OMV_SUCCESS);
        if (!decrypt) {
            assert(omv_probe(&disk)==OMV_SEALED);
            assert(run()==OMV_SUCCESS);
        }
        if (memcmp(original,media,sizeof(media))) fprintf(stderr,"stop=%d torn=%d state=%d writes=%d\n", stop,torn,state,writes);
        assert(!memcmp(original,media,sizeof(media)));
    }
    printf("%s: tested all %d write boundaries and torn writes\n",decrypt?"decrypt":"encrypt",limit);
}
static void read_image(const char *file)
{
    FILE *f=fopen(file,"rb");
    assert(f && fread(media,1,sizeof(media),f)==sizeof(media));
    fclose(f);
}

static void test_gpt(const char *good, const char *overlap)
{
    gap=N-33-OMV_GAP;
    stop=writes=torn=0;
    read_image(overlap);
    assert(run()==OMV_LAYOUT);
    read_image(good);
    media[1][16]^=1; assert(run()==OMV_LAYOUT); media[1][16]^=1;
    media[N-1][16]^=1; assert(run()==OMV_LAYOUT); media[N-1][16]^=1;
    media[2][80]^=1; assert(run()==OMV_LAYOUT);
    media[N-33][80]^=1; assert(run()==OMV_LAYOUT);
    read_image(good);
    media[gap+5][70]=7; assert(run()==OMV_LAYOUT); media[gap+5][70]=0;
    assert(!writes);
    memcpy(original,media,sizeof(media));
    assert(run()==OMV_SUCCESS && omv_probe(&disk)==OMV_SEALED);
    int enc=writes;
    memcpy(encrypted,media,sizeof(media));
    for (unsigned i=0;i<N;++i)
        if (i<gap || i>=gap+OMV_GAP) assert(memcmp(original[i],media[i],B));
    writes=0;
    assert(run()==OMV_SUCCESS && omv_probe(&disk)==OMV_PLAIN);
    assert(!memcmp(original,media,sizeof(media)));
    int dec=writes;
    puts("GPT: CRCs, partitions, occupied gap, byte-exact round trip OK");
    recover(false,enc);
    recover(true,dec);
}

int main(int argc, char **argv)
{
    assert(argc==4);
    for (unsigned i=0;i<N;++i) for(unsigned j=0;j<B;++j)
        media[i][j]=(i*73+j*31)%251;
    memset(media,0,(OMV_GAP+1)*B);
    media[0][510]=85; media[0][511]=170;
    media[0][450]=12; media[0][454]=40; media[0][458]=N-40;
    memcpy(original,media,sizeof(media));
    fail_read=1;
    assert(omv_convert(&disk,OMV_PLAIN,pin,16)==OMV_IO);
    fail_read=0;
    fail_rng=1;
    assert(run()==OMV_RANDOM_FAIL);
    fail_rng=2;
    assert(run()==OMV_WRAP_FAIL);
    assert(!writes && !memcmp(original,media,sizeof(media)));
    media[0][450]=0xee; assert(run()==OMV_LAYOUT);
    media[0][450]=12; media[0][454]=2; assert(run()==OMV_LAYOUT);
    media[0][454]=40; media[12][80]=7; assert(run()==OMV_LAYOUT);
    assert(!writes); media[12][80]=0;
    assert(run()==OMV_SUCCESS && omv_probe(&disk)==OMV_SEALED);
    int enc=writes;
    memcpy(encrypted,media,sizeof(media));
    assert(memcmp(original[0],media[0],B));
    for (int i=OMV_GAP+1;i<N;++i) assert(memcmp(original[i],media[i],B));
    assert(omv_convert(&disk, OMV_SEALED, (const uint8_t*)"1234567890123456",16)==OMV_BAD_CODE);
    assert(omv_convert(&disk, OMV_PLAIN,pin,16)==OMV_WRONG_STATE);
    assert(writes==enc && !memcmp(media,encrypted,sizeof(media)));
    writes=0;
    assert(run()==OMV_SUCCESS && omv_probe(&disk)==OMV_PLAIN);
    assert(!memcmp(original,media,sizeof(media)));
    int dec=writes;
    puts("round trip, metadata, wrong PIN and layout guards OK");
    if (!strcmp(argv[1],"faults")) {
        // Interrupt a read after the checkpoint, then resume with the original code.
        writes=reads=0; stop=fail_read=0;
        memcpy(media,original,sizeof(media));
        assert(omv_convert(&disk,OMV_PLAIN,pin,16)==OMV_SUCCESS);
        int limit=reads;
        for (fail_read=1;fail_read<=limit;++fail_read) {
            memcpy(media,original,sizeof(media));
            writes=reads=0;
            assert(omv_convert(&disk,OMV_PLAIN,pin,16)==OMV_IO);
            omv_state_t state=omv_probe(&disk);
            if (!writes) assert(!memcmp(media,original,sizeof(media)));
            if (state!=OMV_SEALED) assert(run()==OMV_SUCCESS);
            assert(omv_probe(&disk)==OMV_SEALED && run()==OMV_SUCCESS);
            assert(!memcmp(media,original,sizeof(media)));
        }
        fail_read=0;
        printf("Read failure recovery at %d boundaries OK\n",limit);
        recover(false,enc);
        recover(true,dec);
        stop=0;
        memcpy(media,encrypted,sizeof(media));
        media[1][12]^=1;
        assert(omv_probe(&disk)==OMV_SEALED);
        media[2][12]^=1;
        assert(omv_probe(&disk)==OMV_DAMAGED);
        writes=0;
        assert(run()==OMV_WRONG_STATE && !writes);
        memcpy(media,original,sizeof(media));
        stop=6; torn=0;
        assert(run()==OMV_IO && omv_probe(&disk)==OMV_FORWARD);
        media[3+OMV_GROUP][200]^=1;
        assert(run()==OMV_CORRUPT && !memcmp(original[0],media[0],B));
        memcpy(media,original,sizeof(media));
        memset(media+1,255,OMV_GAP*B);
        memcpy(original,media,sizeof(media));
        assert(run()==OMV_SUCCESS && run()==OMV_SUCCESS);
        assert(!memcmp(media,original,sizeof(media)));
        puts("damaged headers, journal tampering and 0xff gap OK");
        test_gpt(argv[2],argv[3]);
    }
}

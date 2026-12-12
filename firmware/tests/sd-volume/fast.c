#ifdef TEST_PQ
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif
#include "sd_convert.h"
#include "picokeys.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { B=512,N=1024, SIZE=N*B };
static uint8_t original[SIZE],media[SIZE],sealed[SIZE],paused[SIZE],a[OMV_GROUP*B],b[sizeof(a)];
#ifdef TEST_PQ
#include "omv_pq.h"
#include <stdlib.h>
static unsigned ext;
static bool full_media, other_key, fail_rng, cancel_pin;
static int rng(void *arg, unsigned char *p, size_t n) {
    if (!arg && fail_rng) return -1;
    arc4random_buf(p,n);
    return 0;
}
omv_result_t sd_pq_request(sd_pq_job_t *job) {
    if (cancel_pin) return OMV_CANCELLED;
    uint8_t seed[64]={0}, scalar[32]={0}, pub[65];
    size_t n;
    seed[0]=other_key;
    scalar[31]=7;
    mbedtls_ecp_keypair k;
    mbedtls_ecp_keypair_init(&k);
    assert(!mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1,&k,scalar,32));
    assert(!mbedtls_ecp_mul(&k.grp,&k.Q,&k.d,&k.grp.G,rng,&k));
    assert(!mbedtls_ecp_point_write_binary(&k.grp,&k.Q,MBEDTLS_ECP_PF_UNCOMPRESSED,&n,pub,65));
    int rc=omv_pq_sd(seed,&k,pub,job,rng);
    mbedtls_ecp_keypair_free(&k);
    return rc ? OMV_PQ_ERROR : OMV_SUCCESS;
}
#define CREDENTIAL NULL,0
#define VERSION "v4 PQ"
#else
static const uint8_t code[]="2198374650219837";
#define CREDENTIAL code,16
#define VERSION "v3"
#endif
static int pause_at,stop,writes,completed;
static unsigned gap;
static bool selected(unsigned s)
{
    return (s>=64 && s<89) || (s>=96 && s<120) || (s>=168 && s<184);
}
int random_fill_buffer(byte_array_t dst)
{
    static unsigned k;
    for (size_t i=0;i<dst.len;i++) dst.data[i]=++k;
    return 0;
}
static bool rd(uint32_t s,unsigned n,uint8_t *o)
{
    assert(n && n<=OMV_GROUP && s+n<=N);
    memcpy(o,media+s*B,n*B);
    return true;
}
static bool metadata(unsigned i) {
#ifdef TEST_PQ
    if (full_media) return true;
    if (i>=ext && i<ext+SD_EXTRA) return true;
#endif
    return i>=gap && i<gap+OMV_GAP;
}
static bool wr(uint32_t s,unsigned n,const uint8_t *in)
{
    assert(n && n<=OMV_GROUP && s+n<=N);
    for (unsigned i=s;i<s+n;i++) assert(selected(i) || metadata(i));
    if (++writes==stop) {
        memcpy(media+s*B,in,n*B/3);
        return false;
    }
    memcpy(media+s*B,in,n*B);
    return true;
}
static void report(unsigned i,unsigned total,unsigned n)
{
#ifdef TEST_PQ
    if (full_media) assert(i<=total && total<=N && n<=OMV_GROUP);
    else
#endif
    assert(i<=total && total<=8 && n<=OMV_GROUP);
    if (total) completed++;
}
static bool pause_now(void) { return completed==pause_at; }
static omv_disk_t disk={N,rd,wr,report,a,b,pause_now};
static omv_state_t state(void) { return omv_probe(&disk); }
static omv_result_t run(void) { return omv_convert(&disk,state(),CREDENTIAL); }
static void reset(const uint8_t *data)
{
    memcpy(media,data,SIZE);
    completed=writes=pause_at=stop=0;
}
static void faults(bool decrypt,int limit)
{
    for (int i=1;i<=limit;i++) {
        reset(decrypt ? sealed : original);
        stop=i;
        assert(run()==OMV_IO);
        omv_state_t s=state();
        if (s==OMV_DAMAGED) {
            assert(i==(decrypt ? limit : 1));
            for (unsigned j=0;j<N;j++)
                if (selected(j)) assert(!memcmp(media+j*B,original+j*B,B));
            continue;
        }
        if (s==OMV_FORWARD || s==OMV_REVERSE || (decrypt && s==OMV_SEALED)) {
            omv_result_t rc=run();
            if (rc==OMV_SETUP_ABORT) {
                assert(!decrypt && s==OMV_FORWARD && !completed);
                assert(omv_undo(&disk,CREDENTIAL)==OMV_SUCCESS);
                assert(!memcmp(media,original,SIZE));
                continue;
            }
            assert(rc==OMV_SUCCESS);
        }
        if (!decrypt) assert(state()==OMV_SEALED && run()==OMV_SUCCESS);
        assert(!memcmp(media,original,SIZE));
    }
}
#ifdef TEST_PQ
// Write a v2/v3 card with a host-only legacy writer, then switch to
// production code, including its format probe and credential guard.
typedef omv_result_t writer_t(omv_disk_t *,omv_state_t,const uint8_t *,size_t);
extern writer_t legacy2_convert,legacy3_convert;
static void migration(writer_t *writer)
{
    static const uint8_t old[]="2198374650219837";
    full_media=writer==legacy2_convert;
    for (unsigned undo=0;undo<=1;undo++) {
        reset(original);
        pause_at=2;
        assert(writer(&disk,OMV_PLAIN,old,16)==OMV_PAUSED);
        bool pq=true;
        assert(omv_probe_format(&disk,&pq)==OMV_FORWARD && !pq);
        int before=writes;
        assert(run()==OMV_BAD_CODE && writes==before);
        pause_at=0;
        if (undo) assert(omv_undo(&disk,old,16)==OMV_SUCCESS);
        else {
            assert(omv_convert(&disk,OMV_FORWARD,old,16)==OMV_SUCCESS);
            assert(omv_probe_format(&disk,&pq)==OMV_SEALED && !pq);
            assert(omv_convert(&disk,OMV_SEALED,old,16)==OMV_SUCCESS);
        }
        assert(!memcmp(media,original,SIZE));
    }
    full_media=false;
}
#endif
static void test(const char *file,bool gpt,bool real)
{
    FILE *f=fopen(file,"rb");
    assert(f && fread(original,1,SIZE,f)==SIZE);
    fclose(f);
    gap=gpt ? N-33-OMV_GAP : 1;
#ifdef TEST_PQ
    ext=gpt ? gap-SD_EXTRA : gap+OMV_GAP;
    migration(legacy2_convert);
    migration(legacy3_convert);
    puts("Production reader: v2/v3 legacy paused resume, decrypt, Undo OK");
    reset(original);
    media[ext*B]^=42;
    assert(run()==OMV_LAYOUT && !writes);
    reset(original);
    cancel_pin=true;
    assert(run()==OMV_CANCELLED && !writes);
    cancel_pin=false;
    fail_rng=true;
    assert(run()==OMV_PQ_ERROR && !writes);
    fail_rng=false;
#endif
    reset(original);
    assert(run()==OMV_SUCCESS && state()==OMV_SEALED && completed==8);
    int enc=writes;
    memcpy(sealed,media,SIZE);
    for (unsigned i=0;i<N;i++) {
        if (metadata(i)) continue;
        assert(!!memcmp(media+i*B,original+i*B,B)==selected(i));
    }
    writes=0;
#ifdef TEST_PQ
    bool pq=false;
    assert(omv_probe_format(&disk,&pq)==OMV_SEALED && pq);
    assert(omv_convert(&disk,OMV_SEALED,(uint8_t*)"0000000000000000",16)==OMV_WRONG_STATE && !writes);
    other_key=true;
    assert(run()==OMV_PQ_ERROR && !writes);
    other_key=false;
    media[ext*B]^=1;
    media[(ext+SD_COPY)*B]^=2;
    assert(run()==OMV_CORRUPT && !writes);
    media[ext*B]^=1;
    assert(run()==OMV_SUCCESS && !memcmp(original,media,SIZE));
    reset(sealed); media[ext*B]^=1;
    pause_at=1;
    assert(run()==OMV_PAUSED && !memcmp(media+ext*B,sealed+ext*B,SD_EXTRA*B));
    reset(original);
    assert(run()==OMV_SUCCESS && memcmp(media+ext*B,sealed+ext*B,SD_CAPSULE));
    reset(sealed);
#else
    assert(omv_convert(&disk,OMV_SEALED,(uint8_t*)"0000000000000000",16)==OMV_BAD_CODE && !writes);
#endif
    assert(run()==OMV_SUCCESS && state()==OMV_PLAIN && !memcmp(original,media,SIZE));
    if (real) { puts("v3 production KDF, exact exFAT data/metadata coverage, free space unchanged OK"); return; }
    int dec=writes;
    faults(false,enc);
    faults(true,dec);
    for (int i=1;i<8;i++) {
        reset(original); pause_at=i;
        assert(run()==OMV_PAUSED && state()==OMV_FORWARD);
        memcpy(paused,media,SIZE);
        pause_at=0;
        assert(run()==OMV_SUCCESS && run()==OMV_SUCCESS && !memcmp(media,original,SIZE));
        reset(paused);
        assert(omv_undo(&disk,CREDENTIAL)==OMV_SUCCESS && !memcmp(media,original,SIZE));
        int limit=writes;
        for (int j=1;j<=limit;j++) {
            reset(paused); stop=j;
            assert(omv_undo(&disk,CREDENTIAL)==OMV_IO);
            if (state()==OMV_DAMAGED) { assert(j==limit); continue; }
            if (state()==OMV_FORWARD) assert(omv_undo(&disk,CREDENTIAL)==OMV_SUCCESS);
            else if (state()==OMV_REVERSE) assert(run()==OMV_SUCCESS);
            assert(!memcmp(media,original,SIZE));
        }
        reset(sealed); pause_at=i;
        assert(run()==OMV_PAUSED && state()==OMV_REVERSE);
        pause_at=0;
        assert(run()==OMV_SUCCESS && !memcmp(media,original,SIZE));
    }
    reset(sealed);
    media[96*B+2]^=1;
    assert(run()==OMV_CORRUPT && !writes);
    const int bad[]={64*B+3,76*B+42,64*B+106,96*B,112*B,88*B+8,gap*B+3*B};
    for (unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        reset(original);
        media[bad[i]]^=i==2 ? 2 : 1;
        assert(run()==OMV_LAYOUT && !writes);
    }
    printf(VERSION " %s: all pauses, Undo, torn writes (%d/%d), bad bitmap and no-write guards OK\n",
           gpt?"GPT":"MBR",enc,dec);
}

int main(int argc,char **argv)
{
    assert(argc==4);
    bool real=!strcmp(argv[1],"real");
    if (!real) test(argv[2],false,false);
    test(argv[3],true,real);
}

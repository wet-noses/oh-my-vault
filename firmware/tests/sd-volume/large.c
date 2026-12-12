// Sparse 128 GB card. No host files, no allocation proportional to card size.
#include "sd_convert.h"
#include "picokeys.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
enum { N=249737216, B=512, BASE=2048, HEAP=BASE+8192, SPC=256,
       COUNT=(N-HEAP)/SPC, FAT=(COUNT+2+127)/128, END=HEAP+COUNT*SPC,
       LIMIT=HEAP+SPC*3, LEN=(LIMIT+SPC)*B };
static uint8_t media[LEN],original[LEN],a[8192],b[8192];
static unsigned stage, pause_on, sectors;
static uint8_t pin[]="0000999911114444";
int random_fill_buffer(byte_array_t dst)
{
    static unsigned k;
    for (size_t i=0;i<dst.len;i++) dst.data[i]=++k;
    return 0;
}
static uint8_t *at(uint32_t s,unsigned n)
{
    if (s<LIMIT && s+n<=LIMIT) return media+s*B;
    assert(s>=END-SPC && s+n<=END);
    return media+(LIMIT+s-(END-SPC))*B;
}
static bool rd(uint32_t s,unsigned n,uint8_t *out)
{
    if (s>=N-67 && s<=N-66) { memset(out,0,n*B); return true; }
    memcpy(out,at(s,n),n*B);
    return true;
}
static bool wr(uint32_t s,unsigned n,const uint8_t *in)
{
    assert((s>=1 && s+n<=35) || (s>=BASE && s+n<=BASE+24+FAT) ||
           (s>=HEAP && s+n<=LIMIT) || (s>=END-SPC && s+n<=END));
    memcpy(at(s,n),in,n*B);
    return true;
}
static void report(unsigned i,unsigned total,unsigned n)
{
    if (total) { stage=i; sectors+=n; }
}
static bool pause_now(void) { return stage==pause_on; }
static omv_disk_t d={N,rd,wr,report,a,b,pause_now};
static void put(uint8_t *p,uint32_t x)
{
    for (unsigned i=0;i<4;i++) p[i]=x>>(8*i);
}
static omv_result_t run(void) { return omv_convert(&d,omv_probe(&d),pin,16); }
int main(void)
{
    media[510]=85;media[511]=170;media[450]=7;
    put(media+454,BASE); put(media+458,N-BASE);
    uint8_t *h=at(BASE,24);
    memcpy(h+3,"EXFAT   ",8); h[510]=85;h[511]=170;
    put(h+64,BASE); put(h+72,N-BASE); put(h+80,24); put(h+84,FAT);
    put(h+88,HEAP-BASE); put(h+92,COUNT); put(h+96,4);
    h[105]=1;h[108]=9;h[109]=8;h[110]=1;
    uint32_t sum=0;
    for (unsigned i=0;i<11*B;i++)
        if (i!=106 && i!=107 && i!=112) sum=((sum>>1)|(sum<<31))+h[i];
    for (unsigned i=11*B;i<12*B;i+=4) put(h+i,sum);
    memcpy(h+12*B,h,12*B);
    memset(at(BASE+24,1),255,20);
    uint8_t *root=at(HEAP+2*SPC,1);
    root[0]=0x81;put(root+20,2);put(root+24,(COUNT+7)/8);
    uint8_t *map=at(HEAP,SPC);
    map[0]=7; map[(COUNT-1)/8]|=1u<<((COUNT-1)%8);
    memset(at(END-SPC,SPC),0x6a,SPC*B);
    memcpy(original,media,LEN);
    unsigned start=2+(FAT+15)/16;
    pause_on=start+8;
    assert(run()==OMV_PAUSED && omv_probe(&d)==OMV_FORWARD);
    pause_on=0;
    assert(run()==OMV_SUCCESS && omv_probe(&d)==OMV_SEALED);
    assert(memcmp(original+LIMIT*B,media+LIMIT*B,SPC*B));
    pause_on=3*SPC/16+7;
    assert(run()==OMV_PAUSED && omv_probe(&d)==OMV_REVERSE);
    pause_on=0;
    assert(run()==OMV_SUCCESS && !memcmp(original,media,LEN));
    assert(sectors==2*(24+FAT+4*SPC+16));
    puts("128 GB sparse exFAT, last cluster, mid-bitmap resume in both directions OK");
}

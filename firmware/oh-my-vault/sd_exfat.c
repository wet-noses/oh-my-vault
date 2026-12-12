// The allocation bitmap is authoritative for both FAT chains and NoFatChain
// files. Keep only the bitmap in RAM. Never allocate a list proportional to
// the number of used clusters, and never write padding or unallocated ones.
#include "sd_exfat.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include <stdlib.h>
#include <string.h>
#ifdef ESP_PLATFORM
#include "esp_heap_caps.h"
#endif

enum { B = SD_BLOCK_SIZE, MAX_MAP = 2*1024*1024, BOOT = 24 };
static uint32_t u32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
static uint64_t u64(const uint8_t *p) { return u32(p) | (uint64_t)u32(p+4)<<32; }
static uint32_t divup(uint32_t n, unsigned k) { return n/k + (n%k != 0); }
static uint32_t bytes(const exfat_meta_t *m) { return divup(m->clusters, 8); }
static uint32_t map_sectors(const exfat_meta_t *m) { return divup(bytes(m), B); }
static bool bit(const exfat_plan_t *p, uint32_t i)
{
    return (p->bits[i/8] & (1u << (i%8))) != 0;
}
static bool in_map(const exfat_meta_t *m, uint32_t i)
{
    return i >= m->bitmap && i - m->bitmap < m->bitmap_clusters;
}

static bool geometry(const exfat_meta_t *m)
{
    return m->spc && !(m->spc & (m->spc-1)) && m->spc <= 65536 &&
           m->clusters && bytes(m) <= MAX_MAP && m->root < m->clusters &&
           (uint64_t)m->base + BOOT <= m->fat &&
           (uint64_t)m->fat_count * (B/4) >= (uint64_t)m->clusters+2 &&
           (uint64_t)m->fat + m->fat_count <= m->heap &&
           (uint64_t)m->heap + (uint64_t)m->clusters*m->spc <= (uint64_t)m->base+m->length;
}
bool exfat_bounds(const exfat_meta_t *m, uint32_t first, uint32_t end)
{
    return m->base >= first && (uint64_t)m->base+m->length <= end && geometry(m) &&
           m->bitmap_clusters == divup(map_sectors(m),m->spc) &&
           m->bitmap < m->clusters && m->bitmap_clusters <= m->clusters-m->bitmap &&
           !in_map(m,m->root) && m->allocated <= m->clusters &&
           m->allocated >= m->bitmap_clusters+1;
}

omv_result_t exfat_alloc(const exfat_meta_t *m, exfat_plan_t *p)
{
    size_t size = map_sectors(m)*B;
#ifdef ESP_PLATFORM
    p->bits = heap_caps_malloc(size,MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#else
    p->bits = malloc(size);
#endif
    return p->bits ? OMV_SUCCESS : OMV_NO_MEMORY;
}
void exfat_free(const exfat_meta_t *m, exfat_plan_t *p)
{
    if (p->bits) {
        mbedtls_platform_zeroize(p->bits,map_sectors(m)*B);
        free(p->bits);
        p->bits = NULL;
    }
}

bool exfat_check(exfat_meta_t *m, exfat_plan_t *p, bool fresh)
{
    uint8_t digest[32];
    if (mbedtls_sha256(p->bits,bytes(m),digest,0) || !bit(p,m->root)) return false;
    for (uint32_t i=0; i<m->bitmap_clusters; ++i)
        if (!bit(p,m->bitmap+i)) return false;
    uint32_t used=0;
    for (uint32_t i=0; i<m->clusters; ++i) used += bit(p,i);
    if (fresh) {
        m->allocated = used;
        memcpy(m->digest,digest,32);
    }
    return used == m->allocated && !memcmp(m->digest,digest,32);
}

static omv_result_t next_cluster(omv_disk_t *d, const exfat_meta_t *m,
                                 uint32_t i, uint32_t *next)
{
    uint32_t entry=i+2;
    if (!d->read(m->fat+entry/(B/4),1,d->scratch)) return OMV_IO;
    uint32_t value=u32(d->scratch+4*(entry%(B/4)));
    if (value==UINT32_MAX) *next=UINT32_MAX;
    else if (value<2 || value-2>=m->clusters) return OMV_LAYOUT;
    else *next=value-2;
    return OMV_SUCCESS;
}

// Reject inconsistent main/backup boot regions, active writers, media errors,
// non-512-byte sectors and TexFAT. Never repair a filesystem during preflight.
static omv_result_t boot(omv_disk_t *d, exfat_meta_t *m)
{
    if (m->length < BOOT || (uint64_t)m->base+m->length>d->sectors) return OMV_LAYOUT;
    for (unsigned copy=0; copy<2; ++copy) {
        uint8_t *b=copy ? d->scratch : d->data;
        if (!d->read(m->base+12*copy,12,b)) return OMV_IO;
        if (memcmp(b+3,"EXFAT   ",8) || b[510]!=85 || b[511]!=170 || b[108]!=9 ||
            b[109]>16 || b[110]!=1 || b[104]!=0 || b[105]!=1 ||
            (!copy && (b[106]&7)) || (u64(b+64) && u64(b+64)!=m->base) ||
            u64(b+72)>m->length || u64(b+72)<BOOT) return OMV_LAYOUT;
        uint32_t sum=0;
        for (unsigned i=0; i<11*B; ++i) {
            if (i==106 || i==107 || i==112) continue;
            sum=((sum>>1)|(sum<<31))+b[i];
        }
        for (unsigned i=11*B; i<12*B; i+=4)
            if (u32(b+i)!=sum) return OMV_LAYOUT;
    }
    uint8_t *b=d->data;
    if (memcmp(b+64,d->scratch+64,42) || memcmp(b+108,d->scratch+108,3)) return OMV_LAYOUT;
    m->length=(uint32_t)u64(b+72);
    m->fat=m->base+u32(b+80);
    m->fat_count=u32(b+84);
    m->heap=m->base+u32(b+88);
    m->clusters=u32(b+92);
    m->root=u32(b+96)-2;
    m->spc=1u<<b[109];
    if (!geometry(m) || (m->base+m->length-m->heap)/m->spc!=m->clusters) return OMV_LAYOUT;
    return OMV_SUCCESS;
}

// Follow the root chain, including extensions. A contiguous bitmap is required
// so resume can reconstruct it even with both the boot sector and FAT encrypted.
omv_result_t exfat_scan(omv_disk_t *d, exfat_meta_t *m, exfat_plan_t *p)
{
    omv_result_t rc=boot(d,m);
    if (rc!=OMV_SUCCESS) return rc;
    uint32_t root=m->root, roots=0;
    bool found=false, end=false;
    while (root!=UINT32_MAX) {
        if (++roots>m->clusters || roots>65536) return OMV_LAYOUT;
        for (unsigned j=0; j<m->spc && !end; ++j) {
            if (!d->read(m->heap+root*m->spc+j,1,d->data)) return OMV_IO;
            for (unsigned k=0; k<B; k+=32) {
                uint8_t *e=d->data+k;
                if (!e[0]) { end=true; break; }
                if (e[0]!=0x81) continue;
                if (found || e[1] || u64(e+24)!=bytes(m)) return OMV_LAYOUT;
                m->bitmap=u32(e+20)-2;
                m->bitmap_clusters=divup(map_sectors(m),m->spc);
                found=true;
            }
        }
        rc=next_cluster(d,m,root,&root);
        if (rc!=OMV_SUCCESS) return rc;
    }
    if (!found || m->bitmap>=m->clusters || m->bitmap_clusters>m->clusters-m->bitmap)
        return OMV_LAYOUT;
    for (uint32_t i=0; i<m->bitmap_clusters; ++i) {
        uint32_t next;
        rc=next_cluster(d,m,m->bitmap+i,&next);
        if (rc!=OMV_SUCCESS) return rc;
        if (next!=(i+1==m->bitmap_clusters ? UINT32_MAX : m->bitmap+i+1)) return OMV_LAYOUT;
    }
    rc=exfat_alloc(m,p);
    if (rc!=OMV_SUCCESS) return rc;
    for (uint32_t i=0; i<map_sectors(m); i+=OMV_GROUP) {
        unsigned n=map_sectors(m)-i;
        if (n>OMV_GROUP) n=OMV_GROUP;
        if (!d->read(m->heap+m->bitmap*m->spc+i,n,p->bits+i*B)) return OMV_IO;
    }
    if (!exfat_check(m,p,true)) return OMV_LAYOUT;
    root=m->root;
    for (uint32_t i=0; i<roots; ++i) {
        if (root>=m->clusters || !bit(p,root) || in_map(m,root)) return OMV_LAYOUT;
        rc=next_cluster(d,m,root,&root);
        if (rc!=OMV_SUCCESS) return rc;
    }
    return root==UINT32_MAX ? OMV_SUCCESS : OMV_LAYOUT;
}

uint32_t exfat_map_begin(const exfat_meta_t *m)
{
    return divup(BOOT,OMV_GROUP)+divup(m->fat_count,OMV_GROUP);
}
uint32_t exfat_groups(const exfat_meta_t *m)
{
    return exfat_map_begin(m)+m->allocated*divup(m->spc,OMV_GROUP);
}

// Fixed order: boot, FAT, bitmap clusters, then other allocated clusters.
// The cursor walks the bitset once in either direction, including on resume.
bool exfat_locate(const exfat_meta_t *m, exfat_plan_t *p, uint32_t ordinal,
                  uint32_t *lba, unsigned *n)
{
    uint32_t first=divup(BOOT,OMV_GROUP), start=exfat_map_begin(m);
    uint32_t base, offset, count;
    if (ordinal<start) {
        bool boot_area=ordinal<first;
        base=boot_area ? m->base : m->fat;
        offset=(boot_area ? ordinal : ordinal-first)*OMV_GROUP;
        count=boot_area ? BOOT : m->fat_count;
    } else {
        uint32_t per=divup(m->spc,OMV_GROUP);
        uint32_t rank=(ordinal-start)/per, index;
        offset=((ordinal-start)%per)*OMV_GROUP;
        count=m->spc;
        if (rank>=m->allocated) return false;
        if (rank<m->bitmap_clusters) index=m->bitmap+rank;
        else {
            rank-=m->bitmap_clusters;
            if (!p->started || rank!=p->rank) {
                bool reverse=p->started && rank<p->rank;
                uint32_t i=p->started ? p->cursor : 0;
                uint32_t k=p->started ? p->rank : 0;
                for (;;) {
                    if (i>=m->clusters) return false;
                    if (!in_map(m,i) && bit(p,i)) {
                        if (k==rank) break;
                        if (reverse) --k; else ++k;
                    }
                    if (reverse) --i; else ++i;
                }
                p->started=true;
                p->cursor=i;
                p->rank=k;
            }
            index=p->cursor;
        }
        base=m->heap+index*m->spc;
    }
    *lba=base+offset;
    *n=count-offset<OMV_GROUP ? count-offset : OMV_GROUP;
    return true;
}

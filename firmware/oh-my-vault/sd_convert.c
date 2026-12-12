// Borrow only a verified blank gap outside all partitions. For legacy MBR
// media this follows LBA 0. For GPT it precedes the backup entry array.
#include "sd_pq.h"
#include "mbedtls/constant_time.h"
#include "sd_exfat.h"
#include "sd_xts_batch.h"
#include <string.h>
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "picokeys.h"
#include "random.h"

enum { B = SD_BLOCK_SIZE, FIRST = OMV_GAP + 1, CLEANUP = 4 };
static const uint8_t magic[8] = {'O','M','V','X','T','S',2,0};

static const uint8_t fast_magic[8] = {'O','M','V','X','T','S',3,0};

static const uint8_t pq_magic[8] = {'O','M','V','X','T','S',4,0};

// V2 prefix on disk, little endian. The first two gap sectors mirror this checkpoint.
// 'staged' includes the last group, which is replayed even if the target
// write previously completed. The two journal banks store ciphertext only.
typedef struct {
    uint8_t id[8];
    union {
        sd_header_t wrapped;
        struct {
            uint32_t sectors;
            uint8_t capsule_hash[32], key_hash[32];
        } pq;
    };
    uint8_t phase, fill, layout, reserved;
    uint32_t staged;
    uint8_t journal_hash[32], mac[32], checksum[32];
    exfat_meta_t ex; // v3/v4, bound by both the HMAC and torn-write checksum
} record_t;
_Static_assert(sizeof(record_t) <= B, "checkpoint too large");
_Static_assert(offsetof(record_t, staged) == 136, "unexpected layout");

static bool hash(const void *p, size_t n, uint8_t out[32])
{
    return mbedtls_sha256(p, n, out, 0) == 0;
}

enum { MBR_LAYOUT = 0, GPT_LAYOUT = 1, GPT_TAIL = 33, GPT_FRONT = 34 };

static uint32_t gap_start(const omv_disk_t *d, unsigned layout)
{
    return layout == GPT_LAYOUT ? d->sectors - GPT_TAIL - OMV_GAP : 1;
}

static uint32_t batches(uint32_t sectors)
{
    return sectors / OMV_GROUP + (sectors % OMV_GROUP != 0);
}

static uint32_t groups(const omv_disk_t *d, unsigned layout)
{
    uint32_t gap = gap_start(d, layout);
    return batches(gap) + batches(d->sectors - gap - OMV_GAP);
}

// Convert both GPT headers near the start of encryption, and restore them
// at the very end. No batch straddles the metadata gap.
static uint32_t locate(const omv_disk_t *d, unsigned layout, uint32_t ordinal, unsigned *n)
{
    uint32_t gap = gap_start(d, layout);
    uint32_t front = batches(gap);
    if (layout == GPT_LAYOUT) {
        if (!ordinal) ordinal = groups(d, layout) - 1;
        else --ordinal;
    }
    uint32_t pos, limit;
    if (ordinal < front) {
        pos = ordinal * OMV_GROUP;
        limit = gap;
    } else {
        pos = gap + OMV_GAP + (ordinal - front) * OMV_GROUP;
        limit = d->sectors;
    }
    *n = limit - pos < OMV_GROUP ? limit - pos : OMV_GROUP;
    return pos;
}

static bool hybrid(const record_t *r) { return !memcmp(r->id,pq_magic,8); }
static bool fast(const record_t *r) { return hybrid(r) || !memcmp(r->id,fast_magic,8); }

// Keep the old checkpoint locations, including their legacy lock footer.
// Two new three-sector copies sit on the partition side of the gap.
static uint32_t extension(const omv_disk_t *d, const record_t *r)
{
    uint32_t gap=gap_start(d,r->layout);
    return r->layout==GPT_LAYOUT ? gap-SD_EXTRA : gap+OMV_GAP;
}

static uint32_t total_groups(const omv_disk_t *d, const record_t *r)
{
    return fast(r) ? exfat_groups(&r->ex) : groups(d,r->layout);
}

static bool bounds(const omv_disk_t *d, const record_t *r)
{
    unsigned extra=hybrid(r) ? SD_EXTRA : 0;
    if (r->layout==GPT_LAYOUT && d->sectors<=GPT_FRONT+OMV_GAP+GPT_TAIL+extra) return false;
    return exfat_bounds(&r->ex,r->layout==GPT_LAYOUT ? GPT_FRONT : FIRST+extra,
                        r->layout==GPT_LAYOUT ? gap_start(d,r->layout)-extra : d->sectors);
}

// Preserve the exact v2 input bytes. In v3 append the descriptor to both
// authenticated input strings without moving the on-disk v2 fields.
static bool sign_record(const record_t *r, const uint8_t *key, uint8_t out[32])
{
    uint8_t input[sizeof(record_t)];
    size_t n=key ? offsetof(record_t,mac) : offsetof(record_t,checksum);
    memcpy(input,r,n);
    if (fast(r)) {
        memcpy(input+n,&r->ex,sizeof(r->ex));
        n+=sizeof(r->ex);
    }
    if (!key) return hash(input,n,out);
    const mbedtls_md_info_t *md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return md && !mbedtls_md_hmac(md,key,32,input,n,out);
}

static bool valid(const omv_disk_t *d, const record_t *r)
{
    uint8_t digest[32];
    return r->phase >= OMV_FORWARD && r->phase <= CLEANUP &&
           (r->fill == 0 || r->fill == 255) &&
           (!fast(r) || bounds(d,r)) && r->staged <= total_groups(d,r) &&
           ((r->phase != OMV_SEALED && r->phase != CLEANUP) || !r->staged) &&
           (hybrid(r) ? r->pq.sectors==d->sectors : sd_header_ready(&r->wrapped,d->sectors)) &&
           sign_record(r,NULL,digest) &&
           !memcmp(digest, r->checksum, 32);
}

static omv_state_t load(omv_disk_t *d, record_t *best)
{
    if (d->sectors <= FIRST) return OMV_PLAIN;
    bool marked = false, found = false;
    for (unsigned layout = MBR_LAYOUT; layout <= GPT_LAYOUT; ++layout) {
        if (layout == GPT_LAYOUT && d->sectors <= GPT_FRONT + OMV_GAP + GPT_TAIL) break;
        uint32_t start = gap_start(d, layout);
        for (unsigned i = 0; i < 2; ++i) {
            record_t r;
            if (!d->read(start+i, 1, d->scratch)) return OMV_READ_ERROR;
            memcpy(&r, d->scratch, sizeof(r));
            if (!fast(&r) && memcmp(r.id, magic, sizeof(magic))) {
                if (!memcmp(d->scratch + B - sizeof(magic), magic, sizeof(magic))) marked = true;
                continue;
            }
            marked = true;
            if (r.layout != layout || !valid(d, &r)) continue;
            if (found && (best->layout != layout || memcmp(best->id,r.id,8) ||
                          (fast(&r) && memcmp(&best->ex,&r.ex,sizeof(r.ex))) ||
                          memcmp(&r.wrapped, &best->wrapped, sizeof(r.wrapped)))) return OMV_DAMAGED;
            if (!found || r.phase > best->phase ||
                (r.phase == best->phase && r.staged > best->staged)) {
                *best = r;
                found = true;
            }
        }
    }
    if (!found) return marked ? OMV_DAMAGED : OMV_PLAIN;
    return best->phase == CLEANUP ? OMV_REVERSE : (omv_state_t)best->phase;
}

omv_state_t omv_probe_format(omv_disk_t *d, bool *uses_pq)
{
    record_t r={0};
    omv_state_t state=load(d,&r);
    if (uses_pq) *uses_pq=hybrid(&r);
    return state;
}

omv_state_t omv_probe(omv_disk_t *d)
{
    return omv_probe_format(d,NULL);
}

static uint32_t le32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
    return le32(p) | ((uint64_t)le32(p+4) << 32);
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *p, size_t n)
{
    while (n--) {
        crc ^= *p++;
        for (unsigned k = 0; k < 8; ++k)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
    }
    return crc;
}

// UEFI GPT 1.0, 512-byte LBAs, 128 standard 128-byte entries. Reject
// noncanonical geometries, hybrid MBRs and divergent metadata before writes.
static bool gpt_header(uint8_t *h, uint32_t n, bool backup)
{
    if (memcmp(h, "EFI PART", 8) || le32(h+8) != 0x10000 || le32(h+12) != 92 ||
        le32(h+20) || le64(h+24) != (backup ? n-1 : 1) ||
        le64(h+32) != (backup ? 1 : n-1) ||
        le64(h+40) < GPT_FRONT || le64(h+40) > le64(h+48) ||
        le64(h+48) >= n-GPT_TAIL || le64(h+72) != (backup ? n-GPT_TAIL : 2) ||
        le32(h+80) != 128 || le32(h+84) != 128) return false;
    uint32_t expected = le32(h+16);
    memset(h+16, 0, 4);
    return ~crc32_update(UINT32_MAX, h, 92) == expected;
}

static omv_result_t check_gpt(omv_disk_t *d, exfat_meta_t *ex, unsigned extra)
{
    uint32_t n = d->sectors;
    if (n <= GPT_FRONT + OMV_GAP + GPT_TAIL + extra) return OMV_LAYOUT;
    uint32_t gap = gap_start(d, GPT_LAYOUT)-extra;
    uint8_t *h = d->data, *other = d->scratch;
    if (!d->read(1, 1, h) || !d->read(n-1, 1, other)) return OMV_IO;
    if (!gpt_header(h, n, false) || !gpt_header(other, n, true) ||
        memcmp(h+40, other+40, 32) || memcmp(h+80, other+80, 12)) return OMV_LAYOUT;
    uint64_t first = le64(h+40), last = le64(h+48);
    uint32_t expected = le32(h+88), crc = UINT32_MAX;
    unsigned used = 0;
    uint64_t previous=0;
    for (unsigned i = 0; i < GPT_TAIL-1; ++i) {
        if (!d->read(2+i, 1, h) || !d->read(n-GPT_TAIL+i, 1, other)) return OMV_IO;
        if (memcmp(h, other, B)) return OMV_LAYOUT;
        crc = crc32_update(crc, h, B);
        for (unsigned j = 0; j < B; j += 128) {
            const uint8_t *entry = h+j;
            static const uint8_t empty[16] = {0};
            if (!memcmp(entry, empty, sizeof(empty))) continue;
            uint64_t lo = le64(entry+32), hi = le64(entry+40);
            if (lo < first || hi > last || lo > hi || hi >= gap) return OMV_LAYOUT;
            if (ex) {
                static const uint8_t basic[16]={0xa2,0xa0,0xd0,0xeb,0xe5,0xb9,0x33,0x44,
                    0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7};
                static const uint8_t efi[16]={0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,
                    0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b};
                if (lo<=previous) return OMV_LAYOUT;
                previous=hi;
                if (!memcmp(entry,basic,16)) {
                    if (ex->length) return OMV_LAYOUT;
                    ex->base=lo;
                    ex->length=hi-lo+1;
                } else if (memcmp(entry,efi,16)) return OMV_LAYOUT;
            }
            ++used;
        }
    }
    return used && ~crc == expected ? OMV_SUCCESS : OMV_LAYOUT;
}

static omv_result_t preflight(omv_disk_t *d, record_t *r, exfat_meta_t *ex)
{
    unsigned extra=hybrid(r) ? SD_EXTRA : 0;
    if (d->sectors <= FIRST+extra) return OMV_LAYOUT;
    if (!d->read(0, 1, d->scratch)) return OMV_IO;
    if (d->scratch[510] != 0x55 || d->scratch[511] != 0xaa) return OMV_LAYOUT;
    bool partition = false;
    for (unsigned i = 0; i < 4; ++i) {
        const uint8_t *p = d->scratch + 446 + 16*i;
        uint32_t start = le32(p + 8), count = le32(p + 12);
        if (!p[4] && !count && !start) continue;
        if (p[4] == 0xee) {
            if (i || start != 1 || count != d->sectors-1) return OMV_LAYOUT;
            for (unsigned j = 462; j < 510; ++j)
                if (d->scratch[j]) return OMV_LAYOUT;
            omv_result_t gpt = check_gpt(d,ex,extra);
            if (gpt != OMV_SUCCESS) return gpt;
            r->layout = GPT_LAYOUT;
            partition = true;
            break;
        }
        if ((p[0] && p[0] != 0x80) || !count || start < FIRST+extra ||
            start >= d->sectors || count > d->sectors - start) return OMV_LAYOUT;
        if (ex) {
            if (partition || p[4]!=7) return OMV_LAYOUT;
            ex->base=start;
            ex->length=count;
        }
        switch (p[4]) {
        case 1: case 4: case 6: case 7: case 11: case 12: case 14: case 0x83:
            break;
        default: return OMV_LAYOUT;
        }
        partition = true;
    }
    if (!partition || (ex && !ex->length)) return OMV_LAYOUT;
    uint32_t gap = gap_start(d, r->layout);
    if (r->layout==GPT_LAYOUT) gap-=extra;
    for (unsigned i = 0; i < OMV_GAP+extra; ++i) {
        if (!d->read(gap+i, 1, d->scratch)) return OMV_IO;
        if (!i) r->fill = d->scratch[0];
        if (r->fill != 0 && r->fill != 255) return OMV_LAYOUT;
        for (unsigned j = 0; j < B; ++j)
            if (d->scratch[j] != r->fill) return OMV_LAYOUT;
    }
    return OMV_SUCCESS;
}

static bool store(omv_disk_t *d, uint32_t pos, unsigned n, const uint8_t *buf)
{
    return d->write(pos, n, buf) && d->read(pos, n, d->scratch) &&
           !memcmp(buf, d->scratch, n * B);
}

static bool commit_record(omv_disk_t *d, record_t *r, const uint8_t *key, bool changed)
{
    if (!sign_record(r, key, r->mac) || !sign_record(r, NULL, r->checksum))
        return false;
    uint8_t header[B]={0};
    memcpy(header, r, fast(r) ? sizeof(*r) : offsetof(record_t,ex));
    // Older v2 readers see an unknown header with a recognized footer and
    // refuse to export this card over USB.
    memcpy(header + B - sizeof(magic), magic, sizeof(magic));
    uint32_t gap = gap_start(d, r->layout);
    for (uint32_t i = gap; i < gap+2; ++i) {
        // A newly staged group changes both mirrors. On entry/resume
        // repair only stale copies, preserving the sole valid checkpoint.
        if (!changed) {
            if (!d->read(i,1,d->scratch)) return false;
            if (!memcmp(d->scratch,header,B)) continue;
        }
        if (!store(d,i,1,header)) return false;
    }
    return true;
}

static uint32_t journal(const omv_disk_t *d, const record_t *r, uint32_t index)
{
    return gap_start(d,r->layout)+2+(index%2)*OMV_GROUP;
}

static omv_result_t replay(omv_disk_t *d, const record_t *r, unsigned n)
{
    uint8_t digest[32];
    if (!d->read(journal(d,r,r->staged),n,d->data)) return OMV_IO;
    if (!hash(d->data,n*B,digest) || memcmp(digest,r->journal_hash,32)) return OMV_CORRUPT;
    return OMV_SUCCESS;
}

// Recover the bitmap before modifying anything. At a torn write the current
// group's ciphertext lives in the journal. Earlier and later groups are
// either plaintext or ciphertext according to the authenticated direction.
static omv_result_t restore_map(omv_disk_t *d, record_t *r, exfat_plan_t *p, sd_crypto_t *xts)
{
    omv_result_t rc=exfat_alloc(&r->ex,p);
    if (rc!=OMV_SUCCESS) return rc;
    uint32_t total=total_groups(d,r), left=(r->ex.clusters+8*B-1)/(8*B);
    uint8_t *dst=p->bits;
    for (uint32_t j=exfat_map_begin(&r->ex); left; ++j) {
        uint32_t pos;
        unsigned n;
        if (!exfat_locate(&r->ex,p,j,&pos,&n)) return OMV_CORRUPT;
        bool enc=r->phase==OMV_FORWARD;
        uint32_t step=enc ? j+1 : total-j;
        if (step==r->staged) {
            rc=replay(d,r,n);
            if (rc!=OMV_SUCCESS) return rc;
        } else if (!d->read(pos,n,d->data)) return OMV_IO;
        if ((enc ? step<=r->staged : step>=r->staged) &&
            !sd_xts_batch(xts,false,pos,n,d->data)) return OMV_XTS_FAIL;
        if (n>left) n=left;
        memcpy(dst,d->data,n*B);
        dst+=n*B;
        left-=n;
    }
    return exfat_check(&r->ex,p,false) ? OMV_SUCCESS : OMV_CORRUPT;
}

static bool group_at(const omv_disk_t *d,const record_t *r,exfat_plan_t *p,
                     uint32_t ordinal,uint32_t *pos,unsigned *n)
{
    if (fast(r)) return exfat_locate(&r->ex,p,ordinal,pos,n);
    *pos=locate(d,r->layout,ordinal,n);
    return true;
}

// The same physical group k in forward order is total-k+1 in reverse.
// Preserve its authenticated ciphertext until BOTH mirror headers point at
// the reverse bank. A reset on either side of the transition is recoverable.
static omv_result_t reverse_prefix(omv_disk_t *d, record_t *r, exfat_plan_t *p,
                                   const uint8_t mac_key[32])
{
    if (r->phase!=OMV_FORWARD) return OMV_WRONG_STATE;
    if (!r->staged) { r->phase=CLEANUP; return OMV_SUCCESS; }
    uint32_t pos, step=total_groups(d,r)-r->staged+1;
    unsigned n;
    if (!group_at(d,r,p,r->staged-1,&pos,&n)) return OMV_CORRUPT;
    omv_result_t rc=replay(d,r,n);
    if (rc!=OMV_SUCCESS) return rc;
    if (!commit_record(d,r,mac_key,false)) return OMV_IO;
    if (journal(d,r,step)!=journal(d,r,r->staged) &&
        !store(d,journal(d,r,step),n,d->data)) return OMV_IO;
    r->phase=OMV_REVERSE;
    r->staged=step;
    return OMV_SUCCESS;
}

static omv_result_t convert_groups(omv_disk_t *d, record_t *r, exfat_plan_t *p,
                                   sd_crypto_t *xts, const uint8_t mac_key[32])
{
    const uint32_t total=total_groups(d,r);
    const bool enc=r->phase==OMV_FORWARD;
    uint32_t first=r->staged ? r->staged : 1;
    if (!commit_record(d,r,mac_key,false)) return OMV_IO;
    for (uint32_t i=first; i<=total; ++i) {
        uint32_t ordinal=enc ? i-1 : total-i, pos;
        unsigned n;
        if (!group_at(d,r,p,ordinal,&pos,&n)) return OMV_CORRUPT;
        if (r->staged!=i) {
            if (!d->read(pos,n,d->data)) return OMV_IO;
            if (enc && !sd_xts_batch(xts,true,pos,n,d->data)) return OMV_XTS_FAIL;
            r->staged=i;
            // store() verifies the journal. commit_record() uses its own header
            // so the verified ciphertext remains available in d->data.
            if (!hash(d->data,n*B,r->journal_hash) ||
                !store(d,journal(d,r,i),n,d->data) || !commit_record(d,r,mac_key,true)) return OMV_IO;
        } else {
            omv_result_t rc=replay(d,r,n);
            if (rc!=OMV_SUCCESS) return rc;
        }
        if (!enc && !sd_xts_batch(xts,false,pos,n,d->data)) return OMV_XTS_FAIL;
        if (!store(d,pos,n,d->data)) return OMV_IO;
        uint32_t done=i-first+1, count=total-first+1;
        d->progress(done,count,n);
        if (i<total && d->pause && d->pause()) return OMV_PAUSED;
    }
    r->phase=enc ? OMV_SEALED : CLEANUP;
    r->staged=0;
    memset(r->journal_hash,0,sizeof(r->journal_hash));
    return commit_record(d,r,mac_key,false) ? OMV_SUCCESS : OMV_IO;
}

#if defined(OMV_TEST_FULL) || defined(OMV_TEST_V3)
#ifdef ESP_PLATFORM
#error Legacy writers are host test fixtures only
#endif
#define LEGACY_FIXTURE 1
#endif

#ifndef LEGACY_FIXTURE
// Do not write anything until a PIN-authorized MAC and XTS key check
// have succeeded. A missing capsule is acceptable only for authenticated
// cleanup or Undo before the first group was staged.
static omv_result_t pq_prepare(omv_disk_t *d, record_t *r, bool fresh, bool undo,
                               uint8_t *key, uint8_t *mac, uint8_t *capsule,
                               unsigned *repair)
{
    uint8_t digest[32];
    sd_key_op_t op=fresh ? SD_CREATE : SD_OPEN;
    if (!fresh && (r->phase==CLEANUP || (undo && r->phase==OMV_FORWARD && !r->staged)))
        op=SD_CLEAN;
    if (op==SD_OPEN) {
        for (unsigned i=0;i<2;++i) {
            uint32_t pos=extension(d,r)+i*SD_COPY;
            if (!d->read(pos,SD_COPY,d->scratch)) return OMV_IO;
            if (!hash(d->scratch,SD_COPY*B,digest)) return OMV_AUTH_FAIL;
            if (!memcmp(digest,r->pq.capsule_hash,32))
                memcpy(capsule,d->scratch,SD_COPY*B);
            else *repair|=1u<<i;
        }
        if (*repair==3) return r->phase==OMV_FORWARD && !r->staged ?
                                   OMV_SETUP_ABORT : OMV_CORRUPT;
    }
    sd_pq_job_t job={.op=op,.capsule=capsule,.xts=key,.mac=mac};
    omv_result_t rc=sd_pq_request(&job);
    if (rc!=OMV_SUCCESS) return rc;
    if (fresh) {
        r->pq.sectors=d->sectors;
        *repair=3;
        return hash(capsule,SD_COPY*B,r->pq.capsule_hash) &&
               hash(key,SD_KEY_SIZE,r->pq.key_hash) ? OMV_SUCCESS : OMV_AUTH_FAIL;
    }
    if (!sign_record(r,mac,digest) || mbedtls_ct_memcmp(digest,r->mac,32)) return OMV_PQ_ERROR;
    if (op==SD_CLEAN) r->phase=CLEANUP;
    else if (!hash(key,SD_KEY_SIZE,digest) || mbedtls_ct_memcmp(digest,r->pq.key_hash,32))
        return OMV_CORRUPT;
    return OMV_SUCCESS;
}
#endif

static omv_result_t convert(omv_disk_t *d, omv_state_t expected, bool undo,
                         const uint8_t *code, size_t length)
{
    record_t r = {0};
    exfat_plan_t plan={0};
    uint8_t key[SD_KEY_SIZE] = {0}, mac_key[32] = {0}, check[32];
    sd_crypto_t xts;
    omv_result_t result = OMV_IO;
#ifndef LEGACY_FIXTURE
    _Static_assert(SD_COPY*B>=SD_CAPSULE && (unsigned)SD_EXTRA<=OMV_GROUP,"invalid PQ gap");
    uint8_t capsule[SD_COPY*B]={0};
    unsigned repair=0;
#endif
    omv_state_t state = load(d, &r);
    if (state == OMV_READ_ERROR) return OMV_IO;
    if (state != expected || state > OMV_REVERSE) return OMV_WRONG_STATE;
#ifndef LEGACY_FIXTURE
    if (state==OMV_PLAIN) memcpy(r.id,pq_magic,8);
    if (hybrid(&r) && (code || length)) return OMV_WRONG_STATE;
#else
    if (hybrid(&r)) return OMV_WRONG_STATE;
#endif
    if (!hybrid(&r) && (!code || length<16 || length>32)) return OMV_BAD_CODE;
    if (state == OMV_PLAIN) {
#ifdef OMV_TEST_FULL
        // Regression fixtures for the 2K.1 full-media writer only.
        result = preflight(d,&r,NULL);
        if (result!=OMV_SUCCESS) goto done;
        memcpy(r.id,magic,8);
#else
        result = preflight(d,&r,&r.ex);
        if (result!=OMV_SUCCESS) goto done;
        result = exfat_scan(d,&r.ex,&plan);
        if (result!=OMV_SUCCESS) goto done;
        if (!bounds(d,&r)) { result=OMV_LAYOUT; goto done; }
#ifdef OMV_TEST_V3
        memcpy(r.id,fast_magic,8);
#endif
#endif
        r.phase = OMV_FORWARD;
#ifdef LEGACY_FIXTURE
        result = OMV_RANDOM_FAIL;
        if (random_fill_buffer(BYTE_ARRAY(key, sizeof(key)))) goto done;
        result = OMV_WRAP_FAIL;
        if (sd_header_wrap(&r.wrapped, SD_HEADER_READY, d->sectors, code, length, key)) goto done;
#endif
    } else if (!hybrid(&r) && sd_header_unwrap(&r.wrapped, code, length, key)) {
        result = OMV_BAD_CODE;
        goto done;
    }
#ifndef LEGACY_FIXTURE
    if (hybrid(&r)) {
        result=pq_prepare(d,&r,state==OMV_PLAIN,undo,key,mac_key,capsule,&repair);
        if (result!=OMV_SUCCESS) goto done;
    } else
#endif
    {
        const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        static const uint8_t domain[] = "OMV SD v2 journal";
        result = OMV_AUTH_FAIL;
        if (!md || mbedtls_md_hmac(md, key, sizeof(key), domain, sizeof(domain)-1, mac_key)) goto done;
        if (state != OMV_PLAIN &&
            (!sign_record(&r, mac_key, check) || memcmp(check, r.mac, sizeof(check)))) {
            result = OMV_CORRUPT;
            goto done;
        }
    }
    if (state == OMV_SEALED) r.phase = OMV_REVERSE;
    if (r.phase != CLEANUP) {
        result = OMV_XTS_FAIL;
        if (sd_crypto_open(&xts, key)) goto done;
        result=sd_xts_check(&xts,d->data,d->scratch) ? OMV_SUCCESS : OMV_XTS_FAIL;
        if (result==OMV_SUCCESS && fast(&r) && state!=OMV_PLAIN)
            result=restore_map(d,&r,&plan,&xts);
#ifndef LEGACY_FIXTURE
        if (result==OMV_SUCCESS && repair) {
            // Publish both setup checkpoints first. If neither capsule
            // survives, Undo can authenticate and restore the empty gap.
            if (!commit_record(d,&r,mac_key,false)) result=OMV_IO;
            for (unsigned i=0;i<2 && result==OMV_SUCCESS;++i)
                if ((repair&(1u<<i)) && !store(d,extension(d,&r)+i*SD_COPY,SD_COPY,capsule))
                    result=OMV_IO;
        }
#endif
        if (result==OMV_SUCCESS && undo)
            result=reverse_prefix(d,&r,&plan,mac_key);
        if (result==OMV_SUCCESS && r.phase!=CLEANUP)
            result=convert_groups(d,&r,&plan,&xts,mac_key);
        sd_crypto_close(&xts);
        if (result != OMV_SUCCESS) goto done;
    }
    if (r.phase == CLEANUP) {
        // MBR and every data sector have been restored and read back.
        // Persist both cleanup markers before discarding the last journal.
        result = OMV_IO;
        if (!commit_record(d,&r,mac_key,false)) goto done;
        memset(d->data, r.fill, OMV_GROUP*B);
        uint32_t gap = gap_start(d, r.layout);
        if (!store(d, gap+2, OMV_GROUP, d->data) ||
            !store(d, gap+2+OMV_GROUP, OMV_GROUP, d->data) ||
            (hybrid(&r) && !store(d,extension(d,&r),SD_EXTRA,d->data)) ||
            !store(d, gap+1, 1, d->data) || !store(d, gap, 1, d->data)) goto done;
    }
    result = OMV_SUCCESS;
    d->progress(0,0,0);
done:
    exfat_free(&r.ex,&plan);
    mbedtls_platform_zeroize(key, sizeof(key));
    mbedtls_platform_zeroize(mac_key, sizeof(mac_key));
    mbedtls_platform_zeroize(check, sizeof(check));
    mbedtls_platform_zeroize(d->data, OMV_GROUP*B);
    mbedtls_platform_zeroize(d->scratch, OMV_GROUP*B);
    return result;
}


omv_result_t omv_convert(omv_disk_t *d, omv_state_t expected, const uint8_t *code, size_t length)
{
    return convert(d,expected,false,code,length);
}

omv_result_t omv_undo(omv_disk_t *d, const uint8_t *code, size_t length)
{
    return convert(d,OMV_FORWARD,true,code,length);
}

#pragma once
#include "sd_convert.h"

// Immutable v3 geometry. Addresses are absolute LBAs, cluster indices are
// zero-based (exFAT cluster 2 is index 0). Authenticated by the checkpoint.
typedef struct {
    uint32_t base, length, fat, fat_count, heap, spc, clusters, root;
    uint32_t bitmap, bitmap_clusters, allocated;
    uint8_t digest[32];
} exfat_meta_t;

typedef struct {
    uint8_t *bits;
    uint32_t cursor, rank;
    bool started;
} exfat_plan_t;

bool exfat_bounds(const exfat_meta_t *m, uint32_t first, uint32_t end);
omv_result_t exfat_scan(omv_disk_t *d, exfat_meta_t *m, exfat_plan_t *p);
omv_result_t exfat_alloc(const exfat_meta_t *m, exfat_plan_t *p);
void exfat_free(const exfat_meta_t *m, exfat_plan_t *p);
bool exfat_check(exfat_meta_t *m, exfat_plan_t *p, bool fresh);
uint32_t exfat_groups(const exfat_meta_t *m);
uint32_t exfat_map_begin(const exfat_meta_t *m);
bool exfat_locate(const exfat_meta_t *m, exfat_plan_t *p, uint32_t ordinal,
                  uint32_t *lba, unsigned *n);

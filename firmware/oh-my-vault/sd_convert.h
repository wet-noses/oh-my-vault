#pragma once
#include "sd_crypto.h"

// Exclusive, synchronous sector I/O. The driver handles DMA staging for both buffers.
enum { OMV_GROUP = 16, OMV_GAP = 2 + 2 * OMV_GROUP };
typedef struct {
    uint32_t sectors;
    bool (*read)(uint32_t lba, unsigned count, uint8_t *out);
    bool (*write)(uint32_t lba, unsigned count, const uint8_t *data);
    void (*progress)(unsigned done, unsigned total, unsigned sectors);
    uint8_t *data, *scratch; // OMV_GROUP sectors each
    bool (*pause)(void); // optional, sampled only after a verified group
} omv_disk_t;

typedef enum {
    OMV_PLAIN, OMV_FORWARD, OMV_SEALED, OMV_REVERSE, OMV_DAMAGED, OMV_READ_ERROR
} omv_state_t;
typedef enum {
    OMV_SUCCESS, OMV_LAYOUT, OMV_BAD_CODE, OMV_IO, OMV_CORRUPT, OMV_WRONG_STATE,
    OMV_NO_MEMORY, OMV_RANDOM_FAIL, OMV_WRAP_FAIL, OMV_AUTH_FAIL, OMV_XTS_FAIL, OMV_PAUSED,
    OMV_PIN_ERROR, OMV_PIN_BLOCKED, OMV_PQ_ERROR, OMV_CANCELLED, OMV_SETUP_ABORT
} omv_result_t;

omv_state_t omv_probe_format(omv_disk_t *disk, bool *uses_pq);
omv_state_t omv_probe(omv_disk_t *disk);
omv_result_t omv_convert(omv_disk_t *disk, omv_state_t expected,
                         const uint8_t *code, size_t length);
// Undo the authenticated, already staged prefix of an interrupted Encrypt.
omv_result_t omv_undo(omv_disk_t *disk, const uint8_t *code, size_t length);

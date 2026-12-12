#pragma once
#include "sd_convert.h"

// Local only. No CCID opcode, BLE characteristic or external key output.
// SD task owns the buffers until the smartcard worker has exited.
enum { SD_CAPSULE = 1088 + 65, SD_COPY = 3, SD_EXTRA = 2 * SD_COPY };
typedef enum { SD_CREATE, SD_OPEN, SD_CLEAN } sd_key_op_t;
typedef struct {
    sd_key_op_t op;
    uint8_t *capsule; // SD_CAPSULE bytes, output for CREATE
    uint8_t *xts;     // SD_KEY_SIZE bytes, unused for CLEAN
    uint8_t *mac;     // 32 bytes, also available after capsule removal
    omv_result_t result;
} sd_pq_job_t;
omv_result_t sd_pq_dispatch(sd_pq_job_t *job);
omv_result_t sd_pq_request(sd_pq_job_t *job);
omv_result_t openpgp_sd_keys(sd_pq_job_t *job);
void sd_pq_worker(void);

#pragma once
#include "sd_crypto.h"

// Exclusive to conversion. Preserve 512-byte XTS data units, even for
// consecutive LBAs. The two test buffers are one OMV_GROUP each.
bool sd_xts_batch(sd_crypto_t *xts, bool enc, uint32_t first, unsigned count, uint8_t *data);
bool sd_xts_check(sd_crypto_t *xts, uint8_t *work, uint8_t *ref);

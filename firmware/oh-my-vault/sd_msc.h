#pragma once

#include "sd_convert.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    SD_MSC_UNAVAILABLE,
    SD_MSC_READY,
    SD_MSC_EJECTED,
    SD_MSC_IO_ERROR,
    SD_MSC_LOCKED,
    SD_MSC_ENCRYPTED,
    SD_MSC_ENCRYPTING,
    SD_MSC_INCOMPLETE,
    SD_MSC_SEALED,
    SD_MSC_PAUSED_ENC,
    SD_MSC_PAUSED_DEC,
    SD_MSC_DECRYPTING,
    SD_MSC_DAMAGED,
    SD_MSC_RESTORED,
    SD_MSC_PANIC,
    SD_MSC_WATCHDOG,
    SD_MSC_POWER,
    SD_MSC_READ_ONLY,
    SD_MSC_USB_READ_ERROR,
    SD_MSC_USB_WRITE_ERROR,
} sd_msc_status_t;

void oh_my_vault_sd_init(void);
sd_msc_status_t oh_my_vault_sd_status(void);
void oh_my_vault_sd_reload(bool read_only);
const char *oh_my_vault_sd_reset(void);
const char *oh_my_vault_sd_error(void);
bool oh_my_vault_sd_unlock(const uint8_t *pin, size_t pin_size);
omv_result_t oh_my_vault_sd_convert(bool decrypt, bool undo, const uint8_t *pin, size_t pin_size);
bool oh_my_vault_sd_is_pq(void);
bool oh_my_vault_sd_can_encrypt(void);
unsigned oh_my_vault_sd_progress(void);
void oh_my_vault_sd_pause(void);
unsigned oh_my_vault_sd_rate(void);
unsigned oh_my_vault_sd_eta(void);
unsigned oh_my_vault_sd_read_pct(void);
unsigned oh_my_vault_sd_write_pct(void);
unsigned oh_my_vault_sd_io_kib(void);

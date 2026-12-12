#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mbedtls/aes.h"

enum { SD_BLOCK_SIZE = 512, SD_HEADER_BLOCKS = 2, SD_KEY_SIZE = 64 };
enum sd_header_state { SD_HEADER_PREPARING = 1, SD_HEADER_READY = 2 };

typedef struct {
    uint8_t magic[8], version, state;
    uint8_t reserved[2];
    uint8_t plaintext_blocks[4];
    uint8_t salt[16], nonce[12], wrapped_key[SD_KEY_SIZE], tag[16];
} sd_header_t;

typedef struct {
    mbedtls_aes_xts_context read, write;
} sd_crypto_t;

bool sd_header_present(const sd_header_t *header);
bool sd_header_ready(const sd_header_t *header, uint32_t blocks);
bool sd_header_preparing(const sd_header_t *header, uint32_t blocks);
int sd_header_wrap(sd_header_t *header, enum sd_header_state state, uint32_t blocks,
                   const uint8_t *pin, size_t pin_size, const uint8_t key[SD_KEY_SIZE]);
int sd_header_unwrap(const sd_header_t *header, const uint8_t *pin, size_t pin_size,
                     uint8_t key[SD_KEY_SIZE]);
int sd_crypto_open(sd_crypto_t *crypto, const uint8_t key[SD_KEY_SIZE]);
void sd_crypto_close(sd_crypto_t *crypto);
int sd_crypto_sector(sd_crypto_t *crypto, bool write, uint32_t block,
                     const uint8_t input[SD_BLOCK_SIZE], uint8_t output[SD_BLOCK_SIZE]);

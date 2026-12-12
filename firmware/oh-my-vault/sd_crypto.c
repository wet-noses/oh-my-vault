#include "sd_crypto.h"

#include <string.h>

#include "mbedtls/gcm.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "picokeys.h"
#include "random.h"

static const uint8_t magic[8] = {'O', 'M', 'V', 'S', 'D', '\r', '\n', 0x1a};
enum { VERSION = 1, KDF_ITERATIONS = 600000 };
_Static_assert(sizeof(sd_header_t) <= SD_BLOCK_SIZE, "SD header must fit in one sector");

static void put_lba(uint8_t output[4], uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) {
        output[i] = value >> (8 * i);
    }
}

bool sd_header_present(const sd_header_t *header)
{
    return memcmp(header->magic, magic, sizeof(magic)) == 0;
}

static bool header_matches(const sd_header_t *header, uint32_t blocks,
                           enum sd_header_state state)
{
    uint8_t expected[4];
    put_lba(expected, blocks);
    return sd_header_present(header) && header->version == VERSION &&
           header->state == state &&
           !memcmp(header->plaintext_blocks, expected, sizeof(expected));
}

bool sd_header_ready(const sd_header_t *header, uint32_t blocks)
{
    return header_matches(header, blocks, SD_HEADER_READY);
}

bool sd_header_preparing(const sd_header_t *header, uint32_t blocks)
{
    return header_matches(header, blocks, SD_HEADER_PREPARING);
}

static int key_cipher(mbedtls_gcm_context *cipher, const sd_header_t *header,
                      const uint8_t *pin, size_t pin_size)
{
    uint8_t wrapping_key[32];
    int result = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, pin, pin_size,
                                         header->salt, sizeof(header->salt),
                                         KDF_ITERATIONS, sizeof(wrapping_key), wrapping_key);
    if (result == 0) {
        result = mbedtls_gcm_setkey(cipher, MBEDTLS_CIPHER_ID_AES, wrapping_key, 256);
    }
    mbedtls_platform_zeroize(wrapping_key, sizeof(wrapping_key));
    return result;
}

int sd_header_wrap(sd_header_t *header, enum sd_header_state state, uint32_t blocks,
                   const uint8_t *pin, size_t pin_size, const uint8_t key[SD_KEY_SIZE])
{
    memset(header, 0, sizeof(*header));
    memcpy(header->magic, magic, sizeof(magic));
    header->version = VERSION;
    header->state = state;
    put_lba(header->plaintext_blocks, blocks);
    if (random_fill_buffer(BYTE_ARRAY(header->salt, sizeof(header->salt))) ||
        random_fill_buffer(BYTE_ARRAY(header->nonce, sizeof(header->nonce)))) {
        return -1;
    }
    mbedtls_gcm_context cipher;
    mbedtls_gcm_init(&cipher);
    int result = key_cipher(&cipher, header, pin, pin_size);
    if (!result) {
        result = mbedtls_gcm_crypt_and_tag(&cipher, MBEDTLS_GCM_ENCRYPT, SD_KEY_SIZE,
                            header->nonce, sizeof(header->nonce), (const uint8_t *)header,
                            offsetof(sd_header_t, wrapped_key), key, header->wrapped_key,
                            sizeof(header->tag), header->tag);
    }
    mbedtls_gcm_free(&cipher);
    return result;
}

int sd_header_unwrap(const sd_header_t *header, const uint8_t *pin, size_t pin_size,
                     uint8_t key[SD_KEY_SIZE])
{
    mbedtls_gcm_context cipher;
    mbedtls_gcm_init(&cipher);
    int result = key_cipher(&cipher, header, pin, pin_size);
    if (!result) {
        result = mbedtls_gcm_auth_decrypt(&cipher, SD_KEY_SIZE, header->nonce, sizeof(header->nonce),
                            (const uint8_t *)header, offsetof(sd_header_t, wrapped_key),
                            header->tag, sizeof(header->tag), header->wrapped_key, key);
    }
    mbedtls_gcm_free(&cipher);
    if (result) {
        mbedtls_platform_zeroize(key, SD_KEY_SIZE);
    }
    return result;
}

int sd_crypto_open(sd_crypto_t *crypto, const uint8_t key[SD_KEY_SIZE])
{
    mbedtls_aes_xts_init(&crypto->read);
    mbedtls_aes_xts_init(&crypto->write);
    int result = mbedtls_aes_xts_setkey_dec(&crypto->read, key, SD_KEY_SIZE * 8);
    if (!result) {
        result = mbedtls_aes_xts_setkey_enc(&crypto->write, key, SD_KEY_SIZE * 8);
    }
    if (result) {
        sd_crypto_close(crypto);
    }
    return result;
}

void sd_crypto_close(sd_crypto_t *crypto)
{
    mbedtls_aes_xts_free(&crypto->read);
    mbedtls_aes_xts_free(&crypto->write);
}

int sd_crypto_sector(sd_crypto_t *crypto, bool write, uint32_t block,
                     const uint8_t input[SD_BLOCK_SIZE], uint8_t output[SD_BLOCK_SIZE])
{
    uint8_t tweak[16] = {0};
    put_lba(tweak, block);
    return mbedtls_aes_crypt_xts(write ? &crypto->write : &crypto->read,
                                 write ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                                 SD_BLOCK_SIZE, tweak, input, output);
}

#pragma once
#include <stdint.h>
#include "mbedtls/ecp.h"
enum { OMV_PK = 1249, OMV_WRAP = 1201, OMV_RECORD = 92 };
int omv_pq_seed(int create, const uint8_t dek_key[32], const uint8_t pub[65],
                uint8_t record[OMV_RECORD], uint8_t seed[64]);
int omv_pq_public(const uint8_t seed[64], const uint8_t pub[65], uint8_t out[OMV_PK]);
int omv_pq_open(const uint8_t seed[64], mbedtls_ecp_keypair *k, const uint8_t pub[65],
                const uint8_t wrap[OMV_WRAP], uint8_t out[32],
                int (*rng)(void *, unsigned char *, size_t));
#include "sd_pq.h"
int omv_pq_sd(const uint8_t seed[64], mbedtls_ecp_keypair *k, const uint8_t pub[65],
              sd_pq_job_t *job, int (*rng)(void *, unsigned char *, size_t));

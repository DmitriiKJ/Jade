#ifndef SHRINCS_BIP_HASH_H
#define SHRINCS_BIP_HASH_H

#include <string.h>

#include <mbedtls/sha256.h>

#include "shr_params.h"

typedef mbedtls_sha256_context shr_sha_ctx;

typedef struct {
    const uint8_t* data;
    size_t len;
} shr_iov;

#define SHR_ADRS_SIZE 22u

static inline void shr_put_be32(uint8_t* out, uint32_t v)
{
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)v;
}

static inline void shr_adrs_set_layer(uint8_t* adrs, uint8_t layer) { adrs[0] = layer; }

static inline void shr_adrs_set_tree(uint8_t* adrs, uint64_t tree)
{
    shr_put_be32(adrs + 1, (uint32_t)(tree >> 32));
    shr_put_be32(adrs + 5, (uint32_t)tree);
}

static inline void shr_adrs_set_type(uint8_t* adrs, uint8_t type) { adrs[9] = type; }
static inline void shr_adrs_set_w1(uint8_t* adrs, uint32_t v) { shr_put_be32(adrs + 10, v); }
static inline void shr_adrs_set_w2(uint8_t* adrs, uint32_t v) { shr_put_be32(adrs + 14, v); }
static inline void shr_adrs_set_w3(uint8_t* adrs, uint32_t v) { shr_put_be32(adrs + 18, v); }

void shr_hash_seed(shr_sha_ctx* base, const uint8_t* pk_seed);
void shr_hash_free(shr_sha_ctx* base);

void shr_thash(const shr_sha_ctx* base, const uint8_t* adrs, const uint8_t* in, size_t len, uint8_t* out);

void shr_h_grind(const shr_sha_ctx* base, const uint8_t* adrs, const uint8_t* digest, uint32_t counter, uint8_t* out);

void shr_prf_msg_sl(
    const uint8_t* sk_prf, const uint8_t* opt_rand, const shr_iov* msg, size_t msg_parts, uint8_t* out);
void shr_h_msg_sl(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* sl_root, const shr_iov* msg,
    size_t msg_parts, uint8_t* out32);

void shr_prf_msg_sf(const uint8_t* sk_prf, const uint8_t* pk_seed, const uint8_t* leaf, const shr_iov* msg,
    size_t msg_parts, uint8_t* out);
void shr_h_msg_sf(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* sf_root, const uint8_t* leaf,
    const shr_iov* msg, size_t msg_parts, uint8_t* out32);

#endif // SHRINCS_BIP_HASH_H

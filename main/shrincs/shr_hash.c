#include "shr_hash.h"

static void shr_sha_begin(shr_sha_ctx* ctx)
{
    mbedtls_sha256_init(ctx);
    mbedtls_sha256_starts(ctx, 0);
}

static void shr_sha_end(shr_sha_ctx* ctx, uint8_t* out32)
{
    mbedtls_sha256_finish(ctx, out32);
    mbedtls_sha256_free(ctx);
}

static void shr_sha_iov(shr_sha_ctx* ctx, const shr_iov* msg, size_t msg_parts)
{
    for (size_t i = 0; i < msg_parts; i++) {
        if (msg[i].len) {
            mbedtls_sha256_update(ctx, msg[i].data, msg[i].len);
        }
    }
}

void shr_hash_seed(shr_sha_ctx* base, const uint8_t* pk_seed)
{
    static const uint8_t zeros[64 - SHR_N] = { 0 };

    shr_sha_begin(base);
    mbedtls_sha256_update(base, pk_seed, SHR_N);
    mbedtls_sha256_update(base, zeros, sizeof(zeros));
}

void shr_hash_free(shr_sha_ctx* base) { mbedtls_sha256_free(base); }

void shr_thash(const shr_sha_ctx* base, const uint8_t* adrs, const uint8_t* in, const size_t len, uint8_t* out)
{
    uint8_t full[32];
    shr_sha_ctx ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_clone(&ctx, base);
    mbedtls_sha256_update(&ctx, adrs, SHR_ADRS_SIZE);
    mbedtls_sha256_update(&ctx, in, len);
    shr_sha_end(&ctx, full);
    memcpy(out, full, SHR_N);
}

void shr_h_grind(
    const shr_sha_ctx* base, const uint8_t* adrs, const uint8_t* digest, const uint32_t counter, uint8_t* out)
{
    uint8_t tail[SHR_WOTS_C_GRIND_PAD + SHR_WOTS_C_COUNTER_SIZE] = { 0 };
    for (uint32_t i = 0; i < SHR_WOTS_C_COUNTER_SIZE; i++) {
        tail[SHR_WOTS_C_GRIND_PAD + i] = (uint8_t)(counter >> (8 * (SHR_WOTS_C_COUNTER_SIZE - 1 - i)));
    }

    uint8_t full[32];
    shr_sha_ctx ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_clone(&ctx, base);
    mbedtls_sha256_update(&ctx, adrs, 10);
    mbedtls_sha256_update(&ctx, digest, 32);
    mbedtls_sha256_update(&ctx, tail, sizeof(tail));
    shr_sha_end(&ctx, full);
    memcpy(out, full, SHR_N);
}

static void shr_hmac_sha256(const uint8_t* key, const size_t key_len, const uint8_t* prefix, const size_t prefix_len,
    const shr_iov* msg, const size_t msg_parts, uint8_t* out32)
{
    uint8_t pad[64];
    uint8_t inner[32];
    shr_sha_ctx ctx;

    memset(pad, 0x36, sizeof(pad));
    for (size_t i = 0; i < key_len; i++) {
        pad[i] ^= key[i];
    }
    shr_sha_begin(&ctx);
    mbedtls_sha256_update(&ctx, pad, sizeof(pad));
    mbedtls_sha256_update(&ctx, prefix, prefix_len);
    shr_sha_iov(&ctx, msg, msg_parts);
    shr_sha_end(&ctx, inner);

    memset(pad, 0x5c, sizeof(pad));
    for (size_t i = 0; i < key_len; i++) {
        pad[i] ^= key[i];
    }
    shr_sha_begin(&ctx);
    mbedtls_sha256_update(&ctx, pad, sizeof(pad));
    mbedtls_sha256_update(&ctx, inner, sizeof(inner));
    shr_sha_end(&ctx, out32);

    memset(pad, 0, sizeof(pad));
}

void shr_prf_msg_sl(
    const uint8_t* sk_prf, const uint8_t* opt_rand, const shr_iov* msg, const size_t msg_parts, uint8_t* out)
{
    uint8_t full[32];
    shr_hmac_sha256(sk_prf, SHR_N, opt_rand, SHR_N, msg, msg_parts, full);
    memcpy(out, full, SHR_N);
}

void shr_h_msg_sl(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* sl_root, const shr_iov* msg,
    const size_t msg_parts, uint8_t* out32)
{
    static const uint8_t zeros[4] = { 0 };
    uint8_t inner[32];
    shr_sha_ctx ctx;

    shr_sha_begin(&ctx);
    mbedtls_sha256_update(&ctx, r, SHR_N);
    mbedtls_sha256_update(&ctx, pk_seed, SHR_N);
    mbedtls_sha256_update(&ctx, sl_root, SHR_N);
    shr_sha_iov(&ctx, msg, msg_parts);
    shr_sha_end(&ctx, inner);

    shr_sha_begin(&ctx);
    mbedtls_sha256_update(&ctx, r, SHR_N);
    mbedtls_sha256_update(&ctx, pk_seed, SHR_N);
    mbedtls_sha256_update(&ctx, inner, sizeof(inner));
    mbedtls_sha256_update(&ctx, zeros, sizeof(zeros));
    shr_sha_end(&ctx, out32);
}

void shr_prf_msg_sf(const uint8_t* sk_prf, const uint8_t* pk_seed, const uint8_t* leaf, const shr_iov* msg,
    const size_t msg_parts, uint8_t* out)
{
    uint8_t key[64];
    uint8_t prefix[SHR_N + 9];
    uint8_t full[32];

    memcpy(key, sk_prf, SHR_N);
    memset(key + SHR_N, 0xff, sizeof(key) - SHR_N);
    memcpy(prefix, pk_seed, SHR_N);
    memcpy(prefix + SHR_N, leaf, 9);

    shr_hmac_sha256(key, sizeof(key), prefix, sizeof(prefix), msg, msg_parts, full);
    memcpy(out, full, SHR_N);
    memset(key, 0, sizeof(key));
}

void shr_h_msg_sf(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* sf_root, const uint8_t* leaf,
    const shr_iov* msg, const size_t msg_parts, uint8_t* out32)
{
    uint8_t inner[32];
    shr_sha_ctx ctx;

    shr_sha_begin(&ctx);
    mbedtls_sha256_update(&ctx, r, SHR_N);
    mbedtls_sha256_update(&ctx, pk_seed, SHR_N);
    mbedtls_sha256_update(&ctx, sf_root, SHR_N);
    mbedtls_sha256_update(&ctx, leaf, 9);
    shr_sha_iov(&ctx, msg, msg_parts);
    shr_sha_end(&ctx, inner);

    shr_sha_begin(&ctx);
    mbedtls_sha256_update(&ctx, r, SHR_N);
    mbedtls_sha256_update(&ctx, pk_seed, SHR_N);
    mbedtls_sha256_update(&ctx, inner, sizeof(inner));
    mbedtls_sha256_update(&ctx, leaf, 9);
    shr_sha_end(&ctx, out32);
}

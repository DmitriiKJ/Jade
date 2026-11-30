#include "shr_wots.h"

#define SHR_WOTS_TW_CHAIN_MAX ((1u << SHR_WOTS_TW_CHAIN_BITS) - 1)
#define SHR_WOTS_C_CHAIN_MAX ((1u << SHR_WOTS_C_CHAIN_BITS) - 1)

void shr_base_2b(const uint8_t* in, const uint32_t b, const uint32_t out_len, uint32_t* out)
{
    uint32_t j = 0;
    uint32_t acc = 0;
    uint32_t bits = 0;

    for (uint32_t i = 0; i < out_len; i++) {
        while (bits < b) {
            acc = (acc << 8) + in[j++];
            bits += 8;
        }
        bits -= b;
        out[i] = acc >> bits;
        acc &= (1u << bits) - 1;
    }
}

static uint32_t shr_sum(const uint32_t* values, const uint32_t count)
{
    uint32_t total = 0;
    for (uint32_t i = 0; i < count; i++) {
        total += values[i];
    }
    return total;
}

static void shr_chain(const uint8_t* in, const uint32_t start, const uint32_t steps, const shr_sha_ctx* base,
    uint8_t* adrs, uint8_t* out)
{
    memcpy(out, in, SHR_N);
    for (uint32_t i = start; i < start + steps; i++) {
        shr_adrs_set_w3(adrs, i);
        shr_thash(base, adrs, out, SHR_N, out);
    }
}

static void shr_wots_tw_message_to_indexes(const uint8_t* message, uint32_t* out)
{
    shr_base_2b(message, SHR_WOTS_TW_CHAIN_BITS, SHR_WOTS_TW_CHAIN_COUNT1, out);
    uint32_t checksum = SHR_WOTS_TW_CHECKSUM_MAX - shr_sum(out, SHR_WOTS_TW_CHAIN_COUNT1);

    for (uint32_t i = 0; i < SHR_WOTS_TW_CHAIN_COUNT2; i++) {
        out[SHR_WOTS_TW_CHAIN_COUNT - 1 - i] = checksum & SHR_WOTS_TW_CHAIN_MAX;
        checksum >>= SHR_WOTS_TW_CHAIN_BITS;
    }
}

static void shr_wots_tw_chain_start(
    const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, const uint32_t chain, uint8_t* out)
{
    shr_adrs_set_type(adrs, SHR_SL_WOTS_TW_PRF);
    shr_adrs_set_w2(adrs, chain);
    shr_adrs_set_w3(adrs, 0);
    shr_thash(base, adrs, sk_seed, SHR_N, out);
    shr_adrs_set_type(adrs, SHR_SL_WOTS_TW_HASH);
}

void shr_wots_tw_pk_gen(const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out)
{
    uint8_t tips[SHR_WOTS_TW_CHAINS_SIZE];
    uint8_t sk[SHR_N];

    for (uint32_t i = 0; i < SHR_WOTS_TW_CHAIN_COUNT; i++) {
        shr_wots_tw_chain_start(sk_seed, base, adrs, i, sk);
        shr_chain(sk, 0, SHR_WOTS_TW_CHAIN_MAX, base, adrs, tips + i * SHR_N);
    }

    shr_adrs_set_type(adrs, SHR_SL_WOTS_TW_PK);
    shr_adrs_set_w2(adrs, 0);
    shr_adrs_set_w3(adrs, 0);
    shr_thash(base, adrs, tips, sizeof(tips), out);
    memset(sk, 0, sizeof(sk));
}

void shr_wots_tw_sign(
    const uint8_t* message, const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out)
{
    uint32_t indexes[SHR_WOTS_TW_CHAIN_COUNT];
    uint8_t sk[SHR_N];

    shr_wots_tw_message_to_indexes(message, indexes);
    for (uint32_t i = 0; i < SHR_WOTS_TW_CHAIN_COUNT; i++) {
        shr_wots_tw_chain_start(sk_seed, base, adrs, i, sk);
        shr_chain(sk, 0, indexes[i], base, adrs, out + i * SHR_N);
    }
    memset(sk, 0, sizeof(sk));
}

void shr_wots_tw_pk_from_sig(
    const uint8_t* sig, const uint8_t* message, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out)
{
    uint32_t indexes[SHR_WOTS_TW_CHAIN_COUNT];
    uint8_t tips[SHR_WOTS_TW_CHAINS_SIZE];

    shr_wots_tw_message_to_indexes(message, indexes);

    shr_adrs_set_type(adrs, SHR_SL_WOTS_TW_HASH);
    for (uint32_t i = 0; i < SHR_WOTS_TW_CHAIN_COUNT; i++) {
        shr_adrs_set_w2(adrs, i);
        shr_chain(sig + i * SHR_N, indexes[i], SHR_WOTS_TW_CHAIN_MAX - indexes[i], base, adrs, tips + i * SHR_N);
    }

    shr_adrs_set_type(adrs, SHR_SL_WOTS_TW_PK);
    shr_adrs_set_w2(adrs, 0);
    shr_adrs_set_w3(adrs, 0);
    shr_thash(base, adrs, tips, sizeof(tips), out);
}

static void shr_wots_c_chain_start(const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs,
    const uint8_t* structure, const uint32_t chain, uint8_t* out)
{
    shr_adrs_set_type(adrs, SHR_SF_WOTS_C_PRF);
    shr_adrs_set_w1(adrs, ((uint32_t)structure[0] << 24) | ((uint32_t)structure[1] << 16));
    shr_adrs_set_w2(adrs, chain);
    shr_adrs_set_w3(adrs, 0);
    shr_thash(base, adrs, sk_seed, SHR_N, out);
    shr_adrs_set_type(adrs, SHR_SF_WOTS_C_HASH);
    shr_adrs_set_w1(adrs, 0);
}

void shr_wots_c_pk_gen(
    const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, const uint8_t* structure, uint8_t* out)
{
    uint8_t tips[SHR_WOTS_C_CHAINS_SIZE];
    uint8_t sk[SHR_N];

    for (uint32_t i = 0; i < SHR_WOTS_C_CHAIN_COUNT; i++) {
        shr_wots_c_chain_start(sk_seed, base, adrs, structure, i, sk);
        shr_chain(sk, 0, SHR_WOTS_C_CHAIN_MAX, base, adrs, tips + i * SHR_N);
    }

    shr_adrs_set_type(adrs, SHR_SF_WOTS_C_PK);
    shr_adrs_set_w2(adrs, 0);
    shr_adrs_set_w3(adrs, 0);
    shr_thash(base, adrs, tips, sizeof(tips), out);
    memset(sk, 0, sizeof(sk));
}

static bool shr_wots_c_map_digest(
    const uint8_t* digest, const shr_sha_ctx* base, uint8_t* adrs, const uint32_t counter, uint32_t* indexes)
{
    uint8_t hashed[SHR_N];
    shr_h_grind(base, adrs, digest, counter, hashed);
    shr_base_2b(hashed, SHR_WOTS_C_CHAIN_BITS, SHR_WOTS_C_CHAIN_COUNT, indexes);
    return shr_sum(indexes, SHR_WOTS_C_CHAIN_COUNT) == SHR_WOTS_C_CONSTANT_SUM;
}

static bool shr_wots_c_grind(
    const uint8_t* digest, const shr_sha_ctx* base, uint8_t* adrs, uint32_t* counter_out, uint32_t* indexes)
{
    shr_adrs_set_type(adrs, SHR_SF_WOTS_C_GRIND);

    const uint32_t limit = 1u << (8 * SHR_WOTS_C_COUNTER_SIZE);
    for (uint32_t counter = 0; counter < limit; counter++) {
        if (shr_wots_c_map_digest(digest, base, adrs, counter, indexes)) {
            *counter_out = counter;
            return true;
        }
    }
    return false;
}

bool shr_wots_c_sign(const uint8_t* digest, const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs,
    const uint8_t* structure, uint8_t* out)
{
    uint32_t indexes[SHR_WOTS_C_CHAIN_COUNT];
    uint32_t counter;
    uint8_t sk[SHR_N];

    if (!shr_wots_c_grind(digest, base, adrs, &counter, indexes)) {
        return false;
    }

    for (uint32_t i = 0; i < SHR_WOTS_C_COUNTER_SIZE; i++) {
        out[i] = (uint8_t)(counter >> (8 * (SHR_WOTS_C_COUNTER_SIZE - 1 - i)));
    }

    for (uint32_t i = 0; i < SHR_WOTS_C_CHAIN_COUNT; i++) {
        shr_wots_c_chain_start(sk_seed, base, adrs, structure, i, sk);
        shr_chain(sk, 0, indexes[i], base, adrs, out + SHR_WOTS_C_COUNTER_SIZE + i * SHR_N);
    }
    memset(sk, 0, sizeof(sk));
    return true;
}

bool shr_wots_c_pk_from_sig(
    const uint8_t* sig, const uint8_t* digest, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out)
{
    uint32_t indexes[SHR_WOTS_C_CHAIN_COUNT];
    uint8_t tips[SHR_WOTS_C_CHAINS_SIZE];

    uint32_t counter = 0;
    for (uint32_t i = 0; i < SHR_WOTS_C_COUNTER_SIZE; i++) {
        counter = (counter << 8) | sig[i];
    }

    shr_adrs_set_type(adrs, SHR_SF_WOTS_C_GRIND);
    if (!shr_wots_c_map_digest(digest, base, adrs, counter, indexes)) {
        return false;
    }

    shr_adrs_set_type(adrs, SHR_SF_WOTS_C_HASH);
    shr_adrs_set_w1(adrs, 0);
    for (uint32_t i = 0; i < SHR_WOTS_C_CHAIN_COUNT; i++) {
        shr_adrs_set_w2(adrs, i);
        shr_chain(sig + SHR_WOTS_C_COUNTER_SIZE + i * SHR_N, indexes[i], SHR_WOTS_C_CHAIN_MAX - indexes[i], base,
            adrs, tips + i * SHR_N);
    }

    shr_adrs_set_type(adrs, SHR_SF_WOTS_C_PK);
    shr_adrs_set_w2(adrs, 0);
    shr_adrs_set_w3(adrs, 0);
    shr_thash(base, adrs, tips, sizeof(tips), out);
    return true;
}

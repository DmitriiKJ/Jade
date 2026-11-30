#ifndef SHRINCS_BIP_WOTS_H
#define SHRINCS_BIP_WOTS_H

#include "shr_hash.h"

void shr_base_2b(const uint8_t* in, uint32_t b, uint32_t out_len, uint32_t* out);

void shr_wots_tw_pk_gen(const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out);
void shr_wots_tw_sign(
    const uint8_t* message, const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out);
void shr_wots_tw_pk_from_sig(
    const uint8_t* sig, const uint8_t* message, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out);

void shr_wots_c_pk_gen(
    const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, const uint8_t* structure, uint8_t* out);
bool shr_wots_c_sign(const uint8_t* digest, const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs,
    const uint8_t* structure, uint8_t* out);
bool shr_wots_c_pk_from_sig(
    const uint8_t* sig, const uint8_t* digest, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out);

#endif // SHRINCS_BIP_WOTS_H

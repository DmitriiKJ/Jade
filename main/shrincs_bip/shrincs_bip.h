#ifndef SHRINCS_BIP_H
#define SHRINCS_BIP_H

#include "shr_fxmss.h"
#include "shr_params.h"
#include "shr_pool.h"

bool shr_keygen(const uint8_t* seed, const uint8_t* structure, uint8_t* seckey, uint8_t* pubkey, uint8_t* sf_cache,
    uint8_t* sl_cache, shrincs_progress_cb cb, void* cb_ud);

bool shr_sf_leaf_select(const uint8_t* structure, const uint64_t* state_ctr, uint64_t* leaf_index,
    uint8_t* leaf_height);

size_t shr_sig_size(const uint8_t* seckey, const uint64_t* state_ctr);

size_t shr_sign(const uint8_t* message, size_t message_len, const uint8_t* ctx, size_t ctx_len,
    const uint8_t* seckey, const uint64_t* state_ctr, const uint8_t* opt_rand, uint8_t* out, uint8_t* sf_cache,
    const uint8_t* sl_cache, shrincs_progress_cb cb, void* cb_ud);

bool shr_verify(const uint8_t* message, size_t message_len, const uint8_t* sig, size_t sig_len, const uint8_t* ctx,
    size_t ctx_len, const uint8_t* pubkey);

#endif // SHRINCS_BIP_H

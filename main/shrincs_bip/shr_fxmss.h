#ifndef SHRINCS_BIP_FXMSS_H
#define SHRINCS_BIP_FXMSS_H

#include "shr_wots.h"

bool shr_fxmss_structure_valid(const uint8_t* structure);

size_t shr_fxmss_cache_size(const uint8_t* structure);

bool shr_fxmss_cache_is_stateful(const uint8_t* structure);

uint64_t shr_fxmss_cache_next_leaf(const uint8_t* cache);

bool shr_fxmss_root(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure, uint8_t* out_root,
    uint8_t* cache_capture, shrincs_progress_cb cb, void* cb_ud, uint16_t prog_start, uint16_t prog_end);

bool shr_fxmss_sign(const uint8_t* digest, const uint8_t* sk_seed, const shr_sha_ctx* base, uint64_t leaf_index,
    uint32_t leaf_height, const uint8_t* structure, uint8_t* cache, uint8_t* out, shrincs_progress_cb cb,
    void* cb_ud, uint16_t prog_start, uint16_t prog_end);

bool shr_fxmss_pk_from_sig(const uint8_t* sig, size_t sig_len, const uint8_t* digest, const shr_sha_ctx* base,
    uint64_t leaf_index, uint8_t* out);

void shr_fxmss_leaf(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure, uint32_t leaf_depth,
    uint64_t leaf_index, uint8_t* out);

void shr_fxmss_parent(
    const shr_sha_ctx* base, uint32_t parent_depth, uint64_t parent_index, const uint8_t* children, uint8_t* out);

void shr_bxmss_leaves(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure, uint64_t first_leaf,
    uint32_t count, uint8_t* out, shrincs_progress_cb cb, void* cb_ud, uint16_t prog_start, uint16_t prog_end);

#endif // SHRINCS_BIP_FXMSS_H

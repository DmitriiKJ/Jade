#ifndef SHRINCS_BIP_XMSS_H
#define SHRINCS_BIP_XMSS_H

#include "shr_wots.h"

void shr_xmss_root(const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out,
    uint8_t* leaf_capture, shrincs_progress_cb cb, void* cb_ud, uint16_t prog_start, uint16_t prog_end);

void shr_ht_sign(const uint8_t* message, const uint8_t* sk_seed, const shr_sha_ctx* base, uint64_t tree_index,
    uint32_t leaf_index, uint8_t* out, const uint8_t* top_leaves, shrincs_progress_cb cb, void* cb_ud,
    uint16_t prog_start, uint16_t prog_end);

bool shr_ht_verify(const uint8_t* sig, const uint8_t* message, const shr_sha_ctx* base, uint64_t tree_index,
    uint32_t leaf_index, const uint8_t* sl_root);

#endif // SHRINCS_BIP_XMSS_H

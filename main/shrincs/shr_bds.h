#ifndef SHRINCS_BIP_BDS_H
#define SHRINCS_BIP_BDS_H

#include "shr_wots.h"

#define SHR_BDS_DEPTH_MIN 2u
#define SHR_BDS_DEPTH_MAX 31u

size_t shr_bds_state_size(uint32_t tree_depth);

bool shr_bds_init(const uint8_t* sk_seed, const shr_sha_ctx* base, uint32_t tree_depth, uint8_t* state,
    uint8_t* out_root, shrincs_progress_cb cb, void* cb_ud, uint16_t prog_start, uint16_t prog_end);

uint64_t shr_bds_next_leaf(const uint8_t* state);

bool shr_bds_auth_path(const uint8_t* state, uint32_t tree_depth, uint64_t leaf_index, uint8_t* out);

bool shr_bds_advance(const uint8_t* sk_seed, const shr_sha_ctx* base, uint32_t tree_depth, uint8_t* state);

#endif // SHRINCS_BIP_BDS_H

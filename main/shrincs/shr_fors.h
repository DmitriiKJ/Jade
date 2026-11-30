#ifndef SHRINCS_BIP_FORS_H
#define SHRINCS_BIP_FORS_H

#include "shr_wots.h"

void shr_fors_sign(const uint8_t* sk_seed, const uint8_t* digest, const shr_sha_ctx* base, const uint8_t* adrs,
    uint8_t* out, shrincs_progress_cb cb, void* cb_ud, uint16_t prog_start, uint16_t prog_end);

void shr_fors_pk_from_sig(
    const uint8_t* sig, const uint8_t* digest, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out);

#endif // SHRINCS_BIP_FORS_H

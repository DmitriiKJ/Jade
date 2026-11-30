#ifndef SHRINCS_BIP_POOL_H
#define SHRINCS_BIP_POOL_H

#include "shr_params.h"

typedef void (*shr_job_fn)(void* arg, uint32_t pos);

void shr_set_multicore(bool enable);
bool shr_multicore_available(void);

void shr_parallel_for(uint32_t count, shr_job_fn fn, void* arg, shrincs_progress_cb cb, void* cb_ud,
    uint16_t prog_start, uint16_t prog_end);

void* shr_alloc(size_t size);
void shr_free(void* ptr);

#endif // SHRINCS_BIP_POOL_H

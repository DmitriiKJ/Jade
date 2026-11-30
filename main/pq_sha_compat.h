/*
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 *
 * Jade-specific: one spelling of the SHA peripheral calls across ESP-IDF
 * versions.  pq_hw_sha.c and pq_bench.c are written against the v5.5 driver
 * (sha/sha_core.h); v5.4 has the same peripheral and the same HAL underneath,
 * but exposes it under different names.
 */

#ifndef _PQ_SHA_COMPAT_H_
#define _PQ_SHA_COMPAT_H_

#include <esp_idf_version.h>
#include <hal/sha_types.h>

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 5, 0)

#include <sha/sha_core.h>

#else /* ESP-IDF < v5.5 */

#include <hal/sha_hal.h>
#include <sha/sha_dma.h>
#include <stdbool.h>

/* v5.4 has no separate mode register write: sha_ll_start_block() and
 * sha_ll_continue_block() write SHA_MODE_REG themselves, with every block. */
static inline void esp_sha_set_mode(esp_sha_type sha_type) { (void)sha_type; }

/* One 64-byte block through the engine, without DMA.  With first_block false
 * the engine continues from whatever is in SHA_H_BASE, which is how a midstate
 * loaded by esp_sha_write_digest_state() is picked up. */
static inline void esp_sha_block(esp_sha_type sha_type, const void* data_block, bool is_first_block)
{
    sha_hal_hash_block(sha_type, data_block, 64 / sizeof(uint32_t), is_first_block);
}

#endif /* ESP-IDF < v5.5 */

/* _PQ_SHA_COMPAT_H_ */
#endif

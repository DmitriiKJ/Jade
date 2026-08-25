#include <stdlib.h>

#include "uxmss.h"
#include "../utils/malloc_ext.h"

// Uncomment to force single-core leaf precompute (eg. for debugging).
// #define SHRINCS_UXMSS_FORCE_UNICORE 1

// Self-contained check - see main/xmss/wots.c for why this doesn't rely on
// CONFIG_FREERTOS_UNICORE or on another amalgamated file's macro.
#if defined(CONFIG_FREERTOS_NUMBER_OF_CORES) && CONFIG_FREERTOS_NUMBER_OF_CORES > 1 \
    && !defined(SHRINCS_UXMSS_FORCE_UNICORE)
#define SHRINCS_UXMSS_MULTICORE 1
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "../jade_tasks.h"
#endif

// Stateful-tree leaf for keypair kp (1..HSF+1): looked up from leaf_cache when
// available, else computed (and optionally captured into leaf_capture).
// Cache layout: leaf of keypair kp lives at (kp-1)*N; total (HSF+1)*N bytes.
static void uxmss_leaf(const uint8_t* sk_seed, SHA256_CTX* hash_ctx, uint8_t* adrs, uint32_t keypair, uint8_t* out,
    const uint8_t* leaf_cache, uint8_t* leaf_capture)
{
    if (leaf_cache)
    {
        memcpy(out, leaf_cache + (keypair - 1) * N, N);
        return;
    }
    wots_pk_gen(sk_seed, hash_ctx, adrs, keypair, 1, out);
    if (leaf_capture)
    {
        memcpy(leaf_capture + (keypair - 1) * N, out, N);
    }
}

// Progress steps over the whole leaf phase (the bar has only 10 visible slots).
#define UXMSS_PROGRESS_STEPS 20

#ifdef SHRINCS_UXMSS_MULTICORE
// Leaf pool: both cores pull the next unclaimed position from a shared counter.
// leaves[pos] holds keypair (first_keypair-pos), pos = 0..total-1.
typedef struct {
    const uint8_t* sk_seed;
    SHA256_CTX* hash_ctx;
    uint8_t adrs_base[32];
    uint8_t* leaves;
    const uint8_t* leaf_cache;
    uint8_t* leaf_capture;
    uint32_t first_keypair;
    uint32_t total;
    volatile uint32_t next_pos;
    shrincs_progress_cb cb;
    void* cb_ud;
    uint16_t prog_start;
    uint16_t prog_end;
    TaskHandle_t primary_handle;
} uxmss_leaf_pool_ctx_t;

// 'report' only on the primary: update_shrincs_progress() mutates
// shrincs_progress_t without a lock, so two cores would race.
static void uxmss_leaf_pool_worker(uxmss_leaf_pool_ctx_t* ctx, uint8_t* adrs, int report)
{
    uint32_t pos;
    uint32_t reported = 0;

    while ((pos = __atomic_fetch_add(&ctx->next_pos, 1, __ATOMIC_RELAXED)) < ctx->total)
    {
        const uint32_t keypair = ctx->first_keypair - pos;
        uxmss_leaf(ctx->sk_seed, ctx->hash_ctx, adrs, keypair, ctx->leaves + (size_t)pos * N,
                  ctx->leaf_cache, ctx->leaf_capture);

        if (report && ctx->cb)
        {
            uint32_t claimed = __atomic_load_n(&ctx->next_pos, __ATOMIC_RELAXED);
            if (claimed > ctx->total) claimed = ctx->total;
            const uint32_t step = claimed * UXMSS_PROGRESS_STEPS / ctx->total;
            if (step > reported)
            {
                reported = step;
                ctx->cb((uint16_t)(ctx->prog_start + (uint32_t)(ctx->prog_end - ctx->prog_start)
                    * step / UXMSS_PROGRESS_STEPS), ctx->cb_ud);
            }
        }
    }

    if (report && ctx->cb && reported < UXMSS_PROGRESS_STEPS)
    {
        ctx->cb(ctx->prog_end, ctx->cb_ud);
    }
}

static void uxmss_leaf_pool_secondary(void* arg)
{
    uxmss_leaf_pool_ctx_t* ctx = (uxmss_leaf_pool_ctx_t*)arg;
    uint8_t adrs[32];
    memcpy(adrs, ctx->adrs_base, 32);
    uxmss_leaf_pool_worker(ctx, adrs, 0);
    xTaskNotifyGive(ctx->primary_handle);
    vTaskDelete(NULL);
}
#endif // SHRINCS_UXMSS_MULTICORE

// Fills leaves[0..total*N) with keypairs first_keypair down to (first_keypair+1-total).
static void uxmss_compute_leaves(const uint8_t* sk_seed, SHA256_CTX* hash_ctx, const uint8_t* adrs_base,
    uint32_t first_keypair, uint32_t total, uint8_t* leaves, const uint8_t* leaf_cache, uint8_t* leaf_capture,
    shrincs_progress_cb cb, void* cb_ud, uint16_t prog_start, uint16_t prog_end)
{
#ifdef SHRINCS_UXMSS_MULTICORE
    // With a leaf cache every "computation" is a 16-byte memcpy, so spawning a
    // worker and waiting on a barrier costs far more than the work itself.
    if (leaf_cache)
    {
        uint8_t adrs_c[32];
        memcpy(adrs_c, adrs_base, 32);
        for (uint32_t pos = 0; pos < total; pos++)
        {
            uxmss_leaf(sk_seed, hash_ctx, adrs_c, first_keypair - pos,
                      leaves + (size_t)pos * N, leaf_cache, leaf_capture);
        }
        if (cb) cb(prog_end, cb_ud);
        return;
    }

    uxmss_leaf_pool_ctx_t ctx = {
        .sk_seed = sk_seed, .hash_ctx = hash_ctx, .leaves = leaves,
        .leaf_cache = leaf_cache, .leaf_capture = leaf_capture,
        .first_keypair = first_keypair, .total = total, .next_pos = 0,
        .cb = cb, .cb_ud = cb_ud, .prog_start = prog_start, .prog_end = prog_end,
        .primary_handle = xTaskGetCurrentTaskHandle(),
    };
    memcpy(ctx.adrs_base, adrs_base, 32);

    const BaseType_t task_ret = xTaskCreatePinnedToCore(
        uxmss_leaf_pool_secondary, "uxmss_leaf", 3072, &ctx, JADE_TASK_PRIO_TEMPORARY,
        NULL, JADE_CORE_SECONDARY);

    uint8_t adrs[32];
    memcpy(adrs, adrs_base, 32);
    uxmss_leaf_pool_worker(&ctx, adrs, 1);

    if (task_ret == pdPASS)
    {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    }
#else
    uint8_t adrs[32];
    uint32_t reported = 0;
    memcpy(adrs, adrs_base, 32);
    for (uint32_t pos = 0; pos < total; pos++)
    {
        const uint32_t keypair = first_keypair - pos;
        uxmss_leaf(sk_seed, hash_ctx, adrs, keypair, leaves + (size_t)pos * N, leaf_cache, leaf_capture);
        if (cb)
        {
            const uint32_t step = (pos + 1) * UXMSS_PROGRESS_STEPS / total;
            if (step > reported)
            {
                reported = step;
                cb((uint16_t)(prog_start + (uint32_t)(prog_end - prog_start) * step / UXMSS_PROGRESS_STEPS), cb_ud);
            }
        }
    }
    if (cb && reported < UXMSS_PROGRESS_STEPS) cb(prog_end, cb_ud);
#endif // SHRINCS_UXMSS_MULTICORE
}

void uxmss_treehash(const uint8_t* sk_seed, SHA256_CTX* hash_ctx, uint8_t* adrs, uint32_t start_level, uint8_t* out, shrincs_progress_cb cb, void *cb_ud, uint16_t prog_start, uint16_t prog_end,
    const uint8_t* leaf_cache, uint8_t* leaf_capture)
{
    uint32_t total = HSF - start_level + 1;

    uint8_t* leaves = JADE_MALLOC_DRAM((size_t)total * N);
    uxmss_compute_leaves(sk_seed, hash_ctx, adrs, HSF + 1, total, leaves, leaf_cache, leaf_capture,
                        cb, cb_ud, prog_start, prog_end);

    uint8_t curr[N];
    memcpy(curr, leaves, N); // position 0 == keypair HSF+1

    for (int32_t level = (int32_t)(HSF - 1); level >= (int32_t)start_level; level--)
    {
        const uint32_t pos = HSF - (uint32_t)level; // keypair (level+1) lives at this position
        const uint8_t* left = leaves + (size_t)pos * N;

        setTypeAndClear(adrs, SF_TREE);
        setTreeHeight(adrs, (uint32_t)(HSF - level));
        setTreeIndex(adrs, 0);

        SHA256_CTX ctx;
        mbedtls_sha256_init(&ctx);
        mbedtls_sha256_clone(&ctx, hash_ctx);

        sha256_add_to_ctx(&ctx, adrs, 32);
        sha256_add_to_ctx(&ctx, left, N);
        sha256_add_to_ctx(&ctx, curr, N);
        sha256_finalize(&ctx, curr);
    }

    free(leaves);
    if (cb) cb((uint16_t)prog_end, cb_ud);

    memcpy(out, curr, N);
}

void uxmss_root(const uint8_t* sk_seed, SHA256_CTX* hash_ctx, uint8_t* adrs, uint8_t* out, uint8_t* leaf_capture)
{
    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);
    uxmss_treehash(sk_seed, hash_ctx, adrs, 0, out, NULL, NULL, 0, 0, NULL, leaf_capture);
}

void uxmss_auth_path(const uint8_t* sk_seed, SHA256_CTX* hash_ctx, uint8_t* adrs, uint32_t q, uint8_t* out, shrincs_progress_cb cb, void *cb_ud, uint16_t prog_start, uint16_t prog_end,
    const uint8_t* leaf_cache)
{
    // uint8_t auth[(q > HSF ? q - 1 : q) * N];

    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);

    uint16_t mid = (uint16_t)(prog_start + (uint32_t)(prog_end - prog_start) * (HSF - q) / HSF);

    if (q <= HSF)
    {
        if (q == HSF)
        {
            uxmss_leaf(sk_seed, hash_ctx, adrs, HSF + 1, out, leaf_cache, NULL);
        }
        else
        {

            uxmss_treehash(sk_seed, hash_ctx, adrs, q, out, cb, cb_ud, prog_start, mid, leaf_cache, NULL);
        }
        if (cb) cb((uint16_t)(mid + (uint32_t)(prog_end - mid) * 1 / q), cb_ud);

        // Entries are contiguous, so the pool writes straight into 'out + N'.
        if (q > 1)
        {
            uxmss_compute_leaves(sk_seed, hash_ctx, adrs, q - 1, q - 1, out + N, leaf_cache, NULL,
                                cb, cb_ud, mid, prog_end);
        }
        if (cb) cb(prog_end, cb_ud);
    }
    else {
        uxmss_compute_leaves(sk_seed, hash_ctx, adrs, HSF, HSF, out, leaf_cache, NULL,
                            cb, cb_ud, prog_start, prog_end);
        if (cb) cb(prog_end, cb_ud);
    }
}

void uxmss_pk_from_sig(const uint8_t* wots_sig, const uint8_t* auth, const uint8_t* message, uint32_t message_len, const uint8_t* pk_root, SHA256_CTX* hash_ctx, uint8_t* adrs, uint32_t q, uint32_t swn, uint8_t* out)
{
    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);
    wots_pk_from_sig(wots_sig, message, message_len, pk_root, hash_ctx, adrs, q, 1, 0, swn, out);

    setTypeAndClear(adrs, SF_TREE);
    if (q <= HSF) 
    {
        setTreeHeight(adrs, HSF - (q - 1));
        setTreeIndex(adrs, 0);

        SHA256_CTX ctx;
        mbedtls_sha256_init(&ctx);
        mbedtls_sha256_clone(&ctx, hash_ctx);

        sha256_add_to_ctx(&ctx, adrs, 32);
        sha256_add_to_ctx(&ctx, out, N);
        sha256_add_to_ctx(&ctx, auth, N);

        sha256_finalize(&ctx, out);

        for (uint32_t i = 1; i < q; i++)
        {
            setTreeHeight(adrs, HSF - (q - 1 - i));
            setTreeIndex(adrs, 0);

            ctx = *hash_ctx;
            sha256_add_to_ctx(&ctx, adrs, 32);
            sha256_add_to_ctx(&ctx, auth + N*i, N);
            sha256_add_to_ctx(&ctx, out, N);

            sha256_finalize(&ctx, out);
        }
    }
    else 
    {
        for (uint32_t i = 0; i < HSF; i++)
        {
            setTreeHeight(adrs, i + 1);
            setTreeIndex(adrs, 0);

            SHA256_CTX ctx;
            mbedtls_sha256_init(&ctx);
            mbedtls_sha256_clone(&ctx, hash_ctx);

            sha256_add_to_ctx(&ctx, adrs, 32);
            sha256_add_to_ctx(&ctx, auth + N*i, N);
            sha256_add_to_ctx(&ctx, out, N);

            sha256_finalize(&ctx, out);
        }
    }
}

void uxmss_sign(const uint8_t* message, uint32_t message_len, const uint8_t* sk_seed, const uint8_t* sk_prf, const uint8_t* pk_seed, const uint8_t* pk_root, SHA256_CTX *hash_ctx, uint8_t* adrs, uint32_t q, uint32_t swn, uint8_t* out)
{
    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);

    wots_sign(message, message_len, sk_seed, sk_prf, pk_seed, pk_root, hash_ctx, adrs, q, 1, 0, swn, out, NULL, NULL, 0, 0);
    uxmss_auth_path(sk_seed, hash_ctx, adrs, q, out + WOTS_SIGN_LEN, NULL, NULL, 0, 0, NULL);
}

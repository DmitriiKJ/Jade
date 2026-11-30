#include "shr_xmss.h"
#include "shr_pool.h"

typedef struct {
    const uint8_t* sk_seed;
    const shr_sha_ctx* base;
    const uint8_t* adrs;
    uint8_t* leaves;
} shr_xmss_leaf_job_t;

static void shr_xmss_leaf_job(void* arg, const uint32_t pos)
{
    const shr_xmss_leaf_job_t* job = (const shr_xmss_leaf_job_t*)arg;
    uint8_t adrs[SHR_ADRS_SIZE];
    memcpy(adrs, job->adrs, SHR_ADRS_SIZE);
    shr_adrs_set_w1(adrs, pos);
    shr_wots_tw_pk_gen(job->sk_seed, job->base, adrs, job->leaves + (size_t)pos * SHR_N);
}

static void shr_xmss_leaves(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* adrs, uint8_t* leaves,
    const uint8_t* leaf_cache, shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start,
    const uint16_t prog_end)
{
    if (leaf_cache) {
        memcpy(leaves, leaf_cache, SHR_SL_CACHE_SIZE);
        if (cb) {
            cb(prog_end, cb_ud);
        }
        return;
    }

    shr_xmss_leaf_job_t job = { .sk_seed = sk_seed, .base = base, .adrs = adrs, .leaves = leaves };
    shr_parallel_for(SHR_XMSS_LEAF_COUNT, shr_xmss_leaf_job, &job, cb, cb_ud, prog_start, prog_end);
}

static void shr_xmss_reduce(
    const shr_sha_ctx* base, uint8_t* adrs, uint8_t* nodes, const uint32_t keypair_index, uint8_t* auth)
{
    shr_adrs_set_type(adrs, SHR_SL_XMSS_TREE);
    shr_adrs_set_w1(adrs, 0);

    uint32_t count = SHR_XMSS_LEAF_COUNT;
    for (uint32_t level = 0; level < SHR_XMSS_HEIGHT; level++) {
        if (auth) {
            memcpy(auth + (size_t)level * SHR_N, nodes + (size_t)((keypair_index >> level) ^ 1) * SHR_N, SHR_N);
        }

        count >>= 1;
        shr_adrs_set_w2(adrs, level + 1);
        for (uint32_t i = 0; i < count; i++) {
            shr_adrs_set_w3(adrs, i);
            shr_thash(base, adrs, nodes + (size_t)(2 * i) * SHR_N, 2 * SHR_N, nodes + (size_t)i * SHR_N);
        }
    }
}

void shr_xmss_root(const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out,
    uint8_t* leaf_capture, shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start, const uint16_t prog_end)
{
    uint8_t* nodes = shr_alloc(SHR_SL_CACHE_SIZE);

    shr_xmss_leaves(sk_seed, base, adrs, nodes, NULL, cb, cb_ud, prog_start, prog_end);
    if (leaf_capture) {
        memcpy(leaf_capture, nodes, SHR_SL_CACHE_SIZE);
    }

    shr_xmss_reduce(base, adrs, nodes, 0, NULL);
    memcpy(out, nodes, SHR_N);
    shr_free(nodes);
}

static void shr_xmss_sign(const uint8_t* message, const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs,
    const uint32_t keypair_index, uint8_t* out, const uint8_t* leaf_cache, shrincs_progress_cb cb, void* cb_ud,
    const uint16_t prog_start, const uint16_t prog_end)
{
    uint8_t tree_adrs[SHR_ADRS_SIZE];
    memcpy(tree_adrs, adrs, SHR_ADRS_SIZE);

    shr_adrs_set_w1(adrs, keypair_index);
    shr_wots_tw_sign(message, sk_seed, base, adrs, out);

    uint8_t* nodes = shr_alloc(SHR_SL_CACHE_SIZE);
    shr_xmss_leaves(sk_seed, base, tree_adrs, nodes, leaf_cache, cb, cb_ud, prog_start, prog_end);
    shr_xmss_reduce(base, tree_adrs, nodes, keypair_index, out + SHR_WOTS_TW_CHAINS_SIZE);
    shr_free(nodes);
}

static void shr_xmss_pk_from_sig(const uint8_t* sig, const uint8_t* message, const shr_sha_ctx* base, uint8_t* adrs,
    const uint32_t keypair_index, uint8_t* out)
{
    uint8_t nodes[2 * SHR_N];
    const uint8_t* auth = sig + SHR_WOTS_TW_CHAINS_SIZE;

    shr_adrs_set_w1(adrs, keypair_index);
    shr_wots_tw_pk_from_sig(sig, message, base, adrs, out);

    shr_adrs_set_type(adrs, SHR_SL_XMSS_TREE);
    shr_adrs_set_w1(adrs, 0);

    for (uint32_t i = 0; i < SHR_XMSS_HEIGHT; i++) {
        shr_adrs_set_w2(adrs, i + 1);
        shr_adrs_set_w3(adrs, keypair_index >> (i + 1));

        if ((keypair_index >> i) & 1) {
            memcpy(nodes, auth + (size_t)i * SHR_N, SHR_N);
            memcpy(nodes + SHR_N, out, SHR_N);
        } else {
            memcpy(nodes, out, SHR_N);
            memcpy(nodes + SHR_N, auth + (size_t)i * SHR_N, SHR_N);
        }
        shr_thash(base, adrs, nodes, sizeof(nodes), out);
    }
}

void shr_ht_sign(const uint8_t* message, const uint8_t* sk_seed, const shr_sha_ctx* base, uint64_t tree_index,
    uint32_t leaf_index, uint8_t* out, const uint8_t* top_leaves, shrincs_progress_cb cb, void* cb_ud,
    const uint16_t prog_start, const uint16_t prog_end)
{
    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    uint8_t node[SHR_N];
    const uint32_t span = (uint32_t)(prog_end - prog_start);

    memcpy(node, message, SHR_N);

    for (uint32_t layer = 0; layer < SHR_LAYER_COUNT; layer++) {
        uint8_t* layer_sig = out + (size_t)layer * SHR_XMSS_SIG_SIZE;

        const uint8_t* leaf_cache = layer == SHR_LAYER_COUNT - 1 ? top_leaves : NULL;

        shr_adrs_set_layer(adrs, (uint8_t)layer);
        shr_adrs_set_tree(adrs, tree_index);
        shr_xmss_sign(node, sk_seed, base, adrs, leaf_index, layer_sig, leaf_cache, cb, cb_ud,
            (uint16_t)(prog_start + span * layer / SHR_LAYER_COUNT),
            (uint16_t)(prog_start + span * (layer + 1) / SHR_LAYER_COUNT));

        if (layer < SHR_LAYER_COUNT - 1) {
            shr_xmss_pk_from_sig(layer_sig, node, base, adrs, leaf_index, node);
            leaf_index = (uint32_t)(tree_index & (SHR_XMSS_LEAF_COUNT - 1));
            tree_index >>= SHR_XMSS_HEIGHT;
        }
    }
}

bool shr_ht_verify(const uint8_t* sig, const uint8_t* message, const shr_sha_ctx* base, uint64_t tree_index,
    uint32_t leaf_index, const uint8_t* sl_root)
{
    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    uint8_t node[SHR_N];

    memcpy(node, message, SHR_N);

    for (uint32_t layer = 0; layer < SHR_LAYER_COUNT; layer++) {
        shr_adrs_set_layer(adrs, (uint8_t)layer);
        shr_adrs_set_tree(adrs, tree_index);
        shr_xmss_pk_from_sig(sig + (size_t)layer * SHR_XMSS_SIG_SIZE, node, base, adrs, leaf_index, node);

        leaf_index = (uint32_t)(tree_index & (SHR_XMSS_LEAF_COUNT - 1));
        tree_index >>= SHR_XMSS_HEIGHT;
    }

    return memcmp(node, sl_root, SHR_N) == 0;
}

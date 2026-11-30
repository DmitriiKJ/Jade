#include "shr_fxmss.h"
#include "shr_bds.h"
#include "shr_pool.h"

#define SHR_BXMSS_LEAF_BLOCK 512u
#define SHR_BXMSS_MAX_LEVELS 32u

#define SHR_UXMSS_NO_SLOT UINT32_MAX

static uint64_t shr_shift_right(const uint64_t value, const uint32_t bits) { return bits >= 64 ? 0 : value >> bits; }

void shr_fxmss_leaf(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure,
    const uint32_t leaf_depth, const uint64_t leaf_index, uint8_t* out)
{
    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    shr_adrs_set_layer(adrs, (uint8_t)(SHR_FXMSS_HEIGHT - leaf_depth));
    shr_adrs_set_tree(adrs, leaf_index);
    shr_wots_c_pk_gen(sk_seed, base, adrs, structure, out);
}

void shr_fxmss_parent(const shr_sha_ctx* base, const uint32_t parent_depth, const uint64_t parent_index,
    const uint8_t* children, uint8_t* out)
{
    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    shr_adrs_set_layer(adrs, (uint8_t)(SHR_FXMSS_HEIGHT - parent_depth));
    shr_adrs_set_tree(adrs, parent_index);
    shr_adrs_set_type(adrs, SHR_SF_FXMSS_TREE);
    shr_thash(base, adrs, children, 2 * SHR_N, out);
}

bool shr_fxmss_structure_valid(const uint8_t* structure)
{
    return structure[0] == SHR_FXMSS_SHAPE_UNBALANCED || structure[0] == SHR_FXMSS_SHAPE_BALANCED;
}

size_t shr_fxmss_cache_size(const uint8_t* structure)
{
    const uint32_t tree_depth = structure[1];

    if (!shr_fxmss_structure_valid(structure) || tree_depth == 0) {
        return 0;
    }
    if (structure[0] == SHR_FXMSS_SHAPE_UNBALANCED) {
        return ((size_t)tree_depth + 1) * SHR_N;
    }
    return tree_depth == 1 ? 2 * SHR_N : shr_bds_state_size(tree_depth);
}

bool shr_fxmss_cache_is_stateful(const uint8_t* structure)
{
    return structure[0] == SHR_FXMSS_SHAPE_BALANCED && shr_bds_state_size(structure[1]) != 0;
}

uint64_t shr_fxmss_cache_next_leaf(const uint8_t* cache) { return shr_bds_next_leaf(cache); }

typedef struct {
    const uint8_t* sk_seed;
    const shr_sha_ctx* base;
    const uint8_t* structure;
    uint8_t* leaves;
    uint32_t skip_slot;
    uint64_t first_leaf;
} shr_fxmss_leaf_job_t;

static void shr_uxmss_leaf_job(void* arg, const uint32_t slot)
{
    const shr_fxmss_leaf_job_t* job = (const shr_fxmss_leaf_job_t*)arg;
    const uint32_t tree_depth = job->structure[1];

    if (slot == job->skip_slot) {
        return;
    }

    uint8_t* out = job->leaves + (size_t)slot * SHR_N;
    if (slot < tree_depth) {
        shr_fxmss_leaf(job->sk_seed, job->base, job->structure, slot + 1, 1, out);
    } else {
        shr_fxmss_leaf(job->sk_seed, job->base, job->structure, tree_depth, 0, out);
    }
}

static void shr_bxmss_leaf_job(void* arg, const uint32_t pos)
{
    const shr_fxmss_leaf_job_t* job = (const shr_fxmss_leaf_job_t*)arg;
    shr_fxmss_leaf(job->sk_seed, job->base, job->structure, job->structure[1], job->first_leaf + pos,
        job->leaves + (size_t)pos * SHR_N);
}

void shr_bxmss_leaves(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure,
    const uint64_t first_leaf, const uint32_t count, uint8_t* out, shrincs_progress_cb cb, void* cb_ud,
    const uint16_t prog_start, const uint16_t prog_end)
{
    shr_fxmss_leaf_job_t job = {
        .sk_seed = sk_seed, .base = base, .structure = structure, .leaves = out, .first_leaf = first_leaf
    };
    shr_parallel_for(count, shr_bxmss_leaf_job, &job, cb, cb_ud, prog_start, prog_end);
}

static uint32_t shr_uxmss_leaf_slot(const uint32_t tree_depth, const uint64_t node_index, const uint32_t node_depth)
{
    if (node_index == 1 && node_depth >= 1 && node_depth <= tree_depth) {
        return node_depth - 1;
    }
    if (node_index == 0 && node_depth == tree_depth) {
        return tree_depth;
    }
    return SHR_UXMSS_NO_SLOT;
}

static void shr_uxmss_leaves(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure,
    uint8_t* leaves, const uint32_t skip_slot, shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start,
    const uint16_t prog_end)
{
    shr_fxmss_leaf_job_t job = {
        .sk_seed = sk_seed, .base = base, .structure = structure, .leaves = leaves, .skip_slot = skip_slot
    };
    shr_parallel_for((uint32_t)structure[1] + 1, shr_uxmss_leaf_job, &job, cb, cb_ud, prog_start, prog_end);
}

static void shr_uxmss_spine_node(
    const shr_sha_ctx* base, const uint32_t tree_depth, const uint32_t node_depth, const uint8_t* leaves, uint8_t* out)
{
    uint8_t children[2 * SHR_N];
    uint8_t node[SHR_N];

    memcpy(node, leaves + (size_t)tree_depth * SHR_N, SHR_N);
    for (uint32_t depth = tree_depth; depth > node_depth; depth--) {
        memcpy(children, node, SHR_N);
        memcpy(children + SHR_N, leaves + (size_t)(depth - 1) * SHR_N, SHR_N);
        shr_fxmss_parent(base, depth - 1, 0, children, node);
    }
    memcpy(out, node, SHR_N);
}

static bool shr_bxmss_subtree(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure,
    const uint64_t root_index, const uint32_t root_depth, const uint8_t* leaf_cache, uint8_t* out,
    shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start, const uint16_t prog_end)
{
    const uint32_t tree_depth = structure[1];
    const uint32_t tree_levels = tree_depth - root_depth;
    if (tree_levels > SHR_BXMSS_MAX_LEVELS) {
        return false;
    }

    const uint64_t leaf_count = UINT64_C(1) << tree_levels;
    const uint64_t first_leaf = root_index << tree_levels;

    uint8_t stack[(SHR_BXMSS_MAX_LEVELS + 1) * SHR_N];
    uint8_t levels[SHR_BXMSS_MAX_LEVELS + 1];
    uint32_t depth = 0;

    const uint32_t block_max = leaf_count < SHR_BXMSS_LEAF_BLOCK ? (uint32_t)leaf_count : SHR_BXMSS_LEAF_BLOCK;
    uint8_t* block = leaf_cache ? NULL : shr_alloc((size_t)block_max * SHR_N);
    const uint32_t span = (uint32_t)(prog_end - prog_start);

    for (uint64_t start = 0; start < leaf_count; start += block_max) {
        const uint64_t remaining = leaf_count - start;
        const uint32_t block_count = remaining < block_max ? (uint32_t)remaining : block_max;
        const uint8_t* leaves;

        if (leaf_cache) {
            leaves = leaf_cache + (size_t)(first_leaf + start) * SHR_N;
        } else {
            shr_bxmss_leaves(sk_seed, base, structure, first_leaf + start, block_count, block, cb, cb_ud,
                (uint16_t)(prog_start + (uint64_t)span * start / leaf_count),
                (uint16_t)(prog_start + (uint64_t)span * (start + block_count) / leaf_count));
            leaves = block;
        }

        for (uint32_t b = 0; b < block_count; b++) {
            const uint64_t leaf = first_leaf + start + b;

            memcpy(stack + (size_t)depth * SHR_N, leaves + (size_t)b * SHR_N, SHR_N);
            levels[depth++] = 0;

            while (depth > 1 && levels[depth - 1] == levels[depth - 2]) {
                const uint32_t level = (uint32_t)levels[depth - 1] + 1;
                uint8_t* pair = stack + (size_t)(depth - 2) * SHR_N;

                shr_fxmss_parent(base, tree_depth - level, leaf >> level, pair, pair);
                levels[depth - 2] = (uint8_t)level;
                depth--;
            }
        }
    }

    if (block) {
        shr_free(block);
    }
    memcpy(out, stack, SHR_N);
    return true;
}

bool shr_fxmss_root(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint8_t* structure, uint8_t* out_root,
    uint8_t* cache_capture, shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start, const uint16_t prog_end)
{
    if (!shr_fxmss_structure_valid(structure)) {
        return false;
    }

    const uint32_t tree_depth = structure[1];
    const size_t cache_size = shr_fxmss_cache_size(structure);
    if (!cache_size) {
        cache_capture = NULL;
    }

    if (structure[0] == SHR_FXMSS_SHAPE_UNBALANCED) {
        uint8_t* leaves = cache_capture ? cache_capture : shr_alloc(((size_t)tree_depth + 1) * SHR_N);

        shr_uxmss_leaves(sk_seed, base, structure, leaves, SHR_UXMSS_NO_SLOT, cb, cb_ud, prog_start, prog_end);
        shr_uxmss_spine_node(base, tree_depth, 0, leaves, out_root);

        if (!cache_capture) {
            shr_free(leaves);
        }
        return true;
    }

    if (cache_capture && shr_fxmss_cache_is_stateful(structure)) {
        return shr_bds_init(sk_seed, base, tree_depth, cache_capture, out_root, cb, cb_ud, prog_start, prog_end);
    }

    if (cache_capture) {
        shr_bxmss_leaves(sk_seed, base, structure, 0, 1u << tree_depth, cache_capture, cb, cb_ud, prog_start, prog_end);
        return shr_bxmss_subtree(sk_seed, base, structure, 0, 0, cache_capture, out_root, NULL, NULL, 0, 0);
    }

    return shr_bxmss_subtree(sk_seed, base, structure, 0, 0, NULL, out_root, cb, cb_ud, prog_start, prog_end);
}

bool shr_fxmss_sign(const uint8_t* digest, const uint8_t* sk_seed, const shr_sha_ctx* base, const uint64_t leaf_index,
    const uint32_t leaf_height, const uint8_t* structure, uint8_t* cache, uint8_t* out, shrincs_progress_cb cb,
    void* cb_ud, const uint16_t prog_start, const uint16_t prog_end)
{
    if (!shr_fxmss_structure_valid(structure) || leaf_height > SHR_FXMSS_HEIGHT) {
        return false;
    }

    const bool balanced = structure[0] == SHR_FXMSS_SHAPE_BALANCED;
    const uint32_t tree_depth = structure[1];
    const uint32_t leaf_depth = SHR_FXMSS_HEIGHT - leaf_height;

    if (balanced ? leaf_depth != tree_depth : (leaf_index != 1 && leaf_depth != tree_depth)) {
        return false;
    }
    if (!balanced && shr_uxmss_leaf_slot(tree_depth, leaf_index, leaf_depth) == SHR_UXMSS_NO_SLOT) {
        return false;
    }
    if (!shr_fxmss_cache_size(structure)) {
        cache = NULL;
    }

    const bool use_bds = cache && shr_fxmss_cache_is_stateful(structure);
    if (use_bds && shr_bds_next_leaf(cache) != leaf_index) {
        return false;
    }
    const uint8_t* leaf_cache = use_bds ? NULL : cache;

    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    shr_adrs_set_layer(adrs, (uint8_t)leaf_height);
    shr_adrs_set_tree(adrs, leaf_index);
    if (!shr_wots_c_sign(digest, sk_seed, base, adrs, structure, out)) {
        return false;
    }

    uint8_t* auth = out + SHR_WOTS_C_SIG_SIZE;

    if (use_bds) {
        if (!shr_bds_auth_path(cache, tree_depth, leaf_index, auth)
            || !shr_bds_advance(sk_seed, base, tree_depth, cache)) {
            return false;
        }
        if (cb) {
            cb(prog_end, cb_ud);
        }
        return true;
    }

    if (balanced) {
        const uint32_t span = (uint32_t)(prog_end - prog_start);
        for (uint32_t i = 0; i < leaf_depth; i++) {
            const uint64_t sibling_index = shr_shift_right(leaf_index, i) ^ 1;
            const uint16_t from = (uint16_t)(prog_start + (i ? shr_shift_right(span, leaf_depth - i) : 0));
            const uint16_t to = (uint16_t)(prog_start + shr_shift_right(span, leaf_depth - i - 1));

            if (!shr_bxmss_subtree(sk_seed, base, structure, sibling_index, leaf_depth - i, leaf_cache,
                    auth + (size_t)i * SHR_N, cb, cb_ud, from, to)) {
                return false;
            }
        }
        if (cb) {
            cb(prog_end, cb_ud);
        }
        return true;
    }

    const uint32_t own_slot = shr_uxmss_leaf_slot(tree_depth, leaf_index, leaf_depth);
    const uint8_t* leaves = leaf_cache;
    uint8_t* computed = NULL;

    if (!leaves) {
        computed = shr_alloc(((size_t)tree_depth + 1) * SHR_N);
        shr_uxmss_leaves(sk_seed, base, structure, computed, own_slot, cb, cb_ud, prog_start, prog_end);
        leaves = computed;
    }

    bool ok = true;
    for (uint32_t i = 0; i < leaf_depth && ok; i++) {
        const uint64_t sibling_index = shr_shift_right(leaf_index, i) ^ 1;
        const uint32_t sibling_depth = leaf_depth - i;
        const uint32_t slot = shr_uxmss_leaf_slot(tree_depth, sibling_index, sibling_depth);

        if (slot != SHR_UXMSS_NO_SLOT) {
            memcpy(auth + (size_t)i * SHR_N, leaves + (size_t)slot * SHR_N, SHR_N);
        } else if (sibling_index == 0) {
            shr_uxmss_spine_node(base, tree_depth, sibling_depth, leaves, auth + (size_t)i * SHR_N);
        } else {
            ok = false;
        }
    }

    if (computed) {
        shr_free(computed);
    }
    if (ok && cb) {
        cb(prog_end, cb_ud);
    }
    return ok;
}

bool shr_fxmss_pk_from_sig(const uint8_t* sig, const size_t sig_len, const uint8_t* digest, const shr_sha_ctx* base,
    const uint64_t leaf_index, uint8_t* out)
{
    if (sig_len < SHR_WOTS_C_SIG_SIZE || (sig_len - SHR_WOTS_C_SIG_SIZE) % SHR_N) {
        return false;
    }

    const uint32_t leaf_depth = (uint32_t)((sig_len - SHR_WOTS_C_SIG_SIZE) / SHR_N);
    if (leaf_depth > SHR_FXMSS_HEIGHT || (leaf_depth < 64 && leaf_index >= (UINT64_C(1) << leaf_depth))) {
        return false;
    }

    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    shr_adrs_set_layer(adrs, (uint8_t)(SHR_FXMSS_HEIGHT - leaf_depth));
    shr_adrs_set_tree(adrs, leaf_index);
    if (!shr_wots_c_pk_from_sig(sig, digest, base, adrs, out)) {
        return false;
    }

    const uint8_t* auth = sig + SHR_WOTS_C_SIG_SIZE;
    uint8_t children[2 * SHR_N];

    for (uint32_t i = 0; i < leaf_depth; i++) {
        const uint8_t* sibling = auth + (size_t)i * SHR_N;

        if (shr_shift_right(leaf_index, i) & 1) {
            memcpy(children, sibling, SHR_N);
            memcpy(children + SHR_N, out, SHR_N);
        } else {
            memcpy(children, out, SHR_N);
            memcpy(children + SHR_N, sibling, SHR_N);
        }
        shr_fxmss_parent(base, leaf_depth - i - 1, shr_shift_right(leaf_index, i + 1), children, out);
    }

    return true;
}

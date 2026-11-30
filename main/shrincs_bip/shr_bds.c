#include "shr_bds.h"
#include "shr_fxmss.h"
#include "shr_pool.h"

#define SHR_BDS_OFF_NEXT_LEAF 0u
#define SHR_BDS_OFF_STACKOFFSET 4u
#define SHR_BDS_OFF_STACKLEVELS 8u

#define SHR_BDS_TH_NEXT_IDX 0u
#define SHR_BDS_TH_STACKUSAGE 4u
#define SHR_BDS_TH_COMPLETED 8u
#define SHR_BDS_TH_NODE 9u
#define SHR_BDS_TH_ENTRY (SHR_BDS_TH_NODE + SHR_N)

#define SHR_BDS_LEAF_BLOCK 512u

typedef struct {
    uint32_t depth;
    uint32_t k;
    size_t stack;
    size_t auth;
    size_t keep;
    size_t retain;
    size_t treehash;
    size_t total;
} shr_bds_layout_t;

static bool shr_bds_layout(const uint32_t tree_depth, shr_bds_layout_t* out)
{
    if (tree_depth < SHR_BDS_DEPTH_MIN || tree_depth > SHR_BDS_DEPTH_MAX) {
        return false;
    }

    out->depth = tree_depth;
    out->k = (tree_depth & 1) ? 3 : 2;

    const size_t retain_count = ((size_t)1 << out->k) - out->k - 1;

    out->stack = SHR_BDS_OFF_STACKLEVELS + (size_t)tree_depth + 1;
    out->auth = out->stack + ((size_t)tree_depth + 1) * SHR_N;
    out->keep = out->auth + (size_t)tree_depth * SHR_N;
    out->retain = out->keep + ((size_t)tree_depth >> 1) * SHR_N;
    out->treehash = out->retain + retain_count * SHR_N;
    out->total = out->treehash + (size_t)(tree_depth - out->k) * SHR_BDS_TH_ENTRY;
    return true;
}

size_t shr_bds_state_size(const uint32_t tree_depth)
{
    shr_bds_layout_t l;
    return shr_bds_layout(tree_depth, &l) ? l.total : 0;
}

static uint32_t shr_bds_get_u32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void shr_bds_leaf(
    const uint8_t* sk_seed, const shr_sha_ctx* base, const uint32_t tree_depth, const uint64_t index, uint8_t* out)
{
    const uint8_t structure[2] = { SHR_FXMSS_SHAPE_BALANCED, (uint8_t)tree_depth };
    shr_fxmss_leaf(sk_seed, base, structure, tree_depth, index, out);
}

static void shr_bds_hash_pair(const shr_sha_ctx* base, const uint32_t tree_depth, const uint32_t child_level,
    const uint64_t parent_index, const uint8_t* in, uint8_t* out)
{
    shr_fxmss_parent(base, tree_depth - child_level - 1, parent_index, in, out);
}

static size_t shr_bds_retain_slot(const uint32_t tree_depth, const uint32_t node_level, const uint64_t node_index)
{
    const int64_t offset = ((int64_t)1 << (tree_depth - 1 - node_level)) + (int64_t)node_level - (int64_t)tree_depth;
    const int64_t row = (int64_t)((node_index - 3) >> 1);
    return (size_t)(offset + row);
}

static void shr_bds_treehash_init(const uint8_t* sk_seed, const shr_sha_ctx* base, const shr_bds_layout_t* l,
    uint8_t* state, uint8_t* out_root, shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start,
    const uint16_t prog_end)
{
    uint8_t* levels = state + SHR_BDS_OFF_STACKLEVELS;
    uint8_t* stack = state + l->stack;
    uint8_t* auth = state + l->auth;
    uint8_t* retain = state + l->retain;

    for (uint32_t i = 0; i < l->depth - l->k; i++) {
        uint8_t* th = state + l->treehash + (size_t)i * SHR_BDS_TH_ENTRY;
        shr_put_be32(th + SHR_BDS_TH_NEXT_IDX, 0);
        shr_put_be32(th + SHR_BDS_TH_STACKUSAGE, 0);
        th[SHR_BDS_TH_COMPLETED] = 1;
    }

    const uint8_t structure[2] = { SHR_FXMSS_SHAPE_BALANCED, (uint8_t)l->depth };
    const uint64_t leaf_count = UINT64_C(1) << l->depth;
    const uint32_t block_max = leaf_count < SHR_BDS_LEAF_BLOCK ? (uint32_t)leaf_count : SHR_BDS_LEAF_BLOCK;
    const uint32_t span = (uint32_t)(prog_end - prog_start);
    uint8_t* block = shr_alloc((size_t)block_max * SHR_N);
    uint32_t stackoffset = 0;

    for (uint64_t start = 0; start < leaf_count; start += block_max) {
        const uint64_t remaining = leaf_count - start;
        const uint32_t block_count = remaining < block_max ? (uint32_t)remaining : block_max;

        shr_bxmss_leaves(sk_seed, base, structure, start, block_count, block, cb, cb_ud,
            (uint16_t)(prog_start + (uint64_t)span * start / leaf_count),
            (uint16_t)(prog_start + (uint64_t)span * (start + block_count) / leaf_count));

        for (uint32_t b = 0; b < block_count; b++) {
            const uint64_t idx = start + b;

            memcpy(stack + (size_t)stackoffset * SHR_N, block + (size_t)b * SHR_N, SHR_N);
            levels[stackoffset] = 0;
            stackoffset++;

            while (stackoffset > 1 && levels[stackoffset - 1] == levels[stackoffset - 2]) {
                const uint32_t node_level = levels[stackoffset - 1];
                const uint8_t* top = stack + (size_t)(stackoffset - 1) * SHR_N;
                const uint64_t node_index = idx >> node_level;

                if (node_index == 1) {
                    memcpy(auth + (size_t)node_level * SHR_N, top, SHR_N);
                } else if (node_level < l->depth - l->k) {
                    if (node_index == 3) {
                        memcpy(state + l->treehash + (size_t)node_level * SHR_BDS_TH_ENTRY + SHR_BDS_TH_NODE, top,
                            SHR_N);
                    }
                } else {
                    memcpy(retain + shr_bds_retain_slot(l->depth, node_level, node_index) * SHR_N, top, SHR_N);
                }

                uint8_t* pair = stack + (size_t)(stackoffset - 2) * SHR_N;
                shr_bds_hash_pair(base, l->depth, node_level, idx >> (node_level + 1), pair, pair);
                levels[stackoffset - 2]++;
                stackoffset--;
            }
        }
    }

    shr_free(block);
    memcpy(out_root, stack, SHR_N);
}

static void shr_bds_treehash_update(const uint8_t* sk_seed, const shr_sha_ctx* base, const shr_bds_layout_t* l,
    uint8_t* state, const uint32_t inst)
{
    uint8_t* th = state + l->treehash + (size_t)inst * SHR_BDS_TH_ENTRY;
    uint8_t* levels = state + SHR_BDS_OFF_STACKLEVELS;
    uint8_t* stack = state + l->stack;

    uint32_t stackoffset = shr_bds_get_u32(state + SHR_BDS_OFF_STACKOFFSET);
    uint32_t stackusage = shr_bds_get_u32(th + SHR_BDS_TH_STACKUSAGE);
    uint32_t next_idx = shr_bds_get_u32(th + SHR_BDS_TH_NEXT_IDX);

    uint8_t node[2 * SHR_N];
    uint32_t node_level = 0;

    shr_bds_leaf(sk_seed, base, l->depth, next_idx, node);

    while (stackusage > 0 && levels[stackoffset - 1] == node_level) {
        memcpy(node + SHR_N, node, SHR_N);
        memcpy(node, stack + (size_t)(stackoffset - 1) * SHR_N, SHR_N);

        shr_bds_hash_pair(base, l->depth, node_level, next_idx >> (node_level + 1), node, node);
        node_level++;
        stackusage--;
        stackoffset--;
    }

    if (node_level == inst) {
        memcpy(th + SHR_BDS_TH_NODE, node, SHR_N);
        th[SHR_BDS_TH_COMPLETED] = 1;
    } else {
        memcpy(stack + (size_t)stackoffset * SHR_N, node, SHR_N);
        levels[stackoffset] = (uint8_t)node_level;
        stackoffset++;
        stackusage++;
        next_idx++;
    }

    shr_put_be32(state + SHR_BDS_OFF_STACKOFFSET, stackoffset);
    shr_put_be32(th + SHR_BDS_TH_STACKUSAGE, stackusage);
    shr_put_be32(th + SHR_BDS_TH_NEXT_IDX, next_idx);
}

static uint32_t shr_bds_minheight_on_stack(const shr_bds_layout_t* l, const uint8_t* state, const uint32_t stackusage)
{
    const uint32_t stackoffset = shr_bds_get_u32(state + SHR_BDS_OFF_STACKOFFSET);
    const uint8_t* levels = state + SHR_BDS_OFF_STACKLEVELS;

    uint32_t lowest = l->depth;
    for (uint32_t i = 0; i < stackusage; i++) {
        if (levels[stackoffset - i - 1] < lowest) {
            lowest = levels[stackoffset - i - 1];
        }
    }
    return lowest;
}

static void shr_bds_treehash_rounds(const uint8_t* sk_seed, const shr_sha_ctx* base, const shr_bds_layout_t* l,
    uint8_t* state, const uint32_t updates)
{
    const uint32_t instances = l->depth - l->k;

    for (uint32_t j = 0; j < updates; j++) {
        uint32_t lowest = l->depth;
        uint32_t chosen = instances;

        for (uint32_t i = 0; i < instances; i++) {
            const uint8_t* th = state + l->treehash + (size_t)i * SHR_BDS_TH_ENTRY;
            const uint32_t stackusage = shr_bds_get_u32(th + SHR_BDS_TH_STACKUSAGE);

            uint32_t low;
            if (th[SHR_BDS_TH_COMPLETED]) {
                low = l->depth;
            } else if (stackusage == 0) {
                low = i;
            } else {
                low = shr_bds_minheight_on_stack(l, state, stackusage);
            }

            if (low < lowest) {
                chosen = i;
                lowest = low;
            }
        }

        if (chosen == instances) {
            break;
        }
        shr_bds_treehash_update(sk_seed, base, l, state, chosen);
    }
}

static void shr_bds_round(const uint8_t* sk_seed, const shr_sha_ctx* base, const shr_bds_layout_t* l, uint8_t* state,
    const uint64_t leaf_index)
{
    uint8_t* auth = state + l->auth;
    uint8_t* keep = state + l->keep;
    uint8_t* retain = state + l->retain;

    uint32_t tau = l->depth;
    for (uint32_t i = 0; i < l->depth; i++) {
        if (!((leaf_index >> i) & 1)) {
            tau = i;
            break;
        }
    }

    uint8_t buf[2 * SHR_N];
    if (tau > 0) {
        memcpy(buf, auth + (size_t)(tau - 1) * SHR_N, SHR_N);
        memcpy(buf + SHR_N, keep + (size_t)((tau - 1) >> 1) * SHR_N, SHR_N);
    }

    if (tau < l->depth - 1 && !((leaf_index >> (tau + 1)) & 1)) {
        memcpy(keep + (size_t)(tau >> 1) * SHR_N, auth + (size_t)tau * SHR_N, SHR_N);
    }

    if (tau == 0) {
        shr_bds_leaf(sk_seed, base, l->depth, leaf_index, auth);
        return;
    }

    shr_bds_hash_pair(base, l->depth, tau - 1, leaf_index >> tau, buf, auth + (size_t)tau * SHR_N);

    for (uint32_t i = 0; i < tau; i++) {
        if (i < l->depth - l->k) {
            memcpy(auth + (size_t)i * SHR_N, state + l->treehash + (size_t)i * SHR_BDS_TH_ENTRY + SHR_BDS_TH_NODE,
                SHR_N);
        } else {
            const size_t slot = shr_bds_retain_slot(l->depth, i, (leaf_index >> i) + 2);
            memcpy(auth + (size_t)i * SHR_N, retain + slot * SHR_N, SHR_N);
        }
    }

    const uint32_t limit = tau < l->depth - l->k ? tau : l->depth - l->k;
    for (uint32_t i = 0; i < limit; i++) {
        const uint64_t start = leaf_index + 1 + 3 * (UINT64_C(1) << i);
        if (start < (UINT64_C(1) << l->depth)) {
            uint8_t* th = state + l->treehash + (size_t)i * SHR_BDS_TH_ENTRY;
            shr_put_be32(th + SHR_BDS_TH_NEXT_IDX, (uint32_t)start);
            shr_put_be32(th + SHR_BDS_TH_STACKUSAGE, 0);
            th[SHR_BDS_TH_COMPLETED] = 0;
        }
    }
}

bool shr_bds_init(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint32_t tree_depth, uint8_t* state,
    uint8_t* out_root, shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start, const uint16_t prog_end)
{
    shr_bds_layout_t l;
    if (!shr_bds_layout(tree_depth, &l)) {
        return false;
    }

    memset(state, 0, l.total);
    shr_bds_treehash_init(sk_seed, base, &l, state, out_root, cb, cb_ud, prog_start, prog_end);

    shr_put_be32(state + SHR_BDS_OFF_NEXT_LEAF, 0);
    shr_put_be32(state + SHR_BDS_OFF_STACKOFFSET, 0);
    return true;
}

uint64_t shr_bds_next_leaf(const uint8_t* state) { return shr_bds_get_u32(state + SHR_BDS_OFF_NEXT_LEAF); }

bool shr_bds_auth_path(const uint8_t* state, const uint32_t tree_depth, const uint64_t leaf_index, uint8_t* out)
{
    shr_bds_layout_t l;
    if (!shr_bds_layout(tree_depth, &l)) {
        return false;
    }
    if (leaf_index >= (UINT64_C(1) << l.depth) || leaf_index != shr_bds_next_leaf(state)) {
        return false;
    }

    memcpy(out, state + l.auth, (size_t)l.depth * SHR_N);
    return true;
}

bool shr_bds_advance(const uint8_t* sk_seed, const shr_sha_ctx* base, const uint32_t tree_depth, uint8_t* state)
{
    shr_bds_layout_t l;
    if (!shr_bds_layout(tree_depth, &l)) {
        return false;
    }

    const uint64_t leaf_index = shr_bds_next_leaf(state);
    if (leaf_index >= (UINT64_C(1) << l.depth)) {
        return false;
    }

    if (leaf_index + 1 < (UINT64_C(1) << l.depth)) {
        shr_bds_round(sk_seed, base, &l, state, leaf_index);
        shr_bds_treehash_rounds(sk_seed, base, &l, state, (l.depth - l.k) >> 1);
    }

    shr_put_be32(state + SHR_BDS_OFF_NEXT_LEAF, (uint32_t)(leaf_index + 1));
    return true;
}

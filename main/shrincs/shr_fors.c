#include "shr_fors.h"
#include "shr_pool.h"

static void shr_fors_sk_gen(
    const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, const uint32_t node_index, uint8_t* out)
{
    shr_adrs_set_type(adrs, SHR_SL_FORS_PRF);
    shr_adrs_set_w2(adrs, 0);
    shr_adrs_set_w3(adrs, node_index);
    shr_thash(base, adrs, sk_seed, SHR_N, out);
}

static void shr_fors_node(const uint8_t* sk_seed, const shr_sha_ctx* base, uint8_t* adrs, const uint32_t node_index,
    const uint32_t node_height, uint8_t* out)
{
    uint8_t stack[(SHR_FORS_HEIGHT + 1) * SHR_N];
    uint8_t levels[SHR_FORS_HEIGHT + 1];
    uint32_t depth = 0;

    const uint32_t first = node_index << node_height;
    const uint32_t count = 1u << node_height;

    for (uint32_t i = 0; i < count; i++) {
        const uint32_t leaf = first + i;
        uint8_t* top = stack + (size_t)depth * SHR_N;

        shr_fors_sk_gen(sk_seed, base, adrs, leaf, top);
        shr_adrs_set_type(adrs, SHR_SL_FORS_TREE);
        shr_adrs_set_w2(adrs, 0);
        shr_adrs_set_w3(adrs, leaf);
        shr_thash(base, adrs, top, SHR_N, top);
        levels[depth++] = 0;

        while (depth > 1 && levels[depth - 1] == levels[depth - 2]) {
            const uint32_t level = (uint32_t)levels[depth - 1] + 1;
            uint8_t* pair = stack + (size_t)(depth - 2) * SHR_N;

            shr_adrs_set_w2(adrs, level);
            shr_adrs_set_w3(adrs, leaf >> level);
            shr_thash(base, adrs, pair, 2 * SHR_N, pair);
            levels[depth - 2] = (uint8_t)level;
            depth--;
        }
    }

    memcpy(out, stack, SHR_N);
}

typedef struct {
    const uint8_t* sk_seed;
    const shr_sha_ctx* base;
    const uint8_t* adrs;
    const uint32_t* indexes;
    uint8_t* out;
} shr_fors_job_t;

static void shr_fors_tree_job(void* arg, const uint32_t tree)
{
    const shr_fors_job_t* job = (const shr_fors_job_t*)arg;
    uint8_t adrs[SHR_ADRS_SIZE];
    memcpy(adrs, job->adrs, SHR_ADRS_SIZE);

    uint8_t* sig = job->out + (size_t)tree * (SHR_FORS_HEIGHT + 1) * SHR_N;
    const uint32_t index = job->indexes[tree];

    shr_fors_sk_gen(job->sk_seed, job->base, adrs, (tree << SHR_FORS_HEIGHT) + index, sig);

    for (uint32_t j = 0; j < SHR_FORS_HEIGHT; j++) {
        const uint32_t sibling = (tree << (SHR_FORS_HEIGHT - j)) + ((index >> j) ^ 1);
        shr_fors_node(job->sk_seed, job->base, adrs, sibling, j, sig + (size_t)(j + 1) * SHR_N);
    }
}

void shr_fors_sign(const uint8_t* sk_seed, const uint8_t* digest, const shr_sha_ctx* base, const uint8_t* adrs,
    uint8_t* out, shrincs_progress_cb cb, void* cb_ud, const uint16_t prog_start, const uint16_t prog_end)
{
    uint32_t indexes[SHR_FORS_COUNT];
    shr_base_2b(digest, SHR_FORS_HEIGHT, SHR_FORS_COUNT, indexes);

    shr_fors_job_t job = { .sk_seed = sk_seed, .base = base, .adrs = adrs, .indexes = indexes, .out = out };
    shr_parallel_for(SHR_FORS_COUNT, shr_fors_tree_job, &job, cb, cb_ud, prog_start, prog_end);
}

void shr_fors_pk_from_sig(
    const uint8_t* sig, const uint8_t* digest, const shr_sha_ctx* base, uint8_t* adrs, uint8_t* out)
{
    uint32_t indexes[SHR_FORS_COUNT];
    uint8_t roots[SHR_FORS_COUNT * SHR_N];
    uint8_t nodes[2 * SHR_N];
    uint8_t node[SHR_N];

    shr_base_2b(digest, SHR_FORS_HEIGHT, SHR_FORS_COUNT, indexes);

    for (uint32_t i = 0; i < SHR_FORS_COUNT; i++) {
        const uint8_t* tree_sig = sig + (size_t)i * (SHR_FORS_HEIGHT + 1) * SHR_N;
        const uint32_t tree_index = (i << SHR_FORS_HEIGHT) + indexes[i];

        shr_adrs_set_type(adrs, SHR_SL_FORS_TREE);
        shr_adrs_set_w2(adrs, 0);
        shr_adrs_set_w3(adrs, tree_index);
        shr_thash(base, adrs, tree_sig, SHR_N, node);

        for (uint32_t j = 0; j < SHR_FORS_HEIGHT; j++) {
            const uint8_t* sibling = tree_sig + (size_t)(j + 1) * SHR_N;

            shr_adrs_set_w2(adrs, j + 1);
            shr_adrs_set_w3(adrs, tree_index >> (j + 1));

            if ((indexes[i] >> j) & 1) {
                memcpy(nodes, sibling, SHR_N);
                memcpy(nodes + SHR_N, node, SHR_N);
            } else {
                memcpy(nodes, node, SHR_N);
                memcpy(nodes + SHR_N, sibling, SHR_N);
            }
            shr_thash(base, adrs, nodes, sizeof(nodes), node);
        }

        memcpy(roots + (size_t)i * SHR_N, node, SHR_N);
    }

    shr_adrs_set_type(adrs, SHR_SL_FORS_ROOTS);
    shr_adrs_set_w2(adrs, 0);
    shr_adrs_set_w3(adrs, 0);
    shr_thash(base, adrs, roots, sizeof(roots), out);
}

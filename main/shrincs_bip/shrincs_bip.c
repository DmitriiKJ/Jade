#include "shrincs_bip.h"
#include "shr_fors.h"
#include "shr_xmss.h"

#define SHR_PROG_KEYGEN_SL 700
#define SHR_PROG_SIGN_FORS 150

#define SHR_SK_SEED 0
#define SHR_SK_PRF 16
#define SHR_SK_PK_SEED 32
#define SHR_SK_SL_ROOT 48
#define SHR_SK_STRUCTURE 64
#define SHR_SK_SF_ROOT 66

#define SHR_PK_SEED 0
#define SHR_PK_SL_ROOT 16
#define SHR_PK_SF_ROOT 32

bool shr_keygen(const uint8_t* seed, const uint8_t* structure, uint8_t* seckey, uint8_t* pubkey, uint8_t* sf_cache,
    uint8_t* sl_cache, shrincs_progress_cb cb, void* cb_ud)
{
    if (!shr_fxmss_structure_valid(structure)) {
        return false;
    }

    const uint8_t* sk_seed = seed;
    const uint8_t* pk_seed = seed + 2 * SHR_N;
    uint8_t sl_root[SHR_N];
    uint8_t sf_root[SHR_N];

    shr_sha_ctx base;
    shr_hash_seed(&base, pk_seed);

    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    shr_adrs_set_layer(adrs, SHR_LAYER_COUNT - 1);
    shr_xmss_root(sk_seed, &base, adrs, sl_root, sl_cache, cb, cb_ud, 0, SHR_PROG_KEYGEN_SL);

    const bool ok = shr_fxmss_root(sk_seed, &base, structure, sf_root, sf_cache, cb, cb_ud, SHR_PROG_KEYGEN_SL, 1000);
    shr_hash_free(&base);
    if (!ok) {
        return false;
    }

    memcpy(seckey, seed, SHR_SEED_SIZE);
    memcpy(seckey + SHR_SK_SL_ROOT, sl_root, SHR_N);
    memcpy(seckey + SHR_SK_STRUCTURE, structure, 2);
    memcpy(seckey + SHR_SK_SF_ROOT, sf_root, SHR_N);

    memcpy(pubkey + SHR_PK_SEED, pk_seed, SHR_N);
    memcpy(pubkey + SHR_PK_SL_ROOT, sl_root, SHR_N);
    memcpy(pubkey + SHR_PK_SF_ROOT, sf_root, SHR_N);
    return true;
}

bool shr_sf_leaf_select(const uint8_t* structure, const uint64_t* state_ctr, uint64_t* leaf_index,
    uint8_t* leaf_height)
{
    if (!state_ctr) {
        return false;
    }

    const uint8_t tree_shape = structure[0];
    const uint32_t tree_depth = structure[1];
    const uint64_t ctr = *state_ctr;

    if (tree_depth == 0) {
        return false;
    }

    if (tree_shape == SHR_FXMSS_SHAPE_UNBALANCED) {
        if (ctr == tree_depth) {
            *leaf_index = 0;
            *leaf_height = (uint8_t)(SHR_FXMSS_HEIGHT - tree_depth);
            return true;
        }
        if (ctr < tree_depth) {
            *leaf_index = 1;
            *leaf_height = (uint8_t)(SHR_FXMSS_HEIGHT - 1 - ctr);
            return true;
        }
    } else if (tree_shape == SHR_FXMSS_SHAPE_BALANCED) {
        if (tree_depth >= 64 || ctr < (UINT64_C(1) << tree_depth)) {
            *leaf_index = ctr;
            *leaf_height = (uint8_t)(SHR_FXMSS_HEIGHT - tree_depth);
            return true;
        }
    }

    return false;
}

static uint32_t shr_leaf_index_size(const uint32_t leaf_depth)
{
    const uint32_t bits = leaf_depth < 64 ? leaf_depth : 64;
    return (bits + 7) >> 3;
}

static void shr_leaf_bytes(const uint8_t leaf_height, const uint64_t leaf_index, uint8_t* out9)
{
    out9[0] = leaf_height;
    shr_put_be32(out9 + 1, (uint32_t)(leaf_index >> 32));
    shr_put_be32(out9 + 5, (uint32_t)leaf_index);
}

size_t shr_sig_size(const uint8_t* seckey, const uint64_t* state_ctr)
{
    uint64_t leaf_index;
    uint8_t leaf_height;

    if (!shr_sf_leaf_select(seckey + SHR_SK_STRUCTURE, state_ctr, &leaf_index, &leaf_height)) {
        return SHR_SIG_SL_SIZE;
    }

    const uint32_t leaf_depth = SHR_FXMSS_HEIGHT - leaf_height;
    return 1 + SHR_N + shr_leaf_index_size(leaf_depth) + SHR_WOTS_C_SIG_SIZE + (size_t)SHR_N * leaf_depth;
}

static void shr_bound_message(shr_iov* parts, uint8_t* header, const uint8_t* ctx, const size_t ctx_len,
    const uint8_t* other_root, const uint8_t* message, const size_t message_len)
{
    header[0] = 0;
    header[1] = (uint8_t)ctx_len;
    parts[0] = (shr_iov){ header, 2 };
    parts[1] = (shr_iov){ ctx, ctx_len };
    parts[2] = (shr_iov){ other_root, SHR_N };
    parts[3] = (shr_iov){ message, message_len };
}

static void shr_sl_digest(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* sl_root, const shr_iov* msg,
    uint8_t* fors_digest, uint64_t* tree_index, uint32_t* leaf_index)
{
    uint8_t digest[32];
    shr_h_msg_sl(r, pk_seed, sl_root, msg, 4, digest);

    const uint32_t tree_size = (SHR_TREE_INDEX_BITS + 7) >> 3;
    const uint32_t leaf_size = (SHR_XMSS_HEIGHT + 7) >> 3;
    const uint8_t* p = digest + SHR_FORS_DIGEST_SIZE;

    memcpy(fors_digest, digest, SHR_FORS_DIGEST_SIZE);

    uint64_t tree = 0;
    for (uint32_t i = 0; i < tree_size; i++) {
        tree = (tree << 8) | p[i];
    }
    *tree_index = tree & ((UINT64_C(1) << SHR_TREE_INDEX_BITS) - 1);

    uint32_t leaf = 0;
    for (uint32_t i = 0; i < leaf_size; i++) {
        leaf = (leaf << 8) | p[tree_size + i];
    }
    *leaf_index = leaf & (SHR_XMSS_LEAF_COUNT - 1);
}

_Static_assert(SHR_FORS_DIGEST_SIZE + ((SHR_TREE_INDEX_BITS + 7) >> 3) + ((SHR_XMSS_HEIGHT + 7) >> 3) <= 32,
    "H_msg_sl output too short for these parameters");

static void shr_sl_sign(const shr_iov* msg, const uint8_t* seckey, const uint8_t* opt_rand, uint8_t* out,
    const uint8_t* sl_cache, shrincs_progress_cb cb, void* cb_ud)
{
    const uint8_t* sk_seed = seckey + SHR_SK_SEED;
    const uint8_t* pk_seed = seckey + SHR_SK_PK_SEED;
    const uint8_t* sl_root = seckey + SHR_SK_SL_ROOT;

    uint8_t fors_digest[SHR_FORS_DIGEST_SIZE];
    uint8_t fors_pk[SHR_N];
    uint64_t tree_index;
    uint32_t leaf_index;

    shr_prf_msg_sl(seckey + SHR_SK_PRF, opt_rand ? opt_rand : pk_seed, msg, 4, out);
    shr_sl_digest(out, pk_seed, sl_root, msg, fors_digest, &tree_index, &leaf_index);

    shr_sha_ctx base;
    shr_hash_seed(&base, pk_seed);

    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    shr_adrs_set_tree(adrs, tree_index);
    shr_adrs_set_w1(adrs, leaf_index);

    uint8_t* fors_sig = out + SHR_N;
    shr_fors_sign(sk_seed, fors_digest, &base, adrs, fors_sig, cb, cb_ud, 0, SHR_PROG_SIGN_FORS);
    shr_fors_pk_from_sig(fors_sig, fors_digest, &base, adrs, fors_pk);

    shr_ht_sign(fors_pk, sk_seed, &base, tree_index, leaf_index, fors_sig + SHR_FORS_SIG_SIZE, sl_cache, cb, cb_ud,
        SHR_PROG_SIGN_FORS, 1000);
    shr_hash_free(&base);
}

static bool shr_sl_verify(const shr_iov* msg, const uint8_t* sig, const uint8_t* pk_seed, const uint8_t* sl_root)
{
    uint8_t fors_digest[SHR_FORS_DIGEST_SIZE];
    uint8_t fors_pk[SHR_N];
    uint64_t tree_index;
    uint32_t leaf_index;

    shr_sl_digest(sig, pk_seed, sl_root, msg, fors_digest, &tree_index, &leaf_index);

    shr_sha_ctx base;
    shr_hash_seed(&base, pk_seed);

    uint8_t adrs[SHR_ADRS_SIZE] = { 0 };
    shr_adrs_set_tree(adrs, tree_index);
    shr_adrs_set_w1(adrs, leaf_index);

    shr_fors_pk_from_sig(sig + SHR_N, fors_digest, &base, adrs, fors_pk);
    const bool ok
        = shr_ht_verify(sig + SHR_N + SHR_FORS_SIG_SIZE, fors_pk, &base, tree_index, leaf_index, sl_root);
    shr_hash_free(&base);
    return ok;
}

size_t shr_sign(const uint8_t* message, const size_t message_len, const uint8_t* ctx, const size_t ctx_len,
    const uint8_t* seckey, const uint64_t* state_ctr, const uint8_t* opt_rand, uint8_t* out, uint8_t* sf_cache,
    const uint8_t* sl_cache, shrincs_progress_cb cb, void* cb_ud)
{
    if (ctx_len > 255) {
        return 0;
    }

    const uint8_t* pk_seed = seckey + SHR_SK_PK_SEED;
    const uint8_t* sl_root = seckey + SHR_SK_SL_ROOT;
    const uint8_t* structure = seckey + SHR_SK_STRUCTURE;
    const uint8_t* sf_root = seckey + SHR_SK_SF_ROOT;

    shr_iov msg[4];
    uint8_t header[2];
    uint64_t leaf_index;
    uint8_t leaf_height;

    if (!shr_sf_leaf_select(structure, state_ctr, &leaf_index, &leaf_height)) {
        shr_bound_message(msg, header, ctx, ctx_len, sf_root, message, message_len);
        out[0] = (uint8_t)SHR_FXMSS_HEIGHT;
        shr_sl_sign(msg, seckey, opt_rand, out + 1, sl_cache, cb, cb_ud);
        return SHR_SIG_SL_SIZE;
    }

    shr_bound_message(msg, header, ctx, ctx_len, sl_root, message, message_len);

    uint8_t leaf[9];
    uint8_t digest[32];
    shr_leaf_bytes(leaf_height, leaf_index, leaf);

    uint8_t* r = out + 1;
    shr_prf_msg_sf(seckey + SHR_SK_PRF, pk_seed, leaf, msg, 4, r);
    shr_h_msg_sf(r, pk_seed, sf_root, leaf, msg, 4, digest);

    const uint32_t leaf_depth = SHR_FXMSS_HEIGHT - leaf_height;
    const uint32_t index_size = shr_leaf_index_size(leaf_depth);

    out[0] = leaf_height;
    for (uint32_t i = 0; i < index_size; i++) {
        out[1 + SHR_N + i] = (uint8_t)(leaf_index >> (8 * (index_size - 1 - i)));
    }

    shr_sha_ctx base;
    shr_hash_seed(&base, pk_seed);
    const bool ok = shr_fxmss_sign(digest, seckey + SHR_SK_SEED, &base, leaf_index, leaf_height, structure, sf_cache,
        out + 1 + SHR_N + index_size, cb, cb_ud, 0, 1000);
    shr_hash_free(&base);

    return ok ? 1 + SHR_N + index_size + SHR_WOTS_C_SIG_SIZE + (size_t)SHR_N * leaf_depth : 0;
}

bool shr_verify(const uint8_t* message, const size_t message_len, const uint8_t* sig, const size_t sig_len,
    const uint8_t* ctx, const size_t ctx_len, const uint8_t* pubkey)
{
    if (ctx_len > 255 || sig_len == 0) {
        return false;
    }

    const uint8_t* pk_seed = pubkey + SHR_PK_SEED;
    const uint8_t* sl_root = pubkey + SHR_PK_SL_ROOT;
    const uint8_t* sf_root = pubkey + SHR_PK_SF_ROOT;

    shr_iov msg[4];
    uint8_t header[2];

    const uint8_t indicator = sig[0];

    if (indicator == SHR_FXMSS_HEIGHT) {
        if (sig_len != SHR_SIG_SL_SIZE) {
            return false;
        }
        shr_bound_message(msg, header, ctx, ctx_len, sf_root, message, message_len);
        return shr_sl_verify(msg, sig + 1, pk_seed, sl_root);
    }

    if (sig_len < SHR_SIG_SF_SIZE_MIN || sig_len > SHR_SIG_SF_SIZE_MAX) {
        return false;
    }

    const uint8_t leaf_height = indicator;
    const uint32_t leaf_depth = SHR_FXMSS_HEIGHT - leaf_height;
    const uint32_t index_size = shr_leaf_index_size(leaf_depth);

    if (sig_len != 1 + SHR_N + index_size + SHR_WOTS_C_SIG_SIZE + (size_t)SHR_N * leaf_depth) {
        return false;
    }

    uint64_t leaf_index = 0;
    for (uint32_t i = 0; i < index_size; i++) {
        leaf_index = (leaf_index << 8) | sig[1 + SHR_N + i];
    }

    if (leaf_depth < 64 && leaf_index >= (UINT64_C(1) << leaf_depth)) {
        return false;
    }

    shr_bound_message(msg, header, ctx, ctx_len, sl_root, message, message_len);

    uint8_t leaf[9];
    uint8_t digest[32];
    uint8_t root[SHR_N];
    shr_leaf_bytes(leaf_height, leaf_index, leaf);
    shr_h_msg_sf(sig + 1, pk_seed, sf_root, leaf, msg, 4, digest);

    shr_sha_ctx base;
    shr_hash_seed(&base, pk_seed);
    const size_t fxmss_len = sig_len - 1 - SHR_N - index_size;
    const bool ok = shr_fxmss_pk_from_sig(sig + 1 + SHR_N + index_size, fxmss_len, digest, &base, leaf_index, root);
    shr_hash_free(&base);

    return ok && memcmp(root, sf_root, SHR_N) == 0;
}

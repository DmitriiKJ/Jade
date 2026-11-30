#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../process.h"
#include "../pq_hw_sha.h"
#include "../shrincs_bip/shrincs_bip.h"
#include "../storage.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../wallet.h"
#include "process_utils.h"
#include "utils/malloc_ext.h"
#include <mbedtls/sha512.h>

#define SHRINCS_BIP_DEFAULT_SHAPE SHR_FXMSS_SHAPE_UNBALANCED
#define SHRINCS_BIP_DEFAULT_DEPTH 255

static void shrincs_bip_progress_adapter(uint16_t current, void* userdata)
{
    shrincs_progress_t* sp = (shrincs_progress_t*)userdata;
    // The crypto lock is not re-entrant: hand the SHA peripheral back while the UI runs.
    pq_hw_sha_suspend();
    update_shrincs_progress(sp, 1000, current);
    pq_hw_sha_resume();
}

static uint8_t* shrincs_bip_load_cache(const bool stateful, const uint8_t* root, const size_t len, uint8_t** blob)
{
    const size_t blob_len = SHR_N + len;
    size_t written = 0;

    *blob = JADE_MALLOC(blob_len);
    const bool loaded = stateful ? storage_get_shrincs_bip_leaves(*blob, blob_len, &written)
                                 : storage_get_shrincs_bip_top_leaves(*blob, blob_len, &written);

    if (!loaded || written != blob_len || memcmp(*blob, root, SHR_N)) {
        JADE_LOGW("No matching shrincs %s leaf cache - signing without", stateful ? "stateful" : "stateless");
        return NULL;
    }
    return *blob + SHR_N;
}

void shrincs_bip_key_gen_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "shrincs_bip_key_gen");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    gui_activity_t* act = NULL;
    shrincs_progress_t shrincs = {};
    uint8_t* sf_blob = NULL;
    uint8_t* sl_blob = NULL;

    uint8_t bytes[32];
    size_t bytes_len = 0;
    rpc_get_bytes("bytes", sizeof(bytes), &params, bytes, &bytes_len);
    if (bytes_len == 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Expected 32-byte seed");
        goto cleanup;
    }

    size_t shape = SHRINCS_BIP_DEFAULT_SHAPE;
    size_t depth = SHRINCS_BIP_DEFAULT_DEPTH;
    rpc_get_sizet("shape", &params, &shape);
    rpc_get_sizet("depth", &params, &depth);
    const uint8_t structure[2] = { (uint8_t)shape, (uint8_t)depth };
    if (shape > 0xff || depth > SHR_FXMSS_HEIGHT || !shr_fxmss_structure_valid(structure)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid tree shape or depth");
        goto cleanup;
    }

    bool multicore = true;
    rpc_get_boolean("multicore", &params, &multicore);

    act = make_shrincs_progress_activity("Keygen", "Please wait", &shrincs);
    gui_set_current_activity(act);

    uint8_t seed[64];
    mbedtls_sha512(bytes, bytes_len, seed, 0);

    const size_t sf_cache_len = shr_fxmss_cache_size(structure);
    if (sf_cache_len) {
        sf_blob = JADE_MALLOC(SHR_N + sf_cache_len);
    }
    sl_blob = JADE_MALLOC(SHR_N + SHR_SL_CACHE_SIZE);

    uint8_t seckey[SHR_SECKEY_SIZE];
    uint8_t pubkey[SHR_PUBKEY_SIZE];

    shr_set_multicore(multicore);
    pq_hw_sha_begin();
    const bool keygen_ok = shr_keygen(seed, structure, seckey, pubkey, sf_blob ? sf_blob + SHR_N : NULL,
        sl_blob + SHR_N, shrincs_bip_progress_adapter, &shrincs);
    pq_hw_sha_end();
    shr_set_multicore(true);

    if (!keygen_ok) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Keygen failed");
        goto cleanup;
    }

    memcpy(sl_blob, pubkey + SHR_N, SHR_N);
    bool stored = storage_set_shrincs_bip_seckey(seckey, sizeof(seckey))
        && storage_set_shrincs_bip_top_leaves(sl_blob, SHR_N + SHR_SL_CACHE_SIZE);
    if (sf_blob) {
        memcpy(sf_blob, pubkey + 2 * SHR_N, SHR_N);
        stored = stored && storage_set_shrincs_bip_leaves(sf_blob, SHR_N + sf_cache_len);
    }
    if (!stored) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to persist shrincs key");
        goto cleanup;
    }

    jade_process_reply_to_message_bytes(&process->ctx, pubkey, sizeof(pubkey));
    JADE_LOGI("Success");

cleanup:
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
    free(sf_blob);
    free(sl_blob);
    free_shrincs_progress(&shrincs);
    if (act) {
        gui_set_current_activity_ex(act, true);
    }
#pragma GCC diagnostic pop
    return;
}

void sign_shrincs_bip_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "sign_shrincs_bip");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    gui_activity_t* act = NULL;
    shrincs_progress_t shrincs = {};
    uint8_t* sig_output = NULL;
    uint8_t* sf_blob = NULL;
    uint8_t* sl_blob = NULL;

    uint8_t message[32];
    size_t msg_len = 0;
    rpc_get_bytes("message", sizeof(message), &params, message, &msg_len);
    if (msg_len == 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Missing message");
        goto cleanup;
    }

    uint64_t state_ctr = 0;
    const uint64_t* p_state_ctr = NULL;
    if (rpc_has_field_data("state_ctr", &params)) {
        if (!rpc_get_uint64_t("state_ctr", &params, &state_ctr)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid state counter");
            goto cleanup;
        }
        p_state_ctr = &state_ctr;
    }

    bool use_cache = true;
    bool multicore = true;
    rpc_get_boolean("use_cache", &params, &use_cache);
    rpc_get_boolean("multicore", &params, &multicore);

    uint8_t seckey[SHR_SECKEY_SIZE];
    size_t seckey_len = 0;
    if (!storage_get_shrincs_bip_seckey(seckey, sizeof(seckey), &seckey_len) || seckey_len != sizeof(seckey)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "No shrincs key - run shrincs_bip_key_gen first");
        goto cleanup;
    }
    const uint8_t* sl_root = seckey + 3 * SHR_N;
    const uint8_t* structure = seckey + 4 * SHR_N;
    const uint8_t* sf_root = seckey + 4 * SHR_N + 2;

    act = make_shrincs_progress_activity("Signing", "Please wait", &shrincs);
    gui_set_current_activity(act);

    uint64_t leaf_index;
    uint8_t leaf_height;
    const bool stateful = shr_sf_leaf_select(structure, p_state_ctr, &leaf_index, &leaf_height);

    const size_t sf_cache_len = shr_fxmss_cache_size(structure);
    uint8_t* sf_cache = NULL;
    const uint8_t* sl_cache = NULL;
    if (use_cache) {
        if (!stateful) {
            sl_cache = shrincs_bip_load_cache(false, sl_root, SHR_SL_CACHE_SIZE, &sl_blob);
        } else if (sf_cache_len) {
            sf_cache = shrincs_bip_load_cache(true, sf_root, sf_cache_len, &sf_blob);
        }
    }

    const bool advances_cache = sf_cache && shr_fxmss_cache_is_stateful(structure);
    if (advances_cache && shr_fxmss_cache_next_leaf(sf_cache) != state_ctr) {
        char errmsg[96];
        snprintf(errmsg, sizeof(errmsg), "BDS cache is at counter %llu, not %llu",
            (unsigned long long)shr_fxmss_cache_next_leaf(sf_cache), (unsigned long long)state_ctr);
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, errmsg);
        goto cleanup;
    }

    sig_output = JADE_MALLOC(shr_sig_size(seckey, p_state_ctr));

    shr_set_multicore(multicore);
    pq_hw_sha_begin();
    const size_t sig_len = shr_sign(message, msg_len, NULL, 0, seckey, p_state_ctr, NULL, sig_output, sf_cache,
        sl_cache, shrincs_bip_progress_adapter, &shrincs);
    pq_hw_sha_end();
    shr_set_multicore(true);

    if (!sig_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Sign failed");
        goto cleanup;
    }

    // Persist the advanced BDS state before the signature leaves the device.
    if (advances_cache && !storage_set_shrincs_bip_leaves(sf_blob, SHR_N + sf_cache_len)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to persist BDS state");
        goto cleanup;
    }

    jade_process_reply_to_message_bytes(&process->ctx, sig_output, sig_len);
    JADE_LOGI("Success (%s, cache: %s, multicore: %s)", stateful ? "stateful" : "stateless",
        (sf_cache || sl_cache) ? "yes" : "no", (multicore && shr_multicore_available()) ? "yes" : "no");

cleanup:
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
    free(sig_output);
    free(sf_blob);
    free(sl_blob);
    free_shrincs_progress(&shrincs);
    if (act) {
        gui_set_current_activity_ex(act, true);
    }
#pragma GCC diagnostic pop
    return;
}

void verify_shrincs_bip_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "verify_shrincs_bip");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint8_t message[32];
    size_t msg_len = 0;
    rpc_get_bytes("message", sizeof(message), &params, message, &msg_len);

    const uint8_t* sig = NULL;
    size_t sig_len = 0;
    rpc_get_bytes_ptr("signature", &params, &sig, &sig_len);
    if (msg_len == 0 || !sig || sig_len == 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Expected message and signature");
        goto cleanup;
    }

    uint8_t seckey[SHR_SECKEY_SIZE];
    size_t seckey_len = 0;
    if (!storage_get_shrincs_bip_seckey(seckey, sizeof(seckey), &seckey_len) || seckey_len != sizeof(seckey)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "No shrincs key - run shrincs_bip_key_gen first");
        goto cleanup;
    }

    uint8_t pubkey[SHR_PUBKEY_SIZE];
    memcpy(pubkey, seckey + 2 * SHR_N, 2 * SHR_N);
    memcpy(pubkey + 2 * SHR_N, seckey + 4 * SHR_N + 2, SHR_N);

    uint8_t buf[64];
    pq_hw_sha_begin();
    const bool ok = shr_verify(message, msg_len, sig, sig_len, NULL, 0, pubkey);
    pq_hw_sha_end();
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &ok, cbor_result_boolean_cb);

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD

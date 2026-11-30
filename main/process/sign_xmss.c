#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../process.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../wallet.h"
#include "process_utils.h"
#include "../xmss/xmss_core.h"
#include "../pq_hw_sha.h"
// #include "../storage.h"
#include "utils/malloc_ext.h"
#include <mbedtls/sha512.h>

static void xmss_progress_adapter(uint32_t current, uint32_t total, void* userdata)
{
    progress_bar_t* pb = (progress_bar_t*)userdata;
    /* Hand the SHA peripheral back over the callback: the crypto lock is not
     * re-entrant, so anything the UI reaches that hashes would deadlock. */
    pq_hw_sha_suspend();
    update_progress_bar(pb, total, current);
    pq_hw_sha_resume();
}

/*
 * TEST/BENCH ONLY: kept in RAM for the life of the firmware session so that
 * repeated 'sign_xmss' calls walk consecutive leaf indices and actually
 * exercise BDS's incremental auth-path update, instead of re-running keygen
 * (or replaying the same leaf) on every call. Not persisted to flash, lost on
 * reboot, no real key management - do not treat as a real secret key.
 */
static uint8_t* s_bench_xmss_sk = NULL;

void xmss_key_gen_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "xmss_key_gen");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    gui_activity_t* act = NULL;
    progress_bar_t pb = {};
    uint8_t *sk = NULL, *pk = NULL;

    uint8_t bytes[32];
    size_t bytes_len = 0;
    rpc_get_bytes("bytes", 32, &params, bytes, &bytes_len);
    if (bytes_len == 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Expected 32-byte seed");
        goto cleanup;
    }

    uint8_t sha512_out[64];
    mbedtls_sha512(bytes, 32, sha512_out, 0);
    
    uint32_t oid = 0x000000ff;

    xmss_params xparams;
    if (xmss_parse_oid(&xparams, oid) != 0) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Invalid XMSS OID");
        goto cleanup;
    }

    act = make_progress_bar_activity("Keygen", "Please wait", &pb);
    gui_set_current_activity(act);

    // sk: OID(4) + index_bytes + SK_SEED + SK_PRF + root + PUB_SEED
    // pk: OID(4) + root + PUB_SEED
    size_t sk_total = XMSS_OID_LEN + (size_t)xparams.sk_bytes;
    size_t pk_total = XMSS_OID_LEN + (size_t)xparams.pk_bytes;

    sk = JADE_MALLOC(sk_total);
    pk = JADE_MALLOC(pk_total);

    for (unsigned int i = 0; i < XMSS_OID_LEN; i++) {
        pk[XMSS_OID_LEN - i - 1] = (oid >> (8 * i)) & 0xFF;
        sk[XMSS_OID_LEN - i - 1] = (oid >> (8 * i)) & 0xFF;
    }

    pq_hw_sha_begin();
    xmssmt_core_seed_keypair(&xparams, pk + XMSS_OID_LEN, sk + XMSS_OID_LEN,
                             sha512_out,
                             xmss_progress_adapter, &pb);
    pq_hw_sha_end();

    jade_process_reply_to_message_bytes(&process->ctx, sk, sk_total);

cleanup:
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
    if (sk) free(sk);
    if (pk) free(pk);
    if (act) gui_set_current_activity_ex(act, true);
#pragma GCC diagnostic pop
    return;
}

void sign_xmss_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "sign_xmss");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);

    uint8_t* sig_output = NULL;
    gui_activity_t* act = NULL;
    progress_bar_t pb = {};

    uint8_t message[32];
    size_t msg_len = 0;
    rpc_get_bytes("message", 32, &params, message, &msg_len);
    if (msg_len == 0) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Missing message");
        goto cleanup;
    }

    // rpc_get_bip32_path("path", &params, path, max_path_len, &path_len);

    // char msg_display[MAX_DISPLAY_MESSAGE_LEN];
    // if (msg_len < MAX_DISPLAY_MESSAGE_LEN) {
    //     snprintf(msg_display, sizeof(msg_display), "%.*s", (int)msg_len, message);
    // } else {
    //     snprintf(msg_display, sizeof(msg_display), "%.*s...", (int)sizeof(msg_display) - 4, message);
    // }

    // const char* msg_lines[] = { "Sign message?", msg_display };
    // if (!await_yesno_activity("XMSS", msg_lines, 2, false, NULL)) {
    //     jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined");
    //     goto cleanup;
    // }

    uint32_t oid = 0x000000ff;
    xmss_params xparams;
    if (xmss_parse_oid(&xparams, oid) != 0) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Invalid XMSS OID");
        goto cleanup;
    }

    if (!s_bench_xmss_sk) {
        JADE_LOGI("Generating benchmark XMSS keypair (first sign_xmss call this session)");
        const size_t sk_total = XMSS_OID_LEN + (size_t)xparams.sk_bytes;
        const size_t pk_total = XMSS_OID_LEN + (size_t)xparams.pk_bytes;
        s_bench_xmss_sk = JADE_MALLOC(sk_total);
        uint8_t* tmp_pk = JADE_MALLOC(pk_total);

        for (unsigned int i = 0; i < XMSS_OID_LEN; i++) {
            s_bench_xmss_sk[XMSS_OID_LEN - i - 1] = (oid >> (8 * i)) & 0xFF;
            tmp_pk[XMSS_OID_LEN - i - 1] = (oid >> (8 * i)) & 0xFF;
        }

        const uint8_t seed[32] = { 0 }; // fixed test seed - NOT secure, benchmark-only
        uint8_t sha512_out[64];
        mbedtls_sha512(seed, sizeof(seed), sha512_out, 0);

        pq_hw_sha_begin();
        xmssmt_core_seed_keypair(&xparams, tmp_pk + XMSS_OID_LEN, s_bench_xmss_sk + XMSS_OID_LEN,
                                 sha512_out, NULL, NULL);
        pq_hw_sha_end();
        free(tmp_pk);
    }

    act = make_progress_bar_activity("Signing", "Please wait", &pb);
    gui_set_current_activity(act);

    size_t sm_max = (size_t)xparams.sig_bytes + msg_len;
    unsigned long long smlen = 0;
    sig_output = JADE_MALLOC(sm_max);

    pq_hw_sha_begin();
    const int ret = xmss_core_sign(&xparams, s_bench_xmss_sk + XMSS_OID_LEN, sig_output, &smlen,
                         message, msg_len,
                         xmss_progress_adapter, &pb);
    pq_hw_sha_end();
    if (ret == -2) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Benchmark key exhausted (all leaves signed)");
        goto cleanup;
    }
    if (ret != 0) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Sign failed");
        goto cleanup;
    }

    jade_process_reply_to_message_bytes(&process->ctx, sig_output, xparams.sig_bytes);
    JADE_LOGI("Success");

cleanup:
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
    if (sig_output) free(sig_output);
    if (act) gui_set_current_activity_ex(act, true);
#pragma GCC diagnostic pop
    return;
}
#endif // AMALGAMATED_BUILD
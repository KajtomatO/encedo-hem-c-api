/*
 * test_pqc.c — the ML-KEM encaps/decaps and ML-DSA sign/verify bindings
 * (src/proto_crypto.c) driven offline through the fake transport.
 *
 * verifies: REQ-OPS-007 (encaps body is exactly {kid}, decaps exactly
 *           {kid,ct(b64)}; ss/ct decoded to caller-owned buffers; `alg`
 *           copied and tolerated absent; decaps ct_len 0 / 767 / 1087 /
 *           1569 and a NULL ct → EHEM_ERR_ARG with http_status 0 and zero
 *           I/O, 768 / 1088 / 1568 sent; a NULL kid / ct / out → ARG with
 *           http_status 0 and the call's own detail after a device 400,
 *           zero I/O; encaps and decaps 400 / 403 / 404
 *           / 406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE /
 *           STATE / DEVICE with the status in http_status; encaps+decaps
 *           share ONE per-KID token),
 *           REQ-OPS-008 (sign body {kid,msg(b64)} + ctx only when given;
 *           verify adds sign(b64); a NULL mode keeps the rev-2 bytes, a
 *           mode is the last member, sent verbatim — the known literals
 *           and an unknown one; the per-mode guards [HashML-DSA msg 32 / 48
 *           / 64, mu 64 and no ctx, an empty mode] and the rev-2 guards
 *           [kid, msg 1..2048, ctx ≤ 255, sig 1..4627] with zero I/O; a
 *           NULL kid / msg / out / sig → ARG with http_status 0 and the
 *           call's own detail after a device 400, zero I/O; sig
 *           decoded caller-owned; verify {"verified":true} → EHEM_OK,
 *           {"verified":false} → EHEM_ERR_VERIFY_FAILED with http_status
 *           200 and the REQ detail; fail closed — {}, "true", 1, null, an
 *           empty or non-JSON 200, trailing data and a duplicated
 *           `verified` → EHEM_ERR_PROTOCOL; verify 400 / 403 / 404 / 409 /
 *           500 and sign 400 / 403 / 404 / 406 / 409 / 500 follow the
 *           device table; the 7300 B verify body limit with the final body
 *           builder — 1000 B of message with a 4627 B signature refused
 *           with no request and no token request and the HashML-DSA /
 *           ML-DSA-mu hint, 790 B sent, 7299 / 7300 B sent, 7301 B refused),
 *           REQ-NET-007 (the ML-DSA verify body boundary)
 *
 * Helpers mirror test_sign.c / test_cipher.c.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

static void push_login(ehem_transport *fake, const char *tag)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                 (long long)(EJWT_FX_NOW + 100000), tag);
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

/* Standard base64 of `n` bytes (heap; free()). */
static char *b64_of(const uint8_t *p, size_t n)
{
    size_t enc = ehem_b64_std_encoded_len(n);
    char *s = malloc(enc + 1);
    assert_non_null(s);
    assert_int_not_equal(ehem_b64_std_encode(p, n, s, enc + 1), (size_t)-1);
    return s;
}

/* `n` bytes of a recognisable pattern. */
static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 7u);
    }
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

/* 32 bytes of 0x41 ('A'). */
#define SS_B64 "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
static const uint8_t MSG3[3] = { 0x01, 0x02, 0x03 };   /* b64 "AQID" */
static const uint8_t SIG4[4] = { 0x04, 0x05, 0x0b, 0x0c };

static const char MLDSA_SIGN_RESP[] =
    "{\"alg\":\"MLDSA65\",\"sign\":\"BAULDA==\"}";

/* -------------------------------------------------------------------------- */
/* ML-KEM: bodies, decode, alg, token share                                    */
/* -------------------------------------------------------------------------- */

static void test_mlkem_encaps_decaps_roundtrip(void **state)
{
    uint8_t ct[1088];
    char *ct_b64, resp[1600], body[1600];
    (void)state;
    set_now(EJWT_FX_NOW);

    /* An ML-KEM-768-sized ciphertext: decaps refuses other lengths locally
     * since rev 3 (the 1.x round trip used a 4-byte ct). */
    fill(ct, sizeof ct, 0x30);
    ct_b64 = b64_of(ct, sizeof ct);
    snprintf(resp, sizeof resp,
             "{\"alg\":\"MLKEM768\",\"ss\":\"" SS_B64 "\",\"ct\":\"%s\"}",
             ct_b64);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp),
                     0);
    /* Decaps without alg — tolerated (firmware 1.3.x always sends it). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ss\":\"" SS_B64 "\"}"),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"alg\":\"MLKEM768\",\"ss\":\"" SS_B64 "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;

    assert_int_equal(ehem_mlkem_encaps(ctx, TEST_KID, &er), EHEM_OK);
    assert_non_null(er);
    assert_string_equal(er->alg, "MLKEM768");
    assert_int_equal((int)er->ct_len, 1088);
    assert_memory_equal(er->ct, ct, sizeof ct);
    for (int i = 0; i < EHEM_MLKEM_SS_LEN; i++) {
        assert_int_equal(er->ss[i], 0x41);
    }

    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, er->ct, er->ct_len,
                                       &ds), EHEM_OK);
    assert_non_null(ds);
    assert_string_equal(ds->alg, "");   /* absent alg tolerated */
    assert_memory_equal(ds->ss, er->ss, EHEM_MLKEM_SS_LEN);
    ehem_mlkem_secret_free(ds);
    ds = NULL;

    /* The 1.3.x reply names the set: copied. */
    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, er->ct, er->ct_len,
                                       &ds), EHEM_OK);
    assert_string_equal(ds->alg, "MLKEM768");

    /* 5 requests: ONE token acquisition served encaps and both decaps. */
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/pqc/mlkem/encaps");
    assert_string_equal((const char *)r->body, "{\"kid\":\"" TEST_KID "\"}");
    r = fake_transport_request(fake, 3);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/pqc/mlkem/decaps");
    snprintf(body, sizeof body, "{\"kid\":\"" TEST_KID "\",\"ct\":\"%s\"}",
             ct_b64);
    assert_string_equal((const char *)r->body, body);

    free(ct_b64);
    ehem_mlkem_encaps_result_free(er);
    ehem_mlkem_encaps_result_free(NULL);
    ehem_mlkem_secret_free(ds);
    ehem_mlkem_secret_free(NULL);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_mlkem_bad_ss_is_protocol(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k2");
    /* ss of the wrong size (4 bytes). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"ss\":\"BAULDA==\",\"ct\":\"BAULDA==\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mlkem_encaps_result *er = NULL;

    assert_int_equal(ehem_mlkem_encaps(ctx, TEST_KID, &er),
                     EHEM_ERR_PROTOCOL);
    assert_null(er);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Decaps ct_len: only the three ML-KEM ciphertext sizes are sent (OAS
 * 12480-12484, decision D8); every other length — and a NULL ct — is ARG
 * with http_status 0 before the token acquisition.
 * verifies: REQ-OPS-007 */
static void test_mlkem_decaps_ct_len_guard(void **state)
{
    static uint8_t ct[EHEM_MLKEM_CT_MAX + 1];
    static const size_t bad[] = { 0, 1, 767, 769, 1087, 1089, 1567, 1569 };
    static const size_t good[] = { 768, 1088, 1568 };
    ehem_mlkem_secret *ds = NULL;
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ds = (ehem_mlkem_secret *)0x1;
        assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, ct, bad[i], &ds),
                         EHEM_ERR_ARG);
        assert_null(ds);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "crypto/mlkem/decaps: ct must be 768, 1088 or "
                            "1568 bytes (the ciphertext size of an "
                            "ML-KEM-512 / -768 / -1024 key)");
    }
    /* The NULL ct is this call's own failure, not the length detail left
     * by the loop's last call. */
    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, NULL, 1088, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/mlkem/decaps: kid, ct and out are required");
    assert_int_equal(ehem_mlkem_decaps(NULL, TEST_KID, ct, 1088, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_decaps(ctx, NULL, ct, 1088, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, ct, 1088, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_decaps(ctx, "09bd0958e1499ecfd51ea62a3f49a84",
                                       ct, 1088, &ds), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    /* The three sizes are sent (one login, then one request each). */
    push_login(fake, "k3");
    for (i = 0; i < sizeof good / sizeof good[0]; i++) {
        char *b64 = b64_of(ct, good[i]);
        char want[2200];
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"alg\":\"MLKEM768\",\"ss\":\"" SS_B64 "\"}"), 0);
        assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, ct, good[i], &ds),
                         EHEM_OK);
        ehem_mlkem_secret_free(ds);
        ds = NULL;
        snprintf(want, sizeof want, "{\"kid\":\"" TEST_KID "\",\"ct\":\"%s\"}",
                 b64);
        assert_string_equal(
            (const char *)fake_transport_request(
                fake, fake_transport_request_count(fake) - 1)->body, want);
        free(b64);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* ML-DSA: bodies, modes, decode, the verified field, device statuses          */
/* -------------------------------------------------------------------------- */

static const char VERIFIED_TRUE[] = "{\"verified\":true}";
#define MLDSA_FALSE_MSG \
    "/api/crypto/pqc/mldsa/verify: signature not valid (or not the key's " \
    "signature size, or the device could not run the check)"

/* A NULL mode keeps the rev-2 bytes: {kid, msg[, ctx]} and {kid, msg,
 * sign[, ctx]} — no `mode` member; a NULL sig_ctx leaves `ctx` out. */
static void test_mldsa_sign_and_verify_bodies(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "d1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MLDSA_SIGN_RESP), 0);
    /* fw 1.3.x: a valid signature is 200 {"verified":true} (OAS 7722-7728). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MLDSA_SIGN_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mldsa_signature *sig = NULL;
    const uint8_t sctx[2] = { 0x66, 0x6f };            /* b64 "Zm8=" */

    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                     sctx, sizeof sctx, &sig), EHEM_OK);
    assert_non_null(sig);
    assert_string_equal(sig->alg, "MLDSA65");
    assert_int_equal((int)sig->sig_len, 4);
    assert_memory_equal(sig->sig, SIG4, 4);

    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                       sctx, sizeof sctx,
                                       sig->sig, sig->sig_len), EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    ehem_mldsa_signature_free(sig);
    sig = NULL;

    /* No context: no ctx member. */
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                     NULL, 0, &sig), EHEM_OK);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                       NULL, 0, SIG4, sizeof SIG4), EHEM_OK);

    /* 6 requests: shared token; bodies in the doc's field order. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/pqc/mldsa/sign");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"ctx\":\"Zm8=\"}");
    r = fake_transport_request(fake, 3);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/pqc/mldsa/verify");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"sign\":\"BAULDA==\",\"ctx\":\"Zm8=\"}");
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\"}");
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"sign\":\"BAULDA==\"}");

    ehem_mldsa_signature_free(sig);
    ehem_mldsa_signature_free(NULL);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The body of the last captured request. */
static const char *last_body(ehem_transport *fake)
{
    size_t n = fake_transport_request_count(fake);
    assert_true(n > 0);
    return (const char *)fake_transport_request(fake, n - 1)->body;
}

/* One sign and one verify of `msg` in `mode` (with `sctx` when non-NULL),
 * each sent with `"mode":"<mode>"` as the last member. */
static void expect_mode_sent(ehem_ctx *ctx, ehem_transport *fake,
                             const char *mode, const uint8_t *msg, size_t n,
                             const uint8_t *sctx, size_t sctx_len,
                             const char *sctx_b64)
{
    char *mb64 = b64_of(msg, n);
    char want[3200];
    ehem_mldsa_signature *sig = NULL;

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MLDSA_SIGN_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, mode, msg, n, sctx,
                                     sctx_len, &sig), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" TEST_KID "\",\"msg\":\"%s\"%s%s%s,\"mode\":\"%s\"}",
             mb64, sctx_b64 != NULL ? ",\"ctx\":\"" : "",
             sctx_b64 != NULL ? sctx_b64 : "", sctx_b64 != NULL ? "\"" : "",
             mode);
    assert_string_equal(last_body(fake), want);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, mode, msg, n, sctx,
                                       sctx_len, sig->sig, sig->sig_len),
                     EHEM_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" TEST_KID "\",\"msg\":\"%s\",\"sign\":\"BAULDA==\""
             "%s%s%s,\"mode\":\"%s\"}",
             mb64, sctx_b64 != NULL ? ",\"ctx\":\"" : "",
             sctx_b64 != NULL ? sctx_b64 : "", sctx_b64 != NULL ? "\"" : "",
             mode);
    assert_string_equal(last_body(fake), want);
    ehem_mldsa_signature_free(sig);
    free(mb64);
}

/* `mode` is sent as the last member, verbatim: the five literals with
 * their message lengths (HashML-DSA with a ctx too; mu with 64 bytes and
 * no ctx — a non-NULL sig_ctx of length 0 is no ctx), and an unknown
 * "ML-DSA-X" with a 100-byte message (the device's 400 decides).
 * verifies: REQ-OPS-008 */
static void test_mldsa_mode_bodies(void **state)
{
    uint8_t d[100];
    const uint8_t sctx[2] = { 0x66, 0x6f };            /* b64 "Zm8=" */
    (void)state;
    set_now(EJWT_FX_NOW);
    fill(d, sizeof d, 0x11);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dm");
    ehem_ctx *ctx = logged_in_ctx(fake);

    expect_mode_sent(ctx, fake, EHEM_MLDSA_MODE_HASH_SHA256, d, 32, NULL, 0,
                     NULL);
    expect_mode_sent(ctx, fake, EHEM_MLDSA_MODE_HASH_SHA384, d, 48, sctx,
                     sizeof sctx, "Zm8=");
    expect_mode_sent(ctx, fake, EHEM_MLDSA_MODE_HASH_SHA512, d, 64, NULL, 0,
                     NULL);
    expect_mode_sent(ctx, fake, EHEM_MLDSA_MODE_MU, d, 64, NULL, 0, NULL);
    expect_mode_sent(ctx, fake, EHEM_MLDSA_MODE_MU, d, 64, sctx, 0, NULL);
    expect_mode_sent(ctx, fake, EHEM_MLDSA_MODE_PURE, d, 3, sctx,
                     sizeof sctx, "Zm8=");
    expect_mode_sent(ctx, fake, "ML-DSA-X", d, 100, NULL, 0, NULL);

    /* the literal values (the device's vocabulary, OAS 12703-12711) */
    assert_string_equal(EHEM_MLDSA_MODE_PURE, "ML-DSA");
    assert_string_equal(EHEM_MLDSA_MODE_HASH_SHA256, "HashML-DSA-SHA256");
    assert_string_equal(EHEM_MLDSA_MODE_HASH_SHA384, "HashML-DSA-SHA384");
    assert_string_equal(EHEM_MLDSA_MODE_HASH_SHA512, "HashML-DSA-SHA512");
    assert_string_equal(EHEM_MLDSA_MODE_MU, "ML-DSA-mu");

    /* login (2) + 7 × (sign + verify); one token. */
    assert_int_equal((int)fake_transport_request_count(fake), 16);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One sign and one verify in `mode` that must both be ARG with
 * http_status 0 and the detail `want_msg` (prefix added per call). */
static void expect_mode_refused(ehem_ctx *ctx, const char *mode,
                                const uint8_t *msg, size_t n,
                                const uint8_t *sctx, size_t sctx_len,
                                const char *want_msg)
{
    char want[256];
    ehem_mldsa_signature *sig = (ehem_mldsa_signature *)0x1;

    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, mode, msg, n, sctx,
                                     sctx_len, &sig), EHEM_ERR_ARG);
    assert_null(sig);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    snprintf(want, sizeof want, "crypto/mldsa/sign: %s", want_msg);
    assert_string_equal(ehem_last_error(ctx)->message, want);

    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, mode, msg, n, sctx,
                                       sctx_len, SIG4, sizeof SIG4),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    snprintf(want, sizeof want, "crypto/mldsa/verify: %s", want_msg);
    assert_string_equal(ehem_last_error(ctx)->message, want);
}

/* The per-mode guards of the known literals and an empty mode, then the
 * rev-2 guards — every one EHEM_ERR_ARG, http_status 0, with zero transport
 * calls and no token request.
 * verifies: REQ-OPS-008 */
static void test_mldsa_mode_guards(void **state)
{
    static uint8_t big[EHEM_MLDSA_SIG_MAX + 1];
    const uint8_t one[1] = { 0x01 };
    ehem_mldsa_signature *sig = NULL;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    expect_mode_refused(ctx, EHEM_MLDSA_MODE_HASH_SHA256, big, 31, NULL, 0,
                        "mode HashML-DSA-SHA256 takes a msg of exactly 32 "
                        "bytes (the digest)");
    expect_mode_refused(ctx, EHEM_MLDSA_MODE_HASH_SHA256, big, 33, NULL, 0,
                        "mode HashML-DSA-SHA256 takes a msg of exactly 32 "
                        "bytes (the digest)");
    expect_mode_refused(ctx, EHEM_MLDSA_MODE_HASH_SHA384, big, 47, NULL, 0,
                        "mode HashML-DSA-SHA384 takes a msg of exactly 48 "
                        "bytes (the digest)");
    expect_mode_refused(ctx, EHEM_MLDSA_MODE_HASH_SHA512, big, 63, NULL, 0,
                        "mode HashML-DSA-SHA512 takes a msg of exactly 64 "
                        "bytes (the digest)");
    expect_mode_refused(ctx, EHEM_MLDSA_MODE_MU, big, 63, NULL, 0,
                        "mode ML-DSA-mu takes a msg of exactly 64 bytes (mu)");
    expect_mode_refused(ctx, EHEM_MLDSA_MODE_MU, big, 65, NULL, 0,
                        "mode ML-DSA-mu takes a msg of exactly 64 bytes (mu)");
    expect_mode_refused(ctx, EHEM_MLDSA_MODE_MU, big, 64, one, sizeof one,
                        "mode ML-DSA-mu takes no sig_ctx (the context is "
                        "inside mu)");
    expect_mode_refused(ctx, "", big, 32, NULL, 0,
                        "mode must be NULL (pure ML-DSA) or a mode name");
    /* An unknown mode keeps the generic 1..2048 rule. */
    expect_mode_refused(ctx, "ML-DSA-X", big, 0, NULL, 0,
                        "msg must be 1..2048 bytes");

    /* The rev-2 guards, unchanged (mode NULL and a literal). */
    assert_int_equal(ehem_mldsa_sign(ctx, "nope", NULL, MSG3, 3, NULL, 0,
                                     &sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, "nope", EHEM_MLDSA_MODE_PURE,
                                       MSG3, 3, NULL, 0, SIG4, 4),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, big, 0, NULL, 0,
                                     &sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, big,
                                     EHEM_SIGN_MSG_MAX + 1, NULL, 0, &sig),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, big, 0, NULL, 0,
                                       SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, big,
                                       EHEM_SIGN_MSG_MAX + 1, NULL, 0,
                                       SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, MSG3, 3, big,
                                     EHEM_SIGN_SIG_CTX_MAX + 1, &sig),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, 3, big,
                                       EHEM_SIGN_SIG_CTX_MAX + 1, SIG4, 4),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                       SIG4, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                       big, EHEM_MLDSA_SIG_MAX + 1),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(sig);

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One ML-DSA verify against a single queued reply (`body` NULL = empty):
 * asserts rc, http_status, the whole message when `want_msg` is non-NULL,
 * and that exactly one verify request was sent. */
static void expect_verify(long status, const char *body, ehem_rc want_rc,
                          long want_status, const char *want_msg)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dv");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_rc rc = ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                   SIG4, 4);
    if (rc != want_rc) {
        print_error("status %ld body %s: rc=%s, wanted %s\n", status,
                    body != NULL ? body : "(empty)", ehem_rc_str(rc),
                    ehem_rc_str(want_rc));
    }
    assert_int_equal(rc, want_rc);
    assert_int_equal(ehem_last_error(ctx)->http_status, want_status);
    if (want_msg != NULL) {
        assert_string_equal(ehem_last_error(ctx)->message, want_msg);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_mldsa_verify_result_field(void **state)
{
    (void)state;
    static const char *const no_boolean[] = {
        "{}",
        "{\"verified\":\"true\"}",
        "{\"verified\":1}",
        "{\"verified\":null}",
        "{\"alg\":\"MLDSA65\"}",
    };
    size_t i;

    expect_verify(200, VERIFIED_TRUE, EHEM_OK, 0, "");
    /* Invalid, wrong size or a check the device could not run — one
     * `false` (OAS 7724-7728). */
    expect_verify(200, "{\"verified\":false}", EHEM_ERR_VERIFY_FAILED, 200,
                  MLDSA_FALSE_MSG);
    /* Fail closed. */
    for (i = 0; i < sizeof no_boolean / sizeof no_boolean[0]; i++) {
        expect_verify(200, no_boolean[i], EHEM_ERR_PROTOCOL, 200,
                      "/api/crypto/pqc/mldsa/verify: response has no "
                      "boolean 'verified'");
    }
    expect_verify(200, NULL, EHEM_ERR_PROTOCOL, 200,
                  "/api/crypto/pqc/mldsa/verify: empty response body");
    expect_verify(200, "<html>", EHEM_ERR_PROTOCOL, 0,
                  "/api/crypto/pqc/mldsa/verify: malformed JSON response");
    /* Exactly one JSON object (the strict parse) with one `verified`. */
    expect_verify(200, "{\"verified\":true}garbage", EHEM_ERR_PROTOCOL, 0,
                  "/api/crypto/pqc/mldsa/verify: malformed JSON response");
    expect_verify(200, "{\"verified\":true}{\"verified\":false}",
                  EHEM_ERR_PROTOCOL, 0,
                  "/api/crypto/pqc/mldsa/verify: malformed JSON response");
    expect_verify(200, "{\"verified\":true,\"verified\":false}",
                  EHEM_ERR_PROTOCOL, 200,
                  "/api/crypto/pqc/mldsa/verify: response has more than one "
                  "'verified'");
    expect_verify(200, "{\"verified\":false,\"verified\":true}",
                  EHEM_ERR_PROTOCOL, 200,
                  "/api/crypto/pqc/mldsa/verify: response has more than one "
                  "'verified'");
    expect_verify(200, "{\"verified\":true}\r\n", EHEM_OK, 0, "");
}

/* verifies: REQ-API-013, REQ-OPS-008 (verify OAS 7773-7795) */
static void test_mldsa_verify_device_statuses(void **state)
{
    (void)state;
    /* 400: a malformed field, a key that is not ML-DSA with a public part. */
    expect_verify(400, NULL, EHEM_ERR_ARG, 400, NULL);
    expect_verify(403, NULL, EHEM_ERR_SCOPE_DENIED, 403, NULL);
    expect_verify(404, NULL, EHEM_ERR_NOT_FOUND, 404, NULL);
    /* 409: FLS / not initialised / busy / repository / the ML-DSA lock. */
    expect_verify(409, NULL, EHEM_ERR_STATE, 409, NULL);
    expect_verify(500, NULL, EHEM_ERR_DEVICE, 500, NULL);
    /* No raw-status remap any more: a 1xx is the table's PROTOCOL (the fw
     * 1.2.2 branch turned it into DEVICE). */
    expect_verify(100, NULL, EHEM_ERR_PROTOCOL, 100, NULL);
}

static void expect_sign_status(ehem_rc want_rc, long status)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ds");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mldsa_signature *sig = NULL;

    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                     &sig), want_rc);
    assert_null(sig);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-API-013, REQ-OPS-008 (sign OAS 7673-7703) */
static void test_mldsa_sign_device_statuses(void **state)
{
    (void)state;
    expect_sign_status(EHEM_ERR_ARG, 400);          /* not an ML-DSA key, … */
    expect_sign_status(EHEM_ERR_SCOPE_DENIED, 403);
    expect_sign_status(EHEM_ERR_NOT_FOUND, 404);    /* incl. the seed lock */
    expect_sign_status(EHEM_ERR_DEVICE, 406);       /* the signing call */
    expect_sign_status(EHEM_ERR_STATE, 409);        /* incl. the ML-DSA lock */
    expect_sign_status(EHEM_ERR_DEVICE, 500);
}

#define LONG_MSG_HINT "(use HashML-DSA or ML-DSA-mu for long messages)"

/* The 7300 B body limit on the final verify body (REQ-NET-007, OAS
 * 7732-7734): {"kid":…,"msg":…,"sign":…} is 61 B of framing + base64(msg) +
 * 6172 B for an ML-DSA-87 signature, and `,"mode":"<m>"` adds 10 + |m|.
 * 1000 B of message → refused with no request and no token request, the
 * detail naming HashML-DSA / mu; 790 B → 7289 B, sent; 786 B (1048
 * base64 chars, 7281 B) with an 8 / 9 / 10-character mode → 7299 / 7300 B
 * sent, 7301 B refused.
 * verifies: REQ-OPS-008, REQ-NET-007 */
static void test_mldsa_verify_body_limit(void **state)
{
    uint8_t *msg = calloc(1, 1000);
    uint8_t *sig = calloc(1, EHEM_MLDSA_SIG_MAX);
    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(msg);
    assert_non_null(sig);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, msg, 1000, NULL,
                                       0, sig, EHEM_MLDSA_SIG_MAX),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/crypto/pqc/mldsa/verify: request body 7569 B "
                        "exceeds the device limit of 7300 B " LONG_MSG_HINT);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    push_login(fake, "lim");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, msg, 790, NULL, 0,
                                       sig, EHEM_MLDSA_SIG_MAX), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_int_equal(fake_transport_request(fake, 2)->body_len, 7289);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, "ML-DSA-X", msg, 786,
                                       NULL, 0, sig, EHEM_MLDSA_SIG_MAX),
                     EHEM_OK);
    assert_int_equal(fake_transport_request(fake, 3)->body_len, 7299);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, "ML-DSA-XY", msg, 786,
                                       NULL, 0, sig, EHEM_MLDSA_SIG_MAX),
                     EHEM_OK);
    assert_int_equal(fake_transport_request(fake, 4)->body_len, 7300);
    assert_memory_equal((const char *)fake_transport_request(fake, 4)->body +
                            7300 - 20,
                        ",\"mode\":\"ML-DSA-XY\"}", 20);

    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, "ML-DSA-XYZ", msg, 786,
                                       NULL, 0, sig, EHEM_MLDSA_SIG_MAX),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/crypto/pqc/mldsa/verify: request body 7301 B "
                        "exceeds the device limit of 7300 B " LONG_MSG_HINT);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    /* HashML-DSA and mu bodies always fit (64-byte msg). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, EHEM_MLDSA_MODE_MU, msg,
                                       64, NULL, 0, sig, EHEM_MLDSA_SIG_MAX),
                     EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    free(msg);
    free(sig);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O) + device errors                                     */
/* -------------------------------------------------------------------------- */

static void test_pqc_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    ehem_mldsa_signature *sig = NULL;
    static uint8_t big_ct[EHEM_MLKEM_CT_MAX + 1];

    assert_int_equal(ehem_mlkem_encaps(NULL, TEST_KID, &er), EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_encaps(ctx, "nope", &er), EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_encaps(ctx, TEST_KID, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_encaps(ctx, NULL, &er), EHEM_ERR_ARG);

    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, NULL, 1088, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, big_ct, 0, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, big_ct, sizeof big_ct,
                                       &ds), EHEM_ERR_ARG);

    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, NULL, 3, NULL, 0,
                                     &sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(NULL, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                     &sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                     NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, MSG3, 3, NULL, 5,
                                     &sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                       NULL, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, NULL, NULL, MSG3, 3, NULL, 0,
                                       SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, 3, NULL, 5,
                                       SIG4, 4), EHEM_ERR_ARG);

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_null(er);
    assert_null(ds);
    assert_null(sig);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Leave a device failure as the last error (encaps answered 400 → ARG,
 * http_status 400); returns the request count after it. */
static size_t leave_device_400(ehem_ctx *ctx, ehem_transport *fake)
{
    ehem_mlkem_encaps_result *er = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL),
                     0);
    assert_int_equal(ehem_mlkem_encaps(ctx, TEST_KID, &er), EHEM_ERR_ARG);
    assert_null(er);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    return fake_transport_request_count(fake);
}

/* `rc` of the call just made is a fresh local refusal: ARG, http_status 0,
 * no device payload, the call's own detail `want`, nothing sent since
 * `sent`. */
static void expect_fresh_arg(ehem_ctx *ctx, ehem_transport *fake, size_t sent,
                             ehem_rc rc, const char *want)
{
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_string_equal(ehem_last_error(ctx)->message, want);
    assert_int_equal((int)fake_transport_request_count(fake), (int)sent);
}

/* A NULL argument (other than ctx) is the failure of THIS call (the
 * ehem_last_error contract, ehem.h): after a device 400 each NULL kid / ct
 * / msg / sig / out is ARG with http_status 0 and its own detail, and
 * nothing is sent.
 * verifies: REQ-OPS-007, REQ-OPS-008 */
static void test_pqc_null_args_reset_last_error(void **state)
{
    static const char ENC[] = "crypto/mlkem/encaps: kid and out are required";
    static const char DEC[] =
        "crypto/mlkem/decaps: kid, ct and out are required";
    static const char SGN[] =
        "crypto/mldsa/sign: kid, msg and out are required";
    static const char VFY[] =
        "crypto/mldsa/verify: kid, msg and sig are required";
    static uint8_t ct[1088];
    ehem_mlkem_encaps_result *er;
    ehem_mlkem_secret *ds;
    ehem_mldsa_signature *sig;
    size_t sent;
    ehem_rc rc;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kn");
    ehem_ctx *ctx = logged_in_ctx(fake);

    sent = leave_device_400(ctx, fake);
    er = (ehem_mlkem_encaps_result *)0x1;
    rc = ehem_mlkem_encaps(ctx, NULL, &er);
    expect_fresh_arg(ctx, fake, sent, rc, ENC);
    assert_null(er);
    sent = leave_device_400(ctx, fake);
    expect_fresh_arg(ctx, fake, sent,
                     ehem_mlkem_encaps(ctx, TEST_KID, NULL), ENC);

    sent = leave_device_400(ctx, fake);
    ds = (ehem_mlkem_secret *)0x1;
    rc = ehem_mlkem_decaps(ctx, NULL, ct, sizeof ct, &ds);
    expect_fresh_arg(ctx, fake, sent, rc, DEC);
    assert_null(ds);
    sent = leave_device_400(ctx, fake);
    ds = (ehem_mlkem_secret *)0x1;
    rc = ehem_mlkem_decaps(ctx, TEST_KID, NULL, sizeof ct, &ds);
    expect_fresh_arg(ctx, fake, sent, rc, DEC);
    assert_null(ds);
    sent = leave_device_400(ctx, fake);
    expect_fresh_arg(ctx, fake, sent,
                     ehem_mlkem_decaps(ctx, TEST_KID, ct, sizeof ct, NULL),
                     DEC);

    sent = leave_device_400(ctx, fake);
    sig = (ehem_mldsa_signature *)0x1;
    rc = ehem_mldsa_sign(ctx, NULL, NULL, MSG3, sizeof MSG3, NULL, 0, &sig);
    expect_fresh_arg(ctx, fake, sent, rc, SGN);
    assert_null(sig);
    sent = leave_device_400(ctx, fake);
    sig = (ehem_mldsa_signature *)0x1;
    rc = ehem_mldsa_sign(ctx, TEST_KID, EHEM_MLDSA_MODE_PURE, NULL, 3, NULL,
                         0, &sig);
    expect_fresh_arg(ctx, fake, sent, rc, SGN);
    assert_null(sig);
    sent = leave_device_400(ctx, fake);
    expect_fresh_arg(ctx, fake, sent,
                     ehem_mldsa_sign(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                     NULL, 0, NULL), SGN);

    sent = leave_device_400(ctx, fake);
    expect_fresh_arg(ctx, fake, sent,
                     ehem_mldsa_verify(ctx, NULL, NULL, MSG3, sizeof MSG3,
                                       NULL, 0, SIG4, sizeof SIG4), VFY);
    sent = leave_device_400(ctx, fake);
    expect_fresh_arg(ctx, fake, sent,
                     ehem_mldsa_verify(ctx, TEST_KID, EHEM_MLDSA_MODE_PURE,
                                       NULL, 3, NULL, 0, SIG4, sizeof SIG4),
                     VFY);
    sent = leave_device_400(ctx, fake);
    expect_fresh_arg(ctx, fake, sent,
                     ehem_mldsa_verify(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                       NULL, 0, NULL, sizeof SIG4), VFY);

    /* login (2) + the 11 device 400s; the NULL calls sent nothing. */
    assert_int_equal((int)fake_transport_request_count(fake), 13);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void expect_encaps_status(ehem_rc want_rc, long status)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ke");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mlkem_encaps_result *er = NULL;

    assert_int_equal(ehem_mlkem_encaps(ctx, TEST_KID, &er), want_rc);
    assert_null(er);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void expect_decaps_status(ehem_rc want_rc, long status)
{
    static uint8_t ct[1088];
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kd");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mlkem_secret *ds = NULL;

    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, ct, sizeof ct, &ds),
                     want_rc);
    assert_null(ds);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The 1.3.1 ML-KEM tables (encaps OAS 7069-7091, decaps 7145-7169) through
 * the device table, no binding remap: 400 → ARG (bad input, wrong key
 * type, an HPKE or public-only key on decaps, a ct not the key's size), 404
 * → NOT_FOUND, 406 → DEVICE (the KEM call), 409 → STATE, 500 → DEVICE.
 * verifies: REQ-API-013, REQ-OPS-007 */
static void test_pqc_device_errors(void **state)
{
    (void)state;
    expect_encaps_status(EHEM_ERR_ARG, 400);
    expect_encaps_status(EHEM_ERR_SCOPE_DENIED, 403);
    expect_encaps_status(EHEM_ERR_NOT_FOUND, 404);
    expect_encaps_status(EHEM_ERR_DEVICE, 406);
    expect_encaps_status(EHEM_ERR_STATE, 409);
    expect_encaps_status(EHEM_ERR_DEVICE, 500);

    expect_decaps_status(EHEM_ERR_ARG, 400);
    expect_decaps_status(EHEM_ERR_SCOPE_DENIED, 403);
    expect_decaps_status(EHEM_ERR_NOT_FOUND, 404);
    expect_decaps_status(EHEM_ERR_DEVICE, 406);
    expect_decaps_status(EHEM_ERR_STATE, 409);
    expect_decaps_status(EHEM_ERR_DEVICE, 500);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_mlkem_encaps_decaps_roundtrip),
        cmocka_unit_test(test_mlkem_bad_ss_is_protocol),
        cmocka_unit_test(test_mlkem_decaps_ct_len_guard),
        cmocka_unit_test(test_mldsa_sign_and_verify_bodies),
        cmocka_unit_test(test_mldsa_mode_bodies),
        cmocka_unit_test(test_mldsa_mode_guards),
        cmocka_unit_test(test_mldsa_verify_result_field),
        cmocka_unit_test(test_mldsa_verify_device_statuses),
        cmocka_unit_test(test_mldsa_sign_device_statuses),
        cmocka_unit_test(test_mldsa_verify_body_limit),
        cmocka_unit_test(test_pqc_arg_guards),
        cmocka_unit_test(test_pqc_null_args_reset_last_error),
        cmocka_unit_test(test_pqc_device_errors),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

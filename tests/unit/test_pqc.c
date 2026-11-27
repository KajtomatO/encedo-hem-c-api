/*
 * test_pqc.c — the ML-KEM encaps/decaps and ML-DSA sign/verify bindings
 * (src/proto_crypto.c) driven offline through the fake transport.
 *
 * verifies: REQ-OPS-007 (encaps body is exactly {kid}, decaps exactly
 *           {kid,ct(b64)}; ss/ct decoded to caller-owned buffers; `alg`
 *           tolerated absent; EHEM_ERR_ARG guards [ct > 1568, malformed kid]
 *           with zero I/O; 400/403/406 mapping; encaps+decaps share ONE
 *           per-KID token),
 *           REQ-OPS-008 (sign body carries {kid,msg(b64)} + ctx only when
 *           given; verify adds sign(b64); sig decoded caller-owned; verify
 *           {"verified":true} → EHEM_OK, {"verified":false} →
 *           EHEM_ERR_VERIFY_FAILED with http_status 200 and the REQ detail;
 *           fail closed — {}, "true", 1, null, an empty or non-JSON 200,
 *           trailing data and a duplicated `verified` → EHEM_ERR_PROTOCOL;
 *           the fw-1.2.2 raw-status remap is gone: verify
 *           400 / 403 / 404 / 409 / 500 and sign 400 / 403 / 404 / 406 / 409
 *           / 500 follow the device table; EHEM_ERR_ARG guards [sig > 4627,
 *           ctx > 255, msg bounds] with zero I/O)
 *
 * Helpers mirror test_sign.c / test_cipher.c.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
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

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

/* 32 bytes of 0x41 ('A'). */
#define SS_B64 "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
static const uint8_t MSG3[3] = { 0x01, 0x02, 0x03 };   /* b64 "AQID" */
static const uint8_t SIG4[4] = { 0x04, 0x05, 0x0b, 0x0c };

static const char ENCAPS_RESP[] =
    "{\"alg\":\"MLKEM768\",\"ss\":\"" SS_B64 "\",\"ct\":\"BAULDA==\"}";
/* Decaps without alg — the fw quirk makes it unreliable; must be tolerated. */
static const char DECAPS_RESP[] = "{\"ss\":\"" SS_B64 "\"}";
static const char MLDSA_SIGN_RESP[] =
    "{\"alg\":\"MLDSA65\",\"sign\":\"BAULDA==\"}";

/* -------------------------------------------------------------------------- */
/* ML-KEM: bodies, decode, alg tolerance, token share                          */
/* -------------------------------------------------------------------------- */

static void test_mlkem_encaps_decaps_roundtrip(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  ENCAPS_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  DECAPS_RESP), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;

    assert_int_equal(ehem_mlkem_encaps(ctx, TEST_KID, &er), EHEM_OK);
    assert_non_null(er);
    assert_string_equal(er->alg, "MLKEM768");
    assert_int_equal((int)er->ct_len, 4);
    assert_memory_equal(er->ct, SIG4, 4);
    for (int i = 0; i < EHEM_MLKEM_SS_LEN; i++) {
        assert_int_equal(er->ss[i], 0x41);
    }

    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, er->ct, er->ct_len,
                                       &ds), EHEM_OK);
    assert_non_null(ds);
    assert_string_equal(ds->alg, "");   /* absent alg tolerated */
    assert_memory_equal(ds->ss, er->ss, EHEM_MLKEM_SS_LEN);

    /* 4 requests: ONE token acquisition served encaps and decaps. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/pqc/mlkem/encaps");
    assert_string_equal((const char *)r->body, "{\"kid\":\"" TEST_KID "\"}");
    r = fake_transport_request(fake, 3);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/pqc/mlkem/decaps");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"ct\":\"BAULDA==\"}");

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

/* -------------------------------------------------------------------------- */
/* ML-DSA: bodies, decode, the verified field, device statuses                 */
/* -------------------------------------------------------------------------- */

static const char VERIFIED_TRUE[] = "{\"verified\":true}";
#define MLDSA_FALSE_MSG \
    "/api/crypto/pqc/mldsa/verify: signature not valid (or not the key's " \
    "signature size, or the device could not run the check)"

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

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mldsa_signature *sig = NULL;
    const uint8_t sctx[2] = { 0x66, 0x6f };            /* b64 "Zm8=" */

    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, MSG3, sizeof MSG3,
                                     sctx, sizeof sctx, &sig), EHEM_OK);
    assert_non_null(sig);
    assert_string_equal(sig->alg, "MLDSA65");
    assert_int_equal((int)sig->sig_len, 4);
    assert_memory_equal(sig->sig, SIG4, 4);

    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, MSG3, sizeof MSG3,
                                       sctx, sizeof sctx,
                                       sig->sig, sig->sig_len), EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    /* 4 requests: shared token; bodies in the doc's field order. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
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

    ehem_mldsa_signature_free(sig);
    ehem_mldsa_signature_free(NULL);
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
    ehem_rc rc = ehem_mldsa_verify(ctx, TEST_KID, MSG3, 3, NULL, 0, SIG4, 4);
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

    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, MSG3, 3, NULL, 0, &sig),
                     want_rc);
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

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O) + encaps device errors                              */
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
    static uint8_t big_sig[EHEM_MLDSA_SIG_MAX + 1];
    static uint8_t big_ctx[EHEM_SIGN_SIG_CTX_MAX + 1];
    static uint8_t big_msg[EHEM_SIGN_MSG_MAX + 1];

    assert_int_equal(ehem_mlkem_encaps(NULL, TEST_KID, &er), EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_encaps(ctx, "nope", &er), EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_encaps(ctx, TEST_KID, NULL), EHEM_ERR_ARG);

    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, NULL, 4, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, big_ct, 0, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mlkem_decaps(ctx, TEST_KID, big_ct, sizeof big_ct,
                                       &ds), EHEM_ERR_ARG);

    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, NULL, 3, NULL, 0, &sig),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, big_msg, sizeof big_msg,
                                     NULL, 0, &sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, MSG3, 3, big_ctx,
                                     sizeof big_ctx, &sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_sign(ctx, TEST_KID, MSG3, 3, NULL, 5, &sig),
                     EHEM_ERR_ARG);

    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, MSG3, 3, NULL, 0,
                                       NULL, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, MSG3, 3, NULL, 0,
                                       SIG4, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, MSG3, 3, NULL, 0,
                                       big_sig, sizeof big_sig),
                     EHEM_ERR_ARG);

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_null(er);
    assert_null(ds);
    assert_null(sig);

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

/* verifies: REQ-API-013 (the 2.0 device table on a crypto binding) */
static void test_pqc_device_errors(void **state)
{
    (void)state;
    expect_encaps_status(EHEM_ERR_SCOPE_DENIED, 403);
    expect_encaps_status(EHEM_ERR_ARG, 400);      /* rejected input */
    expect_encaps_status(EHEM_ERR_STATE, 409);    /* FLS / not initialised / busy */
    expect_encaps_status(EHEM_ERR_DEVICE, 406);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_mlkem_encaps_decaps_roundtrip),
        cmocka_unit_test(test_mlkem_bad_ss_is_protocol),
        cmocka_unit_test(test_mldsa_sign_and_verify_bodies),
        cmocka_unit_test(test_mldsa_verify_result_field),
        cmocka_unit_test(test_mldsa_verify_device_statuses),
        cmocka_unit_test(test_mldsa_sign_device_statuses),
        cmocka_unit_test(test_pqc_arg_guards),
        cmocka_unit_test(test_pqc_device_errors),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

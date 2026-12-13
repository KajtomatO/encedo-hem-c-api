/*
 * test_verify.c — the exdsa verify binding (src/proto_crypto.c) driven offline
 * through the fake transport.
 *
 * verifies: REQ-OPS-003 (body is exactly {kid,msg(b64),sign(b64),alg[,ctx]};
 *           {"verified":true} → EHEM_OK; {"verified":false} →
 *           EHEM_ERR_VERIFY_FAILED, http_status 200, "signature not valid";
 *           fail closed — {}, "true", 1, null, a non-boolean, an empty or a
 *           non-JSON / non-object 200, trailing data after the object and a
 *           duplicated `verified` → EHEM_ERR_PROTOCOL, never EHEM_OK; a
 *           prior ehem_sign token for the same kid is REUSED (no second
 *           acquisition); ARG pre-validation with zero transport calls;
 *           400 → ARG, 403 → SCOPE_DENIED, 404 → NOT_FOUND, 409 → STATE,
 *           500 → DEVICE)
 *
 * Helpers mirror test_sign.c (login exchange queued per authenticated call).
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
#include "proto_auth.h"       /* internal: clock/KDF seams */
#include "ejwt.h"             /* internal: base64url for scope asserts */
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

/* Decode the base64url payload segment of an eJWT (mirrors test_sign.c). */
static void decode_payload(const char *ejwt, char *buf, size_t buf_cap)
{
    const char *d1 = strchr(ejwt, '.');
    const char *d2;
    uint8_t raw[512];
    size_t n;
    assert_non_null(d1);
    d2 = strchr(d1 + 1, '.');
    assert_non_null(d2);
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    assert_int_not_equal(n, (size_t)-1);
    assert_true(n < buf_cap);
    memcpy(buf, raw, n);
    buf[n] = '\0';
}

static void assert_token_scope(ehem_transport *fake, size_t token_req,
                               const char *scope)
{
    const fake_captured_request *r = fake_transport_request(fake, token_req);
    const char *q;
    const char *end;
    char ejwt[700];
    char payload[512];
    char needle[80];
    size_t len;

    assert_non_null(r);
    assert_non_null(r->body);
    q = strstr((const char *)r->body, "\"auth\":\"");
    assert_non_null(q);
    q += 8;
    end = strchr(q, '"');
    assert_non_null(end);
    len = (size_t)(end - q);
    assert_true(len < sizeof ejwt);
    memcpy(ejwt, q, len);
    ejwt[len] = '\0';

    decode_payload(ejwt, payload, sizeof payload);
    snprintf(needle, sizeof needle, "\"scope\":\"%s\"", scope);
    assert_non_null(strstr(payload, needle));
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

static const uint8_t MSG3[3] = { 0x01, 0x02, 0x03 };     /* b64 "AQID" */
static const uint8_t SIG4[4] = { 0x04, 0x05, 0x0b, 0x0c }; /* b64 "BAULDA==" */

static const char VERIFIED_TRUE[] = "{\"verified\":true}";

/* -------------------------------------------------------------------------- */
/* request body + {"verified":true} = valid                                    */
/* -------------------------------------------------------------------------- */

static void test_verify_body_and_ok(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "vf");
    /* fw 1.3.x: a valid signature is 200 {"verified":true} (OAS 5870-5874). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_verify(ctx, TEST_KID, EHEM_SIGN_ALG_ED25519,
                                 MSG3, sizeof MSG3, NULL, 0,
                                 SIG4, sizeof SIG4), EHEM_OK);
    /* Success leaves the last-error record clear. */
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    assert_int_equal((int)fake_transport_request_count(fake), 3);
    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/crypto/exdsa/verify");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"sign\":\"BAULDA==\",\"alg\":\"Ed25519\"}");
    assert_token_scope(fake, 1, "keymgmt:use:" TEST_KID);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_verify_with_sig_ctx_verified_true(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "vc");
    /* Unknown members beside the boolean are ignored. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                     "{\"verified\":true,\"extra\":1}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    const uint8_t sctx[2] = { 0x66, 0x6f };              /* b64 "Zm8=" */

    assert_int_equal(ehem_verify(ctx, TEST_KID, EHEM_SIGN_ALG_ED25519CTX,
                                 MSG3, sizeof MSG3, sctx, sizeof sctx,
                                 SIG4, sizeof SIG4), EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"sign\":\"BAULDA==\",\"alg\":\"Ed25519ctx\","
                        "\"ctx\":\"Zm8=\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* the verified field: false → VERIFY_FAILED, anything else → PROTOCOL         */
/* -------------------------------------------------------------------------- */

/* One verify against a single queued 200 reply (`reply` NULL = empty body):
 * asserts rc, http_status, the whole last-error message when `want_msg` is
 * non-NULL, and that exactly one verify request was sent. */
static void expect_verify_reply(const char *reply, ehem_rc want_rc,
                                long want_status, const char *want_msg)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "vr");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_rc rc = ehem_verify(ctx, TEST_KID, EHEM_SIGN_ALG_ED25519,
                             MSG3, sizeof MSG3, NULL, 0, SIG4, sizeof SIG4);
    if (rc != want_rc) {
        print_error("reply %s: rc=%s, wanted %s\n",
                    reply != NULL ? reply : "(empty)", ehem_rc_str(rc),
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

static void test_verify_false_is_verify_failed(void **state)
{
    (void)state;
    /* A completed check that says "not valid" (OAS 12013-12021). */
    expect_verify_reply("{\"verified\":false}", EHEM_ERR_VERIFY_FAILED, 200,
                        "/api/crypto/exdsa/verify: signature not valid");
}

static void test_verify_no_boolean_is_protocol(void **state)
{
    (void)state;
    /* Fail closed: no reply but a JSON boolean true is EHEM_OK. The 1.x
     * binding accepted every one of these as "valid". */
    static const char *const replies[] = {
        "{}",                         /* field missing */
        "{\"ok\":1}",                 /* the 1.x forward-compat pin */
        "{\"verified\":\"true\"}",    /* string */
        "{\"verified\":1}",           /* number */
        "{\"verified\":null}",        /* null */
        "{\"verified\":[true]}",      /* array */
        "{\"verified\":{}}",          /* object */
        "{\"Verified\":true}",        /* case matters */
    };
    size_t i;

    for (i = 0; i < sizeof replies / sizeof replies[0]; i++) {
        expect_verify_reply(replies[i], EHEM_ERR_PROTOCOL, 200,
                            "/api/crypto/exdsa/verify: response has no "
                            "boolean 'verified'");
    }
    /* An empty 200 (the 1.x "valid" shape) — the shared path's detail. */
    expect_verify_reply(NULL, EHEM_ERR_PROTOCOL, 200,
                        "/api/crypto/exdsa/verify: empty response body");
    /* Not JSON, or JSON that is not an object. */
    expect_verify_reply("verified", EHEM_ERR_PROTOCOL, 0,
                        "/api/crypto/exdsa/verify: malformed JSON response");
    expect_verify_reply("true", EHEM_ERR_PROTOCOL, 0,
                        "/api/crypto/exdsa/verify: response is not a JSON "
                        "object");
    expect_verify_reply("[{\"verified\":true}]", EHEM_ERR_PROTOCOL, 0,
                        "/api/crypto/exdsa/verify: response is not a JSON "
                        "object");
}

static void test_verify_one_json_document(void **state)
{
    (void)state;
    /* The reply must be exactly ONE JSON object: the shared JSON path
     * ignores trailing bytes, the verify result does not. */
    static const char *const not_one_document[] = {
        "{\"verified\":true}garbage",
        "{\"verified\":true}{\"verified\":false}",
        "{\"verified\":true},",
    };
    /* The getter reads the first of duplicate members — two `verified`
     * members are no answer, in either order and even when they agree. */
    static const char *const duplicated[] = {
        "{\"verified\":true,\"verified\":false}",
        "{\"verified\":false,\"verified\":true}",
        "{\"verified\":true,\"verified\":true}",
    };
    size_t i;

    for (i = 0; i < sizeof not_one_document / sizeof not_one_document[0];
         i++) {
        expect_verify_reply(not_one_document[i], EHEM_ERR_PROTOCOL, 0,
                            "/api/crypto/exdsa/verify: malformed JSON "
                            "response");
    }
    for (i = 0; i < sizeof duplicated / sizeof duplicated[0]; i++) {
        expect_verify_reply(duplicated[i], EHEM_ERR_PROTOCOL, 200,
                            "/api/crypto/exdsa/verify: response has more "
                            "than one 'verified'");
    }
    /* JSON whitespace around the object is still one document. */
    expect_verify_reply(" \t{\"verified\":true}\r\n", EHEM_OK, 0, "");
    expect_verify_reply("{\"verified\":false}\n", EHEM_ERR_VERIFY_FAILED, 200,
                        "/api/crypto/exdsa/verify: signature not valid");
}

/* -------------------------------------------------------------------------- */
/* per-kid token shared with ehem_sign                                         */
/* -------------------------------------------------------------------------- */

static void test_verify_shares_sign_token(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "vs");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"sign\":\"BAULDA==\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);

    ehem_signature *sig = NULL;
    assert_int_equal(ehem_sign(ctx, TEST_KID, EHEM_SIGN_ALG_ED25519,
                               MSG3, sizeof MSG3, NULL, 0, 0, &sig), EHEM_OK);
    assert_int_equal(ehem_verify(ctx, TEST_KID, EHEM_SIGN_ALG_ED25519,
                                 MSG3, sizeof MSG3, NULL, 0,
                                 sig->sig, sig->sig_len), EHEM_OK);
    ehem_signature_free(sig);

    /* 4 requests: ONE token acquisition served both sign and verify. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_token_scope(fake, 1, "keymgmt:use:" TEST_KID);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O) + device error mapping                              */
/* -------------------------------------------------------------------------- */

static void test_verify_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    static uint8_t big[EHEM_SIGN_MSG_MAX + 1];
    static uint8_t big_sig[EHEM_VERIFY_SIG_MAX + 1];
    static uint8_t big_ctx[EHEM_SIGN_SIG_CTX_MAX + 1];

    assert_int_equal(ehem_verify(NULL, TEST_KID, "Ed25519", MSG3, 3, NULL, 0,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, NULL, "Ed25519", MSG3, 3, NULL, 0,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, "not-a-kid", "Ed25519", MSG3, 3, NULL, 0,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, NULL, MSG3, 3, NULL, 0,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "", MSG3, 3, NULL, 0,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", NULL, 3, NULL, 0,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", MSG3, 0, NULL, 0,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", big, sizeof big,
                                 NULL, 0, SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", MSG3, 3, NULL, 0,
                                 NULL, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", MSG3, 3, NULL, 0,
                                 SIG4, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", MSG3, 3, NULL, 0,
                                 big_sig, sizeof big_sig), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", MSG3, 3, NULL, 5,
                                 SIG4, 4), EHEM_ERR_ARG);
    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", MSG3, 3, big_ctx,
                                 sizeof big_ctx, SIG4, 4), EHEM_ERR_ARG);

    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void expect_device_status(ehem_rc want_rc, long status, const char *body)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ve");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_verify(ctx, TEST_KID, "Ed25519", MSG3, 3, NULL, 0,
                                 SIG4, 4), want_rc);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-API-013 (the 2.0 device table on a crypto binding),
 *           REQ-OPS-003 (the exdsa/verify statuses, OAS 5943-5967) */
static void test_verify_device_errors(void **state)
{
    (void)state;
    /* 403 (scope not exact / sub == M) → SCOPE_DENIED. */
    expect_device_status(EHEM_ERR_SCOPE_DENIED, 403, NULL);
    /* 400 (malformed field, wrong key type for alg, a bad ECDSA length) →
     * ARG, http_status 400. */
    expect_device_status(EHEM_ERR_ARG, 400, NULL);
    /* 404 (kid not found, repository read error) → NOT_FOUND. */
    expect_device_status(EHEM_ERR_NOT_FOUND, 404, NULL);
    /* 409 (FLS / not initialised / busy / repository not ready) → STATE. */
    expect_device_status(EHEM_ERR_STATE, 409, NULL);
    /* 500 (not from the verification itself, OAS 5979-5982) → DEVICE. */
    expect_device_status(EHEM_ERR_DEVICE, 500, NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_verify_body_and_ok),
        cmocka_unit_test(test_verify_with_sig_ctx_verified_true),
        cmocka_unit_test(test_verify_false_is_verify_failed),
        cmocka_unit_test(test_verify_no_boolean_is_protocol),
        cmocka_unit_test(test_verify_one_json_document),
        cmocka_unit_test(test_verify_shares_sign_token),
        cmocka_unit_test(test_verify_arg_guards),
        cmocka_unit_test(test_verify_device_errors),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

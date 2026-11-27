/*
 * test_otp.c — the hmac/otp bindings ehem_otp_generate / ehem_otp_verify
 * (src/proto_crypto.c) driven offline through the fake transport.
 *
 * verifies: REQ-OPS-012 (bodies byte-exact: a TOTP generate with all
 *           defaults is exactly {kid, mode:"TOTP"}; use_time + time,
 *           digits 8 and period 60 add those three fields; time 0 and
 *           2^53 - 1 are sent exactly; a time without use_time is not sent
 *           (TOTP: the device clock); a HOTP generate is
 *           {kid, mode:"HOTP", counter} — counter 0 included; verify bodies
 *           add code and window, window 0 sent as 0, window 10 the maximum;
 *           the reply {code:"04193056", step:42} yields "04193056" (leading
 *           zero kept) and 42; a code of the wrong length, with a non-digit,
 *           not a string or missing, and a step that is missing, negative,
 *           a fraction or a string, or a step other than the one the
 *           request names (the HOTP counter, the TOTP T of time) →
 *           EHEM_ERR_PROTOCOL with code[] all zero and *step 0; verify
 *           {verified:true, step:N} → EHEM_OK and N,
 *           {verified:false} → EHEM_ERR_VERIFY_FAILED, http_status 200 and
 *           the window detail; {}, "true", 1, null, true without step (or a
 *           bad / duplicated step), a true whose step lies outside the
 *           requested window (HOTP, TOTP with time), a duplicated verified,
 *           trailing data, an empty or malformed 200 → EHEM_ERR_PROTOCOL;
 *           every guard — digits
 *           7, period 14 / 301, a period / use_time with HOTP, a counter with
 *           TOTP, time / counter 2^53, window 11, a
 *           5-digit code, "12345a", a 6-digit code with digits 8, a 7-digit
 *           code with digits 0, an invalid mode, NULL ctx / kid / p / code,
 *           a malformed kid, an http:// context — → EHEM_ERR_ARG with zero
 *           transport calls (generate: code[] zeroed); 400 / 403 / 404 / 406
 *           / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE / STATE /
 *           DEVICE on both calls; a 409 of the route on a device-clock TOTP
 *           → STATE with the clock detail (generate and verify; the verify
 *           payload kept), not for a HOTP or a TOTP with time, and not for a
 *           409 of the login challenge; generate and verify share ONE
 *           per-KID token; the internal ehem_proto_request_json_status
 *           reports the route's own status — an empty or malformed 2xx
 *           included — and 0 for a login-challenge failure)
 *
 * Helpers mirror test_hmac.c.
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
#include "proto_common.h"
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

static void set_now(void)
{
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_url(ehem_transport *fake, const char *url)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create(url, &opts, &ctx), EHEM_OK);
    return ctx;
}

static void push(ehem_transport *fake, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);
}

static void push_login(ehem_transport *fake, const char *tag)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    push(fake, 200, CHALLENGE_JSON);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                 (long long)(EJWT_FX_NOW + 100000), tag);
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    push(fake, 200, resp);
}

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_url(fake, "https://hem.local");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"
#define KIDJ     "{\"kid\":\"" TEST_KID "\","
#define PATH     "/api/crypto/hmac/otp"
#define CLOCK_DETAIL                                                         \
    PATH ": HTTP 409 (device state: self-test failure / not initialised / "  \
    "busy / repository not ready, or the device clock is not set: run "      \
    "ehem_system_checkin or pass a time)"

static ehem_otp_params totp(void)
{
    ehem_otp_params p;
    memset(&p, 0, sizeof p);
    p.mode = EHEM_OTP_TOTP;
    return p;
}

static ehem_otp_params hotp(uint64_t counter)
{
    ehem_otp_params p;
    memset(&p, 0, sizeof p);
    p.mode = EHEM_OTP_HOTP;
    p.counter = counter;
    return p;
}

static void assert_code_zero(const char code[EHEM_OTP_CODE_SIZE])
{
    size_t i;
    for (i = 0; i < EHEM_OTP_CODE_SIZE; i++) {
        if (code[i] != 0) {
            fail_msg("code[%u] = 0x%02x, expected all zero", (unsigned)i,
                     (unsigned)(unsigned char)code[i]);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* generate: bodies + decode                                                  */
/* -------------------------------------------------------------------------- */

static void test_otp_generate_bodies(void **state)
{
    ehem_otp_params p;
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t step = 99;
    const fake_captured_request *r;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "o1");
    push(fake, 200, "{\"code\":\"287082\",\"step\":59321000}");
    push(fake, 200, "{\"code\":\"04193056\",\"step\":18518518}");
    push(fake, 200, "{\"code\":\"000000\",\"step\":0}");
    push(fake, 200, "{\"code\":\"123456\",\"step\":30023997515803}");
    push(fake, 200, "{\"code\":\"755224\",\"step\":0}");
    push(fake, 200, "{\"code\":\"04193056\",\"step\":42}");
    push(fake, 200, "{\"code\":\"111111\",\"step\":59321001}");
    push(fake, 200, "{\"code\":\"222222\",\"step\":1}");

    ehem_ctx *ctx = logged_in_ctx(fake);

    /* TOTP, all defaults: exactly {kid, mode}. */
    p = totp();
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    assert_string_equal(code, "287082");
    assert_true(step == 59321000u);
    r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, PATH);
    assert_string_equal((const char *)r->body, KIDJ "\"mode\":\"TOTP\"}");

    /* use_time + digits 8 + period 60: the three fields, in check order. */
    p = totp();
    p.digits = 8;
    p.period = 60;
    p.use_time = 1;
    p.time = 1111111109u;
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    assert_string_equal(code, "04193056");
    assert_true(step == 18518518u);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        KIDJ "\"mode\":\"TOTP\",\"digits\":8,\"period\":60,"
                        "\"time\":1111111109}");

    /* time 0 with use_time is sent (not the device clock). */
    p = totp();
    p.use_time = 1;
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, NULL),
                     EHEM_OK);
    assert_string_equal(code, "000000");
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        KIDJ "\"mode\":\"TOTP\",\"time\":0}");

    /* The largest time, 2^53 - 1, and period 15 / digits 6 at their edges:
     * sent exactly. */
    p = totp();
    p.use_time = 1;
    p.time = UINT64_C(9007199254740991);
    p.period = 300;
    p.digits = 6;
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    assert_true(step == UINT64_C(30023997515803));
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
                        KIDJ "\"mode\":\"TOTP\",\"digits\":6,\"period\":300,"
                        "\"time\":9007199254740991}");

    /* HOTP counter 0: {kid, mode, counter}. */
    p = hotp(0);
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    assert_string_equal(code, "755224");
    assert_true(step == 0u);
    assert_string_equal((const char *)fake_transport_request(fake, 6)->body,
                        KIDJ "\"mode\":\"HOTP\",\"counter\":0}");

    /* HOTP 8 digits, counter 42: the leading zero kept. */
    p = hotp(42);
    p.digits = 8;
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    assert_string_equal(code, "04193056");
    assert_true(step == 42u);
    assert_string_equal((const char *)fake_transport_request(fake, 7)->body,
                        KIDJ "\"mode\":\"HOTP\",\"digits\":8,\"counter\":42}");

    /* A time without use_time is not sent (REQ-OPS-012): a TOTP stays on
     * the device clock — exactly {kid, mode} —, a HOTP sends its counter
     * only; neither is refused. */
    p = totp();
    p.time = 59;
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    assert_string_equal(code, "111111");
    assert_true(step == 59321001u);
    assert_string_equal((const char *)fake_transport_request(fake, 8)->body,
                        KIDJ "\"mode\":\"TOTP\"}");
    p = hotp(1);
    p.time = 59;
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    assert_true(step == 1u);
    assert_string_equal((const char *)fake_transport_request(fake, 9)->body,
                        KIDJ "\"mode\":\"HOTP\",\"counter\":1}");

    /* One acquisition for all eight. */
    assert_int_equal((int)fake_transport_request_count(fake), 10);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One generate against a queued 200 reply: rc, http_status, message, code[]
 * all zero and *step 0 on a failure. */
static void expect_generate_reply(const ehem_otp_params *p, const char *reply,
                                  ehem_rc want, long want_status,
                                  const char *want_msg)
{
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t step = 77;

    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "or");
    push(fake, 200, reply);
    ehem_ctx *ctx = logged_in_ctx(fake);
    memset(code, 'X', sizeof code);
    ehem_rc rc = ehem_otp_generate(ctx, TEST_KID, p, code, &step);
    if (rc != want) {
        print_error("reply %s: rc=%s, wanted %s\n", reply, ehem_rc_str(rc),
                    ehem_rc_str(want));
    }
    assert_int_equal(rc, want);
    assert_int_equal(ehem_last_error(ctx)->http_status, want_status);
    if (want_msg != NULL) {
        assert_string_equal(ehem_last_error(ctx)->message, want_msg);
    }
    assert_null(ehem_last_error(ctx)->device_payload);   /* a secret reply */
    assert_code_zero(code);
    assert_true(step == 0u);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_otp_generate_bad_replies(void **state)
{
    ehem_otp_params p6 = hotp(5);
    ehem_otp_params p8 = hotp(5);

    (void)state;
    p8.digits = 8;
    /* The code: wrong length, a non-digit, not a string, missing. */
    expect_generate_reply(&p6, "{\"code\":\"12345\",\"step\":5}",
                          EHEM_ERR_PROTOCOL, 200,
                          "crypto/hmac/otp: response 'code' missing or not 6 "
                          "decimal digits");
    expect_generate_reply(&p6, "{\"code\":\"1234567\",\"step\":5}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"code\":\"04193056\",\"step\":5}",
                          EHEM_ERR_PROTOCOL, 200, NULL);   /* 8 for 6 */
    expect_generate_reply(&p8, "{\"code\":\"287082\",\"step\":5}",
                          EHEM_ERR_PROTOCOL, 200,
                          "crypto/hmac/otp: response 'code' missing or not 8 "
                          "decimal digits");
    expect_generate_reply(&p6, "{\"code\":\"12345a\",\"step\":5}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"code\":\" 23456\",\"step\":5}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"code\":287082,\"step\":5}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"step\":5}", EHEM_ERR_PROTOCOL, 200, NULL);
    /* The step: missing, negative, a fraction, a string, null, too big. */
    expect_generate_reply(&p6, "{\"code\":\"287082\"}", EHEM_ERR_PROTOCOL, 200,
                          "crypto/hmac/otp: response has no integer 'step' "
                          ">= 0");
    expect_generate_reply(&p6, "{\"code\":\"287082\",\"step\":-1}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"code\":\"287082\",\"step\":1.5}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"code\":\"287082\",\"step\":\"5\"}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"code\":\"287082\",\"step\":null}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    expect_generate_reply(&p6, "{\"code\":\"287082\",\"step\":1e17}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    /* A step other than the one the request names: fail closed. */
    expect_generate_reply(&p6, "{\"code\":\"287082\",\"step\":6}",
                          EHEM_ERR_PROTOCOL, 200,
                          "crypto/hmac/otp: response 'step' is not the step "
                          "the request names (the HOTP counter / the TOTP T "
                          "of 'time')");
    expect_generate_reply(&p6, "{\"code\":\"287082\",\"step\":4}",
                          EHEM_ERR_PROTOCOL, 200, NULL);
    {
        /* The 1.3.1 firmware source prints the step as a C int: counter
         * 2^31 would come back as 2147483647 (saturated) or -2147483648. */
        ehem_otp_params big = hotp(UINT64_C(2147483648));
        expect_generate_reply(&big,
                              "{\"code\":\"287082\",\"step\":2147483647}",
                              EHEM_ERR_PROTOCOL, 200, NULL);
        expect_generate_reply(&big,
                              "{\"code\":\"287082\",\"step\":-2147483648}",
                              EHEM_ERR_PROTOCOL, 200, NULL);
    }
    {
        /* TOTP with time 59, period 30 → T = 1; period 60 → T = 0. */
        ehem_otp_params t = totp();
        t.use_time = 1;
        t.time = 59;
        expect_generate_reply(&t, "{\"code\":\"287082\",\"step\":0}",
                              EHEM_ERR_PROTOCOL, 200, NULL);
        expect_generate_reply(&t, "{\"code\":\"287082\",\"step\":2}",
                              EHEM_ERR_PROTOCOL, 200, NULL);
        t.period = 60;
        expect_generate_reply(&t, "{\"code\":\"287082\",\"step\":1}",
                              EHEM_ERR_PROTOCOL, 200, NULL);
    }
    /* Malformed / not an object: the secret path names the path only. */
    expect_generate_reply(&p6, "{\"code\":\"287082\"", EHEM_ERR_PROTOCOL, 0,
                          PATH ": malformed JSON response");
    expect_generate_reply(&p6, "[\"287082\"]", EHEM_ERR_PROTOCOL, 0,
                          PATH ": response is not a JSON object");
}

/* -------------------------------------------------------------------------- */
/* verify: bodies + the result                                                */
/* -------------------------------------------------------------------------- */

static void test_otp_verify_bodies_and_token_share(void **state)
{
    ehem_otp_params p;
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t step = 0;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "o3");
    push(fake, 200, "{\"code\":\"94287082\",\"step\":1}");
    push(fake, 200, "{\"verified\":true,\"step\":1}");
    push(fake, 200, "{\"verified\":true,\"step\":6}");
    push(fake, 200, "{\"verified\":true,\"step\":37037036}");

    ehem_ctx *ctx = logged_in_ctx(fake);

    p = totp();
    p.digits = 8;
    p.use_time = 1;
    p.time = 59;
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, code, &step),
                     EHEM_OK);
    /* window 0 is sent as 0 (the device default 1 is never relied on). */
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID, &p, code, 0, &step),
                     EHEM_OK);
    assert_true(step == 1u);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        KIDJ "\"mode\":\"TOTP\",\"digits\":8,\"time\":59,"
                        "\"code\":\"94287082\",\"window\":0}");

    /* HOTP look-ahead: counter 5, window 1, the match at 6. */
    p = hotp(5);
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID, &p, "123456", 1, &step),
                     EHEM_OK);
    assert_true(step == 6u);
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        KIDJ "\"mode\":\"HOTP\",\"counter\":5,"
                        "\"code\":\"123456\",\"window\":1}");

    /* The window maximum, the device clock, step_out NULL. */
    p = totp();
    p.period = 15;
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID, &p, "000000",
                                     EHEM_OTP_WINDOW_MAX, NULL), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
                        KIDJ "\"mode\":\"TOTP\",\"period\":15,"
                        "\"code\":\"000000\",\"window\":10}");

    /* challenge + token + generate + 3 verifies: one acquisition. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One HOTP verify (counter 7, window 1, "287082") against a queued 200
 * reply (`reply` NULL = an empty body). */
static void expect_verify_reply(const char *reply, ehem_rc want,
                                long want_status, const char *want_msg)
{
    ehem_otp_params p = hotp(7);
    uint64_t step = 55;

    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ov");
    push(fake, 200, reply);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_rc rc = ehem_otp_verify(ctx, TEST_KID, &p, "287082", 1, &step);
    if (rc != want) {
        print_error("reply %s: rc=%s, wanted %s\n",
                    reply != NULL ? reply : "(empty)", ehem_rc_str(rc),
                    ehem_rc_str(want));
    }
    assert_int_equal(rc, want);
    assert_int_equal(ehem_last_error(ctx)->http_status, want_status);
    if (want_msg != NULL) {
        assert_string_equal(ehem_last_error(ctx)->message, want_msg);
    }
    if (rc == EHEM_OK) {
        assert_true(step == 8u);
    } else {
        assert_true(step == 0u);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_otp_verify_results(void **state)
{
    static const char *const NO_BOOL[] = {
        "{}",
        "{\"verified\":\"true\"}",
        "{\"verified\":1}",
        "{\"verified\":null}",
        "{\"code\":\"287082\",\"step\":8}",   /* a compute-shaped reply */
    };
    static const char *const BAD_STEP[] = {
        "{\"verified\":true}",
        "{\"verified\":true,\"step\":-1}",
        "{\"verified\":true,\"step\":8.5}",
        "{\"verified\":true,\"step\":\"8\"}",
        "{\"verified\":true,\"step\":null}",
        "{\"verified\":true,\"step\":8,\"step\":9}",
    };
    size_t i;

    (void)state;
    expect_verify_reply("{\"verified\":true,\"step\":8}", EHEM_OK, 0, "");
    expect_verify_reply("{\"verified\":true,\"step\":8}\n", EHEM_OK, 0, "");
    expect_verify_reply("{\"verified\":false}", EHEM_ERR_VERIFY_FAILED, 200,
                        PATH ": OTP code does not match within the window");
    /* A false with a step is still false (the step is not read). */
    expect_verify_reply("{\"verified\":false,\"step\":8}",
                        EHEM_ERR_VERIFY_FAILED, 200, NULL);
    for (i = 0; i < sizeof NO_BOOL / sizeof NO_BOOL[0]; i++) {
        expect_verify_reply(NO_BOOL[i], EHEM_ERR_PROTOCOL, 200,
                            PATH ": response has no boolean 'verified'");
    }
    for (i = 0; i < sizeof BAD_STEP / sizeof BAD_STEP[0]; i++) {
        expect_verify_reply(BAD_STEP[i], EHEM_ERR_PROTOCOL, 200,
                            PATH ": a match without exactly one integer "
                            "'step' >= 0");
    }
    expect_verify_reply("{\"verified\":true,\"verified\":false,\"step\":8}",
                        EHEM_ERR_PROTOCOL, 200,
                        PATH ": response has more than one 'verified'");
    expect_verify_reply("{\"verified\":true,\"step\":8}garbage",
                        EHEM_ERR_PROTOCOL, 0,
                        PATH ": malformed JSON response");
    expect_verify_reply("[true]", EHEM_ERR_PROTOCOL, 0,
                        PATH ": response is not a JSON object");
    expect_verify_reply(NULL, EHEM_ERR_PROTOCOL, 200,
                        PATH ": empty response body");
}

/* One verify of `p` with `window` against the queued 200 `reply`: EHEM_OK
 * with `want_step`, or EHEM_ERR_PROTOCOL with the window detail, *step_out
 * 0 and the (plain) reply kept as the payload. */
static void expect_verify_step(const ehem_otp_params *p, unsigned window,
                               const char *reply, ehem_rc want,
                               uint64_t want_step)
{
    uint64_t step = 55;

    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ow");
    push(fake, 200, reply);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_rc rc = ehem_otp_verify(ctx, TEST_KID, p, "287082", window, &step);
    if (rc != want) {
        print_error("reply %s (window %u): rc=%s, wanted %s\n", reply, window,
                    ehem_rc_str(rc), ehem_rc_str(want));
    }
    assert_int_equal(rc, want);
    if (want == EHEM_OK) {
        assert_true(step == want_step);
    } else {
        assert_true(step == 0u);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_string_equal(ehem_last_error(ctx)->message,
                            PATH ": a match at a 'step' outside the requested "
                            "window");
        assert_non_null(ehem_last_error(ctx)->device_payload);
        assert_string_equal(ehem_last_error(ctx)->device_payload, reply);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A match is accepted only inside the window the request names (fail
 * closed); the device clock's T is unknown, so its steps pass unchecked. */
static void test_otp_verify_step_window(void **state)
{
    ehem_otp_params p;

    (void)state;
    /* HOTP counter 7, window 1: 7 .. 8. */
    p = hotp(7);
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":7}", EHEM_OK, 7);
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":8}", EHEM_OK, 8);
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":6}",
                       EHEM_ERR_PROTOCOL, 0);
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":9}",
                       EHEM_ERR_PROTOCOL, 0);
    expect_verify_step(&p, 0, "{\"verified\":true,\"step\":8}",
                       EHEM_ERR_PROTOCOL, 0);
    /* The largest counter: 2^53 - 1 itself matches. */
    p = hotp(UINT64_C(9007199254740991));
    expect_verify_step(&p, 10,
                       "{\"verified\":true,\"step\":9007199254740991}",
                       EHEM_OK, UINT64_C(9007199254740991));
    /* The firmware source's C-int print of a counter of 2^31. */
    p = hotp(UINT64_C(2147483648));
    expect_verify_step(&p, 0, "{\"verified\":true,\"step\":2147483647}",
                       EHEM_ERR_PROTOCOL, 0);

    /* TOTP time 1111111109 (T = 37037036), window 1: T - 1 .. T + 1. */
    p = totp();
    p.use_time = 1;
    p.time = 1111111109u;
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":37037035}",
                       EHEM_OK, 37037035u);
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":37037037}",
                       EHEM_OK, 37037037u);
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":37037034}",
                       EHEM_ERR_PROTOCOL, 0);
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":37037038}",
                       EHEM_ERR_PROTOCOL, 0);
    /* period 60 → T = 18518518. */
    p.period = 60;
    expect_verify_step(&p, 0, "{\"verified\":true,\"step\":18518518}",
                       EHEM_OK, 18518518u);
    expect_verify_step(&p, 0, "{\"verified\":true,\"step\":37037036}",
                       EHEM_ERR_PROTOCOL, 0);
    /* time 59 (T = 1), window 2: never below 0 — 0 .. 3. */
    p = totp();
    p.use_time = 1;
    p.time = 59;
    expect_verify_step(&p, 2, "{\"verified\":true,\"step\":0}", EHEM_OK, 0);
    expect_verify_step(&p, 2, "{\"verified\":true,\"step\":3}", EHEM_OK, 3);
    expect_verify_step(&p, 2, "{\"verified\":true,\"step\":4}",
                       EHEM_ERR_PROTOCOL, 0);
    /* The device clock: no step to compare. */
    p = totp();
    expect_verify_step(&p, 1, "{\"verified\":true,\"step\":123}", EHEM_OK,
                       123u);
}

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O)                                                    */
/* -------------------------------------------------------------------------- */

static void gen_refused(ehem_ctx *ctx, const ehem_otp_params *p)
{
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t step = 3;
    memset(code, 'X', sizeof code);
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, p, code, &step),
                     EHEM_ERR_ARG);
    assert_code_zero(code);
    assert_true(step == 0u);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
}

static void ver_refused(ehem_ctx *ctx, const ehem_otp_params *p,
                        const char *code, unsigned window)
{
    uint64_t step = 3;
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID, p, code, window, &step),
                     EHEM_ERR_ARG);
    assert_true(step == 0u);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
}

static void test_otp_arg_guards(void **state)
{
    ehem_otp_params p;
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t step = 3;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    /* NULL arguments (code[] zeroed even for a NULL ctx). */
    p = totp();
    memset(code, 'X', sizeof code);
    assert_int_equal(ehem_otp_generate(NULL, TEST_KID, &p, code, &step),
                     EHEM_ERR_ARG);
    assert_code_zero(code);
    assert_int_equal(ehem_otp_generate(ctx, NULL, &p, code, NULL),
                     EHEM_ERR_ARG);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: kid, params and code are required");
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, NULL, code, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &p, NULL, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_otp_verify(NULL, TEST_KID, &p, "123456", 0, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_otp_verify(ctx, NULL, &p, "123456", 0, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID, NULL, "123456", 0, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID, &p, NULL, 0, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_otp_generate(ctx, "nope", &p, code, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID "0", &p, "123456", 0,
                                     NULL), EHEM_ERR_ARG);

    /* An invalid mode value. */
    p = totp();
    p.mode = (ehem_otp_mode)2;
    gen_refused(ctx, &p);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: mode must be EHEM_OTP_TOTP or "
                        "EHEM_OTP_HOTP");
    ver_refused(ctx, &p, "123456", 0);
    /* digits 7 (and 1, 9). */
    p = totp();
    p.digits = 7;
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "1234567", 0);
    p.digits = 9;
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456789", 0);
    p.digits = 1;
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "1", 0);
    /* TOTP period 14 and 301; a counter with TOTP. */
    p = totp();
    p.period = 14;
    gen_refused(ctx, &p);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: period must be 0 (the device "
                        "default 30) or 15..300 seconds");
    ver_refused(ctx, &p, "123456", 1);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: period must be 0 (the device "
                        "default 30) or 15..300 seconds");
    p.period = 301;
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    p = totp();
    p.counter = 1;
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    /* HOTP with a period, with use_time (a time without use_time is not
     * refused — not sent: test_otp_generate_bodies). */
    p = hotp(1);
    p.period = 30;
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    p = hotp(1);
    p.use_time = 1;
    gen_refused(ctx, &p);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: a HOTP takes no time (use_time)");
    ver_refused(ctx, &p, "123456", 1);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: a HOTP takes no time (use_time)");
    /* time / counter of 2^53 (time range-checked without use_time too). */
    p = totp();
    p.use_time = 1;
    p.time = UINT64_C(9007199254740992);
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    p = totp();
    p.time = UINT64_C(9007199254740992);
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    p = hotp(UINT64_C(9007199254740992));
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    p = hotp(UINT64_MAX);
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    /* verify only: window 11, the code shape. */
    p = hotp(1);
    ver_refused(ctx, &p, "123456", EHEM_OTP_WINDOW_MAX + 1);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: window must be 0..10");
    ver_refused(ctx, &p, "123456", 1000u);
    ver_refused(ctx, &p, "12345", 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: code must be exactly 6 decimal "
                        "digits");
    ver_refused(ctx, &p, "12345a", 0);
    ver_refused(ctx, &p, "1234567", 0);
    ver_refused(ctx, &p, "", 0);
    ver_refused(ctx, &p, "-12345", 0);
    p.digits = 8;
    ver_refused(ctx, &p, "123456", 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hmac/otp: code must be exactly 8 decimal "
                        "digits");
    ver_refused(ctx, &p, "1234567a", 0);

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* An http:// context: refused before the bearer (REQ-NET-007). */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = ctx_url(fake, "http://hem.local");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    p = hotp(1);
    gen_refused(ctx, &p);
    ver_refused(ctx, &p, "123456", 1);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* device statuses and the device-clock 409                                   */
/* -------------------------------------------------------------------------- */

/* One generate and one verify, each against `status` with `body`. */
static void expect_status(const ehem_otp_params *p, long status,
                          const char *body, ehem_rc want,
                          const char *want_msg, int verify_payload)
{
    char code[EHEM_OTP_CODE_SIZE];
    uint64_t step;
    int which;

    for (which = 0; which < 2; which++) {
        set_now();
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "os");
        push(fake, status, body);
        ehem_ctx *ctx = logged_in_ctx(fake);
        ehem_rc rc;

        memset(code, 'X', sizeof code);
        step = 9;   /* each call must clear it */
        rc = (which == 0)
                 ? ehem_otp_generate(ctx, TEST_KID, p, code, &step)
                 : ehem_otp_verify(ctx, TEST_KID, p, "287082", 1, &step);
        assert_int_equal(rc, want);
        assert_int_equal(ehem_last_error(ctx)->http_status, status);
        assert_true(step == 0u);
        if (want_msg != NULL) {
            assert_string_equal(ehem_last_error(ctx)->message, want_msg);
        } else {
            assert_null(strstr(ehem_last_error(ctx)->message, "clock"));
        }
        if (which == 0) {
            assert_code_zero(code);
            assert_null(ehem_last_error(ctx)->device_payload);   /* secret */
        } else if (verify_payload && body != NULL) {
            /* The verify reply is not secret: its body is kept. */
            assert_non_null(ehem_last_error(ctx)->device_payload);
            assert_string_equal(ehem_last_error(ctx)->device_payload, body);
        }
        assert_int_equal((int)fake_transport_request_count(fake), 3);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-API-013 (the device table on hmac/otp, OAS 5682-5713) */
static void test_otp_device_statuses(void **state)
{
    ehem_otp_params h = hotp(7);
    ehem_otp_params t = totp();

    (void)state;
    t.use_time = 1;
    t.time = 59;
    expect_status(&h, 400, NULL, EHEM_ERR_ARG,
                  PATH ": HTTP 400 (rejected input)", 0);
    expect_status(&h, 403, NULL, EHEM_ERR_SCOPE_DENIED, NULL, 0);
    expect_status(&h, 404, NULL, EHEM_ERR_NOT_FOUND,
                  PATH ": HTTP 404 (not found)", 0);
    expect_status(&h, 406, NULL, EHEM_ERR_DEVICE,
                  PATH ": HTTP 406 (operation failed)", 0);
    expect_status(&h, 500, NULL, EHEM_ERR_DEVICE, NULL, 0);
    /* 409 on a HOTP and on a TOTP with time: the table's detail, no clock. */
    expect_status(&h, 409, "{\"x\":1}", EHEM_ERR_STATE, NULL, 1);
    expect_status(&t, 409, "{\"x\":1}", EHEM_ERR_STATE, NULL, 1);
}

static void test_otp_device_clock_409(void **state)
{
    ehem_otp_params t = totp();
    char code[EHEM_OTP_CODE_SIZE];

    (void)state;
    /* A 409 of the route on a device-clock TOTP: the clock detail, on both
     * calls; the verify keeps the body as its payload. */
    expect_status(&t, 409, "{\"x\":1}", EHEM_ERR_STATE, CLOCK_DETAIL, 1);
    expect_status(&t, 409, NULL, EHEM_ERR_STATE, CLOCK_DETAIL, 0);

    /* A 409 of the LOGIN challenge on the same TOTP is the auth layer's —
     * no clock detail (the route never answered). */
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push(fake, 409, NULL);
    ehem_ctx *ctx = logged_in_ctx(fake);
    memset(code, 'X', sizeof code);
    assert_int_equal(ehem_otp_generate(ctx, TEST_KID, &t, code, NULL),
                     EHEM_ERR_STATE);
    assert_null(strstr(ehem_last_error(ctx)->message, "clock"));
    assert_null(strstr(ehem_last_error(ctx)->message, PATH));
    assert_code_zero(code);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    push(fake, 409, NULL);
    assert_int_equal(ehem_otp_verify(ctx, TEST_KID, &t, "123456", 0, NULL),
                     EHEM_ERR_STATE);
    assert_null(strstr(ehem_last_error(ctx)->message, "clock"));
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The internal ehem_proto_request_json_status (the OTP generate's request
 * path): *status_out is the route's own reply status — a 2xx also when its
 * body is empty or not JSON (PROTOCOL), a mapped non-2xx — and 0 when the
 * route never answered (the login challenge refused).
 * verifies: REQ-API-013 (the reply status a binding keys detail on) */
static void test_json_status_route_status(void **state)
{
    static const char SCOPE[] = "keymgmt:use:" TEST_KID;
    ehem_json *root = NULL;
    long status;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "oj");
    push(fake, 200, NULL);
    push(fake, 200, "{\"code\"");
    push(fake, 409, NULL);
    push(fake, 200, "{\"ok\":1}");
    ehem_ctx *ctx = logged_in_ctx(fake);

    status = -1;
    assert_int_equal(ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, PATH,
                                                    "{}", SCOPE,
                                                    EHEM_TLS_REQ_DEFAULT,
                                                    EHEM_PROTO_SECRET, &root,
                                                    &status),
                     EHEM_ERR_PROTOCOL);
    assert_int_equal(status, 200);   /* the empty 2xx is the route's */
    assert_null(root);
    status = -1;
    assert_int_equal(ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, PATH,
                                                    "{}", SCOPE,
                                                    EHEM_TLS_REQ_DEFAULT,
                                                    EHEM_PROTO_SECRET, &root,
                                                    &status),
                     EHEM_ERR_PROTOCOL);
    assert_int_equal(status, 200);   /* a malformed 2xx too */
    assert_null(root);
    status = -1;
    assert_int_equal(ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, PATH,
                                                    "{}", SCOPE,
                                                    EHEM_TLS_REQ_DEFAULT,
                                                    EHEM_PROTO_SECRET, &root,
                                                    &status),
                     EHEM_ERR_STATE);
    assert_int_equal(status, 409);
    status = -1;
    assert_int_equal(ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, PATH,
                                                    "{}", SCOPE,
                                                    EHEM_TLS_REQ_DEFAULT,
                                                    EHEM_PROTO_SECRET, &root,
                                                    &status),
                     EHEM_OK);
    assert_int_equal(status, 200);
    assert_non_null(root);
    ehem_json_free_secret(root);
    root = NULL;
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* The login challenge answers 409: the route never answered → 0. */
    set_now();
    fake = fake_transport_new();
    assert_non_null(fake);
    push(fake, 409, NULL);
    ctx = logged_in_ctx(fake);
    status = -1;
    assert_int_equal(ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, PATH,
                                                    "{}", SCOPE,
                                                    EHEM_TLS_REQ_DEFAULT,
                                                    EHEM_PROTO_SECRET, &root,
                                                    &status),
                     EHEM_ERR_STATE);
    assert_int_equal(status, 0);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_null(root);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_otp_generate_bodies),
        cmocka_unit_test(test_otp_generate_bad_replies),
        cmocka_unit_test(test_otp_verify_bodies_and_token_share),
        cmocka_unit_test(test_otp_verify_results),
        cmocka_unit_test(test_otp_verify_step_window),
        cmocka_unit_test(test_otp_arg_guards),
        cmocka_unit_test(test_otp_device_statuses),
        cmocka_unit_test(test_otp_device_clock_409),
        cmocka_unit_test(test_json_status_route_status),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

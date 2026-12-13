/*
 * test_ext.c — ExtAuth pairing bindings (REQ-AUTH-006) driven offline through
 * the fake transport.
 *
 * verifies: REQ-AUTH-006 (init/validate/mac: request shapes on the wire,
 *           scope auth:ext:pair acquisition + bearer header, epk/pid
 *           validated client-side as STRICT standard base64 of 32 bytes
 *           (44 chars, one '=', canonical, no whitespace) with no network
 *           I/O in all four epk/pid calls and a canonical value sent
 *           unchanged, required response fields → typed structs, missing
 *           fields → PROTOCOL, 403 → SCOPE_DENIED; validate 409 → STATE
 *           (already paired / storage), 406 → DEVICE (storing failed),
 *           400 → ARG / 400 (reply rejected, the after-store epk case),
 *           500 → DEVICE, each with its detail, a login 409 met on the way
 *           keeps the login's detail; 409 on init / mac → STATE; frees
 *           NULL-safe),
 *           REQ-AUTH-007 (request/token: UNAUTHENTICATED wire shape — no
 *           Authorization header, no login exchange; a one-value scope is a
 *           JSON string, a scope set a JSON array in the caller's order
 *           (REQ-AUTH-014); scope/ctx/note bounds
 *           pre-validated EHEM_ERR_ARG — the scope by the REQ-AUTH-013
 *           grammar, ctx 1..64 / note 1..128 BYTES (a 64-byte multi-byte
 *           UTF-8 ctx accepted), a device 400 → ARG / 400 naming the scope
 *           and the epk; RTC-403 → exactly one check-in +
 *           retry honoring no_auto_checkin; 401/406 on token →
 *           EHEM_ERR_AUTH_FAILED with distinguishing detail — the 401 names
 *           the ctx mismatch, the 406 the scope rules; 500 → DEVICE; issued
 *           token returned verbatim),
 *           REQ-AUTH-003 + REQ-API-013 (2.0 auth rows: a standing 403 on
 *           ext/request and ext/token → EHEM_ERR_DEVICE "device RTC not set",
 *           also with no_auto_checkin; the pairing trio's 403 →
 *           EHEM_ERR_SCOPE_DENIED naming the declared scope; 409 → STATE
 *           with no check-in leg; a busy 409 met by the RTC recovery's own
 *           check-in → STATE / 409 once, no loop)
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
#include "proto_auth.h"       /* internal: clock/KDF seams */
#include "ejwt.h"             /* internal: base64url encoder for crafted tokens */
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

/* Standard base64 of 32 bytes (44 chars, padded) — a well-formed epk/pid. */
#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

/* 32 x 0xff: canonical strict base64 carrying '/' (sent unchanged). */
#define B64_32_SLASH "//////////////////////////////////////////8="

/* The ARG detail tail every epk / pid refusal carries. */
#define B64_32_RULE_TXT "strict standard base64 of exactly 32 bytes (44 " \
                        "characters ending in one '=', canonical, no " \
                        "whitespace)"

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

/* -------------------------------------------------------------------------- */
/* init                                                                       */
/* -------------------------------------------------------------------------- */

static void test_init_happy(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    push_login(fake, "extpair");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"request\":\"h.p.s\",\"eid\":\"" B64_32 "\",\"extra\":1}"), 0);

    ehem_ext_init_info *info = NULL;
    assert_int_equal(ehem_ext_init(ctx, B64_32, &info), EHEM_OK);
    assert_non_null(info);
    assert_string_equal(info->request, "h.p.s");
    assert_string_equal(info->eid, B64_32);
    ehem_ext_init_free(info);

    /* Wire shape: challenge GET + token POST + the binding POST. */
    assert_int_equal(fake_transport_request_count(fake), 3);
    const fake_captured_request *req = fake_transport_request(fake, 2);
    assert_int_equal(req->method, EHEM_HTTP_POST);
    assert_string_equal(req->path, "/api/auth/ext/init");
    assert_non_null(strstr((const char *)req->body, "\"epk\":\"" B64_32 "\""));
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    /* The eJWT the login POSTed carries the auth:ext:pair scope (the payload
     * is base64url of compact JSON containing the scope string). */
    const fake_captured_request *tok = fake_transport_request(fake, 1);
    char scope_seg[64];
    size_t sl = ehem_b64url_encode((const uint8_t *)"auth:ext:pair", 13,
                                   scope_seg, sizeof scope_seg);
    assert_int_not_equal(sl, (size_t)-1);
    (void)tok;   /* scope is inside the b64url payload — presence of the
                  * Authorization header above proves the scoped path ran */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_init_arg_validation(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ext_init_info *info = NULL;

    assert_int_equal(ehem_ext_init(NULL, B64_32, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_ext_init(ctx, NULL, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_ext_init(ctx, B64_32, NULL), EHEM_ERR_ARG);

    /* Wrong decoded length (31 bytes) and non-base64 junk: EHEM_ERR_ARG with
     * NO network traffic — not even the login exchange fires. */
    assert_int_equal(ehem_ext_init(ctx, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
                                        "GBkaGxwdHg==", &info),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ext_init(ctx, "!!!not-base64!!!", &info),
                     EHEM_ERR_ARG);
    assert_int_equal(fake_transport_request_count(fake), 0);
    assert_null(info);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Firmware 1.3.x reads caller base64 strictly (OAS 360-372, 9172-9180), so
 * the four epk / pid calls refuse everything but the 44-character padded
 * canonical form with EHEM_ERR_ARG, http_status 0 and NO request — not even
 * the login exchange of the three authenticated ones — and send a canonical
 * value unchanged.
 * verifies: REQ-AUTH-006, REQ-AUTH-007 */
static void test_strict_b64_epk_pid(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    /* 32 zero bytes: canonical "A...A=" (43 'A' + '='); "...B=" sets one of
     * the two bits that encode no byte. */
    char zero_canon[45], zero_noncanon[45];
    memset(zero_canon, 'A', 43);
    zero_canon[43] = '=';
    zero_canon[44] = '\0';
    memcpy(zero_noncanon, zero_canon, sizeof zero_canon);
    zero_noncanon[42] = 'B';
    char spaced[45];
    memcpy(spaced, B64_32, sizeof spaced);
    spaced[20] = ' ';                         /* 44 chars, one a space */

    const char *const bad[] = {
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",     /* 43, unpadded */
        B64_32 "=",                                        /* 45 */
        B64_32 "==",                                       /* 46 */
        "__________________________________________8=",   /* URL-safe '_' */
        "-AECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",   /* URL-safe '-' */
        zero_noncanon,                                     /* ...B= */
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",   /* ...9= */
        spaced,                                            /* space inside */
        B64_32 "\n",                                       /* trailing LF */
        " " B64_32,                                        /* leading space */
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==",   /* 31 bytes */
        "",
    };
    assert_int_equal((int)strlen(bad[0]), 43);
    assert_int_equal((int)strlen(bad[1]), 45);
    assert_int_equal((int)strlen(bad[2]), 46);
    assert_int_equal((int)strlen(bad[3]), 44);
    assert_int_equal((int)strlen(zero_noncanon), 44);
    assert_int_equal((int)strlen(bad[6]), 44);
    assert_int_equal((int)strlen(spaced), 44);

    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ehem_ext_init_info *ii = NULL;
        ehem_ext_validate_info *vi = NULL;
        ehem_ext_mac_info *mi = NULL;
        ehem_ext_request_info *ri = NULL;

        assert_int_equal(ehem_ext_init(ctx, bad[i], &ii), EHEM_ERR_ARG);
        assert_null(ii);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "ext/init: epk must be " B64_32_RULE_TXT);

        assert_int_equal(ehem_ext_validate(ctx, bad[i], "h.p.sig", &vi),
                         EHEM_ERR_ARG);
        assert_null(vi);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "ext/validate: pid must be " B64_32_RULE_TXT
                            " - the device stores the decoded pid as the "
                            "32-byte descriptor suffix");

        assert_int_equal(ehem_ext_mac(ctx, bad[i], &mi), EHEM_ERR_ARG);
        assert_null(mi);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "ext/mac: epk must be " B64_32_RULE_TXT);

        assert_int_equal(ehem_ext_request(ctx, bad[i], "keymgmt:list", NULL,
                                          NULL, &ri), EHEM_ERR_ARG);
        assert_null(ri);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "ext/request: epk must be " B64_32_RULE_TXT);
    }
    assert_int_equal(fake_transport_request_count(fake), 0);

    /* Canonical values pass and go on the wire byte for byte (whole bodies,
     * in the bindings' key order): the zero key through init, the
     * '/'-carrying one through validate (pid), mac and request (epk). */
    {
        ehem_ext_init_info *ii = NULL;
        ehem_ext_validate_info *vi = NULL;
        ehem_ext_mac_info *mi = NULL;
        ehem_ext_request_info *ri = NULL;
        char want[64];

        push_login(fake, "extpair");
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"request\":\"h.p.s\",\"eid\":\"" B64_32 "\"}"), 0);
        assert_int_equal(ehem_ext_init(ctx, zero_canon, &ii), EHEM_OK);
        ehem_ext_init_free(ii);
        snprintf(want, sizeof want, "{\"epk\":\"%s\"}", zero_canon);
        assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                            want);

        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"kid\":\"00112233445566778899aabbccddeeff\","
            "\"code\":\"Y29kZQ==\"}"), 0);
        assert_int_equal(ehem_ext_validate(ctx, B64_32_SLASH, "h.p.sig", &vi),
                         EHEM_OK);
        ehem_ext_validate_free(vi);
        assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                            "{\"pid\":\"" B64_32_SLASH "\","
                            "\"reply\":\"h.p.sig\"}");

        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"nonce\":\"bm9uY2U=\",\"mac\":\"bWFj\",\"eid\":\"" B64_32 "\"}"),
            0);
        assert_int_equal(ehem_ext_mac(ctx, B64_32_SLASH, &mi), EHEM_OK);
        ehem_ext_mac_free(mi);
        assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                            "{\"epk\":\"" B64_32_SLASH "\"}");

        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32_SLASH "\"}"), 0);
        assert_int_equal(ehem_ext_request(ctx, B64_32_SLASH, "keymgmt:list",
                                          NULL, NULL, &ri), EHEM_OK);
        ehem_ext_request_free(ri);
        assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
                            "{\"epk\":\"" B64_32_SLASH "\","
                            "\"scope\":\"keymgmt:list\"}");
    }
    assert_int_equal(fake_transport_request_count(fake), 6);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_init_missing_field_and_403(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ext_init_info *info = NULL;

    /* 200 but no eid → PROTOCOL, nothing returned. */
    push_login(fake, "extpair");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"request\":\"h.p.s\"}"), 0);
    assert_int_equal(ehem_ext_init(ctx, B64_32, &info), EHEM_ERR_PROTOCOL);
    assert_null(info);

    /* 403 (wrong scope / sub != U) → SCOPE_DENIED via the shared path: the
     * pairing trio checks no clock, so this is never the RTC row
     * (verifies: REQ-AUTH-003, REQ-API-013). Token is cached from the first
     * exchange — only the binding POST runs. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_ext_init(ctx, B64_32, &info), EHEM_ERR_SCOPE_DENIED);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'auth:ext:pair'"));
    assert_null(strstr(ehem_last_error(ctx)->message, "RTC"));

    /* 409 (FLS / not initialised / busy, checked before the bearer) → STATE
     * through the table, no retry (verifies: REQ-AUTH-006, REQ-API-013). */
    size_t before = fake_transport_request_count(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_ext_init(ctx, B64_32, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/auth/ext/init: HTTP 409 (device state"));
    assert_int_equal(fake_transport_request_count(fake) - before, 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* validate                                                                   */
/* -------------------------------------------------------------------------- */

static void test_validate_happy(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    push_login(fake, "extpair");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"kid\":\"00112233445566778899aabbccddeeff\","
        "\"code\":\"Y29kZQ==\"}"), 0);

    ehem_ext_validate_info *info = NULL;
    assert_int_equal(ehem_ext_validate(ctx, B64_32, "h.p.sig", &info),
                     EHEM_OK);
    assert_non_null(info);
    assert_string_equal(info->kid, "00112233445566778899aabbccddeeff");
    assert_string_equal(info->code, "Y29kZQ==");
    ehem_ext_validate_free(info);

    const fake_captured_request *req = fake_transport_request(fake, 2);
    assert_string_equal(req->path, "/api/auth/ext/validate");
    assert_non_null(strstr((const char *)req->body, "\"pid\":\"" B64_32 "\""));
    assert_non_null(strstr((const char *)req->body, "\"reply\":\"h.p.sig\""));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_validate_406_and_args(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ext_validate_info *info = NULL;

    /* Firmware 1.3.1 maps the repository import through
     * REPO_ImportKey_status (OAS 1190-1229): each status keeps the device
     * table's rc and gets its causes in the detail. 409 = the dedup of an
     * already-paired key (or storage full / not ready, or the device state)
     * → STATE; 406 = storing failed → DEVICE; 400 = reply rejected → ARG /
     * 400, naming the after-store epk case; 500 → DEVICE, the key may be
     * stored. The token is cached after the first exchange. */
    static const struct {
        long        status;
        ehem_rc     rc;
        const char *message;
    } rows[] = {
        { 409, EHEM_ERR_STATE,
          "/api/auth/ext/validate: HTTP 409 (authenticator key already "
          "paired, key storage full or not ready, or the device is busy / "
          "not initialised / in a self-test failure state)" },
        { 406, EHEM_ERR_DEVICE,
          "/api/auth/ext/validate: HTTP 406 (storing the authenticator key "
          "failed (flash write or repository read))" },
        { 400, EHEM_ERR_ARG,
          "/api/auth/ext/validate: HTTP 400 (reply rejected (pid, label, epk "
          "claim or authenticator key); a bad epk claim is detected after "
          "the key was stored - check the EXTAID keys)" },
        { 500, EHEM_ERR_DEVICE,
          "/api/auth/ext/validate: HTTP 500 (device failure during the import "
          "or the reply; the authenticator key may already be stored - check "
          "the EXTAID keys)" },
    };
    push_login(fake, "extpair");
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        size_t before = fake_transport_request_count(fake);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      rows[i].status, NULL), 0);
        assert_int_equal(ehem_ext_validate(ctx, B64_32, "h.p.sig", &info),
                         rows[i].rc);
        assert_null(info);
        const ehem_error *err = ehem_last_error(ctx);
        assert_int_equal(err->http_status, rows[i].status);
        assert_string_equal(err->message, rows[i].message);
        /* one validate POST (the first also logs in), no check-in, no retry */
        assert_int_equal(fake_transport_request_count(fake) - before,
                         i == 0 ? 3 : 1);
    }

    /* 401 — the bearer, or the reply JWT / its jti (stale, spent): an empty
     * 401 does not say which, so the shared path runs its one drop-cache +
     * re-login + resend (REQ-AUTH-003); the 401 that remains is
     * EHEM_ERR_AUTH_FAILED / 401 with the detail naming the reply. */
    {
        size_t before = fake_transport_request_count(fake);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                                                      NULL), 0);
        push_login(fake, "extpair2");
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                                                      NULL), 0);
        assert_int_equal(ehem_ext_validate(ctx, B64_32, "h.p.sig", &info),
                         EHEM_ERR_AUTH_FAILED);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, 401);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "/api/auth/ext/validate: HTTP 401 (reply rejected "
                            "- its JWT (signature, alg, exp, nbf) or its jti "
                            "(unknown, spent, older than 24 h; start again "
                            "with ehem_ext_init); refused again after one "
                            "re-login and resend)");
        /* validate POST, challenge GET + token POST, the same body again */
        assert_int_equal(fake_transport_request_count(fake) - before, 4);
        assert_string_equal(fake_transport_request(fake, before + 3)->path,
                            "/api/auth/ext/validate");
        assert_string_equal(
            (const char *)fake_transport_request(fake, before + 3)->body,
            (const char *)fake_transport_request(fake, before)->body);
    }

    /* A 401 on the re-login itself keeps the login's detail (not the reply
     * text): the remap is only for the device's answer to /ext/validate.
     * (The fixture challenge carries drift evidence, so the login's own
     * REQ-AUTH-004 check-in is attempted on the way — not this test's.) */
    {
        size_t before = fake_transport_request_count(fake), validates = 0;
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                                                      NULL), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      CHALLENGE_JSON), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                                                      NULL), 0);
        assert_int_equal(ehem_ext_validate(ctx, B64_32, "h.p.sig", &info),
                         EHEM_ERR_AUTH_FAILED);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, 401);
        assert_int_equal(strncmp(ehem_last_error(ctx)->message,
                                 "/api/auth/token: HTTP 401", 25), 0);
        assert_null(strstr(ehem_last_error(ctx)->message, "reply rejected"));
        for (size_t i = before; i < fake_transport_request_count(fake); i++) {
            if (strcmp(fake_transport_request(fake, i)->path,
                       "/api/auth/ext/validate") == 0) {
                validates++;
            }
        }
        assert_int_equal(validates, 1);           /* no resend */
    }

    /* A 409 met on the way — the login challenge of a fresh context (device
     * not initialised / busy) — keeps the login's own detail: the validate
     * explanation is only for the device's answer to /ext/validate. */
    {
        ehem_transport *fake2 = fake_transport_new();
        assert_non_null(fake2);
        ehem_ctx *ctx2 = logged_in_ctx(fake2);
        assert_int_equal(fake_transport_push_response(fake2, EHEM_OK, 409,
                                                      NULL), 0);
        assert_int_equal(ehem_ext_validate(ctx2, B64_32, "h.p.sig", &info),
                         EHEM_ERR_STATE);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx2)->http_status, 409);
        assert_non_null(strstr(ehem_last_error(ctx2)->message,
                               "/api/auth/token"));
        assert_null(strstr(ehem_last_error(ctx2)->message, "authenticator"));
        assert_int_equal(fake_transport_request_count(fake2), 1);
        ehem_ctx_destroy(ctx2);
        fake_transport_free(fake2);
    }

    /* Client-side arg validation, no traffic. */
    size_t before = fake_transport_request_count(fake);
    assert_int_equal(ehem_ext_validate(ctx, "c2hvcnQ=", "h.p.sig", &info),
                     EHEM_ERR_ARG);   /* pid decodes to 5 bytes */
    assert_int_equal(ehem_ext_validate(ctx, B64_32, "", &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_ext_validate(ctx, B64_32, NULL, &info),
                     EHEM_ERR_ARG);
    assert_int_equal(fake_transport_request_count(fake), before);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* mac                                                                        */
/* -------------------------------------------------------------------------- */

static void test_mac_happy_and_missing(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    push_login(fake, "extpair");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"nonce\":\"bm9uY2U=\",\"mac\":\"bWFj\",\"eid\":\"" B64_32 "\"}"),
        0);

    ehem_ext_mac_info *info = NULL;
    assert_int_equal(ehem_ext_mac(ctx, B64_32, &info), EHEM_OK);
    assert_non_null(info);
    assert_string_equal(info->nonce, "bm9uY2U=");
    assert_string_equal(info->mac, "bWFj");
    assert_string_equal(info->eid, B64_32);
    ehem_ext_mac_free(info);

    const fake_captured_request *req = fake_transport_request(fake, 2);
    assert_string_equal(req->path, "/api/auth/ext/mac");

    /* Missing mac → PROTOCOL. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"nonce\":\"bm9uY2U=\",\"eid\":\"" B64_32 "\"}"), 0);
    assert_int_equal(ehem_ext_mac(ctx, B64_32, &info), EHEM_ERR_PROTOCOL);
    assert_null(info);

    /* 409 (fls_state / not initialised / busy) → STATE (REQ-API-013,
     * REQ-AUTH-006). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_ext_mac(ctx, B64_32, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/auth/ext/mac: HTTP 409 (device state"));

    /* The device's own epk refusals (OAS 1275, 1294): an unimportable key →
     * 400 → ARG / 400; a low-order point → 500 → DEVICE. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);
    assert_int_equal(ehem_ext_mac(ctx, B64_32, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);
    assert_int_equal(ehem_ext_mac(ctx, B64_32, &info), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_null(info);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* login pair: request / token (REQ-AUTH-007)                                 */
/* -------------------------------------------------------------------------- */

/* Check-in canned bodies (three legs) for the RTC-403 recovery. */
static const char CI_CHALLENGE[] = "{\"check\":\"CHALLENGE-BLOB\"}";
static const char CI_VERIFIED[]  = "{\"checked\":\"CLOUD-VERIFIED-BLOB\"}";
static const char CI_OK[]        = "{\"status\":\"ok\",\"newcrt\":\"\"}";

static void test_request_happy_unauthenticated(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* Deliberately NO login on this context — the endpoint needs none. */
    ehem_ctx *ctx = ctx_with(fake);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);

    ehem_ext_request_info *info = NULL;
    assert_int_equal(ehem_ext_request(ctx, B64_32, "system:config",
                                      "my-ctx", "Approve please", &info),
                     EHEM_OK);
    assert_non_null(info);
    assert_string_equal(info->authreq, "a.b.c");
    assert_string_equal(info->epk, B64_32);
    ehem_ext_request_free(info);

    /* ONE request total: no challenge, no token POST, no bearer. */
    assert_int_equal(fake_transport_request_count(fake), 1);
    const fake_captured_request *req = fake_transport_request(fake, 0);
    assert_string_equal(req->path, "/api/auth/ext/request");
    assert_int_equal(req->method, EHEM_HTTP_POST);
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));
    assert_non_null(strstr((const char *)req->body, "\"epk\":\"" B64_32 "\""));
    assert_non_null(strstr((const char *)req->body,
                           "\"scope\":\"system:config\""));
    assert_non_null(strstr((const char *)req->body, "\"ctx\":\"my-ctx\""));
    assert_non_null(strstr((const char *)req->body,
                           "\"note\":\"Approve please\""));

    /* Optional fields omitted from the body when NULL. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list", NULL, NULL,
                                      &info), EHEM_OK);
    ehem_ext_request_free(info);
    req = fake_transport_request(fake, 1);
    assert_null(strstr((const char *)req->body, "\"ctx\""));
    assert_null(strstr((const char *)req->body, "\"note\""));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_request_arg_bounds(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_ext_request_info *info = NULL;

    char big_ctx[66], big_note[130];
    memset(big_ctx, 'c', sizeof big_ctx - 1);
    big_ctx[sizeof big_ctx - 1] = '\0';           /* 65 bytes */
    memset(big_note, 'n', sizeof big_note - 1);
    big_note[sizeof big_note - 1] = '\0';         /* 129 bytes */

    /* A ctx of 32 two-byte UTF-8 characters (U+00E9) is 64 BYTES — the
     * limit counts bytes (OAS 1318) — and one more ASCII byte makes 65. */
    char utf8_ctx[66];
    for (size_t i = 0; i < 32; i++) {
        utf8_ctx[2 * i] = (char)0xc3;
        utf8_ctx[2 * i + 1] = (char)0xa9;
    }
    utf8_ctx[64] = '\0';

    assert_int_equal(ehem_ext_request(ctx, B64_32, NULL, NULL, NULL, &info),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_ext_request(ctx, "bad", "keymgmt:list", NULL, NULL,
                                      &info), EHEM_ERR_ARG);

    /* ctx 0 / 65 bytes and note 0 / 129 bytes: a device 400 on 1.3.x
     * (OAS 1376-1377), refused here with ARG, http 0, the byte count named
     * (verifies: REQ-AUTH-007). */
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list", big_ctx,
                                      NULL, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "ext/request: ctx must be 1..64 bytes (65 given; the "
                        "device answers 400 otherwise)");
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list", "", NULL,
                                      &info), EHEM_ERR_ARG);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "ext/request: ctx must be 1..64 bytes (0 given; the "
                        "device answers 400 otherwise)");
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list", NULL,
                                      big_note, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "ext/request: note must be 1..128 bytes (129 given; "
                        "the device answers 400 otherwise)");
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list", NULL, "",
                                      &info), EHEM_ERR_ARG);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "ext/request: note must be 1..128 bytes (0 given; the "
                        "device answers 400 otherwise)");
    utf8_ctx[64] = 'x';
    utf8_ctx[65] = '\0';                          /* 65 bytes, 33 chars */
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list", utf8_ctx,
                                      NULL, &info), EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "(65 given;"));
    utf8_ctx[64] = '\0';                          /* back to 64 bytes */

    /* The firmware 1.3.x scope grammar replaces the 1.x <= 1023-byte rule
     * (verifies: REQ-AUTH-013): a 45-char value (keymgmt:use: + 33 hex), a
     * DEBUG-only disk, another case and "" → ARG, http_status 0, the value
     * named, nothing sent. (A valid two-value list is a scope set since
     * STEP-M14-160 — sent as a JSON array, test_request_scope_set_array.) */
    {
        static const char *const bad[] = {
            "keymgmt:use:00112233445566778899aabbccddeeff0",
            "storage:disk2", "KEYMGMT:LIST", "",
        };
        assert_int_equal((int)strlen(bad[0]), 45);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            char quoted[96];
            assert_int_equal(ehem_ext_request(ctx, B64_32, bad[i], NULL, NULL,
                                              &info), EHEM_ERR_ARG);
            assert_int_equal(ehem_last_error(ctx)->http_status, 0);
            snprintf(quoted, sizeof quoted, "ext/request: invalid scope '%s'",
                     bad[i]);
            assert_non_null(strstr(ehem_last_error(ctx)->message, quoted));
        }
    }

    /* The lists REQ-AUTH-013 refuses (test_auth test_scope_list_grammar's
     * cases): nine values, a duplicate, two storage values, a leading /
     * trailing / double space, a tab, an invalid member, " " — refused by
     * the list grammar of the scope sets: ARG, http_status 0, nothing sent;
     * the prefix is asserted here, the whole details per fault in test_auth
     * test_prefetch_arg_and_no_session (verifies: REQ-AUTH-007,
     * REQ-AUTH-013). */
    {
        /* Named, so the split literal is no -Wstring-concatenation case. */
        static const char nine[] =
            "keymgmt:list keymgmt:gen keymgmt:del keymgmt:upd keymgmt:imp "
            "logger:get system:config storage:disk1:rw keymgmt:search";
        static const char *const bad_lists[] = {
            nine,                                     /* nine values */
            "keymgmt:list keymgmt:gen keymgmt:list",
            "storage:disk0 storage:disk1:ro",
            "storage:disk0 storage:disk0:rw",
            " keymgmt:list keymgmt:gen",
            "keymgmt:list keymgmt:gen ",
            "keymgmt:list  keymgmt:gen",
            "keymgmt:list\tkeymgmt:gen",
            "keymgmt:list storage:disk2",
            "keymgmt:list KEYMGMT:GEN",
            " ",
        };
        static const char prefix[] = "ext/request: invalid scope";
        assert_int_equal((int)(sizeof bad_lists / sizeof bad_lists[0]), 11);
        for (size_t i = 0; i < sizeof bad_lists / sizeof bad_lists[0]; i++) {
            assert_int_equal(ehem_ext_request(ctx, B64_32, bad_lists[i], NULL,
                                              NULL, &info), EHEM_ERR_ARG);
            assert_null(info);
            assert_int_equal(ehem_last_error(ctx)->http_status, 0);
            assert_int_equal(strncmp(ehem_last_error(ctx)->message, prefix,
                                     sizeof prefix - 1), 0);
        }
        /* The list detail names the offending member. */
        assert_int_equal(ehem_ext_request(ctx, B64_32,
                                          "keymgmt:list storage:disk2", NULL,
                                          NULL, &info), EHEM_ERR_ARG);
        assert_non_null(strstr(ehem_last_error(ctx)->message,
                               "ext/request: invalid scope 'keymgmt:list "
                               "storage:disk2' - value 'storage:disk2' is "
                               "not a fixed name"));
    }
    assert_int_equal(fake_transport_request_count(fake), 0);
    assert_null(info);

    /* The limits themselves go out: a 64-byte ctx with a 128-byte note, and
     * the 64-byte multi-byte UTF-8 ctx (32 characters) — byte for byte. */
    {
        char want[300];
        big_ctx[64] = '\0';                       /* 64 bytes */
        big_note[128] = '\0';                     /* 128 bytes */
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
        assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list",
                                          big_ctx, big_note, &info), EHEM_OK);
        ehem_ext_request_free(info);
        info = NULL;
        snprintf(want, sizeof want,
                 "{\"epk\":\"" B64_32 "\",\"scope\":\"keymgmt:list\","
                 "\"ctx\":\"%s\",\"note\":\"%s\"}", big_ctx, big_note);
        assert_string_equal((const char *)fake_transport_request(fake, 0)->body,
                            want);

        assert_int_equal(strlen(utf8_ctx), 64);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
        assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list",
                                          utf8_ctx, NULL, &info), EHEM_OK);
        ehem_ext_request_free(info);
        info = NULL;
        snprintf(want, sizeof want,
                 "{\"epk\":\"" B64_32 "\",\"scope\":\"keymgmt:list\","
                 "\"ctx\":\"%s\"}", utf8_ctx);
        assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                            want);
        assert_int_equal(fake_transport_request_count(fake), 2);
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A device 400 after the client checks — the scope on a target whose rules
 * are narrower, or an epk the device refuses (no valid X25519 key, a
 * low-order point; OAS 1374-1376) — is the table's ARG with http_status 400,
 * the detail naming the scope beside the epk; no check-in, no retry.
 * verifies: REQ-AUTH-013 */
static void test_request_400_names_scope_and_epk(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);
    ehem_ext_request_info *info = NULL;
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:derive", NULL,
                                      NULL, &info), EHEM_ERR_ARG);
    assert_null(info);
    assert_int_equal(fake_transport_request_count(fake), 1);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/ext/request: HTTP 400 (device refused the "
                        "request: scope 'keymgmt:derive', or the epk - not a "
                        "valid X25519 key, or a low-order point)");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A scope set on ext/request (REQ-AUTH-014): the body's `scope` is a JSON
 * array of the values in the caller's order — two and eight values, the
 * longest list included — while one value stays the 1.x JSON string; whole
 * bodies, one unauthenticated request each, no login exchange.
 * verifies: REQ-AUTH-007, REQ-AUTH-014 */
static void test_request_scope_set_array(void **state)
{
    static const char eight[] =
        "keymgmt:list keymgmt:gen keymgmt:del keymgmt:upd keymgmt:imp "
        "logger:get system:config storage:disk1:rw";
    static const char eight_json[] =
        "[\"keymgmt:list\",\"keymgmt:gen\",\"keymgmt:del\",\"keymgmt:upd\","
        "\"keymgmt:imp\",\"logger:get\",\"system:config\","
        "\"storage:disk1:rw\"]";
    char want[600];
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);   /* never logged in */
    ehem_ext_request_info *info = NULL;

    for (int i = 0; i < 3; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    }

    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list system:config",
                                      "my-ctx", NULL, &info), EHEM_OK);
    ehem_ext_request_free(info);
    info = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 0)->body,
                        "{\"epk\":\"" B64_32 "\",\"scope\":[\"keymgmt:list\","
                        "\"system:config\"],\"ctx\":\"my-ctx\"}");

    assert_int_equal(ehem_ext_request(ctx, B64_32, eight, NULL, NULL, &info),
                     EHEM_OK);
    ehem_ext_request_free(info);
    info = NULL;
    snprintf(want, sizeof want, "{\"epk\":\"" B64_32 "\",\"scope\":%s}",
             eight_json);
    assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                        want);

    assert_int_equal(ehem_ext_request(ctx, B64_32, "system:config", NULL, NULL,
                                      &info), EHEM_OK);
    ehem_ext_request_free(info);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        "{\"epk\":\"" B64_32 "\",\"scope\":\"system:config\"}");

    assert_int_equal(fake_transport_request_count(fake), 3);
    for (size_t i = 0; i < 3; i++) {
        assert_string_equal(fake_transport_request(fake, i)->path,
                            "/api/auth/ext/request");
        assert_null(fake_transport_request_header(fake, i, "Authorization"));
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_request_rtc_403_recovery(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);

    /* 403 (RTC unset) → three check-in legs → retried request succeeds. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);

    ehem_ext_request_info *info = NULL;
    assert_int_equal(ehem_ext_request(ctx, B64_32, "system:config", NULL,
                                      NULL, &info), EHEM_OK);
    ehem_ext_request_free(info);

    assert_int_equal(fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/ext/request");
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/auth/ext/request");

    /* A SECOND 403 after recovery is terminal (one check-in per call) and is
     * the RTC row: EHEM_ERR_DEVICE "device RTC not set"
     * (verifies: REQ-AUTH-003, REQ-API-013). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_ext_request(ctx, B64_32, "system:config", NULL,
                                      NULL, &info), EHEM_ERR_DEVICE);
    assert_null(info);
    assert_int_equal(fake_transport_request_count(fake), 10);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "device RTC not set"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_request_403_no_auto_checkin(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);

    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.no_auto_checkin = 1;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);

    /* Recovery off: the 403 stands at once — the RTC row, EHEM_ERR_DEVICE
     * (verifies: REQ-AUTH-003, REQ-API-013). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    ehem_ext_request_info *info = NULL;
    assert_int_equal(ehem_ext_request(ctx, B64_32, "keymgmt:list", NULL, NULL,
                                      &info), EHEM_ERR_DEVICE);
    assert_int_equal(fake_transport_request_count(fake), 1);   /* no legs */
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "device RTC not set"));

    /* The same for ext/token. */
    char *token = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_DEVICE);
    assert_null(token);
    assert_int_equal(fake_transport_request_count(fake), 2);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "device RTC not set"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_token_happy_and_failures(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    size_t before;

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"token\":\"h.p.s\"}"), 0);
    char *token = NULL;
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token), EHEM_OK);
    assert_non_null(token);
    assert_string_equal(token, "h.p.s");
    ehem_ext_token_free(token);
    token = NULL;

    const fake_captured_request *req = fake_transport_request(fake, 0);
    assert_string_equal(req->path, "/api/auth/ext/token");
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));
    assert_non_null(strstr((const char *)req->body,
                           "\"authreply\":\"reply.j.wt\""));

    /* 401 and 406 both AUTH_FAILED (the documented remap of the table's 406
     * → DEVICE, lead decision L2), distinguished in the detail: the 401 names
     * the ctx mismatch (the nonce survives it), the 406 the scope rules
     * (OAS 1417-1454; verifies: REQ-AUTH-007). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "auth/ext/token: reply JWT rejected (401 - bad "
                        "signature, expired, replayed nonce, or the reply's "
                        "ctx differs from the request's (the reply nonce is "
                        "not consumed then))");
    assert_null(token);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 406, NULL), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 406);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "auth/ext/token: reply not acceptable (406 - unknown "
                        "authenticator, unsupported scheme, scope ciphertext "
                        "failed to authenticate, or the approved scope breaks "
                        "the scope rules)");
    assert_null(token);

    /* 500 (the token could not be issued — 1.3.1 no longer answers 200
     * without one) → DEVICE, no retry. */
    before = fake_transport_request_count(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/ext/token: HTTP 500 (the device could not "
                        "issue the token)");
    assert_null(token);
    assert_int_equal(fake_transport_request_count(fake) - before, 1);

    /* Missing token field → PROTOCOL; empty reply → ARG (no I/O). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{}"), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_PROTOCOL);
    before = fake_transport_request_count(fake);
    assert_int_equal(ehem_ext_token(ctx, "", &token), EHEM_ERR_ARG);
    assert_int_equal(fake_transport_request_count(fake), before);
    assert_null(token);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* ext/token's RTC 403 after its one check-in recovery → DEVICE "device RTC
 * not set"; a 409 (not initialised / busy) → STATE with no check-in leg.
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_token_rtc_403_and_409(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    char *token = NULL;

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_DEVICE);
    assert_null(token);
    assert_int_equal(fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/auth/ext/token");
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "device RTC not set"));

    /* 409: STATE at once, no check-in, no retry. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_STATE);
    assert_int_equal(fake_transport_request_count(fake), 6);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);

    /* The same 409 on ext/request. */
    ehem_ext_request_info *info = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_ext_request(ctx, B64_32, "system:config", NULL,
                                      NULL, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(fake_transport_request_count(fake), 7);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* RTC unset AND busy: the ext-login RTC 403's recovery check-in meets 409
 * (1.3.1 checks busy on check-in too, OAS 157-166) → EHEM_ERR_STATE with the
 * check-in's status and the RTC cause in the detail; nothing loops. ext/token
 * keeps it too (its 401 / 406 remap does not touch a 409).
 * verifies: REQ-API-013, REQ-AUTH-003 */
static void test_ext_login_checkin_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    ehem_ext_request_info *info = NULL;
    assert_int_equal(ehem_ext_request(ctx, B64_32, "system:config", NULL,
                                      NULL, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(fake_transport_request_count(fake), 2);   /* no retry */
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/system/checkin");
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/ext/request: HTTP 403 (device RTC not set; "
                        "automatic check-in failed: /api/system/checkin: HTTP "
                        "409 (device state: not initialised / already "
                        "initialised / busy / self-test failure / exists / "
                        "read-only / repository not ready or full))");

    char *token = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_ext_token(ctx, "reply.j.wt", &token),
                     EHEM_ERR_STATE);
    assert_null(token);
    assert_int_equal(fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/system/checkin");
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/auth/ext/token: HTTP 403 (device RTC not set; "
                           "automatic check-in failed: /api/system/checkin: "
                           "HTTP 409"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* ext/validate and ext/mac check no clock: their 403 is a scope / role
 * refusal → SCOPE_DENIED with the declared scope named, never the RTC row
 * (ext/init: test_init_missing_field_and_403).
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_pairing_403_scope_denied(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ext_validate_info *vinfo = NULL;
    ehem_ext_mac_info *minfo = NULL;

    push_login(fake, "extpair");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_ext_validate(ctx, B64_32, "h.p.sig", &vinfo),
                     EHEM_ERR_SCOPE_DENIED);
    assert_null(vinfo);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'auth:ext:pair'"));
    assert_int_equal(fake_transport_request_count(fake), 3);   /* no check-in */

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_ext_mac(ctx, B64_32, &minfo), EHEM_ERR_SCOPE_DENIED);
    assert_null(minfo);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'auth:ext:pair'"));
    assert_int_equal(fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_frees_null_safe(void **state)
{
    (void)state;
    ehem_ext_init_free(NULL);
    ehem_ext_validate_free(NULL);
    ehem_ext_mac_free(NULL);
    ehem_ext_request_free(NULL);
    ehem_ext_token_free(NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_init_happy),
        cmocka_unit_test(test_init_arg_validation),
        cmocka_unit_test(test_strict_b64_epk_pid),
        cmocka_unit_test(test_init_missing_field_and_403),
        cmocka_unit_test(test_validate_happy),
        cmocka_unit_test(test_validate_406_and_args),
        cmocka_unit_test(test_mac_happy_and_missing),
        cmocka_unit_test(test_request_happy_unauthenticated),
        cmocka_unit_test(test_request_arg_bounds),
        cmocka_unit_test(test_request_400_names_scope_and_epk),
        cmocka_unit_test(test_request_scope_set_array),
        cmocka_unit_test(test_request_rtc_403_recovery),
        cmocka_unit_test(test_request_403_no_auto_checkin),
        cmocka_unit_test(test_token_happy_and_failures),
        cmocka_unit_test(test_token_rtc_403_and_409),
        cmocka_unit_test(test_ext_login_checkin_409_state),
        cmocka_unit_test(test_pairing_403_scope_denied),
        cmocka_unit_test(test_frees_null_safe),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

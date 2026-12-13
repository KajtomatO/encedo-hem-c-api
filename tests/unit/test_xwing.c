/*
 * test_xwing.c — the X-Wing encaps / decaps bindings (src/proto_crypto.c)
 * driven offline through the fake transport: the bodies, the two-value
 * scope set behind one bearer (REQ-AUTH-014), the reply checks, the
 * pre-validation and the device statuses.
 *
 * verifies: REQ-OPS-014 (encaps body exactly {kid, ext_kid}, decaps {kid,
 *           ext_kid, ct} with the KIDs in the caller's case; a 32-byte ss +
 *           1120-byte ct reply fills *out, alg "X-Wing"; the first call's
 *           auth/token eJWT `scope` claim is the two-value array; the set
 *           entry then serves ehem_xwing_decaps on the pair,
 *           ehem_mlkem_encaps(kid) and ehem_key_get(ext_kid) with no
 *           further acquisition; a single-value keymgmt:use:<kid> entry
 *           does not serve the pair — one acquisition of the pair; a 401
 *           drops the pair's entry and the single re-acquisition requests
 *           the two-value set; NULL ctx / kid / ext_kid / out / ct, malformed
 *           KIDs, kid == ext_kid (also in another case) and decaps ct_len 0
 *           / 1119 / 1121 → EHEM_ERR_ARG, http_status 0, no transport call
 *           and no token request; an encaps ct of 1119 / 1121 B, an ss of
 *           31 / 33 B, a missing ss / ct or bad base64 → EHEM_ERR_PROTOCOL,
 *           *out NULL; 400 / 403 / 404 / 406 / 409 / 500 → ARG /
 *           SCOPE_DENIED / NOT_FOUND / DEVICE / STATE / DEVICE for both
 *           calls)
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
#include "ehem/keymgmt.h"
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

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

/* "hdr.<b64url {"exp":…,"k":tag}>.sig" — a bearer the cache can read. */
static void make_token(const char *tag, char *out, size_t cap)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                     (long long)(EJWT_FX_NOW + 100000), tag);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                                   sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(out, cap, "hdr.%s.sig", seg);
}

/* Queue one passphrase acquisition: the challenge and the token reply. */
static void push_login(ehem_transport *fake, const char *tag)
{
    char tok[256], resp[400];
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    make_token(tag, tok, sizeof tok);
    snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp),
                     0);
}

/* Request `i` carried Authorization: Bearer <the token of `tag`>. */
static void assert_bearer(ehem_transport *fake, size_t i, const char *tag)
{
    char tok[256], want[300];
    make_token(tag, tok, sizeof tok);
    snprintf(want, sizeof want, "Bearer %s", tok);
    assert_string_equal(fake_transport_request_header(fake, i,
                                                      "Authorization"),
                        want);
}

/* Assert login POST `i` carried exactly the eJWT scope claim `want_json`
 * (the claim is the payload's last member, ejwt.h). */
static void assert_post_scope(ehem_transport *fake, size_t i,
                              const char *want_json)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    const char *q, *d1, *d2, *s;
    char payload[1024];
    uint8_t raw[1024];
    size_t len, n;

    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/auth/token");
    assert_memory_equal(r->body, "{\"auth\":\"", 9);
    q = (const char *)r->body + 9;
    d1 = strchr(q, '.');
    assert_non_null(d1);
    d2 = strchr(d1 + 1, '.');
    assert_non_null(d2);
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    assert_int_not_equal(n, (size_t)-1);
    assert_true(n < sizeof payload);
    memcpy(payload, raw, n);
    payload[n] = '\0';
    s = strstr(payload, "\"scope\":");
    assert_non_null(s);
    s += 8;
    len = strlen(s);
    assert_true(len >= 2 && s[len - 1] == '}');
    assert_int_equal((int)(len - 1), (int)strlen(want_json));
    assert_memory_equal(s, want_json, len - 1);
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

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 13u);
    }
}

/* The ML-KEM-768 kid in upper case (sent as given), the X25519 kid in
 * lower case. */
#define KID_M "09BD0958E1499ECFD51EA62A3F49A84C"
#define KID_X "a1b2c3d4e5f60718293a4b5c6d7e8f90"
#define SET_JSON "[\"keymgmt:use:" KID_M "\",\"keymgmt:use:" KID_X "\"]"
#define ENCAPS_PATH "/api/crypto/pqc/xwing/encaps"
#define DECAPS_PATH "/api/crypto/pqc/xwing/decaps"

/* 32 bytes of 0x41 ('A'). */
#define SS_B64 "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
#define DECAPS_RESP "{\"alg\":\"X-Wing\",\"ss\":\"" SS_B64 "\"}"

/* A {alg, ss, ct} encaps reply with `ct_len` bytes of ct (heap); a NULL
 * `ss_b64` leaves `ss` out. */
static char *encaps_reply(size_t ct_len, const char *ss_b64)
{
    uint8_t ct[1200];
    char *b64, *resp;
    size_t cap;

    assert_true(ct_len <= sizeof ct);
    fill(ct, ct_len, 0x21);
    b64 = b64_of(ct, ct_len);
    cap = strlen(b64) + 128;
    resp = malloc(cap);
    assert_non_null(resp);
    if (ss_b64 != NULL) {
        snprintf(resp, cap,
                 "{\"alg\":\"X-Wing\",\"ss\":\"%s\",\"ct\":\"%s\"}", ss_b64,
                 b64);
    } else {
        snprintf(resp, cap, "{\"alg\":\"X-Wing\",\"ct\":\"%s\"}", b64);
    }
    free(b64);
    return resp;
}

static char *dup_str(const char *lit)
{
    size_t n = strlen(lit) + 1;
    char *p = malloc(n);
    assert_non_null(p);
    memcpy(p, lit, n);
    return p;
}

static void push_encaps_reply(ehem_transport *fake)
{
    char *resp = encaps_reply(EHEM_XWING_CT_LEN, SS_B64);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp),
                     0);
    free(resp);
}

/* -------------------------------------------------------------------------- */
/* Bodies, the reply, the scope set                                            */
/* -------------------------------------------------------------------------- */

/* Encaps and decaps on one pair: bodies byte-exact (KIDs as given), the
 * result filled, ONE acquisition whose eJWT scope claim is the two-value
 * array; that entry then serves decaps, ehem_mlkem_encaps(kid) and
 * ehem_key_get(ext_kid) — no further acquisition, the same bearer. */
static void test_xwing_bodies_and_one_login(void **state)
{
    uint8_t want_ct[EHEM_XWING_CT_LEN];
    char *ct_b64, want[2200];
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    ehem_mlkem_encaps_result *me = NULL;
    ehem_key_details *d = NULL;
    (void)state;
    set_now(EJWT_FX_NOW);
    fill(want_ct, sizeof want_ct, 0x21);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "pair");
    push_encaps_reply(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  DECAPS_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"alg\":\"MLKEM768\",\"ss\":\"" SS_B64 "\",\"ct\":\"BAULDA==\"}"),
        0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"type\":\"CURVE25519\",\"pubkey\":\"" SS_B64 "\","
        "\"updated\":100}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_xwing_encaps(ctx, KID_M, KID_X, &er), EHEM_OK);
    assert_non_null(er);
    assert_string_equal(er->alg, "X-Wing");
    assert_int_equal((int)er->ct_len, EHEM_XWING_CT_LEN);
    assert_memory_equal(er->ct, want_ct, EHEM_XWING_CT_LEN);
    for (int i = 0; i < EHEM_MLKEM_SS_LEN; i++) {
        assert_int_equal(er->ss[i], 0x41);
    }
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    /* challenge GET, token POST (the set's array claim), the encaps. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_post_scope(fake, 1, SET_JSON);
    assert_string_equal(fake_transport_request(fake, 2)->path, ENCAPS_PATH);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        "{\"kid\":\"" KID_M "\",\"ext_kid\":\"" KID_X "\"}");
    assert_bearer(fake, 2, "pair");

    assert_int_equal(ehem_xwing_decaps(ctx, KID_M, KID_X, er->ct, er->ct_len,
                                       &ds), EHEM_OK);
    assert_non_null(ds);
    assert_string_equal(ds->alg, "X-Wing");
    assert_memory_equal(ds->ss, er->ss, EHEM_MLKEM_SS_LEN);
    ct_b64 = b64_of(want_ct, sizeof want_ct);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID_M "\",\"ext_kid\":\"" KID_X "\",\"ct\":\"%s\"}",
             ct_b64);
    free(ct_b64);
    assert_string_equal(fake_transport_request(fake, 3)->path, DECAPS_PATH);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        want);
    assert_bearer(fake, 3, "pair");

    /* The pair's entry serves each key alone. The get record's shape is
     * REQ-KEY-003's; only the wire is asserted here. */
    assert_int_equal(ehem_mlkem_encaps(ctx, KID_M, &me), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/crypto/pqc/mlkem/encaps");
    assert_bearer(fake, 4, "pair");
    if (ehem_key_get(ctx, KID_X, &d) == EHEM_OK) {
        ehem_key_details_free(d);
    }
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/keymgmt/get/" KID_X);
    assert_bearer(fake, 5, "pair");
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_mlkem_encaps_result_free(me);
    ehem_mlkem_encaps_result_free(er);
    ehem_mlkem_secret_free(ds);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A context that holds only keymgmt:use:<kid> (an earlier ML-KEM call)
 * acquires the pair ONCE for X-Wing — a single-value entry does not serve
 * the set — and the pair then serves decaps. */
static void test_xwing_single_value_entry_acquires_pair(void **state)
{
    static uint8_t ct[EHEM_XWING_CT_LEN];
    ehem_mlkem_encaps_result *me = NULL, *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "one");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"alg\":\"MLKEM768\",\"ss\":\"" SS_B64 "\",\"ct\":\"BAULDA==\"}"),
        0);
    push_login(fake, "pair");
    push_encaps_reply(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  DECAPS_RESP), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_mlkem_encaps(ctx, KID_M, &me), EHEM_OK);
    assert_post_scope(fake, 1, "\"keymgmt:use:" KID_M "\"");

    assert_int_equal(ehem_xwing_encaps(ctx, KID_M, KID_X, &er), EHEM_OK);
    assert_int_equal(ehem_xwing_decaps(ctx, KID_M, KID_X, ct, sizeof ct, &ds),
                     EHEM_OK);
    /* login(2) + mlkem + login(2, the array) + encaps + decaps. */
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_post_scope(fake, 4, SET_JSON);
    assert_bearer(fake, 5, "pair");
    assert_bearer(fake, 6, "pair");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_mlkem_encaps_result_free(me);
    ehem_mlkem_encaps_result_free(er);
    ehem_mlkem_secret_free(ds);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 401 on the X-Wing request drops the pair's entry, and the ONE
 * re-acquisition requests the two-value set again (the array claim); the
 * retry carries the new bearer on a fresh connection, and the pair is then
 * served by it. */
static void test_xwing_401_reacquires_pair(void **state)
{
    static uint8_t ct[EHEM_XWING_CT_LEN];
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "old");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL),
                     0);
    push_login(fake, "new");
    push_encaps_reply(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  DECAPS_RESP), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_xwing_encaps(ctx, KID_M, KID_X, &er), EHEM_OK);
    /* login(2) + encaps(401) + re-login(2) + retry(200) = 6. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_post_scope(fake, 1, SET_JSON);
    assert_bearer(fake, 2, "old");
    assert_post_scope(fake, 4, SET_JSON);
    assert_string_equal(fake_transport_request(fake, 5)->path, ENCAPS_PATH);
    assert_true(fake_transport_request(fake, 5)->fresh_connection);
    assert_bearer(fake, 5, "new");

    assert_int_equal(ehem_xwing_decaps(ctx, KID_M, KID_X, ct, sizeof ct, &ds),
                     EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_bearer(fake, 6, "new");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_mlkem_encaps_result_free(er);
    ehem_mlkem_secret_free(ds);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Pre-validation                                                              */
/* -------------------------------------------------------------------------- */

/* Both calls with these KIDs: ARG, http_status 0, *out NULL. */
static void expect_kids_refused(ehem_ctx *ctx, const char *kid,
                                const char *ext_kid)
{
    static uint8_t ct[EHEM_XWING_CT_LEN];
    ehem_mlkem_encaps_result *er = (ehem_mlkem_encaps_result *)0x1;
    ehem_mlkem_secret *ds = (ehem_mlkem_secret *)0x1;

    assert_int_equal(ehem_xwing_encaps(ctx, kid, ext_kid, &er), EHEM_ERR_ARG);
    assert_null(er);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal(ehem_xwing_decaps(ctx, kid, ext_kid, ct, sizeof ct, &ds),
                     EHEM_ERR_ARG);
    assert_null(ds);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
}

static void test_xwing_arg_guards(void **state)
{
    static uint8_t ct[EHEM_XWING_CT_LEN + 1];
    static const size_t bad_len[] = { 0, 1, 1088, EHEM_XWING_CT_LEN - 1,
                                      EHEM_XWING_CT_LEN + 1 };
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_xwing_encaps(NULL, KID_M, KID_X, &er), EHEM_ERR_ARG);
    assert_int_equal(ehem_xwing_decaps(NULL, KID_M, KID_X, ct,
                                       EHEM_XWING_CT_LEN, &ds), EHEM_ERR_ARG);
    assert_int_equal(ehem_xwing_encaps(ctx, KID_M, KID_X, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal(ehem_xwing_decaps(ctx, KID_M, KID_X, ct,
                                       EHEM_XWING_CT_LEN, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_xwing_decaps(ctx, KID_M, KID_X, NULL,
                                       EHEM_XWING_CT_LEN, &ds), EHEM_ERR_ARG);
    assert_null(ds);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    expect_kids_refused(ctx, NULL, KID_X);
    expect_kids_refused(ctx, KID_M, NULL);
    expect_kids_refused(ctx, "nope", KID_X);
    expect_kids_refused(ctx, KID_M, "a1b2c3d4e5f60718293a4b5c6d7e8f9");
    expect_kids_refused(ctx, KID_M, "a1b2c3d4e5f60718293a4b5c6d7e8f900");
    expect_kids_refused(ctx, "09BD0958E1499ECFD51EA62A3F49A84G", KID_X);
    /* The same key: equal, and equal ignoring the hex case. */
    expect_kids_refused(ctx, KID_X, KID_X);
    expect_kids_refused(ctx, KID_M, "09bd0958e1499ecfd51ea62a3f49a84c");
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/xwing/decaps: kid and ext_kid name the same "
                        "key (an X-Wing pair is an MLKEM768 key and a "
                        "CURVE25519 key)");

    for (i = 0; i < sizeof bad_len / sizeof bad_len[0]; i++) {
        ds = (ehem_mlkem_secret *)0x1;
        assert_int_equal(ehem_xwing_decaps(ctx, KID_M, KID_X, ct, bad_len[i],
                                           &ds), EHEM_ERR_ARG);
        assert_null(ds);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "crypto/xwing/decaps: ct must be exactly 1120 "
                            "bytes (ct_M || ct_X)");
    }

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    /* the public sizes */
    assert_int_equal(EHEM_XWING_CT_LEN, 1120);
    assert_int_equal(EHEM_XWING_PUBKEY_LEN, 1216);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Malformed replies                                                           */
/* -------------------------------------------------------------------------- */

static void test_xwing_bad_replies_are_protocol(void **state)
{
    static uint8_t ct[EHEM_XWING_CT_LEN];
    /* 31 / 33 bytes of 0x41. */
    static const char ss31[] = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==";
    static const char ss33[] = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB";
    char *replies[9];
    size_t i, n = 0;
    (void)state;
    set_now(EJWT_FX_NOW);

    replies[n++] = encaps_reply(EHEM_XWING_CT_LEN - 1, SS_B64);
    replies[n++] = encaps_reply(EHEM_XWING_CT_LEN + 1, SS_B64);
    replies[n++] = encaps_reply(EHEM_XWING_CT_LEN, ss31);
    replies[n++] = encaps_reply(EHEM_XWING_CT_LEN, ss33);
    replies[n++] = encaps_reply(EHEM_XWING_CT_LEN, "not*base64");
    replies[n++] = dup_str("{\"alg\":\"X-Wing\",\"ss\":\"" SS_B64 "\"}");
    replies[n++] = encaps_reply(EHEM_XWING_CT_LEN, NULL);   /* no ss */
    replies[n++] = dup_str("{\"ss\":\"" SS_B64 "\",\"ct\":\"@@@@\"}");
    replies[n++] = dup_str("{\"ss\":\"" SS_B64 "\",\"ct\":7}");

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "bad");
    for (i = 0; i < n; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      replies[i]), 0);
    }
    /* decaps: an ss of 31 / 33 bytes, none, not base64. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"alg\":\"X-Wing\",\"ss\":\"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"
        "QQ==\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"alg\":\"X-Wing\",\"ss\":\"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"
        "QUFB\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"alg\":\"X-Wing\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"ss\":\"*\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < n; i++) {
        ehem_mlkem_encaps_result *er = (ehem_mlkem_encaps_result *)0x1;
        ehem_rc rc = ehem_xwing_encaps(ctx, KID_M, KID_X, &er);
        if (rc != EHEM_ERR_PROTOCOL) {
            print_error("reply %u: rc=%s\n", (unsigned)i, ehem_rc_str(rc));
        }
        assert_int_equal(rc, EHEM_ERR_PROTOCOL);
        assert_null(er);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    }
    for (i = 0; i < 4; i++) {
        ehem_mlkem_secret *ds = (ehem_mlkem_secret *)0x1;
        assert_int_equal(ehem_xwing_decaps(ctx, KID_M, KID_X, ct, sizeof ct,
                                           &ds), EHEM_ERR_PROTOCOL);
        assert_null(ds);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 2 + (int)n + 4);

    for (i = 0; i < n; i++) {
        free(replies[i]);
    }
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Device statuses                                                             */
/* -------------------------------------------------------------------------- */

static void expect_status(int decaps, ehem_rc want_rc, long status)
{
    static uint8_t ct[EHEM_XWING_CT_LEN];
    ehem_rc rc;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "st");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL),
                     0);
    ehem_ctx *ctx = logged_in_ctx(fake);
    if (decaps) {
        ehem_mlkem_secret *ds = NULL;
        rc = ehem_xwing_decaps(ctx, KID_M, KID_X, ct, sizeof ct, &ds);
        assert_null(ds);
    } else {
        ehem_mlkem_encaps_result *er = NULL;
        rc = ehem_xwing_encaps(ctx, KID_M, KID_X, &er);
        assert_null(er);
    }
    assert_int_equal(rc, want_rc);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* OAS 7232-7254 (encaps), 7308-7331 (decaps) through the device table.
 * verifies: REQ-OPS-014, REQ-API-013 */
static void test_xwing_device_statuses(void **state)
{
    int decaps;
    (void)state;
    for (decaps = 0; decaps <= 1; decaps++) {
        expect_status(decaps, EHEM_ERR_ARG, 400);
        expect_status(decaps, EHEM_ERR_SCOPE_DENIED, 403);
        expect_status(decaps, EHEM_ERR_NOT_FOUND, 404);
        expect_status(decaps, EHEM_ERR_DEVICE, 406);
        expect_status(decaps, EHEM_ERR_STATE, 409);
        expect_status(decaps, EHEM_ERR_DEVICE, 500);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_xwing_bodies_and_one_login),
        cmocka_unit_test(test_xwing_single_value_entry_acquires_pair),
        cmocka_unit_test(test_xwing_401_reacquires_pair),
        cmocka_unit_test(test_xwing_arg_guards),
        cmocka_unit_test(test_xwing_bad_replies_are_protocol),
        cmocka_unit_test(test_xwing_device_statuses),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

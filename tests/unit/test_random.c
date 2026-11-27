/*
 * test_random.c — ehem_random over GET /api/crypto/random/<n>
 * (src/proto_crypto.c) and the any-token request posture of the shared
 * request path (src/proto_common.c, src/proto_auth.c), driven offline
 * through the fake transport.
 *
 * verifies: REQ-OPS-010 (len 32 → one GET /api/crypto/random/32 with no
 *           body, the reply's 32 bytes in buf; 8193 → 8192 then 1, 16384 →
 *           8192 twice, buf the concatenation; an rnd one byte short or
 *           long, missing, null / numeric, not base64, unpadded,
 *           non-canonical or empty, and a malformed reply → PROTOCOL with all
 *           of a 0xA5-prefilled buf zero — also when only the second chunk
 *           fails; 409 → STATE, 418 → ARG, 500 → DEVICE (and 400 / 404) with
 *           http_status and buf zero; NULL ctx / buf, len 0 and an http://
 *           context → ARG with zero transport calls; the any-token rule:
 *           never logged in → no Authorization header and no auth exchange,
 *           a 401 → AUTH_FAILED / 401 with the "log in first" detail and one
 *           request; a keymgmt:use:<kid> bearer cached by ehem_key_get is
 *           sent with no acquisition, of two cached bearers the newer one,
 *           an expired newest entry skipped, a seeded bearer used without a
 *           session; a session with an empty cache → one login whose eJWT
 *           scope claim is keymgmt:search, reused by the next call and by
 *           both chunks of one call; in mobile mode ONE push whose
 *           ext/request scope is keymgmt:search, reused with no second push;
 *           a 401 on a reused bearer → one keymgmt:search acquisition and one
 *           retry on a fresh connection, only the refused entry dropped (the
 *           older cached bearer kept), a second 401 → AUTH_FAILED; a 401 on a
 *           seeded bearer without a session → AUTH_FAILED with no retry, the
 *           bearer dropped; a credential-less session with an empty cache →
 *           AUTH_EXPIRED with no I/O, and with a 401 to its reused bearer →
 *           AUTH_EXPIRED / 0, nothing resent; after ehem_logout no header
 *           again)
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
#include "proto_ext.h"          /* ehem_ext_test_set_poll_interval */
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000
#define KID_A "09bd0958e1499ecfd51ea62a3f49a84c"
#define KID_B "a1b2c3d4e5f60718293a4b5c6d7e8f90"
#define FAR_EXP ((int64_t)EJWT_FX_NOW + 100000)

#define HINT "device is initialised: log in first (ehem_login or " \
             "ehem_login_mobile)"

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_url(ehem_transport *fake, const char *url,
                         int no_retention)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.no_credential_retention = no_retention;
    assert_int_equal(ehem_ctx_create(url, &opts, &ctx), EHEM_OK);
    return ctx;
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    return ctx_url(fake, "https://hem.local", 0);
}

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

/* "hdr.<b64url {"exp":…,"k":tag}>.sig" — a bearer whose exp the cache reads. */
static void make_token(int64_t exp, const char *tag, char *out, size_t cap)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                     (long long)exp, tag);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                                   sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(out, cap, "hdr.%s.sig", seg);
}

static void push(ehem_transport *fake, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);
}

/* One passphrase login's two replies: the challenge, then the token. */
static void push_login(ehem_transport *fake, int64_t exp, const char *tag)
{
    char tok[256], resp[400];
    push(fake, 200, CHALLENGE_JSON);
    make_token(exp, tag, tok, sizeof tok);
    snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok);
    push(fake, 200, resp);
}

/* An ehem_key_get reply (OAS 1.3.1 4588-4596). */
static void push_key_get(ehem_transport *fake)
{
    push(fake, 200,
         "{\"created\":1794823000,\"type\":\"ATT,PKEY,ECDH,ExDSA,SECP256R1\","
         "\"label\":\"k1\",\"updated\":1794823100,\"pubkey\":\"AQID\"}");
}

/* Run ehem_key_get(kid) on a session: one login (tag) + the GET. */
static void key_get(ehem_transport *fake, ehem_ctx *ctx, const char *kid,
                    const char *tag)
{
    ehem_key_details *d = NULL;
    push_login(fake, FAR_EXP, tag);
    push_key_get(fake);
    assert_int_equal(ehem_key_get(ctx, kid, &d), EHEM_OK);
    ehem_key_details_free(d);
}

/* The random bytes a reply carries: a pattern from `seed`. */
static void pattern(uint8_t *p, size_t n, unsigned seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 7u + (i >> 8));
    }
}

/* Queue {"rnd":"<base64 of `n` pattern bytes>"}. */
static void push_rnd(ehem_transport *fake, size_t n, unsigned seed)
{
    uint8_t *raw = malloc(n);
    size_t enc = ehem_b64_std_encoded_len(n);
    char *b = malloc(enc + 1);
    char *body = malloc(enc + 16);
    assert_non_null(raw);
    assert_non_null(b);
    assert_non_null(body);
    pattern(raw, n, seed);
    assert_int_not_equal(ehem_b64_std_encode(raw, n, b, enc + 1), (size_t)-1);
    snprintf(body, enc + 16, "{\"rnd\":\"%s\"}", b);
    push(fake, 200, body);
    free(body);
    free(b);
    free(raw);
}

static void assert_pattern(const uint8_t *p, size_t n, unsigned seed)
{
    uint8_t *want = malloc(n);
    assert_non_null(want);
    pattern(want, n, seed);
    assert_memory_equal(p, want, n);
    free(want);
}

static void assert_all(const uint8_t *p, size_t n, uint8_t v)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != v) {
            fail_msg("byte %lu is 0x%02x, expected 0x%02x", (unsigned long)i,
                     p[i], v);
        }
    }
}

/* Request `i` is GET /api/crypto/random/<n> with no body. */
static void assert_random_get(ehem_transport *fake, size_t i, const char *n)
{
    char want[48];
    const fake_captured_request *r = fake_transport_request(fake, i);
    assert_non_null(r);
    snprintf(want, sizeof want, "/api/crypto/random/%s", n);
    assert_int_equal(r->method, EHEM_HTTP_GET);
    assert_string_equal(r->path, want);
    assert_null(r->body);
    assert_int_equal((int)r->body_len, 0);
    assert_null(fake_transport_request_header(fake, i, "Content-Type"));
}

static void assert_no_auth(ehem_transport *fake, size_t i)
{
    assert_null(fake_transport_request_header(fake, i, "Authorization"));
}

static void assert_bearer(ehem_transport *fake, size_t i, int64_t exp,
                          const char *tag)
{
    char tok[256], want[300];
    make_token(exp, tag, tok, sizeof tok);
    snprintf(want, sizeof want, "Bearer %s", tok);
    assert_non_null(fake_transport_request_header(fake, i, "Authorization"));
    assert_string_equal(fake_transport_request_header(fake, i, "Authorization"),
                        want);
}

/* The eJWT `scope` claim of login POST `i`, as JSON text (the claim is the
 * payload's last member, ejwt.h) — the helper of test_auth.c. */
static void assert_post_scope(ehem_transport *fake, size_t i,
                              const char *want_json)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    const char *q, *d1, *d2, *s;
    char ejwt[1024], payload[1024];
    uint8_t raw[1024];
    size_t len, n;

    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/auth/token");
    assert_memory_equal(r->body, "{\"auth\":\"", 9);
    q = (const char *)r->body + 9;
    len = strcspn(q, "\"");
    assert_true(len < sizeof ejwt);
    memcpy(ejwt, q, len);
    ejwt[len] = '\0';
    d1 = strchr(ejwt, '.');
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

/* -------------------------------------------------------------------------- */
/* The request and the chunks                                                 */
/* -------------------------------------------------------------------------- */

/* len 32 on a context that never logged in: one GET /api/crypto/random/32,
 * no body, no Authorization header, no auth exchange; buf = the reply. */
static void test_random_one_request(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t buf[32];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_with(fake);
    push_rnd(fake, 32, 11);
    memset(buf, 0xA5, sizeof buf);

    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_pattern(buf, sizeof buf, 11);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_random_get(fake, 0, "32");
    assert_no_auth(fake, 0);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    /* len 1: the shortest request. */
    push_rnd(fake, 1, 3);
    assert_int_equal(ehem_random(ctx, buf, 1), EHEM_OK);
    assert_pattern(buf, 1, 3);
    assert_random_get(fake, 1, "1");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 8193 → GET …/8192 then …/1; 16384 → two …/8192; 8192 → one; buf the
 * concatenation in order. */
static void test_random_chunks(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t *buf = malloc(16384);

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    assert_non_null(buf);
    ctx = ctx_with(fake);

    push_rnd(fake, 8192, 1);
    push_rnd(fake, 1, 2);
    assert_int_equal(ehem_random(ctx, buf, 8193), EHEM_OK);
    assert_pattern(buf, 8192, 1);
    assert_pattern(buf + 8192, 1, 2);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_random_get(fake, 0, "8192");
    assert_random_get(fake, 1, "1");

    push_rnd(fake, 8192, 3);
    push_rnd(fake, 8192, 4);
    assert_int_equal(ehem_random(ctx, buf, 16384), EHEM_OK);
    assert_pattern(buf, 8192, 3);
    assert_pattern(buf + 8192, 8192, 4);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_random_get(fake, 2, "8192");
    assert_random_get(fake, 3, "8192");

    push_rnd(fake, EHEM_RANDOM_MAX_PER_REQUEST, 5);
    assert_int_equal(ehem_random(ctx, buf, EHEM_RANDOM_MAX_PER_REQUEST),
                     EHEM_OK);
    assert_pattern(buf, EHEM_RANDOM_MAX_PER_REQUEST, 5);
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_random_get(fake, 4, "8192");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    free(buf);
}

/* -------------------------------------------------------------------------- */
/* The reply: exactly n bytes of strict base64, else PROTOCOL and buf zero    */
/* -------------------------------------------------------------------------- */

static void expect_bad_reply(const char *body, const char *in_message,
                             long http_status)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t buf[32];
    const ehem_error *e;

    assert_non_null(fake);
    ctx = ctx_with(fake);
    push(fake, 200, body);
    memset(buf, 0xA5, sizeof buf);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_ERR_PROTOCOL);
    assert_all(buf, sizeof buf, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, http_status);
    assert_null(e->device_payload);          /* a secret reply (REQ-API-014) */
    if (strstr(e->message, in_message) == NULL) {
        fail_msg("reply %s: message '%s' lacks '%s'", body, e->message,
                 in_message);
    }
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_random_bad_rnd(void **state)
{
    uint8_t raw[33];
    char b[64], body[96];

    (void)state;
    set_now(EJWT_FX_NOW);
    pattern(raw, sizeof raw, 9);

    /* One byte short, one byte long. */
    assert_int_not_equal(ehem_b64_std_encode(raw, 31, b, sizeof b), (size_t)-1);
    snprintf(body, sizeof body, "{\"rnd\":\"%s\"}", b);
    expect_bad_reply(body, "'rnd' is not base64 of exactly 32 bytes", 200);
    assert_int_not_equal(ehem_b64_std_encode(raw, 33, b, sizeof b), (size_t)-1);
    snprintf(body, sizeof body, "{\"rnd\":\"%s\"}", b);
    expect_bad_reply(body, "'rnd' is not base64 of exactly 32 bytes", 200);

    /* 32 bytes, but unpadded / non-canonical (the device's encoder pads and
     * zeroes the unused bits). */
    assert_int_equal((int)ehem_b64_std_encode(raw, 32, b, sizeof b), 44);
    assert_int_equal(b[43], '=');
    snprintf(body, sizeof body, "{\"rnd\":\"%.43s\"}", b);
    expect_bad_reply(body, "'rnd' is not base64 of exactly 32 bytes", 200);
    b[42] = (b[42] == 'B') ? 'C' : 'B';   /* low bits set: 'B' / 'C' = 1 / 2 */
    snprintf(body, sizeof body, "{\"rnd\":\"%s\"}", b);
    expect_bad_reply(body, "'rnd' is not base64 of exactly 32 bytes", 200);

    /* Missing, not a string, not base64, empty. */
    expect_bad_reply("{\"random\":\"AAAA\"}", "'rnd' missing or not a string",
                     200);
    expect_bad_reply("{\"rnd\":null}", "'rnd' missing or not a string", 200);
    expect_bad_reply("{\"rnd\":12345}", "'rnd' missing or not a string", 200);
    expect_bad_reply("{\"rnd\":\"!!!!\"}", "not base64", 200);
    expect_bad_reply("{\"rnd\":\"\"}", "not base64", 200);

    /* Not JSON / not an object: the request path's PROTOCOL (no status). */
    expect_bad_reply("{\"rnd\":\"AAAA", "malformed JSON response", 0);
    expect_bad_reply("[\"AAAA\"]", "response is not a JSON object", 0);
}

/* A failure in the second chunk zeroes the first chunk too — a bad reply, a
 * device error, a transport failure. */
static void test_random_second_chunk_fails(void **state)
{
    static const ehem_rc want[3] = { EHEM_ERR_PROTOCOL, EHEM_ERR_DEVICE,
                                     EHEM_ERR_NETWORK };
    uint8_t *buf = malloc(8193);
    int k;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(buf);
    for (k = 0; k < 3; k++) {
        ehem_transport *fake = fake_transport_new();
        ehem_ctx *ctx;

        assert_non_null(fake);
        ctx = ctx_with(fake);
        push_rnd(fake, 8192, 7);
        if (k == 0) {
            push(fake, 200, "{\"rnd\":\"AAA=\"}");      /* 2 bytes, not 1 */
        } else if (k == 1) {
            push(fake, 500, NULL);
        } else {
            assert_int_equal(fake_transport_push_response(fake,
                                 EHEM_ERR_NETWORK, 0, NULL), 0);
        }
        memset(buf, 0xA5, 8193);
        assert_int_equal(ehem_random(ctx, buf, 8193), want[k]);
        assert_all(buf, 8193, 0);
        assert_int_equal((int)fake_transport_request_count(fake), 2);
        assert_random_get(fake, 1, "1");
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
    free(buf);
}

/* 409 → STATE, 418 → ARG, 500 → DEVICE (and the 400 / 404 rows), each with
 * http_status, no device_payload (a secret reply) and buf zero. */
static void test_random_statuses(void **state)
{
    static const struct { long st; ehem_rc rc; } row[] = {
        { 409, EHEM_ERR_STATE }, { 418, EHEM_ERR_ARG },
        { 500, EHEM_ERR_DEVICE }, { 400, EHEM_ERR_ARG },
        { 404, EHEM_ERR_NOT_FOUND },
    };
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);
    for (i = 0; i < sizeof row / sizeof row[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        ehem_ctx *ctx;
        uint8_t buf[16];

        assert_non_null(fake);
        ctx = ctx_with(fake);
        push(fake, row[i].st, "{\"rnd\":\"AAAAAAAAAAAAAAAAAAAAAA==\"}");
        memset(buf, 0xA5, sizeof buf);
        assert_int_equal(ehem_random(ctx, buf, sizeof buf), row[i].rc);
        assert_int_equal(ehem_last_error(ctx)->http_status, row[i].st);
        assert_null(ehem_last_error(ctx)->device_payload);
        assert_all(buf, sizeof buf, 0);
        assert_int_equal((int)fake_transport_request_count(fake), 1);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* NULL ctx / buf, len 0 and an http:// context → ARG with zero transport
 * calls (an http:// context also no login); buf zero where given. */
static void test_random_arg_guards(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t buf[8];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);

    memset(buf, 0xA5, sizeof buf);
    assert_int_equal(ehem_random(NULL, buf, sizeof buf), EHEM_ERR_ARG);
    assert_all(buf, sizeof buf, 0);
    assert_int_equal(ehem_random(ctx, NULL, sizeof buf), EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "crypto/random"));
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal(ehem_random(ctx, buf, 0), EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "crypto/random"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);

    /* http:// (REQ-NET-007): refused before the any-token choice, so a
     * session acquires nothing either. */
    ctx = ctx_url(fake, "http://hem.local", 0);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    memset(buf, 0xA5, sizeof buf);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "TLS required"));
    assert_all(buf, sizeof buf, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* The any-token rule                                                         */
/* -------------------------------------------------------------------------- */

/* Rule 3: never logged in → no header; the initialised device's 401 →
 * AUTH_FAILED / 401 with the hint, one request, nothing retried. */
static void test_random_no_session_401(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t buf[32];
    const ehem_error *e;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_with(fake);
    push(fake, 401, NULL);
    memset(buf, 0xA5, sizeof buf);

    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_ERR_AUTH_FAILED);
    e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, 401);
    assert_null(e->device_payload);
    assert_string_equal(e->message, "/api/crypto/random/32: HTTP 401 (" HINT
                                    ")");
    assert_all(buf, sizeof buf, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_random_get(fake, 0, "32");
    assert_no_auth(fake, 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Rule 1: the keymgmt:use:<kid> bearer an ehem_key_get cached is sent, with
 * no acquisition; after a second key_get the newer bearer. */
static void test_random_reuses_cached_bearer(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t buf[32];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);

    key_get(fake, ctx, KID_A, "ka");                  /* requests 0-2 */
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    push_rnd(fake, 32, 21);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_pattern(buf, sizeof buf, 21);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_random_get(fake, 3, "32");
    assert_bearer(fake, 3, FAR_EXP, "ka");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    key_get(fake, ctx, KID_B, "kb");                  /* requests 4-6 */
    push_rnd(fake, 32, 22);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 8);
    assert_bearer(fake, 7, FAR_EXP, "kb");             /* the newer one */
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Rule 1 over seeded bearers, without a session: the newest unexpired entry;
 * once it expires (its exp minus the 60 s skew), the older one. */
static void test_random_newest_unexpired(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    char tok_old[256], tok_new[256];
    uint8_t buf[8];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_with(fake);
    make_token(FAR_EXP, "old", tok_old, sizeof tok_old);
    make_token(EJWT_FX_NOW + 200, "new", tok_new, sizeof tok_new);
    assert_int_equal(ehem_auth_cache_seed(ctx, "keymgmt:list", tok_old),
                     EHEM_OK);
    assert_int_equal(ehem_auth_cache_seed(ctx, "system:config", tok_new),
                     EHEM_OK);
    assert_false(ehem_auth_has_session(ctx));

    push_rnd(fake, 8, 1);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_bearer(fake, 0, EJWT_FX_NOW + 200, "new");

    set_now(EJWT_FX_NOW + 141);                       /* new: 200 - 60 < 141 */
    push_rnd(fake, 8, 2);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_bearer(fake, 1, FAR_EXP, "old");
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Rule 2: a session with an empty cache → one login whose eJWT scope claim
 * is "keymgmt:search", then the GET with that bearer; the next call reuses
 * it, and so do both chunks of an 8193-byte call. */
static void test_random_session_acquires_search(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t *buf = malloc(8193);

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    assert_non_null(buf);
    ctx = logged_in_ctx(fake);

    push_login(fake, FAR_EXP, "s1");
    push_rnd(fake, 32, 31);
    assert_int_equal(ehem_random(ctx, buf, 32), EHEM_OK);
    assert_pattern(buf, 32, 31);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    assert_post_scope(fake, 1, "\"keymgmt:search\"");
    assert_random_get(fake, 2, "32");
    assert_bearer(fake, 2, FAR_EXP, "s1");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    push_rnd(fake, 32, 32);
    assert_int_equal(ehem_random(ctx, buf, 32), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_bearer(fake, 3, FAR_EXP, "s1");

    push_rnd(fake, 8192, 33);
    push_rnd(fake, 1, 34);
    assert_int_equal(ehem_random(ctx, buf, 8193), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_bearer(fake, 4, FAR_EXP, "s1");
    assert_bearer(fake, 5, FAR_EXP, "s1");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
    free(buf);
}

/* A 401 on a reused bearer (REQ-AUTH-003's one drop-and-retry): the refused
 * entry is dropped and the retry's bearer is ONE fresh keymgmt:search
 * acquisition — not the other cached bearer (a 401 usually means the device
 * invalidated its tokens) — sent on a fresh connection. Only the refused
 * entry leaves the cache: once the keymgmt:search bearer expires, rule 1
 * falls to the older ka, not to the refused (newer) kb. A second 401 →
 * AUTH_FAILED / 401, buf zero. */
static void test_random_401_reused_bearer(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t buf[32];
    const char *tok = NULL, *key = NULL;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    key_get(fake, ctx, KID_A, "ka");                  /* requests 0-2 */
    key_get(fake, ctx, KID_B, "kb");                  /* requests 3-5 */

    push(fake, 401, NULL);
    push_login(fake, EJWT_FX_NOW + 200, "s2");        /* a short-lived bearer */
    push_rnd(fake, 32, 41);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_pattern(buf, sizeof buf, 41);
    assert_int_equal((int)fake_transport_request_count(fake), 10);
    assert_bearer(fake, 6, FAR_EXP, "kb");
    assert_post_scope(fake, 8, "\"keymgmt:search\"");
    assert_random_get(fake, 9, "32");
    assert_bearer(fake, 9, EJWT_FX_NOW + 200, "s2");
    assert_true(fake_transport_request(fake, 9)->fresh_connection);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 3);
    /* The newest cached bearer is the new one. */
    assert_true(ehem_auth_any_cached(ctx, &tok, &key));
    assert_string_equal(key, "keymgmt:search");

    /* s2 expires (200 - 60 < 141): rule 1 now sends ka — kb, the newer
     * of the two key_get bearers, was dropped by the 401; ka was kept. */
    set_now(EJWT_FX_NOW + 141);
    push_rnd(fake, 32, 42);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_pattern(buf, sizeof buf, 42);
    assert_int_equal((int)fake_transport_request_count(fake), 11);
    assert_bearer(fake, 10, FAR_EXP, "ka");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 3);

    /* 401 to ka, the re-acquisition, 401 again → AUTH_FAILED. */
    push(fake, 401, NULL);
    push_login(fake, FAR_EXP, "s3");
    push(fake, 401, NULL);
    memset(buf, 0xA5, sizeof buf);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_all(buf, sizeof buf, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 15);
    assert_bearer(fake, 11, FAR_EXP, "ka");
    assert_post_scope(fake, 13, "\"keymgmt:search\"");
    assert_bearer(fake, 14, FAR_EXP, "s3");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 401 on a seeded bearer without a session: nothing to acquire another
 * with — AUTH_FAILED / 401 with the log-in hint, one request, the refused
 * bearer dropped; the next call goes without a header (rule 3). */
static void test_random_401_seeded_no_session(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    char tok[256];
    uint8_t buf[8];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_with(fake);
    make_token(FAR_EXP, "seed", tok, sizeof tok);
    assert_int_equal(ehem_auth_cache_seed(ctx, "keymgmt:list", tok), EHEM_OK);

    push(fake, 401, NULL);
    memset(buf, 0xA5, sizeof buf);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "log in first"));
    assert_all(buf, sizeof buf, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_bearer(fake, 0, FAR_EXP, "seed");
    assert_false(ehem_auth_any_cached(ctx, NULL, NULL));

    push_rnd(fake, 8, 5);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_no_auth(fake, 1);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* no_credential_retention: the bearer of the first login is reused; once
 * it has expired, the session has no passphrase to log in with →
 * AUTH_EXPIRED with no I/O and buf zero. */
static void test_random_credentialless_session(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_key_details *d = NULL;
    uint8_t buf[16];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_url(fake, "https://hem.local", 1);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    push_login(fake, EJWT_FX_NOW + 600, "nr");
    push_key_get(fake);
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);
    ehem_key_details_free(d);

    push_rnd(fake, 16, 51);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_bearer(fake, 3, EJWT_FX_NOW + 600, "nr");
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    set_now(EJWT_FX_NOW + 600);
    memset(buf, 0xA5, sizeof buf);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_all(buf, sizeof buf, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* no_credential_retention, a 401 to the reused bearer: the session cannot
 * acquire the retry's keymgmt:search bearer — the call ends with that
 * acquisition's AUTH_EXPIRED, http_status 0 (the device's 401 is not the
 * outcome), nothing resent, the refused bearer dropped, buf zero. */
static void test_random_credentialless_401(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_key_details *d = NULL;
    uint8_t buf[16];
    const ehem_error *e;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_url(fake, "https://hem.local", 1);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    push_login(fake, FAR_EXP, "nr");
    push_key_get(fake);
    assert_int_equal(ehem_key_get(ctx, KID_A, &d), EHEM_OK);   /* 0-2 */
    ehem_key_details_free(d);

    push(fake, 401, NULL);
    memset(buf, 0xA5, sizeof buf);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_ERR_AUTH_EXPIRED);
    e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, 0);
    assert_null(e->device_payload);
    assert_non_null(strstr(e->message, "no credential retained for scope "
                                       "'keymgmt:search'"));
    assert_all(buf, sizeof buf, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_random_get(fake, 3, "16");
    assert_bearer(fake, 3, FAR_EXP, "nr");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    assert_false(ehem_auth_any_cached(ctx, NULL, NULL));     /* nr dropped */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A mobile acquisition's five replies (broker session, ext/request,
 * event/new, event/check approved, ext/token) — the pattern of
 * test_mobile.c — with the bearer make_token(exp, tag). */
#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

static void push_mobile_acquisition(ehem_transport *fake, int64_t exp,
                                    const char *tag)
{
    char tok[256], resp[400];
    push(fake, 200, "{\"epk\":\"" B64_32 "\"}");
    push(fake, 200, "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}");
    push(fake, 200, "{\"eventid\":\"EV-1\"}");
    push(fake, 200, "{\"authreply\":\"ar.j.w\"}");
    make_token(exp, tag, tok, sizeof tok);
    snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok);
    push(fake, 200, resp);
}

static char g_notice_scope[64];
static int  g_notice_calls;

static void count_notice(const char *scope, long timeout_ms, void *arg)
{
    (void)timeout_ms;
    (void)arg;
    g_notice_calls++;
    snprintf(g_notice_scope, sizeof g_notice_scope, "%s", scope);
}

/* Rule 2 in mobile mode: ehem_login_mobile on an empty cache → ONE push —
 * one confirmation whose ext/request scope is "keymgmt:search", one
 * confirm_notice — then the GET with that bearer; the next call reuses it
 * with no second push. */
static void test_random_mobile_one_push(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    uint8_t buf[32];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ehem_ext_test_set_poll_interval(1);
    g_notice_calls = 0;
    g_notice_scope[0] = '\0';
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.confirm_notice = count_notice;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);
    assert_true(ehem_auth_has_session(ctx));

    push_mobile_acquisition(fake, FAR_EXP, "mb");
    push_rnd(fake, 32, 71);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_pattern(buf, sizeof buf, 71);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/session");
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/ext/request");
    assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                        "{\"epk\":\"" B64_32 "\",\"scope\":\"keymgmt:search\"}");
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/auth/ext/token");
    assert_random_get(fake, 5, "32");
    assert_bearer(fake, 5, FAR_EXP, "mb");
    assert_int_equal(g_notice_calls, 1);
    assert_string_equal(g_notice_scope, "keymgmt:search");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    /* The next call: the cached bearer, no broker traffic, no push. */
    push_rnd(fake, 32, 72);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_pattern(buf, sizeof buf, 72);
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_random_get(fake, 6, "32");
    assert_bearer(fake, 6, FAR_EXP, "mb");
    assert_int_equal(g_notice_calls, 1);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* After ehem_logout the context is back to rule 3: no header. */
static void test_random_after_logout(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t buf[8];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    assert_true(ehem_auth_has_session(ctx));
    push_login(fake, FAR_EXP, "lo");
    push_rnd(fake, 8, 61);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_bearer(fake, 2, FAR_EXP, "lo");

    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    assert_false(ehem_auth_has_session(ctx));
    push_rnd(fake, 8, 62);
    assert_int_equal(ehem_random(ctx, buf, sizeof buf), EHEM_OK);
    assert_pattern(buf, sizeof buf, 62);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_random_get(fake, 3, "8");
    assert_no_auth(fake, 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_random_one_request),
        cmocka_unit_test(test_random_chunks),
        cmocka_unit_test(test_random_bad_rnd),
        cmocka_unit_test(test_random_second_chunk_fails),
        cmocka_unit_test(test_random_statuses),
        cmocka_unit_test(test_random_arg_guards),
        cmocka_unit_test(test_random_no_session_401),
        cmocka_unit_test(test_random_reuses_cached_bearer),
        cmocka_unit_test(test_random_newest_unexpired),
        cmocka_unit_test(test_random_session_acquires_search),
        cmocka_unit_test(test_random_401_reused_bearer),
        cmocka_unit_test(test_random_401_seeded_no_session),
        cmocka_unit_test(test_random_credentialless_session),
        cmocka_unit_test(test_random_credentialless_401),
        cmocka_unit_test(test_random_mobile_one_push),
        cmocka_unit_test(test_random_after_logout),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

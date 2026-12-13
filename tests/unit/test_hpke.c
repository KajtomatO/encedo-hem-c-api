/*
 * test_hpke.c — the HPKE seal / open bindings (src/proto_hpke.c) driven
 * offline through the fake transport: the parameter struct and its abi_size,
 * the bodies, the scope per recipient kind on the captured token requests,
 * every pre-validation guard with zero transport calls, the reply checks and
 * the device statuses.
 *
 * verifies: REQ-OPS-015 (seal bodies {kid, msg}, {kid, ext_kid, msg},
 *           {pubkey, kem, msg} and with every optional member — kdf, aead,
 *           info, aad — in the REQ's order, unset and zero-length members
 *           absent; ehem_hpke_params_init zeroes and stamps abi_size,
 *           abi_size 0 → ARG, an abi_size ending before aad (or before
 *           aad_len) leaves aad unsent, one ending before kid leaves no
 *           recipient; kid → the eJWT scope "keymgmt:use:<kid>", a preceding
 *           ehem_key_get of the kid saving the acquisition; kid + ext_kid →
 *           the two-value array; pubkey → the most recently stored unexpired
 *           bearer with no acquisition, one keymgmt:search acquisition with a
 *           session and an empty cache, no Authorization header from a
 *           context that never logged in — 401 → AUTH_FAILED / 401 "log in
 *           first", 409 (an uninitialised device) → STATE / 409; every
 *           guard → ARG, http_status 0, *out NULL, zero transport calls and
 *           no acquisition — among them both / neither recipient, ext_kid
 *           alone, kid = ext_kid in another case, kem with kid, pubkey
 *           without kem, DHKEM-X25519 with 31 bytes, DHKEM-P256 with 64 (65
 *           and 33 sent), every known KEM at Npk - 1, msg 0 / 2049, info 129,
 *           aad 257, kdf "" and an http:// context; "DHKEM-FOO" with 40 bytes
 *           and the boundaries msg 2048 / info 128 / aad 256 sent; the reply
 *           "0020-0001-0003" parsed into its ids and names; suite
 *           "0020-0001", mode "auth", a 24 / 25-character name, missing enc /
 *           ct / kem / suite / mode, ct msg + 15 / + 17, bad base64 →
 *           PROTOCOL, *out NULL; 400 / 403 / 404 / 406 / 409 / 500 → ARG /
 *           SCOPE_DENIED with the two-cause detail / NOT_FOUND / DEVICE /
 *           STATE / DEVICE with http_status; the frees accept NULL),
 *           REQ-OPS-016 (open bodies {kid, enc, ct}, {kid, ext_kid, enc, ct}
 *           and with kdf / aead / info / aad; the scope string, the
 *           two-value array, a preceding seal to the kid saving the
 *           acquisition; plaintext of ct_len - 16 B filled, ct_len - 15 /
 *           - 17, missing plaintext / suite, bad base64 → PROTOCOL; every
 *           guard — no kid, pubkey / pubkey_len / kem set, ext_kid = kid,
 *           enc 0 / 1569, ct 16 / 2065, info 129, aad 257 — zero transport
 *           calls, ct 17 / 2064 and enc 1 / 1568 sent; 400 / 403 / 404 /
 *           406 / 409 / 500 with the 403 and 406 details)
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

/* The MLKEM768 kid in upper case (sent as given), the X25519 kid in lower
 * case. */
#define KID   "09BD0958E1499ECFD51EA62A3F49A84C"
#define KID_X "a1b2c3d4e5f60718293a4b5c6d7e8f90"
#define SCOPE_KID_JSON "\"keymgmt:use:" KID "\""
#define SET_JSON "[\"keymgmt:use:" KID "\",\"keymgmt:use:" KID_X "\"]"
#define SEAL_PATH "/api/crypto/hpke/seal"
#define OPEN_PATH "/api/crypto/hpke/open"

#define HINT "device is initialised: log in first (ehem_login or " \
             "ehem_login_mobile)"
#define SEAL_403 SEAL_PATH ": HTTP 403 (scope keymgmt:use of the recipient " \
                 "key missing, or the recipient key pair lacks the HPKE " \
                 "mode (create it with mode \"HPKE\"))"
#define OPEN_403 OPEN_PATH ": HTTP 403 (scope keymgmt:use of the key " \
                 "missing, or the key lacks the HPKE mode (open needs a " \
                 "key created with mode \"HPKE\"))"
#define OPEN_406 OPEN_PATH ": HTTP 406 (HPKE open failed: authentication " \
                 "(ct, info, aad, kdf / aead or key differ from the sealing " \
                 "side) or an invalid enc)"

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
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

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_url(fake, "https://hem.local");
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

static void push(ehem_transport *fake, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);
}

/* Queue one passphrase acquisition: the challenge and the token reply. */
static void push_login(ehem_transport *fake, const char *tag)
{
    char tok[256], resp[400];
    push(fake, 200, CHALLENGE_JSON);
    make_token(tag, tok, sizeof tok);
    snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok);
    push(fake, 200, resp);
}

/* Request `i` carried Authorization: Bearer <the token of `tag`>. */
static void assert_bearer(ehem_transport *fake, size_t i, const char *tag)
{
    char tok[256], want[300];
    make_token(tag, tok, sizeof tok);
    snprintf(want, sizeof want, "Bearer %s", tok);
    assert_non_null(fake_transport_request_header(fake, i, "Authorization"));
    assert_string_equal(fake_transport_request_header(fake, i,
                                                      "Authorization"),
                        want);
}

/* Login POST `i` carried exactly the eJWT scope claim `want_json` (the claim
 * is the payload's last member, ejwt.h). */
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

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 13u);
    }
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

/* Standard base64 of `n` pattern bytes from `seed` (heap). */
static char *b64_fill(size_t n, uint8_t seed)
{
    uint8_t *raw = malloc(n > 0 ? n : 1);
    char *s;
    assert_non_null(raw);
    fill(raw, n, seed);
    s = b64_of(raw, n);
    free(raw);
    return s;
}

/* The suite members of a reply. */
#define SUITE_X25519 "\"mode\":\"base\",\"suite\":\"0020-0001-0003\"," \
                     "\"kem\":\"DHKEM-X25519\",\"kdf\":\"HKDF-SHA256\"," \
                     "\"aead\":\"CHACHA20-POLY1305\""
#define SUITE_XWING "\"mode\":\"base\",\"suite\":\"647a-0001-0002\"," \
                    "\"kem\":\"X-Wing\",\"kdf\":\"HKDF-SHA256\"," \
                    "\"aead\":\"AES256-GCM\""

#define ENC_SEED 0x11
#define CT_SEED  0x22
#define PT_SEED  0x33

/* A seal reply {<suite>, enc: enc_len pattern bytes, ct: ct_len pattern
 * bytes} (heap). */
static char *seal_reply(const char *suite, size_t enc_len, size_t ct_len)
{
    char *e = b64_fill(enc_len, ENC_SEED);
    char *c = b64_fill(ct_len, CT_SEED);
    size_t cap = strlen(suite) + strlen(e) + strlen(c) + 64;
    char *r = malloc(cap);
    assert_non_null(r);
    snprintf(r, cap, "{%s,\"enc\":\"%s\",\"ct\":\"%s\"}", suite, e, c);
    free(e);
    free(c);
    return r;
}

static void push_seal_reply(ehem_transport *fake, const char *suite,
                            size_t enc_len, size_t ct_len)
{
    char *r = seal_reply(suite, enc_len, ct_len);
    push(fake, 200, r);
    free(r);
}

/* An open reply {<suite>, plaintext: pt_len pattern bytes} (heap). */
static void push_open_reply(ehem_transport *fake, const char *suite,
                            size_t pt_len)
{
    char *pt = b64_fill(pt_len, PT_SEED);
    size_t cap = strlen(suite) + strlen(pt) + 32;
    char *r = malloc(cap);
    assert_non_null(r);
    snprintf(r, cap, "{%s,\"plaintext\":\"%s\"}", suite, pt);
    push(fake, 200, r);
    free(r);
    free(pt);
}

static void assert_pattern(const uint8_t *p, size_t n, uint8_t seed)
{
    uint8_t *want = malloc(n);
    assert_non_null(want);
    fill(want, n, seed);
    assert_memory_equal(p, want, n);
    free(want);
}

/* The body of request `i` equals `want`. */
static void assert_body(ehem_transport *fake, size_t i, const char *path,
                        const char *want)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, path);
    assert_non_null(r->body);
    assert_string_equal((const char *)r->body, want);
}

/* The message every seal sends: 20 pattern bytes. */
#define MSG_LEN 20
static uint8_t g_msg[EHEM_HPKE_MSG_MAX + 1];
static char g_msg_b64[64];

static void init_msg(void)
{
    char *b;
    fill(g_msg, sizeof g_msg, 0x40);
    b = b64_of(g_msg, MSG_LEN);
    snprintf(g_msg_b64, sizeof g_msg_b64, "%s", b);
    free(b);
}

/* -------------------------------------------------------------------------- */
/* The parameter struct                                                       */
/* -------------------------------------------------------------------------- */

static void test_params_init(void **state)
{
    ehem_hpke_params p;
    const unsigned char *b = (const unsigned char *)&p;
    size_t i;
    (void)state;

    memset(&p, 0xA5, sizeof p);
    ehem_hpke_params_init(&p);
    assert_int_equal(p.abi_size, sizeof p);
    for (i = sizeof p.abi_size; i < sizeof p; i++) {
        assert_int_equal(b[i], 0);
    }
    assert_null(p.kid);
    assert_null(p.ext_kid);
    assert_null(p.pubkey);
    assert_null(p.kem);
    assert_null(p.kdf);
    assert_null(p.aead);
    assert_null(p.info);
    assert_null(p.aad);
    assert_int_equal(p.pubkey_len + p.info_len + p.aad_len, 0);
    ehem_hpke_params_init(NULL);   /* a no-op */

    /* The public sizes. */
    assert_int_equal(EHEM_HPKE_MSG_MAX, 2048);
    assert_int_equal(EHEM_HPKE_INFO_MAX, 128);
    assert_int_equal(EHEM_HPKE_AAD_MAX, 256);
    assert_int_equal(EHEM_HPKE_TAG_LEN, 16);
    assert_int_equal(EHEM_HPKE_CT_MAX, EHEM_HPKE_MSG_MAX + EHEM_HPKE_TAG_LEN);
    assert_int_equal(EHEM_HPKE_ENC_MAX, 1568);
    assert_int_equal(EHEM_HPKE_PUBKEY_MAX, 1568);
    assert_int_equal(EHEM_HPKE_NAME_SIZE, 24);
    assert_string_equal(EHEM_HPKE_KEM_P256, "DHKEM-P256");
    assert_string_equal(EHEM_HPKE_KEM_P384, "DHKEM-P384");
    assert_string_equal(EHEM_HPKE_KEM_P521, "DHKEM-P521");
    assert_string_equal(EHEM_HPKE_KEM_X25519, "DHKEM-X25519");
    assert_string_equal(EHEM_HPKE_KEM_X448, "DHKEM-X448");
    assert_string_equal(EHEM_HPKE_KEM_MLKEM512, "MLKEM512");
    assert_string_equal(EHEM_HPKE_KEM_MLKEM768, "MLKEM768");
    assert_string_equal(EHEM_HPKE_KEM_MLKEM1024, "MLKEM1024");
    assert_string_equal(EHEM_HPKE_KEM_XWING, "X-Wing");
    assert_string_equal(EHEM_HPKE_KDF_SHA256, "HKDF-SHA256");
    assert_string_equal(EHEM_HPKE_KDF_SHA384, "HKDF-SHA384");
    assert_string_equal(EHEM_HPKE_KDF_SHA512, "HKDF-SHA512");
    assert_string_equal(EHEM_HPKE_AEAD_AES128_GCM, "AES128-GCM");
    assert_string_equal(EHEM_HPKE_AEAD_AES256_GCM, "AES256-GCM");
    assert_string_equal(EHEM_HPKE_AEAD_CHACHA20_POLY1305,
                        "CHACHA20-POLY1305");
}

/* abi_size 0 → ARG on both calls; an abi_size ending before aad (or before
 * aad_len) leaves the caller's aad unsent; one ending before kid leaves no
 * recipient. */
static void test_params_abi_size(void **state)
{
    static const uint8_t aad[3] = { 7, 8, 9 };
    static const uint8_t enc[32] = { 1 };
    static const uint8_t ct[17] = { 2 };
    char want[256];
    ehem_hpke_params p;
    ehem_hpke_sealed *s = (ehem_hpke_sealed *)0x1;
    ehem_hpke_opened *o = (ehem_hpke_opened *)0x1;
    ehem_transport *fake;
    ehem_ctx *ctx;
    (void)state;
    set_now(EJWT_FX_NOW);
    init_msg();

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);

    ehem_hpke_params_init(&p);
    p.kid = KID;
    p.abi_size = 0;
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s),
                     EHEM_ERR_ARG);
    assert_null(s);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hpke/seal: params must be stamped by "
                        "ehem_hpke_params_init()");
    assert_int_equal(ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct,
                                    &o), EHEM_ERR_ARG);
    assert_null(o);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hpke/open: params must be stamped by "
                        "ehem_hpke_params_init()");
    p.abi_size = sizeof(size_t) - 1;
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s),
                     EHEM_ERR_ARG);
    /* An abi_size of the size_t alone: kid is beyond it → no recipient. */
    p.abi_size = sizeof(size_t);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s),
                     EHEM_ERR_ARG);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hpke/seal: a recipient is required: kid (+ "
                        "ext_kid) or pubkey + kem");
    assert_int_equal(ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct,
                                    &o), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    /* Ending before aad: the caller's aad is not read. */
    ehem_hpke_params_init(&p);
    p.kid = KID;
    p.aad = aad;
    p.aad_len = sizeof aad;
    p.abi_size = offsetof(ehem_hpke_params, aad);
    push_login(fake, "k");
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    ehem_hpke_sealed_free(s);
    s = NULL;
    snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"msg\":\"%s\"}",
             g_msg_b64);
    assert_body(fake, 2, SEAL_PATH, want);
    /* Ending before aad_len: aad covered, its length not → no aad. */
    p.abi_size = offsetof(ehem_hpke_params, aad_len);
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    ehem_hpke_sealed_free(s);
    s = NULL;
    assert_body(fake, 3, SEAL_PATH, want);
    /* The whole struct: aad sent. */
    p.abi_size = sizeof p;
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    ehem_hpke_sealed_free(s);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"aad\":\"BwgJ\",\"msg\":\"%s\"}",
             g_msg_b64);
    assert_body(fake, 4, SEAL_PATH, want);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Seal: bodies, the reply, the scope per recipient kind                      */
/* -------------------------------------------------------------------------- */

/* The three recipient kinds, then every optional member: bodies byte-exact
 * in the REQ's order; kid → the string claim, kid + ext_kid → the array, the
 * pubkey recipient served by the newest cached bearer (the pair's) with no
 * acquisition; the X25519 reply's ids and names, the X-Wing reply's 1120-B
 * enc. */
static void test_seal_bodies(void **state)
{
    static const uint8_t info[5] = { 'i', 'n', 'f', 'o', '!' };
    static const uint8_t aad[2] = { 0xAA, 0xBB };
    uint8_t pub[32];
    char *pub_b64, want[1024];
    ehem_hpke_params p;
    ehem_hpke_sealed *s = NULL;
    ehem_transport *fake;
    ehem_ctx *ctx;
    (void)state;
    set_now(EJWT_FX_NOW);
    init_msg();
    fill(pub, sizeof pub, 0x55);
    pub_b64 = b64_of(pub, sizeof pub);

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);

    /* kid alone. */
    ehem_hpke_params_init(&p);
    p.kid = KID;
    push_login(fake, "kid");
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    assert_post_scope(fake, 1, SCOPE_KID_JSON);
    snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"msg\":\"%s\"}",
             g_msg_b64);
    assert_body(fake, 2, SEAL_PATH, want);
    assert_bearer(fake, 2, "kid");
    assert_non_null(s);
    assert_string_equal(s->suite.kem, "DHKEM-X25519");
    assert_string_equal(s->suite.kdf, "HKDF-SHA256");
    assert_string_equal(s->suite.aead, "CHACHA20-POLY1305");
    assert_int_equal(s->suite.kem_id, 0x0020);
    assert_int_equal(s->suite.kdf_id, 0x0001);
    assert_int_equal(s->suite.aead_id, 0x0003);
    assert_int_equal((int)s->enc_len, 32);
    assert_pattern(s->enc, 32, ENC_SEED);
    assert_int_equal((int)s->ct_len, MSG_LEN + 16);
    assert_pattern(s->ct, MSG_LEN + 16, CT_SEED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    ehem_hpke_sealed_free(s);
    s = NULL;

    /* kid + ext_kid: the X-Wing pair, one acquisition of the set. */
    p.ext_kid = KID_X;
    push_login(fake, "pair");
    push_seal_reply(fake, SUITE_XWING, EHEM_XWING_CT_LEN, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    assert_post_scope(fake, 4, SET_JSON);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID_X "\",\"msg\":\"%s\"}",
             g_msg_b64);
    assert_body(fake, 5, SEAL_PATH, want);
    assert_bearer(fake, 5, "pair");
    assert_string_equal(s->suite.kem, "X-Wing");
    assert_int_equal(s->suite.kem_id, 0x647A);
    assert_int_equal(s->suite.aead_id, 0x0002);
    assert_int_equal((int)s->enc_len, EHEM_XWING_CT_LEN);
    ehem_hpke_sealed_free(s);
    s = NULL;

    /* pubkey + kem: no scope — the newest cached bearer (the pair's). */
    ehem_hpke_params_init(&p);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.kem = EHEM_HPKE_KEM_X25519;
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"pubkey\":\"%s\",\"kem\":\"DHKEM-X25519\",\"msg\":\"%s\"}",
             pub_b64, g_msg_b64);
    assert_body(fake, 6, SEAL_PATH, want);
    assert_bearer(fake, 6, "pair");
    ehem_hpke_sealed_free(s);
    s = NULL;

    /* Every optional member, each recipient kind; zero lengths behind
     * non-NULL pointers first (absent). */
    ehem_hpke_params_init(&p);
    p.kid = KID;
    p.info = info;
    p.aad = aad;
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    snprintf(want, sizeof want, "{\"kid\":\"" KID "\",\"msg\":\"%s\"}",
             g_msg_b64);
    assert_body(fake, 7, SEAL_PATH, want);
    ehem_hpke_sealed_free(s);
    s = NULL;

    p.kdf = EHEM_HPKE_KDF_SHA512;
    p.aead = EHEM_HPKE_AEAD_CHACHA20_POLY1305;
    p.info_len = sizeof info;
    p.aad_len = sizeof aad;
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"kdf\":\"HKDF-SHA512\","
             "\"aead\":\"CHACHA20-POLY1305\",\"info\":\"aW5mbyE=\","
             "\"aad\":\"qrs=\",\"msg\":\"%s\"}", g_msg_b64);
    assert_body(fake, 8, SEAL_PATH, want);
    ehem_hpke_sealed_free(s);
    s = NULL;

    p.ext_kid = KID_X;
    push_seal_reply(fake, SUITE_XWING, EHEM_XWING_CT_LEN, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID_X "\","
             "\"kdf\":\"HKDF-SHA512\",\"aead\":\"CHACHA20-POLY1305\","
             "\"info\":\"aW5mbyE=\",\"aad\":\"qrs=\",\"msg\":\"%s\"}",
             g_msg_b64);
    assert_body(fake, 9, SEAL_PATH, want);
    ehem_hpke_sealed_free(s);
    s = NULL;

    p.kid = NULL;
    p.ext_kid = NULL;
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.kem = EHEM_HPKE_KEM_X25519;
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"pubkey\":\"%s\",\"kem\":\"DHKEM-X25519\","
             "\"kdf\":\"HKDF-SHA512\",\"aead\":\"CHACHA20-POLY1305\","
             "\"info\":\"aW5mbyE=\",\"aad\":\"qrs=\",\"msg\":\"%s\"}",
             pub_b64, g_msg_b64);
    assert_body(fake, 10, SEAL_PATH, want);
    ehem_hpke_sealed_free(s);

    /* 2 acquisitions (kid, the pair) for 8 seals. */
    assert_int_equal((int)fake_transport_request_count(fake), 11);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    free(pub_b64);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* kid: a preceding ehem_key_get of the same kid saves the acquisition (one
 * login for both, the same bearer). */
static void test_seal_kid_shares_key_get_token(void **state)
{
    ehem_hpke_params p;
    ehem_hpke_sealed *s = NULL;
    ehem_key_details *d = NULL;
    ehem_transport *fake;
    ehem_ctx *ctx;
    (void)state;
    set_now(EJWT_FX_NOW);
    init_msg();

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    push_login(fake, "get");
    push(fake, 200, "{\"created\":1794823000,\"type\":\"ATT,PKEY,HPKE,"
                    "CURVE25519\",\"label\":\"k1\",\"updated\":1794823100,"
                    "\"pubkey\":\"AQID\"}");
    if (ehem_key_get(ctx, KID, &d) == EHEM_OK) {
        ehem_key_details_free(d);
    }
    assert_post_scope(fake, 1, SCOPE_KID_JSON);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/keymgmt/get/" KID);

    ehem_hpke_params_init(&p);
    p.kid = KID;
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path, SEAL_PATH);
    assert_bearer(fake, 3, "get");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    ehem_hpke_sealed_free(s);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* pubkey, the any-token rule: (1) the most recently stored unexpired bearer
 * is sent, no acquisition; (2) a session with an empty cache → ONE
 * keymgmt:search acquisition, reused; (3) never logged in → no Authorization
 * header: 401 → AUTH_FAILED / 401 with the hint, 409 (an uninitialised
 * device answers before the token) → STATE / 409. */
static void test_seal_pubkey_any_token(void **state)
{
    uint8_t pub[32];
    char tok_a[256], tok_b[256];
    ehem_hpke_params p;
    ehem_hpke_sealed *s = NULL;
    ehem_transport *fake;
    ehem_ctx *ctx;
    const ehem_error *e;
    (void)state;
    set_now(EJWT_FX_NOW);
    init_msg();
    fill(pub, sizeof pub, 0x55);
    ehem_hpke_params_init(&p);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.kem = EHEM_HPKE_KEM_X25519;

    /* (1) two seeded bearers, no session: the newer one. */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = ctx_url(fake, "https://hem.local");
    make_token("a", tok_a, sizeof tok_a);
    make_token("b", tok_b, sizeof tok_b);
    assert_int_equal(ehem_auth_cache_seed(ctx, "keymgmt:list", tok_a),
                     EHEM_OK);
    assert_int_equal(ehem_auth_cache_seed(ctx, "keymgmt:use:" KID_X, tok_b),
                     EHEM_OK);
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_bearer(fake, 0, "b");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);
    ehem_hpke_sealed_free(s);
    s = NULL;
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* (2) a session, an empty cache: one keymgmt:search login, reused. */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    push_login(fake, "search");
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    ehem_hpke_sealed_free(s);
    s = NULL;
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    ehem_hpke_sealed_free(s);
    s = NULL;
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_post_scope(fake, 1, "\"keymgmt:search\"");
    assert_bearer(fake, 2, "search");
    assert_bearer(fake, 3, "search");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* (3) never logged in: no header; the initialised device's 401. */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = ctx_url(fake, "https://hem.local");
    push(fake, 401, NULL);
    s = (ehem_hpke_sealed *)0x1;
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s),
                     EHEM_ERR_AUTH_FAILED);
    assert_null(s);
    e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, 401);
    assert_string_equal(e->message, SEAL_PATH ": HTTP 401 (" HINT ")");
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);
    /* An uninitialised device answers 409 before it looks at the token
     * (OAS 7390; the live leg needs a wiped module — decision L14). */
    push(fake, 409, NULL);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s),
                     EHEM_ERR_STATE);
    assert_null(s);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_null(fake_transport_request_header(fake, 1, "Authorization"));
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Open: bodies, the reply, the scope                                         */
/* -------------------------------------------------------------------------- */

static void test_open_bodies(void **state)
{
    static const uint8_t info[5] = { 'i', 'n', 'f', 'o', '!' };
    static const uint8_t aad[2] = { 0xAA, 0xBB };
    uint8_t enc[32], ct[MSG_LEN + 16];
    char *enc_b64, *ct_b64, want[1024];
    ehem_hpke_params p;
    ehem_hpke_sealed *s = NULL;
    ehem_hpke_opened *o = NULL;
    ehem_transport *fake;
    ehem_ctx *ctx;
    (void)state;
    set_now(EJWT_FX_NOW);
    init_msg();
    fill(enc, sizeof enc, ENC_SEED);
    fill(ct, sizeof ct, CT_SEED);
    enc_b64 = b64_of(enc, sizeof enc);
    ct_b64 = b64_of(ct, sizeof ct);

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);

    /* A seal to the kid first: the open on it needs no acquisition. */
    ehem_hpke_params_init(&p);
    p.kid = KID;
    push_login(fake, "kid");
    push_seal_reply(fake, SUITE_X25519, 32, MSG_LEN + 16);
    assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
    push_open_reply(fake, SUITE_X25519, MSG_LEN);
    assert_int_equal(ehem_hpke_open(ctx, &p, s->enc, s->enc_len, s->ct,
                                    s->ct_len, &o), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"enc\":\"%s\",\"ct\":\"%s\"}", enc_b64,
             ct_b64);
    assert_body(fake, 3, OPEN_PATH, want);
    assert_bearer(fake, 3, "kid");
    assert_non_null(o);
    assert_string_equal(o->suite.kem, "DHKEM-X25519");
    assert_string_equal(o->suite.kdf, "HKDF-SHA256");
    assert_string_equal(o->suite.aead, "CHACHA20-POLY1305");
    assert_int_equal(o->suite.kem_id, 0x0020);
    assert_int_equal(o->suite.kdf_id, 0x0001);
    assert_int_equal(o->suite.aead_id, 0x0003);
    assert_memory_equal(&o->suite, &s->suite, sizeof o->suite);
    assert_int_equal((int)o->plaintext_len, MSG_LEN);
    assert_pattern(o->plaintext, MSG_LEN, PT_SEED);
    ehem_hpke_opened_free(o);
    o = NULL;
    ehem_hpke_sealed_free(s);

    /* With the pair: the two-value array, one acquisition. */
    p.ext_kid = KID_X;
    push_login(fake, "pair");
    push_open_reply(fake, SUITE_XWING, MSG_LEN);
    assert_int_equal(ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct,
                                    &o), EHEM_OK);
    assert_post_scope(fake, 5, SET_JSON);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID_X "\",\"enc\":\"%s\","
             "\"ct\":\"%s\"}", enc_b64, ct_b64);
    assert_body(fake, 6, OPEN_PATH, want);
    assert_bearer(fake, 6, "pair");
    assert_string_equal(o->suite.kem, "X-Wing");
    ehem_hpke_opened_free(o);
    o = NULL;

    /* Every optional member (the pair's bearer serves the kid alone). */
    p.ext_kid = NULL;
    p.kdf = EHEM_HPKE_KDF_SHA384;
    p.aead = EHEM_HPKE_AEAD_AES256_GCM;
    p.info = info;
    p.info_len = sizeof info;
    p.aad = aad;
    p.aad_len = sizeof aad;
    push_open_reply(fake, SUITE_X25519, MSG_LEN);
    assert_int_equal(ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct,
                                    &o), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"kdf\":\"HKDF-SHA384\","
             "\"aead\":\"AES256-GCM\",\"info\":\"aW5mbyE=\",\"aad\":\"qrs=\","
             "\"enc\":\"%s\",\"ct\":\"%s\"}", enc_b64, ct_b64);
    assert_body(fake, 7, OPEN_PATH, want);
    assert_bearer(fake, 7, "pair");
    ehem_hpke_opened_free(o);
    o = NULL;
    p.ext_kid = KID_X;
    push_open_reply(fake, SUITE_XWING, MSG_LEN);
    assert_int_equal(ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct,
                                    &o), EHEM_OK);
    snprintf(want, sizeof want,
             "{\"kid\":\"" KID "\",\"ext_kid\":\"" KID_X "\","
             "\"kdf\":\"HKDF-SHA384\",\"aead\":\"AES256-GCM\","
             "\"info\":\"aW5mbyE=\",\"aad\":\"qrs=\",\"enc\":\"%s\","
             "\"ct\":\"%s\"}", enc_b64, ct_b64);
    assert_body(fake, 8, OPEN_PATH, want);
    ehem_hpke_opened_free(o);
    assert_int_equal((int)fake_transport_request_count(fake), 9);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    free(enc_b64);
    free(ct_b64);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Pre-validation                                                             */
/* -------------------------------------------------------------------------- */

/* One refused seal: ARG, http_status 0, *out NULL, the detail containing
 * `want` (NULL: not checked), nothing sent. */
static void seal_refused(ehem_ctx *ctx, ehem_transport *fake,
                         const ehem_hpke_params *p, const uint8_t *msg,
                         size_t msg_len, const char *want)
{
    ehem_hpke_sealed *s = (ehem_hpke_sealed *)0x1;
    size_t before = fake_transport_request_count(fake);
    ehem_rc rc = ehem_hpke_seal(ctx, p, msg, msg_len, &s);
    if (rc != EHEM_ERR_ARG) {
        fail_msg("seal: rc %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    assert_null(s);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(ehem_last_error(ctx)->device_payload);
    if (want != NULL && strstr(ehem_last_error(ctx)->message, want) == NULL) {
        fail_msg("seal detail '%s' lacks '%s'",
                 ehem_last_error(ctx)->message, want);
    }
    assert_int_equal(fake_transport_request_count(fake), before);
}

/* One seal that is sent (the reply queued first): EHEM_OK. */
static void seal_sent(ehem_ctx *ctx, ehem_transport *fake,
                      const ehem_hpke_params *p, size_t msg_len)
{
    ehem_hpke_sealed *s = NULL;
    size_t before = fake_transport_request_count(fake);
    ehem_rc rc;
    push_seal_reply(fake, SUITE_X25519, 32, msg_len + 16);
    rc = ehem_hpke_seal(ctx, p, g_msg, msg_len, &s);
    if (rc != EHEM_OK) {
        fail_msg("seal: rc %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    assert_int_equal(fake_transport_request_count(fake), before + 1);
    ehem_hpke_sealed_free(s);
}

static void test_seal_guards(void **state)
{
    static uint8_t key[EHEM_HPKE_PUBKEY_MAX + 1];
    static const struct {
        const char *kem;
        size_t      npk, alt;
    } KEMS[] = {
        { EHEM_HPKE_KEM_P256, 65, 33 },   { EHEM_HPKE_KEM_P384, 97, 49 },
        { EHEM_HPKE_KEM_P521, 133, 67 },  { EHEM_HPKE_KEM_X25519, 32, 0 },
        { EHEM_HPKE_KEM_X448, 56, 0 },    { EHEM_HPKE_KEM_MLKEM512, 800, 0 },
        { EHEM_HPKE_KEM_MLKEM768, 1184, 0 },
        { EHEM_HPKE_KEM_MLKEM1024, 1568, 0 },
        { EHEM_HPKE_KEM_XWING, 1216, 0 },
    };
    static const uint8_t blob[EHEM_HPKE_AAD_MAX + 1] = { 1 };
    ehem_hpke_params p, k;
    ehem_hpke_sealed *s = (ehem_hpke_sealed *)0x1;
    ehem_transport *fake;
    ehem_ctx *ctx, *plain;
    size_t i, sent;
    (void)state;
    set_now(EJWT_FX_NOW);
    init_msg();
    fill(key, sizeof key, 0x66);

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    ehem_hpke_params_init(&k);
    k.kid = KID;

    assert_int_equal(ehem_hpke_seal(NULL, &k, g_msg, MSG_LEN, &s),
                     EHEM_ERR_ARG);
    assert_null(s);
    seal_refused(ctx, fake, NULL, g_msg, MSG_LEN,
                 "params, msg and out are required");
    seal_refused(ctx, fake, &k, NULL, MSG_LEN,
                 "params, msg and out are required");
    assert_int_equal(ehem_hpke_seal(ctx, &k, g_msg, MSG_LEN, NULL),
                     EHEM_ERR_ARG);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/hpke/seal: params, msg and out are required");

    /* Recipients: neither, both, ext_kid alone, kem with kid, pubkey
     * without kem, the same key twice. */
    ehem_hpke_params_init(&p);
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "a recipient is required");
    p.kem = EHEM_HPKE_KEM_X25519;   /* kem alone is no recipient */
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "a recipient is required");
    p = k;
    p.pubkey = key;
    p.pubkey_len = 32;
    p.kem = EHEM_HPKE_KEM_X25519;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "not both");
    p.pubkey = NULL;               /* a length alone counts as a pubkey */
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "not both");
    ehem_hpke_params_init(&p);
    p.ext_kid = KID_X;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "ext_kid needs kid");
    p.pubkey = key;
    p.pubkey_len = 32;
    p.kem = EHEM_HPKE_KEM_X25519;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "ext_kid needs kid");
    p = k;
    p.kem = EHEM_HPKE_KEM_X25519;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN,
                 "kem belongs to a pubkey recipient");
    ehem_hpke_params_init(&p);
    p.pubkey = key;
    p.pubkey_len = 32;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "pubkey needs kem");
    p.kem = "";
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "pubkey needs kem");
    p = k;
    p.ext_kid = "09bd0958e1499ecfd51ea62a3f49a84c";   /* KID, lower case */
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "name the same key");
    p.ext_kid = KID;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "name the same key");

    /* Malformed KIDs. */
    p = k;
    p.kid = "09BD0958E1499ECFD51EA62A3F49A84";        /* 31 */
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "kid must be exactly 32 hex");
    p.kid = "09BD0958E1499ECFD51EA62A3F49A84CD";      /* 33 */
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "kid must be exactly 32 hex");
    p.kid = "09BD0958E1499ECFD51EA62A3F49A84G";
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "kid must be exactly 32 hex");
    p = k;
    p.ext_kid = "a1b2c3d4e5f60718293a4b5c6d7e8f9";
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN,
                 "ext_kid must be exactly 32 hex");

    /* The pubkey lengths: 1..1568 for any kem, each known KEM's Npk (and
     * the NIST compressed length) exactly. */
    ehem_hpke_params_init(&p);
    p.pubkey = key;
    p.kem = "DHKEM-FOO";
    p.pubkey_len = 0;               /* a pointer without a length */
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "pubkey must be 1..1568");
    p.pubkey_len = EHEM_HPKE_PUBKEY_MAX + 1;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "pubkey must be 1..1568");
    p.pubkey = NULL;
    p.pubkey_len = 32;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "pubkey must be 1..1568");
    p.pubkey = key;
    p.kem = EHEM_HPKE_KEM_X25519;
    p.pubkey_len = 31;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN,
                 "a DHKEM-X25519 pubkey is 32 bytes");
    p.kem = EHEM_HPKE_KEM_P256;
    p.pubkey_len = 64;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN,
                 "a DHKEM-P256 pubkey is 65 bytes (uncompressed) or 33 "
                 "(compressed)");
    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++) {
        p.kem = KEMS[i].kem;
        p.pubkey_len = KEMS[i].npk - 1;
        seal_refused(ctx, fake, &p, g_msg, MSG_LEN, KEMS[i].kem);
        p.pubkey_len = KEMS[i].npk + 1;
        seal_refused(ctx, fake, &p, g_msg, MSG_LEN,
                     (KEMS[i].npk + 1 > EHEM_HPKE_PUBKEY_MAX)
                         ? "pubkey must be 1..1568" : KEMS[i].kem);
        if (KEMS[i].alt != 0) {
            p.pubkey_len = KEMS[i].alt + 1;
            seal_refused(ctx, fake, &p, g_msg, MSG_LEN, KEMS[i].kem);
        }
    }

    /* msg, info, aad, kdf, aead. */
    seal_refused(ctx, fake, &k, g_msg, 0, "msg must be 1..2048");
    seal_refused(ctx, fake, &k, g_msg, EHEM_HPKE_MSG_MAX + 1,
                 "msg must be 1..2048");
    p = k;
    p.info = blob;
    p.info_len = EHEM_HPKE_INFO_MAX + 1;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "info must be 1..128");
    p.info = NULL;
    p.info_len = 4;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "info must be 1..128");
    p = k;
    p.aad = blob;
    p.aad_len = EHEM_HPKE_AAD_MAX + 1;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "aad must be 1..256");
    p.aad = NULL;
    p.aad_len = 4;
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "aad must be 1..256");
    p = k;
    p.kdf = "";
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "kdf and aead must be");
    p = k;
    p.aead = "";
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "kdf and aead must be");

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    /* What passes: P-256 65 / 33, every known KEM at its Npk, an unknown
     * kem with 40 bytes, the boundaries msg 2048 / info 128 / aad 256, and
     * an unknown kdf / aead name (sent verbatim). */
    push_login(fake, "pass");
    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:use:" KID), EHEM_OK);
    seal_sent(ctx, fake, &k, MSG_LEN);
    sent = fake_transport_request_count(fake);
    assert_int_equal((int)sent, 3);
    ehem_hpke_params_init(&p);
    p.pubkey = key;
    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++) {
        p.kem = KEMS[i].kem;
        p.pubkey_len = KEMS[i].npk;
        seal_sent(ctx, fake, &p, MSG_LEN);
        if (KEMS[i].alt != 0) {
            p.pubkey_len = KEMS[i].alt;
            seal_sent(ctx, fake, &p, MSG_LEN);
        }
    }
    p.kem = "DHKEM-FOO";
    p.pubkey_len = 40;
    seal_sent(ctx, fake, &p, MSG_LEN);
    assert_non_null(strstr((const char *)fake_transport_request(
                               fake, fake_transport_request_count(fake) - 1)
                               ->body,
                           "\"kem\":\"DHKEM-FOO\""));
    p.kem = EHEM_HPKE_KEM_X25519;
    p.pubkey_len = EHEM_HPKE_PUBKEY_MAX;          /* the kem's Npk decides */
    seal_refused(ctx, fake, &p, g_msg, MSG_LEN, "32 bytes");
    p.kem = EHEM_HPKE_KEM_MLKEM1024;
    seal_sent(ctx, fake, &p, MSG_LEN);
    p = k;
    p.info = blob;
    p.info_len = EHEM_HPKE_INFO_MAX;
    p.aad = blob;
    p.aad_len = EHEM_HPKE_AAD_MAX;
    p.kdf = "HKDF-SHA3";
    p.aead = "AES192-GCM";
    seal_sent(ctx, fake, &p, EHEM_HPKE_MSG_MAX);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    /* An http:// context: refused before any token or I/O (REQ-NET-007). */
    plain = ctx_url(fake, "http://hem.local");
    assert_int_equal(ehem_login(plain, EJWT_FX_PASSPHRASE), EHEM_OK);
    sent = fake_transport_request_count(fake);
    s = (ehem_hpke_sealed *)0x1;
    assert_int_equal(ehem_hpke_seal(plain, &k, g_msg, MSG_LEN, &s),
                     EHEM_ERR_ARG);
    assert_null(s);
    assert_int_equal(ehem_last_error(plain)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(plain)->message, "TLS required"));
    assert_int_equal(fake_transport_request_count(fake), sent);
    assert_int_equal((int)ehem_auth_test_acquisitions(plain), 0);
    ehem_ctx_destroy(plain);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One refused open (as seal_refused). */
static void open_refused(ehem_ctx *ctx, ehem_transport *fake,
                         const ehem_hpke_params *p, const uint8_t *enc,
                         size_t enc_len, const uint8_t *ct, size_t ct_len,
                         const char *want)
{
    ehem_hpke_opened *o = (ehem_hpke_opened *)0x1;
    size_t before = fake_transport_request_count(fake);
    ehem_rc rc = ehem_hpke_open(ctx, p, enc, enc_len, ct, ct_len, &o);
    if (rc != EHEM_ERR_ARG) {
        fail_msg("open: rc %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    assert_null(o);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(ehem_last_error(ctx)->device_payload);
    if (want != NULL && strstr(ehem_last_error(ctx)->message, want) == NULL) {
        fail_msg("open detail '%s' lacks '%s'",
                 ehem_last_error(ctx)->message, want);
    }
    assert_int_equal(fake_transport_request_count(fake), before);
}

static void open_sent(ehem_ctx *ctx, ehem_transport *fake,
                      const ehem_hpke_params *p, const uint8_t *enc,
                      size_t enc_len, const uint8_t *ct, size_t ct_len)
{
    ehem_hpke_opened *o = NULL;
    size_t before = fake_transport_request_count(fake);
    ehem_rc rc;
    push_open_reply(fake, SUITE_X25519, ct_len - 16);
    rc = ehem_hpke_open(ctx, p, enc, enc_len, ct, ct_len, &o);
    if (rc != EHEM_OK) {
        fail_msg("open: rc %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    assert_int_equal((int)o->plaintext_len, (int)(ct_len - 16));
    assert_int_equal(fake_transport_request_count(fake), before + 1);
    ehem_hpke_opened_free(o);
}

static void test_open_guards(void **state)
{
    static uint8_t enc[EHEM_HPKE_ENC_MAX + 1], ct[EHEM_HPKE_CT_MAX + 1];
    static const uint8_t blob[EHEM_HPKE_AAD_MAX + 1] = { 1 };
    ehem_hpke_params p, k;
    ehem_hpke_opened *o = (ehem_hpke_opened *)0x1;
    ehem_transport *fake;
    ehem_ctx *ctx, *plain;
    size_t sent;
    (void)state;
    set_now(EJWT_FX_NOW);

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    ehem_hpke_params_init(&k);
    k.kid = KID;

    assert_int_equal(ehem_hpke_open(NULL, &k, enc, 32, ct, 17, &o),
                     EHEM_ERR_ARG);
    assert_null(o);
    open_refused(ctx, fake, NULL, enc, 32, ct, 17,
                 "params, enc, ct and out are required");
    open_refused(ctx, fake, &k, NULL, 32, ct, 17,
                 "params, enc, ct and out are required");
    open_refused(ctx, fake, &k, enc, 32, NULL, 17,
                 "params, enc, ct and out are required");
    assert_int_equal(ehem_hpke_open(ctx, &k, enc, 32, ct, 17, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    ehem_hpke_params_init(&p);
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "kid (the recipient key in "
                                                 "the HEM) is required");
    p.ext_kid = KID_X;                           /* ext_kid alone */
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "is required");
    p = k;
    p.pubkey = enc;
    p.pubkey_len = 32;
    open_refused(ctx, fake, &p, enc, 32, ct, 17,
                 "pubkey and kem belong to seal");
    p.pubkey = NULL;                             /* a length alone */
    open_refused(ctx, fake, &p, enc, 32, ct, 17,
                 "pubkey and kem belong to seal");
    p = k;
    p.kem = EHEM_HPKE_KEM_X25519;
    open_refused(ctx, fake, &p, enc, 32, ct, 17,
                 "pubkey and kem belong to seal");
    p = k;
    p.ext_kid = "09bd0958e1499ecfd51ea62a3f49a84c";
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "name the same key");
    p = k;
    p.kid = "09BD0958E1499ECFD51EA62A3F49A84";
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "kid must be exactly 32");
    p = k;
    p.ext_kid = "zz";
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "ext_kid must be exactly 32");
    open_refused(ctx, fake, &k, enc, 0, ct, 17, "enc must be 1..1568");
    open_refused(ctx, fake, &k, enc, EHEM_HPKE_ENC_MAX + 1, ct, 17,
                 "enc must be 1..1568");
    open_refused(ctx, fake, &k, enc, 32, ct, 16, "ct must be 17..2064");
    open_refused(ctx, fake, &k, enc, 32, ct, 0, "ct must be 17..2064");
    open_refused(ctx, fake, &k, enc, 32, ct, EHEM_HPKE_CT_MAX + 1,
                 "ct must be 17..2064");
    p = k;
    p.info = blob;
    p.info_len = EHEM_HPKE_INFO_MAX + 1;
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "info must be 1..128");
    p.info = NULL;
    p.info_len = 1;
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "info must be 1..128");
    p = k;
    p.aad = blob;
    p.aad_len = EHEM_HPKE_AAD_MAX + 1;
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "aad must be 1..256");
    p.aad = NULL;
    p.aad_len = 1;
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "aad must be 1..256");
    p = k;
    p.kdf = "";
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "kdf and aead must be");
    p = k;
    p.aead = "";
    open_refused(ctx, fake, &p, enc, 32, ct, 17, "kdf and aead must be");
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    /* Sent: ct 17 and 2064, enc 1 and 1568, info 128 / aad 256. */
    push_login(fake, "pass");
    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:use:" KID), EHEM_OK);
    open_sent(ctx, fake, &k, enc, 32, ct, 17);
    open_sent(ctx, fake, &k, enc, 32, ct, EHEM_HPKE_CT_MAX);
    open_sent(ctx, fake, &k, enc, 1, ct, 17);
    open_sent(ctx, fake, &k, enc, EHEM_HPKE_ENC_MAX, ct, 17);
    p = k;
    p.info = blob;
    p.info_len = EHEM_HPKE_INFO_MAX;
    p.aad = blob;
    p.aad_len = EHEM_HPKE_AAD_MAX;
    open_sent(ctx, fake, &p, enc, EHEM_HPKE_ENC_MAX, ct, EHEM_HPKE_CT_MAX);
    assert_int_equal((int)fake_transport_request_count(fake), 2 + 5);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    plain = ctx_url(fake, "http://hem.local");
    assert_int_equal(ehem_login(plain, EJWT_FX_PASSPHRASE), EHEM_OK);
    sent = fake_transport_request_count(fake);
    o = (ehem_hpke_opened *)0x1;
    assert_int_equal(ehem_hpke_open(plain, &k, enc, 32, ct, 17, &o),
                     EHEM_ERR_ARG);
    assert_null(o);
    assert_non_null(strstr(ehem_last_error(plain)->message, "TLS required"));
    assert_int_equal(fake_transport_request_count(fake), sent);
    ehem_ctx_destroy(plain);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Malformed replies                                                          */
/* -------------------------------------------------------------------------- */

/* A reply from its parts (heap): `mode`, `suite` and the names NULL leave
 * the member out; enc / ct as raw JSON values (NULL: absent). */
static char *reply_of(const char *mode, const char *suite, const char *kem,
                      const char *kdf, const char *aead, const char *tail)
{
    char *r = malloc(8192);
    size_t n = 0;
    assert_non_null(r);
    n += (size_t)snprintf(r + n, 8192 - n, "{");
    if (mode != NULL) {
        n += (size_t)snprintf(r + n, 8192 - n, "\"mode\":\"%s\",", mode);
    }
    if (suite != NULL) {
        n += (size_t)snprintf(r + n, 8192 - n, "\"suite\":\"%s\",", suite);
    }
    if (kem != NULL) {
        n += (size_t)snprintf(r + n, 8192 - n, "\"kem\":\"%s\",", kem);
    }
    if (kdf != NULL) {
        n += (size_t)snprintf(r + n, 8192 - n, "\"kdf\":\"%s\",", kdf);
    }
    if (aead != NULL) {
        n += (size_t)snprintf(r + n, 8192 - n, "\"aead\":\"%s\",", aead);
    }
    snprintf(r + n, 8192 - n, "%s}", tail);
    return r;
}

#define GOOD_SUITE "0020-0001-0003"
#define N_X25519 "DHKEM-X25519"
#define N_KDF "HKDF-SHA256"
#define N_AEAD "CHACHA20-POLY1305"

static void test_seal_bad_replies(void **state)
{
    char tail_ok[512], tail_ct15[512], tail_ct17[512], tail_enc_big[4096];
    char tail_no_enc[512], tail_no_ct[512], tail_bad_enc[512];
    char tail_noncanon[512], tail_enc_num[512];
    char *e32, *e1569, *c36, *c35, *c37;
    char *replies[32];
    ehem_hpke_params p;
    ehem_hpke_sealed *s = NULL;
    ehem_transport *fake;
    ehem_ctx *ctx;
    size_t i, n = 0;
    (void)state;
    set_now(EJWT_FX_NOW);
    init_msg();

    e32 = b64_fill(32, ENC_SEED);
    e1569 = b64_fill(EHEM_HPKE_ENC_MAX + 1, ENC_SEED);
    c36 = b64_fill(MSG_LEN + 16, CT_SEED);
    c35 = b64_fill(MSG_LEN + 15, CT_SEED);
    c37 = b64_fill(MSG_LEN + 17, CT_SEED);
    snprintf(tail_ok, sizeof tail_ok, "\"enc\":\"%s\",\"ct\":\"%s\"", e32,
             c36);
    snprintf(tail_ct15, sizeof tail_ct15, "\"enc\":\"%s\",\"ct\":\"%s\"", e32,
             c35);
    snprintf(tail_ct17, sizeof tail_ct17, "\"enc\":\"%s\",\"ct\":\"%s\"", e32,
             c37);
    snprintf(tail_enc_big, sizeof tail_enc_big,
             "\"enc\":\"%s\",\"ct\":\"%s\"", e1569, c36);
    snprintf(tail_no_enc, sizeof tail_no_enc, "\"ct\":\"%s\"", c36);
    snprintf(tail_no_ct, sizeof tail_no_ct, "\"enc\":\"%s\"", e32);
    snprintf(tail_bad_enc, sizeof tail_bad_enc,
             "\"enc\":\"@@@@\",\"ct\":\"%s\"", c36);
    /* "Zh==" decodes leniently but is not canonical (the device's encoder
     * never writes it). */
    snprintf(tail_noncanon, sizeof tail_noncanon,
             "\"enc\":\"Zh==\",\"ct\":\"%s\"", c36);
    snprintf(tail_enc_num, sizeof tail_enc_num, "\"enc\":7,\"ct\":\"%s\"",
             c36);

    replies[n++] = reply_of("base", "0020-0001", N_X25519, N_KDF, N_AEAD,
                            tail_ok);
    replies[n++] = reply_of("base", "0020-0001-00030", N_X25519, N_KDF,
                            N_AEAD, tail_ok);
    replies[n++] = reply_of("base", "0020_0001_0003", N_X25519, N_KDF, N_AEAD,
                            tail_ok);
    replies[n++] = reply_of("base", "00g0-0001-0003", N_X25519, N_KDF, N_AEAD,
                            tail_ok);
    replies[n++] = reply_of("auth", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_ok);
    replies[n++] = reply_of(NULL, GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_ok);
    replies[n++] = reply_of("base", NULL, N_X25519, N_KDF, N_AEAD, tail_ok);
    replies[n++] = reply_of("base", GOOD_SUITE, NULL, N_KDF, N_AEAD, tail_ok);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, NULL, N_AEAD,
                            tail_ok);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, NULL,
                            tail_ok);
    replies[n++] = reply_of("base", GOOD_SUITE, "", N_KDF, N_AEAD, tail_ok);
    replies[n++] = reply_of("base", GOOD_SUITE, "DHKEM-X25519-and-more-xx",
                            N_KDF, N_AEAD, tail_ok);              /* 24 */
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519,
                            "HKDF-SHA256-and-more-xyz", N_AEAD,
                            tail_ok);                             /* 24 */
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF,
                            "CHACHA20-POLY1305-more-xy", tail_ok); /* 25 */
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_ct15);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_ct17);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_enc_big);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_no_enc);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_no_ct);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_bad_enc);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_noncanon);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            tail_enc_num);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            "\"enc\":\"\",\"ct\":\"\"");

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    push_login(fake, "bad");
    for (i = 0; i < n; i++) {
        push(fake, 200, replies[i]);
    }
    ehem_hpke_params_init(&p);
    p.kid = KID;
    for (i = 0; i < n; i++) {
        ehem_rc rc;
        s = (ehem_hpke_sealed *)0x1;
        rc = ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s);
        if (rc != EHEM_ERR_PROTOCOL) {
            fail_msg("reply %u: rc %s (%s)", (unsigned)i, ehem_rc_str(rc),
                     ehem_last_error(ctx)->message);
        }
        assert_null(s);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 2 + (int)n);

    /* A 23-character name fits (and is copied); upper-case hex ids parse. */
    {
        char *r = reply_of("base", "647A-0003-0001", "X-Wing-but-23-chars-xyz",
                           N_KDF, N_AEAD, tail_ok);
        push(fake, 200, r);
        free(r);
        assert_int_equal(ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s), EHEM_OK);
        assert_string_equal(s->suite.kem, "X-Wing-but-23-chars-xyz");
        assert_int_equal(s->suite.kem_id, 0x647A);
        assert_int_equal(s->suite.kdf_id, 3);
        assert_int_equal(s->suite.aead_id, 1);
        ehem_hpke_sealed_free(s);
    }
    ehem_hpke_sealed_free(NULL);   /* a no-op */

    for (i = 0; i < n; i++) {
        free(replies[i]);
    }
    free(e32);
    free(e1569);
    free(c36);
    free(c35);
    free(c37);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_open_bad_replies(void **state)
{
    static const uint8_t enc[32] = { 1 };
    static const uint8_t ct[MSG_LEN + 16] = { 2 };
    char t_ok[256], t15[256], t17[256];
    char *p20, *p19, *p21;
    char *replies[12];
    ehem_hpke_params p;
    ehem_hpke_opened *o = NULL;
    ehem_transport *fake;
    ehem_ctx *ctx;
    size_t i, n = 0;
    (void)state;
    set_now(EJWT_FX_NOW);

    p20 = b64_fill(MSG_LEN, PT_SEED);
    p19 = b64_fill(MSG_LEN - 1, PT_SEED);
    p21 = b64_fill(MSG_LEN + 1, PT_SEED);
    snprintf(t_ok, sizeof t_ok, "\"plaintext\":\"%s\"", p20);
    snprintf(t15, sizeof t15, "\"plaintext\":\"%s\"", p21);   /* ct - 15 */
    snprintf(t17, sizeof t17, "\"plaintext\":\"%s\"", p19);   /* ct - 17 */

    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD, t15);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD, t17);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            "\"x\":1");
    replies[n++] = reply_of("base", NULL, N_X25519, N_KDF, N_AEAD, t_ok);
    replies[n++] = reply_of("base", "0020-0001", N_X25519, N_KDF, N_AEAD,
                            t_ok);
    replies[n++] = reply_of("auth", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            t_ok);
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            "\"plaintext\":\"QUFB*UFB\"");
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            "\"plaintext\":\"\"");
    replies[n++] = reply_of("base", GOOD_SUITE, N_X25519, N_KDF, N_AEAD,
                            "\"plaintext\":null");

    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    push_login(fake, "bad");
    for (i = 0; i < n; i++) {
        push(fake, 200, replies[i]);
    }
    ehem_hpke_params_init(&p);
    p.kid = KID;
    for (i = 0; i < n; i++) {
        ehem_rc rc;
        o = (ehem_hpke_opened *)0x1;
        rc = ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct, &o);
        if (rc != EHEM_ERR_PROTOCOL) {
            fail_msg("reply %u: rc %s (%s)", (unsigned)i, ehem_rc_str(rc),
                     ehem_last_error(ctx)->message);
        }
        assert_null(o);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_null(ehem_last_error(ctx)->device_payload);   /* secret */
    }
    assert_int_equal((int)fake_transport_request_count(fake), 2 + (int)n);
    ehem_hpke_opened_free(NULL);   /* a no-op */

    for (i = 0; i < n; i++) {
        free(replies[i]);
    }
    free(p20);
    free(p19);
    free(p21);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Device statuses                                                            */
/* -------------------------------------------------------------------------- */

/* One seal (open == 0) or open (1) answered with `status`: `want` rc, the
 * status in http_status, *out NULL; `msg` (non-NULL) the whole detail, or —
 * `part` set — a part of it. `pubkey` selects a pubkey recipient for the
 * seal. */
static void expect_status(int open, int pubkey, ehem_rc want, long status,
                          const char *msg, int part)
{
    static const uint8_t enc[32] = { 1 };
    static const uint8_t ct[MSG_LEN + 16] = { 2 };
    static const uint8_t pub[32] = { 9 };
    ehem_hpke_params p;
    ehem_transport *fake;
    ehem_ctx *ctx;
    ehem_rc rc;

    set_now(EJWT_FX_NOW);
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    push_login(fake, "st");
    push(fake, status, NULL);
    ehem_hpke_params_init(&p);
    if (pubkey) {
        p.pubkey = pub;
        p.pubkey_len = sizeof pub;
        p.kem = EHEM_HPKE_KEM_X25519;
    } else {
        p.kid = KID;
    }
    if (open) {
        ehem_hpke_opened *o = (ehem_hpke_opened *)0x1;
        rc = ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct, &o);
        assert_null(o);
    } else {
        ehem_hpke_sealed *s = (ehem_hpke_sealed *)0x1;
        rc = ehem_hpke_seal(ctx, &p, g_msg, MSG_LEN, &s);
        assert_null(s);
    }
    if (rc != want) {
        fail_msg("%s %ld: rc %s (%s)", open ? "open" : "seal", status,
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    if (msg != NULL && !part) {
        assert_string_equal(ehem_last_error(ctx)->message, msg);
    }
    if (msg != NULL && part &&
        strstr(ehem_last_error(ctx)->message, msg) == NULL) {
        fail_msg("detail '%s' lacks '%s'", ehem_last_error(ctx)->message,
                 msg);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* OAS 7450-7486 (seal), 7553-7588 (open) through the device table, with the
 * route's 403 / 406 details. verifies: REQ-OPS-015, REQ-OPS-016,
 * REQ-API-013 */
static void test_device_statuses(void **state)
{
    int open;
    (void)state;
    init_msg();
    for (open = 0; open <= 1; open++) {
        expect_status(open, 0, EHEM_ERR_ARG, 400, NULL, 0);
        expect_status(open, 0, EHEM_ERR_SCOPE_DENIED, 403,
                      open ? OPEN_403 : SEAL_403, 0);
        expect_status(open, 0, EHEM_ERR_NOT_FOUND, 404, NULL, 0);
        /* The open 406 names the causes; the seal's keeps the table's. */
        expect_status(open, 0, EHEM_ERR_DEVICE, 406,
                      open ? OPEN_406 : SEAL_PATH ": HTTP 406", !open);
        expect_status(open, 0, EHEM_ERR_STATE, 409, NULL, 0);
        expect_status(open, 0, EHEM_ERR_DEVICE, 500, NULL, 0);
    }
    /* A pubkey recipient's 403 is role M (the SDK holds none): the table's
     * detail, the any-token posture named. */
    expect_status(0, 1, EHEM_ERR_SCOPE_DENIED, 403,
                  "declared scope 'any valid token'", 1);
    expect_status(0, 1, EHEM_ERR_ARG, 400, NULL, 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_params_init),
        cmocka_unit_test(test_params_abi_size),
        cmocka_unit_test(test_seal_bodies),
        cmocka_unit_test(test_seal_kid_shares_key_get_token),
        cmocka_unit_test(test_seal_pubkey_any_token),
        cmocka_unit_test(test_open_bodies),
        cmocka_unit_test(test_seal_guards),
        cmocka_unit_test(test_open_guards),
        cmocka_unit_test(test_seal_bad_replies),
        cmocka_unit_test(test_open_bad_replies),
        cmocka_unit_test(test_device_statuses),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

/*
 * test_kdf.c — the crypto/kdf binding (src/proto_crypto.c) driven offline
 * through the fake transport.
 *
 * verifies: REQ-OPS-011 (an HKDF call with salt and info sends exactly
 *           {kid, alg:"HKDF", len, salt, info}; an SP800-108 call with info
 *           only {kid, alg:"SP800-108", len, info}; no salt / info member
 *           when not given (a non-NULL pointer of length 0 included); the
 *           6-byte info "encedo" is sent; the decoded okm fills the caller's
 *           buffer; the whole pre-validation list — NULLs, the kid, alg
 *           "hkdf" / "SP800-56C" / "" / "HKDF ", okm_len 0 / 15 / 129,
 *           salt_len / info_len 129, a NULL salt / info with a length, a
 *           salt with SP800-108, the info "encedo-x" and "encedo-", an
 *           http:// context → EHEM_ERR_ARG with zero transport calls; an
 *           okm of okm_len - 1 / + 1 bytes, missing, empty, not base64, not
 *           a string, a malformed or non-object reply → EHEM_ERR_PROTOCOL;
 *           device 400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED /
 *           NOT_FOUND / DEVICE / STATE / DEVICE with http_status and no
 *           device_payload; the 0xA5-prefilled okm all zero after EVERY
 *           failure — all okm_len bytes, a refused okm_len too; an okm
 *           buffer shared with salt or info sends them intact and gets the
 *           derived bytes, or zeros on a failure; after ehem_key_get on the
 *           same kid no second token acquisition)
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
    ehem_ctx *ctx = ctx_url(fake, "https://hem.local");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

static void push(ehem_transport *fake, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);
}

#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"

static const uint8_t SALT3[3] = { 0x01, 0x02, 0x03 };   /* b64 "AQID" */
static const uint8_t INFO3[3] = { 0x0a, 0x0b, 0x0c };   /* b64 "CgsM" */

/* `n` bytes 0x10, 0x11, … and their base64 reply {"okm":"…"}. */
static void okm_reply(size_t n, uint8_t *raw, char *reply, size_t cap)
{
    char b64[200];
    size_t i;
    int w;
    for (i = 0; i < n; i++) {
        raw[i] = (uint8_t)(0x10 + i);
    }
    assert_int_not_equal(ehem_b64_std_encode(raw, n, b64, sizeof b64),
                         (size_t)-1);
    /* The result is checked: an unchecked call fails -Wformat-truncation
     * in a Release (-O3) build, and a cut reply would test nothing. */
    w = snprintf(reply, cap, "{\"okm\":\"%s\"}", b64);
    assert_true(w >= 0 && (size_t)w < cap);
}

static void assert_all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != 0) {
            fail_msg("okm[%u] = 0x%02x, expected all zero", (unsigned)i,
                     (unsigned)p[i]);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* bodies + decode                                                            */
/* -------------------------------------------------------------------------- */

static void test_kdf_hkdf_salt_info_body(void **state)
{
    uint8_t raw[32], okm[32];
    char reply[128];
    const fake_captured_request *r;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k1");
    okm_reply(sizeof raw, raw, reply, sizeof reply);
    push(fake, 200, reply);

    ehem_ctx *ctx = logged_in_ctx(fake);
    memset(okm, 0xA5, sizeof okm);
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF,
                              SALT3, sizeof SALT3, INFO3, sizeof INFO3,
                              okm, sizeof okm), EHEM_OK);
    assert_memory_equal(okm, raw, sizeof raw);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    assert_int_equal((int)fake_transport_request_count(fake), 3);
    r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/crypto/kdf");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"alg\":\"HKDF\",\"len\":32,"
                        "\"salt\":\"AQID\",\"info\":\"CgsM\"}");
    /* The exact per-KID scope was acquired (the token POST is request 1). */
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_kdf_sp800_and_omitted_fields(void **state)
{
    static const uint8_t ENCEDO6[6] = { 'e', 'n', 'c', 'e', 'd', 'o' };
    uint8_t raw[128], okm[128];
    char reply[256];
    const fake_captured_request *r;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k2");
    okm_reply(16, raw, reply, sizeof reply);
    push(fake, 200, reply);
    okm_reply(128, raw, reply, sizeof reply);
    push(fake, 200, reply);
    okm_reply(32, raw, reply, sizeof reply);
    push(fake, 200, reply);

    ehem_ctx *ctx = logged_in_ctx(fake);

    /* SP800-108 with info only; a non-NULL salt pointer of length 0 is no
     * salt (the member is omitted, no refusal). */
    memset(okm, 0xA5, sizeof okm);
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_SP800_108,
                              SALT3, 0, INFO3, sizeof INFO3, okm, 16),
                     EHEM_OK);
    assert_memory_equal(okm, raw, 16);
    r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"alg\":\"SP800-108\","
                        "\"len\":16,\"info\":\"CgsM\"}");

    /* HKDF with neither salt nor info, the 128-byte maximum. */
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0,
                              NULL, 0, okm, 128), EHEM_OK);
    assert_memory_equal(okm, raw, 128);
    r = fake_transport_request(fake, 3);
    assert_non_null(r);
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"alg\":\"HKDF\","
                        "\"len\":128}");

    /* "encedo" (6 B) is not the reserved prefix: sent. A 128-byte salt is
     * the cap, not over it. */
    {
        static uint8_t salt128[EHEM_HKDF_SALT_MAX];
        memset(salt128, 0x5a, sizeof salt128);
        assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF,
                                  salt128, sizeof salt128, ENCEDO6,
                                  sizeof ENCEDO6, okm, 32), EHEM_OK);
    }
    r = fake_transport_request(fake, 4);
    assert_non_null(r);
    assert_non_null(strstr((const char *)r->body, "\"info\":\"ZW5jZWRv\"}"));

    /* One acquisition served all three. */
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* okm may share memory with salt or info: both go into the request before
 * okm is first written — the derived bytes on success, zeros on failure. */
static void test_kdf_okm_shares_salt_info(void **state)
{
    uint8_t raw[32], buf[32];
    char reply[128];
    size_t i;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "k4");
    okm_reply(32, raw, reply, sizeof reply);
    push(fake, 200, reply);
    push(fake, 200, reply);
    push(fake, 409, NULL);
    ehem_ctx *ctx = logged_in_ctx(fake);

    /* info = the first 16 bytes of the output buffer ("ABCDEFGHIJKLMNOP"). */
    for (i = 0; i < sizeof buf; i++) {
        buf[i] = (uint8_t)('A' + i);
    }
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0,
                              buf, 16, buf, sizeof buf), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        "{\"kid\":\"" TEST_KID "\",\"alg\":\"HKDF\",\"len\":32,"
                        "\"info\":\"QUJDREVGR0hJSktMTU5PUA==\"}");
    assert_memory_equal(buf, raw, sizeof raw);

    /* salt = the first 20 bytes of the output buffer ("abc…t"). */
    for (i = 0; i < sizeof buf; i++) {
        buf[i] = (uint8_t)('a' + i);
    }
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, buf, 20,
                              NULL, 0, buf, sizeof buf), EHEM_OK);
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        "{\"kid\":\"" TEST_KID "\",\"alg\":\"HKDF\",\"len\":32,"
                        "\"salt\":\"YWJjZGVmZ2hpamtsbW5vcHFyc3Q=\"}");
    assert_memory_equal(buf, raw, sizeof raw);

    /* A device refusal: the shared info was sent intact, then the buffer
     * zeroed. */
    for (i = 0; i < sizeof buf; i++) {
        buf[i] = (uint8_t)('0' + i);
    }
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_SP800_108, NULL, 0,
                              buf + 4, 12, buf, 16), EHEM_ERR_STATE);
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        "{\"kid\":\"" TEST_KID "\",\"alg\":\"SP800-108\","
                        "\"len\":16,\"info\":\"NDU2Nzg5Ojs8PT4/\"}");
    assert_all_zero(buf, 16);

    assert_int_equal((int)fake_transport_request_count(fake), 5);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O)                                                    */
/* -------------------------------------------------------------------------- */

/* One refused call: the 0xA5-filled buffer comes back all zero. */
#define KDF_REFUSED(call, buf, n)                                            \
    do {                                                                     \
        memset((buf), 0xA5, (n));                                            \
        assert_int_equal((call), EHEM_ERR_ARG);                              \
        assert_all_zero((buf), (n));                                         \
    } while (0)

static void test_kdf_arg_guards(void **state)
{
    static uint8_t big[EHEM_HKDF_SALT_MAX + 1];
    static const uint8_t RESERVED8[8] = { 'e', 'n', 'c', 'e', 'd', 'o', '-',
                                          'x' };
    uint8_t okm[EHEM_KDF_LEN_MAX + 1];

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    /* NULL ctx: still a zeroed buffer. */
    KDF_REFUSED(ehem_kdf(NULL, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0,
                         okm, 32), okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, NULL, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0, okm,
                         32), okm, 32);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/kdf: kid, alg and okm are required");
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, NULL, NULL, 0, NULL, 0, okm, 32),
                okm, 32);
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL,
                              0, NULL, 32), EHEM_ERR_ARG);
    /* The kid. */
    KDF_REFUSED(ehem_kdf(ctx, "nope", EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0,
                         okm, 32), okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, "09bd0958e1499ecfd51ea62a3f49a84",
                         EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0, okm, 32),
                okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID "0", EHEM_KDF_ALG_HKDF, NULL, 0, NULL,
                         0, okm, 32), okm, 32);
    /* alg: exactly the two literals. */
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, "hkdf", NULL, 0, NULL, 0, okm, 32),
                okm, 32);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/kdf: alg must be \"HKDF\" or \"SP800-108\"");
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, "SP800-56C", NULL, 0, NULL, 0, okm,
                         32), okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, "", NULL, 0, NULL, 0, okm, 32),
                okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, "HKDF ", NULL, 0, NULL, 0, okm, 32),
                okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, "sp800-108", NULL, 0, NULL, 0, okm,
                         32), okm, 32);
    /* okm_len 16..128. */
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0,
                         okm, 15), okm, 15);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/kdf: okm_len must be 16..128 bytes");
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0,
                         okm, EHEM_KDF_LEN_MAX + 1), okm, EHEM_KDF_LEN_MAX + 1);
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL,
                              0, okm, 0), EHEM_ERR_ARG);
    /* salt / info bounds and NULL pointers behind a length. */
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, big, sizeof big,
                         NULL, 0, okm, 32), okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, big,
                         sizeof big, okm, 32), okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 3, NULL, 0,
                         okm, 32), okm, 32);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 3,
                         okm, 32), okm, 32);
    /* A salt with SP800-108. */
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_SP800_108, SALT3,
                         sizeof SALT3, INFO3, sizeof INFO3, okm, 32), okm, 32);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/kdf: SP800-108 takes no salt");
    /* The reserved prefix: "encedo-x" and "encedo-" itself, both algs. */
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0,
                         RESERVED8, sizeof RESERVED8, okm, 32), okm, 32);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/kdf: info must not start with the reserved "
                        "prefix \"encedo-\"");
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_SP800_108, NULL, 0,
                         RESERVED8, 7, okm, 32), okm, 32);

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* An http:// context: refused before the bearer (REQ-NET-007). */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = ctx_url(fake, "http://hem.local");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    KDF_REFUSED(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0,
                         okm, 32), okm, 32);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* reply decode: exactly okm_len bytes                                        */
/* -------------------------------------------------------------------------- */

static void expect_kdf_reply(const char *reply, size_t okm_len, ehem_rc want,
                             long want_status, const char *want_msg)
{
    uint8_t okm[EHEM_KDF_LEN_MAX];
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kr");
    push(fake, 200, reply);

    ehem_ctx *ctx = logged_in_ctx(fake);
    memset(okm, 0xA5, sizeof okm);
    ehem_rc rc = ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0,
                          okm, okm_len);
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
    assert_all_zero(okm, okm_len);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_kdf_okm_length_protocol(void **state)
{
    uint8_t raw[64];
    char r31[128], r33[128], r16[128];

    (void)state;
    okm_reply(31, raw, r31, sizeof r31);
    okm_reply(33, raw, r33, sizeof r33);
    okm_reply(16, raw, r16, sizeof r16);

    /* okm_len - 1 and okm_len + 1 bytes. */
    expect_kdf_reply(r31, 32, EHEM_ERR_PROTOCOL, 200,
                     "crypto/kdf: response 'okm' is not base64 of exactly 32 "
                     "bytes");
    expect_kdf_reply(r33, 32, EHEM_ERR_PROTOCOL, 200, NULL);
    /* A 16-byte okm for a 128-byte request, and the reverse length. */
    expect_kdf_reply(r16, 128, EHEM_ERR_PROTOCOL, 200, NULL);
    expect_kdf_reply(r33, 16, EHEM_ERR_PROTOCOL, 200, NULL);
    /* Missing, empty, not base64, not a string. */
    expect_kdf_reply("{}", 32, EHEM_ERR_PROTOCOL, 200,
                     "crypto/kdf: response missing 'okm'");
    expect_kdf_reply("{\"okm\":\"\"}", 32, EHEM_ERR_PROTOCOL, 200, NULL);
    expect_kdf_reply("{\"okm\":\"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8!\"}",
                     32, EHEM_ERR_PROTOCOL, 200, NULL);
    expect_kdf_reply("{\"okm\":32}", 32, EHEM_ERR_PROTOCOL, 200,
                     "crypto/kdf: response missing 'okm'");
    /* Malformed / not an object: the secret path names the path only. */
    expect_kdf_reply("{\"okm\":\"EBES", 32, EHEM_ERR_PROTOCOL, 0,
                     "/api/crypto/kdf: malformed JSON response");
    expect_kdf_reply("[\"EBES\"]", 32, EHEM_ERR_PROTOCOL, 0,
                     "/api/crypto/kdf: response is not a JSON object");
}

/* -------------------------------------------------------------------------- */
/* device statuses                                                            */
/* -------------------------------------------------------------------------- */

static void expect_kdf_status(long status, ehem_rc want)
{
    uint8_t okm[32];
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ks");
    push(fake, status, "{\"okm\":\"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8=\"}");

    ehem_ctx *ctx = logged_in_ctx(fake);
    memset(okm, 0xA5, sizeof okm);
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_SP800_108, NULL, 0,
                              INFO3, sizeof INFO3, okm, sizeof okm), want);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "/api/crypto/kdf"));
    assert_all_zero(okm, sizeof okm);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-API-013 (the device table on crypto/kdf, OAS 6822-6850) */
static void test_kdf_device_statuses(void **state)
{
    (void)state;
    expect_kdf_status(400, EHEM_ERR_ARG);           /* also not an HMAC SHA2 key */
    expect_kdf_status(403, EHEM_ERR_SCOPE_DENIED);
    expect_kdf_status(404, EHEM_ERR_NOT_FOUND);
    expect_kdf_status(406, EHEM_ERR_DEVICE);        /* the KDF failed */
    expect_kdf_status(409, EHEM_ERR_STATE);
    expect_kdf_status(500, EHEM_ERR_DEVICE);
}

/* -------------------------------------------------------------------------- */
/* the per-KID token shared with ehem_key_get                                 */
/* -------------------------------------------------------------------------- */

static void test_kdf_after_get_no_second_token(void **state)
{
    uint8_t raw[32], okm[32];
    char reply[128];
    ehem_key_details *d = NULL;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "kg");
    push(fake, 200, "{\"type\":\"SHA2-256\",\"updated\":1000}");
    okm_reply(sizeof raw, raw, reply, sizeof reply);
    push(fake, 200, reply);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_get(ctx, TEST_KID, &d), EHEM_OK);
    ehem_key_details_free(d);
    assert_int_equal(ehem_kdf(ctx, TEST_KID, EHEM_KDF_ALG_HKDF, NULL, 0, NULL,
                              0, okm, sizeof okm), EHEM_OK);
    assert_memory_equal(okm, raw, sizeof raw);

    /* challenge + token + get + kdf: ONE acquisition for both calls. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/crypto/kdf");
    assert_string_equal(fake_transport_request_header(fake, 2, "Authorization"),
                        fake_transport_request_header(fake, 3, "Authorization"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_kdf_hkdf_salt_info_body),
        cmocka_unit_test(test_kdf_sp800_and_omitted_fields),
        cmocka_unit_test(test_kdf_okm_shares_salt_info),
        cmocka_unit_test(test_kdf_arg_guards),
        cmocka_unit_test(test_kdf_okm_length_protocol),
        cmocka_unit_test(test_kdf_device_statuses),
        cmocka_unit_test(test_kdf_after_get_no_second_token),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

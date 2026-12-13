/*
 * test_ecdh_hkdf.c — the ECDH HKDF binding ehem_ecdh_hkdf (src/proto_crypto.c)
 * driven offline through the fake transport.
 *
 * verifies: REQ-OPS-013 (a pubkey call with two items — one with salt, info
 *           and len, one empty — sends exactly {kid, pubkey, alg,
 *           hkdf_args:[{hkdf_salt, hkdf_ctx, hkdf_len}, {}]}; an ext_kid
 *           call with one item {kid, ext_kid, alg, hkdf_args:[…]}; eight
 *           items with every member omitted when its length is 0 (a
 *           non-NULL pointer of length 0 included); eight full items go out
 *           under the 7300-byte limit; no top-level hkdf_* field ever — body
 *           bytes asserted; the 6-byte info "encedo" is sent; a two-output
 *           reply decoded in order (count 2), a len-0 item with
 *           HKDF-SHA2-256 / -384 / -512 expecting 32 / 48 / 64 bytes; 0 and
 *           9 items, len 15 / 129, salt / info of 129 bytes, the info
 *           "encedo-x" / "encedo-", a NULL pointer with a nonzero length,
 *           alg "SHA2-256" / "HKDF-SHA3-256" / NULL / "" / a lower-case
 *           spelling, both / neither peer, malformed kids, pubkey_len 0 /
 *           68, a bad item after good ones, NULL ctx / kid / items / out and
 *           an http:// context → EHEM_ERR_ARG with zero transport calls and
 *           *out NULL; a reply array of another length, an output one byte
 *           short or long, unpadded base64, a non-string entry, a non-array
 *           or missing `hkdf`, an `ecdh` member instead of (or beside)
 *           `hkdf`, a malformed or non-object body → EHEM_ERR_PROTOCOL with
 *           *out NULL and no device_payload (no leak under ASan); device
 *           400 / 403 / 404 / 406 / 409 / 500 → ARG / SCOPE_DENIED (no
 *           raw-secret hint) / NOT_FOUND / DEVICE / STATE / DEVICE with
 *           http_status; ehem_hkdf_outputs_free accepts NULL (its
 *           zeroization: test_secret_wire `test_wire_ecdh_hkdf`); after
 *           ehem_key_get on the same kid no second token acquisition)
 *
 * Helpers mirror test_kdf.c.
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
#define PEER_KID "aabbccddeeff00112233445566778899"

static const uint8_t SALT3[3] = { 0x01, 0x02, 0x03 };   /* b64 "AQID" */
static const uint8_t INFO3[3] = { 0x0a, 0x0b, 0x0c };   /* b64 "CgsM" */
static const uint8_t PUB3[3]  = { 0x01, 0x02, 0x03 };   /* b64 "AQID" */
static const uint8_t ONE1[1]  = { 0x01 };               /* b64 "AQ==" */
static const uint8_t TWO1[1]  = { 0x02 };               /* b64 "Ag==" */

/* The expected output i: `n` bytes (uint8_t)(0x30 + 11 i + j). */
static void fill_output(size_t i, size_t n, uint8_t *raw)
{
    size_t j;
    for (j = 0; j < n; j++) {
        raw[j] = (uint8_t)(0x30u + 11u * i + j);
    }
}

/* A reply {"hkdf":[…]} of `n` outputs of lens[i] bytes each (fill_output). */
static void hkdf_reply(const size_t *lens, size_t n, char *reply, size_t cap)
{
    uint8_t raw[EHEM_HKDF_LEN_MAX];
    char b64[200];
    size_t i, off;

    off = (size_t)snprintf(reply, cap, "{\"hkdf\":[");
    for (i = 0; i < n; i++) {
        fill_output(i, lens[i], raw);
        assert_int_not_equal(ehem_b64_std_encode(raw, lens[i], b64,
                                                 sizeof b64), (size_t)-1);
        off += (size_t)snprintf(reply + off, cap - off, "%s\"%s\"",
                                i == 0 ? "" : ",", b64);
        assert_true(off < cap);
    }
    off += (size_t)snprintf(reply + off, cap - off, "]}");
    assert_true(off < cap);
}

/* `out` holds `n` outputs of lens[i] bytes in item order, the rest NULL. */
static void assert_outputs(const ehem_hkdf_outputs *out, const size_t *lens,
                           size_t n)
{
    uint8_t raw[EHEM_HKDF_LEN_MAX];
    size_t i;

    assert_non_null(out);
    assert_int_equal((int)out->count, (int)n);
    for (i = 0; i < n; i++) {
        fill_output(i, lens[i], raw);
        assert_non_null(out->okm[i]);
        assert_int_equal((int)out->okm_len[i], (int)lens[i]);
        assert_memory_equal(out->okm[i], raw, lens[i]);
    }
    for (; i < EHEM_ECDH_HKDF_ITEMS_MAX; i++) {
        assert_null(out->okm[i]);
        assert_int_equal((int)out->okm_len[i], 0);
    }
}

/* -------------------------------------------------------------------------- */
/* bodies + decode                                                            */
/* -------------------------------------------------------------------------- */

static void test_hkdf_pubkey_two_items_body(void **state)
{
    static const size_t LENS[2] = { 40, 32 };
    ehem_hkdf_item items[2];
    ehem_hkdf_outputs *out = NULL;
    char reply[512];
    const fake_captured_request *r;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "h1");
    hkdf_reply(LENS, 2, reply, sizeof reply);
    push(fake, 200, reply);

    memset(items, 0, sizeof items);
    items[0].salt = SALT3;
    items[0].salt_len = sizeof SALT3;
    items[0].info = INFO3;
    items[0].info_len = sizeof INFO3;
    items[0].len = 40;
    /* items[1] all zero: no salt, empty info, the alg default (32). */

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, NULL, PUB3, sizeof PUB3,
                                    EHEM_ECDH_HKDF_SHA2_256, items, 2, &out),
                     EHEM_OK);
    assert_outputs(out, LENS, 2);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    assert_int_equal((int)fake_transport_request_count(fake), 3);
    r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/crypto/ecdh");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"pubkey\":\"AQID\","
                        "\"alg\":\"HKDF-SHA2-256\",\"hkdf_args\":["
                        "{\"hkdf_salt\":\"AQID\",\"hkdf_ctx\":\"CgsM\","
                        "\"hkdf_len\":40},{}]}");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    ehem_hkdf_outputs_free(out);
    ehem_hkdf_outputs_free(NULL);   /* NULL-safe */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_hkdf_ext_kid_one_item_body(void **state)
{
    static const uint8_t ENCEDO6[6] = { 'e', 'n', 'c', 'e', 'd', 'o' };
    static const size_t LENS[1] = { 48 };   /* HKDF-SHA2-384 default */
    ehem_hkdf_item item;
    ehem_hkdf_outputs *out = NULL;
    char reply[256];
    const fake_captured_request *r;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "h2");
    hkdf_reply(LENS, 1, reply, sizeof reply);
    push(fake, 200, reply);

    /* "encedo" alone is not the reserved prefix "encedo-": it is sent. */
    memset(&item, 0, sizeof item);
    item.info = ENCEDO6;
    item.info_len = sizeof ENCEDO6;

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                    EHEM_ECDH_HKDF_SHA2_384, &item, 1, &out),
                     EHEM_OK);
    assert_outputs(out, LENS, 1);

    r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"ext_kid\":\"" PEER_KID
                        "\",\"alg\":\"HKDF-SHA2-384\",\"hkdf_args\":["
                        "{\"hkdf_ctx\":\"ZW5jZWRv\"}]}");

    ehem_hkdf_outputs_free(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_hkdf_eight_items_body(void **state)
{
    static const size_t LENS[8] = { 64, 64, 16, 128, 64, 64, 64, 17 };
    ehem_hkdf_item items[8];
    ehem_hkdf_outputs *out = NULL;
    char reply[2048];
    const fake_captured_request *r;

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "h8");
    hkdf_reply(LENS, 8, reply, sizeof reply);
    push(fake, 200, reply);

    memset(items, 0, sizeof items);
    items[0].salt = ONE1;  items[0].salt_len = 1;
    items[1].info = TWO1;  items[1].info_len = 1;
    items[2].len = 16;
    items[3].salt = SALT3; items[3].salt_len = sizeof SALT3;
    items[3].info = INFO3; items[3].info_len = sizeof INFO3;
    items[3].len = 128;
    /* items[4]: nothing given → {}. */
    items[5].salt = SALT3; items[5].salt_len = 0;   /* a pointer, length 0 */
    items[5].info = INFO3; items[5].info_len = sizeof INFO3;
    items[6].salt = SALT3; items[6].salt_len = sizeof SALT3;
    items[6].len = 64;
    items[7].info = INFO3; items[7].info_len = 0;   /* a pointer, length 0 */
    items[7].len = 17;

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                    EHEM_ECDH_HKDF_SHA2_512, items, 8, &out),
                     EHEM_OK);
    assert_outputs(out, LENS, 8);

    r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"ext_kid\":\"" PEER_KID
                        "\",\"alg\":\"HKDF-SHA2-512\",\"hkdf_args\":["
                        "{\"hkdf_salt\":\"AQ==\"},"
                        "{\"hkdf_ctx\":\"Ag==\"},"
                        "{\"hkdf_len\":16},"
                        "{\"hkdf_salt\":\"AQID\",\"hkdf_ctx\":\"CgsM\","
                        "\"hkdf_len\":128},"
                        "{},"
                        "{\"hkdf_ctx\":\"CgsM\"},"
                        "{\"hkdf_salt\":\"AQID\",\"hkdf_len\":64},"
                        "{\"hkdf_len\":17}]}");

    ehem_hkdf_outputs_free(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Eight items with 128-byte salt and info and len 128: about 3.3 KB of
 * body, sent (inside the 7300-byte limit of REQ-NET-007), 8 × 128 bytes
 * back. */
static void test_hkdf_eight_full_items(void **state)
{
    static const size_t LENS[8] = { 128, 128, 128, 128, 128, 128, 128, 128 };
    static uint8_t salt[EHEM_HKDF_SALT_MAX], info[EHEM_HKDF_CTX_MAX];
    ehem_hkdf_item items[8];
    ehem_hkdf_outputs *out = NULL;
    static char reply[2048];
    const fake_captured_request *r;
    size_t i;

    (void)state;
    for (i = 0; i < sizeof salt; i++) {
        salt[i] = (uint8_t)(0x80 + i);
        info[i] = (uint8_t)(0x01 + i);
    }
    memset(items, 0, sizeof items);
    for (i = 0; i < 8; i++) {
        items[i].salt = salt;
        items[i].salt_len = sizeof salt;
        items[i].info = info;
        items[i].info_len = sizeof info;
        items[i].len = EHEM_HKDF_LEN_MAX;
    }
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "hf");
    hkdf_reply(LENS, 8, reply, sizeof reply);
    push(fake, 200, reply);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, NULL, PUB3, sizeof PUB3,
                                    EHEM_ECDH_HKDF_SHA2_256, items, 8, &out),
                     EHEM_OK);
    assert_outputs(out, LENS, 8);
    r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_true(r->body_len > 3000 && r->body_len < 3500);
    assert_null(strstr((const char *)r->body, "\"hkdf_args\":[{}"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_hkdf_outputs_free(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O)                                                    */
/* -------------------------------------------------------------------------- */

/* The call is refused locally: EHEM_ERR_ARG, http_status 0, *out NULL. */
#define HKDF_REFUSED(call)                                                    \
    do {                                                                      \
        out = &sentinel;                                                      \
        assert_int_equal((call), EHEM_ERR_ARG);                               \
        assert_null(out);                                                     \
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);               \
    } while (0)

static void test_hkdf_arg_guards(void **state)
{
    static const uint8_t RESERVED8[8] = { 'e', 'n', 'c', 'e', 'd', 'o', '-',
                                          'x' };
    static uint8_t big[EHEM_HKDF_CTX_MAX + 1];
    static uint8_t big_pub[EHEM_ECDH_PUBKEY_MAX + 1];
    ehem_hkdf_item it[EHEM_ECDH_HKDF_ITEMS_MAX + 1];
    ehem_hkdf_item bad;
    ehem_hkdf_outputs *out = NULL;
    static ehem_hkdf_outputs sentinel;   /* *out must be reset to NULL */

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    memset(it, 0, sizeof it);

    /* NULL ctx (no detail to read), then the required arguments. */
    assert_int_equal(ehem_ecdh_hkdf(NULL, TEST_KID, PEER_KID, NULL, 0,
                                    EHEM_ECDH_HKDF_SHA2_256, it, 1, &out),
                     EHEM_ERR_ARG);
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, NULL, PEER_KID, NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/ecdh: kid, items and out are required");
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, NULL, 1, &out));
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                    EHEM_ECDH_HKDF_SHA2_256, it, 1, NULL),
                     EHEM_ERR_ARG);
    /* Malformed kid / ext_kid. */
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, "nope", PEER_KID, NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, "bad-kid", NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    /* Both / neither peer; a pubkey of length 0 or 68; NULL with a length. */
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, PUB3, sizeof PUB3,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, NULL, NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, NULL, PUB3, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, NULL, big_pub, sizeof big_pub,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, NULL, NULL, 3,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    /* alg: only the three HKDF-SHA2-* literals. */
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0, NULL, it, 1,
                                &out));
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/ecdh: alg must be \"HKDF-SHA2-256\", "
                        "\"HKDF-SHA2-384\" or \"HKDF-SHA2-512\"");
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                EHEM_HASH_ALG_SHA2_256, it, 1, &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                "HKDF-SHA3-256", it, 1, &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0, "", it, 1,
                                &out));
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                "hkdf-sha2-256", it, 1, &out));
    /* 0 and 9 items. */
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it, 0, &out));
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/ecdh: n_items must be 1..8");
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it,
                                EHEM_ECDH_HKDF_ITEMS_MAX + 1, &out));

    /* Per item. `bad` goes in as the LAST of three items: one bad item
     * fails the whole call. */
#define BAD_ITEM_REFUSED()                                                    \
    do {                                                                      \
        it[2] = bad;                                                          \
        HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,         \
                                    EHEM_ECDH_HKDF_SHA2_256, it, 3, &out));   \
        assert_non_null(strstr(ehem_last_error(ctx)->message, "items[2]"));   \
        memset(&it[2], 0, sizeof it[2]);                                      \
    } while (0)
    it[0].salt = SALT3; it[0].salt_len = sizeof SALT3; it[0].len = 32;
    it[1].info = INFO3; it[1].info_len = sizeof INFO3;

    memset(&bad, 0, sizeof bad);
    bad.len = EHEM_HKDF_LEN_MIN - 1;                      /* 15 */
    BAD_ITEM_REFUSED();
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/ecdh: items[2]: len must be 0 (the alg "
                        "default) or 16..128 bytes");
    bad.len = EHEM_HKDF_LEN_MAX + 1;                      /* 129 */
    BAD_ITEM_REFUSED();
    memset(&bad, 0, sizeof bad);
    bad.salt = big; bad.salt_len = EHEM_HKDF_SALT_MAX + 1; /* 129 */
    BAD_ITEM_REFUSED();
    memset(&bad, 0, sizeof bad);
    bad.info = big; bad.info_len = EHEM_HKDF_CTX_MAX + 1;  /* 129 */
    BAD_ITEM_REFUSED();
    memset(&bad, 0, sizeof bad);
    bad.salt_len = 3;                                     /* NULL salt */
    BAD_ITEM_REFUSED();
    memset(&bad, 0, sizeof bad);
    bad.info_len = 3;                                     /* NULL info */
    BAD_ITEM_REFUSED();
    memset(&bad, 0, sizeof bad);
    bad.info = RESERVED8; bad.info_len = sizeof RESERVED8; /* "encedo-x" */
    BAD_ITEM_REFUSED();
    assert_string_equal(ehem_last_error(ctx)->message,
                        "crypto/ecdh: items[2]: info must not start with the "
                        "reserved prefix \"encedo-\"");
    bad.info_len = 7;                                     /* "encedo-" */
    BAD_ITEM_REFUSED();
#undef BAD_ITEM_REFUSED

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* An http:// context: refused before the bearer (REQ-NET-007). */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = ctx_url(fake, "http://hem.local");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    memset(it, 0, sizeof it);
    HKDF_REFUSED(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                EHEM_ECDH_HKDF_SHA2_256, it, 1, &out));
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* reply decode: exactly n_items outputs of their lengths                     */
/* -------------------------------------------------------------------------- */

/* Two items of len 32 (HKDF-SHA2-256, pubkey peer) answered by `reply`. */
static void expect_hkdf_reply(const char *reply, ehem_rc want,
                              long want_status, const char *want_msg)
{
    ehem_hkdf_item items[2];
    ehem_hkdf_outputs *out = NULL;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "hr");
    push(fake, 200, reply);

    memset(items, 0, sizeof items);
    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_rc rc = ehem_ecdh_hkdf(ctx, TEST_KID, NULL, PUB3, sizeof PUB3,
                                EHEM_ECDH_HKDF_SHA2_256, items, 2, &out);
    if (rc != want) {
        print_error("reply %s: rc=%s, wanted %s (%s)\n", reply,
                    ehem_rc_str(rc), ehem_rc_str(want),
                    ehem_last_error(ctx)->message);
    }
    assert_int_equal(rc, want);
    assert_null(out);
    assert_int_equal(ehem_last_error(ctx)->http_status, want_status);
    if (want_msg != NULL) {
        assert_string_equal(ehem_last_error(ctx)->message, want_msg);
    }
    assert_null(ehem_last_error(ctx)->device_payload);   /* a secret reply */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_hkdf_reply_protocol(void **state)
{
    static const size_t L32[2] = { 32, 32 };
    static const size_t L32_31[2] = { 32, 31 };
    static const size_t L32_33[2] = { 32, 33 };
    static const size_t L1[1] = { 32 };
    static const size_t L3[3] = { 32, 32, 32 };
    uint8_t raw[32];
    char good[256], r[512], b64[64];
    size_t n;

    (void)state;
    hkdf_reply(L32, 2, good, sizeof good);   /* the accepted shape */

    /* 1 element for 2 items, 3 for 2, an empty array. */
    hkdf_reply(L1, 1, r, sizeof r);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200,
                      "crypto/ecdh: response 'hkdf' is not an array of 2 "
                      "outputs");
    hkdf_reply(L3, 3, r, sizeof r);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200, NULL);
    expect_hkdf_reply("{\"hkdf\":[]}", EHEM_ERR_PROTOCOL, 200, NULL);
    /* The second output one byte short / long (the first decoded first). */
    hkdf_reply(L32_31, 2, r, sizeof r);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200,
                      "crypto/ecdh: response 'hkdf'[1] is not base64 of "
                      "exactly 32 bytes");
    hkdf_reply(L32_33, 2, r, sizeof r);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200, NULL);
    /* Unpadded base64 of the right length: not strict, refused. */
    fill_output(0, 32, raw);
    assert_int_not_equal(ehem_b64_std_encode(raw, 32, b64, sizeof b64),
                         (size_t)-1);
    n = strlen(b64);
    assert_int_equal(b64[n - 1], '=');
    b64[n - 1] = '\0';
    snprintf(r, sizeof r, "{\"hkdf\":[\"%s\",\"%s\"]}", b64, b64);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200,
                      "crypto/ecdh: response 'hkdf'[0] is not base64 of "
                      "exactly 32 bytes");
    /* A non-string entry, a non-array or missing `hkdf`. */
    b64[n - 1] = '=';
    snprintf(r, sizeof r, "{\"hkdf\":[\"%s\",5]}", b64);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200,
                      "crypto/ecdh: response 'hkdf'[1] is not a string");
    snprintf(r, sizeof r, "{\"hkdf\":\"%s\"}", b64);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200, NULL);
    expect_hkdf_reply("{}", EHEM_ERR_PROTOCOL, 200, NULL);
    /* `ecdh` (Z) instead of `hkdf`, and beside a well-formed `hkdf`. */
    snprintf(r, sizeof r, "{\"ecdh\":\"%s\"}", b64);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200,
                      "crypto/ecdh: response carries 'ecdh' instead of "
                      "'hkdf'");
    snprintf(r, sizeof r, "{\"ecdh\":\"%s\",%s", b64, good + 1);
    expect_hkdf_reply(r, EHEM_ERR_PROTOCOL, 200, NULL);
    /* Malformed / not an object: the secret path names the path only. */
    expect_hkdf_reply("{\"hkdf\":[\"EBES", EHEM_ERR_PROTOCOL, 0,
                      "/api/crypto/ecdh: malformed JSON response");
    expect_hkdf_reply("[\"EBES\"]", EHEM_ERR_PROTOCOL, 0,
                      "/api/crypto/ecdh: response is not a JSON object");
}

/* len 0 is the alg's default: 32 / 48 / 64 accepted, another length not. */
static void expect_default_len(const char *alg, size_t reply_len, ehem_rc want)
{
    ehem_hkdf_item item;
    ehem_hkdf_outputs *out = NULL;
    char reply[256];

    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "hd");
    hkdf_reply(&reply_len, 1, reply, sizeof reply);
    push(fake, 200, reply);

    memset(&item, 0, sizeof item);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0, alg,
                                    &item, 1, &out), want);
    if (want == EHEM_OK) {
        assert_outputs(out, &reply_len, 1);
    } else {
        assert_null(out);
    }
    ehem_hkdf_outputs_free(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_hkdf_default_lengths(void **state)
{
    (void)state;
    expect_default_len(EHEM_ECDH_HKDF_SHA2_256, 32, EHEM_OK);
    expect_default_len(EHEM_ECDH_HKDF_SHA2_384, 48, EHEM_OK);
    expect_default_len(EHEM_ECDH_HKDF_SHA2_512, 64, EHEM_OK);
    expect_default_len(EHEM_ECDH_HKDF_SHA2_384, 32, EHEM_ERR_PROTOCOL);
    expect_default_len(EHEM_ECDH_HKDF_SHA2_512, 48, EHEM_ERR_PROTOCOL);
    expect_default_len(EHEM_ECDH_HKDF_SHA2_256, 64, EHEM_ERR_PROTOCOL);
}

/* -------------------------------------------------------------------------- */
/* device statuses                                                            */
/* -------------------------------------------------------------------------- */

static void expect_hkdf_status(long status, ehem_rc want)
{
    ehem_hkdf_item item;
    ehem_hkdf_outputs *out = NULL;

    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "hs");
    push(fake, status, "{\"hkdf\":[\"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8=\"]}");

    static ehem_hkdf_outputs sentinel;   /* *out must be reset to NULL */
    memset(&item, 0, sizeof item);
    ehem_ctx *ctx = logged_in_ctx(fake);
    out = &sentinel;
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                    EHEM_ECDH_HKDF_SHA2_256, &item, 1, &out),
                     want);
    assert_null(out);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "/api/crypto/ecdh"));
    /* The HKDF path is not gated by the raw-secret rule: no hint. */
    assert_null(strstr(ehem_last_error(ctx)->message, "raw_ecdh_enabled"));
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-API-013 (the device table on the ECDH HKDF binding) */
static void test_hkdf_device_statuses(void **state)
{
    (void)state;
    expect_hkdf_status(400, EHEM_ERR_ARG);   /* bad peer / not an ECDH key */
    expect_hkdf_status(403, EHEM_ERR_SCOPE_DENIED);
    expect_hkdf_status(404, EHEM_ERR_NOT_FOUND);   /* kid or ext_kid */
    expect_hkdf_status(406, EHEM_ERR_DEVICE);      /* ECDH / HKDF failed */
    expect_hkdf_status(409, EHEM_ERR_STATE);
    expect_hkdf_status(500, EHEM_ERR_DEVICE);
}

/* -------------------------------------------------------------------------- */
/* the per-KID token shared with ehem_key_get                                 */
/* -------------------------------------------------------------------------- */

static void test_hkdf_after_get_no_second_token(void **state)
{
    static const size_t LENS[1] = { 32 };
    ehem_hkdf_item item;
    ehem_hkdf_outputs *out = NULL;
    ehem_key_details *d = NULL;
    char reply[256];

    (void)state;
    set_now();
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "hg");
    push(fake, 200,
         "{\"type\":\"ECDH,CURVE25519\",\"pubkey\":\"BAULDA==\","
         "\"updated\":1000}");
    hkdf_reply(LENS, 1, reply, sizeof reply);
    push(fake, 200, reply);

    memset(&item, 0, sizeof item);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_key_get(ctx, TEST_KID, &d), EHEM_OK);
    ehem_key_details_free(d);
    assert_int_equal(ehem_ecdh_hkdf(ctx, TEST_KID, PEER_KID, NULL, 0,
                                    EHEM_ECDH_HKDF_SHA2_256, &item, 1, &out),
                     EHEM_OK);
    assert_outputs(out, LENS, 1);

    /* challenge + token + get + ecdh: ONE acquisition for both calls. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/crypto/ecdh");
    assert_string_equal(fake_transport_request_header(fake, 2, "Authorization"),
                        fake_transport_request_header(fake, 3, "Authorization"));

    ehem_hkdf_outputs_free(out);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_hkdf_pubkey_two_items_body),
        cmocka_unit_test(test_hkdf_ext_kid_one_item_body),
        cmocka_unit_test(test_hkdf_eight_items_body),
        cmocka_unit_test(test_hkdf_eight_full_items),
        cmocka_unit_test(test_hkdf_arg_guards),
        cmocka_unit_test(test_hkdf_reply_protocol),
        cmocka_unit_test(test_hkdf_default_lengths),
        cmocka_unit_test(test_hkdf_device_statuses),
        cmocka_unit_test(test_hkdf_after_get_no_second_token),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

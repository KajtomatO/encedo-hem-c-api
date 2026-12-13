/*
 * test_hmac.c — the hmac hash/verify bindings (src/proto_crypto.c) driven
 * offline through the fake transport.
 *
 * verifies: REQ-OPS-005 (hash body is {kid,msg(b64)} + alg/ext_kid/pubkey
 *           only when given; verify body adds mac(b64); mac decoded into a
 *           caller-owned buffer; verify {"verified":true} → EHEM_OK,
 *           {"verified":false} → EHEM_ERR_VERIFY_FAILED with http_status 200
 *           and "MAC does not match" (direct and derived flow); fail closed —
 *           {}, "true", 1, null, an empty or non-JSON 200, trailing data and
 *           a duplicated `verified` → EHEM_ERR_PROTOCOL; derived flow
 *           without alg → EHEM_ERR_ARG with zero I/O; the whole
 *           pre-validation list (NULLs, kid, msg / mac / pubkey bounds,
 *           peer format, both peers, empty alg) on hash AND verify →
 *           EHEM_ERR_ARG with zero I/O; hash 406 → DEVICE (no
 *           remap), verify 404 → NOT_FOUND, 400 → ARG, 403 → SCOPE_DENIED,
 *           409 → STATE, 500 → DEVICE on both; hash+verify — also after a
 *           sign on the same kid — share ONE per-KID token)
 *
 * Helpers mirror test_sign.c / test_ecdh.c.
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
#define PEER_KID "aabbccddeeff00112233445566778899"

static const char MAC_RESP[] = "{\"mac\":\"BAULDA==\"}";
static const uint8_t MAC_RAW[4] = { 0x04, 0x05, 0x0b, 0x0c };
static const uint8_t MSG3[3] = { 0x01, 0x02, 0x03 };   /* b64 "AQID" */
static const uint8_t PUB3[3] = { 0x0a, 0x0b, 0x0c };   /* b64 "CgsM" */

/* -------------------------------------------------------------------------- */
/* hash: body variants + decode                                                */
/* -------------------------------------------------------------------------- */

static void test_hmac_direct_body_no_alg(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "h1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MAC_RESP), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mac *m = NULL;

    /* Direct flow: alg NULL (the key's own type decides device-side). */
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                               NULL, NULL, 0, &m), EHEM_OK);
    assert_non_null(m);
    assert_int_equal((int)m->mac_len, 4);
    assert_memory_equal(m->mac, MAC_RAW, 4);

    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/crypto/hmac/hash");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\"}");

    ehem_mac_free(m);
    ehem_mac_free(NULL);              /* NULL-safe */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_hmac_derived_bodies(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "h2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MAC_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MAC_RESP), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mac *m = NULL;

    /* ext_kid + alg. */
    assert_int_equal(ehem_hmac(ctx, TEST_KID, EHEM_HASH_ALG_SHA2_256,
                               MSG3, sizeof MSG3, PEER_KID, NULL, 0, &m),
                     EHEM_OK);
    ehem_mac_free(m);
    m = NULL;
    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"alg\":\"SHA2-256\",\"ext_kid\":\"" PEER_KID "\"}");

    /* pubkey + alg. */
    assert_int_equal(ehem_hmac(ctx, TEST_KID, EHEM_HASH_ALG_SHA3_512,
                               MSG3, sizeof MSG3, NULL, PUB3, sizeof PUB3, &m),
                     EHEM_OK);
    ehem_mac_free(m);
    r = fake_transport_request(fake, 3);
    assert_non_null(r);
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"alg\":\"SHA3-512\",\"pubkey\":\"CgsM\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* verify: body + {"verified":true} + token sharing                            */
/* -------------------------------------------------------------------------- */

static const char VERIFIED_TRUE[] = "{\"verified\":true}";

static void test_hmac_verify_ok_and_token_share(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "h3");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MAC_RESP), 0);
    /* fw 1.3.x: a matching MAC is 200 {"verified":true} (OAS 5443-5447). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mac *m = NULL;

    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                               NULL, NULL, 0, &m), EHEM_OK);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                      m->mac, m->mac_len, NULL, NULL, 0),
                     EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    ehem_mac_free(m);

    /* 4 requests: ONE token acquisition served hash and verify. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    const fake_captured_request *r = fake_transport_request(fake, 3);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/hmac/verify");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\","
                        "\"mac\":\"BAULDA==\"}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* After a sign on the same kid, hash and verify ride the SAME cached
 * keymgmt:use:<kid> token: 5 requests = challenge + token + sign + hash +
 * verify (REQ-OPS-005, REQ-AUTH-002). */
static void test_hmac_after_sign_no_second_token(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "h4");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"sign\":\"BAULDA==\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  MAC_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERIFIED_TRUE), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_signature *sig = NULL;
    ehem_mac *m = NULL;

    assert_int_equal(ehem_sign(ctx, TEST_KID, EHEM_SIGN_ALG_ED25519,
                               MSG3, sizeof MSG3, NULL, 0, 0, &sig), EHEM_OK);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                               NULL, NULL, 0, &m), EHEM_OK);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, sizeof MSG3,
                                      m->mac, m->mac_len, NULL, NULL, 0),
                     EHEM_OK);
    ehem_mac_free(m);
    ehem_signature_free(sig);

    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/crypto/exdsa/sign");
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/crypto/hmac/hash");
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/crypto/hmac/verify");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* verify: the verified field — false → VERIFY_FAILED, else → PROTOCOL         */
/* -------------------------------------------------------------------------- */

/* One hmac verify against a single queued 200 reply (`reply` NULL = empty
 * body), in the direct flow or (derived != 0) the pubkey-derived flow:
 * asserts rc, http_status, the whole message when `want_msg` is non-NULL,
 * and that exactly one verify request was sent. */
static void expect_hmac_verify_reply(int derived, const char *reply,
                                     ehem_rc want_rc, long want_status,
                                     const char *want_msg)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "hr");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_rc rc = derived
        ? ehem_hmac_verify(ctx, TEST_KID, EHEM_HASH_ALG_SHA2_256, MSG3, 3,
                           MAC_RAW, sizeof MAC_RAW, NULL, PUB3, sizeof PUB3)
        : ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 3,
                           MAC_RAW, sizeof MAC_RAW, NULL, NULL, 0);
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

static void test_hmac_verify_false_is_verify_failed(void **state)
{
    (void)state;
    /* Mode 0: a wrong MAC (or an asymmetric kid). */
    expect_hmac_verify_reply(0, "{\"verified\":false}",
                             EHEM_ERR_VERIFY_FAILED, 200,
                             "/api/crypto/hmac/verify: MAC does not match");
    /* Mode 2: also every key / ECDH failure (OAS 5491-5494). */
    expect_hmac_verify_reply(1, "{\"verified\":false}",
                             EHEM_ERR_VERIFY_FAILED, 200,
                             "/api/crypto/hmac/verify: MAC does not match");
    /* And true in the derived flow is OK, with a clear last error. */
    expect_hmac_verify_reply(1, VERIFIED_TRUE, EHEM_OK, 0, "");
}

static void test_hmac_verify_no_boolean_is_protocol(void **state)
{
    (void)state;
    static const char *const replies[] = {
        "{}",
        "{\"verified\":\"true\"}",
        "{\"verified\":1}",
        "{\"verified\":null}",
        "{\"mac\":\"BAULDA==\"}",     /* a hash-shaped reply */
    };
    size_t i;

    for (i = 0; i < sizeof replies / sizeof replies[0]; i++) {
        expect_hmac_verify_reply(0, replies[i], EHEM_ERR_PROTOCOL, 200,
                                 "/api/crypto/hmac/verify: response has no "
                                 "boolean 'verified'");
    }
    /* The 1.x "match" shape, an empty 200, is no longer a match. */
    expect_hmac_verify_reply(0, NULL, EHEM_ERR_PROTOCOL, 200,
                             "/api/crypto/hmac/verify: empty response body");
    expect_hmac_verify_reply(1, NULL, EHEM_ERR_PROTOCOL, 200, NULL);
    expect_hmac_verify_reply(0, "not json", EHEM_ERR_PROTOCOL, 0,
                             "/api/crypto/hmac/verify: malformed JSON "
                             "response");
    /* Exactly one JSON object (the strict parse): trailing data or a second
     * document, and a duplicated `verified`, are no answer. */
    expect_hmac_verify_reply(0, "{\"verified\":true}garbage",
                             EHEM_ERR_PROTOCOL, 0,
                             "/api/crypto/hmac/verify: malformed JSON "
                             "response");
    expect_hmac_verify_reply(1, "{\"verified\":true}{\"verified\":false}",
                             EHEM_ERR_PROTOCOL, 0,
                             "/api/crypto/hmac/verify: malformed JSON "
                             "response");
    expect_hmac_verify_reply(0, "{\"verified\":true,\"verified\":false}",
                             EHEM_ERR_PROTOCOL, 200,
                             "/api/crypto/hmac/verify: response has more "
                             "than one 'verified'");
    expect_hmac_verify_reply(1, "{\"verified\":false,\"verified\":true}",
                             EHEM_ERR_PROTOCOL, 200,
                             "/api/crypto/hmac/verify: response has more "
                             "than one 'verified'");
    /* Trailing JSON whitespace is still one document. */
    expect_hmac_verify_reply(0, "{\"verified\":true}\n", EHEM_OK, 0, "");
}

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O)                                                     */
/* -------------------------------------------------------------------------- */

static void test_hmac_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    ehem_mac *m = NULL;
    static uint8_t big[EHEM_SIGN_MSG_MAX + 1];
    static uint8_t big_mac[EHEM_HMAC_MAC_MAX + 1];
    static uint8_t big_pub[EHEM_ECDH_PUBKEY_MAX + 1];
    uint8_t mac4[4] = { 1, 2, 3, 4 };

    assert_int_equal(ehem_hmac(NULL, TEST_KID, NULL, MSG3, 3, NULL, NULL, 0,
                               &m), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, NULL, NULL, MSG3, 3, NULL, NULL, 0, &m),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, "nope", NULL, MSG3, 3, NULL, NULL, 0, &m),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, NULL, 3, NULL, NULL, 0,
                               &m), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, 0, NULL, NULL, 0,
                               &m), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, big, sizeof big, NULL,
                               NULL, 0, &m), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, 3, NULL, NULL, 0,
                               NULL), EHEM_ERR_ARG);
    /* Empty alg string. */
    assert_int_equal(ehem_hmac(ctx, TEST_KID, "", MSG3, 3, NULL, NULL, 0, &m),
                     EHEM_ERR_ARG);
    /* DERIVED flow without alg (fw would 406 opaquely — REQ-OPS-005). */
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, 3, PEER_KID, NULL,
                               0, &m), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, 3, NULL, PUB3,
                               sizeof PUB3, &m), EHEM_ERR_ARG);
    /* Both peers. */
    assert_int_equal(ehem_hmac(ctx, TEST_KID, "SHA2-256", MSG3, 3, PEER_KID,
                               PUB3, sizeof PUB3, &m), EHEM_ERR_ARG);
    /* Peer format (alg given, so only the peer is wrong): a pubkey over
     * EHEM_ECDH_PUBKEY_MAX (67) bytes, a NULL pubkey with a length, an
     * ext_kid that is not 32 hex. */
    assert_int_equal(ehem_hmac(ctx, TEST_KID, "SHA2-256", MSG3, 3, NULL,
                               big_pub, sizeof big_pub, &m), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, "SHA2-256", MSG3, 3, NULL,
                               NULL, 3, &m), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac(ctx, TEST_KID, "SHA2-256", MSG3, 3, "nope",
                               NULL, 0, &m), EHEM_ERR_ARG);
    /* ehem_hmac_verify's own NULL guard (not hmac_build's). */
    assert_int_equal(ehem_hmac_verify(NULL, TEST_KID, NULL, MSG3, 3, mac4, 4,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, NULL, NULL, MSG3, 3, mac4, 4,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, NULL, 3, mac4, 4,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    /* msg bounds and peer format on verify. */
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, big, sizeof big,
                                      mac4, 4, NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, "SHA2-256", MSG3, 3,
                                      mac4, 4, NULL, big_pub, sizeof big_pub),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, "SHA2-256", MSG3, 3,
                                      mac4, 4, NULL, NULL, 3), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, "SHA2-256", MSG3, 3,
                                      mac4, 4, "nope", NULL, 0), EHEM_ERR_ARG);
    /* The same guards on verify — a derived verify without alg would read
     * as {"verified":false} on the device, so it never leaves the SDK. */
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 3, mac4, 4,
                                      PEER_KID, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 3, mac4, 4,
                                      NULL, PUB3, sizeof PUB3), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, "", MSG3, 3, mac4, 4,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, "nope", NULL, MSG3, 3, mac4, 4,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 0, mac4, 4,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, "SHA2-256", MSG3, 3,
                                      mac4, 4, PEER_KID, PUB3, sizeof PUB3),
                     EHEM_ERR_ARG);
    /* Verify-specific: NULL mac / bad mac bounds. */
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 3, NULL, 4,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 3, mac4, 0,
                                      NULL, NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 3, big_mac,
                                      sizeof big_mac, NULL, NULL, 0),
                     EHEM_ERR_ARG);

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_null(m);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* device error mapping                                                        */
/* -------------------------------------------------------------------------- */

static void expect_device_status(ehem_rc want_rc, long status, const char *body)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "he");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_mac *m = NULL;

    assert_int_equal(ehem_hmac(ctx, TEST_KID, NULL, MSG3, 3, NULL, NULL, 0,
                               &m), want_rc);
    assert_null(m);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void expect_verify_status(ehem_rc want_rc, long status)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "hv");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_hmac_verify(ctx, TEST_KID, NULL, MSG3, 3,
                                      MAC_RAW, sizeof MAC_RAW, NULL, NULL, 0),
                     want_rc);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-API-013 (the 2.0 device table on a crypto binding),
 *           REQ-OPS-005 (hmac/hash OAS 5387-5431, hmac/verify OAS
 *           5515-5566) */
static void test_hmac_device_errors(void **state)
{
    (void)state;
    /* hmac/hash. */
    expect_device_status(EHEM_ERR_SCOPE_DENIED, 403, NULL);
    /* 400 → ARG, http_status 400. */
    expect_device_status(EHEM_ERR_ARG, 400, NULL);
    /* 409 (FLS / not initialised / busy) → STATE. */
    expect_device_status(EHEM_ERR_STATE, 409, NULL);
    /* 406 is EVERY failure of the hash operation — kid not found included
     * (OAS 5348-5351) — → DEVICE, NOT remapped to NOT_FOUND. */
    expect_device_status(EHEM_ERR_DEVICE, 406, NULL);
    expect_device_status(EHEM_ERR_DEVICE, 500, NULL);

    /* hmac/verify. */
    expect_verify_status(EHEM_ERR_SCOPE_DENIED, 403);
    expect_verify_status(EHEM_ERR_ARG, 400);
    /* Mode 0: kid not found / AES or SHA1 key → 404 → NOT_FOUND. */
    expect_verify_status(EHEM_ERR_NOT_FOUND, 404);
    expect_verify_status(EHEM_ERR_STATE, 409);
    expect_verify_status(EHEM_ERR_DEVICE, 500);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_hmac_direct_body_no_alg),
        cmocka_unit_test(test_hmac_derived_bodies),
        cmocka_unit_test(test_hmac_verify_ok_and_token_share),
        cmocka_unit_test(test_hmac_after_sign_no_second_token),
        cmocka_unit_test(test_hmac_verify_false_is_verify_failed),
        cmocka_unit_test(test_hmac_verify_no_boolean_is_protocol),
        cmocka_unit_test(test_hmac_arg_guards),
        cmocka_unit_test(test_hmac_device_errors),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

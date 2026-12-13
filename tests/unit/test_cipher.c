/*
 * test_cipher.c — the cipher encrypt/decrypt bindings (src/proto_crypto.c)
 * driven offline through the fake transport.
 *
 * verifies: REQ-OPS-006 (firmware 1.3.1 form, D13: the encrypt body
 *           {kid, msg, alg} + aad / ext_kid | pubkey / hkdf_ctx / hkdf_salt
 *           only when given — never `ctx` or `iv` — and the decrypt body
 *           adding `iv` always and `tag` for AEAD only, byte-exact for CBC,
 *           GCM and ChaCha20-Poly1305 in mode 0 and the derived modes; the
 *           reply iv decoded per alg (CBC 16, GCM / ChaCha 12) with the AEAD
 *           tag required, anything else EHEM_ERR_PROTOCOL; the 7-literal
 *           allowlist, msg / aad / iv / tag / derive pre-validation with
 *           zero I/O; device 400 / 403 / 404 / 406 / 409 → ARG /
 *           SCOPE_DENIED / NOT_FOUND / DEVICE / STATE; encrypt + decrypt
 *           share ONE per-KID token)
 * verifies: REQ-OPS-009 (firmware 1.3.1 form, D13: the wrap body {kid, msg}
 *           + alg / iv only when given and, with `derive`, exactly one of
 *           ext_kid / pubkey + hkdf_ctx / hkdf_salt only when given — never
 *           `ctx` —, unwrap mirroring it, byte-exact in mode 0, mode 1 and
 *           mode 2; {"wrapped"} / {"unwrapped"} decoded; wrap msg 1..2048
 *           and unwrap 1..2064 (both caps sent, 2049 / 2065 refused), the
 *           three KEK literals, iv exactly 8, the derive rules and the
 *           reserved prefix → EHEM_ERR_ARG with zero I/O; misaligned
 *           lengths sent (the device's check); device 400 / 403 / 404 /
 *           406 / 409 / 500 → ARG / SCOPE_DENIED / NOT_FOUND / DEVICE /
 *           STATE / DEVICE; wrap + unwrap share ONE per-KID token)
 *
 * Helpers mirror test_sign.c / test_hmac.c.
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

static const uint8_t MSG3[3] = { 0x01, 0x02, 0x03 };   /* b64 "AQID" */
static const uint8_t AAD2[2] = { 0x61, 0x62 };         /* b64 "YWI=" */
static const uint8_t CTX3[3] = { 0x63, 0x74, 0x78 };   /* b64 "Y3R4" */
static const uint8_t SALT2[2] = { 0x73, 0x61 };        /* b64 "c2E=" */
static const uint8_t PUB3[3] = { 0x0a, 0x0b, 0x0c };   /* b64 "CgsM" */

/* 0x00.. in increasing length: the IV / nonce fixtures. */
static const uint8_t SEQ[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};
#define IV12  (SEQ)               /* 12 bytes 0x00..0x0b */
#define IV16  (SEQ)               /* 16 bytes 0x00..0x0f */
#define TAG16 (SEQ + 16)          /* 16 bytes 0x10..0x1f */
#define IV12_B64  "AAECAwQFBgcICQoL"
#define IV13_B64  "AAECAwQFBgcICQoLDA=="
#define IV16_B64  "AAECAwQFBgcICQoLDA0ODw=="
#define TAG16_B64 "EBESExQVFhcYGRobHB0eHw=="
#define TAG15_B64 "EBESExQVFhcYGRobHB0e"
#define CT16_B64  "ICEiIyQlJicoKSorLC0uLw=="   /* 0x20..0x2f */

static const uint8_t CT_RAW[4] = { 0x04, 0x05, 0x0b, 0x0c };   /* "BAULDA==" */

/* The 1.3.1 reply shapes (OAS 12056-12082). */
static const char AEAD_RESP[] =   /* GCM / ChaCha: 12-byte iv + 16-byte tag */
    "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV12_B64 "\","
    "\"tag\":\"" TAG16_B64 "\"}";
static const char CBC_RESP[] =    /* CBC: 16-byte iv, no tag */
    "{\"ciphertext\":\"" CT16_B64 "\",\"iv\":\"" IV16_B64 "\"}";

#define BODY_HEAD(alg) "{\"kid\":\"" TEST_KID "\",\"msg\":\"AQID\"," \
                       "\"alg\":\"" alg "\""

/* One encrypt of MSG3 against a fresh logged-in context whose single reply
 * is `reply`: asserts the rc, the http_status of a failure and the iv / tag
 * lengths of a success. */
static void encrypt_reply_case(const char *alg, const char *reply,
                               ehem_rc want, size_t want_iv_len,
                               size_t want_tag_len)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_ciphertext *ct = NULL;
    ehem_rc rc;

    assert_non_null(fake);
    push_login(fake, "cr");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply),
                     0);
    ctx = logged_in_ctx(fake);
    rc = ehem_encrypt(ctx, TEST_KID, alg, MSG3, sizeof MSG3, NULL, 0, NULL,
                      &ct);
    if (rc != want) {
        fail_msg("alg %s reply %s: rc=%s, wanted %s", alg, reply,
                 ehem_rc_str(rc), ehem_rc_str(want));
    }
    if (want == EHEM_OK) {
        assert_non_null(ct);
        assert_int_equal((int)ct->iv_len, (int)want_iv_len);
        assert_memory_equal(ct->iv, SEQ, want_iv_len);
        assert_int_equal((int)ct->tag_len, (int)want_tag_len);
        if (want_tag_len > 0) {
            assert_memory_equal(ct->tag, TAG16, 16);
        }
    } else {
        assert_null(ct);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_ciphertext_free(ct);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* encrypt: mode-0 bodies + reply shapes                                       */
/* -------------------------------------------------------------------------- */

static void test_encrypt_gcm_body_and_shape(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "c1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  AEAD_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CBC_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  AEAD_RESP), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ciphertext *ct = NULL;

    /* GCM, mode 0, with aad: 12-byte iv, 16-byte tag. */
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  MSG3, sizeof MSG3, AAD2, sizeof AAD2,
                                  NULL, &ct), EHEM_OK);
    assert_non_null(ct);
    assert_int_equal((int)ct->ciphertext_len, 4);
    assert_memory_equal(ct->ciphertext, CT_RAW, 4);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_GCM_IV_LEN);
    assert_memory_equal(ct->iv, IV12, 12);
    assert_int_equal((int)ct->tag_len, EHEM_CIPHER_TAG_LEN);
    assert_memory_equal(ct->tag, TAG16, 16);
    ehem_ciphertext_free(ct);
    ct = NULL;

    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/crypto/cipher/encrypt");
    /* No iv field EVER on encrypt (device generates it). */
    assert_string_equal((const char *)r->body,
                        BODY_HEAD("AES256-GCM") ",\"aad\":\"YWI=\"}");

    /* CBC, mode 0: 16-byte iv, tag_len 0. */
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES128_CBC,
                                  MSG3, sizeof MSG3, NULL, 0, NULL, &ct),
                     EHEM_OK);
    assert_int_equal((int)ct->ciphertext_len, 16);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_CBC_IV_LEN);
    assert_memory_equal(ct->iv, IV16, 16);
    assert_int_equal((int)ct->tag_len, 0);
    ehem_ciphertext_free(ct);
    ct = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        BODY_HEAD("AES128-CBC") "}");

    /* ChaCha20-Poly1305, mode 0, with aad: 12-byte nonce, 16-byte tag. */
    assert_int_equal(ehem_encrypt(ctx, TEST_KID,
                                  EHEM_CIPHER_ALG_CHACHA20_POLY1305,
                                  MSG3, sizeof MSG3, AAD2, sizeof AAD2,
                                  NULL, &ct), EHEM_OK);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_CHACHA_NONCE_LEN);
    assert_int_equal((int)ct->tag_len, EHEM_CIPHER_TAG_LEN);
    ehem_ciphertext_free(ct);
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        BODY_HEAD("CHACHA20-POLY1305") ",\"aad\":\"YWI=\"}");

    ehem_ciphertext_free(NULL);       /* NULL-safe */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Reply shapes that are not 1.3.1's → EHEM_ERR_PROTOCOL, http 200. */
    encrypt_reply_case("AES192-GCM",
        "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV16_B64 "\","
        "\"tag\":\"" TAG16_B64 "\"}", EHEM_ERR_PROTOCOL, 0, 0);
    encrypt_reply_case("AES256-GCM",
        "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV13_B64 "\","
        "\"tag\":\"" TAG16_B64 "\"}", EHEM_ERR_PROTOCOL, 0, 0);
    encrypt_reply_case("AES256-CBC",
        "{\"ciphertext\":\"" CT16_B64 "\",\"iv\":\"" IV12_B64 "\"}",
        EHEM_ERR_PROTOCOL, 0, 0);
    encrypt_reply_case("AES256-CBC", "{\"ciphertext\":\"" CT16_B64 "\"}",
                       EHEM_ERR_PROTOCOL, 0, 0);            /* no iv */
    encrypt_reply_case("AES256-GCM",
        "{\"ciphertext\":\"BAULDA==\",\"tag\":\"" TAG16_B64 "\"}",
        EHEM_ERR_PROTOCOL, 0, 0);                            /* no iv */
    encrypt_reply_case("AES256-GCM",
        "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV12_B64 "\"}",
        EHEM_ERR_PROTOCOL, 0, 0);                            /* no tag */
    encrypt_reply_case("AES256-GCM",
        "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV12_B64 "\","
        "\"tag\":\"" TAG15_B64 "\"}", EHEM_ERR_PROTOCOL, 0, 0);
    encrypt_reply_case("CHACHA20-POLY1305",
        "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV12_B64 "\"}",
        EHEM_ERR_PROTOCOL, 0, 0);                            /* no tag */
    encrypt_reply_case("CHACHA20-POLY1305",
        "{\"ciphertext\":\"BAULDA==\",\"iv\":\"" IV16_B64 "\","
        "\"tag\":\"" TAG16_B64 "\"}", EHEM_ERR_PROTOCOL, 0, 0);
    encrypt_reply_case("AES256-GCM",
        "{\"ciphertext\":\"BAULDA==\",\"iv\":\"AAEC!wQFBgcICQoL\","
        "\"tag\":\"" TAG16_B64 "\"}", EHEM_ERR_PROTOCOL, 0, 0);   /* bad b64 */
    encrypt_reply_case("AES256-GCM",
        "{\"iv\":\"" IV12_B64 "\",\"tag\":\"" TAG16_B64 "\"}",
        EHEM_ERR_PROTOCOL, 0, 0);                         /* no ciphertext */
    /* The accepted shapes through the same helper. */
    encrypt_reply_case("AES192-GCM", AEAD_RESP, EHEM_OK, 12, 16);
    encrypt_reply_case("AES192-CBC", CBC_RESP, EHEM_OK, 16, 0);
    encrypt_reply_case("CHACHA20-POLY1305", AEAD_RESP, EHEM_OK, 12, 16);
}

/* -------------------------------------------------------------------------- */
/* encrypt: ECB refused, derived-mode bodies                                   */
/* -------------------------------------------------------------------------- */

static void test_encrypt_ecb_shape_and_derived_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "c2");
    for (int i = 0; i < 6; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      i == 1 ? CBC_RESP
                                                             : AEAD_RESP), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ciphertext *ct = NULL;
    static const uint8_t block16[16] = { 0 };
    ehem_derive_args d;

    /* ECB is compiled out of 1.3.x: refused locally, nothing sent. */
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, "AES128-ECB", block16,
                                  sizeof block16, NULL, 0, NULL, &ct),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(ct);
    /* Not even the per-KID token was fetched (the login is lazy). */
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* Mode 2 (pubkey), GCM, with hkdf_ctx and hkdf_salt. */
    memset(&d, 0, sizeof d);
    d.pubkey = PUB3;
    d.pubkey_len = sizeof PUB3;
    d.hkdf_ctx = CTX3;
    d.hkdf_ctx_len = sizeof CTX3;
    d.hkdf_salt = SALT2;
    d.hkdf_salt_len = sizeof SALT2;
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  MSG3, sizeof MSG3, NULL, 0, &d, &ct),
                     EHEM_OK);
    assert_int_equal((int)ct->iv_len, 12);
    ehem_ciphertext_free(ct);
    ct = NULL;
    const char *body = (const char *)fake_transport_request(fake, 2)->body;
    assert_string_equal(body, BODY_HEAD("AES256-GCM")
                        ",\"pubkey\":\"CgsM\",\"hkdf_ctx\":\"Y3R4\","
                        "\"hkdf_salt\":\"c2E=\"}");
    assert_null(strstr(body, "\"ctx\""));   /* the 1.x field name is gone */
    assert_null(strstr(body, "\"iv\""));

    /* Mode 2, CBC: the same derive members. */
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES128_CBC,
                                  MSG3, sizeof MSG3, NULL, 0, &d, &ct),
                     EHEM_OK);
    assert_int_equal((int)ct->iv_len, 16);
    assert_int_equal((int)ct->tag_len, 0);
    ehem_ciphertext_free(ct);
    ct = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        BODY_HEAD("AES128-CBC")
                        ",\"pubkey\":\"CgsM\",\"hkdf_ctx\":\"Y3R4\","
                        "\"hkdf_salt\":\"c2E=\"}");

    /* Mode 2, ChaCha20-Poly1305 with aad: aad precedes the derive members. */
    assert_int_equal(ehem_encrypt(ctx, TEST_KID,
                                  EHEM_CIPHER_ALG_CHACHA20_POLY1305,
                                  MSG3, sizeof MSG3, AAD2, sizeof AAD2, &d,
                                  &ct), EHEM_OK);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_CHACHA_NONCE_LEN);
    assert_int_equal((int)ct->tag_len, 16);
    ehem_ciphertext_free(ct);
    ct = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        BODY_HEAD("CHACHA20-POLY1305")
                        ",\"aad\":\"YWI=\",\"pubkey\":\"CgsM\","
                        "\"hkdf_ctx\":\"Y3R4\",\"hkdf_salt\":\"c2E=\"}");

    /* Mode 1 (ext_kid), hkdf_ctx only: no salt member. */
    memset(&d, 0, sizeof d);
    d.ext_kid = PEER_KID;
    d.hkdf_ctx = CTX3;
    d.hkdf_ctx_len = sizeof CTX3;
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  MSG3, sizeof MSG3, NULL, 0, &d, &ct),
                     EHEM_OK);
    ehem_ciphertext_free(ct);
    ct = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
                        BODY_HEAD("AES256-GCM")
                        ",\"ext_kid\":\"" PEER_KID "\",\"hkdf_ctx\":\"Y3R4\"}");

    /* Mode 2 with neither hkdf input; a non-NULL pointer with length 0
     * omits the member like NULL. */
    memset(&d, 0, sizeof d);
    d.pubkey = PUB3;
    d.pubkey_len = sizeof PUB3;
    d.hkdf_ctx = CTX3;          /* len 0 → omitted */
    d.hkdf_salt = SALT2;        /* len 0 → omitted */
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  MSG3, sizeof MSG3, NULL, 0, &d, &ct),
                     EHEM_OK);
    ehem_ciphertext_free(ct);
    ct = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 6)->body,
                        BODY_HEAD("AES256-GCM") ",\"pubkey\":\"CgsM\"}");

    /* The reserved prefix needs all 7 bytes: "encedo" (6 B) is sent. */
    static const uint8_t encedo6[6] = { 'e', 'n', 'c', 'e', 'd', 'o' };
    d.hkdf_ctx = encedo6;
    d.hkdf_ctx_len = sizeof encedo6;
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  MSG3, sizeof MSG3, NULL, 0, &d, &ct),
                     EHEM_OK);
    ehem_ciphertext_free(ct);
    assert_string_equal((const char *)fake_transport_request(fake, 7)->body,
                        BODY_HEAD("AES256-GCM")
                        ",\"pubkey\":\"CgsM\",\"hkdf_ctx\":\"ZW5jZWRv\"}");

    assert_int_equal((int)fake_transport_request_count(fake), 8);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* decrypt: bodies, token sharing, iv / tag rules                              */
/* -------------------------------------------------------------------------- */

static void test_decrypt_body_and_token_share(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "c3");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  AEAD_RESP), 0);
    for (int i = 0; i < 5; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      "{\"plaintext\":\"AQID\"}"),
                         0);
    }
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"plaintext\":\"\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ciphertext *ct = NULL;
    ehem_plaintext *pt = NULL;
    ehem_derive_args d;

    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  MSG3, sizeof MSG3, AAD2, sizeof AAD2,
                                  NULL, &ct), EHEM_OK);
    /* GCM, the 12-byte iv straight from the ciphertext struct. */
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, ct->tag, ct->tag_len,
                                  AAD2, sizeof AAD2, NULL, &pt), EHEM_OK);
    assert_non_null(pt);
    assert_int_equal((int)pt->plaintext_len, 3);
    assert_memory_equal(pt->plaintext, MSG3, 3);
    ehem_plaintext_free(pt);
    pt = NULL;

    /* 4 requests: ONE token acquisition served encrypt and decrypt. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    const fake_captured_request *r = fake_transport_request(fake, 3);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/crypto/cipher/decrypt");
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"BAULDA==\","
                        "\"alg\":\"AES256-GCM\",\"iv\":\"" IV12_B64 "\","
                        "\"tag\":\"" TAG16_B64 "\",\"aad\":\"YWI=\"}");

    /* GCM with a 16-byte (legacy) iv is accepted. */
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES128_GCM,
                                  CT_RAW, sizeof CT_RAW, IV16, 16, TAG16, 16,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    ehem_plaintext_free(pt);
    pt = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"BAULDA==\","
                        "\"alg\":\"AES128-GCM\",\"iv\":\"" IV16_B64 "\","
                        "\"tag\":\"" TAG16_B64 "\"}");

    /* CBC: iv 16, no tag member. */
    static const uint8_t ct16[16] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    };
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct16, sizeof ct16, IV16, 16, NULL, 0,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    ehem_plaintext_free(pt);
    pt = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"" CT16_B64 "\","
                        "\"alg\":\"AES256-CBC\",\"iv\":\"" IV16_B64 "\"}");

    /* ChaCha20-Poly1305: 12-byte nonce + tag. */
    assert_int_equal(ehem_decrypt(ctx, TEST_KID,
                                  EHEM_CIPHER_ALG_CHACHA20_POLY1305,
                                  CT_RAW, sizeof CT_RAW, IV12, 12, TAG16, 16,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    ehem_plaintext_free(pt);
    pt = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 6)->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"BAULDA==\","
                        "\"alg\":\"CHACHA20-POLY1305\",\"iv\":\"" IV12_B64
                        "\",\"tag\":\"" TAG16_B64 "\"}");

    /* Mode 2 GCM with hkdf_ctx + hkdf_salt (and aad). */
    memset(&d, 0, sizeof d);
    d.pubkey = PUB3;
    d.pubkey_len = sizeof PUB3;
    d.hkdf_ctx = CTX3;
    d.hkdf_ctx_len = sizeof CTX3;
    d.hkdf_salt = SALT2;
    d.hkdf_salt_len = sizeof SALT2;
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_GCM,
                                  CT_RAW, sizeof CT_RAW, IV12, 12, TAG16, 16,
                                  AAD2, sizeof AAD2, &d, &pt), EHEM_OK);
    ehem_plaintext_free(pt);
    pt = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 7)->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":\"BAULDA==\","
                        "\"alg\":\"AES256-GCM\",\"iv\":\"" IV12_B64 "\","
                        "\"tag\":\"" TAG16_B64 "\",\"aad\":\"YWI=\","
                        "\"pubkey\":\"CgsM\",\"hkdf_ctx\":\"Y3R4\","
                        "\"hkdf_salt\":\"c2E=\"}");

    /* A zero-length plaintext is legal (one all-padding CBC block). */
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct16, sizeof ct16, IV16, 16, NULL, 0,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    assert_non_null(pt);
    assert_int_equal((int)pt->plaintext_len, 0);
    ehem_plaintext_free(pt);
    pt = NULL;
    assert_int_equal((int)fake_transport_request_count(fake), 9);

    /* The iv / tag / CBC-length rules: EHEM_ERR_ARG, http 0, nothing sent. */
    static const uint8_t ct17[17] = { 0 };
    struct {
        const char *alg;
        const uint8_t *msg;
        size_t msg_len;
        const uint8_t *iv;
        size_t iv_len;
        const uint8_t *tag;
        size_t tag_len;
        const char *why;
    } bad[] = {
        { "AES256-GCM", CT_RAW, 4, IV16, 15, TAG16, 16, "GCM iv 15" },
        { "AES256-GCM", CT_RAW, 4, IV16, 13, TAG16, 16, "GCM iv 13" },
        { "AES256-CBC", ct16, 16, IV12, 12, NULL, 0, "CBC iv 12" },
        { "CHACHA20-POLY1305", CT_RAW, 4, IV16, 16, TAG16, 16,
          "ChaCha nonce 16" },
        { "AES256-GCM", CT_RAW, 4, NULL, 0, TAG16, 16, "NULL iv" },
        { "AES256-GCM", CT_RAW, 4, NULL, 12, TAG16, 16, "NULL iv, len 12" },
        { "AES256-CBC", ct16, 16, NULL, 0, NULL, 0, "CBC NULL iv" },
        { "AES256-GCM", CT_RAW, 4, IV12, 12, NULL, 0, "GCM no tag" },
        { "AES256-GCM", CT_RAW, 4, IV12, 12, TAG16, 15, "GCM tag 15" },
        { "AES256-GCM", CT_RAW, 4, IV12, 12, NULL, 16, "GCM NULL tag" },
        { "CHACHA20-POLY1305", CT_RAW, 4, IV12, 12, NULL, 0, "ChaCha no tag" },
        { "AES256-CBC", ct16, 16, IV16, 16, TAG16, 16, "tag with CBC" },
        { "AES256-CBC", ct16, 16, IV16, 16, NULL, 16, "tag_len with CBC" },
        { "AES256-CBC", ct17, 17, IV16, 16, NULL, 0, "CBC msg 17" },
        { "AES128-CBC", ct16, 15, IV16, 16, NULL, 0, "CBC msg 15" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ehem_rc rc = ehem_decrypt(ctx, TEST_KID, bad[i].alg, bad[i].msg,
                                  bad[i].msg_len, bad[i].iv, bad[i].iv_len,
                                  bad[i].tag, bad[i].tag_len, NULL, 0, NULL,
                                  &pt);
        if (rc != EHEM_ERR_ARG) {
            fail_msg("decrypt %s: rc=%s, wanted EHEM_ERR_ARG", bad[i].why,
                     ehem_rc_str(rc));
        }
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_null(pt);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 9);

    ehem_ciphertext_free(ct);
    ehem_plaintext_free(NULL);        /* NULL-safe */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A CBC ehem_ciphertext decrypts through its own iv / iv_len / tag /
 * tag_len: the tag array is never NULL, tag_len 0 omits the member (the
 * pattern the docs prescribe for every alg). */
static void test_decrypt_cbc_from_ciphertext(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "c5");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CBC_RESP), 0);
    for (int i = 0; i < 2; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      "{\"plaintext\":\"AQID\"}"),
                         0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ciphertext *ct = NULL;
    ehem_plaintext *pt = NULL;
    static const char cbc_body[] =
        "{\"kid\":\"" TEST_KID "\",\"msg\":\"" CT16_B64 "\","
        "\"alg\":\"AES256-CBC\",\"iv\":\"" IV16_B64 "\"}";

    assert_int_equal(ehem_encrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_CBC,
                                  MSG3, sizeof MSG3, NULL, 0, NULL, &ct),
                     EHEM_OK);
    assert_non_null(ct);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_CBC_IV_LEN);
    assert_int_equal((int)ct->tag_len, 0);

    /* Straight from the struct: a non-NULL tag pointer with tag_len 0. */
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, ct->tag, ct->tag_len,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    assert_non_null(pt);
    assert_int_equal((int)pt->plaintext_len, 3);
    assert_memory_equal(pt->plaintext, MSG3, 3);
    ehem_plaintext_free(pt);
    pt = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        cbc_body);

    /* Any non-NULL tag with tag_len 0 is likewise "no tag". */
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, TAG16, 0,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    ehem_plaintext_free(pt);
    pt = NULL;
    assert_string_equal((const char *)fake_transport_request(fake, 4)->body,
                        cbc_body);
    assert_null(strstr((const char *)fake_transport_request(fake, 4)->body,
                       "\"tag\""));

    /* A nonzero tag_len stays refused, the pointer NULL or not. */
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, ct->tag,
                                  EHEM_CIPHER_TAG_LEN, NULL, 0, NULL, &pt),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(pt);
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, NULL, 1, NULL, 0, NULL,
                                  &pt), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(pt);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ciphertext_free(ct);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* pre-validation (no I/O) and the limits that are sent                        */
/* -------------------------------------------------------------------------- */

/* An EHEM_ERR_ARG refusal recorded with http_status 0 (no device reply). */
static void assert_arg_http0(ehem_ctx *ctx, ehem_rc rc, const char *why)
{
    if (rc != EHEM_ERR_ARG) {
        fail_msg("%s: rc=%s, wanted EHEM_ERR_ARG", why, ehem_rc_str(rc));
    }
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
}

static void test_cipher_arg_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    ehem_ciphertext *ct = NULL;
    ehem_plaintext *pt = NULL;
    static uint8_t big[EHEM_CIPHER_CT_MAX + 1];
    static uint8_t aad257[EHEM_CIPHER_AAD_MAX + 1];
    static uint8_t h129[EHEM_HKDF_CTX_MAX + 1];
    static uint8_t pub68[EHEM_ECDH_PUBKEY_MAX + 1];
    static const uint8_t encedo_x[8] = { 'e', 'n', 'c', 'e', 'd', 'o', '-',
                                         'x' };
    static const uint8_t encedo_dash[7] = { 'e', 'n', 'c', 'e', 'd', 'o',
                                            '-' };
    ehem_derive_args d;
    size_t i;

    /* NULL pointers (http_status 0 asserted wherever there is a ctx). */
    assert_int_equal(ehem_encrypt(NULL, TEST_KID, "AES256-GCM", MSG3, 3,
                                  NULL, 0, NULL, &ct), EHEM_ERR_ARG);
    assert_arg_http0(ctx, ehem_encrypt(ctx, NULL, "AES256-GCM", MSG3, 3,
                                       NULL, 0, NULL, &ct), "NULL kid");
    assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-GCM", NULL, 3,
                                       NULL, 0, NULL, &ct), "NULL msg");
    assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3,
                                       NULL, 0, NULL, NULL), "NULL out");
    assert_arg_http0(ctx, ehem_decrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3,
                                       IV12, 12, TAG16, 16, NULL, 0, NULL,
                                       NULL), "decrypt NULL out");
    assert_arg_http0(ctx, ehem_encrypt(ctx, "nope", "AES256-GCM", MSG3, 3,
                                       NULL, 0, NULL, &ct), "bad kid");

    /* The allowlist: the seven literals only, case-sensitive; ECB gone. */
    static const char *const bad_algs[] = {
        "AES256-ECB", "AES128-ECB", "AES192-ECB", "aes256-gcm", "AES-GCM",
        "AES256-GCM!", "AES256GCM", "", "chacha20-poly1305", "CHACHA20",
        "AES512-GCM", NULL,
    };
    for (i = 0; i < sizeof bad_algs / sizeof bad_algs[0]; i++) {
        const char *why = bad_algs[i] ? bad_algs[i] : "NULL";
        assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, bad_algs[i], MSG3, 3,
                                           NULL, 0, NULL, &ct), why);
        assert_arg_http0(ctx, ehem_decrypt(ctx, TEST_KID, bad_algs[i], MSG3, 3,
                                           IV12, 12, TAG16, 16, NULL, 0, NULL,
                                           &pt), why);
    }

    /* msg bounds: encrypt 1..2048, decrypt 1..2064. */
    assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 0,
                                       NULL, 0, NULL, &ct), "encrypt msg 0");
    assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-GCM", big,
                                       EHEM_CIPHER_MSG_MAX + 1, NULL, 0, NULL,
                                       &ct), "encrypt msg 2049");
    assert_arg_http0(ctx, ehem_decrypt(ctx, TEST_KID, "AES256-GCM", big,
                                       EHEM_CIPHER_CT_MAX + 1, IV12, 12, TAG16,
                                       16, NULL, 0, NULL, &pt),
                     "decrypt msg 2065");
    assert_arg_http0(ctx, ehem_decrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 0,
                                       IV12, 12, TAG16, 16, NULL, 0, NULL,
                                       &pt), "decrypt msg 0");

    /* aad: ≤ 256, no NULL behind a length, never with CBC. */
    assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3,
                                       aad257, sizeof aad257, NULL, &ct),
                     "encrypt aad 257");
    assert_arg_http0(ctx, ehem_decrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3,
                                       IV12, 12, TAG16, 16, aad257,
                                       sizeof aad257, NULL, &pt),
                     "decrypt aad 257");
    assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3,
                                       NULL, 2, NULL, &ct), "NULL aad, len 2");
    assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-CBC", MSG3, 3,
                                       AAD2, sizeof AAD2, NULL, &ct),
                     "encrypt aad with CBC");
    assert_arg_http0(ctx, ehem_decrypt(ctx, TEST_KID, "AES256-CBC", big, 16,
                                       IV16, 16, NULL, 0, AAD2, sizeof AAD2,
                                       NULL, &pt), "decrypt aad with CBC");

    /* derive: exactly one peer, its formats, the hkdf limits, the prefix. */
    struct {
        const char *ext_kid;
        const uint8_t *pubkey;
        size_t pubkey_len;
        const uint8_t *hctx;
        size_t hctx_len;
        const uint8_t *salt;
        size_t salt_len;
        const char *why;
    } bad[] = {
        { PEER_KID, PUB3, 3, NULL, 0, NULL, 0, "both peers" },
        { NULL, NULL, 0, NULL, 0, NULL, 0, "no peer" },
        { NULL, NULL, 0, CTX3, 3, SALT2, 2, "no peer, hkdf inputs" },
        { "nothex", NULL, 0, NULL, 0, NULL, 0, "ext_kid not hex" },
        { NULL, pub68, sizeof pub68, NULL, 0, NULL, 0, "pubkey 68" },
        { NULL, NULL, 32, NULL, 0, NULL, 0, "NULL pubkey, len 32" },
        { NULL, PUB3, 0, NULL, 0, NULL, 0, "pubkey len 0" },
        { NULL, PUB3, 3, h129, sizeof h129, NULL, 0, "hkdf_ctx 129" },
        { NULL, PUB3, 3, NULL, 0, h129, sizeof h129, "hkdf_salt 129" },
        { NULL, PUB3, 3, NULL, 3, NULL, 0, "NULL hkdf_ctx, len 3" },
        { NULL, PUB3, 3, NULL, 0, NULL, 3, "NULL hkdf_salt, len 3" },
        { NULL, PUB3, 3, encedo_x, sizeof encedo_x, NULL, 0, "encedo-x" },
        { NULL, PUB3, 3, encedo_dash, sizeof encedo_dash, NULL, 0, "encedo-" },
    };
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        memset(&d, 0, sizeof d);
        d.ext_kid = bad[i].ext_kid;
        d.pubkey = bad[i].pubkey;
        d.pubkey_len = bad[i].pubkey_len;
        d.hkdf_ctx = bad[i].hctx;
        d.hkdf_ctx_len = bad[i].hctx_len;
        d.hkdf_salt = bad[i].salt;
        d.hkdf_salt_len = bad[i].salt_len;
        assert_arg_http0(ctx, ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3,
                                           3, NULL, 0, &d, &ct), bad[i].why);
        assert_arg_http0(ctx, ehem_decrypt(ctx, TEST_KID, "AES256-GCM", MSG3,
                                           3, IV12, 12, TAG16, 16, NULL, 0, &d,
                                           &pt), bad[i].why);
    }

    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_null(ct);
    assert_null(pt);

    /* The upper limits themselves are sent: aad 256, hkdf_ctx 128 and
     * hkdf_salt 128, encrypt msg 2048, decrypt msg 2064 (CBC, 129 blocks). */
    static uint8_t aad256[EHEM_CIPHER_AAD_MAX];
    static uint8_t h128[EHEM_HKDF_CTX_MAX];
    memset(h128, 'h', sizeof h128);
    push_login(fake, "c4");
    for (i = 0; i < 3; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      AEAD_RESP), 0);
    }
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"plaintext\":\"AQID\"}"),
                     0);
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3,
                                  aad256, sizeof aad256, NULL, &ct), EHEM_OK);
    ehem_ciphertext_free(ct);
    ct = NULL;
    memset(&d, 0, sizeof d);
    d.pubkey = PUB3;
    d.pubkey_len = sizeof PUB3;
    d.hkdf_ctx = h128;
    d.hkdf_ctx_len = sizeof h128;
    d.hkdf_salt = h128;
    d.hkdf_salt_len = EHEM_HKDF_SALT_MAX;
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3,
                                  NULL, 0, &d, &ct), EHEM_OK);
    ehem_ciphertext_free(ct);
    ct = NULL;
    assert_int_equal(ehem_encrypt(ctx, TEST_KID, "AES256-GCM", big,
                                  EHEM_CIPHER_MSG_MAX, NULL, 0, NULL, &ct),
                     EHEM_OK);
    ehem_ciphertext_free(ct);
    ct = NULL;
    assert_int_equal(ehem_decrypt(ctx, TEST_KID, "AES256-CBC", big,
                                  EHEM_CIPHER_CT_MAX, IV16, 16, NULL, 0,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    ehem_plaintext_free(pt);
    assert_int_equal((int)fake_transport_request_count(fake), 6);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* device error mapping                                                        */
/* -------------------------------------------------------------------------- */

static void expect_device_status(int decrypt, ehem_rc want_rc, long status,
                                 const char *body)
{
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ce");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_ciphertext *ct = NULL;
    ehem_plaintext *pt = NULL;
    ehem_rc rc;

    if (decrypt) {
        rc = ehem_decrypt(ctx, TEST_KID, "AES256-GCM", CT_RAW, sizeof CT_RAW,
                          IV12, 12, TAG16, 16, NULL, 0, NULL, &pt);
    } else {
        rc = ehem_encrypt(ctx, TEST_KID, "AES256-GCM", MSG3, 3, NULL, 0,
                          NULL, &ct);
    }
    if (rc != want_rc) {
        fail_msg("%s status %ld: rc=%s, wanted %s",
                 decrypt ? "decrypt" : "encrypt", status, ehem_rc_str(rc),
                 ehem_rc_str(want_rc));
    }
    assert_null(ct);
    assert_null(pt);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-API-013 (the 2.0 device table on a crypto binding) */
static void test_cipher_device_errors(void **state)
{
    (void)state;
    for (int dec = 0; dec <= 1; dec++) {
        /* 400: a field error, a mode-0 key not of the alg's size → ARG. */
        expect_device_status(dec, EHEM_ERR_ARG, 400, NULL);
        expect_device_status(dec, EHEM_ERR_SCOPE_DENIED, 403, NULL);
        /* 404: kid not found (the second lookup). */
        expect_device_status(dec, EHEM_ERR_NOT_FOUND, 404, NULL);
        /* 406: AEAD / padding / library / HKDF / ECDH failure. */
        expect_device_status(dec, EHEM_ERR_DEVICE, 406, NULL);
        /* 409: FLS, not initialised, busy, repository not ready. */
        expect_device_status(dec, EHEM_ERR_STATE, 409, NULL);
        expect_device_status(dec, EHEM_ERR_DEVICE, 500, NULL);
    }
}

/* -------------------------------------------------------------------------- */
/* wrap / unwrap (REQ-OPS-009)                                                */
/* -------------------------------------------------------------------------- */

static const uint8_t MSG16[16] = { 1, 2, 3, 4, 5, 6, 7, 8,
                                   9, 10, 11, 12, 13, 14, 15, 16 };
static const uint8_t IV8[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
static const uint8_t BLOB24[24] = { 0 };
#define MSG16_B64     "AQIDBAUGBwgJCgsMDQ4PEA=="
#define IV8_B64       "CQkJCQkJCQk="
#define BLOB24_B64    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
#define WRAPPED_RESP  "{\"wrapped\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\"}"
#define WRAP_HEAD     "{\"kid\":\"" TEST_KID "\",\"msg\":\"" MSG16_B64 "\""

/* Body `i` of `fake` is exactly `want` and has no 1.x `ctx` member. */
static void assert_wrap_body(const ehem_transport *fake, size_t i,
                             const char *path, const char *want)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    assert_non_null(r);
    assert_string_equal(r->path, path);
    assert_string_equal((const char *)r->body, want);
    assert_null(strstr((const char *)r->body, "\"ctx\""));
}

/* Stored KEK (derive NULL): the body {kid, msg, alg} is the 1.x one; alg
 * NULL omits the member and an iv is sent; {"wrapped"} decodes into a
 * caller-owned blob. Mode 1: ext_kid + hkdf_ctx (a salt pointer with length
 * 0 sends no member). */
static void test_wrap_direct_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "w1");
    for (int i = 0; i < 3; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      WRAPPED_RESP), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_wrapped *w = NULL;
    ehem_derive_args d;
    static const uint8_t ONES24[24] = {
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    };

    assert_int_equal(ehem_wrap(ctx, TEST_KID, "AES256", MSG16, sizeof MSG16,
                               NULL, NULL, 0, &w), EHEM_OK);
    assert_non_null(w);
    assert_int_equal((int)w->data_len, 24);
    assert_memory_equal(w->data, ONES24, 24);
    ehem_wrapped_free(w);
    w = NULL;
    assert_wrap_body(fake, 2, "/api/crypto/cipher/wrap",
                     WRAP_HEAD ",\"alg\":\"AES256\"}");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    /* alg NULL: no member (the device's AES256); the 8-byte iv sent. */
    assert_int_equal(ehem_wrap(ctx, TEST_KID, NULL, MSG16, sizeof MSG16,
                               NULL, IV8, sizeof IV8, &w), EHEM_OK);
    ehem_wrapped_free(w);
    w = NULL;
    assert_wrap_body(fake, 3, "/api/crypto/cipher/wrap",
                     WRAP_HEAD ",\"iv\":\"" IV8_B64 "\"}");

    /* Mode 1: ext_kid + hkdf_ctx; a non-NULL salt with length 0 omits. */
    memset(&d, 0, sizeof d);
    d.ext_kid = PEER_KID;
    d.hkdf_ctx = CTX3;
    d.hkdf_ctx_len = sizeof CTX3;
    d.hkdf_salt = SALT2;
    d.hkdf_salt_len = 0;
    assert_int_equal(ehem_wrap(ctx, TEST_KID, "AES128", MSG16, sizeof MSG16,
                               &d, NULL, 0, &w), EHEM_OK);
    ehem_wrapped_free(w);
    assert_wrap_body(fake, 4, "/api/crypto/cipher/wrap",
                     WRAP_HEAD ",\"alg\":\"AES128\",\"ext_kid\":\"" PEER_KID
                     "\",\"hkdf_ctx\":\"Y3R4\"}");
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_wrapped_free(NULL);   /* NULL-safe */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Unwrap bodies in mode 0 and mode 2 (hkdf_ctx + hkdf_salt + iv, alg
 * omitted) and the mode-2 wrap bodies (both inputs; the salt alone) —
 * byte-exact, never a `ctx` member; {"unwrapped"} decoded. */
static void test_unwrap_derived_body(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "w2");
    for (int i = 0; i < 2; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"unwrapped\":\"AQID\"}"), 0);
    }
    for (int i = 0; i < 2; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      WRAPPED_RESP), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_unwrapped *u = NULL;
    ehem_wrapped *w = NULL;
    ehem_derive_args d;

    /* Mode 0 with an AES192 KEK. */
    assert_int_equal(ehem_unwrap(ctx, TEST_KID, "AES192", BLOB24,
                                 sizeof BLOB24, NULL, NULL, 0, &u), EHEM_OK);
    assert_non_null(u);
    assert_int_equal((int)u->data_len, 3);
    assert_memory_equal(u->data, MSG3, 3);
    ehem_unwrapped_free(u);
    u = NULL;
    assert_wrap_body(fake, 2, "/api/crypto/cipher/unwrap",
                     "{\"kid\":\"" TEST_KID "\",\"msg\":\"" BLOB24_B64 "\","
                     "\"alg\":\"AES192\"}");

    /* Mode 2: pubkey + hkdf_ctx + hkdf_salt + iv, alg omitted. */
    memset(&d, 0, sizeof d);
    d.pubkey = PUB3;
    d.pubkey_len = sizeof PUB3;
    d.hkdf_ctx = CTX3;
    d.hkdf_ctx_len = sizeof CTX3;
    d.hkdf_salt = SALT2;
    d.hkdf_salt_len = sizeof SALT2;
    assert_int_equal(ehem_unwrap(ctx, TEST_KID, NULL, BLOB24, sizeof BLOB24,
                                 &d, IV8, sizeof IV8, &u), EHEM_OK);
    assert_int_equal((int)u->data_len, 3);
    ehem_unwrapped_free(u);
    assert_wrap_body(fake, 3, "/api/crypto/cipher/unwrap",
                     "{\"kid\":\"" TEST_KID "\",\"msg\":\"" BLOB24_B64 "\","
                     "\"pubkey\":\"CgsM\",\"hkdf_ctx\":\"Y3R4\","
                     "\"hkdf_salt\":\"c2E=\",\"iv\":\"" IV8_B64 "\"}");

    /* The mode-2 wrap with both inputs, then with the salt alone. */
    assert_int_equal(ehem_wrap(ctx, TEST_KID, "AES256", MSG16, sizeof MSG16,
                               &d, NULL, 0, &w), EHEM_OK);
    ehem_wrapped_free(w);
    w = NULL;
    assert_wrap_body(fake, 4, "/api/crypto/cipher/wrap",
                     WRAP_HEAD ",\"alg\":\"AES256\",\"pubkey\":\"CgsM\","
                     "\"hkdf_ctx\":\"Y3R4\",\"hkdf_salt\":\"c2E=\"}");
    d.hkdf_ctx = NULL;
    d.hkdf_ctx_len = 0;
    assert_int_equal(ehem_wrap(ctx, TEST_KID, NULL, MSG16, sizeof MSG16, &d,
                               NULL, 0, &w), EHEM_OK);
    ehem_wrapped_free(w);
    assert_wrap_body(fake, 5, "/api/crypto/cipher/wrap",
                     WRAP_HEAD ",\"pubkey\":\"CgsM\",\"hkdf_salt\":\"c2E=\"}");
    assert_int_equal((int)fake_transport_request_count(fake), 6);

    ehem_unwrapped_free(NULL);   /* NULL-safe */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One wrap (or unwrap) against a fresh logged-in context whose reply is the
 * device status `status` with a non-empty error body: the rc, no output,
 * http_status kept; the body lands in device_payload for wrap and not for
 * unwrap, whose request is on the secret path (REQ-API-014). */
static void expect_wrap_status(int unwrap, ehem_rc want_rc, long status)
{
    static const char ERR_BODY[] = "{\"error\":\"x\"}";
    const char *payload;

    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ws");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status,
                                                  ERR_BODY), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_wrapped *w = NULL;
    ehem_unwrapped *u = NULL;
    ehem_rc rc;

    if (unwrap) {
        rc = ehem_unwrap(ctx, TEST_KID, NULL, BLOB24, sizeof BLOB24, NULL,
                         NULL, 0, &u);
    } else {
        rc = ehem_wrap(ctx, TEST_KID, NULL, MSG16, sizeof MSG16, NULL, NULL,
                       0, &w);
    }
    if (rc != want_rc) {
        fail_msg("%s status %ld: rc=%s, wanted %s", unwrap ? "unwrap" : "wrap",
                 status, ehem_rc_str(rc), ehem_rc_str(want_rc));
    }
    assert_null(w);
    assert_null(u);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    payload = ehem_last_error(ctx)->device_payload;
    if (unwrap && payload != NULL) {
        fail_msg("unwrap status %ld: device_payload set for a secret reply",
                 status);
    }
    if (!unwrap) {
        if (payload == NULL) {
            fail_msg("wrap status %ld: the error body lost its "
                     "device_payload", status);
        }
        assert_string_equal(payload, ERR_BODY);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Pre-validation → EHEM_ERR_ARG (http_status 0) with zero requests; the
 * limits themselves and the misaligned lengths are sent (alignment is the
 * device's check); the device statuses through the 2.0 table; a wrap and an
 * unwrap of one kid share one token. */
static void test_wrap_guards_and_406(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    static const uint8_t IV7[7] = { 0 };
    static uint8_t big[EHEM_UNWRAP_MSG_MAX + 1];
    static uint8_t h129[EHEM_HKDF_CTX_MAX + 1];
    static uint8_t pub68[EHEM_ECDH_PUBKEY_MAX + 1];
    static const uint8_t encedo_x[8] = { 'e', 'n', 'c', 'e', 'd', 'o', '-',
                                         'x' };
    static const uint8_t encedo_dash[7] = { 'e', 'n', 'c', 'e', 'd', 'o',
                                            '-' };
    ehem_wrapped *w = NULL;
    ehem_unwrapped *u = NULL;
    ehem_derive_args d;
    size_t i;

    /* NULL pointers, the kid, the msg bounds (wrap 1..2048, unwrap
     * 1..2064). */
    assert_int_equal(ehem_wrap(NULL, TEST_KID, NULL, MSG16, 16, NULL, NULL, 0,
                               &w), EHEM_ERR_ARG);
    assert_int_equal(ehem_unwrap(NULL, TEST_KID, NULL, BLOB24, 24, NULL, NULL,
                                 0, &u), EHEM_ERR_ARG);
    assert_arg_http0(ctx, ehem_wrap(ctx, NULL, NULL, MSG16, 16, NULL, NULL, 0,
                                    &w), "wrap NULL kid");
    assert_arg_http0(ctx, ehem_unwrap(ctx, NULL, NULL, BLOB24, 24, NULL, NULL,
                                      0, &u), "unwrap NULL kid");
    assert_arg_http0(ctx, ehem_wrap(ctx, TEST_KID, NULL, NULL, 16, NULL, NULL,
                                    0, &w), "wrap NULL msg");
    assert_arg_http0(ctx, ehem_wrap(ctx, TEST_KID, NULL, MSG16, 16, NULL, NULL,
                                    0, NULL), "wrap NULL out");
    assert_arg_http0(ctx, ehem_unwrap(ctx, TEST_KID, NULL, NULL, 24, NULL,
                                      NULL, 0, &u), "unwrap NULL msg");
    assert_arg_http0(ctx, ehem_unwrap(ctx, TEST_KID, NULL, BLOB24, 24, NULL,
                                      NULL, 0, NULL), "unwrap NULL out");
    assert_arg_http0(ctx, ehem_wrap(ctx, "xyz", NULL, MSG16, 16, NULL, NULL,
                                    0, &w), "wrap bad kid");
    assert_arg_http0(ctx, ehem_unwrap(ctx, "xyz", NULL, BLOB24, 24, NULL,
                                      NULL, 0, &u), "unwrap bad kid");
    assert_arg_http0(ctx, ehem_wrap(ctx, TEST_KID, NULL, MSG16, 0, NULL, NULL,
                                    0, &w), "wrap msg 0");
    assert_arg_http0(ctx, ehem_unwrap(ctx, TEST_KID, NULL, BLOB24, 0, NULL,
                                      NULL, 0, &u), "unwrap msg 0");
    assert_arg_http0(ctx, ehem_wrap(ctx, TEST_KID, NULL, big,
                                    EHEM_WRAP_MSG_MAX + 1, NULL, NULL, 0, &w),
                     "wrap msg 2049");
    assert_arg_http0(ctx, ehem_unwrap(ctx, TEST_KID, NULL, big,
                                      EHEM_UNWRAP_MSG_MAX + 1, NULL, NULL, 0,
                                      &u), "unwrap msg 2065");

    /* The three KEK literals only, case-sensitive. */
    static const char *const bad_algs[] = {
        "AES512", "AES-256", "aes256", "AES256-GCM", "", "AES256 ", "AES",
    };
    for (i = 0; i < sizeof bad_algs / sizeof bad_algs[0]; i++) {
        assert_arg_http0(ctx, ehem_wrap(ctx, TEST_KID, bad_algs[i], MSG16, 16,
                                        NULL, NULL, 0, &w), bad_algs[i]);
        assert_arg_http0(ctx, ehem_unwrap(ctx, TEST_KID, bad_algs[i], BLOB24,
                                          24, NULL, NULL, 0, &u),
                         bad_algs[i]);
    }

    /* iv: exactly 8 bytes when given, no NULL behind a length. */
    struct {
        const uint8_t *iv;
        size_t iv_len;
        const char *why;
    } bad_iv[] = {
        { IV7, sizeof IV7, "iv 7" },
        { IV8, 9, "iv 9" },
        { IV8, 0, "iv given, length 0" },
        { NULL, 8, "NULL iv, length 8" },
    };
    for (i = 0; i < sizeof bad_iv / sizeof bad_iv[0]; i++) {
        assert_arg_http0(ctx, ehem_wrap(ctx, TEST_KID, NULL, MSG16, 16, NULL,
                                        bad_iv[i].iv, bad_iv[i].iv_len, &w),
                         bad_iv[i].why);
        assert_arg_http0(ctx, ehem_unwrap(ctx, TEST_KID, NULL, BLOB24, 24,
                                          NULL, bad_iv[i].iv, bad_iv[i].iv_len,
                                          &u), bad_iv[i].why);
    }

    /* derive: exactly one peer, its formats, the hkdf limits, the prefix. */
    struct {
        const char *ext_kid;
        const uint8_t *pubkey;
        size_t pubkey_len;
        const uint8_t *hctx;
        size_t hctx_len;
        const uint8_t *salt;
        size_t salt_len;
        const char *why;
    } bad[] = {
        { PEER_KID, PUB3, 3, NULL, 0, NULL, 0, "both peers" },
        { NULL, NULL, 0, NULL, 0, NULL, 0, "no peer" },
        { NULL, NULL, 0, CTX3, 3, SALT2, 2, "no peer, hkdf inputs" },
        { "nothex", NULL, 0, NULL, 0, NULL, 0, "ext_kid not hex" },
        { NULL, pub68, sizeof pub68, NULL, 0, NULL, 0, "pubkey 68" },
        { NULL, NULL, 32, NULL, 0, NULL, 0, "NULL pubkey, len 32" },
        { NULL, PUB3, 0, NULL, 0, NULL, 0, "pubkey len 0" },
        { NULL, PUB3, 3, h129, sizeof h129, NULL, 0, "hkdf_ctx 129" },
        { NULL, PUB3, 3, NULL, 0, h129, sizeof h129, "hkdf_salt 129" },
        { NULL, PUB3, 3, NULL, 3, NULL, 0, "NULL hkdf_ctx, len 3" },
        { NULL, PUB3, 3, NULL, 0, NULL, 3, "NULL hkdf_salt, len 3" },
        { NULL, PUB3, 3, encedo_x, sizeof encedo_x, NULL, 0, "encedo-x" },
        { NULL, PUB3, 3, encedo_dash, sizeof encedo_dash, NULL, 0, "encedo-" },
    };
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        memset(&d, 0, sizeof d);
        d.ext_kid = bad[i].ext_kid;
        d.pubkey = bad[i].pubkey;
        d.pubkey_len = bad[i].pubkey_len;
        d.hkdf_ctx = bad[i].hctx;
        d.hkdf_ctx_len = bad[i].hctx_len;
        d.hkdf_salt = bad[i].salt;
        d.hkdf_salt_len = bad[i].salt_len;
        assert_arg_http0(ctx, ehem_wrap(ctx, TEST_KID, NULL, MSG16, 16, &d,
                                        NULL, 0, &w), bad[i].why);
        assert_arg_http0(ctx, ehem_unwrap(ctx, TEST_KID, NULL, BLOB24, 24, &d,
                                          NULL, 0, &u), bad[i].why);
    }
    assert_null(w);
    assert_null(u);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* Sent: wrap 2048 and unwrap 2064 (the cap), hkdf_ctx + hkdf_salt 128,
     * hkdf_ctx "encedo" (not the reserved prefix), and the lengths the
     * device judges — a 20-byte wrap (its 400), a 20-byte unwrap (400) and a
     * 16-byte unwrap (406). */
    static uint8_t h128[EHEM_HKDF_CTX_MAX];
    static const uint8_t encedo6[6] = { 'e', 'n', 'c', 'e', 'd', 'o' };
    static char want[3000];
    static char b64[2800];
    memset(h128, 'h', sizeof h128);
    for (i = 0; i < sizeof big; i++) {
        big[i] = (uint8_t)i;
    }
    push_login(fake, "w3");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  WRAPPED_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"unwrapped\":\"AQID\"}"), 0);
    for (i = 0; i < 3; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      WRAPPED_RESP), 0);
    }
    for (i = 0; i < 2; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"unwrapped\":\"AQID\"}"), 0);
    }

    assert_int_equal(ehem_wrap(ctx, TEST_KID, NULL, big, EHEM_WRAP_MSG_MAX,
                               NULL, NULL, 0, &w), EHEM_OK);
    ehem_wrapped_free(w);
    w = NULL;
    assert_int_not_equal(ehem_b64_std_encode(big, EHEM_WRAP_MSG_MAX, b64,
                                             sizeof b64), (size_t)-1);
    snprintf(want, sizeof want, "{\"kid\":\"%s\",\"msg\":\"%s\"}", TEST_KID,
             b64);
    assert_wrap_body(fake, 2, "/api/crypto/cipher/wrap", want);

    assert_int_equal(ehem_unwrap(ctx, TEST_KID, NULL, big,
                                 EHEM_UNWRAP_MSG_MAX, NULL, NULL, 0, &u),
                     EHEM_OK);
    ehem_unwrapped_free(u);
    u = NULL;
    assert_int_not_equal(ehem_b64_std_encode(big, EHEM_UNWRAP_MSG_MAX, b64,
                                             sizeof b64), (size_t)-1);
    snprintf(want, sizeof want, "{\"kid\":\"%s\",\"msg\":\"%s\"}", TEST_KID,
             b64);
    assert_wrap_body(fake, 3, "/api/crypto/cipher/unwrap", want);

    memset(&d, 0, sizeof d);
    d.pubkey = PUB3;
    d.pubkey_len = sizeof PUB3;
    d.hkdf_ctx = h128;
    d.hkdf_ctx_len = sizeof h128;
    d.hkdf_salt = h128;
    d.hkdf_salt_len = EHEM_HKDF_SALT_MAX;
    assert_int_equal(ehem_wrap(ctx, TEST_KID, NULL, MSG16, 16, &d, NULL, 0,
                               &w), EHEM_OK);
    ehem_wrapped_free(w);
    w = NULL;
    d.hkdf_ctx = encedo6;
    d.hkdf_ctx_len = sizeof encedo6;
    d.hkdf_salt = NULL;
    d.hkdf_salt_len = 0;
    assert_int_equal(ehem_wrap(ctx, TEST_KID, NULL, MSG16, 16, &d, NULL, 0,
                               &w), EHEM_OK);
    ehem_wrapped_free(w);
    w = NULL;
    assert_wrap_body(fake, 5, "/api/crypto/cipher/wrap",
                     WRAP_HEAD ",\"pubkey\":\"CgsM\","
                     "\"hkdf_ctx\":\"ZW5jZWRv\"}");

    assert_int_equal(ehem_wrap(ctx, TEST_KID, NULL, big, 20, NULL, NULL, 0,
                               &w), EHEM_OK);
    ehem_wrapped_free(w);
    w = NULL;
    assert_int_equal(ehem_unwrap(ctx, TEST_KID, NULL, big, 20, NULL, NULL, 0,
                                 &u), EHEM_OK);
    ehem_unwrapped_free(u);
    u = NULL;
    assert_int_equal(ehem_unwrap(ctx, TEST_KID, NULL, big, 16, NULL, NULL, 0,
                                 &u), EHEM_OK);
    ehem_unwrapped_free(u);
    assert_int_equal((int)fake_transport_request_count(fake), 9);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* The device statuses (REQ-API-013; the device's second kid lookup). */
    for (int un = 0; un <= 1; un++) {
        /* 400: a field error, a mode-0 KEK of the wrong size, a msg that is
         * not whole 8-byte blocks → ARG, http_status 400. */
        expect_wrap_status(un, EHEM_ERR_ARG, 400);
        expect_wrap_status(un, EHEM_ERR_SCOPE_DENIED, 403);
        /* 404: kid not found. */
        expect_wrap_status(un, EHEM_ERR_NOT_FOUND, 404);
        /* 406: integrity, a short msg, HKDF / ECDH failure. */
        expect_wrap_status(un, EHEM_ERR_DEVICE, 406);
        /* 409: FLS, not initialised, busy, repository not ready. */
        expect_wrap_status(un, EHEM_ERR_STATE, 409);
        expect_wrap_status(un, EHEM_ERR_DEVICE, 500);
    }

    /* A wrap and an unwrap of one kid: ONE token acquisition (4 requests),
     * the same bearer on both. */
    set_now(EJWT_FX_NOW);
    fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "w4");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  WRAPPED_RESP), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"unwrapped\":\"AQIDBAUGBwgJCgsMDQ4PEA==\"}"), 0);
    ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_wrap(ctx, TEST_KID, NULL, MSG16, 16, NULL, NULL, 0,
                               &w), EHEM_OK);
    assert_int_equal(ehem_unwrap(ctx, TEST_KID, NULL, w->data, w->data_len,
                                 NULL, NULL, 0, &u), EHEM_OK);
    assert_int_equal((int)u->data_len, 16);
    assert_memory_equal(u->data, MSG16, 16);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/crypto/cipher/unwrap");
    assert_string_equal(fake_transport_request_header(fake, 2,
                                                      "Authorization"),
                        fake_transport_request_header(fake, 3,
                                                      "Authorization"));
    ehem_wrapped_free(w);
    ehem_unwrapped_free(u);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_encrypt_gcm_body_and_shape),
        cmocka_unit_test(test_encrypt_ecb_shape_and_derived_body),
        cmocka_unit_test(test_decrypt_body_and_token_share),
        cmocka_unit_test(test_decrypt_cbc_from_ciphertext),
        cmocka_unit_test(test_cipher_arg_guards),
        cmocka_unit_test(test_cipher_device_errors),
        /* REQ-OPS-009: wrap/unwrap. */
        cmocka_unit_test(test_wrap_direct_body),
        cmocka_unit_test(test_unwrap_derived_body),
        cmocka_unit_test(test_wrap_guards_and_406),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

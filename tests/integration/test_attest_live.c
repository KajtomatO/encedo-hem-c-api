/*
 * test_attest_live.c — live POST /api/system/config/attestation (the signed
 * attestation token, ehem_system_attest) against the configured live HEM.
 *
 * verifies: REQ-SYS-019 (live: a device-only token for a random 32-byte
 *           nonce and aud "ehemtest" → EHEM_OK; the header names alg ES256,
 *           typ encedo-attest+jwt, a 40-hex kid and a P-256 jwk; the payload
 *           carries iss https://attest.encedo.com, the aud and the nonce
 *           (standard base64) as sent, a device member, exp - iat == 300,
 *           and an auth member for the passphrase session; the facts
 *           printed: device.assurance, the policy, the auth block, the
 *           header kid's relation to the jwk and to the GET attestation's
 *           SKID. An EHEMTEST SECP256R1 key with mode ExDSA, kid +
 *           include_metadata + EHEM_ATTEST_POP_SIGNATURE → EHEM_OK, the
 *           payload's key.kid equal to the kid, key.label to the label,
 *           key.pubkey.primary to ehem_key_get's public key, a pop member
 *           whose signature decodes to 64 bytes; the same kid without
 *           pop_args → a token with the key block and no pop; an unknown kid
 *           with the signature PoP → EHEM_ERR_ARG, http_status 400, and
 *           without pop_args → EHEM_OK with no key block (OAS 1.3.1
 *           2727-2732); the key cleaned up per REQ-TEST-003)
 *
 * Test-side checks the SDK does not make (verification is a backlog item —
 * decision D17): the JWT's ES256 signature over "<header>.<payload>" with
 * the header's jwk, the header kid = SHA-1 hex of the jwk point, and the
 * signature PoP over its canonical input (OAS 1.3.1 2762-2775) with the
 * raw r||s ECDSA verify of the crypto shim and the key's public key. So this
 * test links the STATIC lib + internal headers (the shim, crypto_ref SHA-1,
 * the base64 codecs, the JSON reader) via ehem_test_support, like
 * test_sign_live; the bindings it exercises are public API. Skipped (exit 77)
 * unless EHEM_TEST_URL + EHEM_TEST_PASSPHRASE. Nothing it prints is secret:
 * the token and the PoP are public by design.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "ehem/system.h"
#include "crypto_shim.h"      /* internal: ehem_ecdsa_verify (raw r || s) */
#include "crypto_ref.h"       /* reference SHA-1 (the header kid) */
#include "ejwt.h"             /* internal: base64 / base64url codecs */
#include "json.h"             /* internal: the JSON reader */
#include "integration_env.h"
#include "ehem_test_keys.h"

#define AUD "ehemtest"

typedef struct attest_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} attest_state;

static int setup(void **state)
{
    attest_state *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
    if (ehem_test_ctx(&s->ctx) != EHEM_OK ||
        ehem_login(s->ctx, ehem_test_passphrase()) != EHEM_OK) {
        free(s);
        return -1;
    }
    ehem_test_sweep(s->ctx);
    *state = s;
    return 0;
}

static int teardown(void **state)
{
    attest_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* --- small readers -------------------------------------------------------- */

/* Parse JSON object text (fails the test otherwise); free with
 * ehem_json_free. */
static ehem_json *parse_obj(const char *what, const char *text)
{
    ehem_json *j = ehem_json_parse(text, strlen(text));
    if (j == NULL || !ehem_json_is_object(j)) {
        fail_msg("%s is not a JSON object: %s", what, text);
    }
    return j;
}

static const char *get_str(const ehem_json *obj, const char *key)
{
    const char *s = NULL;
    return ehem_json_get_string(obj, key, &s) ? s : NULL;
}

/* obj[key] is the string `want` (an absent member fails, no NULL deref). */
static void assert_member(const ehem_json *obj, const char *key,
                          const char *want)
{
    const char *s = get_str(obj, key);
    if (s == NULL) {
        fail_msg("member '%s' missing or not a string (want '%s')", key, want);
    }
    assert_string_equal(s, want);
}

/* Decode standard base64 `s` into `out` (cap); the byte count, or -1. */
static long b64_dec(const char *s, uint8_t *out, size_t cap)
{
    size_t n = ehem_b64_std_decode(s, strlen(s), out, cap);
    return n == (size_t)-1 ? -1 : (long)n;
}

/* Decode base64url (unpadded) `s`/`n` into `out` (cap); the count, or -1. */
static long b64url_dec(const char *s, size_t n, uint8_t *out, size_t cap)
{
    size_t got = ehem_b64url_decode(s, n, out, cap);
    return got == (size_t)-1 ? -1 : (long)got;
}

/* Lowercase hex of `n` bytes into `out` (2n + 1). */
static void to_hex(const uint8_t *b, size_t n, char *out)
{
    static const char H[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = H[b[i] >> 4];
        out[2 * i + 1] = H[b[i] & 15];
    }
    out[2 * n] = '\0';
}

/* Append a canonical PoP field: uint16 BE length || bytes (OAS 2762). */
static size_t canon_add(uint8_t *dst, size_t at, const void *src, size_t len)
{
    dst[at] = (uint8_t)(len >> 8);
    dst[at + 1] = (uint8_t)(len & 0xff);
    memcpy(dst + at + 2, src, len);
    return at + 2 + len;
}

/* Request a token; fails the test unless EHEM_OK. */
static ehem_attest_token *attest_ok(attest_state *s,
                                    const ehem_attest_params *p)
{
    ehem_attest_token *t = NULL;
    ehem_rc rc = ehem_system_attest(s->ctx, p, &t);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_attest failed: %s (http %ld, %s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
                 ehem_last_error(s->ctx)->message);
    }
    assert_non_null(t);
    assert_non_null(t->jwt);
    assert_non_null(t->header_json);
    assert_non_null(t->payload_json);
    return t;
}

/* A fresh random nonce of `n` bytes and its standard base64 in `b64`. */
static void fresh_nonce(attest_state *s, uint8_t *nonce, size_t n,
                        char *b64, size_t b64_cap)
{
    assert_int_equal(ehem_random(s->ctx, nonce, n), EHEM_OK);
    assert_int_not_equal(ehem_b64_std_encode(nonce, n, b64, b64_cap),
                         (size_t)-1);
}

/* The JWT's ES256 signature over "<h>.<p>" with the header's jwk (test-side;
 * the SDK does not verify): 1 valid, 0 not. Also checks the header kid is
 * SHA-1 hex of the jwk point 04||X||Y. */
static int jwt_es256_valid(const ehem_attest_token *t, const ehem_json *hdr,
                           char kid_hex_out[41])
{
    const ehem_json *jwk = ehem_json_get(hdr, "jwk");
    const char *x, *y, *kty, *crv;
    const char *d2;
    uint8_t point[65], sig[80], sha[20];
    int valid = -1;

    assert_true(ehem_json_is_object(jwk));
    x = get_str(jwk, "x");
    y = get_str(jwk, "y");
    kty = get_str(jwk, "kty");
    crv = get_str(jwk, "crv");
    assert_non_null(x);
    assert_non_null(y);
    assert_non_null(kty);
    assert_non_null(crv);
    assert_string_equal(kty, "EC");
    assert_string_equal(crv, "P-256");
    point[0] = 0x04;
    assert_int_equal(b64url_dec(x, strlen(x), point + 1, 32), 32);
    assert_int_equal(b64url_dec(y, strlen(y), point + 33, 32), 32);
    assert_int_equal(ref_sha1(point, sizeof point, sha), 0);
    to_hex(sha, sizeof sha, kid_hex_out);

    d2 = strrchr(t->jwt, '.');
    assert_non_null(d2);
    assert_int_equal(b64url_dec(d2 + 1, strlen(d2 + 1), sig, sizeof sig), 64);
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, point,
                                       sizeof point, (const uint8_t *)t->jwt,
                                       (size_t)(d2 - t->jwt), sig, 64, &valid),
                     EHEM_OK);
    return valid;
}

/* --- the tests ------------------------------------------------------------ */

/* A device-only token: header and payload as the OAS says, the nonce / aud
 * echoed, exp - iat == 300; the facts printed for the difference log. */
static void test_attest_device_only_live(void **state)
{
    attest_state *s = *state;
    ehem_attest_params p;
    ehem_attest_token *t;
    ehem_attestation_info *a = NULL;
    ehem_json *hdr, *pl;
    const ehem_json *dev, *auth, *policy;
    uint8_t nonce[32], skid[24];
    char nonce_b64[64], kid_hex[41], skid_hex[41], pol[128];
    int64_t iat = 0, exp = 0, cc_mode = -1, v = 0, age = -1;
    bool tts = false;
    size_t i;
    int valid;

    fresh_nonce(s, nonce, sizeof nonce, nonce_b64, sizeof nonce_b64);
    ehem_attest_params_init(&p);
    p.nonce = nonce;
    p.nonce_len = sizeof nonce;
    p.aud = AUD;
    t = attest_ok(s, &p);
    printf("[test_attest_live] device-only token: %u chars\n",
           (unsigned)strlen(t->jwt));

    hdr = parse_obj("header", t->header_json);
    assert_member(hdr, "alg", "ES256");
    assert_member(hdr, "typ", "encedo-attest+jwt");
    assert_non_null(get_str(hdr, "kid"));
    assert_int_equal((int)strlen(get_str(hdr, "kid")), 40);
    valid = jwt_es256_valid(t, hdr, kid_hex);
    printf("[test_attest_live] header: alg ES256, typ encedo-attest+jwt, "
           "kid 40 hex %s SHA-1(jwk 04||X||Y); ES256 signature with the jwk: "
           "%s\n", strcmp(kid_hex, get_str(hdr, "kid")) == 0 ? "==" : "!=",
           valid == 1 ? "VALID" : "INVALID");
    assert_string_equal(kid_hex, get_str(hdr, "kid"));
    assert_int_equal(valid, 1);

    /* The same signer as the GET attestation's genuine token: its SKID
     * (standard base64 SHA-1 of the signing point) is the header kid. */
    assert_int_equal(ehem_system_attestation(s->ctx, &a), EHEM_OK);
    {
        size_t sk = strcspn(a->genuine, ".");
        char skid_b64[64];
        assert_true(sk < sizeof skid_b64);
        memcpy(skid_b64, a->genuine, sk);
        skid_b64[sk] = '\0';
        assert_int_equal(b64_dec(skid_b64, skid, sizeof skid), 20);
        to_hex(skid, 20, skid_hex);
    }
    printf("[test_attest_live] header kid %s the SKID of the GET attestation "
           "genuine token\n", strcmp(skid_hex, kid_hex) == 0 ? "==" : "!=");
    assert_string_equal(skid_hex, kid_hex);
    ehem_attestation_free(a);

    pl = parse_obj("payload", t->payload_json);
    assert_member(pl, "iss", "https://attest.encedo.com");
    assert_member(pl, "aud", AUD);
    assert_member(pl, "nonce", nonce_b64);
    assert_non_null(get_str(pl, "jti"));
    assert_true(ehem_json_get_int64(pl, "iat", &iat));
    assert_true(ehem_json_get_int64(pl, "exp", &exp));
    dev = ehem_json_get(pl, "device");
    assert_true(ehem_json_is_object(dev));
    assert_false(ehem_json_has(pl, "key"));
    assert_false(ehem_json_has(pl, "pop"));
    ehem_json_get_int64(dev, "cc_mode", &cc_mode);
    policy = ehem_json_get(dev, "policy");
    pol[0] = '\0';
    for (i = 0; i < ehem_json_array_size(policy); i++) {
        const char *ps = NULL;
        if (ehem_json_as_string(ehem_json_array_get(policy, i), &ps) &&
            strlen(pol) + strlen(ps) + 2 < sizeof pol) {
            strcat(pol, i > 0 ? " " : "");
            strcat(pol, ps);
        }
    }
    printf("[test_attest_live] payload: iss / aud / nonce as sent, exp - iat "
           "= %lld; device: hwv '%s', fwv '%s', blv '%s', assurance '%s', "
           "cc_mode %lld, policy [%s], fw_cid %s, bl_cid %s\n",
           (long long)(exp - iat),
           get_str(dev, "hwv") ? get_str(dev, "hwv") : "(absent)",
           get_str(dev, "fwv") ? get_str(dev, "fwv") : "(absent)",
           get_str(dev, "blv") ? get_str(dev, "blv") : "(absent)",
           get_str(dev, "assurance") ? get_str(dev, "assurance") : "(absent)",
           (long long)cc_mode, pol,
           ehem_json_has(dev, "fw_cid") ? "present" : "absent",
           ehem_json_has(dev, "bl_cid") ? "present" : "absent");
    assert_int_equal((int)(exp - iat), 300);
    assert_non_null(get_str(dev, "assurance"));

    /* The login context of a passphrase session (DEV-511). */
    auth = ehem_json_get(pl, "auth");
    assert_true(ehem_json_is_object(auth));
    ehem_json_get_int64(auth, "v", &v);
    ehem_json_get_int64(auth, "age", &age);
    ehem_json_get_bool(auth, "tts", &tts);
    printf("[test_attest_live] auth: v %lld, mth '%s', iat %s, age %lld, "
           "tts %s, org %s, akid %s\n", (long long)v,
           get_str(auth, "mth") ? get_str(auth, "mth") : "(absent)",
           ehem_json_has(auth, "iat") ? "present" : "absent", (long long)age,
           tts ? "true" : "false",
           ehem_json_has(auth, "org") ? "present" : "absent",
           ehem_json_has(auth, "akid") ? "present" : "absent");
    assert_member(auth, "mth", "pwd");

    ehem_json_free(pl);
    ehem_json_free(hdr);
    ehem_attest_token_free(t);
}

/* A key token with the signature PoP on an EHEMTEST SECP256R1 ExDSA key: the
 * key block names the kid, the label and the public key; pop.signature is
 * 64 bytes and verifies over the canonical input with the key; without
 * pop_args the key block stays and no pop appears; an unknown kid → 400 with
 * the PoP, a token without key block without it. */
static void test_attest_key_pop_live(void **state)
{
    attest_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    char label[32];
    char nonce_b64[64];
    ehem_key_create_params cp;
    ehem_key_details *d = NULL;
    ehem_attest_params p;
    ehem_attest_token *t;
    ehem_json *pl;
    const ehem_json *key, *pop;
    uint8_t nonce[32], pub[80], sig[80];
    uint8_t canon[2 + 24 + 2 + 64 + 2 + 80 + 2 + 64];
    size_t clen;
    long pub_len;
    int valid = -1;
    ehem_rc rc;
    static const char PFX[] = "encedo-attest-pop:v1:sig";
    static const char UNKNOWN_KID[] = "0123456789abcdef0123456789abcdef";

    ehem_test_label(label, sizeof label);
    memset(&cp, 0, sizeof cp);
    cp.type = "SECP256R1";
    cp.label = label;
    cp.mode = "ExDSA";
    rc = ehem_key_create(s->ctx, &cp, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("create SECP256R1 ExDSA failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_non_null(d->pubkey);

    fresh_nonce(s, nonce, sizeof nonce, nonce_b64, sizeof nonce_b64);
    ehem_attest_params_init(&p);
    p.nonce = nonce;
    p.nonce_len = sizeof nonce;
    p.aud = AUD;
    p.kid = kid;
    p.include_metadata = true;
    p.pop = EHEM_ATTEST_POP_SIGNATURE;
    t = attest_ok(s, &p);

    pl = parse_obj("payload", t->payload_json);
    assert_non_null(get_str(pl, "nonce"));
    assert_member(pl, "nonce", nonce_b64);
    key = ehem_json_get(pl, "key");
    assert_true(ehem_json_is_object(key));
    assert_non_null(get_str(key, "kid"));
    assert_non_null(get_str(key, "label"));
    assert_non_null(get_str(key, "type"));
    assert_member(key, "kid", kid);
    assert_member(key, "label", label);
    assert_member(key, "type", "SECP256R1");
    assert_non_null(get_str(ehem_json_get(key, "pubkey"), "primary"));
    pub_len = b64_dec(get_str(ehem_json_get(key, "pubkey"), "primary"), pub,
                      sizeof pub);
    assert_int_equal(pub_len, (long)d->pubkey_len);
    assert_memory_equal(pub, d->pubkey, d->pubkey_len);
    pop = ehem_json_get(pl, "pop");
    assert_true(ehem_json_is_object(pop));
    assert_non_null(get_str(pop, "signature"));
    assert_int_equal(b64_dec(get_str(pop, "signature"), sig, sizeof sig), 64);

    /* Test-side PoP check (OAS 2762-2775): ECDSA P-256 / SHA-256, raw
     * r || s, over len16 || "encedo-attest-pop:v1:sig" || len16 || aud ||
     * len16 || pubkey (key.pubkey.primary form) || len16 || nonce. */
    clen = canon_add(canon, 0, PFX, sizeof PFX - 1);
    clen = canon_add(canon, clen, AUD, strlen(AUD));
    clen = canon_add(canon, clen, d->pubkey, d->pubkey_len);
    clen = canon_add(canon, clen, nonce, sizeof nonce);
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, d->pubkey,
                                       d->pubkey_len, canon, clen, sig, 64,
                                       &valid), EHEM_OK);
    printf("[test_attest_live] key token: key.kid / label / type / pubkey as "
           "the key, modes %s, include_metadata label present; pop.signature "
           "64 bytes, over the canonical input with the key: %s\n",
           ehem_json_is_array(ehem_json_get(key, "modes")) ? "listed" : "?",
           valid == 1 ? "VALID" : "INVALID");
    assert_int_equal(valid, 1);
    canon[clen - 1] ^= 0x01;                 /* another nonce: no match */
    assert_int_equal(ehem_ecdsa_verify(EHEM_ECDSA_SECP256R1, d->pubkey,
                                       d->pubkey_len, canon, clen, sig, 64,
                                       &valid), EHEM_OK);
    assert_int_equal(valid, 0);
    ehem_json_free(pl);
    ehem_attest_token_free(t);

    /* The same kid without pop_args (and without metadata): key, no pop. */
    p.pop = EHEM_ATTEST_POP_NONE;
    p.include_metadata = false;
    t = attest_ok(s, &p);
    pl = parse_obj("payload", t->payload_json);
    key = ehem_json_get(pl, "key");
    assert_true(ehem_json_is_object(key));
    assert_member(key, "kid", kid);
    assert_false(ehem_json_has(key, "label"));
    assert_false(ehem_json_has(pl, "pop"));
    printf("[test_attest_live] the same kid without pop_args / metadata: key "
           "block, no label, no pop\n");
    ehem_json_free(pl);
    ehem_attest_token_free(t);

    /* An unknown kid: the signature PoP → 400; without pop_args → 200 with
     * no key block (OAS 2727-2732). */
    p.kid = UNKNOWN_KID;
    p.pop = EHEM_ATTEST_POP_SIGNATURE;
    t = (ehem_attest_token *)0x1;
    rc = ehem_system_attest(s->ctx, &p, &t);
    printf("[test_attest_live] unknown kid + signature PoP -> %s, http %ld "
           "(%s)\n", ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_null(t);
    p.pop = EHEM_ATTEST_POP_NONE;
    t = attest_ok(s, &p);
    pl = parse_obj("payload", t->payload_json);
    printf("[test_attest_live] unknown kid without pop_args -> OK, key block "
           "%s\n", ehem_json_has(pl, "key") ? "PRESENT" : "absent");
    assert_false(ehem_json_has(pl, "key"));
    ehem_json_free(pl);
    ehem_attest_token_free(t);

    ehem_key_details_free(d);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_attest_device_only_live, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_attest_key_pop_live, setup,
                                        teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

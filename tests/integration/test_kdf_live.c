/*
 * test_kdf_live.c — live POST /api/crypto/kdf against the configured live HEM.
 *
 * verifies: REQ-OPS-011 (firmware 1.3.1, OAS 6739-6870):
 *           - the device-internal cross-check (no key knowledge): on a created
 *             EHEMTEST HMAC SHA2-256 key, the SP800-108 output of len 32
 *             equals ehem_hmac on the same key over [1]32 ‖ info ‖ [256]32,
 *             and the two blocks of a len-64 output equal ehem_hmac over
 *             [1]32 / [2]32 ‖ info ‖ [512]32;
 *           - byte-exact against locally known keys: an HMAC SHA2-256 and an
 *             HMAC SHA2-512 key, each derived through ehem_key_derive from a
 *             device CURVE25519 key and a local X25519 public key with a
 *             fresh random hkdf_salt (secret = HKDF-SHA512(Z, salt,
 *             "encedo-derive:v1:sha2-256", 32) / "…:sha2-512", 64; OAS
 *             5155-5162), give HKDF outputs — with a salt and info, without
 *             a salt, with neither, len 42 and 128 — and SP800-108 outputs
 *             at len 16, 32 and the multi-block 128 equal to the local
 *             computation (crypto_ref HKDF over the key's hash, kdf_ref.c
 *             SP 800-108 on ref_hmac); the KIDs are SHA-1 of the local
 *             secrets;
 *           - refusals: an EHEMTEST SHA3-256 key and a SHA1 key →
 *             EHEM_ERR_ARG, http_status 400; a deleted kid →
 *             EHEM_ERR_NOT_FOUND, http_status 404; the okm all zero after
 *             each)
 *
 * Links the STATIC lib + internal headers (ehem_test_support) for the crypto
 * shim (X25519, the RNG), crypto_ref (HKDF, HMAC, SHA-1 — the build's crypto
 * library, either backend) and kdf_ref.c. The SDK calls are the public API.
 * EHEMTEST key hygiene per REQ-TEST-003: every key is EHEMTEST-labelled and
 * tracked, the teardown deletes them; every local peer and salt is random,
 * so no run derives a key an aborted earlier run left behind (409).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "crypto_ref.h"       /* reference HKDF / HMAC / SHA-1, the build's library */
#include "kdf_ref.h"          /* SP 800-108 counter mode on ref_hmac */
#include "crypto_shim.h"      /* X25519 + RNG for the local peer */
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct kd_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} kd_state;

static int setup(void **state)
{
    kd_state *s = calloc(1, sizeof *s);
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
    kd_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* SP 800-108 fixed input data: Label ‖ 0x00 ‖ Context (12 B). */
static const uint8_t INFO[] = "EHEMTEST\0kdf";
#define INFO_LEN (sizeof INFO - 1)

static void create_key(kd_state *s, const char *type,
                       char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_create_params p;
    char label[32];
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

static void assert_all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        assert_int_equal(p[i], 0);
    }
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ehem_kdf, asserting EHEM_OK (the detail printed on a failure). */
static void kdf_ok(kd_state *s, const char *kid, const char *alg,
                   const uint8_t *salt, size_t salt_len,
                   const uint8_t *info, size_t info_len,
                   uint8_t *okm, size_t okm_len)
{
    ehem_rc rc = ehem_kdf(s->ctx, kid, alg, salt, salt_len, info, info_len,
                          okm, okm_len);
    if (rc != EHEM_OK) {
        printf("kdf %s len %u failed: rc=%s http=%ld detail=%s\n", alg,
               (unsigned)okm_len, ehem_rc_str(rc),
               ehem_last_error(s->ctx)->http_status,
               ehem_last_error(s->ctx)->message);
    }
    assert_int_equal(rc, EHEM_OK);
}

/* -------------------------------------------------------------------------- */
/* (a) SP800-108 against the device's own HMAC — no key knowledge            */
/* -------------------------------------------------------------------------- */

static void test_sp800_108_equals_device_hmac(void **state)
{
    kd_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    uint8_t okm32[32], okm64[64];
    uint8_t msg[4 + INFO_LEN + 4];
    ehem_mac *m = NULL;
    uint32_t i;

    create_key(s, "SHA2-256", kid);
    kdf_ok(s, kid, EHEM_KDF_ALG_SP800_108, NULL, 0, INFO, INFO_LEN, okm32,
           sizeof okm32);

    /* K(1) = HMAC(key, [1]32 ‖ info ‖ [256]32) — through ehem_hmac (mode 0,
     * the key's own SHA-256). */
    put_be32(msg, 1);
    memcpy(msg + 4, INFO, INFO_LEN);
    put_be32(msg + 4 + INFO_LEN, 256);
    assert_int_equal(ehem_hmac(s->ctx, kid, NULL, msg, sizeof msg, NULL, NULL,
                               0, &m), EHEM_OK);
    assert_int_equal((int)m->mac_len, 32);
    printf("[probe] SP800-108 len 32 on a created SHA2-256 key: %s "
           "ehem_hmac([1]32 || info || [256]32)\n",
           memcmp(okm32, m->mac, 32) == 0 ? "EQUALS" : "DIFFERS FROM");
    assert_memory_equal(okm32, m->mac, 32);
    ehem_mac_free(m);
    m = NULL;

    /* len 64: two blocks, L = 512 in both (so block 1 differs from the
     * len-32 output). */
    kdf_ok(s, kid, EHEM_KDF_ALG_SP800_108, NULL, 0, INFO, INFO_LEN, okm64,
           sizeof okm64);
    assert_memory_not_equal(okm64, okm32, 32);
    for (i = 1; i <= 2; i++) {
        put_be32(msg, i);
        put_be32(msg + 4 + INFO_LEN, 512);
        assert_int_equal(ehem_hmac(s->ctx, kid, NULL, msg, sizeof msg, NULL,
                                   NULL, 0, &m), EHEM_OK);
        assert_memory_equal(okm64 + 32 * (i - 1), m->mac, 32);
        ehem_mac_free(m);
        m = NULL;
    }
    printf("[probe] SP800-108 len 64: K(1) || K(2) with L = 512 equal "
           "ehem_hmac on the same key\n");
}

/* -------------------------------------------------------------------------- */
/* (b) byte-exact against keys known locally (derived from a local ECDH)     */
/* -------------------------------------------------------------------------- */

/* Assert that `kid` is the first 16 bytes of SHA-1 of `material` (the
 * repository's KID rule for a symmetric key). Skips (printed) without
 * SHA-1. */
static void assert_kid_of(const char *kid, const uint8_t *material,
                          size_t len, const char *what)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[20];
    size_t i;
    int rc = ref_sha1(material, len, digest);

    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-011 SKIP: the %s backend has no SHA-1 — the KID check "
               "of %s is left out\n", ref_backend(), what);
        return;
    }
    assert_int_equal(rc, 0);
    for (i = 0; i < 16; i++) {
        char c0 = kid[2 * i], c1 = kid[2 * i + 1];
        if (c0 >= 'A' && c0 <= 'F') {
            c0 = (char)(c0 - 'A' + 'a');
        }
        if (c1 >= 'A' && c1 <= 'F') {
            c1 = (char)(c1 - 'A' + 'a');
        }
        assert_int_equal(c0, hex[digest[i] >> 4]);
        assert_int_equal(c1, hex[digest[i] & 0x0f]);
    }
}

/*
 * Derive an EHEMTEST HMAC key of `type` ("SHA2-256" / "SHA2-512") from a
 * fresh device CURVE25519 key and a fresh local X25519 key with a fresh
 * random salt; its secret (`secret_len` B) = HKDF-SHA512(Z, salt,
 * "encedo-derive:v1:<type lowercase>"). Returns 0, or CRYPTO_REF_UNSUPPORTED
 * (printed) when the build has no HKDF-SHA512.
 */
static int derive_known_key(kd_state *s, const char *type,
                            const char *info_label, char kid[EHEM_KID_HEX_SIZE],
                            uint8_t *secret, size_t secret_len)
{
    char parent[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t seed[EHEM_X25519_KEYSIZE], priv[EHEM_X25519_KEYSIZE];
    uint8_t pub[EHEM_X25519_KEYSIZE], z[EHEM_X25519_KEYSIZE];
    uint8_t salt[16];
    ehem_key_details *d = NULL;
    ehem_key_derive_params p;
    ehem_rc rc;
    int ref;

    create_key(s, "CURVE25519", parent);
    assert_int_equal(ehem_random_bytes(seed, sizeof seed), EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, priv, pub), EHEM_OK);
    assert_int_equal(ehem_key_get(s->ctx, parent, &d), EHEM_OK);
    assert_int_equal((int)d->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_int_equal(ehem_x25519_shared(priv, d->pubkey, z), EHEM_OK);
    ehem_key_details_free(d);
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.kid = parent;
    p.label = label;
    p.type = type;
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    rc = ehem_key_derive(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        printf("derive %s failed: rc=%s http=%ld detail=%s\n", type,
               ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
               ehem_last_error(s->ctx)->message);
    }
    assert_int_equal(rc, EHEM_OK);
    ehem_test_track(&s->reg, kid);

    ref = ref_hkdf(REF_SHA512, z, sizeof z, salt, sizeof salt,
                   (const uint8_t *)info_label, strlen(info_label), secret,
                   secret_len);
    ehem_zeroize(seed, sizeof seed);
    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    if (ref == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-011 SKIP: the %s backend has no HKDF-SHA512 — the "
               "byte-exact checks of %s are left out\n", ref_backend(), type);
        return ref;
    }
    assert_int_equal(ref, 0);
    assert_kid_of(kid, secret, secret_len, type);
    return 0;
}

/* The device's output for one KDF call equals the local one (printed). */
static void expect_match(const uint8_t *dev, const uint8_t *local, size_t n,
                         const char *what)
{
    printf("[probe] %s: device okm %s the local computation\n", what,
           memcmp(dev, local, n) == 0 ? "EQUALS" : "DIFFERS FROM");
    assert_memory_equal(dev, local, n);
}

static void run_byteexact(kd_state *s, const char *type, const char *label,
                          size_t secret_len, ref_hash h)
{
    static const size_t SP_LENS[] = { 16, 32, 128 };
    char kid[EHEM_KID_HEX_SIZE];
    char what[96];
    uint8_t secret[64];
    uint8_t salt[20];
    uint8_t dev[128], local[128];
    size_t i;
    int rc;

    if (derive_known_key(s, type, label, kid, secret, secret_len) != 0) {
        return;
    }
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);

    /* HKDF with a salt and info, len 42 (not a hash multiple). */
    kdf_ok(s, kid, EHEM_KDF_ALG_HKDF, salt, sizeof salt, INFO, INFO_LEN, dev,
           42);
    rc = ref_hkdf(h, secret, secret_len, salt, sizeof salt, INFO, INFO_LEN,
                  local, 42);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-011 SKIP: the %s backend lacks the hash of %s\n",
               ref_backend(), type);
        return;
    }
    assert_int_equal(rc, 0);
    snprintf(what, sizeof what, "%s HKDF salt+info len 42", type);
    expect_match(dev, local, 42, what);

    /* HKDF without a salt (RFC 5869: HashLen zeros), info, len 128. */
    kdf_ok(s, kid, EHEM_KDF_ALG_HKDF, NULL, 0, INFO, INFO_LEN, dev, 128);
    assert_int_equal(ref_hkdf(h, secret, secret_len, NULL, 0, INFO, INFO_LEN,
                              local, 128), 0);
    snprintf(what, sizeof what, "%s HKDF no salt len 128", type);
    expect_match(dev, local, 128, what);

    /* HKDF with neither (no salt, empty info), len 32. */
    kdf_ok(s, kid, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0, dev, 32);
    assert_int_equal(ref_hkdf(h, secret, secret_len, NULL, 0, NULL, 0, local,
                              32), 0);
    snprintf(what, sizeof what, "%s HKDF no salt no info len 32", type);
    expect_match(dev, local, 32, what);

    /* SP800-108 at 16, 32 and the multi-block 128. */
    for (i = 0; i < sizeof SP_LENS / sizeof SP_LENS[0]; i++) {
        kdf_ok(s, kid, EHEM_KDF_ALG_SP800_108, NULL, 0, INFO, INFO_LEN, dev,
               SP_LENS[i]);
        assert_int_equal(ref_sp800_108_counter(h, secret, secret_len, INFO,
                                               INFO_LEN, local, SP_LENS[i]),
                         0);
        snprintf(what, sizeof what, "%s SP800-108 len %u", type,
                 (unsigned)SP_LENS[i]);
        expect_match(dev, local, SP_LENS[i], what);
    }
    /* SP800-108 without info: [i]32 ‖ [L]32 only. */
    kdf_ok(s, kid, EHEM_KDF_ALG_SP800_108, NULL, 0, NULL, 0, dev, 48);
    assert_int_equal(ref_sp800_108_counter(h, secret, secret_len, NULL, 0,
                                           local, 48), 0);
    snprintf(what, sizeof what, "%s SP800-108 no info len 48", type);
    expect_match(dev, local, 48, what);

    ehem_zeroize(secret, sizeof secret);
    ehem_zeroize(dev, sizeof dev);
    ehem_zeroize(local, sizeof local);
}

static void test_derived_sha2_256_byteexact(void **state)
{
    run_byteexact(*state, "SHA2-256", "encedo-derive:v1:sha2-256", 32,
                  REF_SHA256);
}

static void test_derived_sha2_512_byteexact(void **state)
{
    run_byteexact(*state, "SHA2-512", "encedo-derive:v1:sha2-512", 64,
                  REF_SHA512);
}

/* -------------------------------------------------------------------------- */
/* (c) device refusals                                                        */
/* -------------------------------------------------------------------------- */

static void expect_refused(kd_state *s, const char *kid, ehem_rc want,
                           long http, const char *what)
{
    uint8_t okm[32];
    ehem_rc rc;

    memset(okm, 0xA5, sizeof okm);
    rc = ehem_kdf(s->ctx, kid, EHEM_KDF_ALG_HKDF, NULL, 0, INFO, INFO_LEN,
                  okm, sizeof okm);
    printf("[probe] %s: rc=%s http=%ld\n", what, ehem_rc_str(rc),
           ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, want);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, http);
    assert_null(ehem_last_error(s->ctx)->device_payload);
    assert_all_zero(okm, sizeof okm);
}

static void test_kdf_refusals(void **state)
{
    kd_state *s = *state;
    char sha3[EHEM_KID_HEX_SIZE], sha1[EHEM_KID_HEX_SIZE];
    char gone[EHEM_KID_HEX_SIZE];

    /* Not an HMAC SHA2 key: 400 after the lookup (OAS 12371-12377). */
    create_key(s, "SHA3-256", sha3);
    expect_refused(s, sha3, EHEM_ERR_ARG, 400, "HMAC SHA3-256 key");
    create_key(s, "SHA1", sha1);
    expect_refused(s, sha1, EHEM_ERR_ARG, 400, "SHA1 (OTP seed) key");

    /* A kid the device does not hold: 404. */
    create_key(s, "SHA2-256", gone);
    assert_int_equal(ehem_key_delete(s->ctx, gone), EHEM_OK);
    ehem_test_untrack(&s->reg, gone);
    expect_refused(s, gone, EHEM_ERR_NOT_FOUND, 404, "a deleted kid");
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    printf("reference crypto: %s\n", ref_backend());
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_sp800_108_equals_device_hmac, setup, teardown),
        cmocka_unit_test_setup_teardown(test_derived_sha2_256_byteexact, setup, teardown),
        cmocka_unit_test_setup_teardown(test_derived_sha2_512_byteexact, setup, teardown),
        cmocka_unit_test_setup_teardown(test_kdf_refusals, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

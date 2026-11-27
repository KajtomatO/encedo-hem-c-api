/*
 * test_ecdh_live.c — live ECDH on firmware 1.3.x: raw Z of ECDH_RAW keys at
 * full length and symmetric, the X25519 byte-exact cross-check against the
 * crypto shim, the hashed variants against local digests, the raw-secret
 * policy rule on a plain ECDH key, the 1.3.1 peer errors, and the HKDF
 * derivations of ehem_ecdh_hkdf against a local HKDF.
 *
 * verifies: REQ-OPS-004 (live: an X25519 ECDH_RAW key's raw Z for a local
 *           pubkey == local ehem_x25519_shared against the key's pubkey
 *           from ehem_key_get, byte-exact, its SHA2-256 == local SHA-256;
 *           SECP256R1 / SECP384R1 / SECP521R1 / CURVE448 ECDH_RAW pairs:
 *           ecdh(A, ext_kid = B) == ecdh(B, ext_kid = A) with 32 / 48 / 66 /
 *           56 bytes; the P-384 SHA2-384 == local SHA-384 of the 48-byte
 *           raw Z; a plain mode-ECDH CURVE25519 key: SHA2-256 → 32 bytes,
 *           and without alg the raw-secret rule against the policy the
 *           module reports — SCOPE_DENIED with the hint when
 *           raw_ecdh_enabled is off, full-length Z equal to the local value
 *           when it is on; P-256 × CURVE25519 ext_kid → ARG / 400; an
 *           all-zero X25519 pubkey → ARG / 400; an unknown ext_kid →
 *           NOT_FOUND / 404),
 *           REQ-OPS-013 (live: ehem_ecdh_hkdf on a plain mode-ECDH
 *           CURVE25519 key with a local X25519 peer — HKDF-SHA2-256 with two
 *           items and HKDF-SHA2-512 with one len-0 item (64 bytes), every
 *           output == ref_hkdf over the locally computed Z; two plain
 *           SECP256R1 keys give the same outputs in both directions; an
 *           unknown ext_kid → NOT_FOUND / 404),
 *           REQ-API-013 (the ECDH leg of the live criterion: a peer of
 *           another curve family → EHEM_ERR_ARG, http_status 400)
 *
 * Links the STATIC lib + internal headers (via ehem_test_support) for the
 * crypto-shim X25519 and the reference SHA-256 / SHA-384 / HKDF of
 * tests/support/crypto_ref (the build's crypto library, either backend) —
 * the same exception test_sign_live takes. EHEMTEST key hygiene per
 * REQ-TEST-003.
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
#include "ehem/system.h"
#include "crypto_shim.h"      /* internal: local X25519 for the cross-check */
#include "crypto_ref.h"       /* reference SHA-256 / -384 / HKDF */
#include "integration_env.h"
#include "ehem_test_keys.h"

/* A well-formed KID no test key has (the device's KIDs are SHA-1 prefixes
 * of key material). */
#define ABSENT_KID "0000000000000000000000000000dead"

typedef struct ecdh_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} ecdh_state;

static int setup(void **state)
{
    ecdh_state *s = calloc(1, sizeof *s);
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
    ecdh_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* Create an EHEMTEST key of `type` (optional mode), tracked for cleanup. */
static void create_key(ecdh_state *s, const char *type, const char *mode,
                       char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_create_params p;
    char label[32];

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    p.mode = mode;
    if (ehem_key_create(s->ctx, &p, kid, NULL) != EHEM_OK) {
        fail_msg("create %s mode %s: %s (http %ld)", type,
                 mode != NULL ? mode : "(none)",
                 ehem_last_error(s->ctx)->message,
                 ehem_last_error(s->ctx)->http_status);
    }
    ehem_test_track(&s->reg, kid);
}

/* A fixed local X25519 keypair. */
static void local_x25519(uint8_t priv[EHEM_X25519_KEYSIZE],
                         uint8_t pub[EHEM_X25519_KEYSIZE])
{
    static const uint8_t seed[EHEM_X25519_KEYSIZE] = {
        0x8f, 0x1c, 0x02, 0xdd, 0x21, 0x7a, 0x5b, 0x33,
        0x44, 0x95, 0x06, 0xe7, 0xc8, 0x39, 0x0a, 0x1b,
        0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93,
        0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9, 0x0a, 0x1b,
    };
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, priv, pub), EHEM_OK);
}

/* Z = X25519(local priv, the device key's public key from ehem_key_get). */
static void local_z_against(ecdh_state *s, const char *kid,
                            const uint8_t priv[EHEM_X25519_KEYSIZE],
                            uint8_t z[EHEM_X25519_KEYSIZE])
{
    ehem_key_details *d = NULL;

    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_non_null(d->pubkey);
    assert_int_equal((int)d->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_int_equal(ehem_x25519_shared(priv, d->pubkey, z), EHEM_OK);
    ehem_key_details_free(d);
}

/* ecdh(a, ext_kid = b) and ecdh(b, ext_kid = a), raw: both `want_len`
 * bytes and equal. */
static void assert_symmetric_raw(ecdh_state *s, const char *what,
                                 const char *kid_a, const char *kid_b,
                                 size_t want_len, ehem_ecdh_secret **ab_out)
{
    ehem_ecdh_secret *ab = NULL;
    ehem_ecdh_secret *ba = NULL;

    if (ehem_ecdh(s->ctx, kid_a, kid_b, NULL, 0, NULL, &ab) != EHEM_OK ||
        ehem_ecdh(s->ctx, kid_b, kid_a, NULL, 0, NULL, &ba) != EHEM_OK) {
        fail_msg("%s raw ecdh: %s (http %ld)", what,
                 ehem_last_error(s->ctx)->message,
                 ehem_last_error(s->ctx)->http_status);
    }
    printf("REQ-OPS-004: %s raw Z = %u bytes both ways (expected %u)\n", what,
           (unsigned)ab->secret_len, (unsigned)want_len);
    assert_int_equal((int)ab->secret_len, (int)want_len);
    assert_int_equal((int)ba->secret_len, (int)want_len);
    assert_memory_equal(ab->secret, ba->secret, want_len);
    ehem_ecdh_secret_free(ba);
    if (ab_out != NULL) {
        *ab_out = ab;
    } else {
        ehem_ecdh_secret_free(ab);
    }
}

/* -------------------------------------------------------------------------- */
/* X25519: byte-exact against the shim; hashed variant against local SHA-256   */
/* -------------------------------------------------------------------------- */

static void test_x25519_local_crosscheck(void **state)
{
    ecdh_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    uint8_t local_priv[EHEM_X25519_KEYSIZE];
    uint8_t local_pub[EHEM_X25519_KEYSIZE];
    uint8_t local_secret[EHEM_X25519_KEYSIZE];
    uint8_t local_hash[EHEM_SHA256_SIZE];
    ehem_ecdh_secret *dev_raw = NULL;
    ehem_ecdh_secret *dev_hashed = NULL;

    /* ECDH_RAW: raw Z without depending on the module's policy (D15). */
    create_key(s, "CURVE25519", "ECDH_RAW", kid);
    local_x25519(local_priv, local_pub);
    local_z_against(s, kid, local_priv, local_secret);

    /* Device side, raw: byte-for-byte the local value. */
    assert_int_equal(ehem_ecdh(s->ctx, kid, NULL, local_pub,
                               sizeof local_pub, NULL, &dev_raw), EHEM_OK);
    assert_int_equal((int)dev_raw->secret_len, EHEM_X25519_KEYSIZE);
    assert_memory_equal(dev_raw->secret, local_secret, EHEM_X25519_KEYSIZE);

    /* Hashed variant digests the full secret. */
    assert_int_equal(ref_sha256(local_secret, sizeof local_secret,
                                local_hash), 0);
    assert_int_equal(ehem_ecdh(s->ctx, kid, NULL, local_pub,
                               sizeof local_pub, EHEM_HASH_ALG_SHA2_256,
                               &dev_hashed), EHEM_OK);
    assert_int_equal((int)dev_hashed->secret_len, EHEM_SHA256_SIZE);
    assert_memory_equal(dev_hashed->secret, local_hash, EHEM_SHA256_SIZE);

    ehem_ecdh_secret_free(dev_raw);
    ehem_ecdh_secret_free(dev_hashed);
    ehem_zeroize(local_priv, sizeof local_priv);
    ehem_zeroize(local_secret, sizeof local_secret);
}

/* -------------------------------------------------------------------------- */
/* NIST ext_kid symmetry + family mismatch                                     */
/* -------------------------------------------------------------------------- */

/* verifies: REQ-API-013 (a device-side input rejection the SDK cannot
 * pre-validate → EHEM_ERR_ARG, http_status 400) */
static void test_nist_ext_kid_symmetry_and_mismatch(void **state)
{
    ecdh_state *s = *state;
    char kid_a[EHEM_KID_HEX_SIZE], kid_b[EHEM_KID_HEX_SIZE];
    char kid_x[EHEM_KID_HEX_SIZE];
    ehem_ecdh_secret *bad = NULL;

    create_key(s, "SECP256R1", "ECDH_RAW", kid_a);
    create_key(s, "SECP256R1", "ECDH_RAW", kid_b);
    assert_symmetric_raw(s, "P-256", kid_a, kid_b, 32, NULL);

    /* Family mismatch: P-256 against an X25519 peer → the device's 400
     * (1.2.2 said 406). */
    create_key(s, "CURVE25519", NULL, kid_x);
    assert_int_equal(ehem_ecdh(s->ctx, kid_a, kid_x, NULL, 0, NULL, &bad),
                     EHEM_ERR_ARG);
    assert_null(bad);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_int_equal(ehem_ecdh(s->ctx, kid_a, kid_x, NULL, 0,
                               EHEM_HASH_ALG_SHA2_256, &bad), EHEM_ERR_ARG);
    assert_null(bad);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
}

/* -------------------------------------------------------------------------- */
/* Full-length raw Z: P-384 48, P-521 66, X448 56                              */
/* -------------------------------------------------------------------------- */

static void test_full_length_raw(void **state)
{
    ecdh_state *s = *state;
    char kid_a[EHEM_KID_HEX_SIZE], kid_b[EHEM_KID_HEX_SIZE];
    char kid_c[EHEM_KID_HEX_SIZE], kid_d[EHEM_KID_HEX_SIZE];
    char kid_e[EHEM_KID_HEX_SIZE], kid_f[EHEM_KID_HEX_SIZE];
    ehem_ecdh_secret *raw384 = NULL;
    ehem_ecdh_secret *hashed = NULL;
    uint8_t local_hash[48];
    int r;

    create_key(s, "SECP384R1", "ECDH_RAW", kid_a);
    create_key(s, "SECP384R1", "ECDH_RAW", kid_b);
    assert_symmetric_raw(s, "P-384", kid_a, kid_b, 48, &raw384);

    /* The SHA2-384 variant is the digest of the FULL 48-byte Z. */
    assert_int_equal(ehem_ecdh(s->ctx, kid_a, kid_b, NULL, 0,
                               EHEM_HASH_ALG_SHA2_384, &hashed), EHEM_OK);
    assert_int_equal((int)hashed->secret_len, 48);
    r = ref_sha384(raw384->secret, raw384->secret_len, local_hash);
    if (r == CRYPTO_REF_UNSUPPORTED) {
        printf("SKIP the P-384 SHA2-384 check: %s has no SHA-384\n",
               ref_backend());
    } else {
        assert_int_equal(r, 0);
        assert_memory_equal(hashed->secret, local_hash, 48);
        printf("REQ-OPS-004: P-384 SHA2-384 == local SHA-384 of the 48-byte "
               "raw Z (%s)\n", ref_backend());
    }
    ehem_ecdh_secret_free(raw384);
    ehem_ecdh_secret_free(hashed);

    create_key(s, "SECP521R1", "ECDH_RAW", kid_c);
    create_key(s, "SECP521R1", "ECDH_RAW", kid_d);
    assert_symmetric_raw(s, "P-521", kid_c, kid_d, 66, NULL);

    /* X448: symmetry only (the shim has no X448). */
    create_key(s, "CURVE448", "ECDH_RAW", kid_e);
    create_key(s, "CURVE448", "ECDH_RAW", kid_f);
    assert_symmetric_raw(s, "X448", kid_e, kid_f, 56, NULL);
}

/* -------------------------------------------------------------------------- */
/* The raw-secret rule on a plain ECDH key; the peer errors                    */
/* -------------------------------------------------------------------------- */

static void test_raw_policy_rule_and_peer_errors(void **state)
{
    ecdh_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    uint8_t local_priv[EHEM_X25519_KEYSIZE];
    uint8_t local_pub[EHEM_X25519_KEYSIZE];
    uint8_t local_secret[EHEM_X25519_KEYSIZE];
    static const uint8_t zero_pub[EHEM_X25519_KEYSIZE] = { 0 };
    ehem_config_info *cfg = NULL;
    ehem_ecdh_secret *out = NULL;
    ehem_rc rc;

    create_key(s, "CURVE25519", "ECDH", kid);
    local_x25519(local_priv, local_pub);
    local_z_against(s, kid, local_priv, local_secret);

    /* The digest is never gated. */
    assert_int_equal(ehem_ecdh(s->ctx, kid, NULL, local_pub,
                               sizeof local_pub, EHEM_HASH_ALG_SHA2_256,
                               &out), EHEM_OK);
    assert_int_equal((int)out->secret_len, 32);
    ehem_ecdh_secret_free(out);
    out = NULL;

    /* Raw on a key without ECDH_RAW: the outcome follows the policy the
     * module reports (REQ-SYS-004), asserted for either value. */
    assert_int_equal(ehem_system_config(s->ctx, &cfg), EHEM_OK);
    assert_true(cfg->has_policy);
    rc = ehem_ecdh(s->ctx, kid, NULL, local_pub, sizeof local_pub, NULL,
                   &out);
    if ((cfg->policy & EHEM_POLICY_RAW_ECDH_ENABLED) != 0u) {
        /* The policy leg of the rule: Z for a plain ECDH key. */
        printf("REQ-OPS-004: policy 0x%x has raw_ecdh_enabled — raw Z on a "
               "plain ECDH key: rc %s\n", cfg->policy, ehem_rc_str(rc));
        assert_int_equal(rc, EHEM_OK);
        assert_int_equal((int)out->secret_len, EHEM_X25519_KEYSIZE);
        assert_memory_equal(out->secret, local_secret, EHEM_X25519_KEYSIZE);
        printf("SKIP the 403-with-hint leg: the module's policy has "
               "raw_ecdh_enabled (a module personalised without it runs "
               "it)\n");
    } else {
        printf("REQ-OPS-004: policy 0x%x lacks raw_ecdh_enabled — raw on a "
               "plain ECDH key: rc %s, '%s'\n", cfg->policy, ehem_rc_str(rc),
               ehem_last_error(s->ctx)->message);
        assert_int_equal(rc, EHEM_ERR_SCOPE_DENIED);
        assert_null(out);
        assert_int_equal(ehem_last_error(s->ctx)->http_status, 403);
        assert_non_null(strstr(ehem_last_error(s->ctx)->message,
                               "raw_ecdh_enabled"));
        assert_non_null(strstr(ehem_last_error(s->ctx)->message,
                               "ECDH_RAW"));
    }
    ehem_ecdh_secret_free(out);
    out = NULL;
    ehem_system_config_free(cfg);

    /* A low-order X25519 peer (the all-zero u, Z all zero) → 400. */
    assert_int_equal(ehem_ecdh(s->ctx, kid, NULL, zero_pub, sizeof zero_pub,
                               EHEM_HASH_ALG_SHA2_256, &out), EHEM_ERR_ARG);
    assert_null(out);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);

    /* An unknown ext_kid → 404 (every ext_kid lookup failure). */
    assert_int_equal(ehem_ecdh(s->ctx, kid, ABSENT_KID, NULL, 0,
                               EHEM_HASH_ALG_SHA2_256, &out),
                     EHEM_ERR_NOT_FOUND);
    assert_null(out);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);

    ehem_zeroize(local_priv, sizeof local_priv);
    ehem_zeroize(local_secret, sizeof local_secret);
}

/* -------------------------------------------------------------------------- */
/* ehem_ecdh_hkdf: byte-exact against a local HKDF; symmetric; errors          */
/* -------------------------------------------------------------------------- */

static void test_hkdf_x25519_local_crosscheck(void **state)
{
    static const uint8_t salt[] = { 's', 'a', 'l', 't', 0x01, 0x02 };
    static const uint8_t info_a[] = { 'c', 'o', 'n', 't', 'e', 'x', 't' };
    static const uint8_t info_b[] = { 'm', 'a', 'c', '-', 'k', 'e', 'y', 0 };
    ecdh_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    uint8_t local_priv[EHEM_X25519_KEYSIZE];
    uint8_t local_pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    uint8_t want[EHEM_HKDF_LEN_MAX];
    ehem_hkdf_item items[2];
    ehem_hkdf_outputs *out = NULL;
    int r;

    /* A plain ECDH key: the HKDF path never returns Z, so it is not gated
     * by the raw-secret rule (OAS 6597-6599). */
    create_key(s, "CURVE25519", "ECDH", kid);
    local_x25519(local_priv, local_pub);
    local_z_against(s, kid, local_priv, z);

    /* HKDF-SHA2-256, two items: salt + info + 32, info only + 64. */
    memset(items, 0, sizeof items);
    items[0].salt = salt;
    items[0].salt_len = sizeof salt;
    items[0].info = info_a;
    items[0].info_len = sizeof info_a;
    items[0].len = 32;
    items[1].info = info_b;
    items[1].info_len = sizeof info_b;
    items[1].len = 64;
    if (ehem_ecdh_hkdf(s->ctx, kid, NULL, local_pub, sizeof local_pub,
                       EHEM_ECDH_HKDF_SHA2_256, items, 2, &out) != EHEM_OK) {
        fail_msg("ecdh_hkdf SHA2-256: %s (http %ld)",
                 ehem_last_error(s->ctx)->message,
                 ehem_last_error(s->ctx)->http_status);
    }
    assert_int_equal((int)out->count, 2);
    assert_int_equal((int)out->okm_len[0], 32);
    assert_int_equal((int)out->okm_len[1], 64);
    assert_int_equal(ref_hkdf(REF_SHA256, z, sizeof z, salt, sizeof salt,
                              info_a, sizeof info_a, want, 32), 0);
    assert_memory_equal(out->okm[0], want, 32);
    assert_int_equal(ref_hkdf(REF_SHA256, z, sizeof z, NULL, 0,
                              info_b, sizeof info_b, want, 64), 0);
    assert_memory_equal(out->okm[1], want, 64);
    printf("REQ-OPS-013: HKDF-SHA2-256 x2 == local HKDF over Z (%s)\n",
           ref_backend());
    ehem_hkdf_outputs_free(out);
    out = NULL;

    /* HKDF-SHA2-512, one item of len 0: the 64-byte default, no salt, an
     * empty info. */
    memset(items, 0, sizeof items);
    assert_int_equal(ehem_ecdh_hkdf(s->ctx, kid, NULL, local_pub,
                                    sizeof local_pub, EHEM_ECDH_HKDF_SHA2_512,
                                    items, 1, &out), EHEM_OK);
    assert_int_equal((int)out->count, 1);
    assert_int_equal((int)out->okm_len[0], 64);
    r = ref_hkdf(REF_SHA512, z, sizeof z, NULL, 0, NULL, 0, want, 64);
    if (r == CRYPTO_REF_UNSUPPORTED) {
        printf("SKIP the HKDF-SHA2-512 check: %s has no SHA-512\n",
               ref_backend());
    } else {
        assert_int_equal(r, 0);
        assert_memory_equal(out->okm[0], want, 64);
        printf("REQ-OPS-013: HKDF-SHA2-512 default 64 B == local HKDF over Z "
               "(%s)\n", ref_backend());
    }
    ehem_hkdf_outputs_free(out);

    ehem_zeroize(local_priv, sizeof local_priv);
    ehem_zeroize(z, sizeof z);
    ehem_zeroize(want, sizeof want);
}

static void test_hkdf_nist_symmetry_and_errors(void **state)
{
    static const uint8_t info[] = { 'e', 'n', 'c', 'e', 'd', 'o' };
    static const uint8_t salt[] = { 0xa5, 0x5a, 0x00, 0xff };
    ecdh_state *s = *state;
    char kid_a[EHEM_KID_HEX_SIZE], kid_b[EHEM_KID_HEX_SIZE];
    ehem_hkdf_item items[3];
    ehem_hkdf_outputs *ab = NULL;
    ehem_hkdf_outputs *ba = NULL;
    ehem_hkdf_outputs *bad = NULL;
    size_t i;

    create_key(s, "SECP256R1", "ECDH", kid_a);
    create_key(s, "SECP256R1", "ECDH", kid_b);

    memset(items, 0, sizeof items);
    items[0].info = info;              /* "encedo" alone is not reserved */
    items[0].info_len = sizeof info;
    items[1].salt = salt;
    items[1].salt_len = sizeof salt;
    items[1].len = 16;
    items[2].len = EHEM_HKDF_LEN_MAX;  /* 128, no salt, empty info */
    if (ehem_ecdh_hkdf(s->ctx, kid_a, kid_b, NULL, 0, EHEM_ECDH_HKDF_SHA2_384,
                       items, 3, &ab) != EHEM_OK ||
        ehem_ecdh_hkdf(s->ctx, kid_b, kid_a, NULL, 0, EHEM_ECDH_HKDF_SHA2_384,
                       items, 3, &ba) != EHEM_OK) {
        fail_msg("ecdh_hkdf P-256: %s (http %ld)",
                 ehem_last_error(s->ctx)->message,
                 ehem_last_error(s->ctx)->http_status);
    }
    assert_int_equal((int)ab->count, 3);
    assert_int_equal((int)ba->count, 3);
    assert_int_equal((int)ab->okm_len[0], 48);   /* the SHA2-384 default */
    assert_int_equal((int)ab->okm_len[1], 16);
    assert_int_equal((int)ab->okm_len[2], 128);
    for (i = 0; i < 3; i++) {
        assert_int_equal((int)ab->okm_len[i], (int)ba->okm_len[i]);
        assert_memory_equal(ab->okm[i], ba->okm[i], ab->okm_len[i]);
    }
    /* Different inputs, different outputs. */
    assert_memory_not_equal(ab->okm[0], ab->okm[2], 16);
    printf("REQ-OPS-013: P-256 HKDF-SHA2-384 x3 symmetric (48 / 16 / 128 B)\n");
    ehem_hkdf_outputs_free(ab);
    ehem_hkdf_outputs_free(ba);

    /* An unknown ext_kid → 404. */
    assert_int_equal(ehem_ecdh_hkdf(s->ctx, kid_a, ABSENT_KID, NULL, 0,
                                    EHEM_ECDH_HKDF_SHA2_256, items, 1, &bad),
                     EHEM_ERR_NOT_FOUND);
    assert_null(bad);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_x25519_local_crosscheck),
        cmocka_unit_test(test_nist_ext_kid_symmetry_and_mismatch),
        cmocka_unit_test(test_full_length_raw),
        cmocka_unit_test(test_raw_policy_rule_and_peer_errors),
        cmocka_unit_test(test_hkdf_x25519_local_crosscheck),
        cmocka_unit_test(test_hkdf_nist_symmetry_and_errors),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

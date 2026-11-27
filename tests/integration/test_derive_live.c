/*
 * test_derive_live.c — live keymgmt derive against the configured live HEM.
 *
 * verifies: REQ-KEY-009 (firmware 1.3.x: the device stores
 *           HKDF-SHA512(salt = hkdf_salt or none, IKM,
 *           info = "encedo-derive:v1:<type lowercase>") — reproduced here
 *           BYTE FOR BYTE with tests/support/crypto_ref:
 *           - an ECDH parent (CURVE25519 + a local X25519 peer, IKM = Z),
 *             SHA2-256 target without and with a salt: the device's HMAC
 *             with the derived key equals the local HMAC-SHA256 keyed with
 *             the local HKDF output, and the KID is SHA-1(that output);
 *           - an HMAC parent (no peer): a SHA2-256 key derived as above
 *             (secret known locally), then a child of it with a salt;
 *             an HMAC SHA3-256 parent → DEVICE / 406;
 *           - an ext_kid peer (the local key imported) — same IKM as the
 *             pubkey form (the pubkey form then answers STATE / 409);
 *           - a CURVE25519 target: the public key X25519(HKDF output, 9)
 *             from the crypto shim equals ehem_key_get's;
 *           - a SHA1 target (the 20-byte OTP seed): KID = SHA-1(output);
 *           - SECP* targets, determinism only (the shim has no scalar · G):
 *             a second identical derive → STATE / 409; after a delete the
 *             same KID and public key again; SECP521R1 from X25519 now
 *             derives (firmware 1.2.2 refused it);
 *           - refusals: an HPKE-only parent → DEVICE / 406, a target
 *             MLKEM768 → ARG / 400, a peerless non-HMAC parent → 406;
 *           PROBE: the exact "keymgmt:derive" scope is ACCEPTED (200)
 *           alongside the SDK's "keymgmt:gen"),
 *           REQ-KEY-012 (the derive reply's record: a CURVE25519 derive with
 *           record_out and return_pubkey → its pubkey equals ehem_key_get's
 *           (and X25519(HKDF output, 9)), its type carries no ATT and equals
 *           get's; a SHA2-256 derive's record type is the bare "SHA2-256",
 *           no pubkey)
 *
 * Links the STATIC lib + internal headers (ehem_test_support) for the crypto
 * shim (X25519, HMAC-SHA256, the RNG), crypto_ref (HKDF-SHA512, SHA-1 — the
 * build's crypto library, either backend) and the scope probe's internal
 * request path. EHEMTEST key hygiene per REQ-TEST-003: every key is
 * EHEMTEST-labelled and tracked, the teardown deletes them. Every local
 * peer and salt is random, so no two runs derive the same key.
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
#include "crypto_ref.h"       /* reference HKDF-SHA512 / SHA-1, the build's library */
#include "crypto_shim.h"
#include "proto_common.h"
#include "ejwt.h"             /* internal: std base64 for the scope probe */
#include "json.h"
#include "transport.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct dv_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} dv_state;

static int setup(void **state)
{
    dv_state *s = calloc(1, sizeof *s);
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
    dv_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static const uint8_t MSG[] = "derive pipeline proof";
#define MSG_LEN (sizeof MSG - 1)

/* Create an EHEMTEST key of `type` (mode NULL = none) and track it. */
static void create_key(dv_state *s, const char *type, const char *mode,
                       char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_create_params p;
    char label[32];
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    p.mode = mode;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

/* A fresh local X25519 key pair (random seed — the shim's RNG). */
static void local_keypair(uint8_t priv[EHEM_X25519_KEYSIZE],
                          uint8_t pub[EHEM_X25519_KEYSIZE])
{
    uint8_t seed[EHEM_X25519_KEYSIZE];
    assert_int_equal(ehem_random_bytes(seed, sizeof seed), EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, priv, pub), EHEM_OK);
    ehem_zeroize(seed, sizeof seed);
}

/* Z = X25519(local priv, the device key's public key) — the device's IKM
 * for a derive of `kid_dev` with our public key as the peer. */
static void local_z(dv_state *s, const char *kid_dev,
                    const uint8_t priv[EHEM_X25519_KEYSIZE],
                    uint8_t z[EHEM_X25519_KEYSIZE])
{
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(s->ctx, kid_dev, &d), EHEM_OK);
    assert_non_null(d->pubkey);
    assert_int_equal((int)d->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_int_equal(ehem_x25519_shared(priv, d->pubkey, z), EHEM_OK);
    ehem_key_details_free(d);
}

/* OKM = HKDF-SHA512(salt, ikm, "encedo-derive:v1:" ‖ lowercase(type)) — the
 * firmware 1.3.x derive KDF (OAS 1.3.1 5155-5162; api_keymgmt.c:47-75 at tag
 * 1.3.1). Returns 0, or CRYPTO_REF_UNSUPPORTED (printed) when the build's
 * library has no HKDF-SHA512. */
static int local_okm(const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *salt, size_t salt_len,
                     const char *type, uint8_t *out, size_t out_len)
{
    char info[64];
    size_t n = (size_t)snprintf(info, sizeof info, "encedo-derive:v1:");
    int rc;

    for (const char *c = type; *c != '\0'; c++) {
        assert_true(n + 1 < sizeof info);
        info[n++] = (*c >= 'A' && *c <= 'Z') ? (char)(*c - 'A' + 'a') : *c;
    }
    info[n] = '\0';
    rc = ref_hkdf(REF_SHA512, ikm, ikm_len, salt, salt_len,
                  (const uint8_t *)info, n, out, out_len);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-KEY-009 SKIP: the %s backend has no HKDF-SHA512 — the "
               "byte-exact %s check is left out\n", ref_backend(), info);
        return rc;
    }
    assert_int_equal(rc, 0);
    return 0;
}

/* Assert that the device KID `kid` is the first 16 bytes of SHA-1 of
 * `material` (the repository's KID rule: the public part of an asymmetric
 * key, the secret of a symmetric one — Firmware/src/repo.c:4473-4483 at tag
 * 1.3.1). Skips (printed) when the library has no SHA-1. */
static void assert_kid_of(const char *kid, const uint8_t *material,
                          size_t len, const char *what)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[20];
    char want[EHEM_KID_HEX_SIZE];
    size_t i;
    int rc = ref_sha1(material, len, digest);

    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-KEY-009 SKIP: the %s backend has no SHA-1 — the KID check "
               "of %s is left out\n", ref_backend(), what);
        return;
    }
    assert_int_equal(rc, 0);
    for (i = 0; i < 16; i++) {
        want[2 * i]     = hex[digest[i] >> 4];
        want[2 * i + 1] = hex[digest[i] & 0x0f];
    }
    want[32] = '\0';
    for (i = 0; i < 32; i++) {
        char c = kid[i];
        if (c >= 'A' && c <= 'F') {
            c = (char)(c - 'A' + 'a');
        }
        assert_int_equal(c, want[i]);
    }
    printf("[probe] %s: KID = SHA-1(local material)[0..15] — MATCHES\n", what);
}

/* Zeroed derive params for `parent` → `type` with a fresh EHEMTEST label in
 * `label` (cap 32); the peer and the salt are the caller's. */
static ehem_key_derive_params derive_params(const char *parent,
                                            const char *type, char *label)
{
    ehem_key_derive_params p;
    memset(&p, 0, sizeof p);
    ehem_test_label(label, 32);
    p.kid = parent;
    p.label = label;
    p.type = type;
    return p;
}

/* Derive, assert EHEM_OK and track the new key. */
static void derive_ok(dv_state *s, const ehem_key_derive_params *p,
                      char kid[EHEM_KID_HEX_SIZE])
{
    ehem_rc rc = ehem_key_derive(s->ctx, p, kid, NULL);
    if (rc != EHEM_OK) {
        printf("derive %s failed: rc=%s http=%ld detail=%s\n", p->type,
               ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
               ehem_last_error(s->ctx)->message);
    }
    assert_int_equal(rc, EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

/* derive_ok with a record_out. */
static void derive_ok_rec(dv_state *s, const ehem_key_derive_params *p,
                          char kid[EHEM_KID_HEX_SIZE], ehem_key_details **rec)
{
    ehem_rc rc = ehem_key_derive(s->ctx, p, kid, rec);
    if (rc != EHEM_OK) {
        printf("derive %s failed: rc=%s http=%ld detail=%s\n", p->type,
               ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
               ehem_last_error(s->ctx)->message);
    }
    assert_int_equal(rc, EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

/* Derive expecting `want` / `http`; a key the device made anyway is tracked
 * before the assert fails, so the teardown removes it. */
static void derive_refused(dv_state *s, const ehem_key_derive_params *p,
                           ehem_rc want, long http, const char *what)
{
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_rc rc = ehem_key_derive(s->ctx, p, kid, NULL);
    printf("[probe] %s: rc=%s http=%ld\n", what, ehem_rc_str(rc),
           ehem_last_error(s->ctx)->http_status);
    if (rc == EHEM_OK) {
        ehem_test_track(&s->reg, kid);
    }
    assert_int_equal(rc, want);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, http);
}

/* The device's HMAC (mode 0, the key's own hash) over MSG with `kid` equals
 * the local HMAC-SHA256 keyed with `key`. */
static void assert_device_hmac_eq(dv_state *s, const char *kid,
                                  const uint8_t key[EHEM_SHA256_SIZE],
                                  const char *what)
{
    uint8_t local_mac[EHEM_SHA256_SIZE];
    ehem_mac *dev_mac = NULL;

    assert_int_equal(ehem_hmac_sha256(key, EHEM_SHA256_SIZE, MSG, MSG_LEN,
                                      local_mac), EHEM_OK);
    assert_int_equal(ehem_hmac(s->ctx, kid, NULL, MSG, MSG_LEN, NULL, NULL, 0,
                               &dev_mac), EHEM_OK);
    assert_int_equal((int)dev_mac->mac_len, EHEM_SHA256_SIZE);
    printf("[probe] %s: device HMAC %s the local HKDF-SHA512 pipeline\n", what,
           memcmp(dev_mac->mac, local_mac, EHEM_SHA256_SIZE) == 0
               ? "MATCHES" : "DIFFERS FROM");
    assert_memory_equal(dev_mac->mac, local_mac, EHEM_SHA256_SIZE);
    ehem_mac_free(dev_mac);
}

/* -------------------------------------------------------------------------- */
/* ECDH parent → SHA2-256, without and with a salt                            */
/* -------------------------------------------------------------------------- */

static void test_hkdf_pipeline_byteexact(void **state)
{
    dv_state *s = *state;
    char parent[EHEM_KID_HEX_SIZE], kid_a[EHEM_KID_HEX_SIZE];
    char kid_b[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    uint8_t salt[16];
    uint8_t okm_a[EHEM_SHA256_SIZE], okm_b[EHEM_SHA256_SIZE];
    ehem_key_derive_params p;

    create_key(s, "CURVE25519", NULL, parent);
    local_keypair(priv, pub);
    local_z(s, parent, priv, z);
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);

    /* No salt. */
    p = derive_params(parent, "SHA2-256", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    derive_ok(s, &p, kid_a);
    if (local_okm(z, sizeof z, NULL, 0, "SHA2-256", okm_a, sizeof okm_a) == 0) {
        assert_device_hmac_eq(s, kid_a, okm_a, "ECDH parent -> SHA2-256");
        assert_kid_of(kid_a, okm_a, sizeof okm_a, "ECDH parent -> SHA2-256");
    }

    /* With a 16-byte salt: a different key, again byte-exact. */
    p = derive_params(parent, "SHA2-256", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    derive_ok(s, &p, kid_b);
    assert_string_not_equal(kid_a, kid_b);
    if (local_okm(z, sizeof z, salt, sizeof salt, "SHA2-256", okm_b,
                  sizeof okm_b) == 0) {
        assert_memory_not_equal(okm_a, okm_b, sizeof okm_a);
        assert_device_hmac_eq(s, kid_b, okm_b,
                              "ECDH parent + hkdf_salt -> SHA2-256");
        assert_kid_of(kid_b, okm_b, sizeof okm_b,
                      "ECDH parent + hkdf_salt -> SHA2-256");
    }
    printf("[probe] the salt changes the child: KIDs differ\n");

    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    ehem_zeroize(okm_a, sizeof okm_a);
    ehem_zeroize(okm_b, sizeof okm_b);
}

/* -------------------------------------------------------------------------- */
/* HMAC parent (no peer)                                                      */
/* -------------------------------------------------------------------------- */

static void test_hmac_parent_byteexact(void **state)
{
    dv_state *s = *state;
    char ecdh_parent[EHEM_KID_HEX_SIZE], hmac_parent[EHEM_KID_HEX_SIZE];
    char child[EHEM_KID_HEX_SIZE], sha3[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    uint8_t salt[24];
    uint8_t okm_parent[EHEM_SHA256_SIZE], okm_child[EHEM_SHA256_SIZE];
    ehem_key_derive_params p;
    int have_ref;

    /* The parent: a SHA2-256 key derived from an ECDH agreement, so its
     * secret is known locally. */
    create_key(s, "CURVE25519", NULL, ecdh_parent);
    local_keypair(priv, pub);
    local_z(s, ecdh_parent, priv, z);
    p = derive_params(ecdh_parent, "SHA2-256", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    derive_ok(s, &p, hmac_parent);
    have_ref = (local_okm(z, sizeof z, NULL, 0, "SHA2-256", okm_parent,
                          sizeof okm_parent) == 0);
    if (have_ref) {
        assert_kid_of(hmac_parent, okm_parent, sizeof okm_parent,
                      "HMAC parent (derived)");
    }

    /* The child: no peer member at all, a salt — IKM = the parent's secret
     * (OAS 1.3.1 5150-5152). */
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);
    p = derive_params(hmac_parent, "SHA2-256", label);
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    derive_ok(s, &p, child);
    if (have_ref &&
        local_okm(okm_parent, sizeof okm_parent, salt, sizeof salt,
                  "SHA2-256", okm_child, sizeof okm_child) == 0) {
        assert_device_hmac_eq(s, child, okm_child,
                              "HMAC parent + hkdf_salt -> SHA2-256");
        assert_kid_of(child, okm_child, sizeof okm_child,
                      "HMAC parent + hkdf_salt -> SHA2-256");
    }

    /* An HMAC SHA3-256 parent is not an IKM source: 406. */
    create_key(s, "SHA3-256", NULL, sha3);
    p = derive_params(sha3, "SHA2-256", label);
    derive_refused(s, &p, EHEM_ERR_DEVICE, 406, "HMAC parent SHA3-256");

    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    ehem_zeroize(okm_parent, sizeof okm_parent);
    ehem_zeroize(okm_child, sizeof okm_child);
}

/* -------------------------------------------------------------------------- */
/* ext_kid peer: the local key imported                                       */
/* -------------------------------------------------------------------------- */

static void test_ext_kid_peer_byteexact(void **state)
{
    dv_state *s = *state;
    char parent[EHEM_KID_HEX_SIZE], peer[EHEM_KID_HEX_SIZE];
    char kid[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    uint8_t salt[8];
    uint8_t okm[32];
    ehem_key_import_params ip;
    ehem_key_derive_params p;

    create_key(s, "CURVE25519", NULL, parent);
    local_keypair(priv, pub);
    local_z(s, parent, priv, z);
    memset(&ip, 0, sizeof ip);
    ehem_test_label(label, sizeof label);
    ip.type = "CURVE25519";
    ip.label = label;
    ip.pubkey = pub;
    ip.pubkey_len = sizeof pub;
    assert_int_equal(ehem_key_import(s->ctx, &ip, peer), EHEM_OK);
    ehem_test_track(&s->reg, peer);

    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);
    p = derive_params(parent, "AES256", label);
    p.ext_kid = peer;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    derive_ok(s, &p, kid);
    if (local_okm(z, sizeof z, salt, sizeof salt, "AES256", okm,
                  sizeof okm) == 0) {
        assert_kid_of(kid, okm, sizeof okm, "ext_kid peer + hkdf_salt -> AES256");
    }

    /* The pubkey form of the same peer is the same IKM, so the same key:
     * the device already holds it — 409. */
    p = derive_params(parent, "AES256", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    derive_refused(s, &p, EHEM_ERR_STATE, 409,
                   "the same derive by pubkey after ext_kid (same KID)");

    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    ehem_zeroize(okm, sizeof okm);
}

/* -------------------------------------------------------------------------- */
/* CURVE25519 and SHA1 targets                                                */
/* -------------------------------------------------------------------------- */

static void test_curve25519_target(void **state)
{
    dv_state *s = *state;
    char parent[EHEM_KID_HEX_SIZE], kid[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    uint8_t salt[32];
    uint8_t okm[EHEM_X25519_KEYSIZE], want_pub[EHEM_X25519_KEYSIZE];
    ehem_key_details *d = NULL;
    ehem_key_type_info ti;
    ehem_key_derive_params p;

    create_key(s, "CURVE25519", NULL, parent);
    local_keypair(priv, pub);
    local_z(s, parent, priv, z);
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);

    p = derive_params(parent, "CURVE25519", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    derive_ok(s, &p, kid);

    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    printf("[probe] derived CURVE25519: type \"%s\"\n", d->type);
    assert_int_equal(ehem_key_type_parse(d->type, &ti), EHEM_OK);
    assert_int_equal(ti.family, EHEM_KEY_FAMILY_CURVE25519);
    assert_true((ti.modes & EHEM_KEY_MODE_ECDH) != 0);
    assert_true((ti.roles & EHEM_KEY_ROLE_ATT) == 0);     /* never ATT */
    assert_non_null(d->pubkey);
    assert_int_equal((int)d->pubkey_len, EHEM_X25519_KEYSIZE);
    if (local_okm(z, sizeof z, salt, sizeof salt, "CURVE25519", okm,
                  sizeof okm) == 0) {
        /* The private key is the HKDF output as is (RFC 7748 clamps it in
         * the scalar multiplication): public = X25519(okm, 9). */
        assert_int_equal(ehem_x25519_keypair_from_seed(okm, NULL, want_pub),
                         EHEM_OK);
        printf("[probe] CURVE25519 target: device public key %s "
               "X25519(local HKDF output, 9)\n",
               memcmp(d->pubkey, want_pub, sizeof want_pub) == 0
                   ? "MATCHES" : "DIFFERS FROM");
        assert_memory_equal(d->pubkey, want_pub, sizeof want_pub);
        assert_kid_of(kid, want_pub, sizeof want_pub, "CURVE25519 target");
    }
    ehem_key_details_free(d);

    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    ehem_zeroize(okm, sizeof okm);
}

static void test_sha1_target(void **state)
{
    dv_state *s = *state;
    char parent[EHEM_KID_HEX_SIZE], kid[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    uint8_t salt[16];
    uint8_t seed[20];
    ehem_key_details *d = NULL;
    ehem_key_type_info ti;
    ehem_key_derive_params p;

    create_key(s, "CURVE25519", NULL, parent);
    local_keypair(priv, pub);
    local_z(s, parent, priv, z);
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);

    p = derive_params(parent, "SHA1", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    derive_ok(s, &p, kid);

    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    printf("[probe] derived SHA1: type \"%s\"\n", d->type);
    assert_int_equal(ehem_key_type_parse(d->type, &ti), EHEM_OK);
    assert_int_equal(ti.family, EHEM_KEY_FAMILY_HMAC_SHA1);
    assert_int_equal((int)ti.roles, 0);     /* a derived symmetric key: no flag */
    assert_null(d->pubkey);
    ehem_key_details_free(d);

    /* The 20-byte OTP seed = HKDF-SHA512(Z, salt, "encedo-derive:v1:sha1",
     * 20); the OTP endpoint is STEP-M14-210's, so the KID proves it. */
    if (local_okm(z, sizeof z, salt, sizeof salt, "SHA1", seed,
                  sizeof seed) == 0) {
        assert_kid_of(kid, seed, sizeof seed, "SHA1 target (20-byte seed)");
    }

    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    ehem_zeroize(seed, sizeof seed);
}

/* -------------------------------------------------------------------------- */
/* SECP* targets: determinism (no local scalar · G)                           */
/* -------------------------------------------------------------------------- */

static void test_secp_targets_determinism(void **state)
{
    static const struct {
        const char *type;
        size_t      pub_len;
    } TARGETS[] = {
        {"SECP256R1", 33}, {"SECP384R1", 49}, {"SECP521R1", 67},
        {"SECP256K1", 33},
    };
    dv_state *s = *state;
    char parent[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t salt[16];
    size_t i;

    create_key(s, "CURVE25519", NULL, parent);
    local_keypair(priv, pub);
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);

    for (i = 0; i < sizeof TARGETS / sizeof TARGETS[0]; i++) {
        char kid1[EHEM_KID_HEX_SIZE], kid2[EHEM_KID_HEX_SIZE];
        ehem_key_details *d1 = NULL, *d2 = NULL;
        ehem_key_type_info ti;
        ehem_key_derive_params p = derive_params(parent, TARGETS[i].type,
                                                 label);
        p.pubkey = pub;
        p.pubkey_len = sizeof pub;
        p.hkdf_salt = salt;
        p.hkdf_salt_len = sizeof salt;
        p.mode = "ExDSA";

        /* X25519 (32-byte Z) → SECP521R1 included: firmware 1.2.2 refused
         * a target longer than the secret (406); 1.3.x derives it. */
        derive_ok(s, &p, kid1);
        assert_int_equal(ehem_key_get(s->ctx, kid1, &d1), EHEM_OK);
        assert_int_equal(ehem_key_type_parse(d1->type, &ti), EHEM_OK);
        assert_true((ti.modes & EHEM_KEY_MODE_EXDSA) != 0);
        assert_true((ti.roles & EHEM_KEY_ROLE_ATT) == 0);
        assert_non_null(d1->pubkey);
        assert_int_equal((int)d1->pubkey_len, (int)TARGETS[i].pub_len);
        assert_kid_of(kid1, d1->pubkey, d1->pubkey_len, TARGETS[i].type);

        /* The same inputs again: the same key, already stored → 409. */
        p.label = label;
        ehem_test_label(label, sizeof label);
        derive_refused(s, &p, EHEM_ERR_STATE, 409, TARGETS[i].type);

        /* Deleted, then derived again: the same KID and public key. */
        assert_int_equal(ehem_key_delete(s->ctx, kid1), EHEM_OK);
        ehem_test_untrack(&s->reg, kid1);
        derive_ok(s, &p, kid2);
        assert_string_equal(kid1, kid2);
        assert_int_equal(ehem_key_get(s->ctx, kid2, &d2), EHEM_OK);
        assert_int_equal((int)d2->pubkey_len, (int)d1->pubkey_len);
        assert_memory_equal(d1->pubkey, d2->pubkey, d1->pubkey_len);
        printf("[probe] %s from X25519 (type \"%s\", %u-byte point): second "
               "derive 409, re-derived after a delete -> same KID and "
               "public key (deterministic)\n", TARGETS[i].type, d1->type,
               (unsigned)d1->pubkey_len);
        ehem_key_details_free(d1);
        ehem_key_details_free(d2);
        assert_int_equal(ehem_key_delete(s->ctx, kid2), EHEM_OK);
        ehem_test_untrack(&s->reg, kid2);
    }
    ehem_zeroize(priv, sizeof priv);
}

/* -------------------------------------------------------------------------- */
/* Device refusals                                                            */
/* -------------------------------------------------------------------------- */

static void test_derive_refusals(void **state)
{
    dv_state *s = *state;
    char parent[EHEM_KID_HEX_SIZE], hpke[EHEM_KID_HEX_SIZE];
    char kid[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    ehem_key_derive_params p;

    create_key(s, "CURVE25519", NULL, parent);
    create_key(s, "CURVE25519", "HPKE", hpke);
    local_keypair(priv, pub);

    /* An HPKE-only parent has no ECDH flag: the IKM fails, 406. */
    p = derive_params(hpke, "SHA2-256", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    derive_refused(s, &p, EHEM_ERR_DEVICE, 406, "HPKE-only parent");

    /* A PQC target is not derivable: 400 after the IKM. */
    p = derive_params(parent, "MLKEM768", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    derive_refused(s, &p, EHEM_ERR_ARG, 400, "target MLKEM768");

    /* Mode HPKE with a symmetric target: 400 after the IKM. */
    p = derive_params(parent, "AES256", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.mode = "HPKE";
    derive_refused(s, &p, EHEM_ERR_ARG, 400, "mode HPKE with target AES256");

    /* No peer with a parent that is not an HMAC SHA2 key: 406. */
    p = derive_params(parent, "SHA2-256", label);
    derive_refused(s, &p, EHEM_ERR_DEVICE, 406,
                   "no peer, CURVE25519 parent");

    /* The same symmetric derive twice: the second is the stored KID — 409. */
    p = derive_params(parent, "AES128", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    derive_ok(s, &p, kid);
    ehem_test_label(label, sizeof label);
    derive_refused(s, &p, EHEM_ERR_STATE, 409, "AES128 derived twice");

    ehem_zeroize(priv, sizeof priv);
}

/* -------------------------------------------------------------------------- */
/* PROBE: the exact "keymgmt:derive" scope                                    */
/* -------------------------------------------------------------------------- */

static void test_exact_derive_scope_probe(void **state)
{
    dv_state *s = *state;
    char kid_dev[EHEM_KID_HEX_SIZE];
    char label[32], body[256];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    char pub_b64[64];
    ehem_json *root = NULL;
    ehem_rc rc;

    create_key(s, "CURVE25519", NULL, kid_dev);
    local_keypair(priv, pub);
    assert_int_not_equal(ehem_b64_std_encode(pub, sizeof pub, pub_b64,
                                             sizeof pub_b64), (size_t)-1);

    ehem_test_label(label, sizeof label);
    snprintf(body, sizeof body,
             "{\"kid\":\"%s\",\"label\":\"%s\",\"type\":\"AES128\","
             "\"pubkey\":\"%s\"}", kid_dev, label, pub_b64);
    rc = ehem_proto_request_json(s->ctx, EHEM_HTTP_POST, "/api/keymgmt/derive",
                                 body, "keymgmt:derive", EHEM_TLS_REQ_DEFAULT,
                                 &root);
    printf("[probe] exact scope keymgmt:derive: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    if (rc == EHEM_OK) {
        const char *k;
        if (ehem_json_get_string(root, "kid", &k)) {
            ehem_test_track(&s->reg, k);   /* clean the probe key up */
        }
        ehem_json_free(root);
    }
    /* Firmware 1.3.x accepts the exact keymgmt:derive or keymgmt:gen (OAS
     * 1.3.1 5174-5176); the SDK keeps keymgmt:gen (shared with create). */
    assert_int_equal(rc, EHEM_OK);
    ehem_zeroize(priv, sizeof priv);
}

/* -------------------------------------------------------------------------- */
/* The derive reply record (record_out, return_pubkey)                        */
/* -------------------------------------------------------------------------- */

static void test_derive_record_out(void **state)
{
    dv_state *s = *state;
    char parent[EHEM_KID_HEX_SIZE], kid[EHEM_KID_HEX_SIZE];
    char kid_sym[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    uint8_t okm[EHEM_X25519_KEYSIZE], want_pub[EHEM_X25519_KEYSIZE];
    ehem_key_details *rec = NULL;
    ehem_key_details *d = NULL;
    ehem_key_type_info ti;
    ehem_key_derive_params p;
    ehem_rc rc;

    create_key(s, "CURVE25519", NULL, parent);
    local_keypair(priv, pub);
    local_z(s, parent, priv, z);

    /* CURVE25519 target with return_pubkey: the record's public key is the
     * derived key's, equal to get's. */
    p = derive_params(parent, "CURVE25519", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.return_pubkey = 1;
    rc = ehem_key_derive(s->ctx, &p, kid, &rec);
    if (rc != EHEM_OK) {
        printf("derive CURVE25519 with record_out failed: rc=%s http=%ld "
               "detail=%s\n", ehem_rc_str(rc),
               ehem_last_error(s->ctx)->http_status,
               ehem_last_error(s->ctx)->message);
    }
    assert_int_equal(rc, EHEM_OK);
    ehem_test_track(&s->reg, kid);
    if (rec == NULL) {
        fail_msg("%s", "derive CURVE25519: no record (kid-only reply)");
    }
    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    printf("[probe] derive record: type \"%s\" (get \"%s\"), label %s, "
           "pubkey %u B\n", rec->type, d->type,
           rec->label != NULL ? rec->label : "(none)",
           (unsigned)rec->pubkey_len);
    assert_string_equal(rec->type, d->type);
    assert_int_equal(ehem_key_type_parse(rec->type, &ti), EHEM_OK);
    assert_int_equal(ti.family, EHEM_KEY_FAMILY_CURVE25519);
    assert_true((ti.roles & EHEM_KEY_ROLE_ATT) == 0);     /* never ATT */
    assert_non_null(rec->label);
    assert_string_equal(rec->label, label);
    assert_int_equal(rec->created, d->created);
    assert_int_equal(rec->updated, d->updated);
    assert_non_null(rec->pubkey);
    assert_int_equal((int)rec->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_non_null(d->pubkey);
    assert_memory_equal(rec->pubkey, d->pubkey, EHEM_X25519_KEYSIZE);
    if (local_okm(z, sizeof z, NULL, 0, "CURVE25519", okm, sizeof okm) == 0) {
        assert_int_equal(ehem_x25519_keypair_from_seed(okm, NULL, want_pub),
                         EHEM_OK);
        assert_memory_equal(rec->pubkey, want_pub, sizeof want_pub);
        printf("[probe] derive record pubkey == X25519(local HKDF output, 9) "
               "— MATCHES\n");
    }
    ehem_key_details_free(d);
    d = NULL;
    ehem_key_details_free(rec);
    rec = NULL;

    /* SHA2-256 target: the bare type, no public key (none requested). */
    p = derive_params(parent, "SHA2-256", label);
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    derive_ok_rec(s, &p, kid_sym, &rec);
    if (rec == NULL) {
        fail_msg("%s", "derive SHA2-256: no record (kid-only reply)");
    }
    printf("[probe] derive record: SHA2-256 target type \"%s\"\n", rec->type);
    assert_string_equal(rec->type, "SHA2-256");
    assert_null(rec->pubkey);
    assert_int_equal((int)rec->pubkey_len, 0);
    ehem_key_details_free(rec);

    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    ehem_zeroize(okm, sizeof okm);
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
        cmocka_unit_test_setup_teardown(test_hkdf_pipeline_byteexact, setup, teardown),
        cmocka_unit_test_setup_teardown(test_hmac_parent_byteexact, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ext_kid_peer_byteexact, setup, teardown),
        cmocka_unit_test_setup_teardown(test_curve25519_target, setup, teardown),
        cmocka_unit_test_setup_teardown(test_sha1_target, setup, teardown),
        cmocka_unit_test_setup_teardown(test_secp_targets_determinism, setup, teardown),
        cmocka_unit_test_setup_teardown(test_derive_refusals, setup, teardown),
        cmocka_unit_test_setup_teardown(test_exact_derive_scope_probe, setup, teardown),
        cmocka_unit_test_setup_teardown(test_derive_record_out, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

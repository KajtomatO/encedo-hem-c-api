/*
 * test_cipher_live.c — live cipher on firmware 1.3.x: AES-GCM / AES-CBC /
 * ChaCha20-Poly1305 round trips, the tamper / padding / wrong-aad
 * negatives, IV freshness, the exact mode-0 key-size rule, and the
 * byte-exact reproduction of the ECDH-derived keys (HKDF-SHA512, info
 * "encedo-encrypt:v1:<alg>:" ‖ hkdf_ctx, optional hkdf_salt) with a locally
 * known X25519 peer.
 *
 * verifies: REQ-OPS-006 (live: an EHEMTEST AES256 key — AES256-GCM ±aad and
 *           with a 256-byte aad gives a 12-byte iv, a 16-byte tag and a
 *           msg-length ciphertext, decrypts to the original, a flipped tag
 *           bit and a wrong aad → EHEM_ERR_DEVICE / 406, two encrypts →
 *           different IVs; AES256-CBC 40 → 48 bytes with a 16-byte iv and no
 *           tag, the 32nd byte's bit 0 flipped → 406 (padding), another iv →
 *           EHEM_OK with only the first block changed; CHACHA20-POLY1305
 *           round trip with a 12-byte nonce, flipped tag → 406; ECB refused
 *           locally; AES128-GCM on the AES256 key, AES256-GCM and ChaCha on an
 *           AES128 key → EHEM_ERR_ARG / 400, AES128-GCM on the AES128 key
 *           round-trips; mode 2: the device's AES256-GCM, AES128-CBC and
 *           ChaCha ciphertexts equal a local encryption under
 *           HKDF-SHA512(Z, hkdf_salt, label ‖ hkdf_ctx) with both inputs,
 *           neither, hkdf_ctx only and hkdf_salt only; a wrong hkdf_ctx or a
 *           missing salt → 406; a local 16-byte-IV GCM ciphertext decrypts on
 *           the device; an unknown kid → EHEM_ERR_NOT_FOUND / 404)
 *
 * Links the STATIC lib + internal headers (shim X25519) + the reference HKDF,
 * AES-GCM, AES-CBC and ChaCha20-Poly1305 of tests/support/crypto_ref (the
 * build's crypto library, either backend) — same exception as
 * test_ecdh_live. A primitive the backend lacks (CRYPTO_REF_UNSUPPORTED) is
 * skipped with a printed message. EHEMTEST hygiene per REQ-TEST-003.
 */
#include <stdarg.h>
#include <stdbool.h>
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
#include "crypto_shim.h"
#include "crypto_ref.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct cipher_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} cipher_state;

static int setup(void **state)
{
    cipher_state *s = calloc(1, sizeof *s);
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
    cipher_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static void create_key(cipher_state *s, const char *type, const char *mode,
                       char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_create_params p;
    char label[32];

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    p.mode = mode;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid), EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

/* `got` must be `want` with http_status `http` (0 = a local refusal). */
static void expect_rc(const cipher_state *s, ehem_rc got, ehem_rc want,
                      long http, const char *what)
{
    const ehem_error *e = ehem_last_error(s->ctx);
    if (got != want || e->http_status != http) {
        fail_msg("%s: rc=%s http=%ld, wanted %s http=%ld (%s)", what,
                 ehem_rc_str(got), e->http_status, ehem_rc_str(want), http,
                 e->message);
    }
    printf("  %s -> %s, http %ld\n", what, ehem_rc_str(got), e->http_status);
}

static const uint8_t PT[] = "ciphered by test_cipher_live on the HEM!";
#define PT_LEN (sizeof PT - 1)   /* 40 bytes — deliberately not a multiple */
static const uint8_t AAD[4] = { 'a', 'a', 'd', '!' };

/* -------------------------------------------------------------------------- */
/* GCM round trip + tamper negatives + IV freshness + aad 256 (AES256 key)     */
/* -------------------------------------------------------------------------- */

static void test_gcm_roundtrip_tamper_iv(void **state)
{
    cipher_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    ehem_ciphertext *c1 = NULL, *c2 = NULL, *c3 = NULL;
    ehem_plaintext *pt = NULL;
    static uint8_t aad256[EHEM_CIPHER_AAD_MAX];

    create_key(s, "AES256", NULL, kid);

    /* Round trip with aad: 12-byte IV, 16-byte tag, no padding. */
    assert_int_equal(ehem_encrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                                  PT, PT_LEN, AAD, sizeof AAD, NULL, &c1),
                     EHEM_OK);
    assert_int_equal((int)c1->iv_len, EHEM_CIPHER_GCM_IV_LEN);
    assert_int_equal((int)c1->tag_len, EHEM_CIPHER_TAG_LEN);
    assert_int_equal((int)c1->ciphertext_len, (int)PT_LEN);
    printf("  AES256-GCM: iv %d B, tag %d B, ciphertext %d B\n",
           (int)c1->iv_len, (int)c1->tag_len, (int)c1->ciphertext_len);

    assert_int_equal(ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                                  c1->ciphertext, c1->ciphertext_len,
                                  c1->iv, c1->iv_len, c1->tag, c1->tag_len,
                                  AAD, sizeof AAD, NULL, &pt), EHEM_OK);
    assert_int_equal((int)pt->plaintext_len, (int)PT_LEN);
    assert_memory_equal(pt->plaintext, PT, PT_LEN);
    ehem_plaintext_free(pt);
    pt = NULL;

    /* Flipped tag bit → 406 (OAS 6258). */
    c1->tag[3] ^= 0x01;
    expect_rc(s, ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                              c1->ciphertext, c1->ciphertext_len,
                              c1->iv, c1->iv_len, c1->tag, c1->tag_len,
                              AAD, sizeof AAD, NULL, &pt),
              EHEM_ERR_DEVICE, 406, "GCM flipped tag bit");
    c1->tag[3] ^= 0x01;

    /* Wrong aad → 406. */
    static const uint8_t wrong_aad[4] = { 'n', 'o', 'p', 'e' };
    expect_rc(s, ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                              c1->ciphertext, c1->ciphertext_len,
                              c1->iv, c1->iv_len, c1->tag, c1->tag_len,
                              wrong_aad, sizeof wrong_aad, NULL, &pt),
              EHEM_ERR_DEVICE, 406, "GCM wrong aad");

    /* Round trip without aad + IV freshness across two encrypts. */
    assert_int_equal(ehem_encrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                                  PT, PT_LEN, NULL, 0, NULL, &c2), EHEM_OK);
    assert_int_equal((int)c2->iv_len, EHEM_CIPHER_GCM_IV_LEN);
    assert_memory_not_equal(c1->iv, c2->iv, EHEM_CIPHER_GCM_IV_LEN);
    assert_int_equal(ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                                  c2->ciphertext, c2->ciphertext_len,
                                  c2->iv, c2->iv_len, c2->tag, c2->tag_len,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    assert_memory_equal(pt->plaintext, PT, PT_LEN);
    ehem_plaintext_free(pt);
    pt = NULL;

    /* aad at the 1.3.x limit (256 B; was 16 on 1.2.2). */
    for (size_t i = 0; i < sizeof aad256; i++) {
        aad256[i] = (uint8_t)i;
    }
    assert_int_equal(ehem_encrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                                  PT, PT_LEN, aad256, sizeof aad256, NULL,
                                  &c3), EHEM_OK);
    assert_int_equal((int)c3->iv_len, EHEM_CIPHER_GCM_IV_LEN);
    assert_int_equal((int)c3->tag_len, EHEM_CIPHER_TAG_LEN);
    assert_int_equal(ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                                  c3->ciphertext, c3->ciphertext_len,
                                  c3->iv, c3->iv_len, c3->tag, c3->tag_len,
                                  aad256, sizeof aad256, NULL, &pt), EHEM_OK);
    assert_memory_equal(pt->plaintext, PT, PT_LEN);
    ehem_plaintext_free(pt);
    pt = NULL;
    aad256[255] ^= 0x80;   /* the last aad byte counts */
    expect_rc(s, ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                              c3->ciphertext, c3->ciphertext_len,
                              c3->iv, c3->iv_len, c3->tag, c3->tag_len,
                              aad256, sizeof aad256, NULL, &pt),
              EHEM_ERR_DEVICE, 406, "GCM 256-byte aad, last byte changed");

    ehem_ciphertext_free(c1);
    ehem_ciphertext_free(c2);
    ehem_ciphertext_free(c3);
}

/* -------------------------------------------------------------------------- */
/* CBC (padding, no integrity), ChaCha20-Poly1305, ECB, the exact key size     */
/* -------------------------------------------------------------------------- */

static void test_cbc_ecb_and_width_quirk(void **state)
{
    cipher_state *s = *state;
    char kid256[EHEM_KID_HEX_SIZE], kid128[EHEM_KID_HEX_SIZE];
    ehem_ciphertext *ct = NULL;
    ehem_plaintext *pt = NULL;
    uint8_t buf[64];
    uint8_t iv2[EHEM_CIPHER_CBC_IV_LEN];
    size_t i;

    create_key(s, "AES256", NULL, kid256);

    /* ECB is compiled out of 1.3.x: refused locally (http 0 — no request;
     * the device's own answer is 400, baseline 2026-11-26). */
    expect_rc(s, ehem_encrypt(s->ctx, kid256, "AES256-ECB", PT, 32, NULL, 0,
                              NULL, &ct),
              EHEM_ERR_ARG, 0, "AES256-ECB (local)");
    assert_null(ct);

    /* CBC: 40-byte msg → padded to 48 by the device; 16-byte iv, no tag. */
    assert_int_equal(ehem_encrypt(s->ctx, kid256, EHEM_CIPHER_ALG_AES256_CBC,
                                  PT, PT_LEN, NULL, 0, NULL, &ct), EHEM_OK);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_CBC_IV_LEN);
    assert_int_equal((int)ct->tag_len, 0);
    assert_int_equal((int)ct->ciphertext_len, 48);
    assert_int_equal(ehem_decrypt(s->ctx, kid256, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, NULL, 0, NULL, 0,
                                  NULL, &pt), EHEM_OK);
    assert_int_equal((int)pt->plaintext_len, (int)PT_LEN);
    assert_memory_equal(pt->plaintext, PT, PT_LEN);
    ehem_plaintext_free(pt);
    pt = NULL;

    /* Bit 0 of the 32nd byte (the last of block 2) flips the last plaintext
     * byte — the pad byte 0x08 becomes 0x09 — so the PKCS#7 check fails:
     * 406, output zeroed (OAS 6151-6152). */
    memcpy(buf, ct->ciphertext, 48);
    buf[31] ^= 0x01;
    expect_rc(s, ehem_decrypt(s->ctx, kid256, EHEM_CIPHER_ALG_AES256_CBC,
                              buf, 48, ct->iv, ct->iv_len, NULL, 0, NULL, 0,
                              NULL, &pt),
              EHEM_ERR_DEVICE, 406, "CBC padding broken");
    assert_null(pt);

    /* No integrity: another iv decrypts with EHEM_OK and changes only the
     * first block, P1' = P1 ^ iv ^ iv2 (OAS 6152-6155). */
    for (i = 0; i < sizeof iv2; i++) {
        iv2[i] = (uint8_t)(ct->iv[i] ^ 0x5a);
    }
    assert_int_equal(ehem_decrypt(s->ctx, kid256, EHEM_CIPHER_ALG_AES256_CBC,
                                  ct->ciphertext, ct->ciphertext_len,
                                  iv2, sizeof iv2, NULL, 0, NULL, 0, NULL,
                                  &pt), EHEM_OK);
    assert_int_equal((int)pt->plaintext_len, (int)PT_LEN);
    for (i = 0; i < 16; i++) {
        assert_int_equal(pt->plaintext[i], (uint8_t)(PT[i] ^ 0x5a));
    }
    assert_memory_equal(pt->plaintext + 16, PT + 16, PT_LEN - 16);
    printf("  CBC under another iv -> EHEM_OK, block 1 changed, blocks 2-3 "
           "intact\n");
    ehem_plaintext_free(pt);
    pt = NULL;
    ehem_ciphertext_free(ct);
    ct = NULL;

    /* ChaCha20-Poly1305 on the AES256 key (mode 0): 12-byte nonce, tag. */
    assert_int_equal(ehem_encrypt(s->ctx, kid256,
                                  EHEM_CIPHER_ALG_CHACHA20_POLY1305,
                                  PT, PT_LEN, AAD, sizeof AAD, NULL, &ct),
                     EHEM_OK);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_CHACHA_NONCE_LEN);
    assert_int_equal((int)ct->tag_len, EHEM_CIPHER_TAG_LEN);
    assert_int_equal((int)ct->ciphertext_len, (int)PT_LEN);
    printf("  CHACHA20-POLY1305: nonce %d B, tag %d B, ciphertext %d B\n",
           (int)ct->iv_len, (int)ct->tag_len, (int)ct->ciphertext_len);
    assert_int_equal(ehem_decrypt(s->ctx, kid256,
                                  EHEM_CIPHER_ALG_CHACHA20_POLY1305,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, ct->tag, ct->tag_len,
                                  AAD, sizeof AAD, NULL, &pt), EHEM_OK);
    assert_memory_equal(pt->plaintext, PT, PT_LEN);
    ehem_plaintext_free(pt);
    pt = NULL;
    ct->tag[0] ^= 0x01;
    expect_rc(s, ehem_decrypt(s->ctx, kid256,
                              EHEM_CIPHER_ALG_CHACHA20_POLY1305,
                              ct->ciphertext, ct->ciphertext_len,
                              ct->iv, ct->iv_len, ct->tag, ct->tag_len,
                              AAD, sizeof AAD, NULL, &pt),
              EHEM_ERR_DEVICE, 406, "ChaCha20-Poly1305 flipped tag bit");
    ehem_ciphertext_free(ct);
    ct = NULL;

    /* The exact key size (OAS 497-499, 11704-11709; baseline N3): the 1.2.2
     * truncation of a larger stored key is gone. */
    expect_rc(s, ehem_encrypt(s->ctx, kid256, EHEM_CIPHER_ALG_AES128_GCM,
                              PT, PT_LEN, NULL, 0, NULL, &ct),
              EHEM_ERR_ARG, 400, "AES128-GCM on an AES256 key");
    assert_null(ct);

    create_key(s, "AES128", NULL, kid128);
    expect_rc(s, ehem_encrypt(s->ctx, kid128, EHEM_CIPHER_ALG_AES256_GCM,
                              PT, PT_LEN, NULL, 0, NULL, &ct),
              EHEM_ERR_ARG, 400, "AES256-GCM on an AES128 key");
    expect_rc(s, ehem_encrypt(s->ctx, kid128,
                              EHEM_CIPHER_ALG_CHACHA20_POLY1305,
                              PT, PT_LEN, NULL, 0, NULL, &ct),
              EHEM_ERR_ARG, 400, "CHACHA20-POLY1305 on an AES128 key");
    assert_null(ct);
    assert_int_equal(ehem_encrypt(s->ctx, kid128, EHEM_CIPHER_ALG_AES128_GCM,
                                  PT, PT_LEN, NULL, 0, NULL, &ct), EHEM_OK);
    assert_int_equal((int)ct->iv_len, EHEM_CIPHER_GCM_IV_LEN);
    assert_int_equal(ehem_decrypt(s->ctx, kid128, EHEM_CIPHER_ALG_AES128_GCM,
                                  ct->ciphertext, ct->ciphertext_len,
                                  ct->iv, ct->iv_len, ct->tag, ct->tag_len,
                                  NULL, 0, NULL, &pt), EHEM_OK);
    assert_memory_equal(pt->plaintext, PT, PT_LEN);
    ehem_plaintext_free(pt);
    pt = NULL;
    ehem_ciphertext_free(ct);
    ct = NULL;

    /* ehem_random (REQ-OPS-002, replaced in STEP-M14-200) still harvests the
     * AES128-CBC IV — on an AES128 key under the exact-size rule. */
    assert_int_equal(ehem_random(s->ctx, kid128, buf, 20), EHEM_OK);

    /* A kid the device does not hold → 404 → NOT_FOUND (OAS 6105-6108). */
    assert_int_equal(ehem_key_delete(s->ctx, kid128), EHEM_OK);
    ehem_test_untrack(&s->reg, kid128);
    expect_rc(s, ehem_encrypt(s->ctx, kid128, EHEM_CIPHER_ALG_AES128_GCM,
                              PT, PT_LEN, NULL, 0, NULL, &ct),
              EHEM_ERR_NOT_FOUND, 404, "encrypt with a deleted kid");
    assert_null(ct);
}

/* -------------------------------------------------------------------------- */
/* Mode 2: the derived key reproduced byte for byte (HKDF-SHA512)              */
/* -------------------------------------------------------------------------- */

typedef enum { M_CBC, M_GCM, M_CHACHA } live_mode;

/* local_matches() outcomes — distinct from CRYPTO_REF_UNSUPPORTED (1). */
typedef enum {
    LOCAL_DIFFERS = 0,
    LOCAL_MATCHES = 2,
    LOCAL_SKIPPED = 3
} local_result;

/* The local twin of the device's derived-mode encryption of PT under
 * `dev`'s IV: key = HKDF-<hash>(Z, salt, label ‖ hkdf_ctx, key_len) — the
 * device's is HKDF-SHA512.
 * LOCAL_MATCHES when ciphertext (and tag) equal the device's, LOCAL_DIFFERS
 * when not, LOCAL_SKIPPED (printed) when the backend answers
 * CRYPTO_REF_UNSUPPORTED for a primitive. */
static local_result local_matches(ref_hash hash,
                                  const uint8_t z[EHEM_X25519_KEYSIZE],
                                  const char *alg, live_mode mode,
                                  size_t key_len, const ehem_derive_args *d,
                                  const ehem_ciphertext *dev)
{
    uint8_t info[48 + EHEM_HKDF_CTX_MAX];
    uint8_t key[32];
    uint8_t ct[PT_LEN + 16];
    uint8_t tag[16];
    size_t info_len;
    size_t ct_len = 0;
    char label[48];
    int rc;

    /* The label: "encedo-encrypt:v1:" + the alg in lower case + ":". */
    info_len = (size_t)snprintf(label, sizeof label, "encedo-encrypt:v1:");
    for (const char *p = alg; *p != '\0'; p++) {
        char c = *p;
        label[info_len++] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    label[info_len++] = ':';
    memcpy(info, label, info_len);
    if (d->hkdf_ctx_len > 0) {
        memcpy(info + info_len, d->hkdf_ctx, d->hkdf_ctx_len);
        info_len += d->hkdf_ctx_len;
    }

    rc = ref_hkdf(hash, z, EHEM_X25519_KEYSIZE, d->hkdf_salt,
                  d->hkdf_salt_len, info, info_len, key, key_len);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-006 SKIP: the %s backend has no HKDF-SHA512 — the "
               "%s cross-check is left out\n", ref_backend(), alg);
        return LOCAL_SKIPPED;
    }
    assert_int_equal(rc, 0);

    switch (mode) {
    case M_GCM:
        rc = ref_aes_gcm_encrypt(key, key_len, dev->iv, dev->iv_len, PT,
                                 PT_LEN, NULL, 0, ct, tag, sizeof tag);
        ct_len = PT_LEN;
        break;
    case M_CBC:
        rc = ref_aes_cbc_encrypt(key, key_len, dev->iv, PT, PT_LEN, ct,
                                 sizeof ct, &ct_len);
        break;
    default:
        rc = ref_chacha20_poly1305_encrypt(key, dev->iv, PT, PT_LEN, NULL, 0,
                                           ct, tag);
        ct_len = PT_LEN;
        break;
    }
    ehem_zeroize(key, sizeof key);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-006 SKIP: the %s backend has no %s — the %s "
               "cross-check is left out\n", ref_backend(),
               mode == M_CHACHA ? "ChaCha20-Poly1305" : "AES mode", alg);
        return LOCAL_SKIPPED;
    }
    assert_int_equal(rc, 0);
    if (dev->ciphertext_len != ct_len ||
        memcmp(ct, dev->ciphertext, ct_len) != 0) {
        return LOCAL_DIFFERS;
    }
    if (mode != M_CBC &&
        (dev->tag_len != 16 || memcmp(tag, dev->tag, 16) != 0)) {
        return LOCAL_DIFFERS;
    }
    return LOCAL_MATCHES;
}

static void test_derived_hkdf_info_probe(void **state)
{
    cipher_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    static const uint8_t seed[EHEM_X25519_KEYSIZE] = {
        0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
        0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
    };
    static const uint8_t ctx1[4] = { 'c', 't', 'x', '1' };
    static const uint8_t ctx2[4] = { 'c', 't', 'x', '2' };
    static const uint8_t salt[9] = { 's', 'a', 'l', 't', '-', 'v', 'a', 'l',
                                     '1' };
    static const uint8_t encedo6[6] = { 'e', 'n', 'c', 'e', 'd', 'o' };
    static const struct {
        const char *alg;
        live_mode mode;
        size_t key_len;
    } algs[] = {
        { EHEM_CIPHER_ALG_AES256_GCM, M_GCM, 32 },
        { EHEM_CIPHER_ALG_AES128_CBC, M_CBC, 16 },
        { EHEM_CIPHER_ALG_CHACHA20_POLY1305, M_CHACHA, 32 },
        { EHEM_CIPHER_ALG_AES192_GCM, M_GCM, 24 },
    };
    static const struct {
        const char *name;
        const uint8_t *hctx;
        size_t hctx_len;
        const uint8_t *salt;
        size_t salt_len;
    } variants[] = {
        { "hkdf_ctx + hkdf_salt", ctx1, sizeof ctx1, salt, sizeof salt },
        { "neither", NULL, 0, NULL, 0 },
        { "hkdf_ctx only", ctx1, sizeof ctx1, NULL, 0 },
        { "hkdf_salt only", NULL, 0, salt, sizeof salt },
    };
    uint8_t local_priv[EHEM_X25519_KEYSIZE];
    uint8_t local_pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    ehem_key_details *kd = NULL;
    ehem_ciphertext *dev = NULL;
    ehem_plaintext *pt = NULL;
    ehem_derive_args d;
    size_t a, v;
    local_result m;

    create_key(s, "CURVE25519", NULL, kid);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, local_priv,
                                                   local_pub), EHEM_OK);
    assert_int_equal(ehem_key_get(s->ctx, kid, &kd), EHEM_OK);
    assert_int_equal((int)kd->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_int_equal(ehem_x25519_shared(local_priv, kd->pubkey, z), EHEM_OK);

    for (a = 0; a < sizeof algs / sizeof algs[0]; a++) {
        for (v = 0; v < sizeof variants / sizeof variants[0]; v++) {
            if (algs[a].key_len == 24 && v > 0) {
                continue;   /* AES192: the 24-byte L once is enough */
            }
            memset(&d, 0, sizeof d);
            d.pubkey = local_pub;
            d.pubkey_len = sizeof local_pub;
            d.hkdf_ctx = variants[v].hctx;
            d.hkdf_ctx_len = variants[v].hctx_len;
            d.hkdf_salt = variants[v].salt;
            d.hkdf_salt_len = variants[v].salt_len;
            assert_int_equal(ehem_encrypt(s->ctx, kid, algs[a].alg, PT,
                                          PT_LEN, NULL, 0, &d, &dev),
                             EHEM_OK);
            m = local_matches(REF_SHA512, z, algs[a].alg, algs[a].mode,
                              algs[a].key_len, &d, dev);
            if (m != LOCAL_SKIPPED) {
                printf("REQ-OPS-006 PROBE: %s, %s: HKDF-SHA512 "
                       "\"encedo-encrypt:v1:<alg>:\" %s (%s)\n", algs[a].alg,
                       variants[v].name,
                       m == LOCAL_MATCHES ? "MATCHES" : "DIFFERS",
                       ref_backend());
                if (m != LOCAL_MATCHES) {
                    fail_msg("%s / %s: the device's derived ciphertext is "
                             "not the local HKDF-SHA512 one", algs[a].alg,
                             variants[v].name);
                }
            }
            if (v == 0 && m == LOCAL_MATCHES) {
                /* Negative control: the same inputs under HKDF-SHA256 (the
                 * 1.2.2 hash) must not reproduce it — the check
                 * discriminates. */
                assert_int_equal(local_matches(REF_SHA256, z, algs[a].alg,
                                               algs[a].mode, algs[a].key_len,
                                               &d, dev), LOCAL_DIFFERS);
            }
            if (v == 0) {
                /* The device decrypts its own derived ciphertext — the
                 * struct's iv / tag passed as they are, CBC included
                 * (tag_len 0). */
                assert_int_equal(ehem_decrypt(s->ctx, kid, algs[a].alg,
                                              dev->ciphertext,
                                              dev->ciphertext_len, dev->iv,
                                              dev->iv_len, dev->tag,
                                              dev->tag_len, NULL, 0, &d,
                                              &pt), EHEM_OK);
                assert_memory_equal(pt->plaintext, PT, PT_LEN);
                ehem_plaintext_free(pt);
                pt = NULL;
            }
            ehem_ciphertext_free(dev);
            dev = NULL;
        }
    }

    /* "encedo" (6 B) is not the reserved prefix: the device takes it. */
    memset(&d, 0, sizeof d);
    d.pubkey = local_pub;
    d.pubkey_len = sizeof local_pub;
    d.hkdf_ctx = encedo6;
    d.hkdf_ctx_len = sizeof encedo6;
    assert_int_equal(ehem_encrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM, PT,
                                  PT_LEN, NULL, 0, &d, &dev), EHEM_OK);
    m = local_matches(REF_SHA512, z, EHEM_CIPHER_ALG_AES256_GCM, M_GCM, 32,
                      &d, dev);
    assert_true(m == LOCAL_MATCHES || m == LOCAL_SKIPPED);
    printf("  hkdf_ctx \"encedo\" (6 B) accepted by the device%s\n",
           m == LOCAL_MATCHES ? ", local HKDF-SHA512 key MATCHES" : "");
    ehem_ciphertext_free(dev);
    dev = NULL;

    /* Regression for the 1.x silent drop of `ctx`: the ciphertext decrypts
     * with its own hkdf_ctx and salt only. */
    memset(&d, 0, sizeof d);
    d.pubkey = local_pub;
    d.pubkey_len = sizeof local_pub;
    d.hkdf_ctx = ctx1;
    d.hkdf_ctx_len = sizeof ctx1;
    d.hkdf_salt = salt;
    d.hkdf_salt_len = sizeof salt;
    assert_int_equal(ehem_encrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM, PT,
                                  PT_LEN, NULL, 0, &d, &dev), EHEM_OK);
    assert_int_equal(ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                                  dev->ciphertext, dev->ciphertext_len,
                                  dev->iv, dev->iv_len, dev->tag,
                                  dev->tag_len, NULL, 0, &d, &pt), EHEM_OK);
    assert_memory_equal(pt->plaintext, PT, PT_LEN);
    ehem_plaintext_free(pt);
    pt = NULL;
    d.hkdf_ctx = ctx2;
    expect_rc(s, ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                              dev->ciphertext, dev->ciphertext_len,
                              dev->iv, dev->iv_len, dev->tag, dev->tag_len,
                              NULL, 0, &d, &pt),
              EHEM_ERR_DEVICE, 406, "derived GCM, another hkdf_ctx");
    d.hkdf_ctx = ctx1;
    d.hkdf_salt = NULL;
    d.hkdf_salt_len = 0;
    expect_rc(s, ehem_decrypt(s->ctx, kid, EHEM_CIPHER_ALG_AES256_GCM,
                              dev->ciphertext, dev->ciphertext_len,
                              dev->iv, dev->iv_len, dev->tag, dev->tag_len,
                              NULL, 0, &d, &pt),
              EHEM_ERR_DEVICE, 406, "derived GCM, hkdf_salt left out");
    assert_null(pt);
    ehem_ciphertext_free(dev);
    dev = NULL;

    /* Legacy IV: a ciphertext made locally under the mode-2 key with a
     * 16-byte GCM IV (firmware before 1.3.x, other implementations) decrypts
     * on the device (OAS 12108-12115). */
    {
        static const uint8_t iv16[16] = {
            0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
            0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        };
        static const char label[] = "encedo-encrypt:v1:aes256-gcm:";
        uint8_t info[sizeof label - 1 + sizeof ctx1];
        uint8_t key[32];
        uint8_t ct[PT_LEN];
        uint8_t tag[16];
        int rc;

        memcpy(info, label, sizeof label - 1);
        memcpy(info + sizeof label - 1, ctx1, sizeof ctx1);
        d.hkdf_salt = salt;
        d.hkdf_salt_len = sizeof salt;
        rc = ref_hkdf(REF_SHA512, z, sizeof z, salt, sizeof salt, info,
                      sizeof info, key, sizeof key);
        if (rc == CRYPTO_REF_UNSUPPORTED) {
            printf("REQ-OPS-006 SKIP: the %s backend has no HKDF-SHA512 — "
                   "the legacy-IV leg is left out\n", ref_backend());
        } else {
            assert_int_equal(rc, 0);
            assert_int_equal(ref_aes_gcm_encrypt(key, sizeof key, iv16,
                                                 sizeof iv16, PT, PT_LEN,
                                                 NULL, 0, ct, tag,
                                                 sizeof tag), 0);
            assert_int_equal(ehem_decrypt(s->ctx, kid,
                                          EHEM_CIPHER_ALG_AES256_GCM, ct,
                                          sizeof ct, iv16, sizeof iv16, tag,
                                          sizeof tag, NULL, 0, &d, &pt),
                             EHEM_OK);
            assert_memory_equal(pt->plaintext, PT, PT_LEN);
            printf("  local AES256-GCM with a 16-byte IV under the derived "
                   "key -> device decrypt EHEM_OK\n");
            ehem_plaintext_free(pt);
            pt = NULL;
        }
        ehem_zeroize(key, sizeof key);
    }

    ehem_key_details_free(kd);
    ehem_zeroize(local_priv, sizeof local_priv);
    ehem_zeroize(z, sizeof z);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_gcm_roundtrip_tamper_iv),
        cmocka_unit_test(test_cbc_ecb_and_width_quirk),
        cmocka_unit_test(test_derived_hkdf_info_probe),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

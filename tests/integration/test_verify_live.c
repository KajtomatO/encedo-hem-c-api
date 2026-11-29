/*
 * test_verify_live.c — live device-side signature verification: sign with an
 * EHEMTEST key via ehem_sign, verify via ehem_verify, then prove the negative
 * paths fail closed on firmware 1.3.x — a tampered signature, a wrong message
 * and a wrong-length signature are the device's {"verified": false} →
 * EHEM_ERR_VERIFY_FAILED, and an unknown kid is the device's 404.
 *
 * verifies: REQ-OPS-003 (live: Ed25519 sign → device verify EHEM_OK; one
 *           flipped signature bit → EHEM_ERR_VERIFY_FAILED, http_status
 *           200; truncated msg → EHEM_ERR_VERIFY_FAILED, 200; a 63-byte
 *           Ed25519 signature → EHEM_ERR_VERIFY_FAILED; a kid the device
 *           does not hold → EHEM_ERR_NOT_FOUND, http_status 404. ECDSA
 *           (raw r || s, decision D6): a P-256 SHA256WithECDSA signature of
 *           64 bytes → EHEM_OK; one flipped bit → EHEM_ERR_VERIFY_FAILED;
 *           cut to 63 bytes, the DER encoding of the same signature and a
 *           72-byte value → EHEM_ERR_ARG, http_status 400. Prehash: an
 *           ECDSA signature over SHA-256(msg) verifies with ECDSA + the
 *           digest and with SHA256WithECDSA + msg, and a SHA256WithECDSA
 *           signature with ECDSA + the digest. The per-KID token count is
 *           pinned by the unit suite)
 *
 * PUBLIC API only (ehem_add_integration_test: the static SDK target, public
 * headers only). Skips (exit 77) without EHEM_TEST_URL/PASSPHRASE. EHEMTEST
 * key hygiene per REQ-TEST-003 (tracked cleanup, pass-or-fail), like
 * test_keymgmt_mutate_live.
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
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct verify_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} verify_state;

static int setup(void **state)
{
    verify_state *s = calloc(1, sizeof *s);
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
    verify_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static const uint8_t MSG[] = "verified by test_verify_live via the Encedo HEM";
#define MSG_LEN (sizeof MSG - 1)

/* SHA-256(MSG), precomputed (`printf %s '<MSG>' | sha256sum`) so this test
 * stays public-API only. The device cross-checks it: a prehash signature
 * over this digest verifies with SHA256WithECDSA over MSG only if the
 * digest is right. Change it together with MSG. */
static const uint8_t MSG_SHA256[32] = {
    0xaa, 0x4c, 0xcc, 0x15, 0x8e, 0x3f, 0x88, 0xc0,
    0x28, 0x5c, 0xa2, 0x22, 0x1c, 0x9e, 0x2b, 0x93,
    0x7f, 0xe7, 0x47, 0xf1, 0xd5, 0xf0, 0xf5, 0x25,
    0x28, 0xfc, 0x34, 0x12, 0xc8, 0xcd, 0xeb, 0x1d,
};

/* One ehem_verify of the Ed25519 key, the outcome printed for the record. */
static ehem_rc verify_ed25519(verify_state *s, const char *kid,
                              const char *what, size_t msg_len,
                              const uint8_t *sig, size_t sig_len)
{
    ehem_rc rc = ehem_verify(s->ctx, kid, EHEM_SIGN_ALG_ED25519,
                             MSG, msg_len, NULL, 0, sig, sig_len);
    printf("[test_verify_live] %s: rc=%s http=%ld (%s)\n", what,
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    return rc;
}

static void test_sign_then_device_verify(void **state)
{
    verify_state *s = *state;
    ehem_key_create_params p;
    char kid[EHEM_KID_HEX_SIZE];
    char label[32];
    ehem_signature *sig = NULL;

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "ED25519";
    p.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    assert_int_equal(ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_ED25519,
                               MSG, MSG_LEN, NULL, 0, 0, &sig), EHEM_OK);
    assert_non_null(sig);
    assert_int_equal((int)sig->sig_len, 64);

    /* The device confirms its own signature: {"verified": true}. */
    assert_int_equal(verify_ed25519(s, kid, "own signature", MSG_LEN,
                                    sig->sig, sig->sig_len), EHEM_OK);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);

    /* One flipped bit → {"verified": false} → VERIFY_FAILED, 200
     * (REQ-OPS-003; under 1.x this read EHEM_OK on fw 1.3.1). */
    sig->sig[10] ^= 0x01;
    assert_int_equal(verify_ed25519(s, kid, "one flipped bit", MSG_LEN,
                                    sig->sig, sig->sig_len),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(s->ctx)->message,
                           "signature not valid"));
    sig->sig[10] ^= 0x01;

    /* Right signature, wrong (truncated) message → false as well. */
    assert_int_equal(verify_ed25519(s, kid, "truncated message", MSG_LEN - 1,
                                    sig->sig, sig->sig_len),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);

    /* A wrong EdDSA length is a `false`, not a 400 (OAS 11984-11985). */
    assert_int_equal(verify_ed25519(s, kid, "63-byte signature", MSG_LEN,
                                    sig->sig, 63),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);

    /* The intact signature still verifies after the negatives. */
    assert_int_equal(verify_ed25519(s, kid, "own signature again", MSG_LEN,
                                    sig->sig, sig->sig_len), EHEM_OK);

    /* A kid the device does not hold → 404 → NOT_FOUND (OAS 5960-5963):
     * delete the key, then verify its signature by the same kid. */
    assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
    ehem_test_untrack(&s->reg, kid);
    assert_int_equal(verify_ed25519(s, kid, "deleted kid", MSG_LEN,
                                    sig->sig, sig->sig_len),
                     EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);

    ehem_signature_free(sig);
}

/* One ehem_verify with an explicit alg / message, printed for the record. */
static ehem_rc verify_with(verify_state *s, const char *kid, const char *alg,
                           const char *what, const uint8_t *msg,
                           size_t msg_len, const uint8_t *sig, size_t sig_len)
{
    ehem_rc rc = ehem_verify(s->ctx, kid, alg, msg, msg_len, NULL, 0,
                             sig, sig_len);
    printf("[test_verify_live] %s: rc=%s http=%ld (%s)\n", what,
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    return rc;
}

/* The DER ECDSA-Sig-Value of a raw P-256 r || s (the 1.x wire form): two
 * INTEGERs, leading zeros stripped, a 0x00 pad when the top bit is set.
 * Returns the length (at most 72). */
static size_t p256_raw_to_der(const uint8_t raw[64], uint8_t der[72])
{
    size_t n = 2;
    for (int h = 0; h < 2; h++) {
        const uint8_t *v = raw + 32 * h;
        size_t len = 32;
        while (len > 1 && v[0] == 0) {
            v++;
            len--;
        }
        der[n++] = 0x02;
        der[n++] = (uint8_t)(len + ((v[0] & 0x80) ? 1 : 0));
        if (v[0] & 0x80) {
            der[n++] = 0x00;
        }
        memcpy(der + n, v, len);
        n += len;
    }
    der[0] = 0x30;
    der[1] = (uint8_t)(n - 2);
    return n;
}

/* ECDSA on firmware 1.3.x: raw r || s of exactly 2 x the curve size in,
 * any other length (DER included) the device's 400; prehash both ways. */
static void test_ecdsa_p256_device_verify(void **state)
{
    verify_state *s = *state;
    ehem_key_create_params p;
    char kid[EHEM_KID_HEX_SIZE];
    char label[32];
    ehem_signature *sig = NULL;
    ehem_signature *ph = NULL;
    uint8_t der[72];
    uint8_t long72[72];
    size_t der_len;

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "SECP256R1";
    p.label = label;
    p.mode = "ExDSA";       /* no mode = no usage flag on 1.3.1 (OAS 4743) */
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    assert_int_equal(ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_SHA256_ECDSA,
                               MSG, MSG_LEN, NULL, 0, 0, &sig), EHEM_OK);
    assert_non_null(sig);
    assert_int_equal((int)sig->sig_len, 64);

    /* Round trip: the device's own raw signature is valid. */
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA,
                                 "P-256 own signature", MSG, MSG_LEN,
                                 sig->sig, sig->sig_len), EHEM_OK);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);

    /* One flipped bit (in s) → verified:false. */
    sig->sig[40] ^= 0x01;
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA,
                                 "P-256 one flipped bit", MSG, MSG_LEN,
                                 sig->sig, sig->sig_len),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);
    sig->sig[40] ^= 0x01;

    /* Not 2 x 32 bytes → the device's 400 (OAS 5950, 11982-11985): cut to
     * 63, the DER encoding of this very signature (the 1.x form), and any
     * 72-byte value (the DER maximum's length). */
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA,
                                 "P-256 cut to 63 bytes", MSG, MSG_LEN,
                                 sig->sig, 63), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    der_len = p256_raw_to_der(sig->sig, der);
    printf("[test_verify_live] DER of the signature: %d bytes\n",
           (int)der_len);
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA,
                                 "P-256 DER-encoded", MSG, MSG_LEN,
                                 der, der_len), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    memcpy(long72, sig->sig, 64);
    memset(long72 + 64, 0x00, 8);
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA,
                                 "P-256 72-byte value", MSG, MSG_LEN,
                                 long72, sizeof long72), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);

    /* Prehash (EHEM_SIGN_ALG_ECDSA, msg = SHA-256(MSG)): the signature
     * verifies with the digest and the prehashed alg, and with the full
     * message and SHA256WithECDSA — and the full-message signature verifies
     * the prehashed way too. */
    assert_int_equal(ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_ECDSA, MSG_SHA256,
                               sizeof MSG_SHA256, NULL, 0, 0, &ph), EHEM_OK);
    assert_non_null(ph);
    assert_int_equal((int)ph->sig_len, 64);
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_ECDSA,
                                 "prehash: ECDSA + digest", MSG_SHA256,
                                 sizeof MSG_SHA256, ph->sig, ph->sig_len),
                     EHEM_OK);
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA,
                                 "prehash: SHA256WithECDSA + msg", MSG,
                                 MSG_LEN, ph->sig, ph->sig_len), EHEM_OK);
    assert_int_equal(verify_with(s, kid, EHEM_SIGN_ALG_ECDSA,
                                 "full-message signature: ECDSA + digest",
                                 MSG_SHA256, sizeof MSG_SHA256,
                                 sig->sig, sig->sig_len), EHEM_OK);

    ehem_signature_free(ph);
    ehem_signature_free(sig);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_sign_then_device_verify),
        cmocka_unit_test(test_ecdsa_p256_device_verify),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

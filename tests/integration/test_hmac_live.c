/*
 * test_hmac_live.c — live HMAC: direct-mode round-trips on HMAC keys, the
 * tamper negative, the mode-0 refusals of non-HMAC keys, and the
 * REQ-OPS-005 derived-key probe that settles the doc/firmware HKDF conflict
 * with a locally-known ECDH secret.
 *
 * verifies: REQ-OPS-005 (live: SHA2-256 HMAC key hash→verify EHEM_OK, one
 *           flipped mac bit → {"verified": false} → EHEM_ERR_VERIFY_FAILED,
 *           http_status 200; SHA3-384 key round-trips with a 48-byte MAC;
 *           mode 0: hmac/verify on an AES256 key and on an unknown kid →
 *           EHEM_ERR_NOT_FOUND / 404, on an ED25519 key never EHEM_OK
 *           [OAS: VERIFY_FAILED / 200; the virtual HEM: NOT_FOUND / 404 —
 *           recorded, STEP-M14-310 settles it], hmac/hash on the AES256 key
 *           and on an unknown kid → EHEM_ERR_DEVICE / 406; derived
 *           mode via pubkey with a local shim X25519 keypair — the device MAC
 *           byte-matches local HMAC-SHA256 keyed with the RAW ECDH secret
 *           [no HKDF] and its derived verify → EHEM_OK; mode 0 on an
 *           EHEMTEST SHA1 key — the OTP seed, OAS 1.3.1 11733-11736 —
 *           hmac/hash → EHEM_ERR_DEVICE / 406 and hmac/verify →
 *           EHEM_ERR_NOT_FOUND / 404, OAS 5491-5494)
 *
 * Links the STATIC lib + internal headers (via ehem_test_support) for the
 * crypto-shim X25519/HMAC — same exception as test_ecdh_live. EHEMTEST key
 * hygiene per REQ-TEST-003.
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
#include "crypto_shim.h"      /* internal: local X25519 + HMAC-SHA256 */
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct hmac_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} hmac_state;

static int setup(void **state)
{
    hmac_state *s = calloc(1, sizeof *s);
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
    hmac_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static void create_key(hmac_state *s, const char *type, const char *mode,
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

static const uint8_t MSG[] = "mac'd by test_hmac_live via the Encedo HEM";
#define MSG_LEN (sizeof MSG - 1)

/* Print an outcome for the record (rc, device status, detail). */
static ehem_rc logged(hmac_state *s, const char *what, ehem_rc rc)
{
    printf("[test_hmac_live] %s: rc=%s http=%ld (%s)\n", what,
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* direct mode: hash → verify round-trips + tamper                             */
/* -------------------------------------------------------------------------- */

static void test_direct_sha2_roundtrip_and_tamper(void **state)
{
    hmac_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    ehem_mac *m = NULL;

    create_key(s, "SHA2-256", NULL, kid);

    assert_int_equal(ehem_hmac(s->ctx, kid, NULL, MSG, MSG_LEN,
                               NULL, NULL, 0, &m), EHEM_OK);
    assert_non_null(m);
    assert_int_equal((int)m->mac_len, 32);

    assert_int_equal(logged(s, "SHA2-256 own MAC",
                            ehem_hmac_verify(s->ctx, kid, NULL, MSG, MSG_LEN,
                                             m->mac, m->mac_len,
                                             NULL, NULL, 0)),
                     EHEM_OK);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);

    /* One flipped bit → {"verified": false} → VERIFY_FAILED, 200 (under 1.x
     * this read EHEM_OK on fw 1.3.1 — baseline root cause 1). */
    m->mac[7] ^= 0x01;
    assert_int_equal(logged(s, "SHA2-256 one flipped MAC bit",
                            ehem_hmac_verify(s->ctx, kid, NULL, MSG, MSG_LEN,
                                             m->mac, m->mac_len,
                                             NULL, NULL, 0)),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(s->ctx)->message,
                           "MAC does not match"));
    m->mac[7] ^= 0x01;

    /* The intact MAC still matches; a valid alg is accepted (validated,
     * then ignored in mode 0 — OAS 5450-5452). */
    assert_int_equal(logged(s, "SHA2-256 own MAC with alg SHA2-256",
                            ehem_hmac_verify(s->ctx, kid,
                                             EHEM_HASH_ALG_SHA2_256,
                                             MSG, MSG_LEN, m->mac, m->mac_len,
                                             NULL, NULL, 0)),
                     EHEM_OK);

    ehem_mac_free(m);
}

/* -------------------------------------------------------------------------- */
/* mode 0 on keys that are not HMAC keys (REQ-OPS-005 statuses)                */
/* -------------------------------------------------------------------------- */

static void test_direct_mode0_refusals(void **state)
{
    hmac_state *s = *state;
    char kid_aes[EHEM_KID_HEX_SIZE], kid_ed[EHEM_KID_HEX_SIZE];
    static const uint8_t mac32[32] = {
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    };
    ehem_mac *m = NULL;
    ehem_rc rc;

    /* A symmetric key that is not an HMAC key: verify 404 (OAS 5491-5494),
     * hash 406 (every hash failure, OAS 5348-5351). */
    create_key(s, "AES256", NULL, kid_aes);
    assert_int_equal(logged(s, "verify, mode 0, AES256 key",
                            ehem_hmac_verify(s->ctx, kid_aes, NULL,
                                             MSG, MSG_LEN, mac32, sizeof mac32,
                                             NULL, NULL, 0)),
                     EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
    assert_int_equal(logged(s, "hash, mode 0, AES256 key",
                            ehem_hmac(s->ctx, kid_aes, NULL, MSG, MSG_LEN,
                                      NULL, NULL, 0, &m)),
                     EHEM_ERR_DEVICE);
    assert_null(m);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 406);

    /* An asymmetric key in mode 0. OAS 5491-5494 and the 1.3.1 source say
     * {"verified": false} (CRYPTO_HashVerify leaves ret 1 for an
     * asymmetric key, crypto.c:1416-1419 → verify_reply(false),
     * api_crypto.c:644); the virtual HEM answers 404 instead
     * (docs/FW-1.3.1-DIFFERENCES.md, 2026-11-27) — the physical validation
     * (STEP-M14-310) settles which. Either is mapped per the table and
     * neither is EHEM_OK; the outcome is printed for the record. */
    create_key(s, "ED25519", NULL, kid_ed);
    rc = logged(s, "verify, mode 0, ED25519 key",
                ehem_hmac_verify(s->ctx, kid_ed, NULL, MSG, MSG_LEN,
                                 mac32, sizeof mac32, NULL, NULL, 0));
    if (rc == EHEM_ERR_VERIFY_FAILED) {
        assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);
    } else {
        assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
        assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
    }

    /* A kid the device does not hold: hash says 406 (no 404 on hash), not
     * remapped. Delete the ED25519 key and MAC by its kid. */
    assert_int_equal(ehem_key_delete(s->ctx, kid_ed), EHEM_OK);
    ehem_test_untrack(&s->reg, kid_ed);
    assert_int_equal(logged(s, "hash, mode 0, deleted kid",
                            ehem_hmac(s->ctx, kid_ed, NULL, MSG, MSG_LEN,
                                      NULL, NULL, 0, &m)),
                     EHEM_ERR_DEVICE);
    assert_null(m);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 406);
    /* … and verify says 404 for the same kid (mode 0). */
    assert_int_equal(logged(s, "verify, mode 0, deleted kid",
                            ehem_hmac_verify(s->ctx, kid_ed, NULL,
                                             MSG, MSG_LEN, mac32, sizeof mac32,
                                             NULL, NULL, 0)),
                     EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
}

/* The SHA1 OTP seed (firmware 1.3.x, created with type "SHA1") is not an HMAC
 * key: hmac/hash refuses it with its every-failure 406 (OAS 1.3.1 5348-5351,
 * 11733-11736) and hmac/verify mode 0 with 404 (a symmetric key that is not
 * an HMAC key, OAS 5491-5494). */
static void test_direct_sha1_seed_refused(void **state)
{
    hmac_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    static const uint8_t mac20[20] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
    };
    ehem_mac *m = NULL;

    create_key(s, "SHA1", NULL, kid);
    assert_int_equal(logged(s, "hash, mode 0, SHA1 key",
                            ehem_hmac(s->ctx, kid, NULL, MSG, MSG_LEN,
                                      NULL, NULL, 0, &m)),
                     EHEM_ERR_DEVICE);
    assert_null(m);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 406);
    assert_int_equal(logged(s, "verify, mode 0, SHA1 key",
                            ehem_hmac_verify(s->ctx, kid, NULL, MSG, MSG_LEN,
                                             mac20, sizeof mac20,
                                             NULL, NULL, 0)),
                     EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
}

static void test_direct_sha3_family_length(void **state)
{
    hmac_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    ehem_mac *m = NULL;

    create_key(s, "SHA3-384", NULL, kid);

    assert_int_equal(ehem_hmac(s->ctx, kid, NULL, MSG, MSG_LEN,
                               NULL, NULL, 0, &m), EHEM_OK);
    assert_int_equal((int)m->mac_len, 48);   /* the key's family decides */
    assert_int_equal(ehem_hmac_verify(s->ctx, kid, NULL, MSG, MSG_LEN,
                                      m->mac, m->mac_len, NULL, NULL, 0),
                     EHEM_OK);

    ehem_mac_free(m);
}

/* -------------------------------------------------------------------------- */
/* REQ-OPS-005 open criterion: derived-mode key = raw ECDH secret vs HKDF      */
/* -------------------------------------------------------------------------- */

static void test_derived_hkdf_conflict_probe(void **state)
{
    hmac_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    static const uint8_t seed[EHEM_X25519_KEYSIZE] = {
        0x51, 0x62, 0x73, 0x84, 0x95, 0xa6, 0xb7, 0xc8,
        0xd9, 0xea, 0xfb, 0x0c, 0x1d, 0x2e, 0x3f, 0x40,
        0x51, 0x62, 0x73, 0x84, 0x95, 0xa6, 0xb7, 0xc8,
        0xd9, 0xea, 0xfb, 0x0c, 0x1d, 0x2e, 0x3f, 0x40,
    };
    uint8_t local_priv[EHEM_X25519_KEYSIZE];
    uint8_t local_pub[EHEM_X25519_KEYSIZE];
    uint8_t secret[EHEM_X25519_KEYSIZE];
    uint8_t local_mac[EHEM_SHA256_SIZE];
    ehem_key_details *d = NULL;
    ehem_mac *dev = NULL;

    create_key(s, "CURVE25519", NULL, kid);

    assert_int_equal(ehem_x25519_keypair_from_seed(seed, local_priv,
                                                   local_pub), EHEM_OK);
    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_non_null(d->pubkey);
    assert_int_equal((int)d->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_int_equal(ehem_x25519_shared(local_priv, d->pubkey, secret),
                     EHEM_OK);

    /* Device MAC in the derived flow (alg required). */
    assert_int_equal(ehem_hmac(s->ctx, kid, EHEM_HASH_ALG_SHA2_256,
                               MSG, MSG_LEN, NULL, local_pub,
                               sizeof local_pub, &dev), EHEM_OK);
    assert_int_equal((int)dev->mac_len, EHEM_SHA256_SIZE);

    /* The HMAC key is the RAW ECDH secret — no HKDF (fw 1.3.1
     * crypto.c:1272-1294, OAS 5310-5312; fw 1.2.2 crypto.c:541-559). */
    assert_int_equal(ehem_hmac_sha256(secret, sizeof secret, MSG, MSG_LEN,
                                      local_mac), EHEM_OK);
    if (memcmp(dev->mac, local_mac, EHEM_SHA256_SIZE) == 0) {
        printf("REQ-OPS-005 PROBE: derived-mode HMAC key = RAW ECDH secret "
               "(no HKDF) — firmware confirmed, doc's HKDF claim wrong\n");
    } else {
        printf("REQ-OPS-005 PROBE: device MAC does NOT match the raw-secret "
               "candidate — investigate (HKDF variant?)\n");
    }
    assert_memory_equal(dev->mac, local_mac, EHEM_SHA256_SIZE);

    /* And the device agrees with its own derived verify ({"verified":
     * true}); one flipped bit there is a `false` too. */
    assert_int_equal(logged(s, "derived verify, own MAC",
                            ehem_hmac_verify(s->ctx, kid,
                                             EHEM_HASH_ALG_SHA2_256,
                                             MSG, MSG_LEN,
                                             dev->mac, dev->mac_len,
                                             NULL, local_pub,
                                             sizeof local_pub)),
                     EHEM_OK);
    dev->mac[0] ^= 0x80;
    assert_int_equal(logged(s, "derived verify, one flipped MAC bit",
                            ehem_hmac_verify(s->ctx, kid,
                                             EHEM_HASH_ALG_SHA2_256,
                                             MSG, MSG_LEN,
                                             dev->mac, dev->mac_len,
                                             NULL, local_pub,
                                             sizeof local_pub)),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);

    ehem_mac_free(dev);
    ehem_key_details_free(d);
    ehem_zeroize(local_priv, sizeof local_priv);
    ehem_zeroize(secret, sizeof secret);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_direct_sha2_roundtrip_and_tamper),
        cmocka_unit_test(test_direct_sha3_family_length),
        cmocka_unit_test(test_direct_mode0_refusals),
        cmocka_unit_test(test_direct_sha1_seed_refused),
        cmocka_unit_test(test_derived_hkdf_conflict_probe),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

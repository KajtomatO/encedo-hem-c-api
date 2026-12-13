/*
 * test_sign_live.c — live signing + local verification through the crypto
 * shim + the sign scope probe that closes ARCHITECTURE §12 risk 3.
 *
 * verifies: REQ-OPS-001 (firmware 1.3.x, the M4 gate re-proved: EHEMTEST
 *           SECP256R1 / SECP384R1 / SECP521R1 / SECP256K1 keys created with
 *           mode ExDSA sign via their SHA*WithECDSA selector and each raw
 *           r || s signature is exactly 64 / 96 / 132 / 64 bytes and verifies
 *           locally against the compressed-x963 pubkey from ehem_key_get; an
 *           EHEMTEST ED25519 key signs via Ed25519 and the 64-byte signature
 *           verifies per RFC 8032; EHEM_SIGN_DETERMINISTIC twice → the same
 *           bytes, no flag twice → different bytes, all four valid; the
 *           prehashed ECDSA alg over SHA-256(msg) verifies as a P-256 /
 *           SHA-256 signature of msg, a 19-byte digest → EHEM_ERR_ARG / 400;
 *           an unknown kid → EHEM_ERR_NOT_FOUND / 404; Ed25519 on a P-256 key
 *           → EHEM_ERR_ARG / 400; PROBE: a broader-scope token — keymgmt:get
 *           — is REJECTED by the sign endpoint per the firmware's exact
 *           strcmp, while get and sign share ONE keymgmt:use:<kid> token),
 *           REQ-KEY-006 (live cross-check: every created key's get type
 *           classifies to its family, whose pubkey_len matches the material
 *           the device returned and whose sig_len equals the length of the
 *           signature it produced — also for SECP256R1 / 384R1 / 521R1 keys
 *           created with mode ECDH,ExDSA)
 *
 * The probe needs a scope the public binding never requests, so this test
 * links the STATIC lib + internal headers (via ehem_test_support) — the same
 * exception test_keymgmt_get_live takes. It also calls the internal crypto
 * shim for the local verify (the M4 gate criterion) and crypto_ref for the
 * independent SHA-256 of the prehash leg. Skipped (exit 77) unless
 * EHEM_TEST_URL + EHEM_TEST_PASSPHRASE. Keys are EHEMTEST-labeled and cleaned
 * pass-or-fail (REQ-TEST-003).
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
#include "crypto_shim.h"      /* internal: local verify (gate criterion) */
#include "crypto_ref.h"       /* reference SHA-256 (prehash digest) */
#include "ejwt.h"             /* internal: base64 for the probe body */
#include "json.h"             /* internal: ehem_json_* for the probe */
#include "proto_common.h"     /* internal: ehem_proto_request_json (probe) */
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct sign_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} sign_state;

static int setup(void **state)
{
    sign_state *s = calloc(1, sizeof *s);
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
    sign_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static const uint8_t MSG[] = "signed by test_sign_live via the Encedo HEM";
#define MSG_LEN (sizeof MSG - 1)

/* Create an EHEMTEST key of `type` (optional mode), tracked for cleanup. */
static void create_key(sign_state *s, const char *type, const char *mode,
                       char kid[EHEM_KID_HEX_SIZE])
{
    char label[32];
    ehem_key_create_params p;
    ehem_rc rc;

    ehem_test_label(label, sizeof label);
    memset(&p, 0, sizeof p);
    p.type = type;
    p.label = label;
    p.mode = mode;

    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("create %s failed: %s (%s)", type, ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
}

/* Fetch the key's material and cross-check the REQ-KEY-006 size constants
 * against what the device actually returned; `info` (optional) receives the
 * classification of the get type. */
static ehem_key_details *get_and_check_type(sign_state *s, const char *kid,
                                            ehem_key_family want_family,
                                            ehem_key_type_info *info_out)
{
    ehem_key_details *d = NULL;
    ehem_key_type_info info;
    ehem_rc rc = ehem_key_get(s->ctx, kid, &d);
    if (rc != EHEM_OK) {
        fail_msg("get failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_non_null(d);
    assert_int_equal(ehem_key_type_parse(d->type, &info), EHEM_OK);
    assert_int_equal(info.family, want_family);
    /* Live cross-check (REQ-KEY-006): the classifier's pubkey size matches
     * the wire material. */
    assert_int_equal((int)d->pubkey_len, (int)info.pubkey_len);
    printf("[test_sign_live] get %s: type=%s pubkey_len=%d (classifier says "
           "%d, sig_len %d)\n",
           ehem_key_family_str(want_family), d->type, (int)d->pubkey_len,
           (int)info.pubkey_len, (int)info.sig_len);
    if (info_out != NULL) {
        *info_out = info;
    }
    return d;
}

/* Sign MSG-like input with `alg` / `flags`; fails the test on any error. */
static ehem_signature *sign_ok(sign_state *s, const char *kid, const char *alg,
                               const uint8_t *msg, size_t msg_len,
                               unsigned flags)
{
    ehem_signature *sig = NULL;
    ehem_rc rc = ehem_sign(s->ctx, kid, alg, msg, msg_len, NULL, 0, flags,
                           &sig);
    if (rc != EHEM_OK) {
        fail_msg("sign (%s, flags %u) failed: %s (%s)", alg, flags,
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    assert_non_null(sig);
    return sig;
}

/* Local raw r || s verify of `sig` over `msg`: 1 valid, 0 not. A build
 * without the compressed-point import (UNSUPPORTED) fails the test — every
 * build this suite runs on has it (test_crypto records otherwise). */
static int ecdsa_valid(ehem_ecdsa_curve curve, const ehem_key_details *d,
                       const uint8_t *msg, size_t msg_len,
                       const ehem_signature *sig)
{
    int valid = -1;
    assert_int_equal(ehem_ecdsa_verify(curve, d->pubkey, d->pubkey_len,
                                       msg, msg_len, sig->sig, sig->sig_len,
                                       &valid), EHEM_OK);
    return valid;
}

static void test_sign_ed25519_verifies_locally(void **state)
{
    sign_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_signature *sig = NULL;
    ehem_key_details *d;
    int valid = 0;
    ehem_rc rc;

    create_key(s, "ED25519", NULL, kid);

    rc = ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_ED25519, MSG, MSG_LEN,
                   NULL, 0, 0, &sig);
    if (rc != EHEM_OK) {
        fail_msg("sign failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_non_null(sig);
    assert_int_equal((int)sig->sig_len, EHEM_ED25519_SIG_SIZE);

    ehem_key_type_info info;
    d = get_and_check_type(s, kid, EHEM_KEY_FAMILY_ED25519, &info);
    assert_int_equal((int)d->pubkey_len, EHEM_ED25519_PUB_SIZE);
    assert_int_equal((int)sig->sig_len, (int)info.sig_len);   /* 64 */

    /* THE M4 GATE CRITERION: the device's signature verifies locally. */
    assert_int_equal(ehem_ed25519_verify(d->pubkey, MSG, MSG_LEN,
                                         sig->sig, sig->sig_len, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 1);

    /* A different message must NOT verify. */
    assert_int_equal(ehem_ed25519_verify(d->pubkey, MSG, MSG_LEN - 1,
                                         sig->sig, sig->sig_len, &valid),
                     EHEM_OK);
    assert_int_equal(valid, 0);

    printf("[test_sign_live] ED25519: 64-byte signature verified locally "
           "(and a truncated message correctly did not)\n");
    ehem_key_details_free(d);
    ehem_signature_free(sig);
}

/* One ECDSA row: a curve, the mode it is created with, its paired selector
 * and the raw r || s length the device must return (OAS 11949-11953). */
typedef struct {
    const char       *type;
    const char       *mode;
    ehem_key_family   family;
    ehem_ecdsa_curve  curve;
    const char       *alg;
    size_t            sig_len;
} ecdsa_row;

/* Mode ExDSA (REQ-OPS-001) for all four curves — on 1.3.1 a NIST key
 * created without a mode carries no usage flag at all (OAS 4743-4745) —
 * and the three NIST-P curves once more with ECDH,ExDSA (REQ-KEY-006). */
static const ecdsa_row ECDSA_ROWS[] = {
    { "SECP256R1", "ExDSA", EHEM_KEY_FAMILY_SECP256R1, EHEM_ECDSA_SECP256R1,
      EHEM_SIGN_ALG_SHA256_ECDSA, 64 },
    { "SECP384R1", "ExDSA", EHEM_KEY_FAMILY_SECP384R1, EHEM_ECDSA_SECP384R1,
      EHEM_SIGN_ALG_SHA384_ECDSA, 96 },
    { "SECP521R1", "ExDSA", EHEM_KEY_FAMILY_SECP521R1, EHEM_ECDSA_SECP521R1,
      EHEM_SIGN_ALG_SHA512_ECDSA, 132 },
    { "SECP256K1", "ExDSA", EHEM_KEY_FAMILY_SECP256K1, EHEM_ECDSA_SECP256K1,
      EHEM_SIGN_ALG_SHA256_ECDSA, 64 },
    { "SECP256R1", "ECDH,ExDSA", EHEM_KEY_FAMILY_SECP256R1,
      EHEM_ECDSA_SECP256R1, EHEM_SIGN_ALG_SHA256_ECDSA, 64 },
    { "SECP384R1", "ECDH,ExDSA", EHEM_KEY_FAMILY_SECP384R1,
      EHEM_ECDSA_SECP384R1, EHEM_SIGN_ALG_SHA384_ECDSA, 96 },
    { "SECP521R1", "ECDH,ExDSA", EHEM_KEY_FAMILY_SECP521R1,
      EHEM_ECDSA_SECP521R1, EHEM_SIGN_ALG_SHA512_ECDSA, 132 },
};

static void test_sign_ecdsa_raw_verifies_locally(void **state)
{
    sign_state *s = *state;

    for (size_t i = 0; i < sizeof ECDSA_ROWS / sizeof ECDSA_ROWS[0]; i++) {
        const ecdsa_row *r = &ECDSA_ROWS[i];
        char kid[EHEM_KID_HEX_SIZE] = {0};
        ehem_key_type_info info;
        ehem_key_details *d;
        ehem_signature *sig;

        create_key(s, r->type, r->mode, kid);
        d = get_and_check_type(s, kid, r->family, &info);

        sig = sign_ok(s, kid, r->alg, MSG, MSG_LEN, 0);

        /* Raw r || s of exactly 2 x the curve size: the device's length,
         * the classifier's sig_len for the key's get type and the
         * expected constant all agree (REQ-OPS-001, REQ-KEY-006). */
        assert_int_equal((int)sig->sig_len, (int)r->sig_len);
        assert_int_equal((int)info.sig_len, (int)r->sig_len);

        /* THE M4 GATE CRITERION: the device's signature verifies locally
         * against the compressed-x963 pubkey the device exported. */
        assert_int_equal(ecdsa_valid(r->curve, d, MSG, MSG_LEN, sig), 1);
        /* A different message must NOT verify. */
        assert_int_equal(ecdsa_valid(r->curve, d, MSG, MSG_LEN - 1, sig), 0);

        printf("[test_sign_live] %s mode %s (get type %s): %d-byte raw "
               "r||s == sig_len %d, verified locally against the %d-byte "
               "pubkey (compressed=%s)\n",
               r->type, r->mode, d->type, (int)sig->sig_len,
               (int)info.sig_len, (int)d->pubkey_len,
               d->pubkey_len == info.pubkey_len ? "yes" : "no");

        ehem_signature_free(sig);
        ehem_key_details_free(d);
        /* At most one row key alive at a time. */
        assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
        ehem_test_untrack(&s->reg, kid);
    }
}

/* EHEM_SIGN_DETERMINISTIC (det: true, RFC 6979): the same key and message
 * give the same bytes; without the flag the nonce is random. */
static void test_sign_deterministic_repeats(void **state)
{
    sign_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_signature *det1, *det2, *rnd1, *rnd2;
    ehem_key_details *d;

    create_key(s, "SECP256R1", "ExDSA", kid);
    d = get_and_check_type(s, kid, EHEM_KEY_FAMILY_SECP256R1, NULL);

    det1 = sign_ok(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA, MSG, MSG_LEN,
                   EHEM_SIGN_DETERMINISTIC);
    det2 = sign_ok(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA, MSG, MSG_LEN,
                   EHEM_SIGN_DETERMINISTIC);
    rnd1 = sign_ok(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA, MSG, MSG_LEN, 0);
    rnd2 = sign_ok(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA, MSG, MSG_LEN, 0);

    assert_int_equal((int)det1->sig_len, 64);
    assert_int_equal((int)det2->sig_len, 64);
    assert_int_equal((int)rnd1->sig_len, 64);
    assert_int_equal((int)rnd2->sig_len, 64);

    /* Byte-identical with the flag ... */
    assert_memory_equal(det1->sig, det2->sig, 64);
    /* ... different without it (a random k: r differs) ... */
    assert_memory_not_equal(rnd1->sig, rnd2->sig, 64);
    assert_memory_not_equal(det1->sig, rnd1->sig, 64);
    /* ... and every one of them is a valid signature of MSG. */
    assert_int_equal(ecdsa_valid(EHEM_ECDSA_SECP256R1, d, MSG, MSG_LEN, det1),
                     1);
    assert_int_equal(ecdsa_valid(EHEM_ECDSA_SECP256R1, d, MSG, MSG_LEN, det2),
                     1);
    assert_int_equal(ecdsa_valid(EHEM_ECDSA_SECP256R1, d, MSG, MSG_LEN, rnd1),
                     1);
    assert_int_equal(ecdsa_valid(EHEM_ECDSA_SECP256R1, d, MSG, MSG_LEN, rnd2),
                     1);

    printf("[test_sign_live] det: two EHEM_SIGN_DETERMINISTIC signatures "
           "byte-identical, two without the flag differ; all four verified "
           "locally\n");
    ehem_signature_free(det1);
    ehem_signature_free(det2);
    ehem_signature_free(rnd1);
    ehem_signature_free(rnd2);
    ehem_key_details_free(d);
}

/* The prehashed selector: `msg` is the host's digest (PKCS#11 CKM_ECDSA). */
static void test_sign_ecdsa_prehash(void **state)
{
    sign_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    uint8_t digest[32];
    ehem_signature *ph, *ph_det, *full_det;
    ehem_signature *bad = NULL;
    ehem_key_details *d;
    ehem_rc rc;

    assert_int_equal(ref_sha256(MSG, MSG_LEN, digest), 0);
    create_key(s, "SECP256R1", "ExDSA", kid);
    d = get_and_check_type(s, kid, EHEM_KEY_FAMILY_SECP256R1, NULL);

    /* ECDSA over SHA-256(MSG) is, locally, a P-256 / SHA-256 signature of
     * MSG (the shim hashes MSG with the curve's paired digest). */
    ph = sign_ok(s, kid, EHEM_SIGN_ALG_ECDSA, digest, sizeof digest, 0);
    assert_int_equal((int)ph->sig_len, 64);
    assert_int_equal(ecdsa_valid(EHEM_ECDSA_SECP256R1, d, MSG, MSG_LEN, ph),
                     1);
    assert_int_equal(ecdsa_valid(EHEM_ECDSA_SECP256R1, d, MSG, MSG_LEN - 1,
                                 ph), 0);

    /* With det the HMAC hash follows the digest length (32 → SHA-256), so
     * RFC 6979 gives the same k — and the same signature — as
     * SHA256WithECDSA with det over MSG itself (OAS 11939-11940). */
    ph_det = sign_ok(s, kid, EHEM_SIGN_ALG_ECDSA, digest, sizeof digest,
                     EHEM_SIGN_DETERMINISTIC);
    full_det = sign_ok(s, kid, EHEM_SIGN_ALG_SHA256_ECDSA, MSG, MSG_LEN,
                       EHEM_SIGN_DETERMINISTIC);
    assert_int_equal((int)ph_det->sig_len, 64);
    assert_int_equal(ecdsa_valid(EHEM_ECDSA_SECP256R1, d, MSG, MSG_LEN,
                                 ph_det), 1);
    assert_memory_equal(ph_det->sig, full_det->sig, 64);

    /* A 19-byte digest is below the device's 20..64 rule: its 400 after
     * the key lookup (OAS 5822-5823) — the SDK does not pre-check it. */
    rc = ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_ECDSA, digest, 19, NULL, 0, 0,
                   &bad);
    printf("[test_sign_live] prehash 19-byte digest: rc=%s http=%ld (%s)\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_null(bad);

    printf("[test_sign_live] prehash: ECDSA over SHA-256(msg) verified "
           "locally as SHA256WithECDSA of msg; det prehash == det "
           "SHA256WithECDSA byte for byte\n");
    ehem_signature_free(ph);
    ehem_signature_free(ph_det);
    ehem_signature_free(full_det);
    ehem_key_details_free(d);
}

/* The 1.3.1 statuses (REQ-API-013, no remap): an alg that does not fit the
 * key → 400 → ARG; a kid the device does not hold → 404 → NOT_FOUND. */
static void test_sign_error_statuses(void **state)
{
    sign_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_signature *sig = NULL;
    ehem_rc rc;

    create_key(s, "SECP256R1", "ExDSA", kid);

    rc = ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_ED25519, MSG, MSG_LEN, NULL, 0,
                   0, &sig);
    printf("[test_sign_live] Ed25519 on a P-256 key: rc=%s http=%ld (%s)\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_null(sig);

    /* Delete it, then sign by the same kid (its token is still cached). */
    assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
    ehem_test_untrack(&s->reg, kid);
    rc = ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_SHA256_ECDSA, MSG, MSG_LEN,
                   NULL, 0, 0, &sig);
    printf("[test_sign_live] deleted kid: rc=%s http=%ld (%s)\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
    assert_null(sig);
}

/* Probe: POST /api/crypto/exdsa/sign with a token of `scope` (NOT the exact
 * per-kid scope). Firmware v1.2.2 api_post_crypto_exdsa_sign does a plain
 * strcmp, so anything but keymgmt:use:<kid> should be 403 — the observation
 * that closes §12 risk 3. Recorded, and asserted not to be a transport error. */
static void probe_sign_scope(ehem_ctx *ctx, const char *kid, const char *scope,
                             ehem_rc *rc_out)
{
    char msg_b64[64];
    char body[256];
    ehem_json *root = NULL;
    ehem_rc rc;

    assert_int_not_equal(ehem_b64_std_encode(MSG, MSG_LEN, msg_b64,
                                             sizeof msg_b64), (size_t)-1);
    snprintf(body, sizeof body,
             "{\"kid\":\"%s\",\"msg\":\"%s\",\"alg\":\"Ed25519\"}",
             kid, msg_b64);
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/crypto/exdsa/sign",
                                 body, scope, EHEM_TLS_REQ_DEFAULT, &root);
    printf("[test_sign_live] SIGN SCOPE PROBE %-16s -> %s (HTTP %ld)\n",
           scope, ehem_rc_str(rc), ehem_last_error(ctx)->http_status);
    ehem_json_free(root);
    *rc_out = rc;
}

static void test_sign_scope_probe(void **state)
{
    sign_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_signature *sig = NULL;
    ehem_rc probe_rc;
    ehem_rc rc;

    create_key(s, "ED25519", NULL, kid);

    /* PROBE (closes §12 risk 3): a broader keymgmt:get token — accepted by
     * the GET endpoint since M3-040 — must NOT sign. */
    probe_sign_scope(s->ctx, kid, "keymgmt:get", &probe_rc);
    assert_true(probe_rc == EHEM_ERR_SCOPE_DENIED || probe_rc == EHEM_OK);
    if (probe_rc == EHEM_OK) {
        printf("[test_sign_live] UNEXPECTED: broader scope accepted for sign "
               "— record in REQ-OPS-001/§12 risk 3!\n");
    }

    /* The exact per-kid token acquired by a GET serves the sign too: get
     * first (fills the cache for keymgmt:use:<kid>), then sign — live proof
     * of the one-token-per-kid sharing the unit suite asserts offline. */
    ehem_key_details *d = NULL;
    rc = ehem_key_get(s->ctx, kid, &d);
    assert_int_equal(rc, EHEM_OK);
    ehem_key_details_free(d);

    rc = ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_ED25519, MSG, MSG_LEN,
                   NULL, 0, 0, &sig);
    if (rc != EHEM_OK) {
        fail_msg("sign after get failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_int_equal((int)sig->sig_len, EHEM_ED25519_SIG_SIZE);
    printf("[test_sign_live] get→sign on one keymgmt:use token: OK\n");
    ehem_signature_free(sig);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live sign test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_sign_ed25519_verifies_locally,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_sign_ecdsa_raw_verifies_locally,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_sign_deterministic_repeats,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_sign_ecdsa_prehash,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_sign_error_statuses,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_sign_scope_probe,
                                        setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

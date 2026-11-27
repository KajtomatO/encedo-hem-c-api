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
 *           does not hold → EHEM_ERR_NOT_FOUND, http_status 404. The ECDSA
 *           raw r||s and prehash legs are STEP-M14-050's; the per-KID token
 *           count is pinned by the unit suite)
 *
 * PUBLIC API only (shared library), like test_keymgmt_mutate_live. Skips
 * (exit 77) without EHEM_TEST_URL/PASSPHRASE. EHEMTEST key hygiene per
 * REQ-TEST-003 (tracked cleanup, pass-or-fail).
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
    assert_int_equal(ehem_key_create(s->ctx, &p, kid), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    assert_int_equal(ehem_sign(s->ctx, kid, EHEM_SIGN_ALG_ED25519,
                               MSG, MSG_LEN, NULL, 0, &sig), EHEM_OK);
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

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_sign_then_device_verify),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

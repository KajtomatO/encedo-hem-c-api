/*
 * test_pqc_live.c — live ML-KEM and ML-DSA: KEM round-trip (encaps → decaps
 * same ss), ML-DSA sign → device verify ± ctx, size checks per parameter
 * set, the fail-closed verify negatives of firmware 1.3.x and the decaps
 * `alg` probe.
 *
 * verifies: REQ-OPS-007 (live: MLKEM768 encaps → 32B ss + 1088B ct + alg
 *           "MLKEM768"; decaps(ct) → identical ss; truncated ct → the
 *           device's 400 → EHEM_ERR_ARG [status reform, OAS 7147-7149];
 *           MLKEM512 round-trip with 768B ct; PROBE: the decaps `alg` value
 *           is recorded),
 *           REQ-OPS-008 (live: MLDSA65 sign → 3309B sig + alg "MLDSA65" →
 *           device verify EHEM_OK; one flipped bit → {"verified": false} →
 *           EHEM_ERR_VERIFY_FAILED, http_status 200; ctx round-trip OK and
 *           the cross-ctx verify → EHEM_ERR_VERIFY_FAILED, 200; MLDSA44
 *           round-trip with 2420B sig, and that signature against the
 *           MLDSA65 key [wrong size] → EHEM_ERR_VERIFY_FAILED, 200),
 *           REQ-NET-007 (live: an ML-DSA-87 EHEMTEST key signs a 2048-B
 *           message; verifying that valid signature over that message is a
 *           ~8.9 KB JSON body → EHEM_ERR_ARG with http_status 0 — refused by
 *           the SDK before the device is contacted)
 *
 * PUBLIC API only, but uses the longer-timeout context helper (ML-DSA
 * keygen is slow). EHEMTEST hygiene per REQ-TEST-003.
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

typedef struct pqc_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} pqc_state;

static int setup(void **state)
{
    pqc_state *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
    /* 120 s whole-request timeout: ML-DSA keygen is the slowest device op
     * (M5 matrix finding). */
    if (ehem_test_ctx_timeout(&s->ctx, 120000) != EHEM_OK ||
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
    pqc_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static void create_key(pqc_state *s, const char *type,
                       char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_create_params p;
    char label[32];

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid), EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

static const uint8_t MSG[] = "pqc-signed by test_pqc_live on the HEM";
#define MSG_LEN (sizeof MSG - 1)

/* -------------------------------------------------------------------------- */
/* ML-KEM                                                                      */
/* -------------------------------------------------------------------------- */

static void test_mlkem_roundtrips_and_alg_probe(void **state)
{
    pqc_state *s = *state;
    char kid768[EHEM_KID_HEX_SIZE], kid512[EHEM_KID_HEX_SIZE];
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;

    /* MLKEM768: the full contract. */
    create_key(s, "MLKEM768", kid768);
    assert_int_equal(ehem_mlkem_encaps(s->ctx, kid768, &er), EHEM_OK);
    assert_string_equal(er->alg, "MLKEM768");
    assert_int_equal((int)er->ct_len, 1088);

    assert_int_equal(ehem_mlkem_decaps(s->ctx, kid768, er->ct, er->ct_len,
                                       &ds), EHEM_OK);
    assert_memory_equal(ds->ss, er->ss, EHEM_MLKEM_SS_LEN);

    /* REQ-OPS-007 PROBE: what does decaps put in `alg` on fw v1.2.2?
     * (The handler echoes a buffer CRYPTO_MLKEM_Decaps never writes.) */
    printf("REQ-OPS-007 PROBE: decaps alg = \"%s\" (encaps said MLKEM768)\n",
           ds->alg);
    ehem_mlkem_secret_free(ds);
    ds = NULL;

    /* Truncated ct → its length does not match the key's set → the device's
     * 400 → EHEM_ERR_ARG (fw 1.3.x status reform, OAS 7147-7149; 1.2.2
     * said 406). The rest of the ML-KEM 1.3.1 work is STEP-M14-220's. */
    assert_int_equal(ehem_mlkem_decaps(s->ctx, kid768, er->ct,
                                       er->ct_len - 16, &ds),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_null(ds);
    ehem_mlkem_encaps_result_free(er);
    er = NULL;

    /* A second parameter set: MLKEM512 → 768-byte ct. */
    create_key(s, "MLKEM512", kid512);
    assert_int_equal(ehem_mlkem_encaps(s->ctx, kid512, &er), EHEM_OK);
    assert_string_equal(er->alg, "MLKEM512");
    assert_int_equal((int)er->ct_len, 768);
    assert_int_equal(ehem_mlkem_decaps(s->ctx, kid512, er->ct, er->ct_len,
                                       &ds), EHEM_OK);
    assert_memory_equal(ds->ss, er->ss, EHEM_MLKEM_SS_LEN);

    ehem_mlkem_secret_free(ds);
    ehem_mlkem_encaps_result_free(er);
}

/* -------------------------------------------------------------------------- */
/* ML-DSA                                                                      */
/* -------------------------------------------------------------------------- */

/* One ML-DSA verify, the outcome printed for the record. */
static ehem_rc mldsa_verify_logged(pqc_state *s, const char *what,
                                   const char *kid,
                                   const uint8_t *sctx, size_t sctx_len,
                                   const ehem_mldsa_signature *sig)
{
    ehem_rc rc = ehem_mldsa_verify(s->ctx, kid, MSG, MSG_LEN, sctx, sctx_len,
                                   sig->sig, sig->sig_len);
    printf("[test_pqc_live] %s: rc=%s http=%ld (%s)\n", what,
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    return rc;
}

static void test_mldsa_roundtrips_ctx_and_negatives(void **state)
{
    pqc_state *s = *state;
    char kid65[EHEM_KID_HEX_SIZE], kid44[EHEM_KID_HEX_SIZE];
    ehem_mldsa_signature *sig = NULL;
    static const uint8_t sctx[5] = { 'p', 'q', 'c', '-', '1' };
    static const uint8_t sctx2[5] = { 'p', 'q', 'c', '-', '2' };

    /* MLDSA65: sign → device verify. */
    create_key(s, "MLDSA65", kid65);
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid65, MSG, MSG_LEN, NULL, 0,
                                     &sig), EHEM_OK);
    assert_string_equal(sig->alg, "MLDSA65");
    assert_int_equal((int)sig->sig_len, 3309);
    assert_int_equal(mldsa_verify_logged(s, "MLDSA65 own signature", kid65,
                                         NULL, 0, sig), EHEM_OK);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);

    /* One flipped bit → {"verified": false} → VERIFY_FAILED, 200 (fw 1.2.2
     * put a raw crypto code in the status line; under 1.x this read EHEM_OK
     * on fw 1.3.1 — baseline root cause 1). */
    sig->sig[100] ^= 0x01;
    assert_int_equal(mldsa_verify_logged(s, "MLDSA65 one flipped bit", kid65,
                                         NULL, 0, sig),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(s->ctx)->message,
                           "signature not valid"));
    sig->sig[100] ^= 0x01;
    ehem_mldsa_signature_free(sig);
    sig = NULL;

    /* ctx round-trip + cross-ctx failure. */
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid65, MSG, MSG_LEN,
                                     sctx, sizeof sctx, &sig), EHEM_OK);
    assert_int_equal(mldsa_verify_logged(s, "MLDSA65 ctx round trip", kid65,
                                         sctx, sizeof sctx, sig), EHEM_OK);
    assert_int_equal(mldsa_verify_logged(s, "MLDSA65 other ctx", kid65,
                                         sctx2, sizeof sctx2, sig),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);
    /* No ctx at all for a ctx signature: false as well. */
    assert_int_equal(mldsa_verify_logged(s, "MLDSA65 ctx signature, no ctx",
                                         kid65, NULL, 0, sig),
                     EHEM_ERR_VERIFY_FAILED);
    ehem_mldsa_signature_free(sig);
    sig = NULL;

    /* A second parameter set: MLDSA44 → 2420-byte signature. */
    create_key(s, "MLDSA44", kid44);
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid44, MSG, MSG_LEN, NULL, 0,
                                     &sig), EHEM_OK);
    assert_string_equal(sig->alg, "MLDSA44");
    assert_int_equal((int)sig->sig_len, 2420);
    assert_int_equal(mldsa_verify_logged(s, "MLDSA44 own signature", kid44,
                                         NULL, 0, sig), EHEM_OK);

    /* That ML-DSA-44 signature against the ML-DSA-65 key: not the key's
     * signature size → {"verified": false} (OAS 7724-7728), not a 400. */
    assert_int_equal(mldsa_verify_logged(s, "MLDSA44 signature, MLDSA65 key",
                                         kid65, NULL, 0, sig),
                     EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);

    ehem_mldsa_signature_free(sig);
}

/* -------------------------------------------------------------------------- */
/* The device body limit (REQ-NET-007)                                         */
/* -------------------------------------------------------------------------- */

/* verifies: REQ-NET-007 */
static void test_mldsa87_long_verify_refused_locally(void **state)
{
    pqc_state *s = *state;
    char kid87[EHEM_KID_HEX_SIZE];
    ehem_mldsa_signature *sig = NULL;
    uint8_t *msg = malloc(2048);
    size_t i;
    ehem_rc rc;

    assert_non_null(msg);
    for (i = 0; i < 2048; i++) {
        msg[i] = (uint8_t)(i * 7u + 3u);
    }
    create_key(s, "MLDSA87", kid87);
    /* The sign body (~2.8 KB) fits the device limit; the signature is the
     * full ML-DSA-87 size. */
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid87, msg, 2048, NULL, 0, &sig),
                     EHEM_OK);
    assert_string_equal(sig->alg, "MLDSA87");
    assert_int_equal((int)sig->sig_len, 4627);

    /* Its verify body (6172 + 2732 base64 chars + framing) exceeds 7300 B:
     * the SDK refuses it locally — ARG, http_status 0 (no device status). */
    rc = ehem_mldsa_verify(s->ctx, kid87, msg, 2048, NULL, 0,
                           sig->sig, sig->sig_len);
    printf("[test_pqc_live] ML-DSA-87 verify of a 2048-B message: rc=%s "
           "http=%ld (%s)\n", ehem_rc_str(rc),
           ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(s->ctx)->message,
                           "exceeds the device limit of 7300 B"));

    ehem_mldsa_signature_free(sig);
    free(msg);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_mlkem_roundtrips_and_alg_probe),
        cmocka_unit_test(test_mldsa_roundtrips_ctx_and_negatives),
        cmocka_unit_test(test_mldsa87_long_verify_refused_locally),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

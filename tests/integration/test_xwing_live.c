/*
 * test_xwing_live.c — live X-Wing (ML-KEM-768 + X25519) on firmware 1.3.x:
 * encaps → decaps on an EHEMTEST MLKEM768 + CURVE25519 pair with ONE login
 * for the two-value scope set, implicit rejection of a changed ct_M, the
 * low-order ct_X 406, the key rules, and — on an OpenSSL >= 3.5 build — the
 * interop checks against crypto_ref's X-Wing (xwing_ref.c).
 *
 * verifies: REQ-OPS-014 (live: encaps → alg "X-Wing", 32-byte ss, 1120-byte
 *           ct; decaps of that ct → the same ss, alg "X-Wing", one
 *           acquisition for both calls and the pair's entry serving
 *           ehem_key_get on either key; one byte of ct_M changed → EHEM_OK
 *           with a different ss; ct_X all zero → EHEM_ERR_DEVICE / 406;
 *           ext_kid ED25519, ext_kid an HPKE-mode CURVE25519 key and kid an
 *           MLKEM512 key → EHEM_ERR_ARG / 400; kid an HPKE-mode MLKEM768
 *           key: encaps EHEM_OK, decaps EHEM_ERR_ARG / 400; a deleted ext_kid
 *           → EHEM_ERR_NOT_FOUND / 404; decaps with an imported
 *           (public-only) MLKEM768 kid → EHEM_ERR_ARG / 400; external: the
 *           device encapsulates to an imported crypto_ref pair and the local
 *           X-Wing decapsulation agrees, decaps on the imported pair →
 *           EHEM_ERR_ARG / 400, a local X-Wing encapsulation to the device
 *           pair's pk_M ‖ pk_X decapsulates on the device to the same ss)
 *
 * Links ehem_test_support for crypto_ref and the hidden acquisition counter
 * (proto_auth.h); the SDK calls are public API. EHEMTEST hygiene per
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
#include "crypto_ref.h"
#include "integration_env.h"
#include "ehem_test_keys.h"
#include "proto_auth.h"            /* ehem_auth_test_acquisitions */

typedef struct xwing_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} xwing_state;

static int setup(void **state)
{
    xwing_state *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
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
    xwing_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static void create_key(xwing_state *s, const char *type, const char *mode,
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

static void import_key(xwing_state *s, const char *type, const uint8_t *pub,
                       size_t pub_len, char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_import_params p;
    char label[32];

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    p.pubkey = pub;
    p.pubkey_len = pub_len;
    assert_int_equal(ehem_key_import(s->ctx, &p, kid), EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

static void delete_key(xwing_state *s, const char *kid)
{
    assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
    ehem_test_untrack(&s->reg, kid);
}

/* The public key of a device key into `out` (capacity `cap`); its length. */
static size_t key_pubkey(xwing_state *s, const char *kid, uint8_t *out,
                         size_t cap)
{
    ehem_key_details *d = NULL;
    size_t n;

    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_non_null(d->pubkey);
    n = d->pubkey_len;
    assert_true(n <= cap);
    memcpy(out, d->pubkey, n);
    ehem_key_details_free(d);
    return n;
}

static void expect_rc(const xwing_state *s, ehem_rc got, ehem_rc want,
                      long http, const char *what)
{
    const ehem_error *e = ehem_last_error(s->ctx);
    if (got != want || e->http_status != http) {
        fail_msg("%s: rc=%s http=%ld, wanted %s http=%ld (%s)", what,
                 ehem_rc_str(got), e->http_status, ehem_rc_str(want), http,
                 e->message);
    }
    printf("[test_xwing_live] %s -> %s, http %ld\n", what, ehem_rc_str(got),
           e->http_status);
}

/* -------------------------------------------------------------------------- */
/* Round trip, one login, implicit rejection, the low-order ct_X               */
/* -------------------------------------------------------------------------- */

static void test_xwing_roundtrip_one_login(void **state)
{
    xwing_state *s = *state;
    char kid_m[EHEM_KID_HEX_SIZE], kid_x[EHEM_KID_HEX_SIZE];
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    ehem_key_details *d = NULL;
    unsigned long n0;
    uint8_t ss[EHEM_MLKEM_SS_LEN];

    create_key(s, "MLKEM768", NULL, kid_m);
    create_key(s, "CURVE25519", NULL, kid_x);   /* default mode: ECDH */

    n0 = ehem_auth_test_acquisitions(s->ctx);
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_m, kid_x, &er), EHEM_OK, 0,
              "X-Wing encaps");
    assert_string_equal(er->alg, "X-Wing");
    assert_int_equal((int)er->ct_len, EHEM_XWING_CT_LEN);
    expect_rc(s, ehem_xwing_decaps(s->ctx, kid_m, kid_x, er->ct, er->ct_len,
                                   &ds), EHEM_OK, 0, "X-Wing decaps");
    assert_string_equal(ds->alg, "X-Wing");
    assert_memory_equal(ds->ss, er->ss, EHEM_MLKEM_SS_LEN);
    ehem_mlkem_secret_free(ds);
    ds = NULL;
    /* The pair's entry serves each key alone, too. */
    assert_int_equal(ehem_key_get(s->ctx, kid_m, &d), EHEM_OK);
    ehem_key_details_free(d);
    d = NULL;
    assert_int_equal(ehem_key_get(s->ctx, kid_x, &d), EHEM_OK);
    ehem_key_details_free(d);
    printf("[test_xwing_live] acquisitions for encaps + decaps + two gets: "
           "%lu\n", ehem_auth_test_acquisitions(s->ctx) - n0);
    assert_int_equal((int)(ehem_auth_test_acquisitions(s->ctx) - n0), 1);

    /* Implicit rejection on ct_M: 200, another ss. */
    memcpy(ss, er->ss, sizeof ss);
    er->ct[10] ^= 0x01;
    expect_rc(s, ehem_xwing_decaps(s->ctx, kid_m, kid_x, er->ct, er->ct_len,
                                   &ds), EHEM_OK, 0,
              "X-Wing decaps with one ct_M byte changed");
    assert_memory_not_equal(ds->ss, ss, EHEM_MLKEM_SS_LEN);
    ehem_mlkem_secret_free(ds);
    ds = NULL;
    er->ct[10] ^= 0x01;

    /* ct_X = 32 zero bytes, a low-order point: the X25519 step fails. */
    memset(er->ct + 1088, 0, 32);
    expect_rc(s, ehem_xwing_decaps(s->ctx, kid_m, kid_x, er->ct, er->ct_len,
                                   &ds), EHEM_ERR_DEVICE, 406,
              "X-Wing decaps with an all-zero ct_X");
    assert_null(ds);
    ehem_mlkem_encaps_result_free(er);
}

/* -------------------------------------------------------------------------- */
/* Key rules                                                                   */
/* -------------------------------------------------------------------------- */

static void test_xwing_key_rules(void **state)
{
    xwing_state *s = *state;
    char kid_m[EHEM_KID_HEX_SIZE], kid_x[EHEM_KID_HEX_SIZE];
    char kid_ed[EHEM_KID_HEX_SIZE], kid_xh[EHEM_KID_HEX_SIZE];
    char kid_512[EHEM_KID_HEX_SIZE], kid_mh[EHEM_KID_HEX_SIZE];
    char kid_gone[EHEM_KID_HEX_SIZE], kid_m2[EHEM_KID_HEX_SIZE];
    char kid_imp[EHEM_KID_HEX_SIZE];
    static uint8_t pk_m2[1600];
    size_t pk_m2_len;
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;

    create_key(s, "MLKEM768", NULL, kid_m);
    create_key(s, "CURVE25519", NULL, kid_x);

    create_key(s, "ED25519", NULL, kid_ed);
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_m, kid_ed, &er), EHEM_ERR_ARG,
              400, "X-Wing encaps, ext_kid an ED25519 key");
    create_key(s, "CURVE25519", "HPKE", kid_xh);
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_m, kid_xh, &er), EHEM_ERR_ARG,
              400, "X-Wing encaps, ext_kid an HPKE-mode CURVE25519 key");
    create_key(s, "MLKEM512", NULL, kid_512);
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_512, kid_x, &er), EHEM_ERR_ARG,
              400, "X-Wing encaps, kid an MLKEM512 key");
    assert_null(er);

    /* An HPKE-mode MLKEM768 kid: encaps yes, decaps no (hpke/open only). */
    create_key(s, "MLKEM768", "HPKE", kid_mh);
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_mh, kid_x, &er), EHEM_OK, 0,
              "X-Wing encaps, kid an HPKE-mode MLKEM768 key");
    expect_rc(s, ehem_xwing_decaps(s->ctx, kid_mh, kid_x, er->ct, er->ct_len,
                                   &ds), EHEM_ERR_ARG, 400,
              "X-Wing decaps, kid an HPKE-mode MLKEM768 key");
    assert_null(ds);
    ehem_mlkem_encaps_result_free(er);
    er = NULL;

    /* An ext_kid the device does not hold. */
    create_key(s, "CURVE25519", NULL, kid_gone);
    delete_key(s, kid_gone);
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_m, kid_gone, &er),
              EHEM_ERR_NOT_FOUND, 404, "X-Wing encaps, a deleted ext_kid");

    /* A public-only MLKEM768 kid (the public key of a device key that is
     * then deleted, imported): encaps works, decaps is the device's 400. */
    create_key(s, "MLKEM768", NULL, kid_m2);
    pk_m2_len = key_pubkey(s, kid_m2, pk_m2, sizeof pk_m2);
    assert_int_equal((int)pk_m2_len, 1184);
    delete_key(s, kid_m2);
    import_key(s, "MLKEM768", pk_m2, pk_m2_len, kid_imp);
    ehem_mlkem_encaps_result_free(er);
    er = NULL;
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_imp, kid_x, &er), EHEM_OK, 0,
              "X-Wing encaps, kid an imported MLKEM768 public key");
    expect_rc(s, ehem_xwing_decaps(s->ctx, kid_imp, kid_x, er->ct, er->ct_len,
                                   &ds), EHEM_ERR_ARG, 400,
              "X-Wing decaps, kid an imported MLKEM768 public key");
    ehem_mlkem_encaps_result_free(er);
}

/* -------------------------------------------------------------------------- */
/* External interop (OpenSSL >= 3.5)                                           */
/* -------------------------------------------------------------------------- */

static void test_xwing_external_crosscheck(void **state)
{
    xwing_state *s = *state;
    static uint8_t pk[REF_XWING_PUB_LEN], sk_m[REF_MLKEM_PRIV_MAX];
    static uint8_t ct[REF_XWING_CT_LEN];
    uint8_t sk_x[32], ss[32];
    size_t pk_m_len = 0, sk_m_len = 0, n;
    char kid_im[EHEM_KID_HEX_SIZE], kid_ix[EHEM_KID_HEX_SIZE];
    char kid_m[EHEM_KID_HEX_SIZE], kid_x[EHEM_KID_HEX_SIZE];
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    int rc;

    rc = ref_mlkem_keygen(768, pk, &pk_m_len, sk_m, &sk_m_len);
    if (rc != 0) {
        printf("[test_xwing_live] SKIP X-Wing external cross-check: "
               "crypto_ref on %s returned %s\n", ref_backend(),
               rc == CRYPTO_REF_UNSUPPORTED
                   ? "CRYPTO_REF_UNSUPPORTED (ML-KEM needs OpenSSL >= 3.5)"
                   : "an error");
        assert_int_equal(rc, CRYPTO_REF_UNSUPPORTED);
        return;
    }
    assert_int_equal((int)pk_m_len, 1184);
    assert_int_equal(ref_x25519_keygen(sk_x, pk + 1184), 0);

    /* Device → local: encapsulate to the imported pair. */
    import_key(s, "MLKEM768", pk, 1184, kid_im);
    import_key(s, "CURVE25519", pk + 1184, 32, kid_ix);
    expect_rc(s, ehem_xwing_encaps(s->ctx, kid_im, kid_ix, &er), EHEM_OK, 0,
              "X-Wing encaps to an imported crypto_ref pair");
    assert_int_equal(ref_xwing_decaps(sk_m, sk_m_len, sk_x, er->ct, ss), 0);
    assert_memory_equal(ss, er->ss, 32);
    printf("[test_xwing_live] device X-Wing encaps -> local decaps: same ss\n");
    expect_rc(s, ehem_xwing_decaps(s->ctx, kid_im, kid_ix, er->ct, er->ct_len,
                                   &ds), EHEM_ERR_ARG, 400,
              "X-Wing decaps on the imported (public-only) pair");
    ehem_mlkem_encaps_result_free(er);

    /* Local → device: pk_M ‖ pk_X of a device pair from ehem_key_get. */
    create_key(s, "MLKEM768", NULL, kid_m);
    create_key(s, "CURVE25519", NULL, kid_x);
    n = key_pubkey(s, kid_m, pk, 1184);
    assert_int_equal((int)n, 1184);
    n = key_pubkey(s, kid_x, pk + 1184, 32);
    assert_int_equal((int)n, 32);
    assert_int_equal(ref_xwing_encaps(pk, ct, ss), 0);
    expect_rc(s, ehem_xwing_decaps(s->ctx, kid_m, kid_x, ct, sizeof ct, &ds),
              EHEM_OK, 0, "device X-Wing decaps of a local encapsulation");
    assert_memory_equal(ds->ss, ss, 32);
    printf("[test_xwing_live] local X-Wing encaps -> device decaps: same "
           "ss\n");
    ehem_mlkem_secret_free(ds);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_xwing_roundtrip_one_login),
        cmocka_unit_test(test_xwing_key_rules),
        cmocka_unit_test(test_xwing_external_crosscheck),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

/*
 * test_pqc_live.c — live ML-KEM and ML-DSA on firmware 1.3.x: the KEM round
 * trips of all three sets, the decaps length / key rules and implicit
 * rejection, ML-DSA sign → device verify ± ctx, the HashML-DSA and external
 * mu modes, the fail-closed verify negatives, the key-type and unknown-kid
 * statuses, the 7300 B verify boundary, and — on an OpenSSL >= 3.5 build —
 * the external interop checks against crypto_ref (imported public keys).
 *
 * verifies: REQ-OPS-007 (live: MLKEM768 encaps → 32B ss + 1088B ct + alg
 *           "MLKEM768"; decaps(ct) → identical ss and alg "MLKEM768"
 *           (asserted); MLKEM512 / MLKEM1024 round trips with 768 / 1568 B
 *           ct; a 768-byte ct on the MLKEM768 key → EHEM_ERR_ARG / 400; a
 *           1087 / 1072-byte ct → EHEM_ERR_ARG / 0 (local); one changed byte
 *           → EHEM_OK with a different ss (implicit rejection); an HPKE-mode
 *           MLKEM768 key: encaps OK, decaps EHEM_ERR_ARG / 400; encaps on an
 *           MLDSA44 key → EHEM_ERR_ARG / 400; a deleted kid →
 *           EHEM_ERR_NOT_FOUND / 404; external: a crypto_ref ML-KEM-768
 *           public key imported → device encaps → local decaps equal, decaps
 *           on it → EHEM_ERR_ARG / 400, local encaps to the device key's
 *           pubkey → device decaps equal),
 *           REQ-OPS-008 (live: MLDSA65 sign → 3309B sig + alg "MLDSA65" →
 *           device verify EHEM_OK; one flipped bit → {"verified": false} →
 *           EHEM_ERR_VERIFY_FAILED, http_status 200; ctx round-trip OK and
 *           the cross-ctx verify → EHEM_ERR_VERIFY_FAILED, 200; MLDSA44
 *           round-trip with 2420B sig, and that signature against the
 *           MLDSA65 key [wrong size] → EHEM_ERR_VERIFY_FAILED, 200;
 *           HashML-DSA-SHA256 over SHA-256(msg): same-mode verify OK, pure
 *           verify of the digest VERIFY_FAILED; mu from the key_get pubkey,
 *           a ctx and the message: mu-mode sign → pure verify of the message
 *           with that ctx OK and mu-mode verify OK; an unknown mode sent
 *           verbatim → the device's 400 (EHEM_ERR_ARG); sign with an
 *           MLKEM768 kid → EHEM_ERR_ARG / 400; sign and verify with a deleted
 *           kid →
 *           EHEM_ERR_NOT_FOUND / 404; MLDSA87: a 798-byte message signs and
 *           verifies, a 2048-byte one's verify is EHEM_ERR_ARG / 0 locally;
 *           external: a crypto_ref ML-DSA-65 public key imported → a local
 *           pure signature with ctx verifies on the device, a tampered one
 *           VERIFY_FAILED, sign on the imported kid → ARG / 400, a device
 *           signature verifies locally),
 *           REQ-NET-007 (live: the ML-DSA-87 verify of a 2048-B message is
 *           refused before the device is contacted)
 *
 * Links ehem_test_support for crypto_ref (SHA-256 / SHAKE256 on both
 * backends; ML-KEM / ML-DSA on OpenSSL >= 3.5 — elsewhere the external
 * legs print a skip). The SDK calls are public API. Longer whole-request
 * timeout (ML-DSA keygen is slow). EHEMTEST hygiene per REQ-TEST-003.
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

static void create_key(pqc_state *s, const char *type, const char *mode,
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

static void import_key(pqc_state *s, const char *type, const uint8_t *pub,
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

/* Delete a key this test created, so its kid is one the device does not
 * hold (REQ-TEST-009: no fixed absent kid). */
static void delete_key(pqc_state *s, const char *kid)
{
    assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
    ehem_test_untrack(&s->reg, kid);
}

/* `got` must be `want` with http_status `http` (0 = a local refusal); the
 * outcome is printed for the record. */
static void expect_rc(const pqc_state *s, ehem_rc got, ehem_rc want,
                      long http, const char *what)
{
    const ehem_error *e = ehem_last_error(s->ctx);
    if (got != want || e->http_status != http) {
        fail_msg("%s: rc=%s http=%ld, wanted %s http=%ld (%s)", what,
                 ehem_rc_str(got), e->http_status, ehem_rc_str(want), http,
                 e->message);
    }
    printf("[test_pqc_live] %s -> %s, http %ld\n", what, ehem_rc_str(got),
           e->http_status);
}

static void skip_note(const char *what, int rc)
{
    printf("[test_pqc_live] SKIP %s: crypto_ref on %s returned %s\n", what,
           ref_backend(),
           rc == CRYPTO_REF_UNSUPPORTED ? "CRYPTO_REF_UNSUPPORTED (ML-KEM / "
           "ML-DSA need OpenSSL >= 3.5)" : "an error");
}

/* The public key of a device key (heap copy in *pub). */
static size_t key_pubkey(pqc_state *s, const char *kid, uint8_t **pub)
{
    ehem_key_details *d = NULL;
    size_t n;

    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_non_null(d->pubkey);
    n = d->pubkey_len;
    *pub = malloc(n);
    assert_non_null(*pub);
    memcpy(*pub, d->pubkey, n);
    ehem_key_details_free(d);
    return n;
}

static const uint8_t MSG[] = "pqc-signed by test_pqc_live on the HEM";
#define MSG_LEN (sizeof MSG - 1)

/* -------------------------------------------------------------------------- */
/* ML-KEM                                                                      */
/* -------------------------------------------------------------------------- */

/* One round trip on `kid`: encaps → `want_alg` and a ct of `ct_len`, decaps
 * → the same ss and alg. */
static void mlkem_roundtrip(pqc_state *s, const char *kid,
                            const char *want_alg, size_t ct_len)
{
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;

    assert_int_equal(ehem_mlkem_encaps(s->ctx, kid, &er), EHEM_OK);
    assert_string_equal(er->alg, want_alg);
    assert_int_equal((int)er->ct_len, (int)ct_len);
    assert_int_equal(ehem_mlkem_decaps(s->ctx, kid, er->ct, er->ct_len, &ds),
                     EHEM_OK);
    assert_memory_equal(ds->ss, er->ss, EHEM_MLKEM_SS_LEN);
    assert_string_equal(ds->alg, want_alg);
    printf("[test_pqc_live] %s round trip: ct %u B, decaps alg \"%s\"\n",
           want_alg, (unsigned)er->ct_len, ds->alg);
    ehem_mlkem_secret_free(ds);
    ehem_mlkem_encaps_result_free(er);
}

static void test_mlkem_roundtrips_and_rules(void **state)
{
    pqc_state *s = *state;
    char kid768[EHEM_KID_HEX_SIZE], kid512[EHEM_KID_HEX_SIZE];
    char kid1024[EHEM_KID_HEX_SIZE], kid_hpke[EHEM_KID_HEX_SIZE];
    char kid_dsa[EHEM_KID_HEX_SIZE];
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    static uint8_t ct768[768];
    uint8_t ss[EHEM_MLKEM_SS_LEN];

    /* MLKEM768: the full contract; the decaps alg is reliable on 1.3.x
     * (asserted — the 1.x probe). */
    create_key(s, "MLKEM768", NULL, kid768);
    mlkem_roundtrip(s, kid768, "MLKEM768", 1088);

    assert_int_equal(ehem_mlkem_encaps(s->ctx, kid768, &er), EHEM_OK);
    memcpy(ss, er->ss, sizeof ss);

    /* Lengths: 1072 / 1087 fit no set → refused locally; 768 is another
     * set's size → the device's 400. */
    expect_rc(s, ehem_mlkem_decaps(s->ctx, kid768, er->ct, er->ct_len - 16,
                                   &ds), EHEM_ERR_ARG, 0,
              "MLKEM768 decaps of a 1072-byte ct");
    expect_rc(s, ehem_mlkem_decaps(s->ctx, kid768, er->ct, 1087, &ds),
              EHEM_ERR_ARG, 0, "MLKEM768 decaps of a 1087-byte ct");
    memcpy(ct768, er->ct, sizeof ct768);
    expect_rc(s, ehem_mlkem_decaps(s->ctx, kid768, ct768, sizeof ct768, &ds),
              EHEM_ERR_ARG, 400, "MLKEM768 decaps of a 768-byte ct");
    assert_null(ds);

    /* Implicit rejection: one changed byte → 200 with another ss. */
    er->ct[100] ^= 0x01;
    expect_rc(s, ehem_mlkem_decaps(s->ctx, kid768, er->ct, er->ct_len, &ds),
              EHEM_OK, 0, "MLKEM768 decaps of a tampered ct");
    assert_memory_not_equal(ds->ss, ss, EHEM_MLKEM_SS_LEN);
    ehem_mlkem_secret_free(ds);
    ds = NULL;
    ehem_mlkem_encaps_result_free(er);
    er = NULL;

    /* The other two sets. */
    create_key(s, "MLKEM512", NULL, kid512);
    mlkem_roundtrip(s, kid512, "MLKEM512", 768);
    create_key(s, "MLKEM1024", NULL, kid1024);
    mlkem_roundtrip(s, kid1024, "MLKEM1024", 1568);

    /* An HPKE-mode key: encaps yes, decaps no (its secret is hpke/open's). */
    create_key(s, "MLKEM768", "HPKE", kid_hpke);
    expect_rc(s, ehem_mlkem_encaps(s->ctx, kid_hpke, &er), EHEM_OK, 0,
              "HPKE-mode MLKEM768 encaps");
    expect_rc(s, ehem_mlkem_decaps(s->ctx, kid_hpke, er->ct, er->ct_len, &ds),
              EHEM_ERR_ARG, 400, "HPKE-mode MLKEM768 decaps");
    ehem_mlkem_encaps_result_free(er);
    er = NULL;

    /* Another family; a kid the device does not hold. */
    create_key(s, "MLDSA44", NULL, kid_dsa);
    expect_rc(s, ehem_mlkem_encaps(s->ctx, kid_dsa, &er), EHEM_ERR_ARG, 400,
              "encaps on an MLDSA44 key");
    delete_key(s, kid512);
    expect_rc(s, ehem_mlkem_encaps(s->ctx, kid512, &er), EHEM_ERR_NOT_FOUND,
              404, "encaps on a deleted kid");
    assert_null(er);
}

/* External interop (OpenSSL >= 3.5): a crypto_ref ML-KEM-768 key pair whose
 * public key is imported; the device encapsulates to it and the local
 * decapsulation agrees; decaps on the imported (public-only) kid is the
 * device's 400; a local encapsulation to a device key's pubkey decapsulates
 * on the device to the same ss. */
static void test_mlkem_external_crosscheck(void **state)
{
    pqc_state *s = *state;
    static uint8_t pub[REF_MLKEM_PUB_MAX], priv[REF_MLKEM_PRIV_MAX];
    static uint8_t ct[REF_MLKEM_CT_MAX];
    char kid_imp[EHEM_KID_HEX_SIZE], kid_dev[EHEM_KID_HEX_SIZE];
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ds = NULL;
    uint8_t ss[32], *dev_pub = NULL;
    size_t pub_len = 0, priv_len = 0, ct_len = 0, dev_pub_len;
    int rc;

    rc = ref_mlkem_keygen(768, pub, &pub_len, priv, &priv_len);
    if (rc != 0) {
        skip_note("ML-KEM-768 external cross-check", rc);
        assert_int_equal(rc, CRYPTO_REF_UNSUPPORTED);
        return;
    }
    assert_int_equal((int)pub_len, 1184);
    import_key(s, "MLKEM768", pub, pub_len, kid_imp);

    /* Device → local. */
    expect_rc(s, ehem_mlkem_encaps(s->ctx, kid_imp, &er), EHEM_OK, 0,
              "encaps to an imported ML-KEM-768 public key");
    assert_int_equal((int)er->ct_len, 1088);
    assert_int_equal(ref_mlkem_decaps(768, priv, priv_len, er->ct, er->ct_len,
                                      ss), 0);
    assert_memory_equal(ss, er->ss, 32);
    printf("[test_pqc_live] device encaps -> local decaps: same ss\n");
    expect_rc(s, ehem_mlkem_decaps(s->ctx, kid_imp, er->ct, er->ct_len, &ds),
              EHEM_ERR_ARG, 400, "decaps on the imported public key");
    ehem_mlkem_encaps_result_free(er);

    /* Local → device. */
    create_key(s, "MLKEM768", NULL, kid_dev);
    dev_pub_len = key_pubkey(s, kid_dev, &dev_pub);
    assert_int_equal((int)dev_pub_len, 1184);
    assert_int_equal(ref_mlkem_encaps(768, dev_pub, dev_pub_len, ct, &ct_len,
                                      ss), 0);
    expect_rc(s, ehem_mlkem_decaps(s->ctx, kid_dev, ct, ct_len, &ds), EHEM_OK,
              0, "device decaps of a local encapsulation");
    assert_memory_equal(ds->ss, ss, 32);
    printf("[test_pqc_live] local encaps -> device decaps: same ss\n");
    ehem_mlkem_secret_free(ds);
    free(dev_pub);
}

/* -------------------------------------------------------------------------- */
/* ML-DSA                                                                      */
/* -------------------------------------------------------------------------- */

/* One ML-DSA verify of MSG, the outcome printed for the record. */
static ehem_rc mldsa_verify_logged(pqc_state *s, const char *what,
                                   const char *kid,
                                   const uint8_t *sctx, size_t sctx_len,
                                   const ehem_mldsa_signature *sig)
{
    ehem_rc rc = ehem_mldsa_verify(s->ctx, kid, NULL, MSG, MSG_LEN, sctx,
                                   sctx_len, sig->sig, sig->sig_len);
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

    /* MLDSA65: sign → device verify (pure: mode NULL, the 1.x body). */
    create_key(s, "MLDSA65", NULL, kid65);
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid65, NULL, MSG, MSG_LEN, NULL,
                                     0, &sig), EHEM_OK);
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
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid65, NULL, MSG, MSG_LEN,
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
    create_key(s, "MLDSA44", NULL, kid44);
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid44, NULL, MSG, MSG_LEN, NULL,
                                     0, &sig), EHEM_OK);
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

/* The 1.3.1 modes on an MLDSA65 key — HashML-DSA-SHA256 over the host's
 * digest (and -SHA384 / -SHA512), external mu from the key_get pubkey — and
 * the key-type / unknown-kid statuses of sign and verify. */
static void test_mldsa_modes_and_statuses(void **state)
{
    pqc_state *s = *state;
    char kid65[EHEM_KID_HEX_SIZE], kid_kem[EHEM_KID_HEX_SIZE];
    char kid_gone[EHEM_KID_HEX_SIZE];
    ehem_mldsa_signature *sig = NULL;
    static const uint8_t sctx[6] = { 'm', 'u', '-', 'c', 't', 'x' };
    uint8_t digest[64], tr[64], mu[64], zero = 0, clen = (uint8_t)sizeof sctx;
    uint8_t *pub = NULL;
    size_t pub_len;
    ref_part parts[5];
    int rc;

    create_key(s, "MLDSA65", NULL, kid65);

    /* HashML-DSA-SHA256: msg = SHA-256(MSG). */
    assert_int_equal(ref_sha256(MSG, MSG_LEN, digest), 0);
    expect_rc(s, ehem_mldsa_sign(s->ctx, kid65, EHEM_MLDSA_MODE_HASH_SHA256,
                                 digest, 32, NULL, 0, &sig), EHEM_OK, 0,
              "HashML-DSA-SHA256 sign");
    assert_int_equal((int)sig->sig_len, 3309);
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, EHEM_MLDSA_MODE_HASH_SHA256,
                                   digest, 32, NULL, 0, sig->sig,
                                   sig->sig_len), EHEM_OK, 0,
              "HashML-DSA-SHA256 verify in the same mode");
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, NULL, digest, 32, NULL, 0,
                                   sig->sig, sig->sig_len),
              EHEM_ERR_VERIFY_FAILED, 200,
              "HashML-DSA-SHA256 signature verified as pure ML-DSA");
    ehem_mldsa_signature_free(sig);
    sig = NULL;

    /* The other two digests, with a context (any 48 / 64 bytes the host
     * calls a digest). */
    memset(digest, 0x5a, sizeof digest);
    expect_rc(s, ehem_mldsa_sign(s->ctx, kid65, EHEM_MLDSA_MODE_HASH_SHA384,
                                 digest, 48, sctx, sizeof sctx, &sig),
              EHEM_OK, 0, "HashML-DSA-SHA384 sign with ctx");
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, EHEM_MLDSA_MODE_HASH_SHA384,
                                   digest, 48, sctx, sizeof sctx, sig->sig,
                                   sig->sig_len), EHEM_OK, 0,
              "HashML-DSA-SHA384 verify");
    ehem_mldsa_signature_free(sig);
    sig = NULL;
    expect_rc(s, ehem_mldsa_sign(s->ctx, kid65, EHEM_MLDSA_MODE_HASH_SHA512,
                                 digest, 64, NULL, 0, &sig), EHEM_OK, 0,
              "HashML-DSA-SHA512 sign");
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, EHEM_MLDSA_MODE_HASH_SHA512,
                                   digest, 64, NULL, 0, sig->sig,
                                   sig->sig_len), EHEM_OK, 0,
              "HashML-DSA-SHA512 verify");
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, EHEM_MLDSA_MODE_MU,
                                   digest, 64, NULL, 0, sig->sig,
                                   sig->sig_len), EHEM_ERR_VERIFY_FAILED, 200,
              "HashML-DSA-SHA512 signature verified in mu mode");
    ehem_mldsa_signature_free(sig);
    sig = NULL;

    /* External mu (FIPS 204 Alg. 7 line 6): tr = SHAKE256(pk, 64), mu =
     * SHAKE256(tr || 0x00 || len(ctx) || ctx || M, 64). */
    pub_len = key_pubkey(s, kid65, &pub);
    assert_int_equal((int)pub_len, 1952);
    parts[0].data = pub;
    parts[0].len = pub_len;
    rc = ref_shake256(parts, 1, tr, sizeof tr);
    if (rc == 0) {
        parts[0].data = tr;
        parts[0].len = sizeof tr;
        parts[1].data = &zero;
        parts[1].len = 1;
        parts[2].data = &clen;
        parts[2].len = 1;
        parts[3].data = sctx;
        parts[3].len = sizeof sctx;
        parts[4].data = MSG;
        parts[4].len = MSG_LEN;
        rc = ref_shake256(parts, 5, mu, sizeof mu);
    }
    if (rc != 0) {
        skip_note("ML-DSA-mu (SHAKE256)", rc);
    } else {
        expect_rc(s, ehem_mldsa_sign(s->ctx, kid65, EHEM_MLDSA_MODE_MU, mu,
                                     sizeof mu, NULL, 0, &sig), EHEM_OK, 0,
                  "ML-DSA-mu sign");
        expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, NULL, MSG, MSG_LEN,
                                       sctx, sizeof sctx, sig->sig,
                                       sig->sig_len), EHEM_OK, 0,
                  "mu signature verified as pure ML-DSA of the message + ctx");
        expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, EHEM_MLDSA_MODE_MU, mu,
                                       sizeof mu, NULL, 0, sig->sig,
                                       sig->sig_len), EHEM_OK, 0,
                  "mu signature verified in mu mode");
        expect_rc(s, ehem_mldsa_verify(s->ctx, kid65, NULL, MSG, MSG_LEN,
                                       NULL, 0, sig->sig, sig->sig_len),
                  EHEM_ERR_VERIFY_FAILED, 200,
                  "mu signature verified as pure without the ctx");
        ehem_mldsa_signature_free(sig);
        sig = NULL;
    }
    free(pub);

    /* A mode the SDK does not know is sent verbatim: the device's 400. */
    expect_rc(s, ehem_mldsa_sign(s->ctx, kid65, "ML-DSA-X", MSG, MSG_LEN,
                                 NULL, 0, &sig), EHEM_ERR_ARG, 400,
              "ML-DSA sign with the unknown mode \"ML-DSA-X\"");

    /* Statuses: an ML-KEM kid; a kid the device does not hold. */
    create_key(s, "MLKEM768", NULL, kid_kem);
    expect_rc(s, ehem_mldsa_sign(s->ctx, kid_kem, NULL, MSG, MSG_LEN, NULL, 0,
                                 &sig), EHEM_ERR_ARG, 400,
              "ML-DSA sign with an MLKEM768 kid");
    create_key(s, "MLDSA44", NULL, kid_gone);
    delete_key(s, kid_gone);
    expect_rc(s, ehem_mldsa_sign(s->ctx, kid_gone, NULL, MSG, MSG_LEN, NULL,
                                 0, &sig), EHEM_ERR_NOT_FOUND, 404,
              "ML-DSA sign with a deleted kid");
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid_gone, NULL, MSG, MSG_LEN, NULL,
                                   0, digest, 64), EHEM_ERR_NOT_FOUND, 404,
              "ML-DSA verify with a deleted kid");
    assert_null(sig);
}

/* External interop (OpenSSL >= 3.5): a crypto_ref ML-DSA-65 public key
 * imported; a local pure signature with ctx verifies on the device by that
 * kid, a tampered copy does not; sign on the imported kid is the device's
 * 400; a device signature verifies locally against key_get's pubkey. */
static void test_mldsa_external_crosscheck(void **state)
{
    pqc_state *s = *state;
    static uint8_t pub[REF_MLDSA_PUB_MAX], priv[REF_MLDSA_PRIV_MAX];
    static uint8_t lsig[REF_MLDSA_SIG_MAX];
    static const uint8_t sctx[4] = { 'e', 'x', 't', '!' };
    char kid_imp[EHEM_KID_HEX_SIZE], kid_dev[EHEM_KID_HEX_SIZE];
    ehem_mldsa_signature *sig = NULL;
    uint8_t *dev_pub = NULL;
    size_t pub_len = 0, priv_len = 0, lsig_len = 0, dev_pub_len;
    int rc;

    rc = ref_mldsa_keygen(65, pub, &pub_len, priv, &priv_len);
    if (rc != 0) {
        skip_note("ML-DSA-65 external cross-check", rc);
        assert_int_equal(rc, CRYPTO_REF_UNSUPPORTED);
        return;
    }
    assert_int_equal((int)pub_len, 1952);
    import_key(s, "MLDSA65", pub, pub_len, kid_imp);
    assert_int_equal(ref_mldsa_sign(65, priv, priv_len, MSG, MSG_LEN, sctx,
                                    sizeof sctx, lsig, &lsig_len), 0);
    assert_int_equal((int)lsig_len, 3309);
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid_imp, NULL, MSG, MSG_LEN, sctx,
                                   sizeof sctx, lsig, lsig_len), EHEM_OK, 0,
              "device verify of a local ML-DSA-65 signature (imported key)");
    lsig[7] ^= 0x80;
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid_imp, NULL, MSG, MSG_LEN, sctx,
                                   sizeof sctx, lsig, lsig_len),
              EHEM_ERR_VERIFY_FAILED, 200,
              "device verify of a tampered local signature");
    expect_rc(s, ehem_mldsa_sign(s->ctx, kid_imp, NULL, MSG, MSG_LEN, NULL, 0,
                                 &sig), EHEM_ERR_ARG, 400,
              "ML-DSA sign on the imported public key");

    create_key(s, "MLDSA65", NULL, kid_dev);
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid_dev, NULL, MSG, MSG_LEN,
                                     sctx, sizeof sctx, &sig), EHEM_OK);
    dev_pub_len = key_pubkey(s, kid_dev, &dev_pub);
    assert_int_equal(ref_mldsa_verify(65, dev_pub, dev_pub_len, MSG, MSG_LEN,
                                      sctx, sizeof sctx, sig->sig,
                                      sig->sig_len), 0);
    printf("[test_pqc_live] a device ML-DSA-65 signature verifies locally\n");
    ehem_mldsa_signature_free(sig);
    free(dev_pub);
}

/* -------------------------------------------------------------------------- */
/* The device body limit (REQ-NET-007)                                         */
/* -------------------------------------------------------------------------- */

/* verifies: REQ-NET-007, REQ-OPS-008 */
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
    create_key(s, "MLDSA87", NULL, kid87);

    /* 798 B of message, pure, no ctx: the largest verify body that fits
     * (7297 B) — signs and verifies. */
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid87, NULL, msg, 798, NULL, 0,
                                     &sig), EHEM_OK);
    assert_string_equal(sig->alg, "MLDSA87");
    assert_int_equal((int)sig->sig_len, 4627);
    expect_rc(s, ehem_mldsa_verify(s->ctx, kid87, NULL, msg, 798, NULL, 0,
                                   sig->sig, sig->sig_len), EHEM_OK, 0,
              "ML-DSA-87 verify of a 798-B message (7297-B body)");
    ehem_mldsa_signature_free(sig);
    sig = NULL;

    /* The sign body of 2048 B (~2.8 KB) fits the device limit. */
    assert_int_equal(ehem_mldsa_sign(s->ctx, kid87, NULL, msg, 2048, NULL, 0,
                                     &sig), EHEM_OK);

    /* Its verify body (6172 + 2732 base64 chars + framing) exceeds 7300 B:
     * the SDK refuses it locally — ARG, http_status 0 (no device status). */
    rc = ehem_mldsa_verify(s->ctx, kid87, NULL, msg, 2048, NULL, 0,
                           sig->sig, sig->sig_len);
    printf("[test_pqc_live] ML-DSA-87 verify of a 2048-B message: rc=%s "
           "http=%ld (%s)\n", ehem_rc_str(rc),
           ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->message);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(s->ctx)->message,
                           "exceeds the device limit of 7300 B (use "
                           "HashML-DSA or ML-DSA-mu for long messages)"));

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
        cmocka_unit_test(test_mlkem_roundtrips_and_rules),
        cmocka_unit_test(test_mlkem_external_crosscheck),
        cmocka_unit_test(test_mldsa_roundtrips_ctx_and_negatives),
        cmocka_unit_test(test_mldsa_modes_and_statuses),
        cmocka_unit_test(test_mldsa_external_crosscheck),
        cmocka_unit_test(test_mldsa87_long_verify_refused_locally),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

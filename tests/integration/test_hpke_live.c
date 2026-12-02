/*
 * test_hpke_live.c — live HPKE (RFC 9180) seal / open on firmware 1.3.x:
 * every KEM on an EHEMTEST key created with mode "HPKE", the X-Wing pair, the
 * 3 × 3 suites, the boundaries, the refusals and the 406 cases, the external
 * `pubkey` recipient, and — through the backend-free RFC 9180 reference of
 * tests/support/hpke_ref.c, proven on the RFC vectors by test_hpke_ref —
 * the device's output opened locally and local output opened on the device.
 *
 * verifies: REQ-OPS-015, REQ-OPS-016 (live: SECP256R1 / 384R1 / 521R1,
 *           CURVE25519, CURVE448, MLKEM512 / 768 / 1024 keys created with
 *           mode "HPKE" — the listed type carries HPKE and parses to
 *           EHEM_KEY_MODE_HPKE alone — seal to the kid with the default
 *           suite → the KEM's name, id, default KDF / AEAD, Nenc and
 *           ct_len = msg_len + 16; open → the plaintext, the suite equal to
 *           the seal's; the MLKEM768 + CURVE25519 HPKE pair → "X-Wing", ids
 *           647a-0001-0002, a 1120-byte enc, opened with the pair;
 *           DHKEM-X25519 across the 3 KDF x 3 AEAD suites; msg 2048, info 128
 *           and aad 256 sealed and opened, msg 2049 → EHEM_ERR_ARG / 0; seal
 *           to a CURVE25519 key pair without the HPKE flag →
 *           EHEM_ERR_SCOPE_DENIED / 403 with the two-cause detail, to an
 *           imported ED25519 public key, an AES256 key and an X-Wing pair of
 *           other types → EHEM_ERR_ARG / 400, to ED25519 / SECP256K1 key
 *           pairs → ARG / 400 (the OAS) or SCOPE_DENIED / 403 (the virtual
 *           HEM's order — printed), to a deleted kid → EHEM_ERR_NOT_FOUND /
 *           404; open with a non-HPKE CURVE25519 pair → SCOPE_DENIED / 403
 *           with the detail, with an imported public-only CURVE25519 key
 *           and with an ED25519 key pair → ARG / 400, a 33-byte enc on the CURVE25519 HPKE key → ARG / 400,
 *           a deleted kid → NOT_FOUND / 404; another aad / info / aead or
 *           one ct byte changed → EHEM_ERR_DEVICE / 406 with the open
 *           detail, the MLKEM768 HPKE key with one enc byte changed → 406;
 *           the `pubkey` recipient — ehem_key_get(kid).pubkey of the
 *           CURVE25519 and the SECP256R1 (33-byte compressed) HPKE keys →
 *           opened on the device with the kid, no acquisition; a context
 *           that never logged in → EHEM_ERR_AUTH_FAILED / 401 "log in
 *           first"; external, every backend: a crypto_ref X25519 / P-256 /
 *           P-384 / P-521 / X448 key pair sealed to as pubkey + kem (P-256
 *           also compressed) and, imported as an EHEMTEST key, by kid —
 *           each opened locally to the message; a local seal to each device
 *           HPKE DHKEM key's pubkey (NIST decompressed) opened on the
 *           device; on OpenSSL >= 3.5 the same for ML-KEM-512 / 768 / 1024
 *           and X-Wing — elsewhere the skip is printed)
 *
 * Links ehem_test_support for crypto_ref / hpke_ref and the hidden
 * acquisition counter (proto_auth.h); the SDK calls are public API. EHEMTEST
 * hygiene per REQ-TEST-003.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "crypto_ref.h"
#include "hpke_ref.h"
#include "integration_env.h"
#include "ehem_test_keys.h"
#include "proto_auth.h"            /* ehem_auth_test_acquisitions */

#define TAG "[test_hpke_live]"

typedef struct hpke_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} hpke_state;

static int setup(void **state)
{
    hpke_state *s = calloc(1, sizeof *s);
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
    hpke_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static void create_key(hpke_state *s, const char *type, const char *mode,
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
        fail_msg("create %s mode %s: %s", type, mode ? mode : "(none)",
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
}

static void import_key(hpke_state *s, const char *type, const uint8_t *pub,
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
    if (ehem_key_import(s->ctx, &p, kid) != EHEM_OK) {
        fail_msg("import %s (%u B): %s", type, (unsigned)pub_len,
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
}

static void delete_key(hpke_state *s, const char *kid)
{
    assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
    ehem_test_untrack(&s->reg, kid);
}

/* The public key of a device key into `out` (capacity `cap`); its length. */
static size_t key_pubkey(hpke_state *s, const char *kid, uint8_t *out,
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

static void expect_rc(const hpke_state *s, ehem_rc got, ehem_rc want,
                      long http, const char *what)
{
    const ehem_error *e = ehem_last_error(s->ctx);
    if (got != want || e->http_status != http) {
        fail_msg("%s: rc=%s http=%ld, wanted %s http=%ld (%s)", what,
                 ehem_rc_str(got), e->http_status, ehem_rc_str(want), http,
                 e->message);
    }
    printf(TAG " %s -> %s, http %ld\n", what, ehem_rc_str(got),
           e->http_status);
}

/* A key pair of a type that is no HPKE KEM: the OAS (7390-7397: key type →
 * 400, then the HPKE flag → 403) and the firmware at 1.3.1 (hpke_load,
 * hem_hpke.c:723-726) answer 400; the virtual HEM checks the HPKE flag of a
 * key pair first (hem-playground server/sim/crypto.mjs hpkeSeal) and answers
 * 403 — FW-1.3.1-DIFFERENCES. Either is accepted here and the one met is
 * printed; the SDK maps both through the device table. */
static void expect_400_or_flag_403(const hpke_state *s, ehem_rc got,
                                   const char *what)
{
    const ehem_error *e = ehem_last_error(s->ctx);
    if (!(got == EHEM_ERR_ARG && e->http_status == 400) &&
        !(got == EHEM_ERR_SCOPE_DENIED && e->http_status == 403)) {
        fail_msg("%s: rc=%s http=%ld, wanted ARG / 400 (OAS) or "
                 "SCOPE_DENIED / 403 (the virtual HEM's order) (%s)", what,
                 ehem_rc_str(got), e->http_status, e->message);
    }
    printf(TAG " %s -> %s, http %ld (%s)\n", what, ehem_rc_str(got),
           e->http_status,
           e->http_status == 400 ? "the OAS / firmware 1.3.1 order"
                                 : "the HPKE flag checked before the type");
}

/* The last detail contains `part`. */
static void expect_detail(const hpke_state *s, const char *part)
{
    const char *m = ehem_last_error(s->ctx)->message;
    if (strstr(m, part) == NULL) {
        fail_msg("detail '%s' lacks '%s'", m, part);
    }
}

/* Params for a stored recipient / key (kid [+ ext_kid]) with the optional
 * members. */
static void kid_params(ehem_hpke_params *p, const char *kid,
                       const char *ext_kid, const char *kdf,
                       const char *aead, const uint8_t *info,
                       size_t info_len, const uint8_t *aad, size_t aad_len)
{
    ehem_hpke_params_init(p);
    p->kid = kid;
    p->ext_kid = ext_kid;
    p->kdf = kdf;
    p->aead = aead;
    p->info = info;
    p->info_len = info_len;
    p->aad = aad;
    p->aad_len = aad_len;
}

static void fill(uint8_t *p, size_t n, unsigned seed)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 29u + (i >> 7));
    }
}

static const char *kdf_name(uint16_t id)
{
    return id == 1 ? EHEM_HPKE_KDF_SHA256
           : id == 2 ? EHEM_HPKE_KDF_SHA384 : EHEM_HPKE_KDF_SHA512;
}

static const char *aead_name(uint16_t id)
{
    return id == 1 ? EHEM_HPKE_AEAD_AES128_GCM
           : id == 2 ? EHEM_HPKE_AEAD_AES256_GCM
                     : EHEM_HPKE_AEAD_CHACHA20_POLY1305;
}

/* The suite of a result is the expected one. */
static void expect_suite(const ehem_hpke_suite *g, const char *kem,
                         uint16_t kem_id, uint16_t kdf_id, uint16_t aead_id)
{
    assert_string_equal(g->kem, kem);
    assert_int_equal(g->kem_id, kem_id);
    assert_int_equal(g->kdf_id, kdf_id);
    assert_int_equal(g->aead_id, aead_id);
    assert_string_equal(g->kdf, kdf_name(kdf_id));
    assert_string_equal(g->aead, aead_name(aead_id));
}

/* The HPKE key types (OAS 7347-7368): the type, the KEM name and id, the
 * default KDF / AEAD ids (the MLS suites), Nenc, Npk (uncompressed), the
 * NIST curve bits (0 otherwise). */
typedef struct kem_row {
    const char *type;
    const char *kem;
    uint16_t    kem_id, kdf_id, aead_id;
    size_t      nenc, npk;
    int         bits;
} kem_row;

static const kem_row KEMS[] = {
    { "SECP256R1",  EHEM_HPKE_KEM_P256,      0x0010, 1, 1, 65,   65,   256 },
    { "SECP384R1",  EHEM_HPKE_KEM_P384,      0x0011, 2, 2, 97,   97,   384 },
    { "SECP521R1",  EHEM_HPKE_KEM_P521,      0x0012, 3, 2, 133,  133,  521 },
    { "CURVE25519", EHEM_HPKE_KEM_X25519,    0x0020, 1, 1, 32,   32,   0 },
    { "CURVE448",   EHEM_HPKE_KEM_X448,      0x0021, 3, 2, 56,   56,   0 },
    { "MLKEM512",   EHEM_HPKE_KEM_MLKEM512,  0x0040, 1, 1, 768,  800,  0 },
    { "MLKEM768",   EHEM_HPKE_KEM_MLKEM768,  0x0041, 1, 2, 1088, 1184, 0 },
    { "MLKEM1024",  EHEM_HPKE_KEM_MLKEM1024, 0x0042, 3, 2, 1568, 1568, 0 },
};
#define N_KEMS (sizeof KEMS / sizeof KEMS[0])

static const uint8_t INFO[] = "EHEMTEST hpke info";
static const uint8_t AAD[] = "EHEMTEST hpke aad";
#define INFO_LEN (sizeof INFO - 1)
#define AAD_LEN  (sizeof AAD - 1)

/* Seal `msg` to `kid` [+ ext_kid] and open it on the device with the same
 * key and params: the plaintext and the suite equal; the sealed message in
 * *sealed (caller frees) when non-NULL. */
static void roundtrip(hpke_state *s, const ehem_hpke_params *p,
                      const uint8_t *msg, size_t msg_len, const char *what,
                      ehem_hpke_sealed **sealed)
{
    ehem_hpke_sealed *sl = NULL;
    ehem_hpke_opened *o = NULL;
    char w[160];

    snprintf(w, sizeof w, "seal %s (%u B)", what, (unsigned)msg_len);
    expect_rc(s, ehem_hpke_seal(s->ctx, p, msg, msg_len, &sl), EHEM_OK, 0, w);
    assert_int_equal((int)sl->ct_len, (int)(msg_len + EHEM_HPKE_TAG_LEN));
    snprintf(w, sizeof w, "open %s", what);
    expect_rc(s, ehem_hpke_open(s->ctx, p, sl->enc, sl->enc_len, sl->ct,
                                sl->ct_len, &o), EHEM_OK, 0, w);
    assert_int_equal((int)o->plaintext_len, (int)msg_len);
    assert_memory_equal(o->plaintext, msg, msg_len);
    assert_memory_equal(&o->suite, &sl->suite, sizeof o->suite);
    ehem_hpke_opened_free(o);
    if (sealed != NULL) {
        *sealed = sl;
    } else {
        ehem_hpke_sealed_free(sl);
    }
}

/* -------------------------------------------------------------------------- */
/* Every KEM, the X-Wing pair                                                 */
/* -------------------------------------------------------------------------- */

static void test_hpke_every_kem(void **state)
{
    hpke_state *s = *state;
    char kid[N_KEMS][EHEM_KID_HEX_SIZE], kid_x[EHEM_KID_HEX_SIZE];
    uint8_t msg[100];
    ehem_hpke_params p;
    ehem_hpke_sealed *sl = NULL;
    size_t i;

    fill(msg, sizeof msg, 7);
    for (i = 0; i < N_KEMS; i++) {
        const kem_row *k = &KEMS[i];
        ehem_key_details *d = NULL;
        ehem_key_type_info ti;
        char w[96];

        create_key(s, k->type, "HPKE", kid[i]);
        assert_int_equal(ehem_key_get(s->ctx, kid[i], &d), EHEM_OK);
        printf(TAG " %s created with mode HPKE: type '%s'\n", k->type,
               d->type);
        assert_non_null(strstr(d->type, "HPKE"));
        assert_int_equal(ehem_key_type_parse(d->type, &ti), EHEM_OK);
        assert_int_equal(ti.modes, EHEM_KEY_MODE_HPKE);
        ehem_key_details_free(d);

        kid_params(&p, kid[i], NULL, NULL, NULL, NULL, 0, NULL, 0);
        snprintf(w, sizeof w, "%s (default suite)", k->type);
        roundtrip(s, &p, msg, sizeof msg, w, &sl);
        expect_suite(&sl->suite, k->kem, k->kem_id, k->kdf_id, k->aead_id);
        assert_int_equal((int)sl->enc_len, (int)k->nenc);
        printf(TAG " %s: kem %s 0x%04x, kdf 0x%04x, aead 0x%04x, enc %u B, "
               "ct %u B\n", k->type, sl->suite.kem, sl->suite.kem_id,
               sl->suite.kdf_id, sl->suite.aead_id, (unsigned)sl->enc_len,
               (unsigned)sl->ct_len);
        ehem_hpke_sealed_free(sl);
        sl = NULL;
    }

    /* X-Wing: the MLKEM768 HPKE key (KEMS[6]) + a CURVE25519 HPKE key. */
    create_key(s, "CURVE25519", "HPKE", kid_x);
    kid_params(&p, kid[6], kid_x, NULL, NULL, NULL, 0, NULL, 0);
    roundtrip(s, &p, msg, sizeof msg, "X-Wing pair (default suite)", &sl);
    expect_suite(&sl->suite, EHEM_HPKE_KEM_XWING, 0x647A, 1, 2);
    assert_int_equal((int)sl->enc_len, EHEM_XWING_CT_LEN);
    printf(TAG " X-Wing: suite %04x-%04x-%04x, enc %u B\n", sl->suite.kem_id,
           sl->suite.kdf_id, sl->suite.aead_id, (unsigned)sl->enc_len);
    ehem_hpke_sealed_free(sl);
    ehem_test_cleanup(s->ctx, &s->reg);
}

/* -------------------------------------------------------------------------- */
/* The 3 x 3 suites, the boundaries                                           */
/* -------------------------------------------------------------------------- */

static void test_hpke_suites_and_boundaries(void **state)
{
    hpke_state *s = *state;
    static uint8_t big[EHEM_HPKE_MSG_MAX + 1];
    uint8_t info[EHEM_HPKE_INFO_MAX], aad[EHEM_HPKE_AAD_MAX], msg[40];
    char kid[EHEM_KID_HEX_SIZE];
    ehem_hpke_params p;
    ehem_hpke_sealed *sl = NULL;
    uint16_t kdf, aead;

    fill(msg, sizeof msg, 3);
    fill(big, sizeof big, 5);
    fill(info, sizeof info, 9);
    fill(aad, sizeof aad, 11);
    create_key(s, "CURVE25519", "HPKE", kid);
    for (kdf = 1; kdf <= 3; kdf++) {
        for (aead = 1; aead <= 3; aead++) {
            char w[96];
            kid_params(&p, kid, NULL, kdf_name(kdf), aead_name(aead), INFO,
                       INFO_LEN, AAD, AAD_LEN);
            snprintf(w, sizeof w, "DHKEM-X25519 %s / %s", kdf_name(kdf),
                     aead_name(aead));
            roundtrip(s, &p, msg, sizeof msg, w, &sl);
            expect_suite(&sl->suite, EHEM_HPKE_KEM_X25519, 0x0020, kdf, aead);
            ehem_hpke_sealed_free(sl);
            sl = NULL;
        }
    }
    /* The boundaries: msg 2048, info 128, aad 256 together. */
    kid_params(&p, kid, NULL, NULL, NULL, info, sizeof info, aad, sizeof aad);
    roundtrip(s, &p, big, EHEM_HPKE_MSG_MAX, "msg 2048 + info 128 + aad 256",
              NULL);
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, big, EHEM_HPKE_MSG_MAX + 1, &sl),
              EHEM_ERR_ARG, 0, "seal msg 2049 (refused locally)");
    assert_null(sl);
    ehem_test_cleanup(s->ctx, &s->reg);
}

/* -------------------------------------------------------------------------- */
/* Refusals                                                                   */
/* -------------------------------------------------------------------------- */

static void test_hpke_seal_refusals(void **state)
{
    hpke_state *s = *state;
    char kid_ecdh[EHEM_KID_HEX_SIZE], kid_ed[EHEM_KID_HEX_SIZE];
    char kid_k1[EHEM_KID_HEX_SIZE], kid_gone[EHEM_KID_HEX_SIZE];
    char kid_512[EHEM_KID_HEX_SIZE], kid_xh[EHEM_KID_HEX_SIZE];
    char kid_edi[EHEM_KID_HEX_SIZE], kid_aes[EHEM_KID_HEX_SIZE];
    const uint8_t msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t ed_pub[32];
    ehem_hpke_params p;
    ehem_hpke_sealed *sl = NULL;

    /* A key pair without the HPKE flag (the default mode ECDH). */
    create_key(s, "CURVE25519", NULL, kid_ecdh);
    kid_params(&p, kid_ecdh, NULL, NULL, NULL, NULL, 0, NULL, 0);
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl),
              EHEM_ERR_SCOPE_DENIED, 403,
              "seal to a CURVE25519 key pair without the HPKE flag");
    expect_detail(s, "or the recipient key pair lacks the HPKE mode (create "
                     "it with mode \"HPKE\")");
    /* Not an HPKE KEM type: key pairs (the order differs on the virtual
     * HEM, above), then a public-only ED25519 key and a symmetric key —
     * 400 everywhere (no private part, so no HPKE flag rule). */
    create_key(s, "ED25519", NULL, kid_ed);
    p.kid = kid_ed;
    expect_400_or_flag_403(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg,
                                             &sl),
                           "seal to an ED25519 key pair");
    create_key(s, "SECP256K1", "ECDH", kid_k1);
    p.kid = kid_k1;
    expect_400_or_flag_403(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg,
                                             &sl),
                           "seal to a SECP256K1 key pair");
    assert_int_equal((int)key_pubkey(s, kid_ed, ed_pub, sizeof ed_pub), 32);
    delete_key(s, kid_ed);
    import_key(s, "ED25519", ed_pub, sizeof ed_pub, kid_edi);
    p.kid = kid_edi;
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl),
              EHEM_ERR_ARG, 400, "seal to an imported ED25519 public key");
    create_key(s, "AES256", NULL, kid_aes);
    p.kid = kid_aes;
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl),
              EHEM_ERR_ARG, 400, "seal to an AES256 key");
    /* An X-Wing pair of other types (MLKEM512 + CURVE25519, both HPKE). */
    create_key(s, "MLKEM512", "HPKE", kid_512);
    create_key(s, "CURVE25519", "HPKE", kid_xh);
    kid_params(&p, kid_512, kid_xh, NULL, NULL, NULL, 0, NULL, 0);
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl),
              EHEM_ERR_ARG, 400, "seal to an MLKEM512 + CURVE25519 pair");
    /* A kid the device does not hold. */
    create_key(s, "CURVE25519", "HPKE", kid_gone);
    delete_key(s, kid_gone);
    kid_params(&p, kid_gone, NULL, NULL, NULL, NULL, 0, NULL, 0);
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl),
              EHEM_ERR_NOT_FOUND, 404, "seal to a deleted kid");
    assert_null(sl);
    ehem_test_cleanup(s->ctx, &s->reg);
}

static void test_hpke_open_refusals(void **state)
{
    hpke_state *s = *state;
    char kid_ecdh[EHEM_KID_HEX_SIZE], kid_imp[EHEM_KID_HEX_SIZE];
    char kid_h[EHEM_KID_HEX_SIZE], kid_gone[EHEM_KID_HEX_SIZE];
    char kid_ed[EHEM_KID_HEX_SIZE];
    uint8_t enc[33], ct[40], priv[32], pub[32];
    ehem_hpke_params p;
    ehem_hpke_opened *o = NULL;

    fill(enc, sizeof enc, 1);
    fill(ct, sizeof ct, 2);
    create_key(s, "CURVE25519", NULL, kid_ecdh);
    kid_params(&p, kid_ecdh, NULL, NULL, NULL, NULL, 0, NULL, 0);
    expect_rc(s, ehem_hpke_open(s->ctx, &p, enc, 32, ct, sizeof ct, &o),
              EHEM_ERR_SCOPE_DENIED, 403,
              "open with a CURVE25519 key pair without the HPKE flag");
    expect_detail(s, "or the key lacks the HPKE mode (open needs a key "
                     "created with mode \"HPKE\")");
    /* A public-only (imported) CURVE25519 key. */
    assert_int_equal(ref_x25519_keygen(priv, pub), 0);
    import_key(s, "CURVE25519", pub, sizeof pub, kid_imp);
    p.kid = kid_imp;
    expect_rc(s, ehem_hpke_open(s->ctx, &p, enc, 32, ct, sizeof ct, &o),
              EHEM_ERR_ARG, 400, "open with an imported CURVE25519 key");
    /* A private key of a type that is no HPKE KEM. */
    create_key(s, "ED25519", NULL, kid_ed);
    p.kid = kid_ed;
    expect_rc(s, ehem_hpke_open(s->ctx, &p, enc, 32, ct, sizeof ct, &o),
              EHEM_ERR_ARG, 400, "open with an ED25519 key pair");
    /* A 33-byte enc on the X25519 HPKE key: Nenc 32, checked after the key
     * lookup. */
    create_key(s, "CURVE25519", "HPKE", kid_h);
    p.kid = kid_h;
    expect_rc(s, ehem_hpke_open(s->ctx, &p, enc, 33, ct, sizeof ct, &o),
              EHEM_ERR_ARG, 400, "open with a 33-byte enc (X25519 key)");
    create_key(s, "CURVE25519", "HPKE", kid_gone);
    delete_key(s, kid_gone);
    p.kid = kid_gone;
    expect_rc(s, ehem_hpke_open(s->ctx, &p, enc, 32, ct, sizeof ct, &o),
              EHEM_ERR_NOT_FOUND, 404, "open with a deleted kid");
    assert_null(o);
    ehem_test_cleanup(s->ctx, &s->reg);
}

/* Another aad, info or aead, a changed ct byte, a changed ML-KEM enc byte →
 * the device's 406 with the open detail. */
static void test_hpke_open_failures(void **state)
{
    hpke_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE], kid_m[EHEM_KID_HEX_SIZE];
    const uint8_t other[4] = { 'o', 't', 'h', 'r' };
    uint8_t msg[64];
    ehem_hpke_params p, q;
    ehem_hpke_sealed *sl = NULL;
    ehem_hpke_opened *o = NULL;

    fill(msg, sizeof msg, 21);
    create_key(s, "CURVE25519", "HPKE", kid);
    kid_params(&p, kid, NULL, NULL, NULL, INFO, INFO_LEN, AAD, AAD_LEN);
    roundtrip(s, &p, msg, sizeof msg, "CURVE25519 with info + aad", &sl);

    q = p;
    q.aad = other;
    q.aad_len = sizeof other;
    expect_rc(s, ehem_hpke_open(s->ctx, &q, sl->enc, sl->enc_len, sl->ct,
                                sl->ct_len, &o), EHEM_ERR_DEVICE, 406,
              "open with another aad");
    expect_detail(s, "HPKE open failed: authentication (ct, info, aad, kdf / "
                     "aead or key differ from the sealing side) or an "
                     "invalid enc");
    q = p;
    q.info = other;
    q.info_len = sizeof other;
    expect_rc(s, ehem_hpke_open(s->ctx, &q, sl->enc, sl->enc_len, sl->ct,
                                sl->ct_len, &o), EHEM_ERR_DEVICE, 406,
              "open with another info");
    q = p;
    q.aead = EHEM_HPKE_AEAD_CHACHA20_POLY1305;   /* sealed with AES128-GCM */
    expect_rc(s, ehem_hpke_open(s->ctx, &q, sl->enc, sl->enc_len, sl->ct,
                                sl->ct_len, &o), EHEM_ERR_DEVICE, 406,
              "open with another aead");
    sl->ct[5] ^= 0x01;
    expect_rc(s, ehem_hpke_open(s->ctx, &p, sl->enc, sl->enc_len, sl->ct,
                                sl->ct_len, &o), EHEM_ERR_DEVICE, 406,
              "open with one ct byte changed");
    sl->ct[5] ^= 0x01;
    expect_rc(s, ehem_hpke_open(s->ctx, &p, sl->enc, sl->enc_len, sl->ct,
                                sl->ct_len, &o), EHEM_OK, 0,
              "open of the restored ct");
    ehem_hpke_opened_free(o);
    o = NULL;
    ehem_hpke_sealed_free(sl);
    sl = NULL;

    /* ML-KEM implicit rejection: a changed enc decapsulates to another
     * secret, the tag fails. */
    create_key(s, "MLKEM768", "HPKE", kid_m);
    kid_params(&p, kid_m, NULL, NULL, NULL, NULL, 0, NULL, 0);
    roundtrip(s, &p, msg, sizeof msg, "MLKEM768", &sl);
    sl->enc[100] ^= 0x01;
    expect_rc(s, ehem_hpke_open(s->ctx, &p, sl->enc, sl->enc_len, sl->ct,
                                sl->ct_len, &o), EHEM_ERR_DEVICE, 406,
              "open with one MLKEM768 enc byte changed");
    assert_null(o);
    ehem_hpke_sealed_free(sl);
    ehem_test_cleanup(s->ctx, &s->reg);
}

/* -------------------------------------------------------------------------- */
/* The pubkey recipient                                                       */
/* -------------------------------------------------------------------------- */

static void test_hpke_pubkey_recipient(void **state)
{
    hpke_state *s = *state;
    char kid_x[EHEM_KID_HEX_SIZE], kid_p[EHEM_KID_HEX_SIZE];
    uint8_t pub[REF_EC_PUB_MAX], msg[48];
    size_t pub_len;
    ehem_hpke_params p, q;
    ehem_hpke_sealed *sl = NULL;
    ehem_hpke_opened *o = NULL;
    ehem_ctx *fresh = NULL;
    unsigned long n0;
    int i;

    fill(msg, sizeof msg, 33);
    ehem_hpke_params_init(&p);  /* set in the loop, read again after it */
    create_key(s, "CURVE25519", "HPKE", kid_x);
    create_key(s, "SECP256R1", "HPKE", kid_p);
    for (i = 0; i < 2; i++) {
        const char *kid = (i == 0) ? kid_x : kid_p;
        pub_len = key_pubkey(s, kid, pub, sizeof pub);
        assert_int_equal((int)pub_len, (i == 0) ? 32 : 33);   /* compressed */
        ehem_hpke_params_init(&p);
        p.pubkey = pub;
        p.pubkey_len = pub_len;
        p.kem = (i == 0) ? EHEM_HPKE_KEM_X25519 : EHEM_HPKE_KEM_P256;
        p.info = INFO;
        p.info_len = INFO_LEN;
        n0 = ehem_auth_test_acquisitions(s->ctx);
        expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl),
                  EHEM_OK, 0,
                  (i == 0) ? "seal to the X25519 key's pubkey (32 B)"
                           : "seal to the P-256 key's pubkey (33 B "
                             "compressed)");
        printf(TAG " pubkey seal acquisitions: %lu\n",
               ehem_auth_test_acquisitions(s->ctx) - n0);
        assert_int_equal((int)(ehem_auth_test_acquisitions(s->ctx) - n0), 0);
        kid_params(&q, kid, NULL, NULL, NULL, INFO, INFO_LEN, NULL, 0);
        expect_rc(s, ehem_hpke_open(s->ctx, &q, sl->enc, sl->enc_len, sl->ct,
                                    sl->ct_len, &o), EHEM_OK, 0,
                  "open it on the device with the kid");
        assert_memory_equal(o->plaintext, msg, sizeof msg);
        ehem_hpke_opened_free(o);
        o = NULL;
        ehem_hpke_sealed_free(sl);
        sl = NULL;
    }

    /* A context that never logged in: no Authorization header → 401. */
    assert_int_equal(ehem_test_ctx(&fresh), EHEM_OK);
    {
        const ehem_error *e;
        ehem_rc rc = ehem_hpke_seal(fresh, &p, msg, sizeof msg, &sl);
        e = ehem_last_error(fresh);
        printf(TAG " pubkey seal, never logged in -> %s, http %ld (%s)\n",
               ehem_rc_str(rc), e->http_status, e->message);
        assert_int_equal(rc, EHEM_ERR_AUTH_FAILED);
        assert_int_equal(e->http_status, 401);
        assert_non_null(strstr(e->message, "log in first (ehem_login or "
                                           "ehem_login_mobile)"));
        assert_null(sl);
    }
    ehem_ctx_destroy(fresh);
    ehem_test_cleanup(s->ctx, &s->reg);
}

/* -------------------------------------------------------------------------- */
/* External cross-checks against hpke_ref                                     */
/* -------------------------------------------------------------------------- */

/* A local key pair for `kem`: pub (the HPKE form: NIST uncompressed) and the
 * recipient for hpke_ref; 0, CRYPTO_REF_UNSUPPORTED or -1. `sk` /
 * `sk_x` / `pub` are the caller's buffers. */
static int local_keypair(const kem_row *k, uint16_t kem, uint8_t *pub,
                         size_t *pub_len, uint8_t *sk, size_t *sk_len,
                         uint8_t sk_x[32])
{
    if (kem == REF_HPKE_KEM_XWING) {
        size_t ml = 0;
        int rc = ref_mlkem_keygen(768, pub, &ml, sk, sk_len);
        if (rc == 0) {
            rc = ref_x25519_keygen(sk_x, pub + ml);
            *pub_len = ml + 32;
        }
        return rc;
    }
    if (k->bits != 0) {
        return ref_ec_keygen(k->bits, sk, sk_len, pub, pub_len);
    }
    if (kem == REF_HPKE_KEM_X25519) {
        *sk_len = *pub_len = 32;
        return ref_x25519_keygen(sk, pub);
    }
    if (kem == REF_HPKE_KEM_X448) {
        *sk_len = *pub_len = 56;
        return ref_x448_keygen(sk, pub);
    }
    return ref_mlkem_keygen((kem == REF_HPKE_KEM_MLKEM512) ? 512
                            : (kem == REF_HPKE_KEM_MLKEM768) ? 768 : 1024,
                            pub, pub_len, sk, sk_len);
}

/* The SEC1 compressed form of an uncompressed point (the import form). */
static size_t compress_point(const uint8_t *u, size_t u_len, uint8_t *out)
{
    size_t field = (u_len - 1) / 2;
    out[0] = (uint8_t)(0x02 | (u[u_len - 1] & 1u));
    memcpy(out + 1, u + 1, field);
    return field + 1;
}

/* Open a device-sealed message locally; the message comes back. */
static void open_locally(const ehem_hpke_sealed *sl,
                         const ref_hpke_recipient *r, const uint8_t *msg,
                         size_t msg_len, const char *what)
{
    uint8_t pt[EHEM_HPKE_MSG_MAX];
    int rc = ref_hpke_open(sl->suite.kem_id, sl->suite.kdf_id,
                           sl->suite.aead_id, r, sl->enc, sl->enc_len, INFO,
                           INFO_LEN, AAD, AAD_LEN, sl->ct, sl->ct_len, pt);
    if (rc != 0) {
        fail_msg("%s: local RFC 9180 open of the device's output: %d", what,
                 rc);
    }
    assert_memory_equal(pt, msg, msg_len);
    printf(TAG " %s: the device's seal opens locally (RFC 9180 reference)\n",
           what);
}

/*
 * One KEM, three directions: (a) the device seals to a local key pair's
 * public key given as pubkey + kem (NIST: uncompressed, P-256 also
 * compressed) → local open; (b) the same public key imported as an EHEMTEST
 * key (NIST compressed; X-Wing as the MLKEM768 + CURVE25519 pair), sealed to
 * by kid — no flag needed → local open; (c) a local seal to the public key
 * of a device key created with mode HPKE (ehem_key_get; NIST compressed,
 * decompressed by the reference for its kem_context) → the device opens it.
 * Returns 0 (skip printed) when the backend lacks the KEM, else 1.
 */
static int external_kem(hpke_state *s, const kem_row *k, uint16_t kem,
                         const char *kem_name, const char *type)
{
    static uint8_t pub[REF_HPKE_PK_MAX], sk[3200], dpub[REF_HPKE_PK_MAX];
    static uint8_t enc[REF_HPKE_ENC_MAX];
    uint8_t sk_x[32], cpub[REF_EC_PUB_MAX], msg[77], ct[77 + 16];
    size_t pub_len = 0, sk_len = 0, dpub_len, enc_len = 0, n;
    char kid_i[EHEM_KID_HEX_SIZE], kid_ix[EHEM_KID_HEX_SIZE];
    char kid_d[EHEM_KID_HEX_SIZE], kid_dx[EHEM_KID_HEX_SIZE];
    ref_hpke_recipient r;
    ehem_hpke_params p;
    ehem_hpke_sealed *sl = NULL;
    ehem_hpke_opened *o = NULL;
    char w[128];
    int rc;

    rc = local_keypair(k, kem, pub, &pub_len, sk, &sk_len, sk_x);
    if (rc != 0) {
        printf(TAG " SKIP %s external cross-check: crypto_ref on %s returned "
               "%s\n", kem_name, ref_backend(),
               rc == CRYPTO_REF_UNSUPPORTED
                   ? "CRYPTO_REF_UNSUPPORTED (ML-KEM / X-Wing need OpenSSL "
                     ">= 3.5; X448 a library with Curve448)"
                   : "an error");
        assert_int_equal(rc, CRYPTO_REF_UNSUPPORTED);
        return 0;
    }
    fill(msg, sizeof msg, (unsigned)kem);
    memset(&r, 0, sizeof r);
    r.sk = sk;
    r.sk_len = sk_len;
    r.sk_x = (kem == REF_HPKE_KEM_XWING) ? sk_x : NULL;
    r.pk = pub;
    r.pk_len = pub_len;

    /* (a) pubkey + kem. */
    ehem_hpke_params_init(&p);
    p.pubkey = pub;
    p.pubkey_len = pub_len;
    p.kem = kem_name;
    p.info = INFO;
    p.info_len = INFO_LEN;
    p.aad = AAD;
    p.aad_len = AAD_LEN;
    snprintf(w, sizeof w, "seal to a local %s key as pubkey (%u B)", kem_name,
             (unsigned)pub_len);
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl), EHEM_OK, 0,
              w);
    assert_string_equal(sl->suite.kem, kem_name);
    assert_int_equal(sl->suite.kem_id, kem);
    open_locally(sl, &r, msg, sizeof msg, w);
    ehem_hpke_sealed_free(sl);
    sl = NULL;
    if (k != NULL && k->bits == 256) {
        p.pubkey = cpub;
        p.pubkey_len = compress_point(pub, pub_len, cpub);
        expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl),
                  EHEM_OK, 0, "seal to the local P-256 key, compressed (33 B)");
        open_locally(sl, &r, msg, sizeof msg, "P-256 compressed pubkey");
        ehem_hpke_sealed_free(sl);
        sl = NULL;
    }

    /* (b) the same key imported (public-only: no HPKE flag needed). */
    if (kem == REF_HPKE_KEM_XWING) {
        import_key(s, "MLKEM768", pub, 1184, kid_i);
        import_key(s, "CURVE25519", pub + 1184, 32, kid_ix);
        kid_params(&p, kid_i, kid_ix, NULL, NULL, INFO, INFO_LEN, AAD,
                   AAD_LEN);
    } else if (k->bits != 0) {
        n = compress_point(pub, pub_len, cpub);
        import_key(s, type, cpub, n, kid_i);
        kid_params(&p, kid_i, NULL, NULL, NULL, INFO, INFO_LEN, AAD, AAD_LEN);
    } else {
        import_key(s, type, pub, pub_len, kid_i);
        kid_params(&p, kid_i, NULL, NULL, NULL, INFO, INFO_LEN, AAD, AAD_LEN);
    }
    snprintf(w, sizeof w, "seal to the imported %s key by kid", kem_name);
    expect_rc(s, ehem_hpke_seal(s->ctx, &p, msg, sizeof msg, &sl), EHEM_OK, 0,
              w);
    assert_int_equal(sl->suite.kem_id, kem);
    open_locally(sl, &r, msg, sizeof msg, w);
    ehem_hpke_sealed_free(sl);
    sl = NULL;

    /* (c) a local seal to a device HPKE key; the device opens it. */
    if (kem == REF_HPKE_KEM_XWING) {
        create_key(s, "MLKEM768", "HPKE", kid_d);
        create_key(s, "CURVE25519", "HPKE", kid_dx);
        dpub_len = key_pubkey(s, kid_d, dpub, sizeof dpub);
        assert_int_equal((int)dpub_len, 1184);
        dpub_len += key_pubkey(s, kid_dx, dpub + 1184, 32);
        kid_params(&p, kid_d, kid_dx, NULL, NULL, INFO, INFO_LEN, AAD,
                   AAD_LEN);
    } else {
        create_key(s, type, "HPKE", kid_d);
        dpub_len = key_pubkey(s, kid_d, dpub, sizeof dpub);
        kid_params(&p, kid_d, NULL, NULL, NULL, INFO, INFO_LEN, AAD, AAD_LEN);
    }
    rc = ref_hpke_seal(kem, (k != NULL) ? k->kdf_id : 1,
                       (k != NULL) ? k->aead_id : 2, dpub, dpub_len, INFO,
                       INFO_LEN, AAD, AAD_LEN, msg, sizeof msg, enc, &enc_len,
                       ct);
    assert_int_equal(rc, 0);
    snprintf(w, sizeof w, "device open of a local %s seal (pkR %u B from "
             "ehem_key_get)", kem_name, (unsigned)dpub_len);
    expect_rc(s, ehem_hpke_open(s->ctx, &p, enc, enc_len, ct, sizeof ct, &o),
              EHEM_OK, 0, w);
    assert_memory_equal(o->plaintext, msg, sizeof msg);
    ehem_hpke_opened_free(o);
    ehem_test_cleanup(s->ctx, &s->reg);
    return 1;
}

/* DHKEM-X25519, -P256, -P384, -P521 on every backend; DHKEM-X448 where the
 * library has Curve448. */
static void test_hpke_external_dhkem(void **state)
{
    hpke_state *s = *state;
    size_t i;
    for (i = 0; i < 5; i++) {
        const kem_row *k = &KEMS[i];
        int ran = external_kem(s, k, k->kem_id, k->kem, k->type);
        if (k->kem_id != REF_HPKE_KEM_X448) {
            assert_true(ran);
        }
    }
    /* A non-default suite through the reference too: X25519 with
     * HKDF-SHA512 / ChaCha20-Poly1305 both ways. */
    {
        char kid[EHEM_KID_HEX_SIZE];
        uint8_t pub[32], msg[19], enc[32], ct[19 + 16];
        size_t enc_len = 0;
        ehem_hpke_params p;
        ehem_hpke_opened *o = NULL;

        fill(msg, sizeof msg, 77);
        create_key(s, "CURVE25519", "HPKE", kid);
        assert_int_equal((int)key_pubkey(s, kid, pub, sizeof pub), 32);
        assert_int_equal(ref_hpke_seal(REF_HPKE_KEM_X25519, 3, 3, pub, 32,
                                       INFO, INFO_LEN, AAD, AAD_LEN, msg,
                                       sizeof msg, enc, &enc_len, ct), 0);
        kid_params(&p, kid, NULL, EHEM_HPKE_KDF_SHA512,
                   EHEM_HPKE_AEAD_CHACHA20_POLY1305, INFO, INFO_LEN, AAD,
                   AAD_LEN);
        expect_rc(s, ehem_hpke_open(s->ctx, &p, enc, enc_len, ct, sizeof ct,
                                    &o), EHEM_OK, 0,
                  "device open of a local X25519 / SHA512 / ChaCha20 seal");
        assert_memory_equal(o->plaintext, msg, sizeof msg);
        expect_suite(&o->suite, EHEM_HPKE_KEM_X25519, 0x0020, 3, 3);
        ehem_hpke_opened_free(o);
        ehem_test_cleanup(s->ctx, &s->reg);
    }
}

/* ML-KEM-512 / 768 / 1024 and X-Wing: OpenSSL >= 3.5 only (skip printed). */
static void test_hpke_external_pqc(void **state)
{
    hpke_state *s = *state;
    size_t i;
    for (i = 5; i < N_KEMS; i++) {
        external_kem(s, &KEMS[i], KEMS[i].kem_id, KEMS[i].kem, KEMS[i].type);
    }
    {
        /* X-Wing defaults (SHA256 / AES256-GCM) on its own row. */
        static const kem_row XW = { "X-Wing", EHEM_HPKE_KEM_XWING, 0x647A, 1,
                                    2, 1120, 1216, 0 };
        external_kem(s, &XW, REF_HPKE_KEM_XWING, EHEM_HPKE_KEM_XWING, NULL);
    }
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_hpke_every_kem),
        cmocka_unit_test(test_hpke_suites_and_boundaries),
        cmocka_unit_test(test_hpke_seal_refusals),
        cmocka_unit_test(test_hpke_open_refusals),
        cmocka_unit_test(test_hpke_open_failures),
        cmocka_unit_test(test_hpke_pubkey_recipient),
        cmocka_unit_test(test_hpke_external_dhkem),
        cmocka_unit_test(test_hpke_external_pqc),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

/*
 * test_keygen_matrix_live.c — the M5 per-family generation matrix.
 *
 * verifies: REQ-TEST-004 (for every one of the 24 types firmware 1.3.1
 *           creates — OAS 1.3.1 11417-11420, SHA1 included: create an
 *           EHEMTEST key (the four NIST-P/K types with mode ECDH,ExDSA — a
 *           SECP* key without a mode has no usage flag on 1.3.x) → find it in
 *           a full list walk and capture its flag-set type string → get: the
 *           list-style record — type equal to the list entry's, the created
 *           label, created / updated present — and the REQ-KEY-006
 *           classification cross-check (family, pubkey_len of the asymmetric
 *           rows, no material for the symmetric ones) → for the six
 *           ExDSA-capable families sign, check the signature is exactly the
 *           classifier's sig_len (ECDSA raw r || s 64 / 96 / 132 / 64,
 *           Ed25519 64, Ed448 114) and verify it locally with the crypto shim
 *           (raw form, decision D6) → delete → a get of the kid is
 *           EHEM_ERR_NOT_FOUND / 404), REQ-KEY-006 (the 24 list / get type
 *           strings, printed, each classified to its family)
 *
 * Runs one family at a time with at most ONE matrix key alive (create → …→
 * delete before the next), so it never leans on the device's small repo
 * capacity. A mid-family failure still deletes the live key (teardown cleanup
 * over the tracked registry). Links the STATIC lib + internal headers (via
 * ehem_test_support) for the crypto shim's local verify, the same exception
 * test_sign_live takes. Label `integration` (REQ-TEST-004 rev 6; it was
 * `disruptive` from 2026-08-06 to 2026-12-13 for the fw 1.2.2 stall). Skipped
 * (exit 77) unless EHEM_TEST_URL + EHEM_TEST_PASSPHRASE. Keys are
 * EHEMTEST-labeled and cleaned pass-or-fail (REQ-TEST-003). Every delete
 * leaves a deleted record in the append-only key store (24 per run) until a
 * reclaim (REQ-SYS-017).
 */
#define _POSIX_C_SOURCE 199309L   /* nanosleep, struct timespec under -std=c99 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "crypto_shim.h"      /* internal: local verify */
#include "integration_env.h"
#include "ehem_test_keys.h"

/* How the sign leg verifies a family's signature (if it can sign at all). */
typedef enum {
    SIG_NONE = 0,       /* not an ExDSA-capable family */
    SIG_ECDSA,          /* raw r || s over a hash — ehem_ecdsa_verify */
    SIG_ED25519,        /* raw 64-byte — ehem_ed25519_verify */
    SIG_ED448           /* raw 114-byte — ehem_ed448_verify */
} sig_kind;

typedef struct {
    const char       *type;         /* device create `type` literal */
    const char       *mode;         /* create mode, or NULL */
    ehem_key_family   family;       /* expected classifier family */
    int               asymmetric;   /* 1 → get returns a fixed-size pubkey */
    sig_kind          sig;          /* how (if) this family signs */
    ehem_ecdsa_curve  curve;        /* for SIG_ECDSA */
    const char       *alg;          /* sign selector, for signable families */
} matrix_row;

/* The full firmware 1.3.1 create vocabulary — the 24 KeymgmtTypeName values
 * (OAS 1.3.1 11417-11420; Firmware/src/api_keymgmt.c at tag 1.3.1). A future
 * type is one row. NIST-P/K are created ECDH,ExDSA so the sign leg is
 * exercised (without a mode they have no usage flag, OAS 4743-4746); SHA1 is
 * the 20-byte HOTP / TOTP seed — a symmetric row with no sign leg. */
static const matrix_row MATRIX[] = {
    { "SECP256R1", "ECDH,ExDSA", EHEM_KEY_FAMILY_SECP256R1, 1, SIG_ECDSA,
      EHEM_ECDSA_SECP256R1, EHEM_SIGN_ALG_SHA256_ECDSA },
    { "SECP384R1", "ECDH,ExDSA", EHEM_KEY_FAMILY_SECP384R1, 1, SIG_ECDSA,
      EHEM_ECDSA_SECP384R1, EHEM_SIGN_ALG_SHA384_ECDSA },
    { "SECP521R1", "ECDH,ExDSA", EHEM_KEY_FAMILY_SECP521R1, 1, SIG_ECDSA,
      EHEM_ECDSA_SECP521R1, EHEM_SIGN_ALG_SHA512_ECDSA },
    { "SECP256K1", "ECDH,ExDSA", EHEM_KEY_FAMILY_SECP256K1, 1, SIG_ECDSA,
      EHEM_ECDSA_SECP256K1, EHEM_SIGN_ALG_SHA256_ECDSA },
    { "ED25519", NULL, EHEM_KEY_FAMILY_ED25519, 1, SIG_ED25519,
      EHEM_ECDSA_SECP256R1, EHEM_SIGN_ALG_ED25519 },
    { "ED448", NULL, EHEM_KEY_FAMILY_ED448, 1, SIG_ED448,
      EHEM_ECDSA_SECP256R1, EHEM_SIGN_ALG_ED448 },
    { "CURVE25519", NULL, EHEM_KEY_FAMILY_CURVE25519, 1, SIG_NONE, 0, NULL },
    { "CURVE448", NULL, EHEM_KEY_FAMILY_CURVE448, 1, SIG_NONE, 0, NULL },
    { "SHA2-256", NULL, EHEM_KEY_FAMILY_HMAC_SHA2_256, 0, SIG_NONE, 0, NULL },
    { "SHA2-384", NULL, EHEM_KEY_FAMILY_HMAC_SHA2_384, 0, SIG_NONE, 0, NULL },
    { "SHA2-512", NULL, EHEM_KEY_FAMILY_HMAC_SHA2_512, 0, SIG_NONE, 0, NULL },
    { "SHA3-256", NULL, EHEM_KEY_FAMILY_HMAC_SHA3_256, 0, SIG_NONE, 0, NULL },
    { "SHA3-384", NULL, EHEM_KEY_FAMILY_HMAC_SHA3_384, 0, SIG_NONE, 0, NULL },
    { "SHA3-512", NULL, EHEM_KEY_FAMILY_HMAC_SHA3_512, 0, SIG_NONE, 0, NULL },
    { "SHA1", NULL, EHEM_KEY_FAMILY_HMAC_SHA1, 0, SIG_NONE, 0, NULL },
    { "AES128", NULL, EHEM_KEY_FAMILY_AES128, 0, SIG_NONE, 0, NULL },
    { "AES192", NULL, EHEM_KEY_FAMILY_AES192, 0, SIG_NONE, 0, NULL },
    { "AES256", NULL, EHEM_KEY_FAMILY_AES256, 0, SIG_NONE, 0, NULL },
    { "MLKEM512", NULL, EHEM_KEY_FAMILY_MLKEM512, 1, SIG_NONE, 0, NULL },
    { "MLKEM768", NULL, EHEM_KEY_FAMILY_MLKEM768, 1, SIG_NONE, 0, NULL },
    { "MLKEM1024", NULL, EHEM_KEY_FAMILY_MLKEM1024, 1, SIG_NONE, 0, NULL },
    { "MLDSA44", NULL, EHEM_KEY_FAMILY_MLDSA44, 1, SIG_NONE, 0, NULL },
    { "MLDSA65", NULL, EHEM_KEY_FAMILY_MLDSA65, 1, SIG_NONE, 0, NULL },
    { "MLDSA87", NULL, EHEM_KEY_FAMILY_MLDSA87, 1, SIG_NONE, 0, NULL },
};
#define MATRIX_LEN (sizeof MATRIX / sizeof MATRIX[0])

typedef struct {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} matrix_state;

/*
 * The dev device closes TCP after every response and its reachability is
 * intermittent (see project notes); a ~100-request sequential matrix reliably
 * trips at least one transient connect/read timeout. The SDK does no network
 * retries by design (ARCHITECTURE §7 — the caller's job), so the test tolerates
 * the flake: transient network errors are retried a few times with a short
 * settle; device/protocol errors are never retried (a real failure fails fast).
 */
/* Tolerate the device's per-response flake (it closes TCP after every response
 * and an occasional fresh connect is refused/times out) with a bounded retry —
 * ~8 tries over ~40 s per op. A device that is genuinely DOWN for minutes is
 * out of scope: the test fails rather than hanging indefinitely, which is the
 * correct signal (rerun when the device is stable). */
#define MATRIX_RETRIES 8
static int is_transient(ehem_rc rc)
{
    return rc == EHEM_ERR_UNREACHABLE || rc == EHEM_ERR_NETWORK;
}
static void settle(void)
{
    struct timespec ts = { .tv_sec = 2, .tv_nsec = 0 };
    nanosleep(&ts, NULL);
}

static int setup(void **state)
{
    matrix_state *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
    /* ML-DSA/ML-KEM keygen on the MCU is slow — give requests plenty of room. */
    if (ehem_test_ctx_timeout(&s->ctx, 120000) != EHEM_OK) {
        free(s);
        return -1;
    }
    ehem_rc rc = EHEM_ERR_PROTOCOL;
    for (int t = 0; t < MATRIX_RETRIES; t++) {
        rc = ehem_login(s->ctx, ehem_test_passphrase());
        if (!is_transient(rc)) {
            break;
        }
        settle();
    }
    if (rc != EHEM_OK) {
        ehem_ctx_destroy(s->ctx);
        free(s);
        return -1;
    }
    ehem_test_sweep(s->ctx);
    *state = s;
    return 0;
}

static int teardown(void **state)
{
    matrix_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static const uint8_t MSG[] = "signed by test_keygen_matrix_live";
#define MSG_LEN (sizeof MSG - 1)

/* list_all with transient-retry. */
static ehem_rc list_all_retry(matrix_state *s, ehem_key_page **page)
{
    ehem_rc rc = EHEM_ERR_PROTOCOL;
    for (int t = 0; t < MATRIX_RETRIES; t++) {
        rc = ehem_key_list_all(s->ctx, 0, page);
        if (!is_transient(rc)) {
            break;
        }
        settle();
    }
    return rc;
}

/* What the list walk says about one key. */
typedef struct {
    char    type[96];
    char    label[EHEM_KEY_LABEL_MAX + 1];
    int64_t created;
    int64_t updated;
} list_record;

/* Find `kid` in a full repository walk and copy its entry (flag-set `type`
 * as the device lists it, label, timestamps). Fails the test if the key is
 * not present. */
static void list_find(matrix_state *s, const char *kid, list_record *out)
{
    ehem_key_page *page = NULL;
    ehem_rc rc = list_all_retry(s, &page);
    if (rc != EHEM_OK) {
        fail_msg("list_all failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_non_null(page);

    int found = 0;
    for (size_t i = 0; i < page->listed; i++) {
        const ehem_key_entry *e = &page->entries[i];
        if (strcmp(e->kid, kid) == 0) {
            snprintf(out->type, sizeof out->type, "%s", e->type);
            snprintf(out->label, sizeof out->label, "%s",
                     e->label != NULL ? e->label : "");
            out->created = e->created;
            out->updated = e->updated;
            found = 1;
            break;
        }
    }
    ehem_key_page_free(page);
    if (!found) {
        fail_msg("created kid %s not found in list walk", kid);
    }
}

static void run_row(matrix_state *s, const matrix_row *r)
{
    char label[32];
    list_record lr;
    ehem_key_create_params p;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_details *d = NULL;
    ehem_key_type_info info;
    ehem_rc rc;

    /* 1. create (retry transient network flakes) */
    ehem_test_label(label, sizeof label);
    memset(&p, 0, sizeof p);
    p.type = r->type;
    p.label = label;
    p.mode = r->mode;
    for (int t = 0; t < MATRIX_RETRIES; t++) {
        rc = ehem_key_create(s->ctx, &p, kid, NULL);
        if (!is_transient(rc)) {
            break;
        }
        settle();
    }
    if (rc != EHEM_OK) {
        fail_msg("create %s failed: %s (%s)", r->type, ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);

    /* 2. list walk — membership + live flag-set capture */
    memset(&lr, 0, sizeof lr);
    list_find(s, kid, &lr);

    /* 3. get (the 1.3.1 list-style record) + REQ-KEY-006 classification
     *    cross-check */
    for (int t = 0; t < MATRIX_RETRIES; t++) {
        rc = ehem_key_get(s->ctx, kid, &d);
        if (!is_transient(rc)) {
            break;
        }
        settle();
    }
    if (rc != EHEM_OK) {
        fail_msg("get %s failed: %s (%s)", r->type, ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_non_null(d);
    printf("[matrix] %-10s family=%-11s list_type=\"%s\" get_type=\"%s\" "
           "pubkey_len=%d\n",
           r->type, ehem_key_family_str(r->family), lr.type, d->type,
           (int)d->pubkey_len);
    /* The get record equals the list entry (REQ-KEY-003 rev 2). */
    assert_string_equal(d->type, lr.type);
    assert_non_null(d->label);
    assert_string_equal(d->label, label);
    assert_string_equal(lr.label, label);
    assert_true(d->created > 0);
    assert_true(d->updated > 0);
    assert_int_equal(d->created, lr.created);
    assert_int_equal(d->updated, lr.updated);
    assert_int_equal(ehem_key_type_parse(d->type, &info), EHEM_OK);
    assert_int_equal(info.family, r->family);
    assert_null(d->der);
    if (r->asymmetric) {
        /* the classifier's fixed pubkey size matches the wire material */
        assert_true(info.pubkey_len > 0);
        assert_int_equal((int)d->pubkey_len, (int)info.pubkey_len);
    } else {
        /* symmetric keys (SHA1 included) export no material */
        assert_null(d->pubkey);
        assert_int_equal((int)info.pubkey_len, 0);
    }

    /* 4. sign + local verify (ExDSA-capable families only) */
    if (r->sig != SIG_NONE) {
        ehem_signature *sig = NULL;
        int valid = 0;
        for (int t = 0; t < MATRIX_RETRIES; t++) {
            rc = ehem_sign(s->ctx, kid, r->alg, MSG, MSG_LEN, NULL, 0, 0, &sig);
            if (!is_transient(rc)) {
                break;
            }
            settle();
        }
        if (rc != EHEM_OK) {
            ehem_key_details_free(d);
            fail_msg("sign %s failed: %s (%s)", r->type, ehem_rc_str(rc),
                     ehem_last_error(s->ctx)->message);
        }
        assert_non_null(sig);

        /* Every signing family's length is exact (REQ-KEY-006): ECDSA raw
         * r || s of 2 x the curve size, EdDSA raw. */
        assert_int_equal((int)sig->sig_len, (int)info.sig_len);

        ehem_rc vrc = EHEM_ERR_PROTOCOL;
        switch (r->sig) {
        case SIG_ECDSA:
            vrc = ehem_ecdsa_verify(r->curve, d->pubkey, d->pubkey_len,
                                    MSG, MSG_LEN, sig->sig, sig->sig_len,
                                    &valid);
            break;
        case SIG_ED25519:
            assert_int_equal((int)sig->sig_len, EHEM_ED25519_SIG_SIZE);
            vrc = ehem_ed25519_verify(d->pubkey, MSG, MSG_LEN,
                                      sig->sig, sig->sig_len, &valid);
            break;
        case SIG_ED448:
            assert_int_equal((int)sig->sig_len, EHEM_ED448_SIG_SIZE);
            vrc = ehem_ed448_verify(d->pubkey, MSG, MSG_LEN,
                                    sig->sig, sig->sig_len, &valid);
            break;
        default:
            break;
        }

        if (vrc == EHEM_ERR_UNSUPPORTED) {
            /* wolfSSL build without the needed primitive (e.g. compressed EC
             * points, Ed448) — record and continue; not a device failure. */
            printf("[matrix] %-10s local verify UNSUPPORTED in this build "
                   "(recorded, not failed)\n", r->type);
        } else {
            assert_int_equal(vrc, EHEM_OK);
            assert_int_equal(valid, 1);
            printf("[matrix] %-10s signature (%d bytes) verified locally\n",
                   r->type, (int)sig->sig_len);
        }
        ehem_signature_free(sig);
    }
    ehem_key_details_free(d);

    /* 5. delete + absence check (keeps ≤ 1 matrix key alive): a get of the
     *    deleted kid is the device's 404 → EHEM_ERR_NOT_FOUND (OAS 1.3.1
     *    4627-4630). */
    for (int t = 0; t < MATRIX_RETRIES; t++) {
        rc = ehem_key_delete(s->ctx, kid);
        if (!is_transient(rc)) {
            break;
        }
        settle();
    }
    if (rc != EHEM_OK) {
        fail_msg("delete %s failed: %s (%s)", r->type, ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_untrack(&s->reg, kid);
    d = NULL;
    for (int t = 0; t < MATRIX_RETRIES; t++) {
        rc = ehem_key_get(s->ctx, kid, &d);
        if (!is_transient(rc)) {
            break;
        }
        settle();
    }
    if (rc != EHEM_ERR_NOT_FOUND) {
        ehem_key_details_free(d);
        fail_msg("get of the deleted %s kid: %s (HTTP %ld), want "
                 "EHEM_ERR_NOT_FOUND / 404", r->type, ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->http_status);
    }
    assert_null(d);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
}

/*
 * The table's shape, checked before the first row runs: no type string
 * and no family appears in two rows, and every family a create type produces
 * has a row. That set is the classifier's enum walked from the first value to
 * the first one ehem_key_family_str() names like EHEM_KEY_FAMILY_UNKNOWN, less
 * the two storage-record families (CERT, DER_PKEY — no create type makes
 * them); today it is the 24 firmware 1.3.1 types. No row count is written
 * anywhere, so adding a type stays a one-row change here (REQ-TEST-004 rev 4)
 * once the SDK classifies it, and a dropped or doubled row fails this check.
 */
static void assert_matrix_shape(void)
{
    const char *unknown = ehem_key_family_str(EHEM_KEY_FAMILY_UNKNOWN);
    int f;

    for (size_t i = 0; i < MATRIX_LEN; i++) {
        for (size_t j = i + 1; j < MATRIX_LEN; j++) {
            if (strcmp(MATRIX[i].type, MATRIX[j].type) == 0 ||
                MATRIX[i].family == MATRIX[j].family) {
                fail_msg("MATRIX rows %d (%s) and %d (%s) repeat a type or "
                         "family", (int)i, MATRIX[i].type, (int)j,
                         MATRIX[j].type);
            }
        }
    }
    for (f = (int)EHEM_KEY_FAMILY_UNKNOWN + 1;
         strcmp(ehem_key_family_str((ehem_key_family)f), unknown) != 0; f++) {
        size_t i = 0;
        if (f == (int)EHEM_KEY_FAMILY_CERT ||
            f == (int)EHEM_KEY_FAMILY_DER_PKEY) {
            continue;
        }
        while (i < MATRIX_LEN && (int)MATRIX[i].family != f) {
            i++;
        }
        if (i == MATRIX_LEN) {
            fail_msg("no MATRIX row for the family %s",
                     ehem_key_family_str((ehem_key_family)f));
        }
    }
}

static void test_family_matrix(void **state)
{
    matrix_state *s = *state;
    time_t t0 = time(NULL);
    assert_matrix_shape();
    for (size_t i = 0; i < MATRIX_LEN; i++) {
        run_row(s, &MATRIX[i]);
    }
    printf("[matrix] all %d families: create → list → get/classify → "
           "sign(where ExDSA) → delete → 404 OK in %ld s\n", (int)MATRIX_LEN,
           (long)(time(NULL) - t0));
}

int main(void)
{
    /* The `integration` label since REQ-TEST-004 rev 6 (STEP-M14-311, the
     * user's decision of 2026-12-13): the fw 1.2.2 hard stall that put it in
     * the `disruptive` label (rev 3, 2026-08-06) did not recur on the
     * physical 1.3.1 device, unpaced or paced (STEP-M14-310; KNOWN-ISSUES). */
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping the keygen matrix\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_family_matrix, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

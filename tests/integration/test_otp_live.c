/*
 * test_otp_live.c — live POST /api/crypto/hmac/otp against the configured
 * live HEM.
 *
 * verifies: REQ-OPS-012 (firmware 1.3.1, OAS 5572-5733), on an EHEMTEST SHA1
 *           key derived through ehem_key_derive from a device CURVE25519 key
 *           and a local X25519 public key with a fresh random hkdf_salt —
 *           its 20-byte seed = HKDF-SHA512(Z, salt, "encedo-derive:v1:sha1",
 *           20) is known locally (OAS 5155-5162; KID = SHA-1 of it):
 *           - generate: HOTP at counters 0..3 (6 and 8 digits) and TOTP at
 *             the fixed times 59 and 1111111109 (6 and 8 digits, period 30
 *             — the device default — and 60) equal the local RFC 4226 /
 *             RFC 6238 computation (kdf_ref.c on crypto_ref HMAC-SHA1), the
 *             step included;
 *           - verify: a generated code → EHEM_OK with the same step (and
 *             again — the device keeps no replay state); a wrong code →
 *             EHEM_ERR_VERIFY_FAILED (200); a TOTP code one step ahead with
 *             window 0 → VERIFY_FAILED, with window 1 → EHEM_OK and the
 *             step + 1; one step behind with window 1 → EHEM_OK and the
 *             step - 1; a HOTP code for counter + 1 with window 1 → EHEM_OK
 *             and step counter + 1; the code of counter + 2 with window 1 →
 *             VERIFY_FAILED; an 8-digit TOTP code → EHEM_OK;
 *           - large steps (the SDK checks the reply's step against the
 *             request): HOTP at counters 2^31 - 1, 2^31, 2^32 + 5 and
 *             2^53 - 1 and TOTP at T = 2^31 - 1 / 2^31, generate and verify
 *             (window 0): EHEM_OK only with the step the request names and
 *             the local code — a device that misprints the step (the 1.3.1
 *             firmware source prints it as a C int) gives
 *             EHEM_ERR_PROTOCOL, never EHEM_OK with another step;
 *           - refusals: an EHEMTEST HMAC SHA2-256 key → EHEM_ERR_ARG,
 *             http_status 400 (generate and verify); a deleted kid →
 *             EHEM_ERR_NOT_FOUND, http_status 404.
 *           TOTP on the device clock stays out of this suite (the virtual
 *           HEM's clock depends on a check-in) — STEP-M14-310)
 *
 * Links the STATIC lib + internal headers (ehem_test_support) for the crypto
 * shim (X25519, the RNG), crypto_ref (HKDF-SHA512, HMAC-SHA1, SHA-1) and
 * kdf_ref.c. The SDK calls are the public API. EHEMTEST key hygiene per
 * REQ-TEST-003; every local peer and salt is random.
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
#include "crypto_ref.h"       /* reference HKDF / HMAC / SHA-1, the build's library */
#include "kdf_ref.h"          /* HOTP / TOTP on ref_hmac */
#include "crypto_shim.h"      /* X25519 + RNG for the local peer */
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct ot_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
    char             kid[EHEM_KID_HEX_SIZE];   /* the derived SHA1 key */
    uint8_t          seed[20];                 /* its locally known seed */
    int              have_seed;
} ot_state;

static void create_key(ot_state *s, const char *type,
                       char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_create_params p;
    char label[32];
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);
}

/* Derive the SHA1 key and compute its seed locally (have_seed 0, printed,
 * when the build lacks HKDF-SHA512 or SHA-1). */
static void derive_sha1_key(ot_state *s)
{
    static const char LABEL[] = "encedo-derive:v1:sha1";
    char parent[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t rnd[EHEM_X25519_KEYSIZE], priv[EHEM_X25519_KEYSIZE];
    uint8_t pub[EHEM_X25519_KEYSIZE], z[EHEM_X25519_KEYSIZE];
    uint8_t salt[16], digest[20];
    ehem_key_details *d = NULL;
    ehem_key_derive_params p;
    ehem_rc rc;
    int ref;

    create_key(s, "CURVE25519", parent);
    assert_int_equal(ehem_random_bytes(rnd, sizeof rnd), EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(rnd, priv, pub), EHEM_OK);
    assert_int_equal(ehem_key_get(s->ctx, parent, &d), EHEM_OK);
    assert_int_equal((int)d->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_int_equal(ehem_x25519_shared(priv, d->pubkey, z), EHEM_OK);
    ehem_key_details_free(d);
    assert_int_equal(ehem_random_bytes(salt, sizeof salt), EHEM_OK);

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.kid = parent;
    p.label = label;
    p.type = "SHA1";
    p.pubkey = pub;
    p.pubkey_len = sizeof pub;
    p.hkdf_salt = salt;
    p.hkdf_salt_len = sizeof salt;
    rc = ehem_key_derive(s->ctx, &p, s->kid, NULL);
    if (rc != EHEM_OK) {
        printf("derive SHA1 failed: rc=%s http=%ld detail=%s\n",
               ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
               ehem_last_error(s->ctx)->message);
    }
    assert_int_equal(rc, EHEM_OK);
    ehem_test_track(&s->reg, s->kid);

    ref = ref_hkdf(REF_SHA512, z, sizeof z, salt, sizeof salt,
                   (const uint8_t *)LABEL, sizeof LABEL - 1, s->seed,
                   sizeof s->seed);
    ehem_zeroize(rnd, sizeof rnd);
    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
    if (ref == CRYPTO_REF_UNSUPPORTED ||
        ref_sha1(s->seed, sizeof s->seed, digest) == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-012 SKIP: the %s backend has no HKDF-SHA512 / SHA-1 — "
               "the byte-exact OTP checks are left out\n", ref_backend());
        return;
    }
    assert_int_equal(ref, 0);
    {
        /* KID = SHA-1(seed)[0..15]: the seed is the one stored. */
        static const char hex[] = "0123456789abcdef";
        size_t i;
        for (i = 0; i < 16; i++) {
            char c0 = s->kid[2 * i], c1 = s->kid[2 * i + 1];
            if (c0 >= 'A' && c0 <= 'F') {
                c0 = (char)(c0 - 'A' + 'a');
            }
            if (c1 >= 'A' && c1 <= 'F') {
                c1 = (char)(c1 - 'A' + 'a');
            }
            assert_int_equal(c0, hex[digest[i] >> 4]);
            assert_int_equal(c1, hex[digest[i] & 0x0f]);
        }
    }
    s->have_seed = 1;
}

static int setup(void **state)
{
    ot_state *s = calloc(1, sizeof *s);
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
    ot_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_zeroize(s->seed, sizeof s->seed);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static ehem_otp_params hotp(uint64_t counter, unsigned digits)
{
    ehem_otp_params p;
    memset(&p, 0, sizeof p);
    p.mode = EHEM_OTP_HOTP;
    p.counter = counter;
    p.digits = digits;
    return p;
}

static ehem_otp_params totp_at(uint64_t t, unsigned period, unsigned digits)
{
    ehem_otp_params p;
    memset(&p, 0, sizeof p);
    p.mode = EHEM_OTP_TOTP;
    p.use_time = 1;
    p.time = t;
    p.period = period;
    p.digits = digits;
    return p;
}

/* The device's code and step for `p`, asserted EHEM_OK. */
static void generate_ok(ot_state *s, const ehem_otp_params *p,
                        char code[EHEM_OTP_CODE_SIZE], uint64_t *step)
{
    ehem_rc rc = ehem_otp_generate(s->ctx, s->kid, p, code, step);
    if (rc != EHEM_OK) {
        printf("otp generate failed: rc=%s http=%ld detail=%s\n",
               ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
               ehem_last_error(s->ctx)->message);
    }
    assert_int_equal(rc, EHEM_OK);
}

/* The local code of `p` (TOTP: at p->time, period 0 = 30). */
static void local_code(const ot_state *s, const ehem_otp_params *p,
                       char code[REF_OTP_CODE_SIZE], uint64_t *step)
{
    unsigned digits = (p->digits == 0) ? 6u : p->digits;
    if (p->mode == EHEM_OTP_HOTP) {
        assert_int_equal(ref_hotp(REF_SHA1, s->seed, sizeof s->seed,
                                  p->counter, digits, code), 0);
        *step = p->counter;
    } else {
        assert_int_equal(ref_totp(REF_SHA1, s->seed, sizeof s->seed, p->time,
                                  (p->period == 0) ? 30u : p->period, digits,
                                  code, step), 0);
    }
}

/* -------------------------------------------------------------------------- */
/* generate: HOTP / TOTP against RFC 4226 / 6238 over the known seed          */
/* -------------------------------------------------------------------------- */

static void test_otp_generate_byteexact(void **state)
{
    static const uint64_t TIMES[] = { 59u, 1111111109u };
    static const unsigned PERIODS[] = { 0u, 60u };    /* 0 = the default 30 */
    static const unsigned DIGITS[] = { 0u, 8u };      /* 0 = the default 6 */
    ot_state *s = *state;
    char dev[EHEM_OTP_CODE_SIZE], loc[REF_OTP_CODE_SIZE];
    uint64_t dev_step = 0, loc_step = 0;
    unsigned c;
    size_t t, per, dg;

    derive_sha1_key(s);
    if (!s->have_seed) {
        return;
    }
    for (dg = 0; dg < 2; dg++) {
        for (c = 0; c <= 3; c++) {
            ehem_otp_params p = hotp(c, DIGITS[dg]);
            generate_ok(s, &p, dev, &dev_step);
            local_code(s, &p, loc, &loc_step);
            printf("[probe] HOTP counter %u, %u digits: device %s local "
                   "(step %u)\n", c, DIGITS[dg] == 0 ? 6u : DIGITS[dg],
                   strcmp(dev, loc) == 0 ? "==" : "!=", (unsigned)dev_step);
            assert_string_equal(dev, loc);
            assert_true(dev_step == loc_step);
        }
    }
    for (t = 0; t < 2; t++) {
        for (per = 0; per < 2; per++) {
            for (dg = 0; dg < 2; dg++) {
                ehem_otp_params p = totp_at(TIMES[t], PERIODS[per],
                                            DIGITS[dg]);
                generate_ok(s, &p, dev, &dev_step);
                local_code(s, &p, loc, &loc_step);
                printf("[probe] TOTP time %lu period %u, %u digits: device "
                       "%s local (step %lu)\n", (unsigned long)TIMES[t],
                       PERIODS[per] == 0 ? 30u : PERIODS[per],
                       DIGITS[dg] == 0 ? 6u : DIGITS[dg],
                       strcmp(dev, loc) == 0 ? "==" : "!=",
                       (unsigned long)dev_step);
                assert_string_equal(dev, loc);
                assert_true(dev_step == loc_step);
            }
        }
    }
}

/* -------------------------------------------------------------------------- */
/* verify: matches, mismatches and the window edges                           */
/* -------------------------------------------------------------------------- */

static void verify_expect(ot_state *s, const ehem_otp_params *p,
                          const char *code, unsigned window, ehem_rc want,
                          uint64_t want_step, const char *what)
{
    uint64_t step = 12345;
    ehem_rc rc = ehem_otp_verify(s->ctx, s->kid, p, code, window, &step);
    printf("[probe] verify %s (window %u): rc=%s http=%ld step=%lu\n", what,
           window, ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           (unsigned long)step);
    assert_int_equal(rc, want);
    if (want == EHEM_OK) {
        assert_true(step == want_step);
    } else {
        assert_true(step == 0u);
        assert_int_equal(ehem_last_error(s->ctx)->http_status, 200);
    }
}

static void test_otp_verify_windows(void **state)
{
    ot_state *s = *state;
    char dev[EHEM_OTP_CODE_SIZE], wrong[REF_OTP_CODE_SIZE];
    char ahead[REF_OTP_CODE_SIZE], behind[REF_OTP_CODE_SIZE];
    char c1[REF_OTP_CODE_SIZE], c2[REF_OTP_CODE_SIZE];
    char c0[REF_OTP_CODE_SIZE];
    uint64_t step = 0, st;
    const uint64_t t0 = 1111111109u;
    ehem_otp_params p;
    unsigned long v;

    derive_sha1_key(s);

    /* A generated HOTP code verifies at its own counter, window 0 — and
     * again: the device keeps no replay state (the host's duty). */
    p = hotp(5, 0);
    generate_ok(s, &p, dev, &step);
    assert_true(step == 5u);
    verify_expect(s, &p, dev, 0, EHEM_OK, 5, "HOTP generated code");
    verify_expect(s, &p, dev, 0, EHEM_OK, 5,
                  "HOTP generated code a second time (no replay state)");

    /* A wrong code: the generated one + 1 (mod 10^6), window 0 — the only
     * code that matches is the generated one. */
    v = strtoul(dev, NULL, 10);
    snprintf(wrong, sizeof wrong, "%06lu", (v + 1u) % 1000000u);
    verify_expect(s, &p, wrong, 0, EHEM_ERR_VERIFY_FAILED, 0, "a wrong code");

    if (!s->have_seed) {
        return;   /* the window legs need the local codes */
    }

    /* TOTP at t0 (step T = t0 / 30): the codes of T + 1 and T - 1. */
    p = totp_at(t0, 0, 0);
    generate_ok(s, &p, dev, &step);
    assert_true(step == t0 / 30u);
    verify_expect(s, &p, dev, 0, EHEM_OK, step, "TOTP generated code");
    {
        ehem_otp_params q = totp_at(t0 + 30u, 0, 0);
        local_code(s, &q, ahead, &st);
        q = totp_at(t0 - 30u, 0, 0);
        local_code(s, &q, behind, &st);
    }
    if (strcmp(ahead, dev) == 0 || strcmp(behind, dev) == 0) {
        printf("REQ-OPS-012 SKIP: a neighbouring TOTP step shares the code "
               "(p = 1e-6) — the window legs are left out this run\n");
    } else {
        verify_expect(s, &p, ahead, 0, EHEM_ERR_VERIFY_FAILED, 0,
                      "TOTP code of T + 1");
        verify_expect(s, &p, ahead, 1, EHEM_OK, step + 1u,
                      "TOTP code of T + 1");
        verify_expect(s, &p, behind, 1, EHEM_OK, step - 1u,
                      "TOTP code of T - 1");
    }

    /* HOTP look-ahead from counter 10: the code of 11 with window 1 → 11;
     * the code of 12 with window 1 → no match. */
    {
        ehem_otp_params q = hotp(10, 0);
        local_code(s, &q, c0, &st);
        q = hotp(11, 0);
        local_code(s, &q, c1, &st);
        q = hotp(12, 0);
        local_code(s, &q, c2, &st);
    }
    p = hotp(10, 0);
    verify_expect(s, &p, c1, 1, EHEM_OK, 11, "HOTP code of counter + 1");
    if (strcmp(c2, c0) == 0 || strcmp(c2, c1) == 0) {
        printf("REQ-OPS-012 SKIP: counter + 2 shares a code inside the "
               "window (p = 2e-6) — that leg is left out this run\n");
    } else {
        verify_expect(s, &p, c2, 1, EHEM_ERR_VERIFY_FAILED, 0,
                      "HOTP code of counter + 2");
    }

    /* An 8-digit TOTP code (period 60, time 59 → step 0). */
    p = totp_at(59u, 60u, 8u);
    local_code(s, &p, c0, &st);
    assert_true(st == 0u);
    verify_expect(s, &p, c0, 0, EHEM_OK, 0, "8-digit TOTP local code");
}

/* -------------------------------------------------------------------------- */
/* large steps: the reply's step is the request's, or the call fails closed   */
/* -------------------------------------------------------------------------- */

/* Decimal digits of a uint64_t (no %llu in a test either — MinGW). */
static const char *u64_str(uint64_t v, char buf[24])
{
    int i = 23;
    buf[i] = '\0';
    do {
        buf[--i] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    } while (v != 0u);
    return &buf[i];
}

static void large_step_case(ot_state *s, const ehem_otp_params *p,
                            const char *what)
{
    char dev[EHEM_OTP_CODE_SIZE], loc[REF_OTP_CODE_SIZE], nb[24];
    uint64_t dev_step = 1, want = 0, vstep = 1;
    ehem_rc rc;

    local_code(s, p, loc, &want);
    rc = ehem_otp_generate(s->ctx, s->kid, p, dev, &dev_step);
    printf("[probe] %s (step %s): generate rc=%s%s\n", what, u64_str(want, nb),
           ehem_rc_str(rc),
           rc == EHEM_OK ? (strcmp(dev, loc) == 0 ? ", code == local"
                                                  : ", code != local")
                         : "");
    if (rc == EHEM_OK) {
        assert_true(dev_step == want);
        assert_string_equal(dev, loc);
    } else {
        /* Only the fail-closed refusal of a misprinted step is allowed. */
        assert_int_equal(rc, EHEM_ERR_PROTOCOL);
        assert_true(dev_step == 0u);
        printf("[probe]   %s\n", ehem_last_error(s->ctx)->message);
    }
    rc = ehem_otp_verify(s->ctx, s->kid, p, loc, 0, &vstep);
    printf("[probe] %s: verify (window 0) rc=%s\n", what, ehem_rc_str(rc));
    if (rc == EHEM_OK) {
        assert_true(vstep == want);
    } else {
        assert_int_equal(rc, EHEM_ERR_PROTOCOL);
        assert_true(vstep == 0u);
        printf("[probe]   %s — reply %s\n", ehem_last_error(s->ctx)->message,
               ehem_last_error(s->ctx)->device_payload != NULL
                   ? ehem_last_error(s->ctx)->device_payload : "(none)");
    }
}

static void test_otp_large_steps(void **state)
{
    static const uint64_t COUNTERS[] = {
        UINT64_C(2147483647), UINT64_C(2147483648), UINT64_C(4294967301),
        UINT64_C(9007199254740991)
    };
    ot_state *s = *state;
    size_t i;

    derive_sha1_key(s);
    if (!s->have_seed) {
        return;   /* the local codes are needed */
    }
    for (i = 0; i < sizeof COUNTERS / sizeof COUNTERS[0]; i++) {
        ehem_otp_params p = hotp(COUNTERS[i], 0);
        large_step_case(s, &p, "HOTP large counter");
    }
    {
        /* T = floor(time / 30) = 2^31 - 1 and 2^31. */
        ehem_otp_params p = totp_at(UINT64_C(64424509410), 0, 0);
        large_step_case(s, &p, "TOTP T = 2^31 - 1");
        p = totp_at(UINT64_C(64424509440), 0, 8);
        large_step_case(s, &p, "TOTP T = 2^31");
    }
}

/* -------------------------------------------------------------------------- */
/* device refusals                                                            */
/* -------------------------------------------------------------------------- */

static void test_otp_refusals(void **state)
{
    ot_state *s = *state;
    char sha2[EHEM_KID_HEX_SIZE], gone[EHEM_KID_HEX_SIZE];
    char code[EHEM_OTP_CODE_SIZE];
    ehem_otp_params p = hotp(1, 0);
    ehem_rc rc;

    /* An HMAC SHA2-256 key is not an OTP seed: 400 after the lookup. */
    create_key(s, "SHA2-256", sha2);
    rc = ehem_otp_generate(s->ctx, sha2, &p, code, NULL);
    printf("[probe] generate on an HMAC SHA2-256 key: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_int_equal(code[0], 0);
    rc = ehem_otp_verify(s->ctx, sha2, &p, "123456", 1, NULL);
    printf("[probe] verify on an HMAC SHA2-256 key: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);

    /* A kid the device does not hold: 404. */
    create_key(s, "SHA1", gone);
    assert_int_equal(ehem_key_delete(s->ctx, gone), EHEM_OK);
    ehem_test_untrack(&s->reg, gone);
    rc = ehem_otp_generate(s->ctx, gone, &p, code, NULL);
    printf("[probe] generate on a deleted kid: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
    rc = ehem_otp_verify(s->ctx, gone, &p, "123456", 1, NULL);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    printf("reference crypto: %s\n", ref_backend());
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_otp_generate_byteexact, setup, teardown),
        cmocka_unit_test_setup_teardown(test_otp_verify_windows, setup, teardown),
        cmocka_unit_test_setup_teardown(test_otp_large_steps, setup, teardown),
        cmocka_unit_test_setup_teardown(test_otp_refusals, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

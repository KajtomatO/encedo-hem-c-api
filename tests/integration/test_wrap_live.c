/*
 * test_wrap_live.c — live AES key wrap / unwrap on firmware 1.3.x: the
 * stored-KEK round trip, tamper, the exact KEK size, the device-side
 * alignment statuses, the 2048-byte wrap and its 2056-byte blob, and the
 * byte-exact reproduction of the ECDH-derived KEK (HKDF-SHA512, info
 * "encedo-wrap:v1:aes<bits>:" ‖ hkdf_ctx, optional hkdf_salt) with a locally
 * known X25519 peer.
 *
 * verifies: REQ-OPS-009 (live: an EHEMTEST AES256 key with alg NULL — wrap
 *           32 bytes → 40, unwrap returns the original, one flipped byte →
 *           EHEM_ERR_DEVICE / 406; alg AES128 on that key and alg NULL on an
 *           EHEMTEST AES128 key → EHEM_ERR_ARG / 400, the AES128 key with
 *           alg AES128 round-trips; a deleted kid → EHEM_ERR_NOT_FOUND /
 *           404; a 20-byte wrap → EHEM_ERR_ARG / 400, an 8-byte wrap and a
 *           16-byte unwrap → EHEM_ERR_DEVICE / 406, a 20-byte unwrap →
 *           EHEM_ERR_ARG / 400; a 2048-byte msg wraps to 2056 bytes and
 *           unwraps to the original, a 2064-byte unwrap that is no wrap →
 *           EHEM_ERR_DEVICE / 406 (the device's cap, not its 400); mode 2
 *           on an EHEMTEST CURVE25519 key:
 *           the device's AES128 wrap equals a local RFC 3394 wrap under
 *           HKDF-SHA512(Z, hkdf_salt, "encedo-wrap:v1:aes128:" ‖ hkdf_ctx,
 *           16) with hkdf_ctx only, hkdf_salt only and both, AES192 under
 *           the aes192 label (24 B) and alg NULL under the aes256 label
 *           (32 B); the 1.2.2 HKDF-SHA256 "encedo-kek" KEK and the 1.3.0
 *           size-less label do not reproduce it; the device unwraps its own
 *           mode-2 blob with the same inputs and answers 406 for another
 *           hkdf_ctx or a missing salt)
 *
 * Links the STATIC lib + internal headers (ehem_test_support) for the shim
 * X25519, and the reference HKDF and key wrap of tests/support/crypto_ref
 * (the build's crypto library, either backend). A primitive the backend
 * lacks (CRYPTO_REF_UNSUPPORTED — MSYS2's wolfSSL has no AES key wrap) is
 * skipped with a printed message. EHEMTEST hygiene per REQ-TEST-003.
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
#include "crypto_shim.h"
#include "crypto_ref.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct wr_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} wr_state;

static int setup(void **state)
{
    wr_state *s = calloc(1, sizeof *s);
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
    wr_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static void create_key(wr_state *s, const char *type,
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

/* `got` must be `want` with http_status `http` (0 = a local refusal). */
static void expect_rc(const wr_state *s, ehem_rc got, ehem_rc want, long http,
                      const char *what)
{
    const ehem_error *e = ehem_last_error(s->ctx);
    if (got != want || e->http_status != http) {
        fail_msg("%s: rc=%s http=%ld, wanted %s http=%ld (%s)", what,
                 ehem_rc_str(got), e->http_status, ehem_rc_str(want), http,
                 e->message);
    }
    printf("  %s -> %s, http %ld\n", what, ehem_rc_str(got), e->http_status);
}

static const uint8_t SECRET32[32] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
    0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
};

/* One wrap → unwrap round trip of `msg` under the stored key `kid` with
 * `alg`: the blob is msg_len + 8 bytes, the unwrap returns `msg`. */
static void roundtrip(wr_state *s, const char *kid, const char *alg,
                      const uint8_t *msg, size_t msg_len, const char *what)
{
    ehem_wrapped *w = NULL;
    ehem_unwrapped *u = NULL;

    assert_int_equal(ehem_wrap(s->ctx, kid, alg, msg, msg_len, NULL, NULL, 0,
                               &w), EHEM_OK);
    assert_int_equal((int)w->data_len, (int)msg_len + 8);
    assert_int_equal(ehem_unwrap(s->ctx, kid, alg, w->data, w->data_len,
                                 NULL, NULL, 0, &u), EHEM_OK);
    assert_int_equal((int)u->data_len, (int)msg_len);
    assert_memory_equal(u->data, msg, msg_len);
    printf("  %s: wrap %d B -> %d B -> unwrap the original\n", what,
           (int)msg_len, (int)w->data_len);
    ehem_unwrapped_free(u);
    ehem_wrapped_free(w);
}

/* -------------------------------------------------------------------------- */
/* Stored KEK: round trip, tamper, the exact KEK size, an unknown kid          */
/* -------------------------------------------------------------------------- */

static void test_direct_roundtrip_tamper_width(void **state)
{
    wr_state *s = *state;
    char kid256[EHEM_KID_HEX_SIZE], kid128[EHEM_KID_HEX_SIZE];
    ehem_wrapped *w = NULL;
    ehem_unwrapped *u = NULL;

    create_key(s, "AES256", kid256);

    /* alg NULL = AES256 (the device's default): 32 → 40 → the original. */
    roundtrip(s, kid256, NULL, SECRET32, sizeof SECRET32,
              "AES256 key, alg NULL");

    /* One flipped byte → the RFC 3394 integrity check → 406. */
    assert_int_equal(ehem_wrap(s->ctx, kid256, NULL, SECRET32,
                               sizeof SECRET32, NULL, NULL, 0, &w), EHEM_OK);
    w->data[12] ^= 0x01;
    expect_rc(s, ehem_unwrap(s->ctx, kid256, NULL, w->data, w->data_len,
                             NULL, NULL, 0, &u),
              EHEM_ERR_DEVICE, 406, "unwrap of a blob with one byte flipped");
    assert_null(u);
    w->data[12] ^= 0x01;

    /* The exact KEK size (OAS 497-499, 11718-11720; baseline N3): AES128 on
     * the AES256 key is the device's 400 — 1.2.2 used the key's first 16
     * bytes. */
    ehem_wrapped_free(w);
    w = NULL;
    expect_rc(s, ehem_wrap(s->ctx, kid256, "AES128", SECRET32, 16, NULL, NULL,
                           0, &w),
              EHEM_ERR_ARG, 400, "wrap alg AES128 on an AES256 key");
    assert_null(w);

    /* An AES128 key needs alg AES128: NULL means AES256 → 400. */
    create_key(s, "AES128", kid128);
    expect_rc(s, ehem_wrap(s->ctx, kid128, NULL, SECRET32, 16, NULL, NULL, 0,
                           &w),
              EHEM_ERR_ARG, 400, "wrap alg NULL on an AES128 key");
    assert_null(w);
    roundtrip(s, kid128, "AES128", SECRET32, 16, "AES128 key, alg AES128");

    /* A kid the device does not hold → 404 → NOT_FOUND (both calls). */
    assert_int_equal(ehem_key_delete(s->ctx, kid128), EHEM_OK);
    ehem_test_untrack(&s->reg, kid128);
    expect_rc(s, ehem_wrap(s->ctx, kid128, "AES128", SECRET32, 16, NULL, NULL,
                           0, &w),
              EHEM_ERR_NOT_FOUND, 404, "wrap with a deleted kid");
    assert_null(w);
    expect_rc(s, ehem_unwrap(s->ctx, kid128, "AES128", SECRET32, 24, NULL,
                             NULL, 0, &u),
              EHEM_ERR_NOT_FOUND, 404, "unwrap with a deleted kid");
    assert_null(u);
}

/* -------------------------------------------------------------------------- */
/* Alignment (the device's check) and the 2048-byte wrap                       */
/* -------------------------------------------------------------------------- */

static void test_alignment_probes(void **state)
{
    wr_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    static uint8_t big[EHEM_UNWRAP_MSG_MAX];
    ehem_wrapped *w = NULL;
    ehem_unwrapped *u = NULL;
    size_t i;

    create_key(s, "AES256", kid);

    /* Wrap: not whole 8-byte blocks → 400 after the lookup (1.2.2: 406);
     * one semiblock → 406 from the key wrap (OAS 12163-12170). */
    expect_rc(s, ehem_wrap(s->ctx, kid, NULL, SECRET32, 20, NULL, NULL, 0,
                           &w),
              EHEM_ERR_ARG, 400, "wrap of 20 bytes (not a multiple of 8)");
    assert_null(w);
    expect_rc(s, ehem_wrap(s->ctx, kid, NULL, SECRET32, 8, NULL, NULL, 0, &w),
              EHEM_ERR_DEVICE, 406, "wrap of 8 bytes (one semiblock)");
    assert_null(w);

    /* Unwrap: not whole blocks → 400 before the lookup; under 24 → 406
     * (OAS 12212-12219). */
    expect_rc(s, ehem_unwrap(s->ctx, kid, NULL, SECRET32, 20, NULL, NULL, 0,
                             &u),
              EHEM_ERR_ARG, 400, "unwrap of 20 bytes (not a multiple of 8)");
    assert_null(u);
    expect_rc(s, ehem_unwrap(s->ctx, kid, NULL, SECRET32, 16, NULL, NULL, 0,
                             &u),
              EHEM_ERR_DEVICE, 406, "unwrap of 16 bytes (under 24)");
    assert_null(u);

    /* The wrap cap and the unwrap of its 2056-byte blob (EHEM_UNWRAP_MSG_MAX
     * 2064; the 1.x SDK refused the blob locally). */
    for (i = 0; i < sizeof big; i++) {
        big[i] = (uint8_t)(i * 7u + 3u);
    }
    roundtrip(s, kid, NULL, big, EHEM_WRAP_MSG_MAX,
              "AES256 key, 2048-byte msg");

    /* The device takes the 2064-byte unwrap cap too: whole blocks that are
     * no wrap under this key pass its length checks and fail the integrity
     * check → 406 (an over-long msg would be its 400). */
    expect_rc(s, ehem_unwrap(s->ctx, kid, NULL, big, EHEM_UNWRAP_MSG_MAX, NULL,
                             NULL, 0, &u),
              EHEM_ERR_DEVICE, 406,
              "unwrap of 2064 bytes (the cap; not a wrap under this key)");
    assert_null(u);
}

/* -------------------------------------------------------------------------- */
/* ECDH-derived KEK (mode 2): byte-exact local reproduction (HKDF-SHA512)      */
/* -------------------------------------------------------------------------- */

/* local_wrap() outcomes. */
typedef enum {
    LOCAL_DIFFERS = 0,
    LOCAL_MATCHES = 2,
    LOCAL_SKIPPED = 3
} local_result;

/* The local twin of the device's mode-2 wrap of `msg`: KEK = HKDF-<hash>(Z,
 * hkdf_salt, label ‖ hkdf_ctx, kek_len), then the RFC 3394 key wrap (default
 * IV) — compared with the device's blob `dev`. LOCAL_SKIPPED (printed) when
 * the backend answers CRYPTO_REF_UNSUPPORTED. */
static local_result local_wrap(ref_hash hash,
                               const uint8_t z[EHEM_X25519_KEYSIZE],
                               const char *label, size_t kek_len,
                               const ehem_derive_args *d,
                               const uint8_t *msg, size_t msg_len,
                               const ehem_wrapped *dev)
{
    uint8_t info[48 + EHEM_HKDF_CTX_MAX];
    uint8_t kek[32];
    uint8_t out[sizeof SECRET32 + 8];
    size_t label_len = strlen(label);
    size_t info_len = label_len;
    size_t out_len = 0;
    int rc;

    assert_true(label_len <= 48 && kek_len <= sizeof kek &&
                msg_len + 8 <= sizeof out);
    memcpy(info, label, label_len);
    if (d->hkdf_ctx_len > 0) {
        memcpy(info + info_len, d->hkdf_ctx, d->hkdf_ctx_len);
        info_len += d->hkdf_ctx_len;
    }
    rc = ref_hkdf(hash, z, EHEM_X25519_KEYSIZE, d->hkdf_salt,
                  d->hkdf_salt_len, info, info_len, kek, kek_len);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-009 SKIP: the %s backend has no HKDF over this hash "
               "— the KEK cross-check is left out\n", ref_backend());
        return LOCAL_SKIPPED;
    }
    assert_int_equal(rc, 0);
    rc = ref_aes_keywrap(kek, kek_len, msg, msg_len, out, sizeof out,
                         &out_len);
    ehem_zeroize(kek, sizeof kek);
    if (rc == CRYPTO_REF_UNSUPPORTED) {
        printf("REQ-OPS-009 SKIP: the %s backend has no AES key wrap — the "
               "KEK cross-check is left out\n", ref_backend());
        return LOCAL_SKIPPED;
    }
    assert_int_equal(rc, 0);
    if (out_len != dev->data_len || memcmp(out, dev->data, out_len) != 0) {
        return LOCAL_DIFFERS;
    }
    return LOCAL_MATCHES;
}

static const uint8_t WRAP_SEED[EHEM_X25519_KEYSIZE] = {
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
    0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21,
};

static void test_ecdh_kek_local_crosscheck(void **state)
{
    wr_state *s = *state;
    char kid[EHEM_KID_HEX_SIZE];
    static const uint8_t ctx1[4] = { 0xde, 0xad, 0xbe, 0xef };
    static const uint8_t ctx2[4] = { 0xde, 0xad, 0xbe, 0xee };
    static const uint8_t salt[9] = { 'w', 'r', 'a', 'p', '-', 's', 'a', 'l',
                                     't' };
    static const struct {
        const char *name;
        const uint8_t *hctx;
        size_t hctx_len;
        const uint8_t *salt;
        size_t salt_len;
    } variants[] = {
        { "hkdf_ctx only", ctx1, sizeof ctx1, NULL, 0 },
        { "hkdf_salt only", NULL, 0, salt, sizeof salt },
        { "hkdf_ctx + hkdf_salt", ctx1, sizeof ctx1, salt, sizeof salt },
    };
    static const struct {
        const char *alg;
        const char *label;
        size_t kek_len;
        size_t msg_len;
    } sizes[] = {
        { "AES192", "encedo-wrap:v1:aes192:", 24, 24 },
        { NULL, "encedo-wrap:v1:aes256:", 32, 32 },
    };
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t z[EHEM_X25519_KEYSIZE];
    ehem_key_details *kd = NULL;
    ehem_wrapped *w = NULL;
    ehem_unwrapped *u = NULL;
    ehem_derive_args d;
    local_result m;
    size_t v;
    int matches = 0;

    create_key(s, "CURVE25519", kid);
    assert_int_equal(ehem_x25519_keypair_from_seed(WRAP_SEED, priv, pub),
                     EHEM_OK);
    assert_int_equal(ehem_key_get(s->ctx, kid, &kd), EHEM_OK);
    assert_int_equal((int)kd->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_int_equal(ehem_x25519_shared(priv, kd->pubkey, z), EHEM_OK);
    ehem_key_details_free(kd);

    /* AES128 KEK: the three hkdf input variants (OAS 6313-6314). */
    for (v = 0; v < sizeof variants / sizeof variants[0]; v++) {
        memset(&d, 0, sizeof d);
        d.pubkey = pub;
        d.pubkey_len = sizeof pub;
        d.hkdf_ctx = variants[v].hctx;
        d.hkdf_ctx_len = variants[v].hctx_len;
        d.hkdf_salt = variants[v].salt;
        d.hkdf_salt_len = variants[v].salt_len;
        assert_int_equal(ehem_wrap(s->ctx, kid, "AES128", SECRET32, 16, &d,
                                   NULL, 0, &w), EHEM_OK);
        assert_int_equal((int)w->data_len, 24);
        m = local_wrap(REF_SHA512, z, "encedo-wrap:v1:aes128:", 16, &d,
                       SECRET32, 16, w);
        if (m != LOCAL_SKIPPED) {
            printf("REQ-OPS-009 PROBE: AES128, %s: HKDF-SHA512 "
                   "\"encedo-wrap:v1:aes128:\" + RFC 3394 %s (%s)\n",
                   variants[v].name,
                   m == LOCAL_MATCHES ? "BYTE-EXACT MATCH" : "MISMATCH",
                   ref_backend());
            if (m != LOCAL_MATCHES) {
                fail_msg("AES128 / %s: the device's mode-2 wrap is not the "
                         "local HKDF-SHA512 one", variants[v].name);
            }
            matches++;
        }
        if (v == 2 && m == LOCAL_MATCHES) {
            /* Negative controls — the check discriminates: the 1.2.2 KEK
             * (HKDF-SHA256, "encedo-kek") and the 1.3.0 label without the
             * size ("encedo-wrap:v1:") do not reproduce the blob. */
            assert_int_equal(local_wrap(REF_SHA256, z, "encedo-kek", 16, &d,
                                        SECRET32, 16, w), LOCAL_DIFFERS);
            assert_int_equal(local_wrap(REF_SHA512, z, "encedo-wrap:v1:", 16,
                                        &d, SECRET32, 16, w), LOCAL_DIFFERS);
            printf("  negative controls: HKDF-SHA256 \"encedo-kek\" and the "
                   "1.3.0 label \"encedo-wrap:v1:\" differ\n");
        }

        /* The device unwraps its own mode-2 blob with the same inputs. */
        assert_int_equal(ehem_unwrap(s->ctx, kid, "AES128", w->data,
                                     w->data_len, &d, NULL, 0, &u), EHEM_OK);
        assert_int_equal((int)u->data_len, 16);
        assert_memory_equal(u->data, SECRET32, 16);
        ehem_unwrapped_free(u);
        u = NULL;

        if (v == 2) {
            /* Regression for the 1.x silent drop of `ctx`: another hkdf_ctx
             * or a missing salt is a different KEK → 406. */
            d.hkdf_ctx = ctx2;
            expect_rc(s, ehem_unwrap(s->ctx, kid, "AES128", w->data,
                                     w->data_len, &d, NULL, 0, &u),
                      EHEM_ERR_DEVICE, 406, "mode-2 unwrap, another hkdf_ctx");
            assert_null(u);
            d.hkdf_ctx = ctx1;
            d.hkdf_salt = NULL;
            d.hkdf_salt_len = 0;
            expect_rc(s, ehem_unwrap(s->ctx, kid, "AES128", w->data,
                                     w->data_len, &d, NULL, 0, &u),
                      EHEM_ERR_DEVICE, 406, "mode-2 unwrap, hkdf_salt left out");
            assert_null(u);
        }
        ehem_wrapped_free(w);
        w = NULL;
    }

    /* AES192 (L 24) and alg NULL under the aes256 label (L 32), both
     * inputs. */
    for (v = 0; v < sizeof sizes / sizeof sizes[0]; v++) {
        const char *name = sizes[v].alg != NULL ? sizes[v].alg : "alg NULL";
        memset(&d, 0, sizeof d);
        d.pubkey = pub;
        d.pubkey_len = sizeof pub;
        d.hkdf_ctx = ctx1;
        d.hkdf_ctx_len = sizeof ctx1;
        d.hkdf_salt = salt;
        d.hkdf_salt_len = sizeof salt;
        assert_int_equal(ehem_wrap(s->ctx, kid, sizes[v].alg, SECRET32,
                                   sizes[v].msg_len, &d, NULL, 0, &w),
                         EHEM_OK);
        assert_int_equal((int)w->data_len, (int)sizes[v].msg_len + 8);
        m = local_wrap(REF_SHA512, z, sizes[v].label, sizes[v].kek_len, &d,
                       SECRET32, sizes[v].msg_len, w);
        if (m != LOCAL_SKIPPED) {
            printf("REQ-OPS-009 PROBE: %s, hkdf_ctx + hkdf_salt: HKDF-SHA512 "
                   "\"%s\" (%d-byte KEK) + RFC 3394 %s (%s)\n", name,
                   sizes[v].label, (int)sizes[v].kek_len,
                   m == LOCAL_MATCHES ? "BYTE-EXACT MATCH" : "MISMATCH",
                   ref_backend());
            if (m != LOCAL_MATCHES) {
                fail_msg("%s: the device's mode-2 wrap is not the local "
                         "HKDF-SHA512 one", name);
            }
            matches++;
        }
        assert_int_equal(ehem_unwrap(s->ctx, kid, sizes[v].alg, w->data,
                                     w->data_len, &d, NULL, 0, &u), EHEM_OK);
        assert_memory_equal(u->data, SECRET32, sizes[v].msg_len);
        ehem_unwrapped_free(u);
        u = NULL;
        ehem_wrapped_free(w);
        w = NULL;
    }
    printf("  mode-2 KEK cross-check: %d of 5 byte-exact on %s\n", matches,
           ref_backend());

    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(z, sizeof z);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_direct_roundtrip_tamper_width,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_alignment_probes,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_ecdh_kek_local_crosscheck,
                                        setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

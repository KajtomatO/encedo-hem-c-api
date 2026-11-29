/*
 * test_random_live.c — live ehem_random over GET /api/crypto/random/<n>
 * (firmware 1.3.x) on an initialised device, and its any-token request
 * posture.
 *
 * verifies: REQ-OPS-010 (live, logged-in context, no EHEMTEST key: 1, 32,
 *           8192 and 8193 bytes come back EHEM_OK with exactly those lengths —
 *           nothing written past `len`, the long draws not all zero — two
 *           32-byte draws differ, and the key store's record count is the
 *           same before and after; a context created with
 *           no_credential_retention that ran ehem_key_get on an EHEMTEST
 *           key — its passphrase scrubbed after that one login, so a new
 *           acquisition is EHEM_ERR_AUTH_EXPIRED, which ehem_auth_prefetch
 *           shows without I/O — still gets 64 random bytes: the cached
 *           keymgmt:use:<kid> bearer was reused; a context that never
 *           logged in → EHEM_ERR_AUTH_FAILED, http_status 401, the "log in
 *           first" detail, buf zero)
 *
 * PUBLIC API only (ehem_add_integration_test: the static SDK target, public
 * headers only). Skips (exit 77) without EHEM_TEST_URL /
 * EHEM_TEST_PASSPHRASE. EHEMTEST key hygiene per
 * REQ-TEST-003 (tracked cleanup, pass-or-fail). The no-token success on an
 * UNINITIALISED device is not run here (it needs a wiped module): the
 * disposable-class wipe tests run it on a module the run itself created
 * (tests/disposable/, REQ-TEST-007 rev 3).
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
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct random_state {
    ehem_ctx        *ctx;     /* logged in: key create / list / cleanup */
    ehem_test_keyreg reg;
} random_state;

static int setup(void **state)
{
    random_state *s = calloc(1, sizeof *s);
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
    random_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

#define GUARD 16
#define GUARD_BYTE 0x5A

/* One draw of `len` bytes into a buffer with a guard tail: EHEM_OK, clean
 * detail, nothing written past `len`; a draw of 64+ bytes is not all zero. */
static void draw(ehem_ctx *ctx, uint8_t *buf, size_t len)
{
    size_t i, nonzero = 0;
    ehem_rc rc;

    memset(buf, 0, len);
    memset(buf + len, GUARD_BYTE, GUARD);
    rc = ehem_random(ctx, buf, len);
    printf("[test_random_live] ehem_random %lu B: rc=%s http=%ld (%s)\n",
           (unsigned long)len, ehem_rc_str(rc),
           ehem_last_error(ctx)->http_status, ehem_last_error(ctx)->message);
    assert_int_equal(rc, EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    for (i = 0; i < GUARD; i++) {
        assert_int_equal(buf[len + i], GUARD_BYTE);
    }
    for (i = 0; i < len; i++) {
        nonzero += (buf[i] != 0);
    }
    if (len >= 64) {
        assert_true(nonzero > 0);
    }
}

/* The key store's valid-record count (one list page carries it). */
static int64_t record_total(ehem_ctx *ctx)
{
    ehem_key_page *page = NULL;
    int64_t total;
    assert_int_equal(ehem_key_list(ctx, 0, 1, 0, &page), EHEM_OK);
    assert_non_null(page);
    total = page->total;
    ehem_key_page_free(page);
    return total;
}

/* After ehem_login: 1, 32, 8192 and 8193 bytes, two 32-byte draws differ;
 * no record is added to the key store (no EHEMTEST key, no AES key). The
 * device refuses /random/8193 with 400, so the 8193-byte EHEM_OK also shows
 * that no request asked for more than 8192 (the two-request split itself is
 * unit-tested). */
static void test_random_lengths(void **state)
{
    random_state *s = *state;
    ehem_ctx *rctx = NULL;
    uint8_t a[32 + GUARD], b[32 + GUARD];
    uint8_t *big = malloc(8193 + GUARD);
    int64_t before, after;

    assert_non_null(big);
    before = record_total(s->ctx);

    assert_int_equal(ehem_test_ctx(&rctx), EHEM_OK);
    assert_int_equal(ehem_login(rctx, ehem_test_passphrase()), EHEM_OK);
    draw(rctx, a, 1);                /* the shortest request: …/random/1 */
    draw(rctx, a, 32);
    draw(rctx, b, 32);
    assert_true(memcmp(a, b, 32) != 0);
    draw(rctx, big, 8192);
    draw(rctx, big, 8193);
    ehem_logout(rctx);
    ehem_ctx_destroy(rctx);

    after = record_total(s->ctx);
    printf("[test_random_live] key store records: %lld before, %lld after\n",
           (long long)before, (long long)after);
    assert_true(before == after);
    free(big);
}

/* no_credential_retention: the one login (for ehem_key_get) scrubs the
 * passphrase, so a new bearer cannot be acquired (AUTH_EXPIRED, no I/O) —
 * yet ehem_random works: it reuses the cached keymgmt:use:<kid> bearer. */
static void test_random_reuses_bearer_without_credential(void **state)
{
    random_state *s = *state;
    ehem_key_create_params p;
    ehem_key_details *d = NULL;
    ehem_options opts;
    ehem_ctx *nctx = NULL;
    char kid[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t buf[64 + GUARD];
    ehem_rc rc;

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "AES256";
    p.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    ehem_test_options(&opts);
    opts.no_credential_retention = 1;
    assert_int_equal(ehem_ctx_create(ehem_test_url(), &opts, &nctx), EHEM_OK);
    assert_int_equal(ehem_login(nctx, ehem_test_passphrase()), EHEM_OK);
    assert_int_equal(ehem_key_get(nctx, kid, &d), EHEM_OK);
    ehem_key_details_free(d);

    rc = ehem_auth_prefetch(nctx, "keymgmt:search");
    printf("[test_random_live] prefetch after the scrub: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(nctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal(ehem_last_error(nctx)->http_status, 0);

    draw(nctx, buf, 64);
    ehem_ctx_destroy(nctx);
}

/* A context that never logged in sends no Authorization header; the
 * initialised device answers 401 → AUTH_FAILED with the hint, buf zero. */
static void test_random_never_logged_in(void **state)
{
    ehem_ctx *uctx = NULL;
    uint8_t buf[32];
    size_t i;
    ehem_rc rc;

    (void)state;
    assert_int_equal(ehem_test_ctx(&uctx), EHEM_OK);
    memset(buf, 0xA5, sizeof buf);
    rc = ehem_random(uctx, buf, sizeof buf);
    printf("[test_random_live] never logged in: rc=%s http=%ld (%s)\n",
           ehem_rc_str(rc), ehem_last_error(uctx)->http_status,
           ehem_last_error(uctx)->message);
    assert_int_equal(rc, EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(uctx)->http_status, 401);
    assert_non_null(strstr(ehem_last_error(uctx)->message,
                           "device is initialised: log in first "
                           "(ehem_login or ehem_login_mobile)"));
    for (i = 0; i < sizeof buf; i++) {
        assert_int_equal(buf[i], 0);
    }
    ehem_ctx_destroy(uctx);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_random_lengths),
        cmocka_unit_test(test_random_reuses_bearer_without_credential),
        cmocka_unit_test(test_random_never_logged_in),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, setup, teardown);
    ehem_global_cleanup();
    return failed;
}

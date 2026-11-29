/*
 * disposable_wipe.h — the sequence both disposable-class wipe tests run
 * (test_wipe_classic_disposable.c, test_wipe_factory_disposable.c), one with
 * EHEM_WIPE_CLASSIC, one with EHEM_WIPE_FACTORY (REQ-TEST-007 rev 3; the
 * guard is REQ-TEST-010):
 *   0. main(): ehem_require_disposable() — the guard (no request before it),
 *      the -sim read, ehem_require_test_url(); then EHEM_TEST_PASSPHRASE
 *      required (unset → skip 77);
 *   1. preflight (group setup): a passphrase login, ehem_system_config →
 *      the policy, user, email and host name kept in memory — the leg's
 *      personalisation;
 *   2. ehem_system_wipeout(ctx, mode) → EHEM_OK; then wait (bounded, paced)
 *      until ehem_system_status reports `inited` false; the factory test
 *      also reads the status over http://<the same host> and prints its
 *      `https` member (printed, not asserted);
 *   3. the uninitialised-device probes, each on a context that never logged
 *      in: ehem_random(32) twice → EHEM_OK, the draws differ (REQ-OPS-010);
 *      ehem_hpke_seal to a DHKEM-X25519 public key (RFC 9180 A.1's pkRm) →
 *      EHEM_ERR_STATE / 409, the OAS rule that an uninitialised device
 *      answers 409 before it looks at the token (REQ-OPS-015) — another
 *      answer prints a note naming the docs/FW-1.3.1-DIFFERENCES.md row
 *      instead of failing; ehem_device_init before the check-in →
 *      EHEM_ERR_DEVICE / 403 "device RTC not set - run a check-in first"
 *      (REQ-AUTH-011) — run only while the status reports the RTC unset (a
 *      wiped module has none; with a clock the init would simply succeed);
 *   4. ehem_system_checkin → EHEM_OK (api.encedo.com; REQ-SYS-003), then the
 *      re-initialisation through disposable_init.h with the saved
 *      personalisation and policy and the same passphrase → EHEM_OK, the
 *      format done;
 *   5. verify: a passphrase login, ehem_system_config → the saved policy,
 *      user and host name; a second ehem_device_init → EHEM_ERR_STATE / 409
 *      with the "already initialised" detail (REQ-AUTH-011).
 * The module is left initialised with the leg's passphrase and policy, so
 * the order of the two tests does not matter as long as they never overlap
 * (CTest RUN_SERIAL). A failed probe does not stop the re-initialisation:
 * each phase is its own cmocka test and the later ones run when the wipe
 * itself went through.
 *
 * Public API only. Output: findings only — no passphrase, mnemonic, token
 * or configuration body.
 */
#ifndef EHEM_DISPOSABLE_WIPE_H
#define EHEM_DISPOSABLE_WIPE_H

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/system.h"
#include "integration_env.h"
#include "disposable_env.h"
#include "disposable_init.h"

/* The bound of the wait for the wiped module, seconds. */
#define EHEM_DISPOSABLE_WIPE_WAIT_S 120

typedef struct wipe_state {
    ehem_wipe_mode mode;
    const char    *tag;              /* "[test_wipe_..._disposable]" */
    /* The leg's personalisation (preflight). */
    char           user[64];
    char           email[64];
    char           hostname[64];
    unsigned       policy;
    /* Progress. */
    int            wiped;            /* the wipe went through: uninitialised */
    int            reinited;         /* initialised again, format done */
} wipe_state;

static wipe_state g_wipe;

/* Copy a config string into a fixed buffer; 0 when it does not fit. */
static int wipe_keep(char *dst, size_t cap, const char *src)
{
    size_t n = (src != NULL) ? strlen(src) : 0;
    if (n >= cap) {
        return 0;
    }
    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
    return 1;
}

static void wipe_print_rc(ehem_ctx *ctx, const char *what, ehem_rc rc)
{
    printf("%s %s: rc=%s http=%ld (%s)\n", g_wipe.tag, what, ehem_rc_str(rc),
           ehem_last_error(ctx)->http_status, ehem_last_error(ctx)->message);
    fflush(stdout);
}

/* An unauthenticated probe context: short timeouts, no automatic check-in,
 * `pace_ms` slept before each request (the portable probe spacing). */
static ehem_ctx *wipe_probe_ctx(const char *url, long pace_ms)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;

    ehem_test_options(&opts);
    opts.request_pace_ms    = pace_ms;
    opts.connect_timeout_ms = 3000;
    opts.total_timeout_ms   = 4000;
    opts.no_auto_checkin    = 1;
    if (ehem_ctx_create(url, &opts, &ctx) != EHEM_OK) {
        return NULL;
    }
    return ctx;
}

/* 1. Preflight: the leg's personalisation, from the initialised module. */
static int wipe_preflight(void **state)
{
    ehem_ctx *ctx = NULL;
    ehem_config_info *cfg = NULL;
    ehem_rc rc;
    int ok = 1;

    (void)state;
    if (ehem_test_ctx(&ctx) != EHEM_OK) {
        printf("%s preflight: no context\n", g_wipe.tag);
        return -1;
    }
    rc = ehem_login(ctx, ehem_test_passphrase());
    if (rc == EHEM_OK) {
        rc = ehem_system_config(ctx, &cfg);
    }
    if (rc != EHEM_OK) {
        wipe_print_rc(ctx, "preflight: login + ehem_system_config", rc);
        ehem_ctx_destroy(ctx);
        return -1;
    }
    ok &= wipe_keep(g_wipe.user, sizeof g_wipe.user, cfg->user);
    ok &= wipe_keep(g_wipe.hostname, sizeof g_wipe.hostname, cfg->hostname);
    if (cfg->email != NULL && cfg->email[0] != '\0') {
        ok &= wipe_keep(g_wipe.email, sizeof g_wipe.email, cfg->email);
    } else {
        printf("%s preflight: no e-mail configured - the re-init uses %s\n",
               g_wipe.tag, EHEM_DISPOSABLE_EMAIL);
        ok &= wipe_keep(g_wipe.email, sizeof g_wipe.email, EHEM_DISPOSABLE_EMAIL);
    }
    g_wipe.policy = cfg->has_policy ? cfg->policy : 0u;
    printf("%s preflight: policy=%s0x%x, user / e-mail / host name kept "
           "(%s)\n", g_wipe.tag, cfg->has_policy ? "" : "(absent) ",
           g_wipe.policy, ok ? "in memory" : "TOO LONG");
    ehem_system_config_free(cfg);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
    if (!ok || g_wipe.user[0] == '\0' || g_wipe.hostname[0] == '\0') {
        return -1;
    }
    return 0;
}

/* The status over http://<host of EHEM_TEST_URL> — the `https` member
 * exists only on a plain-HTTP connection. Printed, never asserted. */
static void wipe_print_http_status(const char *when)
{
    char host[EHEM_TEST_HOST_MAX];
    char url[EHEM_TEST_HOST_MAX + 8];
    ehem_ctx *ctx;
    ehem_status_info *st = NULL;
    ehem_rc rc;

    if (ehem_test_url_host(ehem_test_url(), host, sizeof host) != 1) {
        printf("%s %s: the host of EHEM_TEST_URL does not parse\n", g_wipe.tag, when);
        return;
    }
    snprintf(url, sizeof url, "http://%s", host);
    ctx = wipe_probe_ctx(url, 0);
    if (ctx == NULL) {
        printf("%s %s: no http:// context\n", g_wipe.tag, when);
        return;
    }
    rc = ehem_system_status(ctx, &st);
    if (rc != EHEM_OK) {
        printf("%s %s: status over http:// failed: %s (%s)\n", g_wipe.tag, when,
               ehem_rc_str(rc), ehem_last_error(ctx)->message);
    } else {
        printf("%s %s: status over http:// - https %s, inited %s\n", g_wipe.tag,
               when, st->has_https ? (st->https ? "true" : "false") : "(absent)",
               (st->has_inited && !st->inited) ? "false" : "(absent: initialised)");
        ehem_system_status_free(st);
    }
    ehem_ctx_destroy(ctx);
}

/* 2. The wipe, and the wait until the module reports itself uninitialised. */
static void test_wipe_back_uninitialised(void **state)
{
    ehem_ctx *ctx = NULL;
    ehem_status_info *st = NULL;
    time_t t0;
    int probes = 0, gap = 0, rtc_set = -1;
    ehem_rc rc;

    (void)state;
    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_OK);
    assert_false(st->has_inited && !st->inited);   /* initialised before */
    ehem_system_status_free(st);
    st = NULL;

    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);
    rc = ehem_system_wipeout(ctx, g_wipe.mode);
    wipe_print_rc(ctx, g_wipe.mode == EHEM_WIPE_FACTORY
                           ? "ehem_system_wipeout(EHEM_WIPE_FACTORY)"
                           : "ehem_system_wipeout(EHEM_WIPE_CLASSIC)", rc);
    ehem_ctx_destroy(ctx);
    assert_int_equal(rc, EHEM_OK);

    t0 = time(NULL);
    for (;;) {
        ehem_ctx *probe = wipe_probe_ctx(ehem_test_url(), 1000);
        int uninit = 0;

        st = NULL;
        rc = (probe != NULL) ? ehem_system_status(probe, &st) : EHEM_ERR_UNREACHABLE;
        probes++;
        if (rc == EHEM_OK) {
            uninit = st->has_inited && !st->inited;
            rtc_set = st->ts != NULL;
            ehem_system_status_free(st);
        } else {
            gap = 1;
        }
        ehem_ctx_destroy(probe);
        if (uninit) {
            break;
        }
        if (time(NULL) - t0 > EHEM_DISPOSABLE_WIPE_WAIT_S) {
            printf("%s the module did not report itself uninitialised within "
                   "%d s (%d probes)\n", g_wipe.tag, EHEM_DISPOSABLE_WIPE_WAIT_S,
                   probes);
            fail();
        }
    }
    printf("%s back uninitialised after ~%ld s (%d probes, %s), RTC %s\n",
           g_wipe.tag, (long)(time(NULL) - t0), probes,
           gap ? "a down gap seen" : "no down gap seen",
           rtc_set == 1 ? "set" : "unset");
    g_wipe.wiped = 1;
    if (g_wipe.mode == EHEM_WIPE_FACTORY) {
        wipe_print_http_status("after the factory wipe");
    }
}

/* RFC 9180 A.1's pkRm (DHKEM(X25519, HKDF-SHA256)) — a valid X25519 public
 * key nobody here holds the private half of. */
static const uint8_t wipe_pk_rm[32] = {
    0x39, 0x48, 0xcf, 0xe0, 0xad, 0x1d, 0xdb, 0x69, 0x5d, 0x78, 0x0e, 0x59,
    0x07, 0x71, 0x95, 0xda, 0x6c, 0x56, 0x50, 0x6b, 0x02, 0x73, 0x29, 0x79,
    0x4a, 0xb0, 0x2b, 0xca, 0x80, 0x81, 0x5c, 0x4d
};

/* 3. The uninitialised-device probes, each on a context that never logged
 * in. */
static void test_uninitialised_probes(void **state)
{
    ehem_ctx *ctx = NULL;
    ehem_status_info *st = NULL;
    ehem_hpke_params hp;
    ehem_hpke_sealed *sealed = NULL;
    uint8_t a[32], b[32];
    uint8_t secret[EHEM_MASTER_SECRET_SIZE];
    static const uint8_t msg[] = { 'u', 'n', 'i', 'n', 'i', 't' };
    size_t i, nonzero = 0;
    ehem_rc rc;

    (void)state;
    if (!g_wipe.wiped) {
        skip();
    }

    /* ehem_random without a token (REQ-OPS-010). */
    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    rc = ehem_random(ctx, a, sizeof a);
    wipe_print_rc(ctx, "uninitialised: ehem_random(32), never logged in", rc);
    assert_int_equal(rc, EHEM_OK);
    rc = ehem_random(ctx, b, sizeof b);
    wipe_print_rc(ctx, "uninitialised: a second ehem_random(32)", rc);
    assert_int_equal(rc, EHEM_OK);
    for (i = 0; i < sizeof a; i++) {
        nonzero += (a[i] != 0);
    }
    printf("%s uninitialised: random draws %s, %u non-zero bytes in the first\n",
           g_wipe.tag, memcmp(a, b, sizeof a) != 0 ? "differ" : "EQUAL",
           (unsigned)nonzero);
    assert_memory_not_equal(a, b, sizeof a);
    ehem_ctx_destroy(ctx);
    ctx = NULL;

    /* ehem_hpke_seal to a pubkey recipient (REQ-OPS-015): the OAS's 409. */
    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    ehem_hpke_params_init(&hp);
    hp.pubkey     = wipe_pk_rm;
    hp.pubkey_len = sizeof wipe_pk_rm;
    hp.kem        = EHEM_HPKE_KEM_X25519;
    rc = ehem_hpke_seal(ctx, &hp, msg, sizeof msg, &sealed);
    wipe_print_rc(ctx, "uninitialised: ehem_hpke_seal to a DHKEM-X25519 pubkey, "
                       "never logged in", rc);
    if (rc == EHEM_ERR_STATE && ehem_last_error(ctx)->http_status == 409) {
        printf("%s uninitialised: the pubkey seal -> EHEM_ERR_STATE / 409, as "
               "the OAS says\n", g_wipe.tag);
    } else {
        printf("%s NOTE: the pubkey seal on an uninitialised module answered "
               "%s / %ld, not the OAS's 409 - a docs/FW-1.3.1-DIFFERENCES.md "
               "row (\"HPKE seal to a pubkey on an uninitialised module\"), "
               "not an SDK failure\n", g_wipe.tag, ehem_rc_str(rc),
               ehem_last_error(ctx)->http_status);
    }
    ehem_hpke_sealed_free(sealed);
    ehem_ctx_destroy(ctx);
    ctx = NULL;

    /* ehem_device_init before the check-in (REQ-AUTH-011): 403 while the
     * RTC is unset. */
    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_OK);
    if (st->ts != NULL) {
        printf("%s NOTE: the wiped module reports its RTC set - the "
               "init-before-check-in probe is not run (it would initialise "
               "the module)\n", g_wipe.tag);
        ehem_system_status_free(st);
        ehem_ctx_destroy(ctx);
        return;
    }
    ehem_system_status_free(st);
    rc = ehem_disposable_init(ctx, ehem_test_passphrase(), g_wipe.user,
                              g_wipe.email, g_wipe.hostname, g_wipe.policy, secret);
    wipe_print_rc(ctx, "uninitialised, RTC unset: ehem_device_init before the "
                       "check-in", rc);
    if (rc == EHEM_OK) {
        g_wipe.reinited = 1;   /* the module is initialised after all */
    }
    assert_int_equal(rc, EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "device RTC not set - run a check-in first"));
    ehem_ctx_destroy(ctx);
}

/* 4. The check-in and the re-initialisation. */
static void test_checkin_and_reinit(void **state)
{
    ehem_ctx *ctx = NULL;
    ehem_checkin_info *ci = NULL;
    uint8_t secret[EHEM_MASTER_SECRET_SIZE];
    time_t t0;
    ehem_rc rc;

    (void)state;
    if (!g_wipe.wiped) {
        fail_msg("%s", "the wipe did not go through - nothing to re-initialise");
    }
    if (g_wipe.reinited) {
        fail_msg("%s", "the module was initialised by the RTC probe - see above");
    }
    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    t0 = time(NULL);
    rc = ehem_system_checkin(ctx, &ci);
    wipe_print_rc(ctx, "ehem_system_checkin", rc);
    assert_int_equal(rc, EHEM_OK);
    printf("%s check-in: status=%s, ~%ld s\n", g_wipe.tag,
           ci->status != NULL ? ci->status : "(absent)", (long)(time(NULL) - t0));
    ehem_checkin_result_free(ci);

    rc = ehem_disposable_init(ctx, ehem_test_passphrase(), g_wipe.user,
                              g_wipe.email, g_wipe.hostname, g_wipe.policy, secret);
    wipe_print_rc(ctx, "the re-initialisation (saved personalisation, policy, "
                       "passphrase)", rc);
    ehem_ctx_destroy(ctx);
    assert_int_equal(rc, EHEM_OK);
    g_wipe.reinited = 1;
}

/* 5. Verify: the policy, user and host name read back; a second init 409. */
static void test_verify_reinitialised(void **state)
{
    ehem_ctx *ctx = NULL;
    ehem_config_info *cfg = NULL;
    uint8_t secret[EHEM_MASTER_SECRET_SIZE];
    ehem_rc rc;

    (void)state;
    if (!g_wipe.reinited) {
        fail_msg("%s", "the module was not re-initialised");
    }
    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);
    rc = ehem_system_config(ctx, &cfg);
    wipe_print_rc(ctx, "after the re-init: login + ehem_system_config", rc);
    assert_int_equal(rc, EHEM_OK);
    printf("%s after the re-init: policy=%s0x%x (saved 0x%x), user %s, host "
           "name %s\n", g_wipe.tag, cfg->has_policy ? "" : "(absent) ",
           cfg->policy, g_wipe.policy,
           strcmp(cfg->user, g_wipe.user) == 0 ? "unchanged" : "DIFFERS",
           strcmp(cfg->hostname, g_wipe.hostname) == 0 ? "unchanged" : "DIFFERS");
    assert_true(cfg->has_policy);
    assert_int_equal(cfg->policy, g_wipe.policy);
    assert_string_equal(cfg->user, g_wipe.user);
    assert_string_equal(cfg->hostname, g_wipe.hostname);
    ehem_system_config_free(cfg);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
    ctx = NULL;

    /* A second init on the initialised module: 409 at the challenge. */
    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    rc = ehem_disposable_init(ctx, ehem_test_passphrase(), g_wipe.user,
                              g_wipe.email, g_wipe.hostname, g_wipe.policy, secret);
    wipe_print_rc(ctx, "a second ehem_device_init", rc);
    assert_int_equal(rc, EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "already initialised"));
    ehem_ctx_destroy(ctx);

    if (g_wipe.mode == EHEM_WIPE_FACTORY) {
        wipe_print_http_status("after the re-init");
    }
}

/* The test binary's main(): the guard first, then the passphrase. */
static int wipe_main(ehem_wipe_mode mode, const char *tag)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_wipe_back_uninitialised),
        cmocka_unit_test(test_uninitialised_probes),
        cmocka_unit_test(test_checkin_and_reinit),
        cmocka_unit_test(test_verify_reinitialised),
    };
    int failed;

    ehem_require_disposable();
    if (ehem_test_passphrase() == NULL || ehem_test_passphrase()[0] == '\0') {
        fprintf(stderr, "%s EHEM_TEST_PASSPHRASE not set - skipping\n", tag);
        return EHEM_SKIP_EXIT;
    }
    memset(&g_wipe, 0, sizeof g_wipe);
    g_wipe.mode = mode;
    g_wipe.tag  = tag;
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    failed = cmocka_run_group_tests(tests, wipe_preflight, NULL);
    ehem_global_cleanup();
    return failed;
}

#endif /* EHEM_DISPOSABLE_WIPE_H */

/*
 * test_config_live.c — live authenticated GET /api/system/config against the
 * configured live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-SYS-004 (the config binding end-to-end on firmware 1.3.x:
 *           login + a scoped system:config call returns the typed struct
 *           without devid, with a non-empty hostname, equal to
 *           EHEM_TEST_HOSTNAME when that is set — REQ-TEST-009 — and the
 *           device policy array; instanceid and the policy printed).
 *           REQ-TEST-009 (the host name rule). Unlike test_auth_live this
 *           uses ONLY the public API (ehem_login + ehem_system_config), so it
 *           links the shared library like the other integration tests.
 *           REQ-SYS-007 (live selftest: fls_state==0, repo_stats present,
 *           the 1.3.x cc_mode / fls_raw / selftests printed, a 409 (another
 *           on-demand run on the shared module) retried once after a
 *           pause, the latency printed), REQ-SYS-011 (live
 *           attestation: crt-vs-csr shape, genuine non-empty, PPA/EPA
 *           routing recorded). REQ-SYS-008's shutdown live leg is
 *           deliberately ABSENT: recovery needs a physical power-cycle
 *           (attended-manual only, never automated).
 *
 * Skipped (exit 77 → CTest "Skipped") unless EHEM_TEST_URL and
 * EHEM_TEST_PASSPHRASE are set (REQ-TEST-002).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "integration_env.h"

static void test_config_hostname(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_config_info *cfg = NULL;
    const char *expect = ehem_test_hostname();
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_non_null(ctx);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_system_config(ctx, &cfg);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_config failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(cfg);
    /* Firmware 1.3.x: no devid (removed in 1.3.0); the required core is
     * hostname + user, the device identity is instanceid (REQ-SYS-004). */
    assert_non_null(cfg->user);
    assert_non_null(cfg->hostname);
    /* REQ-TEST-009: no host name pin — the device's own name is compared with
     * EHEM_TEST_HOSTNAME when the run sets it, else only required non-empty
     * (the factory default differs by build: PPA my.ence.do, EPA
     * _unknown_.cloud.ence.do — OAS 1.3.1 42; the virtual HEM has its own). */
    assert_true(cfg->hostname[0] != '\0');
    if (expect != NULL) {
        assert_string_equal(cfg->hostname, expect);
    }
    /* The device policy array is always emitted on 1.3.x (api_system.c:1293);
     * its value is the module's, printed only. */
    assert_true(cfg->has_policy);

    printf("[test_config_live] hostname=%s (%s) user=%s instanceid=%s "
           "policy=0x%x [%s%s%s] eid_sign=%s dosprot_mode=%s%lld — config "
           "GET OK\n", cfg->hostname,
           expect != NULL ? "== EHEM_TEST_HOSTNAME" : "EHEM_TEST_HOSTNAME unset",
           cfg->user, cfg->instanceid != NULL ? cfg->instanceid : "(absent)",
           cfg->policy,
           (cfg->policy & EHEM_POLICY_RAW_ECDH_ENABLED) ? " raw_ecdh_enabled" : "",
           (cfg->policy & EHEM_POLICY_PUBKEY_IN_SEARCH) ? " pubkey_in_search" : "",
           (cfg->policy & EHEM_POLICY_PUBKEY_IN_LIST) ? " pubkey_in_list" : "",
           cfg->eid_sign != NULL ? "present" : "(absent)",
           cfg->has_http_dosprot_mode ? "" : "(absent) ",
           (long long)cfg->http_dosprot_mode);

    ehem_system_config_free(cfg);
    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    ehem_ctx_destroy(ctx);
}

/* The pause before the one retry of a refused self-test: the SDK's own
 * request pacing (REQ-NET-006) on a fresh context — no sleep primitive is
 * portable under -std=c99 (the reboot wait of integration_env.h does the
 * same). The retry context's login and the self-test GET are each paced. */
#define SELFTEST_RETRY_PACE_MS 2000

/* Live selftest (REQ-SYS-007 rev 3): the tests run, the device reports
 * nominal, repo stats are visible, the 1.3.x members are printed; the
 * wall-clock latency is recorded. Firmware 1.3.1 allows one on-demand run at
 * a time (OAS 1.3.1 1733-1734): another run on the shared module answers
 * 409 → EHEM_ERR_STATE, retried once after a pause before it fails. */
static void test_selftest_live(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_selftest_info *info = NULL;
    time_t t0, t1;
    int retried = 0;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    t0 = time(NULL);
    rc = ehem_system_selftest(ctx, &info);
    t1 = time(NULL);
    if (rc == EHEM_ERR_STATE) {
        ehem_options opts;
        printf("[test_config_live] selftest: %s (%s) — another run in "
               "progress on the module? one retry after a pause\n",
               ehem_rc_str(rc), ehem_last_error(ctx)->message);
        (void)ehem_logout(ctx);
        ehem_ctx_destroy(ctx);
        ctx = NULL;
        ehem_test_options(&opts);
        opts.request_pace_ms = SELFTEST_RETRY_PACE_MS;
        assert_int_equal(ehem_ctx_create(ehem_test_url(), &opts, &ctx),
                         EHEM_OK);
        assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);
        retried = 1;
        t0 = time(NULL);
        rc = ehem_system_selftest(ctx, &info);
        t1 = time(NULL);
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_selftest failed%s: %s (%s)",
                 retried ? " (after one retry)" : "",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    printf("[test_config_live] selftest: fls_state=%lld last_fls_state=%lld "
           "kat_busy=%d se_state=%lld cc_mode=%lld fls_raw=%lld "
           "selftests=%s{kat=%d trng=%d temp=%d integrity=%d} "
           "repo{total=%lld deleted=%lld invalid=%lld fragmented=%lld%% "
           "freeslots=%lld} latency~%lds%s\n",
           (long long)info->fls_state, (long long)info->last_fls_state,
           (int)info->kat_busy, (long long)info->se_state,
           (long long)info->cc_mode, (long long)info->fls_raw,
           info->has_selftests ? "" : "(absent)", (int)info->st_kat,
           (int)info->st_trng, (int)info->st_temp, (int)info->st_integrity,
           (long long)info->repo_total, (long long)info->repo_deleted,
           (long long)info->repo_invalid, (long long)info->repo_fragmented,
           (long long)info->repo_freeslots, (long)(t1 - t0),
           retried ? " (retried once, the paced GET included)" : "");
    assert_int_equal((int)info->fls_state, 0);       /* device says healthy */
    assert_true(info->selftest_ts > 0);
    assert_true(info->repo_total >= 0);              /* stats block present */

    ehem_selftest_free(info);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

/* Live attestation: provisioned device → crt shape; leaf inspected via the
 * REQ-SYS-006 public inspector; the route's presence is read from the
 * device, never presumed from the build. */
static void test_attestation_live(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_attestation_info *a = NULL;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_system_attestation(ctx, &a);
    if (rc == EHEM_ERR_NOT_FOUND) {
        /* Read from the device, not presumed (REQ-TEST-009): a fw-1.2.2 EPA
         * build had no route (404) — recorded, not a failure. 1.3.1 serves
         * GET attestation on every build (OAS 1.3.1 2571; STEP-M14-260
         * revisits the branch). */
        printf("[test_config_live] attestation: 404 — no attestation route "
               "on this build; recorded for REQ-SYS-011\n");
        ehem_logout(ctx);
        ehem_ctx_destroy(ctx);
        skip();
        return;
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_attestation failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(a->genuine);
    assert_true(a->genuine[0] != '\0');
    if (a->crt_b64 != NULL) {
        ehem_cert_info *leaf = NULL;
        rc = ehem_cert_inspect(ctx, a->crt_b64, &leaf);
        if (rc == EHEM_OK) {
            printf("[test_config_live] attestation crt leaf: serial=%s "
                   "subject=%s\n", leaf->serial ? leaf->serial : "?",
                   leaf->subject_cn ? leaf->subject_cn : "?");
            ehem_cert_info_free(leaf);
        } else {
            printf("[test_config_live] attestation crt: inspect rc=%s "
                   "(recorded)\n", ehem_rc_str(rc));
        }
        printf("[test_config_live] attestation: provisioned shape (crt)\n");
    } else {
        printf("[test_config_live] attestation: fresh-chip shape (csr=%s)\n",
               a->csr_pem != NULL ? "present" : "MISSING");
        assert_non_null(a->csr_pem);
    }

    ehem_attestation_free(a);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live config test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_config_hostname),
        cmocka_unit_test(test_selftest_live),
        cmocka_unit_test(test_attestation_live),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

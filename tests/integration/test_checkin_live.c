/*
 * test_checkin_live.c — live check-in round-trip: device challenge → Encedo
 * cloud verify → device apply, against the configured live HEM
 * (EHEM_TEST_URL).
 *
 * verifies: REQ-SYS-003 (live: the three legs → EHEM_OK, status "OK",
 *           cert_updated consistent with newcrt; status / newcrt /
 *           cert_updated and whether the challenge carried `csn` printed),
 *           REQ-TEST-002 (gating), REQ-TEST-009 (the
 *           harvested leaf's identity is compared with EHEM_TEST_HOSTNAME,
 *           else with the host name the device's config reports in the same
 *           run, by the device's rule — never with a pinned name; skipped
 *           with a note when neither is available)
 *
 * Needs both the device (EHEM_TEST_URL) and https://api.encedo.com reachable.
 * Works whether the device certificate is currently valid or expired (the
 * device legs run relaxed by design), so it stays green after the first
 * successful run renews the cert.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "integration_env.h"

/*
 * The host name the harvested leaf must be issued for: EHEM_TEST_HOSTNAME,
 * else the device's configured name from ehem_system_config() in this run
 * (needs EHEM_TEST_PASSPHRASE; own context, logged out after). Writes it to
 * `buf` and returns 1, or prints why on stderr and returns 0.
 */
static int expected_hostname(char *buf, size_t cap)
{
    const char *env = ehem_test_hostname();
    ehem_ctx *ctx = NULL;
    ehem_config_info *cfg = NULL;
    ehem_rc rc;
    int ok = 0;

    if (env != NULL) {
        snprintf(buf, cap, "%s", env);
        return 1;
    }
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "[test_checkin_live] EHEM_TEST_HOSTNAME and "
                        "EHEM_TEST_PASSPHRASE unset — leaf identity check "
                        "skipped\n");
        return 0;
    }
    rc = ehem_test_ctx(&ctx);
    if (rc == EHEM_OK) {
        rc = ehem_login(ctx, ehem_test_passphrase());
    }
    if (rc == EHEM_OK) {
        rc = ehem_system_config(ctx, &cfg);
    }
    if (rc == EHEM_OK && cfg->hostname != NULL && cfg->hostname[0] != '\0') {
        snprintf(buf, cap, "%s", cfg->hostname);
        ok = 1;
    } else {
        fprintf(stderr, "[test_checkin_live] EHEM_TEST_HOSTNAME unset and the "
                        "device's host name is not available (%s: %s) — leaf "
                        "identity check skipped\n", ehem_rc_str(rc),
                ctx != NULL ? ehem_last_error(ctx)->message : "no context");
    }
    ehem_system_config_free(cfg);
    if (ctx != NULL) {
        (void)ehem_logout(ctx);
    }
    ehem_ctx_destroy(ctx);
    return ok;
}

static void test_checkin_roundtrip(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_checkin_info *res = NULL;
    ehem_rc rc;

    rc = ehem_test_ctx(&ctx);
    assert_int_equal(rc, EHEM_OK);

    rc = ehem_system_checkin(ctx, &res);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_checkin failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(res);
    /* Print what came back so the run log documents the live shape. */
    print_message("checkin: status=%s newcrt=%s cert_updated=%d newfws=%s "
                  "newuis=%s\n",
                  res->status ? res->status : "(absent)",
                  res->newcrt ? res->newcrt : "(absent)",
                  (int)res->cert_updated,
                  res->newfws ? res->newfws : "(absent)",
                  res->newuis ? res->newuis : "(absent)");
    /* REQ-SYS-003 rev 2: firmware 1.3.x always sends `status` — "OK" when the
     * cloud reply carries no remote action (the test module's normal case);
     * cert_updated is exactly newcrt "OK" (D17). `newcrt` is cloud-gated —
     * absent unless the cloud delivers a certificate (a stale stored one) —
     * so its OK / ERROR semantics are unit-proven (test_checkin). */
    assert_non_null(res->status);
    assert_string_equal(res->status, "OK");
    assert_int_equal(res->cert_updated ? 1 : 0,
                     (res->newcrt != NULL && strcmp(res->newcrt, "OK") == 0)
                         ? 1 : 0);

    /* REQ-SYS-006 (live): the cloud delivers a chain; its leaf is issued for
     * the device's host name and its serial is what skip-if-current compares
     * against the device's current serial (leg-1 csn). Both are optional on
     * the wire (firmware/broker variants), so assert only when present — and
     * print them for the run log. */
    print_message("harvest: challenge csn %s, current_serial=%s "
                  "newcrt_chain=%s\n",
                  res->current_serial ? "present" : "absent",
                  res->current_serial ? res->current_serial : "(absent)",
                  res->newcrt_chain ? "(present)" : "(absent)");
    if (res->newcrt_chain != NULL) {
        ehem_cert_info *leaf = NULL;
        rc = ehem_cert_inspect(ctx, res->newcrt_chain, &leaf);
        assert_int_equal(rc, EHEM_OK);
        assert_non_null(leaf);
        print_message("harvest: leaf CN=%s serial=%s valid %s..%s\n",
                      leaf->subject_cn ? leaf->subject_cn : "(none)",
                      leaf->serial,
                      leaf->not_before, leaf->not_after);
        assert_true(leaf->serial[0] != '\0');
        /* REQ-TEST-009: the device installs a newcrt issued for its host
         * name — SAN DNS, or the CN when there is no SAN DNS; a wildcard only
         * as the whole left-most label (OAS 1.3.1 1935-1939). The inspector
         * exposes the CN only, so the CN is compared by that rule. */
        if (leaf->subject_cn == NULL) {
            fprintf(stderr, "[test_checkin_live] leaf without a CN (SAN "
                            "only?) — identity not checkable through "
                            "ehem_cert_info; skipped\n");
        } else {
            char host[256];
            if (expected_hostname(host, sizeof host)) {
                print_message("harvest: leaf CN=%s vs host name %s (%s)\n",
                              leaf->subject_cn, host,
                              ehem_test_hostname() != NULL
                                  ? "EHEM_TEST_HOSTNAME" : "device config");
                assert_true(ehem_test_cert_name_matches(leaf->subject_cn,
                                                        host));
            }
        }
        ehem_cert_info_free(leaf);
    }

    ehem_checkin_result_free(res);
    ehem_ctx_destroy(ctx);
}

int main(void)
{
    ehem_require_test_url();

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_checkin_roundtrip),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

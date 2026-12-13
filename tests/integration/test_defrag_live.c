/*
 * test_defrag_live.c — live GET /api/system/defrag/check (the key-storage
 * reclaim report, a dry run) against the configured live HEM
 * (EHEM_TEST_URL).
 *
 * verifies: REQ-SYS-016 (the reclaim report end to end on firmware 1.3.x:
 *           login + one scoped system:config call → EHEM_OK, keys >= 0,
 *           deleted >= 0, invalid 0, `reserved` one of idle / ours / erased
 *           / foreign; the report printed — the record of the module's
 *           append-only churn, baseline finding N8 — and repeated once to
 *           show the dry run writes nothing: the counters do not move).
 *
 * Read-only: nothing is written and nothing is audit-logged (OAS 1.3.1
 * 3952-3955, 3976), so it is safe on a shared module and carries the
 * `integration` label (the reclaim itself, ehem_system_defrag_start, is
 * tests/disruptive/test_defrag_start_live.c). ONLY the public API.
 *
 * A target that does not route the endpoint (404 → EHEM_ERR_NOT_FOUND) is
 * reported as SKIPPED with the reason, not passed: the binary exits
 * EHEM_SKIP_EXIT (77 → CTest "Skipped") when nothing failed — cmocka's own
 * skip() alone would exit 0, a CTest pass — so REQ-SYS-016's live criterion
 * stays visibly open then, and the difference log records it.
 *
 * broken / broken_size exist since firmware 1.3.1 (the suite's gate admits
 * every 1.3.x): they must read >= 0 on 1.3.1 or later, and may be absent
 * (-1) on 1.3.0.
 *
 * Skipped (exit 77 → CTest "Skipped") unless EHEM_TEST_URL and
 * EHEM_TEST_PASSPHRASE are set (REQ-TEST-002).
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

/* Set when the target answered 404: main() then exits EHEM_SKIP_EXIT. */
static int g_not_routed;

static const char *opt(const char *s) { return s != NULL ? s : "(absent)"; }

/* Does the target report firmware 1.3.1 or later (broken / broken_size)? */
static int fw_at_least_131(ehem_ctx *ctx)
{
    ehem_version_info *v = NULL;
    int yes;
    ehem_rc rc = ehem_system_version(ctx, &v);

    if (rc != EHEM_OK) {
        fail_msg("ehem_system_version failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    yes = v->fw_major > 1 ||
          (v->fw_major == 1 && (v->fw_minor > 3 ||
                                (v->fw_minor == 3 && v->fw_patch >= 1)));
    printf("[test_defrag_live] firmware %d.%d.%d (%s)\n", v->fw_major,
           v->fw_minor, v->fw_patch, yes ? "1.3.1 or later: broken / "
           "broken_size required" : "before 1.3.1: broken / broken_size may "
           "be absent");
    ehem_system_version_free(v);
    return yes;
}

static void print_report(const char *what, const ehem_defrag_report *r)
{
    printf("[test_defrag_live] %s: used=%lld keys=%lld deleted=%lld "
           "deleted_size=%lld invalid=%lld duplicates=%lld reclaimable=%s "
           "reclaimable_size=%lld broken=%lld broken_size=%lld reserved=%s\n",
           what, (long long)r->used, (long long)r->keys,
           (long long)r->deleted, (long long)r->deleted_size,
           (long long)r->invalid, (long long)r->duplicates,
           r->reclaimable ? "true" : "false", (long long)r->reclaimable_size,
           (long long)r->broken, (long long)r->broken_size, opt(r->reserved));
}

static int reserved_is_known(const char *s)
{
    return s != NULL && (strcmp(s, "idle") == 0 || strcmp(s, "ours") == 0 ||
                         strcmp(s, "erased") == 0 || strcmp(s, "foreign") == 0);
}

static void test_defrag_check_live(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_defrag_report *r = NULL;
    ehem_defrag_report *again = NULL;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_system_defrag_check(ctx, &r);
    if (rc == EHEM_ERR_NOT_FOUND) {
        printf("[test_defrag_live] GET /api/system/defrag/check -> 404: the "
               "target does not route the reclaim report (%s) - REQ-SYS-016's "
               "live criterion stays open\n", ehem_last_error(ctx)->message);
        ehem_ctx_destroy(ctx);
        g_not_routed = 1;
        skip();
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_defrag_check failed: %s (HTTP %ld, %s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->http_status,
                 ehem_last_error(ctx)->message);
    }
    assert_non_null(r);
    print_report("report", r);

    /* The members a reclaim decision rests on; the 1.3.1 shape. */
    assert_true(r->keys >= 0);
    assert_true(r->deleted >= 0);
    assert_int_equal(r->invalid, 0);
    if (!reserved_is_known(r->reserved)) {
        fail_msg("reserved is '%s', not one of idle / ours / erased / foreign",
                 opt(r->reserved));
    }
    /* Firmware 1.3.x sends the other numbers; 1.3.1 adds broken /
     * broken_size (DEV-521) and then always sends all eleven members (OAS
     * 11172). */
    assert_true(r->used >= 0);
    assert_true(r->deleted_size >= 0);
    assert_true(r->duplicates >= 0);
    assert_true(r->reclaimable_size >= 0);
    if (fw_at_least_131(ctx)) {
        assert_true(r->broken >= 0);
        assert_true(r->broken_size >= 0);
    } else {
        assert_true(r->broken >= -1);
        assert_true(r->broken_size >= -1);
    }

    /* A dry run writes nothing: a second report shows the same counters
     * (on a shared module another user may have created or deleted a key in
     * between — only printed then, not asserted). */
    rc = ehem_system_defrag_check(ctx, &again);
    if (rc != EHEM_OK) {
        fail_msg("second ehem_system_defrag_check failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    print_report("again", again);
    printf("[test_defrag_live] dry run: %s\n",
           (again->keys == r->keys && again->deleted == r->deleted &&
            again->used == r->used) ? "counters unchanged"
                                    : "counters moved (another user?)");

    ehem_defrag_report_free(again);
    ehem_defrag_report_free(r);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_defrag_check_live),
    };
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    if (failed == 0 && g_not_routed) {
        return EHEM_SKIP_EXIT;      /* the 404: CTest "Skipped", not passed */
    }
    return failed;
}

/*
 * test_defrag_start_live.c — live GET /api/system/defrag/start (the
 * key-storage reclaim request) against the configured live HEM.
 * DISRUPTIVE: when the device has something to reclaim it answers 202,
 * REBOOTS ~2 s later — every bearer on the module dies — and rewrites its
 * whole key storage at boot (OAS 1.3.1 4021-4032).
 *
 * verifies: REQ-SYS-017 (live: an EHEMTEST key created first; the reclaim
 *           report read with ehem_system_defrag_check; then
 *           ehem_system_defrag_start → EHEM_OK with `started` equal to the
 *           `reclaimable` of the report it returns. Started → the module
 *           restarts — waited for until ehem_system_status answers from the
 *           new instance, within the reboot-each bound of
 *           tests/support/integration_env.h (180 s / 180 probes ≥ 1 s
 *           apart) — then the EHEMTEST key still lists with the same KID and
 *           label, status shows no `defrag` "service", and a new report
 *           shows fewer deleted records; not started → the key still lists.
 *           The outcome is printed. Cleanup per REQ-TEST-003: a setup sweep
 *           of EHEMTEST leftovers, the teardown deletes the key pass or
 *           fail.)
 *
 * Label `disruptive` (decision D17: a reclaim keeps the device's identity and
 * keys — the documented maintenance path — so it is disruptive, not
 * attended-only like a wipe): it runs only with EHEM_ALLOW_DISRUPTIVE=1
 * (ARCHITECTURE §9, decision D20), one run at a time on a module, never in an
 * unattended shared run. Public API only (plus the shared test-support
 * headers). A target that does not route the endpoint (404) is reported as
 * SKIPPED with the reason: the binary exits EHEM_SKIP_EXIT (77 → CTest
 * "Skipped") when nothing failed — cmocka's own skip() alone would exit 0, a
 * CTest pass — so REQ-SYS-017's live criterion stays visibly open. Skipped
 * (exit 77) unless EHEM_TEST_URL, EHEM_TEST_PASSPHRASE and
 * EHEM_ALLOW_DISRUPTIVE=1 are set.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/keymgmt.h"
#include "ehem/system.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

#define TAG "[test_defrag_start_live]"

/* Per-test state shared with the teardown so cleanup runs even when the body
 * fails (cmocka invokes teardown after a failed test). */
typedef struct defrag_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} defrag_state;

static int setup(void **state)
{
    defrag_state *s = calloc(1, sizeof *s);
    int swept;
    if (s == NULL) {
        return -1;
    }
    if (ehem_test_ctx(&s->ctx) != EHEM_OK ||
        ehem_login(s->ctx, ehem_test_passphrase()) != EHEM_OK) {
        ehem_ctx_destroy(s->ctx);
        free(s);
        return -1;
    }
    swept = ehem_test_sweep(s->ctx);
    if (swept > 0) {
        printf(TAG " swept %d leftover EHEMTEST key(s)\n", swept);
    }
    *state = s;
    return 0;
}

static int teardown(void **state)
{
    defrag_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);   /* pass or fail */
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* Set when the target answered 404: main() then exits EHEM_SKIP_EXIT. */
static int g_not_routed;

static const char *opt(const char *s) { return s != NULL ? s : "(absent)"; }

static void print_report(const char *what, const ehem_defrag_report *r)
{
    printf(TAG " %s: used=%lld keys=%lld deleted=%lld deleted_size=%lld "
           "invalid=%lld duplicates=%lld reclaimable=%s reclaimable_size=%lld "
           "broken=%lld broken_size=%lld reserved=%s\n",
           what, (long long)r->used, (long long)r->keys,
           (long long)r->deleted, (long long)r->deleted_size,
           (long long)r->invalid, (long long)r->duplicates,
           r->reclaimable ? "true" : "false", (long long)r->reclaimable_size,
           (long long)r->broken, (long long)r->broken_size, opt(r->reserved));
}

/*
 * Wait for the module to restart after an accepted reclaim request: until
 * GET /api/system/status answers from a NEW instance — after the old one
 * stopped answering, or with an uptime below the one read before the
 * request (a restart quicker than one probe interval). The bound and the
 * probe spacing are the reboot-each hook's (integration_env.h): every probe
 * context carries request_pace_ms = 1000 (≥ 1 s apart without a sleep
 * primitive), 180 s or 180 probes. Returns the seconds it took, or -1 when
 * the bound passed; *probes_out = the probes sent.
 */
static long wait_for_restart(int64_t uptime_before, int *probes_out)
{
    time_t start = time(NULL);
    time_t deadline = start + 180;
    int seen_down = 0;
    int probes = 0;

    for (;;) {
        ehem_options opts;
        ehem_ctx *probe = NULL;
        ehem_status_info *st = NULL;
        ehem_rc rc = EHEM_ERR_UNREACHABLE;

        ehem_test_options(&opts);
        opts.connect_timeout_ms = 3000;
        opts.total_timeout_ms   = 4000;
        opts.request_pace_ms    = 1000;   /* the portable probe spacing */
        if (ehem_ctx_create(ehem_test_url(), &opts, &probe) == EHEM_OK) {
            rc = ehem_system_status(probe, &st);
        }
        probes++;
        if (rc == EHEM_OK) {
            int restarted = seen_down || st->uptime < uptime_before;
            ehem_system_status_free(st);
            if (restarted) {
                ehem_ctx_destroy(probe);
                *probes_out = probes;
                return (long)(time(NULL) - start);
            }
            /* Still the OLD instance (it serves ~2 s after accepting). */
        } else {
            seen_down = 1;
        }
        ehem_ctx_destroy(probe);
        if (time(NULL) >= deadline || probes >= 180) {
            *probes_out = probes;
            return -1;
        }
    }
}

/* Does the repository list `kid` with `label`? */
static bool key_lists(ehem_ctx *ctx, const char *kid, const char *label)
{
    ehem_key_page *page = NULL;
    bool found = false;
    size_t i;
    ehem_rc rc = ehem_key_list_all(ctx, 0, &page);

    if (rc != EHEM_OK) {
        fail_msg("ehem_key_list_all failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    for (i = 0; i < page->listed; i++) {
        const ehem_key_entry *e = &page->entries[i];
        if (strcmp(e->kid, kid) == 0) {
            found = (e->label != NULL && strcmp(e->label, label) == 0);
            if (!found) {
                printf(TAG " kid %s lists with label '%s', not '%s'\n", kid,
                       opt(e->label), label);
            }
            break;
        }
    }
    ehem_key_page_free(page);
    return found;
}

static void test_defrag_start_live(void **state)
{
    defrag_state *s = *state;
    ehem_key_create_params kp;
    char label[48];
    char kid[EHEM_KID_HEX_SIZE];
    ehem_defrag_report *before = NULL;
    ehem_defrag_report *rep = NULL;
    ehem_defrag_report *after = NULL;
    ehem_status_info *st = NULL;
    bool started = true;
    int64_t uptime_before;
    ehem_rc rc;

    /* 1. An EHEMTEST key that must survive the reclaim. */
    ehem_test_label(label, sizeof label);
    memset(&kp, 0, sizeof kp);
    kp.type  = "AES256";
    kp.label = label;
    rc = ehem_key_create(s->ctx, &kp, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_create failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);

    /* 2. The report the decision rests on. */
    rc = ehem_system_defrag_check(s->ctx, &before);
    if (rc == EHEM_ERR_NOT_FOUND) {
        printf(TAG " GET /api/system/defrag/check -> 404: the target does not "
               "route the reclaim (%s) - REQ-SYS-017's live criterion stays "
               "open\n", ehem_last_error(s->ctx)->message);
        g_not_routed = 1;
        skip();
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_defrag_check failed: %s (HTTP %ld, %s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
                 ehem_last_error(s->ctx)->message);
    }
    print_report("check before", before);

    rc = ehem_system_status(s->ctx, &st);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_status failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    uptime_before = st->uptime;
    ehem_system_status_free(st);
    st = NULL;

    /* 3. The request. */
    rc = ehem_system_defrag_start(s->ctx, &started, &rep);
    if (rc == EHEM_ERR_NOT_FOUND) {
        printf(TAG " GET /api/system/defrag/start -> 404: the target does not "
               "route the reclaim request (%s)\n",
               ehem_last_error(s->ctx)->message);
        ehem_defrag_report_free(before);
        g_not_routed = 1;
        skip();
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_defrag_start failed: %s (HTTP %ld, %s; "
                 "payload %s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->http_status,
                 ehem_last_error(s->ctx)->message,
                 opt(ehem_last_error(s->ctx)->device_payload));
    }
    printf(TAG " defrag/start: EHEM_OK, started=%s (check said reclaimable=%s)"
           ", report %s\n", started ? "true" : "false",
           before->reclaimable ? "true" : "false",
           rep != NULL ? "returned" : "absent");
    if (rep != NULL) {
        print_report("start report", rep);
        assert_int_equal(started, rep->reclaimable);
    }

    if (started) {
        int probes = 0;
        long secs = wait_for_restart(uptime_before, &probes);
        if (secs < 0) {
            fail_msg("the module did not restart within the bound (180 s / "
                     "180 status probes; %d probes) after the 202", probes);
        }
        printf(TAG " module back after ~%ld s (%d status probes)\n", secs,
               probes);

        rc = ehem_system_status(s->ctx, &st);
        if (rc != EHEM_OK) {
            fail_msg("ehem_system_status after the restart failed: %s (%s)",
                     ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
        }
        printf(TAG " status after: uptime=%lld fls_state=%lld defrag=%s "
               "keystore=%s\n", (long long)st->uptime,
               (long long)st->fls_state, opt(st->defrag), opt(st->keystore));
        assert_null(st->defrag);              /* not "service" */
        ehem_system_status_free(st);

        /* The context's token cache was dropped by the 202; the retained
         * passphrase re-logs-in transparently here. */
        rc = ehem_system_defrag_check(s->ctx, &after);
        if (rc != EHEM_OK) {
            fail_msg("ehem_system_defrag_check after the restart failed: %s "
                     "(%s)", ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
        }
        print_report("check after", after);
        assert_int_equal(after->invalid, 0);
        if (!(after->deleted < before->deleted)) {
            fail_msg("deleted %lld after the reclaim, %lld before: no record "
                     "reclaimed", (long long)after->deleted,
                     (long long)before->deleted);
        }
    } else {
        printf(TAG " not started: the device answered 200 (nothing to "
               "reclaim, nothing written) - no restart\n");
    }

    /* 4. The key keeps its KID and label. */
    assert_true(key_lists(s->ctx, kid, label));
    printf(TAG " the EHEMTEST key lists with the same KID and label\n");

    ehem_defrag_report_free(after);
    ehem_defrag_report_free(rep);
    ehem_defrag_report_free(before);
}

int main(void)
{
    ehem_require_disruptive();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_defrag_start_live, setup, teardown),
    };
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    if (failed == 0 && g_not_routed) {
        return EHEM_SKIP_EXIT;      /* the 404: CTest "Skipped", not passed */
    }
    return failed;
}

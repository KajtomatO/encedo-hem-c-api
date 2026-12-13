/*
 * test_reboot_live.c - live GET /api/system/reboot (ehem_system_reboot)
 * against the configured live HEM. DISRUPTIVE: the device answers 200,
 * closes the connection and restarts ~2 s later; every bearer token of every
 * user of the module dies with the per-boot session key (OAS 1.3.1 216-221,
 * 3858-3895).
 *
 * verifies: REQ-SYS-005 (live: a passphrase session on one context; an
 *           authenticated GET /api/system/config (scope system:config)
 *           before the reboot; the uptime read; ehem_system_reboot ->
 *           EHEM_OK; then the module is waited for until
 *           GET /api/system/status answers from the NEW instance - after a
 *           down gap (a physical device goes away for a while) or with an
 *           uptime below the one read before the reboot (the virtual HEM
 *           swaps in the new boot inside the reboot request) - within the
 *           bound of test_defrag_start_live / the reboot-each hook (180 s /
 *           180 status probes >= 1 s apart); then ehem_system_config on the
 *           SAME context succeeds: the transparent re-login with the retained
 *           passphrase (REQ-AUTH-002), since no bearer of the old boot is
 *           valid any more; that call was answered by the NEW boot (the
 *           uptime read after it is no longer than the time since the reboot
 *           request). The virtual HEM has no clock after a reboot:
 *           with trusted_ts on (the init default) that login meets the
 *           RTC-unset 403 first and goes through the SDK's one check-in and
 *           retry (api.encedo.com). The cache drop itself is unit-proven
 *           (REQ-SYS-005 criterion 1, test_config). Timings are printed.)
 *
 * Label `disruptive`: it runs only with EHEM_TEST_URL, EHEM_TEST_PASSPHRASE
 * and EHEM_ALLOW_DISRUPTIVE=1 (ARCHITECTURE section 9); in CI only in the
 * live job, against the module that job started (REQ-BUILD-012) - a reboot
 * interrupts the device for all its users, so never against a shared module.
 * Skipped (exit 77) without those variables: with no request when
 * EHEM_TEST_URL or EHEM_ALLOW_DISRUPTIVE=1 is missing; a missing
 * EHEM_TEST_PASSPHRASE is noticed after the firmware gate's one
 * GET /api/system/version (the siblings' order). RUN_SERIAL: no
 * other test may hold a bearer of this module while it reboots. Public API
 * only (plus the shared test-support header). The passphrase is never
 * printed.
 */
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
#include "ehem/system.h"
#include "integration_env.h"

#define TAG "[test_reboot_live]"

/* The bound of the restart wait: the reboot-each hook's (integration_env.h)
 * and test_defrag_start_live's - 180 s or 180 status probes. */
#define WAIT_BOUND_S      180
#define WAIT_BOUND_PROBES 180

/* The uptime the module must have reached before the reboot, so that the
 * uptime fallback of the wait has room: a new instance answers the first
 * probe (>= 1 s after the reboot, the probe pace) with an uptime of a second
 * or more, which must still be below the uptime read before. A module that
 * restarted moments ago (test_defrag_start_live's reclaim, or a fresh
 * module) is given those seconds first, bounded by SETTLE_PROBES. */
#define MIN_UPTIME_BEFORE 10
#define SETTLE_PROBES     15

typedef struct reboot_state {
    ehem_ctx *ctx;
    ehem_ctx *probe;    /* the settle loop's probe context (teardown frees
                         * it when a failed read leaves the loop) */
} reboot_state;

static int setup(void **state)
{
    reboot_state *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
    if (ehem_test_ctx(&s->ctx) != EHEM_OK ||
        ehem_login(s->ctx, ehem_test_passphrase()) != EHEM_OK) {
        ehem_ctx_destroy(s->ctx);
        free(s);
        return -1;
    }
    *state = s;
    return 0;
}

static int teardown(void **state)
{
    reboot_state *s = *state;
    if (s != NULL) {
        ehem_ctx_destroy(s->probe);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* A status-probe context: the harness's TLS options, short timeouts, and
 * request_pace_ms = 1000 - the SDK paces every request, the first one
 * included, so the probes are >= 1 s apart without a sleep primitive. */
static ehem_rc probe_ctx(ehem_ctx **out)
{
    ehem_options opts;

    ehem_test_options(&opts);
    opts.connect_timeout_ms = 3000;
    opts.total_timeout_ms   = 4000;
    opts.request_pace_ms    = 1000;
    return ehem_ctx_create(ehem_test_url(), &opts, out);
}

/* The uptime the module reports now, read on `ctx` (unauthenticated). */
static int64_t read_uptime(ehem_ctx *ctx)
{
    ehem_status_info *st = NULL;
    int64_t up;
    ehem_rc rc = ehem_system_status(ctx, &st);

    if (rc != EHEM_OK) {
        fail_msg("ehem_system_status failed: %s (HTTP %ld, %s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->http_status,
                 ehem_last_error(ctx)->message);
    }
    up = st->uptime;
    ehem_system_status_free(st);
    return up;
}

/* The uptime before the reboot, at least MIN_UPTIME_BEFORE (see above). */
static int64_t uptime_before_reboot(reboot_state *s)
{
    int64_t up = read_uptime(s->ctx);
    int polls = 0;

    if (up >= MIN_UPTIME_BEFORE) {
        return up;
    }
    printf(TAG " uptime %lld s < %d s: waiting for room for the uptime "
           "fallback\n", (long long)up, MIN_UPTIME_BEFORE);
    assert_int_equal(probe_ctx(&s->probe), EHEM_OK);
    while (up < MIN_UPTIME_BEFORE && polls < SETTLE_PROBES) {
        up = read_uptime(s->probe);
        polls++;
    }
    ehem_ctx_destroy(s->probe);
    s->probe = NULL;
    if (up < MIN_UPTIME_BEFORE) {
        fail_msg("the module's uptime stayed below %d s over %d paced "
                 "status reads (last %lld s)", MIN_UPTIME_BEFORE, polls,
                 (long long)up);
    }
    return up;
}

/* What the restart wait saw. */
typedef struct restart_wait {
    long    secs;       /* from the reboot's EHEM_OK to the new instance's
                         * first answer; -1 = the bound passed */
    int     probes;     /* status probes sent */
    int     seen_down;  /* a probe failed before the new instance answered */
    int64_t uptime;     /* the new instance's uptime at its first answer */
} restart_wait;

/*
 * Wait for the NEW instance after an accepted reboot: until
 * GET /api/system/status answers after the old instance stopped answering,
 * or with an uptime below `uptime_before` (a restart quicker than one probe
 * interval - the virtual HEM's, inside the reboot request). An answer with a
 * higher uptime and no gap seen yet is still the OLD instance (a physical
 * device serves ~2 s after accepting). A fresh context per probe (the old
 * instance's connection is gone). Bounded: WAIT_BOUND_S / WAIT_BOUND_PROBES.
 */
static void wait_for_restart(int64_t uptime_before, restart_wait *w)
{
    time_t start = time(NULL);
    time_t deadline = start + WAIT_BOUND_S;

    memset(w, 0, sizeof *w);
    w->secs = -1;
    for (;;) {
        ehem_ctx *probe = NULL;
        ehem_status_info *st = NULL;
        ehem_rc rc = EHEM_ERR_UNREACHABLE;

        if (probe_ctx(&probe) == EHEM_OK) {
            rc = ehem_system_status(probe, &st);
        }
        w->probes++;
        if (rc == EHEM_OK) {
            int restarted = w->seen_down || st->uptime < uptime_before;
            if (restarted) {
                w->uptime = st->uptime;
                w->secs = (long)(time(NULL) - start);
            }
            ehem_system_status_free(st);
            if (restarted) {
                ehem_ctx_destroy(probe);
                return;
            }
        } else {
            w->seen_down = 1;
        }
        ehem_ctx_destroy(probe);
        if (time(NULL) >= deadline || w->probes >= WAIT_BOUND_PROBES) {
            return;
        }
    }
}

static void test_reboot_live(void **state)
{
    reboot_state *s = *state;
    ehem_config_info *cfg = NULL;
    restart_wait w;
    int64_t uptime_before, uptime_after;
    time_t t0, t_reboot;
    long reboot_s, relogin_s;
    ehem_rc rc;

    /* 1. An authenticated call before the reboot: the first login; its
     *    system:config bearer also serves the reboot. */
    rc = ehem_system_config(s->ctx, &cfg);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_config before the reboot failed: %s (HTTP %ld, "
                 "%s)", ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
                 ehem_last_error(s->ctx)->message);
    }
    ehem_system_config_free(cfg);
    cfg = NULL;

    uptime_before = uptime_before_reboot(s);
    printf(TAG " before: system:config call OK, uptime %lld s\n",
           (long long)uptime_before);

    /* 2. The reboot. */
    t_reboot = time(NULL);
    rc = ehem_system_reboot(s->ctx);
    reboot_s = (long)(time(NULL) - t_reboot);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_reboot failed: %s (HTTP %ld, %s; payload %s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
                 ehem_last_error(s->ctx)->message,
                 ehem_last_error(s->ctx)->device_payload != NULL
                     ? ehem_last_error(s->ctx)->device_payload : "(absent)");
    }
    printf(TAG " ehem_system_reboot: EHEM_OK in ~%ld s\n", reboot_s);

    /* 3. The new instance. */
    wait_for_restart(uptime_before, &w);
    if (w.secs < 0) {
        fail_msg("no new instance within the bound (%d s / %d status probes; "
                 "%d probes, down gap %s): status never answered after a gap "
                 "nor with an uptime below %lld s", WAIT_BOUND_S,
                 WAIT_BOUND_PROBES, w.probes, w.seen_down ? "seen" : "not seen",
                 (long long)uptime_before);
    }
    printf(TAG " new instance after ~%ld s (%d status probes; %s; its uptime "
           "%lld s, %lld s before the reboot)\n", w.secs, w.probes,
           w.seen_down ? "after a down gap" : "by the uptime reset, no down gap",
           (long long)w.uptime, (long long)uptime_before);

    /* 4. An authenticated call on the SAME context: the reboot dropped the
     *    token cache and no bearer of the old boot is valid, so this succeeds
     *    only through a transparent re-login with the retained passphrase. */
    t0 = time(NULL);
    rc = ehem_system_config(s->ctx, &cfg);
    relogin_s = (long)(time(NULL) - t0);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_config on the same context after the reboot "
                 "failed: %s (HTTP %ld, %s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->http_status,
                 ehem_last_error(s->ctx)->message);
    }
    ehem_system_config_free(cfg);
    printf(TAG " after: system:config call on the same context OK in ~%ld s "
           "(transparent re-login)\n", relogin_s);

    /* 5. That call was answered by the NEW boot: the module has been up no
     *    longer than the time since the reboot request (2 s of slack for the
     *    whole-second clocks). The old instance would report at least
     *    uptime_before plus that time, so a wait that took the old instance's
     *    answer (a physical device serves ~2 s after accepting) fails here. */
    uptime_after = read_uptime(s->ctx);
    if (uptime_after > (int64_t)(time(NULL) - t_reboot) + 2) {
        fail_msg("the call after the reboot was answered by the OLD instance: "
                 "uptime %lld s, but the reboot was requested %ld s ago "
                 "(uptime %lld s before it)", (long long)uptime_after,
                 (long)(time(NULL) - t_reboot), (long long)uptime_before);
    }
    printf(TAG " after: uptime %lld s, %ld s after the reboot request (the new "
           "boot)\n", (long long)uptime_after, (long)(time(NULL) - t_reboot));
    printf(TAG " timings: reboot call ~%ld s, new instance ~%ld s, "
           "re-login call ~%ld s\n", reboot_s, w.secs, relogin_s);
}

int main(void)
{
    ehem_require_disruptive();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set - skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_reboot_live, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

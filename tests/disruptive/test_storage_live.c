/*
 * test_storage_live.c — ATTENDED live probe of storage unlock/lock.
 *
 * verifies: REQ-SYS-010 (live: unlock disk 0 read-only → status still
 *           served mid-unlock → lock disk 0; the rw-scope variant probed and
 *           re-locked; an EPA build's 404 skips with a note; disk 0 left in
 *           the mode the run found it in)
 *
 * DISRUPTIVE-labelled (REQ-SYS-010, decided 2026-07-18): a successful unlock
 * exposes the microSD partition to whatever host the device's USB port is
 * plugged into — not an unattended every-suite side effect (locked again
 * before exit). The label's other 1.x reason, the uninitialised-`sub` read in
 * the firmware 1.2.2 handlers, is history: firmware 1.3.x sets it before the
 * check (DEV-463). On the virtual HEM there is no USB host, so a run there
 * proves the API path only.
 *
 * The run leaves disk 0 as it found it (STEP-M14-310 finding, 2026-12-05: a
 * PPA whose disk 0 powers up unlocked rw lost the card on its USB host until
 * the next reboot). The group setup reads disk 0's mode from the status
 * `storage` array ("<sectors-1>:rw" / ":ro" / ":-"); the group teardown
 * unlocks it again in that mode — after a lock it stays locked. No `storage`
 * array (EPA) or a mode the setup cannot read: nothing to restore.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/storage.h"
#include "ehem/system.h"
#include "integration_env.h"

/* Disk 0's mode at the start of the run: 'w' (rw), 'r' (ro), '-' (locked or
 * not ready), 0 = not known (no status, no storage array, an unknown form). */
static char g_disk0_start;

static char disk0_mode(ehem_ctx *ctx, char *text, size_t text_len)
{
    ehem_status_info *st = NULL;
    char mode = 0;

    if (text_len > 0) {
        snprintf(text, text_len, "(none)");
    }
    if (ehem_system_status(ctx, &st) != EHEM_OK) {
        return 0;
    }
    if (st->storage_count >= 1 && st->storage[0] != NULL) {
        const char *colon = strrchr(st->storage[0], ':');
        if (text_len > 0) {
            snprintf(text, text_len, "%s", st->storage[0]);
        }
        if (colon != NULL) {
            if (strcmp(colon, ":rw") == 0) {
                mode = 'w';
            } else if (strcmp(colon, ":ro") == 0) {
                mode = 'r';
            } else if (strcmp(colon, ":-") == 0) {
                mode = '-';
            }
        }
    }
    ehem_system_status_free(st);
    return mode;
}

static int group_setup(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    char text[64];

    g_disk0_start = 0;
    if (ehem_test_ctx(&ctx) != EHEM_OK) {
        return 0; /* the tests' own ehem_test_ctx() asserts report it */
    }
    g_disk0_start = disk0_mode(ctx, text, sizeof text);
    printf("[storage probe] disk0 at start: %s\n", text);
    ehem_ctx_destroy(ctx);
    return 0;
}

static int group_teardown(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    char text[64];
    ehem_rc rc;
    int failed = 0;

    if (g_disk0_start != 'w' && g_disk0_start != 'r') {
        return 0; /* locked, not ready or unknown at the start: nothing to restore */
    }
    if (ehem_test_ctx(&ctx) != EHEM_OK) {
        fprintf(stderr, "[storage probe] restore: no context\n");
        return -1;
    }
    rc = ehem_login(ctx, ehem_test_passphrase());
    if (rc == EHEM_OK) {
        rc = ehem_storage_unlock(ctx, 0, g_disk0_start == 'w' ? 1 : 0);
    }
    printf("[storage probe] restore disk0 %s: rc=%s http=%ld\n",
           g_disk0_start == 'w' ? "rw" : "ro", ehem_rc_str(rc),
           ehem_last_error(ctx)->http_status);
    if (rc != EHEM_OK) {
        failed = -1;
    } else if (disk0_mode(ctx, text, sizeof text) != g_disk0_start) {
        fprintf(stderr, "[storage probe] restore: disk0 reads %s\n", text);
        failed = -1;
    } else {
        printf("[storage probe] disk0 at end: %s\n", text);
    }
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
    return failed;
}

static void test_storage_unlock_lock_ro(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_status_info *st = NULL;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_storage_unlock(ctx, 0, 0);
    printf("[storage probe] unlock disk0 ro: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(ctx)->http_status);
    if (rc == EHEM_ERR_NOT_FOUND) {
        printf("[storage probe] route absent (EPA?) — recorded\n");
        ehem_logout(ctx);
        ehem_ctx_destroy(ctx);
        skip();
        return;
    }
    assert_int_equal(rc, EHEM_OK);

    /* Confirm the device still serves requests mid-unlock, then withdraw
     * the partition. */
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_OK);
    ehem_system_status_free(st);

    rc = ehem_storage_lock(ctx, 0);
    printf("[storage probe] lock disk0: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(ctx)->http_status);
    assert_int_equal(rc, EHEM_OK);

    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

static void test_storage_rw_scope_variant(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    /* The :rw scope form end-to-end (grantable because the eJWT self-selects
     * its scope on this auth model), then immediately re-lock. */
    rc = ehem_storage_unlock(ctx, 0, 1);
    printf("[storage probe] unlock disk0 RW: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(ctx)->http_status);
    if (rc == EHEM_OK) {
        assert_int_equal(ehem_storage_lock(ctx, 0), EHEM_OK);
    }
    /* No hard assert beyond re-lock: the rw grant policy is the probe's
     * finding, recorded in REQ-SYS-010 either way. */

    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

int main(void)
{
    ehem_require_disruptive();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_storage_unlock_lock_ro),
        cmocka_unit_test(test_storage_rw_scope_variant),
    };
    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}

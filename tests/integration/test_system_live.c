/*
 * test_system_live.c — first integration test: a status + version round-trip
 * against the configured live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-TEST-002 (gating), REQ-SYS-001 / REQ-SYS-002 (status and
 *           version against a live 1.3.x device — the M1 "hello device"
 *           round-trip: cc_mode present, the PPA storage form, the parsed
 *           firmware version 1.3; the 1.3.x fault strings and the build
 *           fields printed), REQ-SYS-015 (ehem_system_check_firmware → OK,
 *           fw_major 1 / fw_minor 3).
 *
 * Skipped (exit 77 → CTest "Skipped") unless EHEM_TEST_URL is set. Uses only
 * the public API (ehem_add_integration_test: the static SDK target, public
 * headers only). See tests/README.md to run.
 * Asserts only what every 1.3.x build returns (REQ-TEST-009): the bootloader
 * fields, the release CIDs and the PPA-only storage are read from the device
 * and printed; an assertion on them is conditional on their presence.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/system.h"
#include "integration_env.h"

/* True when `s` matches ^\d+:(rw|ro|-)$ — the status storage form (OAS 1.3.1
 * 10049-10062). */
static int storage_entry_ok(const char *s)
{
    const char *p = s;
    while (*p >= '0' && *p <= '9') {
        p++;
    }
    if (p == s || *p != ':') {
        return 0;
    }
    p++;
    return strcmp(p, "rw") == 0 || strcmp(p, "ro") == 0 || strcmp(p, "-") == 0;
}

static const char *opt(const char *s)
{
    return s != NULL ? s : "(absent)";
}

/* GET status then version from the live device; both must succeed and carry
 * the required fields (uptime; hardware and firmware names). */
static void test_status_version_roundtrip(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_status_info *st = NULL;
    ehem_version_info *ver = NULL;
    ehem_rc rc;
    int ppa;
    size_t i;

    rc = ehem_test_ctx(&ctx);
    assert_int_equal(rc, EHEM_OK);
    assert_non_null(ctx);

    rc = ehem_system_version(ctx, &ver);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_version failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(ver);
    assert_non_null(ver->hwv);
    assert_non_null(ver->fwv);
    /* The parsed firmware version (REQ-SYS-002): the suite's firmware gate
     * already admitted only 1.3.x (REQ-TEST-008); the patch level and the
     * suffix are not pinned (REQ-TEST-009). */
    assert_int_equal(ver->fw_major, 1);
    assert_int_equal(ver->fw_minor, 3);
    assert_true(ver->fw_patch >= 0);
    /* The bootloader group exists only when the bootloader footer's Publisher
     * equals the firmware's, the release CIDs only on release builds (OAS
     * 1.3.1 1644-1647) — build facts, printed only (REQ-TEST-009). */
    print_message("version: hwv=%s fwv=%s (%d.%d.%d) blv=%s fwc=%s blc=%s\n",
                  ver->hwv, ver->fwv, ver->fw_major, ver->fw_minor,
                  ver->fw_patch, opt(ver->blv), opt(ver->fwc), opt(ver->blc));
    ppa = strncmp(ver->hwv, "PPA", 3) == 0;

    rc = ehem_system_status(ctx, &st);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_status failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(st);
    assert_true(st->uptime >= 0);
    /* cc_mode is OAS-required (the SDK parses it optional); a module that
     * omits it is a difference-log row, not a pass. */
    assert_true(st->has_cc_mode);
    /* storage is PPA-only: two "<sectors-1>:<rw|ro|->" entries there. */
    if (ppa) {
        assert_int_equal((int)st->storage_count, 2);
        for (i = 0; i < st->storage_count; i++) {
            if (!storage_entry_ok(st->storage[i])) {
                fail_msg("status storage[%u] '%s' does not match "
                         "^\\d+:(rw|ro|-)$", (unsigned)i, st->storage[i]);
            }
        }
    }
    print_message("status: fls_state=%d cc_mode=%d logger=%s defrag=%s "
                  "keystore=%s format=%s hostname=%s storage=[%s, %s]\n",
                  (int)st->fls_state, (int)st->cc_mode,   /* both 0..255 */
                  opt(st->logger), opt(st->defrag), opt(st->keystore),
                  opt(st->format), opt(st->hostname),
                  st->storage_count > 0 ? st->storage[0] : "-",
                  st->storage_count > 1 ? st->storage[1] : "-");
    ehem_system_status_free(st);
    ehem_system_version_free(ver);

    ehem_ctx_destroy(ctx);
}

/* The firmware check every 2.x consumer runs at connect (REQ-SYS-015): OK on
 * the 1.3.x target, *out carrying the same parsed version. */
static void test_check_firmware_live(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_version_info *ver = NULL;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    rc = ehem_system_check_firmware(ctx, &ver);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_check_firmware failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(ver);
    assert_int_equal(ver->fw_major, 1);
    assert_int_equal(ver->fw_minor, 3);
    print_message("check_firmware: OK, fwv=%s (%d.%d.%d)\n", ver->fwv,
                  ver->fw_major, ver->fw_minor, ver->fw_patch);
    ehem_system_version_free(ver);

    /* `out` may be NULL. */
    assert_int_equal(ehem_system_check_firmware(ctx, NULL), EHEM_OK);

    ehem_ctx_destroy(ctx);
}

int main(void)
{
    /* No device configured → skip (reported skipped, not failed). */
    ehem_require_test_url();

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_status_version_roundtrip),
        cmocka_unit_test(test_check_firmware_live),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

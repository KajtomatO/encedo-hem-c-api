/*
 * test_live_gate.c — the live harness's pure checks
 * (tests/support/integration_env.h), offline: no request is sent, no
 * environment variable is read or written.
 *
 * verifies: REQ-TEST-008 (the firmware gate's rule ehem_test_fw_is_13x: the
 *           last v<major>.<minor>.<patch> token of fwv, optionally with a
 *           -suffix, has major 1 and minor 3 — the release name, the -DIAG /
 *           -DEBUG build suffixes and the virtual HEM's -sim pass; other
 *           majors / minors, an empty, NULL or unparseable string are
 *           refused)
 * supports: REQ-TEST-009 (ehem_test_cert_name_matches, the device's
 *           certificate-name rule test_checkin_live applies: exact or a
 *           left-most-label wildcard, case-insensitive)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "integration_env.h"

/* The vectors of REQ-TEST-008 / STEP-M14-010: accepted. */
static void test_fw_gate_accepts_13x(void **state)
{
    (void)state;
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.0"));
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1"));     /* OAS 1666 */
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1-DIAG"));
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1-DIAG-DEBUG"));
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1-sim")); /* 2026-11-26 */
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.2-sim")); /* 2026-11-15 */
    /* The token alone, a later patch, a trailing blank. */
    assert_true(ehem_test_fw_is_13x("v1.3.1"));
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.17"));
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1 "));
    /* The LAST token decides. */
    assert_true(ehem_test_fw_is_13x("Encedo nGINE FW v1.2.2 then v1.3.1"));
}

/* The vectors of REQ-TEST-008 / STEP-M14-010: refused. */
static void test_fw_gate_refuses_others(void **state)
{
    (void)state;
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.2.2-DIAG"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.2.2"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.4.0"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.30.0"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v11.3.1"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v2.3.1"));
    assert_false(ehem_test_fw_is_13x(""));
    assert_false(ehem_test_fw_is_13x(NULL));
    assert_false(ehem_test_fw_is_13x("garbage"));
    /* The LAST token decides. */
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1 then v1.2.2"));
    /* Not a v<major>.<minor>.<patch> token. */
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.3"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.3."));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1.4"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.3.1x"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW V1.3.1"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FWv1.3.1"));   /* 'v' inside a word */
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v01.3.1"));
    assert_false(ehem_test_fw_is_13x("Encedo nGINE FW v1.03.1"));
}

/* The certificate-name rule (OAS 1935-1939; fw misc.c tls_cert_check). */
static void test_cert_name_rule(void **state)
{
    (void)state;
    assert_true(ehem_test_cert_name_matches("my.ence.do", "my.ence.do"));
    assert_true(ehem_test_cert_name_matches("My.Ence.DO", "my.ence.do"));
    assert_true(ehem_test_cert_name_matches("*.playground.example",
                                            "m1.playground.example"));
    assert_true(ehem_test_cert_name_matches("*.ence.do", "my.ence.do"));

    assert_false(ehem_test_cert_name_matches("my.ence.do", "other.ence.do"));
    assert_false(ehem_test_cert_name_matches("*.ence.do", "a.my.ence.do"));
    assert_false(ehem_test_cert_name_matches("*.ence.do", "ence.do"));
    assert_false(ehem_test_cert_name_matches("*.ence.do", ".ence.do"));
    assert_false(ehem_test_cert_name_matches("m*.ence.do", "my.ence.do"));
    assert_false(ehem_test_cert_name_matches("*", "my"));
    assert_false(ehem_test_cert_name_matches("*.", "my."));
    assert_false(ehem_test_cert_name_matches("my.ence.d", "my.ence.do"));
    assert_false(ehem_test_cert_name_matches("", "my.ence.do"));
    assert_false(ehem_test_cert_name_matches("my.ence.do", ""));
    assert_false(ehem_test_cert_name_matches(NULL, "my.ence.do"));
    assert_false(ehem_test_cert_name_matches("my.ence.do", NULL));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_fw_gate_accepts_13x),
        cmocka_unit_test(test_fw_gate_refuses_others),
        cmocka_unit_test(test_cert_name_rule),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

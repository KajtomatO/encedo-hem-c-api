/*
 * test_kdf_env.c — the live harness's KDF count (tests/support/
 * integration_env.h under EHEM_TEST_KDF_SEAM), offline: the parser of
 * EHEM_TEST_KDF_ITERS and the effective count are pure functions of the
 * variable's value, so no environment variable is read or written and no
 * request is sent.
 *
 * verifies: REQ-BUILD-012 (rev 3, the KDF count: a value that is not a
 *           count of 1..4294967295 in ASCII decimal digits is malformed —
 *           the harness then exits 1 before any request —, a valid value
 *           is the count, an unset variable leaves REQ-AUTH-001's 600 000;
 *           and the -sim rule the firmware gate applies when it is set)
 *
 * Built with EHEM_TEST_KDF_SEAM (tests/unit/CMakeLists.txt), like the SDK's
 * own live tests; it runs on every CI leg, Windows included. It also
 * includes src/proto_auth.h after integration_env.h: the harness declares
 * the seam ehem_auth_test_set_kdf_iters itself (the public-API live targets
 * have no src/ on their include path), and two incompatible declarations in
 * one translation unit are a compile error — so this build checks that the
 * harness's prototype is the SDK's.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

#include "integration_env.h"
#include "proto_auth.h"   /* src/: the seam's own declaration (see above) */

#ifndef EHEM_TEST_KDF_SEAM
#error "test_kdf_env needs EHEM_TEST_KDF_SEAM (tests/unit/CMakeLists.txt)"
#endif

/* A value that must parse to `want`, and give it as the effective count. */
static void expect_count(const char *s, uint32_t want)
{
    uint32_t got = 7, eff = 7;

    if (ehem_test_kdf_parse(s, &got) != EHEM_TEST_KDF_VALID || got != want) {
        print_message("EHEM_TEST_KDF_ITERS=\"%s\": expected the count %lu\n",
                      s, (unsigned long)want);
        fail();
    }
    assert_int_equal(ehem_test_kdf_effective(s, &eff), 1);
    assert_true(eff == want);
}

/* A value that must be malformed for both functions, *count untouched. */
static void expect_malformed(const char *s)
{
    uint32_t got = 7, eff = 7;

    if (ehem_test_kdf_parse(s, &got) != EHEM_TEST_KDF_MALFORMED) {
        print_message("EHEM_TEST_KDF_ITERS=\"%s\": expected malformed\n", s);
        fail();
    }
    assert_true(got == 7);
    assert_int_equal(ehem_test_kdf_effective(s, &eff), 0);
    assert_true(eff == 7);
}

/* Unset: no count, and the effective count is REQ-AUTH-001's 600 000 (the
 * SDK's AUTH_PBKDF2_ITERS, src/proto_auth.c:34). */
static void test_kdf_unset_is_the_default(void **state)
{
    uint32_t got = 7, eff = 7;
    (void)state;

    assert_true(EHEM_TEST_KDF_DEFAULT == 600000u);
    assert_int_equal(ehem_test_kdf_parse(NULL, &got), EHEM_TEST_KDF_UNSET);
    assert_true(got == 7);
    assert_int_equal(ehem_test_kdf_effective(NULL, &eff), 1);
    assert_true(eff == 600000u);
}

/* Valid: one or more ASCII decimal digits, 1..4294967295. */
static void test_kdf_valid_counts(void **state)
{
    (void)state;
    expect_count("1000", 1000u);            /* the live CI job's value */
    expect_count("1", 1u);
    expect_count("600000", 600000u);
    expect_count("4294967295", 4294967295u); /* 2^32 - 1 */
    expect_count("0010", 10u);              /* leading zeros are digits */
    expect_count("0004294967295", 4294967295u);
}

/* Malformed: the vectors of REQ-BUILD-012's rev-3 criterion and the
 * STEP-M14-290 design. */
static void test_kdf_malformed_values(void **state)
{
    (void)state;
    expect_malformed("");
    expect_malformed("0");
    expect_malformed("00");
    expect_malformed("-1");
    expect_malformed("+5");
    expect_malformed("1e3");
    expect_malformed("10x");
    expect_malformed(" 10");
    expect_malformed("10 ");
    expect_malformed("1 0");
    expect_malformed("\t10");
    expect_malformed("10\n");
    expect_malformed("0x10");
    expect_malformed("1.5");
    expect_malformed("1,000");
    expect_malformed("4294967296");         /* 2^32 */
    expect_malformed("4294967300");
    expect_malformed("99999999999999999999");
    expect_malformed("18446744073709551617"); /* 2^64 + 1: no wrap-around */
}

/* The firmware condition with the variable set: a -sim build only
 * (ehem_test_fw_is_sim, shared with the disposable guard). */
static void test_kdf_sim_rule(void **state)
{
    (void)state;
    assert_true(ehem_test_fw_is_sim("Encedo nGINE FW v1.3.1-sim"));
    assert_true(ehem_test_fw_is_sim("Encedo nGINE FW v1.3.2-sim"));
    assert_false(ehem_test_fw_is_sim("Encedo nGINE FW v1.3.1"));
    assert_false(ehem_test_fw_is_sim("Encedo nGINE FW v1.3.1-DIAG-DEBUG"));
    assert_false(ehem_test_fw_is_sim("Encedo nGINE FW v1.2.2-DIAG"));
    assert_false(ehem_test_fw_is_sim(NULL));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_kdf_unset_is_the_default),
        cmocka_unit_test(test_kdf_valid_counts),
        cmocka_unit_test(test_kdf_malformed_values),
        cmocka_unit_test(test_kdf_sim_rule),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

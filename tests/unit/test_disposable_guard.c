/*
 * test_disposable_guard.c — the disposable-module guard's pure functions
 * (tests/support/disposable_env.h), offline: no request is sent and no
 * environment variable is read or written (the proxy condition takes the
 * variables' values as an argument).
 *
 * verifies: REQ-TEST-010 (the accept / refuse vectors of its first
 *           criterion — URLs with the opt-in "1", every accepted URL with a
 *           wrong opt-in, the proxy vectors — and the libcurl facts the
 *           host rule relies on: the parsed host of https://[::1]/ is
 *           "[::1]", of https://localhost:x@evil/ "evil", of
 *           https://LOCALHOST/ "LOCALHOST", of https://127.1/ "127.0.0.1";
 *           ehem_test_fw_is_sim, the -sim read's rule)
 *
 * It runs on every CI leg (Linux and the MSYS2 Windows legs), so a libcurl
 * URL-parser change that would move one of these verdicts turns the leg red.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "disposable_env.h"

static void expect_accept(const char *url)
{
    const char *why = ehem_test_disposable_refusal(url, "1");
    if (why != NULL) {
        print_message("expected %s to be accepted, refused: %s\n", url, why);
        fail();
    }
}

static void expect_refuse(const char *url, const char *opt_in)
{
    const char *why = ehem_test_disposable_refusal(url, opt_in);
    if (why == NULL) {
        print_message("expected %s (opt-in %s%s%s) to be refused, accepted\n",
                      url != NULL ? url : "NULL",
                      opt_in != NULL ? "\"" : "", opt_in != NULL ? opt_in : "NULL",
                      opt_in != NULL ? "\"" : "");
        fail();
    }
}

/* The accepted URLs of REQ-TEST-010's first criterion (plus the numeric
 * IPv4 spellings its statement names). */
static const char *const accepted[] = {
    "https://test.localhost",
    "https://test.localhost:8443/",
    "https://127.0.0.1/",
    "http://localhost:8080",
    "https://[::1]/",
    "https://[::1]:443/",
    "https://LOCALHOST/",
    "https://Test.LocalHost/",
    "https://127.1/",
    "https://2130706433/",
};

static void test_guard_accepts(void **state)
{
    size_t i;
    (void)state;
    for (i = 0; i < sizeof accepted / sizeof accepted[0]; i++) {
        expect_accept(accepted[i]);
    }
}

/* The refused URLs of REQ-TEST-010's first criterion, opt-in "1". */
static void test_guard_refuses_urls(void **state)
{
    static const char *const refused[] = {
        "https://localhost:x@evil/",       /* userinfo: the host is evil */
        "https://[::1]@evil/",
        "https://127.0.0.1:1@evil/",
        "https://evil?.localhost",         /* query: the host is evil */
        "https://evil#.localhost",         /* fragment */
        "https://evil/?x=.localhost",
        "https://x.localhost.evil/",       /* merely contains a loopback name */
        "https://127.0.0.1.evil/",
        "https://localhost./",             /* trailing dot */
        "https://test.localhost./",
        "https://.localhost/",             /* the bare suffix */
        "https://[::ffff:127.0.0.1]/",     /* any other address */
        "https://[fe80::1%25eth0]/",
        "localhost",                       /* no scheme: curl_url refuses */
        "https://",
        "",
    };
    size_t i;
    (void)state;
    for (i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        expect_refuse(refused[i], "1");
    }
    expect_refuse(NULL, "1");
}

/* Every accepted URL with a wrong opt-in. */
static void test_guard_refuses_opt_in(void **state)
{
    static const char *const opt_ins[] = { "", "0", "yes", "true", "1 ", " 1", "11" };
    size_t i, j;
    (void)state;
    for (i = 0; i < sizeof accepted / sizeof accepted[0]; i++) {
        expect_refuse(accepted[i], NULL);
        for (j = 0; j < sizeof opt_ins / sizeof opt_ins[0]; j++) {
            expect_refuse(accepted[i], opt_ins[j]);
        }
    }
}

/* The reasons name the failed condition (the opt-in first). */
static void test_guard_reasons(void **state)
{
    (void)state;
    assert_string_equal(ehem_test_disposable_refusal("https://test.localhost", NULL),
                        "EHEM_TEST_DISPOSABLE is not exactly 1");
    assert_string_equal(ehem_test_disposable_refusal("https://evil/", "0"),
                        "EHEM_TEST_DISPOSABLE is not exactly 1");
    assert_string_equal(ehem_test_disposable_refusal(NULL, "1"),
                        "EHEM_TEST_URL is not set");
    assert_string_equal(ehem_test_disposable_refusal("localhost", "1"),
                        "EHEM_TEST_URL does not parse");
    assert_string_equal(ehem_test_disposable_refusal("https://", "1"),
                        "EHEM_TEST_URL does not parse");
    assert_string_equal(ehem_test_disposable_refusal("https://localhost:x@evil/", "1"),
                        "the host of EHEM_TEST_URL is not a loopback host");
}

/* The libcurl behaviour the rule relies on (curl_url, no request). */
static void test_libcurl_facts(void **state)
{
    char host[EHEM_TEST_HOST_MAX];
    char tiny[4];
    (void)state;

    assert_int_equal(ehem_test_url_host("https://[::1]/", host, sizeof host), 1);
    assert_string_equal(host, "[::1]");                 /* brackets kept */
    assert_int_equal(ehem_test_url_host("https://localhost:x@evil/", host, sizeof host), 1);
    assert_string_equal(host, "evil");                  /* userinfo split off */
    assert_int_equal(ehem_test_url_host("https://LOCALHOST/", host, sizeof host), 1);
    assert_string_equal(host, "LOCALHOST");             /* case kept */
    assert_int_equal(ehem_test_url_host("https://127.1/", host, sizeof host), 1);
    assert_string_equal(host, "127.0.0.1");             /* IPv4 normalised */
    expect_accept("https://127.1/");
    /* No host, no URL; a host longer than the buffer is refused, never cut. */
    assert_int_equal(ehem_test_url_host("https://", host, sizeof host), 0);
    assert_int_equal(ehem_test_url_host(NULL, host, sizeof host), 0);
    assert_int_equal(ehem_test_url_host("https://localhost/", tiny, sizeof tiny), -1);
    assert_string_equal(tiny, "");
}

/* The host rule on hosts as libcurl returns them. */
static void test_host_rule(void **state)
{
    (void)state;
    assert_true(ehem_test_host_is_loopback("127.0.0.1"));
    assert_true(ehem_test_host_is_loopback("[::1]"));
    assert_true(ehem_test_host_is_loopback("localhost"));
    assert_true(ehem_test_host_is_loopback("LocalHost"));
    assert_true(ehem_test_host_is_loopback("a.localhost"));
    assert_true(ehem_test_host_is_loopback("test.LOCALHOST"));
    assert_false(ehem_test_host_is_loopback(".localhost"));
    assert_false(ehem_test_host_is_loopback("localhost."));
    assert_false(ehem_test_host_is_loopback("xlocalhost"));
    assert_false(ehem_test_host_is_loopback("127.0.0.2"));
    assert_false(ehem_test_host_is_loopback("[::2]"));
    assert_false(ehem_test_host_is_loopback("::1"));
    assert_false(ehem_test_host_is_loopback(""));
    assert_false(ehem_test_host_is_loopback(NULL));
}

/* vars: http_proxy, HTTP_PROXY, https_proxy, HTTPS_PROXY, ALL_PROXY,
 * all_proxy, NO_PROXY, no_proxy. */
enum { V_http, V_HTTP, V_https, V_HTTPS, V_ALL, V_all, V_NO, V_no };

static const char *proxy_verdict(const char *host, int proxy_var,
                                 const char *proxy, int no_var,
                                 const char *no_proxy)
{
    const char *vars[EHEM_TEST_PROXY_VARS] = { NULL, NULL, NULL, NULL,
                                               NULL, NULL, NULL, NULL };
    if (proxy_var >= 0) {
        vars[proxy_var] = proxy;
    }
    if (no_var >= 0) {
        vars[no_var] = no_proxy;
    }
    return ehem_test_proxy_refusal(host, vars);
}

static void test_proxy_vectors(void **state)
{
    static const int proxy_vars[] = { V_http, V_HTTPS, V_all,
                                      V_HTTP, V_https, V_ALL };
    static const char *const covering[] = {
        "*", "localhost", ".localhost", "test.localhost",
        "example.com, LOCALHOST", " localhost ", "example.com,.LocalHost",
        "example.com ,localhost", "\tlocalhost\t,example.com",
    };
    /* A blank inside an entry: libcurl >= 8.9 ends the list there (the
     * later entries never count — the request goes to the proxy), libcurl
     * before 8.9 splits at it; the guard trusts neither ("localhost bar"
     * included, which 8.9+ would match on its first word). */
    static const char *const not_covering[] = {
        "", "example.com", "host", "est.localhost", "localhost.",
        "example.com, *", "*.localhost", "test.localhost.evil",
        "foo bar,localhost", ".corp.example .internal,localhost",
        "foo\tbar,localhost", "localhost bar", "example.com, a b, localhost",
    };
    const char *const p = "http://127.0.0.2:9";
    size_t i, j;
    (void)state;

    /* No proxy variable, or only empty ones → accepted. */
    assert_null(proxy_verdict("test.localhost", -1, NULL, -1, NULL));
    assert_null(proxy_verdict("test.localhost", V_http, "", -1, NULL));
    assert_null(proxy_verdict("test.localhost", V_all, "", V_NO, "example.com"));

    for (i = 0; i < sizeof proxy_vars / sizeof proxy_vars[0]; i++) {
        /* A proxy with NO_PROXY unset, empty or not covering → refused. */
        assert_string_equal(proxy_verdict("test.localhost", proxy_vars[i], p, -1, NULL),
                            "a proxy variable applies to the host of EHEM_TEST_URL");
        for (j = 0; j < sizeof not_covering / sizeof not_covering[0]; j++) {
            if (proxy_verdict("test.localhost", proxy_vars[i], p, V_NO,
                              not_covering[j]) == NULL) {
                print_message("NO_PROXY \"%s\" must not cover test.localhost\n",
                              not_covering[j]);
                fail();
            }
        }
        /* NO_PROXY covering the host → accepted. */
        for (j = 0; j < sizeof covering / sizeof covering[0]; j++) {
            if (proxy_verdict("test.localhost", proxy_vars[i], p, V_NO,
                              covering[j]) != NULL) {
                print_message("NO_PROXY \"%s\" must cover test.localhost\n",
                              covering[j]);
                fail();
            }
            /* no_proxy (lower case) the same. */
            assert_null(proxy_verdict("test.localhost", proxy_vars[i], p, V_no,
                                      covering[j]));
        }
    }

    /* IPv6: the entry without brackets. */
    assert_null(proxy_verdict("[::1]", V_https, p, V_no, "::1"));
    assert_null(proxy_verdict("[::1]", V_https, p, V_NO, "example.com,::1"));
    assert_non_null(proxy_verdict("[::1]", V_https, p, V_no, "[::1]"));
    assert_non_null(proxy_verdict("[::1]", V_https, p, V_no, "localhost"));
    assert_non_null(proxy_verdict("[::1]", V_https, p, V_no, "a b,::1"));
    /* IPv4: exact only, never a suffix. */
    assert_null(proxy_verdict("127.0.0.1", V_http, p, V_NO, "127.0.0.1"));
    assert_non_null(proxy_verdict("127.0.0.1", V_http, p, V_NO, "0.0.1"));
    assert_non_null(proxy_verdict("127.0.0.1", V_http, p, V_NO, "127.0.0.0/8"));
    assert_non_null(proxy_verdict("127.0.0.1", V_http, p, V_NO, "a b,127.0.0.1"));
    /* libcurl reads no_proxy when it is set (even empty), else NO_PROXY. */
    {
        const char *vars[EHEM_TEST_PROXY_VARS] = { p, NULL, NULL, NULL,
                                                   NULL, NULL, "localhost", "" };
        assert_non_null(ehem_test_proxy_refusal("test.localhost", vars));
        vars[7] = "localhost";
        vars[6] = "";
        assert_null(ehem_test_proxy_refusal("test.localhost", vars));
    }
    /* No host with a proxy set → refused. */
    assert_non_null(proxy_verdict(NULL, V_http, p, V_NO, "*"));
}

/* ehem_test_fw_is_sim (the -sim read's rule; defined in integration_env.h,
 * which disposable_env.h includes — the KDF count's firmware condition,
 * REQ-BUILD-012 rev 3, shares it). */
static void test_fw_is_sim(void **state)
{
    (void)state;
    assert_true(ehem_test_fw_is_sim("Encedo nGINE FW v1.3.2-sim"));
    assert_true(ehem_test_fw_is_sim("Encedo nGINE FW v1.3.1-sim"));
    assert_true(ehem_test_fw_is_sim("1.3.2-sim"));
    assert_true(ehem_test_fw_is_sim("1.3.1-sim"));
    assert_false(ehem_test_fw_is_sim("1.3.1"));
    assert_false(ehem_test_fw_is_sim("Encedo nGINE FW v1.3.1"));
    assert_false(ehem_test_fw_is_sim("1.3.1-simx"));
    assert_false(ehem_test_fw_is_sim("1.3.1-SIM"));
    assert_false(ehem_test_fw_is_sim("-sim"));
    assert_false(ehem_test_fw_is_sim(""));
    assert_false(ehem_test_fw_is_sim(NULL));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_guard_accepts),
        cmocka_unit_test(test_guard_refuses_urls),
        cmocka_unit_test(test_guard_refuses_opt_in),
        cmocka_unit_test(test_guard_reasons),
        cmocka_unit_test(test_libcurl_facts),
        cmocka_unit_test(test_host_rule),
        cmocka_unit_test(test_proxy_vectors),
        cmocka_unit_test(test_fw_is_sim),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

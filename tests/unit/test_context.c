/*
 * test_context.c — ehem_ctx lifecycle, options, error enum, last-error,
 * global init/cleanup.
 *
 * verifies: REQ-API-001, REQ-API-002, REQ-API-003, REQ-API-004, REQ-NET-006
 *
 * Reaches the internal error-setting helpers (context.h) to exercise
 * ehem_last_error without a transport, by simulating a failure directly on
 * the context. Two cases drive real calls (ehem_system_version) through the
 * fake transport (tests/support): two contexts on two URLs, and a failing
 * call followed by a successful one (STEP-M14-300).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/system.h"
#include "context.h"   /* internal: ehem_ctx_fail / ehem_ctx_clear_error */
#include "fake_transport.h"

/* A version reply with the two members the SDK requires (hwv, fwv). */
static const char VERSION_OK[] =
    "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\"}";

/* A context for `url` on the injected transport `fake` (borrowed: free the
 * fake after destroying the context). */
static ehem_ctx *ctx_on_fake(const char *url, ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    assert_non_null(fake);
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create(url, &opts, &ctx), EHEM_OK);
    assert_non_null(ctx);
    return ctx;
}

/* The detail of a successful call: 0 / NULL / "" / not expired. */
static void assert_detail_empty(const ehem_ctx *ctx)
{
    const ehem_error *e = ehem_last_error(ctx);
    assert_non_null(e);
    assert_int_equal(e->http_status, 0);
    assert_null(e->device_payload);
    assert_non_null(e->message);
    assert_string_equal(e->message, "");
    assert_int_equal(e->tls_expired, 0);
}

/* --- lifecycle + URL validation (REQ-API-001) ----------------------------- */

static void test_create_destroy_defaults(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", NULL, &ctx), EHEM_OK);
    assert_non_null(ctx);
    ehem_ctx_destroy(ctx);
}

static void test_create_rejects_bad_args(void **state)
{
    (void)state;
    ehem_ctx *ctx = (ehem_ctx *)0x1;  /* must be overwritten to NULL on failure */

    assert_int_equal(ehem_ctx_create(NULL, NULL, &ctx), EHEM_ERR_ARG);
    assert_null(ctx);

    ctx = (ehem_ctx *)0x1;
    assert_int_equal(ehem_ctx_create("ftp://nope", NULL, &ctx), EHEM_ERR_ARG);
    assert_null(ctx);

    ctx = (ehem_ctx *)0x1;
    assert_int_equal(ehem_ctx_create("https://", NULL, &ctx), EHEM_ERR_ARG);
    assert_null(ctx);

    /* out == NULL is itself an argument error and must not crash. */
    assert_int_equal(ehem_ctx_create("https://hem.local", NULL, NULL), EHEM_ERR_ARG);
}

static void test_destroy_null_is_safe(void **state)
{
    (void)state;
    ehem_ctx_destroy(NULL);   /* no-op, no crash */
}

/* Two contexts for different URLs coexist independently (REQ-API-001/002). */
static void test_two_contexts_independent(void **state)
{
    (void)state;
    ehem_ctx *a = NULL, *b = NULL;
    assert_int_equal(ehem_ctx_create("https://one.local", NULL, &a), EHEM_OK);
    assert_int_equal(ehem_ctx_create("http://two.local:8080", NULL, &b), EHEM_OK);
    assert_non_null(a);
    assert_non_null(b);
    assert_ptr_not_equal(a, b);

    /* A failure recorded on one context must not appear on the other. */
    ehem_ctx_fail(a, EHEM_ERR_DEVICE, 500, "boom", "device said %d", 500);
    assert_int_equal(ehem_last_error(a)->http_status, 500);
    assert_int_equal(ehem_last_error(b)->http_status, 0);
    assert_null(ehem_last_error(b)->device_payload);

    ehem_ctx_destroy(a);
    ehem_ctx_destroy(b);
}

/* Two contexts for different URLs, each on its own fake transport, with
 * interleaved real calls: each call reaches only its own context's transport,
 * a failure on one context and a success on the other leave each its own
 * detail, and the survivor keeps working after the other is destroyed.
 * verifies: REQ-API-001 */
static void test_two_contexts_fake_transport(void **state)
{
    (void)state;
    ehem_transport *fa = fake_transport_new();
    ehem_transport *fb = fake_transport_new();
    ehem_ctx *a = ctx_on_fake("https://one.local", fa);
    ehem_ctx *b = ctx_on_fake("http://two.local:8080", fb);
    ehem_version_info *v = NULL;

    assert_ptr_not_equal(a, b);
    assert_string_equal(a->url, "https://one.local");
    assert_string_equal(b->url, "http://two.local:8080");

    /* A fails (HTTP 500 + body), then B succeeds: A keeps its detail. */
    assert_int_equal(fake_transport_push_response(fa, EHEM_OK, 500,
                                                  "{\"a\":1}"), 0);
    assert_int_equal(fake_transport_push_response(fb, EHEM_OK, 200,
                                                  VERSION_OK), 0);
    assert_int_equal(ehem_system_version(a, &v), EHEM_ERR_DEVICE);
    assert_null(v);
    assert_int_equal(ehem_system_version(b, &v), EHEM_OK);
    assert_non_null(v);
    ehem_system_version_free(v);
    v = NULL;
    assert_int_equal(ehem_last_error(a)->http_status, 500);
    assert_string_equal(ehem_last_error(a)->device_payload, "{\"a\":1}");
    assert_true(ehem_last_error(a)->message[0] != '\0');
    assert_detail_empty(b);

    /* The other way round: B fails, then A succeeds: B keeps its detail. */
    assert_int_equal(fake_transport_push_response(fb, EHEM_OK, 500,
                                                  "{\"b\":2}"), 0);
    assert_int_equal(fake_transport_push_response(fa, EHEM_OK, 200,
                                                  VERSION_OK), 0);
    assert_int_equal(ehem_system_version(b, &v), EHEM_ERR_DEVICE);
    assert_null(v);
    assert_int_equal(ehem_system_version(a, &v), EHEM_OK);
    assert_non_null(v);
    ehem_system_version_free(v);
    v = NULL;
    assert_int_equal(ehem_last_error(b)->http_status, 500);
    assert_string_equal(ehem_last_error(b)->device_payload, "{\"b\":2}");
    assert_detail_empty(a);

    /* Each transport saw exactly its own context's two requests. */
    assert_int_equal((int)fake_transport_request_count(fa), 2);
    assert_int_equal((int)fake_transport_request_count(fb), 2);
    assert_string_equal(fake_transport_request(fa, 1)->path,
                        "/api/system/version");
    assert_string_equal(fake_transport_request(fb, 1)->path,
                        "/api/system/version");

    /* Destroying A leaves B working on its own transport. */
    ehem_ctx_destroy(a);
    assert_int_equal(fake_transport_push_response(fb, EHEM_OK, 200,
                                                  VERSION_OK), 0);
    assert_int_equal(ehem_system_version(b, &v), EHEM_OK);
    assert_non_null(v);
    ehem_system_version_free(v);
    assert_detail_empty(b);
    assert_int_equal((int)fake_transport_request_count(fb), 3);
    assert_int_equal((int)fake_transport_request_count(fa), 2);

    ehem_ctx_destroy(b);
    fake_transport_free(fa);
    fake_transport_free(fb);
}

/* --- options (REQ-API-001, REQ-NET-003) ----------------------------------- */

static void test_options_init_and_apply(void **state)
{
    (void)state;
    ehem_options opts;
    ehem_options_init(&opts);
    assert_int_equal((int)opts.abi_size, (int)sizeof(opts));
    assert_int_equal(opts.connect_timeout_ms, EHEM_DEFAULT_CONNECT_TIMEOUT_MS);
    assert_int_equal(opts.total_timeout_ms, EHEM_DEFAULT_TOTAL_TIMEOUT_MS);
    assert_int_equal(opts.tls_mode, EHEM_TLS_SYSTEM);

    opts.connect_timeout_ms = 1234;
    opts.tls_mode = EHEM_TLS_INSECURE;
    ehem_ctx *ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    assert_non_null(ctx);
    ehem_ctx_destroy(ctx);
}

/* Request pacing (REQ-NET-006): defaults to 0 (no pace); a set value is copied
 * into the context; an old-ABI options block (abi_size too small to include the
 * field) leaves the default, per the append-only discipline — the backward-
 * compat direction of the 2.x ABI promise.
 * verifies: REQ-API-012 */
static void test_options_request_pace(void **state)
{
    (void)state;
    ehem_options opts;
    ehem_ctx *ctx = NULL;

    ehem_options_init(&opts);
    assert_int_equal((int)opts.request_pace_ms, 0);        /* default: no pacing */

    opts.request_pace_ms = 250;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    assert_int_equal((int)ctx->request_pace_ms, 250);      /* copied into ctx */
    ehem_ctx_destroy(ctx);

    /* Old caller whose options predate the field: abi_size excludes it, so
     * EHEM_OPT_HAS is false and the context keeps the 0 default. */
    ehem_options_init(&opts);
    opts.request_pace_ms = 999;
    opts.abi_size = offsetof(ehem_options, request_pace_ms);
    ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    assert_int_equal((int)ctx->request_pace_ms, 0);
    ehem_ctx_destroy(ctx);
}

/* CA_FILE trust mode without a certificate path is an argument error. */
static void test_options_ca_file_requires_path(void **state)
{
    (void)state;
    ehem_options opts;
    ehem_options_init(&opts);
    opts.tls_mode = EHEM_TLS_CA_FILE;   /* but ca_file left NULL */
    ehem_ctx *ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_ERR_ARG);
    assert_null(ctx);

    opts.ca_file = "/etc/ssl/hem-ca.pem";
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    assert_non_null(ctx);
    ehem_ctx_destroy(ctx);
}

/* A non-NULL options block that was never initialized (abi_size 0) is rejected.
 * verifies: REQ-API-012 */
static void test_options_uninitialized_rejected(void **state)
{
    (void)state;
    ehem_options opts;
    memset(&opts, 0, sizeof opts);   /* abi_size == 0: caller forgot _init */
    ehem_ctx *ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_ERR_ARG);
    assert_null(ctx);
}

/* --- error enum (REQ-API-003) --------------------------------------------- */

/* verifies: REQ-API-003 (every value named; the value after the last one gets
 * the out-of-range string) */
static void test_rc_str_covers_every_value(void **state)
{
    (void)state;
    /* Sentinel string for an out-of-range value; every real value must differ.
     * EHEM_ERR_VERIFY_FAILED is the last value (appended in 2.0 after
     * EHEM_ERR_STATE; EHEM_ERR_BACKEND_MISMATCH was appended in 1.2). */
    const char *unknown = ehem_rc_str((ehem_rc)(EHEM_ERR_VERIFY_FAILED + 1));
    assert_non_null(unknown);
    assert_string_equal(unknown, "EHEM_ERR_UNKNOWN");

    for (int i = EHEM_OK; i <= EHEM_ERR_VERIFY_FAILED; i++) {
        const char *s = ehem_rc_str((ehem_rc)i);
        assert_non_null(s);
        assert_true(s[0] != '\0');
        assert_string_not_equal(s, unknown);   /* dedicated, not the fallback */
    }
    assert_string_equal(ehem_rc_str(EHEM_OK), "EHEM_OK");
    assert_string_equal(ehem_rc_str(EHEM_ERR_STATE), "EHEM_ERR_STATE");
    assert_string_equal(ehem_rc_str(EHEM_ERR_VERIFY_FAILED),
                        "EHEM_ERR_VERIFY_FAILED");
}

/* The enum is append-only and never renumbered (REQ-API-003, REQ-API-012):
 * every enumerator's number is pinned — a consumer's error table built
 * against 1.x stays right for the old values.
 * verifies: REQ-API-003 */
static void test_rc_numeric_values_pinned(void **state)
{
    (void)state;
    assert_int_equal((int)EHEM_OK, 0);
    assert_int_equal((int)EHEM_ERR_NETWORK, 1);
    assert_int_equal((int)EHEM_ERR_UNREACHABLE, 2);
    assert_int_equal((int)EHEM_ERR_AUTH_EXPIRED, 3);
    assert_int_equal((int)EHEM_ERR_AUTH_FAILED, 4);
    assert_int_equal((int)EHEM_ERR_SCOPE_DENIED, 5);
    assert_int_equal((int)EHEM_ERR_USER_REJECTED, 6);
    assert_int_equal((int)EHEM_ERR_CONFIRM_TIMEOUT, 7);
    assert_int_equal((int)EHEM_ERR_NOT_FOUND, 8);
    assert_int_equal((int)EHEM_ERR_DEVICE, 9);
    assert_int_equal((int)EHEM_ERR_PROTOCOL, 10);
    assert_int_equal((int)EHEM_ERR_ARG, 11);
    assert_int_equal((int)EHEM_ERR_NOMEM, 12);
    assert_int_equal((int)EHEM_ERR_UNSUPPORTED, 13);
    assert_int_equal((int)EHEM_ERR_BACKEND_MISMATCH, 14);
    assert_int_equal((int)EHEM_ERR_STATE, 15);
    assert_int_equal((int)EHEM_ERR_VERIFY_FAILED, 16);
}

/* --- last-error detail (REQ-API-004) -------------------------------------- */

static void test_last_error_set_and_reset(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", NULL, &ctx), EHEM_OK);

    /* Fresh context: empty/success detail. */
    const ehem_error *e = ehem_last_error(ctx);
    assert_non_null(e);
    assert_int_equal(e->http_status, 0);
    assert_null(e->device_payload);
    assert_non_null(e->message);          /* never NULL */
    assert_string_equal(e->message, "");

    /* Simulate a failing call (fake transport arrives in STEP-M1-050). */
    ehem_rc rc = ehem_ctx_fail(ctx, EHEM_ERR_DEVICE, 409,
                               "{\"error\":\"conflict\"}",
                               "device rejected request (%d)", 409);
    assert_int_equal(rc, EHEM_ERR_DEVICE);
    e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, 409);
    assert_non_null(e->device_payload);
    assert_string_equal(e->device_payload, "{\"error\":\"conflict\"}");
    assert_string_equal(e->message, "device rejected request (409)");

    /* A successful call resets the detail. */
    ehem_ctx_clear_error(ctx);
    e = ehem_last_error(ctx);
    assert_int_equal(e->http_status, 0);
    assert_null(e->device_payload);
    assert_string_equal(e->message, "");

    ehem_ctx_destroy(ctx);
}

/* A real call that fails (HTTP 500 + body over the fake transport), then a
 * successful one on the same context: the successful call resets the detail
 * the first one left — the same context-owned struct reads 0 / NULL / "".
 * verifies: REQ-API-004 */
static void test_last_error_reset_by_successful_call(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx = ctx_on_fake("https://hem.local", fake);
    ehem_version_info *v = NULL;
    const ehem_error *e;

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500,
                                                  "{\"x\":2}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  VERSION_OK), 0);

    assert_int_equal(ehem_system_version(ctx, &v), EHEM_ERR_DEVICE);
    assert_null(v);
    e = ehem_last_error(ctx);
    assert_non_null(e);
    assert_int_equal(e->http_status, 500);
    assert_non_null(e->device_payload);
    assert_string_equal(e->device_payload, "{\"x\":2}");
    assert_true(e->message[0] != '\0');

    assert_int_equal(ehem_system_version(ctx, &v), EHEM_OK);
    assert_non_null(v);
    assert_ptr_equal(ehem_last_error(ctx), e);   /* same context-owned struct */
    assert_detail_empty(ctx);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    ehem_system_version_free(v);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_last_error_null_ctx(void **state)
{
    (void)state;
    assert_null(ehem_last_error(NULL));
}

/* --- global init / cleanup idempotency (REQ-API-002) ---------------------- */

static void test_global_init_cleanup_idempotent(void **state)
{
    (void)state;
    /* Double init, double cleanup, and init-after-cleanup are all safe. */
    assert_int_equal(ehem_global_init(), EHEM_OK);
    assert_int_equal(ehem_global_init(), EHEM_OK);
    ehem_global_cleanup();
    ehem_global_cleanup();                 /* second cleanup: no-op, no crash */
    assert_int_equal(ehem_global_init(), EHEM_OK);  /* re-init after cleanup */
    ehem_global_cleanup();
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_create_destroy_defaults),
        cmocka_unit_test(test_create_rejects_bad_args),
        cmocka_unit_test(test_destroy_null_is_safe),
        cmocka_unit_test(test_two_contexts_independent),
        cmocka_unit_test(test_two_contexts_fake_transport),
        cmocka_unit_test(test_options_init_and_apply),
        cmocka_unit_test(test_options_request_pace),
        cmocka_unit_test(test_options_ca_file_requires_path),
        cmocka_unit_test(test_options_uninitialized_rejected),
        cmocka_unit_test(test_rc_str_covers_every_value),
        cmocka_unit_test(test_rc_numeric_values_pinned),
        cmocka_unit_test(test_last_error_set_and_reset),
        cmocka_unit_test(test_last_error_reset_by_successful_call),
        cmocka_unit_test(test_last_error_null_ctx),
        cmocka_unit_test(test_global_init_cleanup_idempotent),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

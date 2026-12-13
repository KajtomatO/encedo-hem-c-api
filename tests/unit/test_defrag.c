/*
 * test_defrag.c — the key-storage reclaim bindings (GET /api/system/defrag/
 * check and /start) and the internal empty-2xx request variant, driven
 * offline through the fake transport.
 *
 * verifies: REQ-SYS-016 (ehem_system_defrag_check: the OAS 1.3.1 example
 *           report, OAS 3987-3998, parsed into every member; GET
 *           /api/system/defrag/check with a bearer and scope system:config;
 *           a report without broken / broken_size / reserved → -1 / -1 /
 *           NULL, the other optional numbers -1, an unknown `reserved`
 *           passed through; keys / deleted / invalid / reclaimable missing or
 *           of another JSON type → PROTOCOL naming the member; a 200 without
 *           a JSON object (empty included) → PROTOCOL / 200; 403 →
 *           SCOPE_DENIED naming the scope, 409 → STATE, the route's own 503
 *           → STATE with the reclaim-RAM detail, a 503 of the login
 *           challenge → the shared soft-brick detail, 500 → DEVICE; NULL
 *           ctx / out → ARG with zero requests; the report free NULL-safe),
 *           REQ-SYS-017 (ehem_system_defrag_start: 202 with the OAS report,
 *           OAS 4074-4091 → OK, started, the report parsed and the token
 *           cache dropped — the next authenticated call runs a fresh
 *           auth/token exchange; 202 empty → OK, started, *out NULL; 202
 *           with an unreadable report → OK, started, *out NULL, cache
 *           dropped; `out` NULL accepted; 200 with a report → not started,
 *           the cache kept; 200 empty → not started, *out NULL; 200 with an
 *           unreadable report → PROTOCOL; another 2xx → PROTOCOL; 409 with a
 *           report (invalid 2) → STATE, 409, the report JSON in
 *           device_payload, the detail naming 2 records; 409 empty / 503 →
 *           STATE, 500 → DEVICE, 403 → SCOPE_DENIED; a 503 or a report-
 *           carrying 409 of the login challenge keeps the shared detail;
 *           *started false and *out NULL on every failure; NULL ctx /
 *           started → ARG with zero requests; the internal empty-2xx variant
 *           accepts an empty 200 / 202 while the plain shared path still
 *           reports an empty 2xx as PROTOCOL, and reports the status of the
 *           path's own refusal, 0 for an auth-layer failure)
 *
 * Both routes are authenticated, so every call is preceded by a login
 * exchange (challenge GET + token POST) queued via push_login().
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "proto_auth.h"       /* internal: ensure-token, clock/KDF seams */
#include "proto_common.h"     /* internal: the request path + its 2xx variant */
#include "ejwt.h"             /* internal: base64url encoder for crafted tokens */
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

#define CHECK_PATH "/api/system/defrag/check"
#define START_PATH "/api/system/defrag/start"
#define RAM_DETAIL "device has not enough free RAM for the reclaim check " \
                   "now (retry later), or it is remotely locked"

/* OAS 1.3.1 3987-3998 (the check example) = 4080-4091 (the 202 example). */
static const char OAS_REPORT[] =
    "{\"used\":114848,\"keys\":243,\"deleted\":46,\"deleted_size\":12352,"
    "\"invalid\":0,\"duplicates\":0,\"reclaimable\":true,"
    "\"reclaimable_size\":12352,\"broken\":0,\"broken_size\":0,"
    "\"reserved\":\"idle\"}";

/* A 200 of defrag/start: nothing to reclaim (OAS 4068-4069). */
static const char NOTHING_REPORT[] =
    "{\"used\":2048,\"keys\":2,\"deleted\":3,\"deleted_size\":480,"
    "\"invalid\":0,\"duplicates\":0,\"reclaimable\":false,"
    "\"reclaimable_size\":0,\"broken\":0,\"broken_size\":0,"
    "\"reserved\":\"idle\"}";

/* A 409 of defrag/start: two records fail the record check (OAS 4099-4108). */
static const char INVALID_REPORT[] =
    "{\"used\":4096,\"keys\":7,\"deleted\":1,\"deleted_size\":160,"
    "\"invalid\":2,\"duplicates\":0,\"reclaimable\":false,"
    "\"reclaimable_size\":0,\"broken\":0,\"broken_size\":0,"
    "\"reserved\":\"idle\"}";

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

/* Queue a login exchange: a challenge GET response + a long-lived token POST
 * response, so the next authenticated binding acquires a bearer. */
static void push_login(ehem_transport *fake, const char *tag)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                 (long long)(EJWT_FX_NOW + 100000), tag);
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

/* Create a context and log in (lazy — no network yet). */
static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

/* After one authenticated call (3 requests: login GET + POST, the call), is
 * the system:config token still cached? true = no new request; false = a
 * fresh auth/token exchange ran (2 more requests). */
static bool token_still_cached(ehem_transport *fake, ehem_ctx *ctx)
{
    const char *tok = NULL;
    size_t before = fake_transport_request_count(fake);

    push_login(fake, "again");
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_non_null(tok);
    if (fake_transport_request_count(fake) == before) {
        return true;
    }
    assert_int_equal((int)fake_transport_request_count(fake), (int)before + 2);
    assert_string_equal(fake_transport_request(fake, before)->path,
                        "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, before)->method, EHEM_HTTP_GET);
    assert_string_equal(fake_transport_request(fake, before + 1)->path,
                        "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, before + 1)->method,
                     EHEM_HTTP_POST);
    return false;
}

static void assert_oas_report(const ehem_defrag_report *r)
{
    assert_non_null(r);
    assert_int_equal(r->used, 114848);
    assert_int_equal(r->keys, 243);
    assert_int_equal(r->deleted, 46);
    assert_int_equal(r->deleted_size, 12352);
    assert_int_equal(r->invalid, 0);
    assert_int_equal(r->duplicates, 0);
    assert_true(r->reclaimable);
    assert_int_equal(r->reclaimable_size, 12352);
    assert_int_equal(r->broken, 0);
    assert_int_equal(r->broken_size, 0);
    assert_non_null(r->reserved);
    assert_string_equal(r->reserved, "idle");
}

/* -------------------------------------------------------------------------- */
/* defrag/check (REQ-SYS-016)                                                 */
/* -------------------------------------------------------------------------- */

/* The OAS example parses into every member; the request is an authenticated
 * GET of the exact route with no body; the success state is clean. */
static void test_check_oas_example(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dc1");                                   /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  OAS_REPORT), 0);  /* req 2 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_defrag_report *r = NULL;
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_OK);
    assert_oas_report(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    assert_int_equal((int)fake_transport_request_count(fake), 3);
    const fake_captured_request *rq = fake_transport_request(fake, 2);
    assert_int_equal(rq->method, EHEM_HTTP_GET);
    assert_string_equal(rq->path, CHECK_PATH);
    assert_null(rq->body);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    ehem_defrag_report_free(r);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Tolerant parse: only keys / deleted / invalid / reclaimable required; a
 * firmware-1.3.0-shaped report (no broken / broken_size) without reserved,
 * and one with every optional member absent and an unknown reserved state,
 * unknown members ignored. */
static void test_check_optional_members(void **state)
{
    (void)state;
    static const char NO_131[] =
        "{\"used\":114848,\"keys\":243,\"deleted\":46,\"deleted_size\":12352,"
        "\"invalid\":0,\"duplicates\":1,\"reclaimable\":true,"
        "\"reclaimable_size\":0}";
    static const char MINIMAL[] =
        "{\"keys\":5,\"deleted\":0,\"invalid\":0,\"reclaimable\":false,"
        "\"reserved\":\"future-state\",\"extra\":[1,2,{\"x\":null}],"
        "\"broken\":\"two\"}";
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dc2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NO_131), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, MINIMAL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_defrag_report *r = NULL;
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_OK);
    assert_non_null(r);
    assert_int_equal(r->used, 114848);
    assert_int_equal(r->keys, 243);
    assert_int_equal(r->duplicates, 1);
    assert_int_equal(r->reclaimable_size, 0);
    assert_int_equal(r->broken, -1);
    assert_int_equal(r->broken_size, -1);
    assert_null(r->reserved);
    ehem_defrag_report_free(r);

    r = NULL;
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_OK);
    assert_non_null(r);
    assert_int_equal(r->keys, 5);
    assert_int_equal(r->deleted, 0);
    assert_int_equal(r->invalid, 0);
    assert_false(r->reclaimable);
    assert_int_equal(r->used, -1);
    assert_int_equal(r->deleted_size, -1);
    assert_int_equal(r->duplicates, -1);
    assert_int_equal(r->reclaimable_size, -1);
    assert_int_equal(r->broken, -1);          /* a non-number reads as absent */
    assert_int_equal(r->broken_size, -1);
    assert_string_equal(r->reserved, "future-state");
    ehem_defrag_report_free(r);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A required member missing or of another JSON type → PROTOCOL naming it,
 * http_status 200, *out NULL. */
static void test_check_required_members(void **state)
{
    (void)state;
    static const struct {
        const char *body;
        const char *detail;
    } rows[] = {
        { "{\"deleted\":1,\"invalid\":0,\"reclaimable\":true}",
          "required field 'keys' is missing" },
        { "{\"keys\":\"243\",\"deleted\":1,\"invalid\":0,\"reclaimable\":true}",
          "required field 'keys' is not a number" },
        { "{\"keys\":1,\"invalid\":0,\"reclaimable\":true}",
          "required field 'deleted' is missing" },
        { "{\"keys\":1,\"deleted\":null,\"invalid\":0,\"reclaimable\":true}",
          "required field 'deleted' is not a number" },
        { "{\"keys\":1,\"deleted\":1,\"reclaimable\":true}",
          "required field 'invalid' is missing" },
        { "{\"keys\":1,\"deleted\":1,\"invalid\":false,\"reclaimable\":true}",
          "required field 'invalid' is not a number" },
        { "{\"keys\":1,\"deleted\":1,\"invalid\":0}",
          "required field 'reclaimable' is missing" },
        { "{\"keys\":1,\"deleted\":1,\"invalid\":0,\"reclaimable\":1}",
          "required field 'reclaimable' is not a boolean" },
        { "{\"keys\":1,\"deleted\":1,\"invalid\":0,\"reclaimable\":\"true\"}",
          "required field 'reclaimable' is not a boolean" },
    };
    size_t i;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dc3");
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      rows[i].body), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        ehem_defrag_report *r = (ehem_defrag_report *)0x1;
        assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_PROTOCOL);
        assert_null(r);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        if (strstr(ehem_last_error(ctx)->message, rows[i].detail) == NULL ||
            strstr(ehem_last_error(ctx)->message, CHECK_PATH) == NULL) {
            fail_msg("row %u: detail '%s' lacks '%s'", (unsigned)i,
                     ehem_last_error(ctx)->message, rows[i].detail);
        }
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 200 that is not a JSON object (an array, malformed, empty) → PROTOCOL. */
static void test_check_not_an_object(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dc4");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "[1,2]"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{\"keys\""), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    static const char *const details[3] = {
        CHECK_PATH ": response is not a JSON object",
        CHECK_PATH ": malformed JSON response",
        CHECK_PATH ": empty response body",
    };
    int i;
    for (i = 0; i < 3; i++) {
        ehem_defrag_report *r = (ehem_defrag_report *)0x1;
        assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_PROTOCOL);
        assert_null(r);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_string_equal(ehem_last_error(ctx)->message, details[i]);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The device statuses (REQ-API-013 table, the binding's 503 detail). */
static void test_check_statuses(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dc5");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 503, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_defrag_report *r = (ehem_defrag_report *)0x1;

    /* 403: exact scope system:config, named in the detail. */
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_SCOPE_DENIED);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'system:config'"));

    /* 409: busy / not initialised / key storage not ready. */
    r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_STATE);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_null(ehem_last_error(ctx)->device_payload);

    /* 503: STATE (the table's row) with the reclaim-buffer detail. */
    r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_STATE);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 503);
    assert_string_equal(ehem_last_error(ctx)->message,
                        CHECK_PATH ": HTTP 503 (" RAM_DETAIL ")");

    /* 500: the check failed / the report could not be built. */
    r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_DEVICE);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);

    assert_int_equal((int)fake_transport_request_count(fake), 6);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* NULL ctx / out → ARG with zero transport calls; the NULL-out refusal
 * replaces the previous call's error (REQ-API-004). */
static void test_check_null_args(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dc6");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_defrag_report *r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_check(NULL, &r), EHEM_ERR_ARG);
    assert_null(r);
    assert_int_equal(ehem_system_defrag_check(NULL, NULL), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* A failed call leaves its 409 ... */
    assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    /* ... which the NULL-out refusal replaces, with no further request. */
    assert_int_equal(ehem_system_defrag_check(ctx, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "out is NULL"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* defrag/start (REQ-SYS-017)                                                 */
/* -------------------------------------------------------------------------- */

/* 202 with the report → OK, started, the report parsed, the token cache
 * dropped: the next authenticated call runs a fresh auth/token exchange. */
static void test_start_202_report_drops_cache(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ds1");                                   /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202,
                                                  OAS_REPORT), 0);  /* req 2 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    bool started = false;
    ehem_defrag_report *r = NULL;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), EHEM_OK);
    assert_true(started);
    assert_oas_report(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message, "");

    assert_int_equal((int)fake_transport_request_count(fake), 3);
    const fake_captured_request *rq = fake_transport_request(fake, 2);
    assert_int_equal(rq->method, EHEM_HTTP_GET);
    assert_string_equal(rq->path, START_PATH);
    assert_null(rq->body);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    assert_false(token_still_cached(fake, ctx));      /* re-acquired: 5 requests */
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_defrag_report_free(r);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 202 with an empty body (the report could not be allocated) → OK, started,
 * *out NULL, cache dropped; `out` NULL accepted with a report body; a 202
 * whose body is not a readable report still means "restarting". */
static void test_start_202_empty_and_out_null(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    int i;

    for (i = 0; i < 3; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "ds2");
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202,
            i == 0 ? NULL : i == 1 ? OAS_REPORT : "{\"keys\":1}"), 0);

        ehem_ctx *ctx = logged_in_ctx(fake);
        bool started = false;
        ehem_defrag_report *r = (ehem_defrag_report *)0x1;
        assert_int_equal(ehem_system_defrag_start(ctx, &started,
                                                  i == 1 ? NULL : &r), EHEM_OK);
        assert_true(started);
        if (i != 1) {
            assert_null(r);
        }
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_false(token_still_cached(fake, ctx));

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* 200 with a report → OK, not started, the report parsed, the cache kept;
 * 200 empty → not started, *out NULL; `out` NULL accepted. */
static void test_start_200_not_started(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ds3");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  NOTHING_REPORT), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  NOTHING_REPORT), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    bool started = true;
    ehem_defrag_report *r = NULL;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), EHEM_OK);
    assert_false(started);
    assert_non_null(r);
    assert_false(r->reclaimable);
    assert_int_equal(r->keys, 2);
    assert_int_equal(r->deleted, 3);
    assert_int_equal(r->deleted_size, 480);
    assert_int_equal(r->reclaimable_size, 0);
    assert_string_equal(r->reserved, "idle");
    ehem_defrag_report_free(r);
    assert_true(token_still_cached(fake, ctx));       /* no re-acquisition */

    started = true;
    r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), EHEM_OK);
    assert_false(started);
    assert_null(r);

    started = true;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, NULL), EHEM_OK);
    assert_false(started);

    /* One login for all three: 2 + 3 requests. */
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 409 with the report (invalid 2) → STATE, 409, the report JSON kept as
 * device_payload, the detail naming 2 records; started false, *out NULL;
 * the cache kept. */
static void test_start_409_report(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ds4");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
                                                  INVALID_REPORT), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    bool started = true;
    ehem_defrag_report *r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), EHEM_ERR_STATE);
    assert_false(started);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(ehem_last_error(ctx)->device_payload);
    assert_string_equal(ehem_last_error(ctx)->device_payload, INVALID_REPORT);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "reclaim refused: 2 records fail the record check"));
    assert_non_null(strstr(ehem_last_error(ctx)->message, START_PATH));
    assert_true(token_still_cached(fake, ctx));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The other refusals: 409 empty (FLS state, busy, not initialised, key
 * storage not ready) → STATE with the table's detail; 503 → STATE with the
 * reclaim-RAM detail; 500 → DEVICE; 403 → SCOPE_DENIED naming the scope; a
 * 409 body that is not a report keeps the table's detail and the payload.
 * started false and *out NULL each time. */
static void test_start_refusals(void **state)
{
    (void)state;
    static const struct {
        long        status;
        const char *body;
        ehem_rc     rc;
        const char *detail;
    } rows[] = {
        { 409, NULL,         EHEM_ERR_STATE,        "HTTP 409 (device state" },
        { 409, "not json",   EHEM_ERR_STATE,        "HTTP 409 (device state" },
        { 503, NULL,         EHEM_ERR_STATE,        START_PATH ": HTTP 503 ("
                                                    RAM_DETAIL ")" },
        { 500, NULL,         EHEM_ERR_DEVICE,       START_PATH ": HTTP 500" },
        { 403, NULL,         EHEM_ERR_SCOPE_DENIED, "declared scope "
                                                    "'system:config'" },
    };
    size_t i;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ds5");
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      rows[i].status,
                                                      rows[i].body), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        bool started = true;
        ehem_defrag_report *r = (ehem_defrag_report *)0x1;
        assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), rows[i].rc);
        assert_false(started);
        assert_null(r);
        assert_int_equal(ehem_last_error(ctx)->http_status, rows[i].status);
        if (strstr(ehem_last_error(ctx)->message, rows[i].detail) == NULL) {
            fail_msg("row %u: detail '%s' lacks '%s'", (unsigned)i,
                     ehem_last_error(ctx)->message, rows[i].detail);
        }
        if (rows[i].body != NULL) {
            assert_string_equal(ehem_last_error(ctx)->device_payload,
                                rows[i].body);
        } else {
            assert_null(ehem_last_error(ctx)->device_payload);
        }
    }
    /* One login, then the five refused requests; the cache was never dropped. */
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_true(token_still_cached(fake, ctx));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 200 whose report is unreadable (with `out` set) → PROTOCOL; a 2xx other
 * than 200 / 202 → PROTOCOL; started false, *out NULL, cache kept. */
static void test_start_unreadable_200_and_other_2xx(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ds6");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"keys\":1}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "[]"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 201,
                                                  NOTHING_REPORT), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 204, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    bool started = true;
    ehem_defrag_report *r = (ehem_defrag_report *)0x1;

    assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), EHEM_ERR_PROTOCOL);
    assert_false(started);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "required field 'deleted' is missing"));

    started = true;
    r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), EHEM_ERR_PROTOCOL);
    assert_false(started);
    assert_null(r);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "not a JSON object"));

    started = true;
    r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, &r), EHEM_ERR_PROTOCOL);
    assert_false(started);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 201);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "unexpected HTTP 201"));

    started = true;
    assert_int_equal(ehem_system_defrag_start(ctx, &started, NULL),
                     EHEM_ERR_PROTOCOL);
    assert_false(started);
    assert_int_equal(ehem_last_error(ctx)->http_status, 204);

    assert_true(token_still_cached(fake, ctx));
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* NULL ctx / started → ARG with zero transport calls; *started / *out are
 * reset even then; `out` NULL is accepted (test_start_200_not_started). */
static void test_start_null_args(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    bool started = true;
    ehem_defrag_report *r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_start(NULL, &started, &r), EHEM_ERR_ARG);
    assert_false(started);
    assert_null(r);
    assert_int_equal(ehem_system_defrag_start(NULL, NULL, NULL), EHEM_ERR_ARG);

    r = (ehem_defrag_report *)0x1;
    assert_int_equal(ehem_system_defrag_start(ctx, NULL, &r), EHEM_ERR_ARG);
    assert_null(r);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "started is NULL"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* The internal empty-2xx variant (REQ-SYS-017)                               */
/* -------------------------------------------------------------------------- */

/* ehem_proto_request_any_2xx accepts an empty 200 / 202 (body NULL, the
 * status returned) and hands a body back with its status; a non-2xx is the
 * shared mapping. The plain ehem_proto_request_raw still reports an empty
 * 2xx as PROTOCOL (no binding opted in). Unauthenticated device paths keep
 * the scripts free of logins. */
static void test_any_2xx_variant(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    char *body = (char *)0x1;
    long status = -1;

    /* The plain path: an empty 200 / 202 → PROTOCOL with the status. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_GET, START_PATH,
                                            NULL, NULL, EHEM_TLS_REQ_DEFAULT,
                                            &body), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "empty response body"));
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_GET, START_PATH,
                                            NULL, NULL, EHEM_TLS_REQ_DEFAULT,
                                            &body), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 202);

    /* The variant: empty 200 and 202 succeed with body NULL. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    assert_int_equal(ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, START_PATH,
                                                NULL, NULL, EHEM_TLS_REQ_DEFAULT,
                                                &body, &status), EHEM_OK);
    assert_null(body);
    assert_int_equal(status, 200);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    assert_int_equal(ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, START_PATH,
                                                NULL, NULL, EHEM_TLS_REQ_DEFAULT,
                                                &body, &status), EHEM_OK);
    assert_null(body);
    assert_int_equal(status, 202);

    /* A body comes back with its status. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202,
                                                  OAS_REPORT), 0);
    assert_int_equal(ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, START_PATH,
                                                NULL, NULL, EHEM_TLS_REQ_DEFAULT,
                                                &body, &status), EHEM_OK);
    assert_non_null(body);
    assert_string_equal(body, OAS_REPORT);
    assert_int_equal(status, 202);
    free(body);

    /* A non-2xx of the path's own reply maps through the device table: body
     * NULL, the reply's status reported. */
    body = (char *)0x1;
    status = -1;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, START_PATH,
                                                NULL, NULL, EHEM_TLS_REQ_DEFAULT,
                                                &body, &status), EHEM_ERR_STATE);
    assert_null(body);
    assert_int_equal(status, 409);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);

    assert_int_equal((int)fake_transport_request_count(fake), 6);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* A failure that never reached the path — the bearer acquisition's login
     * challenge answered 503 — reports status 0, while the recorded
     * http_status is the challenge's 503. */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    body = (char *)0x1;
    status = -1;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 503, NULL), 0);
    assert_int_equal(ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, START_PATH,
                                                NULL, "system:config",
                                                EHEM_TLS_REQ_DEFAULT,
                                                &body, &status), EHEM_ERR_STATE);
    assert_null(body);
    assert_int_equal(status, 0);
    assert_int_equal(ehem_last_error(ctx)->http_status, 503);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path, "/api/auth/token");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The reclaim details belong to the route's own reply: a 503 that answers
 * the login challenge (a remotely soft-bricked device, where only check-in
 * is served) keeps the shared path's soft-brick detail for check and start
 * — the defrag route is never contacted — and a challenge 409 that happens
 * to carry a report with invalid > 0 is not read as a refused reclaim (an
 * outcome guard: the auth layer keeps no payload for that 409). The route's
 * own 503 after a login (test_check_statuses, test_start_refusals) is the
 * one that names the reclaim buffers. */
static void test_auth_layer_failure_keeps_detail(void **state)
{
    (void)state;
    static const char SOFT_BRICK[] =
        "/api/auth/token: HTTP 503 (device remotely locked (soft brick); only "
        "check-in is served)";
    int i;
    set_now(EJWT_FX_NOW);

    for (i = 0; i < 3; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
            i == 2 ? 409 : 503, i == 2 ? INVALID_REPORT : NULL), 0);
        ehem_ctx *ctx = logged_in_ctx(fake);
        ehem_defrag_report *r = (ehem_defrag_report *)0x1;
        bool started = true;

        if (i == 0) {
            assert_int_equal(ehem_system_defrag_check(ctx, &r), EHEM_ERR_STATE);
        } else {
            assert_int_equal(ehem_system_defrag_start(ctx, &started, &r),
                             EHEM_ERR_STATE);
            assert_false(started);
        }
        assert_null(r);
        assert_int_equal((int)fake_transport_request_count(fake), 1);
        assert_string_equal(fake_transport_request(fake, 0)->path,
                            "/api/auth/token");
        assert_int_equal(ehem_last_error(ctx)->http_status, i == 2 ? 409 : 503);
        if (i < 2) {
            assert_string_equal(ehem_last_error(ctx)->message, SOFT_BRICK);
        }
        assert_null(strstr(ehem_last_error(ctx)->message, RAM_DETAIL));
        assert_null(strstr(ehem_last_error(ctx)->message, "reclaim refused"));
        assert_null(strstr(ehem_last_error(ctx)->message, "/api/system/defrag/"));

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

static void test_free_null_safe(void **state)
{
    (void)state;
    ehem_defrag_report_free(NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* REQ-SYS-016: defrag/check. */
        cmocka_unit_test(test_check_oas_example),
        cmocka_unit_test(test_check_optional_members),
        cmocka_unit_test(test_check_required_members),
        cmocka_unit_test(test_check_not_an_object),
        cmocka_unit_test(test_check_statuses),
        cmocka_unit_test(test_check_null_args),
        /* REQ-SYS-017: defrag/start. */
        cmocka_unit_test(test_start_202_report_drops_cache),
        cmocka_unit_test(test_start_202_empty_and_out_null),
        cmocka_unit_test(test_start_200_not_started),
        cmocka_unit_test(test_start_409_report),
        cmocka_unit_test(test_start_refusals),
        cmocka_unit_test(test_start_unreadable_200_and_other_2xx),
        cmocka_unit_test(test_start_null_args),
        cmocka_unit_test(test_any_2xx_variant),
        cmocka_unit_test(test_auth_layer_failure_keeps_detail),
        cmocka_unit_test(test_free_null_safe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

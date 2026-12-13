/*
 * test_status_map.c — the 2.0 device status table and the device request
 * limits of the shared request path (src/proto_common.c), driven offline
 * through the fake transport.
 *
 * verifies: REQ-API-013 (one device GET per status in {400, 401 twice, 403,
 *           404, 405, 406, 409, 411, 412, 413, 414, 418, 500, 501, 502, 503}
 *           → the table's ehem_rc, http_status = the status and the row's
 *           message class; the same statuses on an absolute URL (a cloud
 *           leg) → the generic 1.x table; a 403 on each of the four
 *           clock-checking auth endpoints → EHEM_ERR_DEVICE "device RTC not
 *           set", on ext/init / validate / mac → EHEM_ERR_SCOPE_DENIED; a 409
 *           under checkin_on_login → EHEM_ERR_STATE once, no loop; the
 *           route's own record "<path>: HTTP <status>" told from a login's
 *           by ehem_proto_device_answered),
 *           REQ-NET-007 (a 7301-byte device body → EHEM_ERR_ARG, http_status
 *           0, both numbers in the detail, zero transport calls — no login;
 *           7300 bytes are sent; an ML-DSA-87 verify with a 2048-byte message
 *           refused before the login; an absolute-URL body over the limit is
 *           sent; an http:// context refuses /api/keymgmt/ and /api/crypto/
 *           with the TLS detail and zero requests but still sends
 *           system/status, the auth/token login and the wipeout's
 *           POST /api/system/config; a device 413 / 418 → EHEM_ERR_ARG)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "ehem/system.h"
#include "proto_auth.h"       /* internal: ensure-token + clock/KDF seams */
#include "proto_common.h"     /* internal: the request path + both tables */
#include "ejwt.h"             /* internal: base64url encoder for crafted tokens */
#include "json.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

/* A scoped device GET (the keymgmt list route) and a cloud leg URL. */
#define DEV_PATH   "/api/keymgmt/list"
#define DEV_SCOPE  "keymgmt:list"
#define CLOUD_URL  "https://cloud.example/api/leg"
#define TEST_KID   "0123456789abcdef0123456789abcdef"

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_at(const char *url, ehem_transport *fake,
                        const ehem_options *extra)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    if (extra != NULL) {
        opts = *extra;
    } else {
        ehem_options_init(&opts);
    }
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create(url, &opts, &ctx), EHEM_OK);
    return ctx;
}

/* Queue one login exchange: the challenge GET + a token POST reply. */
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

/* A JSON body of exactly `n` bytes: {"m":"aaa…"} (8 bytes of framing).
 * Caller frees. */
static char *json_body_of(size_t n)
{
    char *b = malloc(n + 1);
    assert_non_null(b);
    assert_true(n >= 8);
    memcpy(b, "{\"m\":\"", 6);
    memset(b + 6, 'a', n - 8);
    memcpy(b + n - 2, "\"}", 3);
    assert_int_equal(strlen(b), n);
    return b;
}

/* -------------------------------------------------------------------------- */
/* The device table (REQ-API-013)                                             */
/* -------------------------------------------------------------------------- */

struct status_row {
    long        status;
    ehem_rc     rc;
    const char *message;   /* the whole expected message */
};

static const struct status_row DEVICE_ROWS[] = {
    { 400, EHEM_ERR_ARG,          DEV_PATH ": HTTP 400 (rejected input)" },
    { 403, EHEM_ERR_SCOPE_DENIED, DEV_PATH ": HTTP 403 (scope, role or device "
                                  "policy; declared scope '" DEV_SCOPE "')" },
    { 404, EHEM_ERR_NOT_FOUND,    DEV_PATH ": HTTP 404 (not found)" },
    { 405, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 405" },
    { 406, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 406 (operation failed)" },
    { 409, EHEM_ERR_STATE,        DEV_PATH ": HTTP 409 (device state: not "
                                  "initialised / already initialised / busy / "
                                  "self-test failure / exists / read-only / "
                                  "repository not ready or full)" },
    { 411, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 411" },
    { 412, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 412" },
    { 413, EHEM_ERR_ARG,          DEV_PATH ": HTTP 413 (request body too large)" },
    { 414, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 414" },
    { 418, EHEM_ERR_ARG,          DEV_PATH ": HTTP 418 (TLS required: use an "
                                  "https:// URL)" },
    { 500, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 500" },
    { 501, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 501" },
    { 502, EHEM_ERR_DEVICE,       DEV_PATH ": HTTP 502" },
    { 503, EHEM_ERR_STATE,        DEV_PATH ": HTTP 503 (device remotely locked "
                                  "(soft brick); only check-in is served)" },
};
#define N_DEVICE_ROWS (sizeof DEVICE_ROWS / sizeof DEVICE_ROWS[0])

/* One authenticated device GET per status: rc, http_status = the status, the
 * row's message class; no retry on anything but 401.
 * verifies: REQ-API-013, REQ-NET-007 (a device 413 / 418 → EHEM_ERR_ARG with
 * the device status) */
static void test_device_table_every_status(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    push_login(fake, "sm");
    size_t i;
    for (i = 0; i < N_DEVICE_ROWS; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      DEVICE_ROWS[i].status,
                                                      NULL), 0);
    }

    for (i = 0; i < N_DEVICE_ROWS; i++) {
        ehem_json *root = NULL;
        ehem_rc rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, DEV_PATH,
                                             NULL, DEV_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root);
        const ehem_error *err = ehem_last_error(ctx);
        print_message("status %ld -> %s: %s\n", DEVICE_ROWS[i].status,
                      ehem_rc_str(rc), err->message);
        assert_int_equal(rc, DEVICE_ROWS[i].rc);
        assert_null(root);
        assert_int_equal(err->http_status, DEVICE_ROWS[i].status);
        assert_string_equal(err->message, DEVICE_ROWS[i].message);
        assert_null(err->device_payload);   /* 1.3.1 error bodies are empty */
    }
    /* login (2) + one GET per row: none of these statuses is retried. */
    assert_int_equal((int)fake_transport_request_count(fake),
                     2 + (int)N_DEVICE_ROWS);

    /* 401 twice: the single drop-cache, re-acquire, retry on a fresh
     * connection, then EHEM_ERR_AUTH_FAILED. */
    size_t before = fake_transport_request_count(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    push_login(fake, "sm2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, DEV_PATH,
                                             NULL, DEV_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal(fake_transport_request_count(fake), before + 4);
    assert_true(fake_transport_request(fake, before + 3)->fresh_connection);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_string_equal(ehem_last_error(ctx)->message,
                        DEV_PATH ": HTTP 401 (authentication)");

    /* 1xx / 3xx are not expected from this API → PROTOCOL, plain message. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 302, NULL), 0);
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, DEV_PATH,
                                             NULL, DEV_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 302);
    assert_string_equal(ehem_last_error(ctx)->message, DEV_PATH ": HTTP 302");

    /* A body that does arrive (POST /api/system/config 409 carries its JSON
     * reply, OAS 327) is kept as the device payload. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
                                                  "{\"updated\":false}"), 0);
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, DEV_PATH,
                                             NULL, DEV_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_STATE);
    assert_string_equal(ehem_last_error(ctx)->device_payload,
                        "{\"updated\":false}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An unauthenticated device request (scope NULL) gets the class without a
 * scope; the table function itself, for every listed status.
 * verifies: REQ-API-013 */
static void test_device_table_function(void **state)
{
    (void)state;
    static const long st[] = { 400, 401, 403, 404, 405, 406, 409, 411, 412,
                               413, 414, 418, 500, 501, 502, 503 };
    static const ehem_rc dev[] = {
        EHEM_ERR_ARG, EHEM_ERR_AUTH_FAILED, EHEM_ERR_SCOPE_DENIED,
        EHEM_ERR_NOT_FOUND, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_STATE,
        EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_ARG, EHEM_ERR_DEVICE,
        EHEM_ERR_ARG, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE,
        EHEM_ERR_STATE };
    static const ehem_rc gen[] = {
        EHEM_ERR_DEVICE, EHEM_ERR_AUTH_FAILED, EHEM_ERR_SCOPE_DENIED,
        EHEM_ERR_NOT_FOUND, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE,
        EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE,
        EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE, EHEM_ERR_DEVICE,
        EHEM_ERR_DEVICE };
    size_t i;

    for (i = 0; i < sizeof st / sizeof st[0]; i++) {
        assert_int_equal(ehem_proto_map_device_status(DEV_PATH, st[i]), dev[i]);
        assert_int_equal(ehem_proto_map_device_status(NULL, st[i]), dev[i]);
        assert_int_equal(ehem_proto_map_http_status(st[i]), gen[i]);
    }
    assert_int_equal(ehem_proto_map_device_status(DEV_PATH, 100),
                     EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_proto_map_device_status(DEV_PATH, 302),
                     EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_proto_map_device_status(DEV_PATH, 599),
                     EHEM_ERR_DEVICE);
    assert_int_equal(ehem_proto_map_http_status(302), EHEM_ERR_PROTOCOL);
    /* The RTC exception is exact-path. */
    assert_int_equal(ehem_proto_map_device_status("/api/auth/token", 403),
                     EHEM_ERR_DEVICE);
    assert_int_equal(ehem_proto_map_device_status("/api/auth/tokenx", 403),
                     EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_proto_map_device_status("/api/auth/ext/init", 403),
                     EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_proto_map_device_status("/api/auth/token", 409),
                     EHEM_ERR_STATE);

    /* Unauthenticated device request: the 403 class names no scope. */
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    char *body = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_GET,
                                            "/api/system/status", NULL, NULL,
                                            EHEM_TLS_REQ_DEFAULT, &body),
                     EHEM_ERR_SCOPE_DENIED);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/system/status: HTTP 403 (scope, role or device "
                        "policy)");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The same statuses on an absolute URL — a cloud leg (check-in relay,
 * tls-recover register) — keep the generic 1.x table: 400 / 409 / 413 / 418 /
 * 503 → EHEM_ERR_DEVICE, the message carries no device class.
 * verifies: REQ-API-013 */
static void test_cloud_leg_generic_table(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    size_t i;

    for (i = 0; i < N_DEVICE_ROWS; i++) {
        long st = DEVICE_ROWS[i].status;
        ehem_rc want = (st == 403) ? EHEM_ERR_SCOPE_DENIED :
                       (st == 404) ? EHEM_ERR_NOT_FOUND : EHEM_ERR_DEVICE;
        char expect[128];
        char *body = NULL;
        snprintf(expect, sizeof expect, CLOUD_URL ": HTTP %ld", st);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, st,
                                                      "{\"cloud\":1}"), 0);
        assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_POST, CLOUD_URL,
                                                "{}", NULL,
                                                EHEM_TLS_REQ_VERIFY, &body),
                         want);
        assert_null(body);
        assert_int_equal(ehem_last_error(ctx)->http_status, st);
        assert_string_equal(ehem_last_error(ctx)->message, expect);
        assert_string_equal(ehem_last_error(ctx)->device_payload,
                            "{\"cloud\":1}");
    }
    /* 401 on an unauthenticated cloud leg: AUTH_FAILED, no retry. */
    char *body = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_POST, CLOUD_URL,
                                            "{}", NULL, EHEM_TLS_REQ_VERIFY,
                                            &body),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal((int)fake_transport_request_count(fake),
                     (int)N_DEVICE_ROWS + 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 403 on each of the four clock-checking auth endpoints is the RTC row
 * (EHEM_ERR_DEVICE "device RTC not set"); on the pairing trio, which checks
 * no clock, it is a scope / role refusal (EHEM_ERR_SCOPE_DENIED). Request
 * level — the bindings' recoveries are in test_auth / test_ext / test_init.
 * verifies: REQ-API-013, REQ-AUTH-003 */
static void test_auth_403_rows(void **state)
{
    (void)state;
    static const struct { ehem_http_method m; const char *path; } rtc[] = {
        { EHEM_HTTP_GET,  "/api/auth/token" },
        { EHEM_HTTP_POST, "/api/auth/token" },
        { EHEM_HTTP_GET,  "/api/auth/init" },
        { EHEM_HTTP_POST, "/api/auth/init" },
        { EHEM_HTTP_POST, "/api/auth/ext/request" },
        { EHEM_HTTP_POST, "/api/auth/ext/token" },
    };
    static const char *const pairing[] = {
        "/api/auth/ext/init", "/api/auth/ext/validate", "/api/auth/ext/mac",
    };
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    size_t i;

    for (i = 0; i < sizeof rtc / sizeof rtc[0]; i++) {
        char expect[128];
        char *body = NULL;
        snprintf(expect, sizeof expect, "%s: HTTP 403 (device RTC not set)",
                 rtc[i].path);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL),
                         0);
        assert_int_equal(ehem_proto_request_raw(ctx, rtc[i].m, rtc[i].path,
                                                rtc[i].m == EHEM_HTTP_POST
                                                    ? "{}" : NULL,
                                                NULL, EHEM_TLS_REQ_DEFAULT,
                                                &body),
                         EHEM_ERR_DEVICE);
        assert_int_equal(ehem_last_error(ctx)->http_status, 403);
        assert_string_equal(ehem_last_error(ctx)->message, expect);
    }
    for (i = 0; i < sizeof pairing / sizeof pairing[0]; i++) {
        char *body = NULL;
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL),
                         0);
        assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_POST, pairing[i],
                                                "{}", NULL,
                                                EHEM_TLS_REQ_DEFAULT, &body),
                         EHEM_ERR_SCOPE_DENIED);
        assert_int_equal(ehem_last_error(ctx)->http_status, 403);
        assert_null(strstr(ehem_last_error(ctx)->message, "RTC"));
    }
    /* No check-in, no retry at the request level. */
    assert_int_equal((int)fake_transport_request_count(fake), 9);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A login-challenge 409 under checkin_on_login: the proactive check-in (best
 * effort) meets a 409 too, the challenge 409 surfaces as EHEM_ERR_STATE once —
 * no recovery leg, no loop; the next acquisition does not check in again.
 * verifies: REQ-API-013 */
static void test_checkin_on_login_409_state_once(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_options opts;
    ehem_options_init(&opts);
    opts.checkin_on_login = 1;
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, &opts);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, DEV_SCOPE, &tok),
                     EHEM_ERR_STATE);
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/token");
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "device not initialised, or busy"));

    assert_int_equal(ehem_auth_ensure_token(ctx, DEV_SCOPE, &tok),
                     EHEM_ERR_STATE);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/auth/token");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* ehem_proto_device_answered — how a binding tells the route's own status
 * (a record "<path>: HTTP <status>…") from one met on the way there (the
 * login's): the status, the path and the ": HTTP " separator must all match,
 * so neither a path that is a prefix of the recorded one nor the login's
 * record counts. The auth/ext and logger bindings re-describe a route's
 * status through it (STEP-M14-180 moved it here from two private copies).
 * verifies: REQ-API-013 */
static void test_device_answered(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    char *body = NULL;

    /* The route's own answer (an unauthenticated device GET). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_GET,
                                            "/api/system/status", NULL, NULL,
                                            EHEM_TLS_REQ_DEFAULT, &body),
                     EHEM_ERR_STATE);
    assert_true(ehem_proto_device_answered(ctx, "/api/system/status", 409));
    assert_false(ehem_proto_device_answered(ctx, "/api/system/status", 404));
    assert_false(ehem_proto_device_answered(ctx, "/api/system/statu", 409));
    assert_false(ehem_proto_device_answered(ctx, "/api/system/status/x",
                                            409));
    assert_false(ehem_proto_device_answered(ctx, "/api/system/version", 409));

    /* A 409 of the login (the challenge GET) on the way to DEV_PATH. */
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, DEV_PATH,
                                             NULL, DEV_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_STATE);
    assert_null(root);
    print_message("login 409: %s\n", ehem_last_error(ctx)->message);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_false(ehem_proto_device_answered(ctx, DEV_PATH, 409));
    assert_true(ehem_proto_device_answered(ctx, "/api/auth/token", 409));
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/token");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* The device request limits (REQ-NET-007)                                    */
/* -------------------------------------------------------------------------- */

/* 7301 bytes → ARG with both numbers, http_status 0, nothing sent — not even
 * the login; 7300 bytes are sent.
 * verifies: REQ-NET-007 */
static void test_body_limit_7300(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    char *big = json_body_of(EHEM_DEVICE_JSON_BODY_MAX + 1);
    char *fit = json_body_of(EHEM_DEVICE_JSON_BODY_MAX);
    ehem_json *root = NULL;

    assert_int_equal(EHEM_DEVICE_JSON_BODY_MAX, 7300);
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_POST,
                                             "/api/keymgmt/search", big,
                                             "keymgmt:search",
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_ARG);
    assert_null(root);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/keymgmt/search: request body 7301 B exceeds "
                        "the device limit of 7300 B");

    /* Unauthenticated device requests are bound by it too. */
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_POST,
                                             "/api/auth/ext/request", big,
                                             NULL, EHEM_TLS_REQ_DEFAULT,
                                             &root),
                     EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* 7300 bytes: login + the POST, body sent verbatim. */
    push_login(fake, "fit");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{}"), 0);
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_POST,
                                             "/api/keymgmt/search", fit,
                                             "keymgmt:search",
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    ehem_json_free(root);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_int_equal(fake_transport_request(fake, 2)->body_len, 7300);

    free(big);
    free(fit);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The documented maxima add up past the limit: an ML-DSA-87 verify (4627-byte
 * signature) of a 2048-byte message is ~8.9 KB of JSON → ARG before the
 * login, zero requests (OAS 7732-7734); 798 B of message is the largest that
 * fits (the ehem_mldsa_verify note).
 * verifies: REQ-NET-007 */
static void test_mldsa87_verify_refused_before_login(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    uint8_t *msg = calloc(1, 2048);
    uint8_t *sig = calloc(1, EHEM_MLDSA_SIG_MAX);
    assert_non_null(msg);
    assert_non_null(sig);
    assert_int_equal(EHEM_MLDSA_SIG_MAX, 4627);   /* the ML-DSA-87 size */

    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, msg, 2048, NULL,
                                       0, sig, EHEM_MLDSA_SIG_MAX),
                     EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "exceeds the device limit of 7300 B"));

    /* The boundary the crypto.h note states: 799 B of message → a 7301-B
     * body, refused; 798 B → 7297 B (base64 grows in 4-char steps), sent
     * (login + verify). */
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, msg, 799, NULL,
                                       0, sig, EHEM_MLDSA_SIG_MAX),
                     EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "request body 7301 B exceeds the device limit"));
    push_login(fake, "mldsa");
    /* fw 1.3.x verify reply (REQ-OPS-008; an empty 200 is PROTOCOL now). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"verified\":true}"), 0);
    assert_int_equal(ehem_mldsa_verify(ctx, TEST_KID, NULL, msg, 798, NULL,
                                       0, sig, EHEM_MLDSA_SIG_MAX), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/crypto/pqc/mldsa/verify");
    assert_int_equal(fake_transport_request(fake, 2)->body_len, 7297);

    free(msg);
    free(sig);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A cloud leg (absolute URL) is not a device request: its body is not bound
 * by the device limit.
 * verifies: REQ-NET-007 */
static void test_cloud_leg_body_not_limited(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("https://hem.local", fake, NULL);
    char *big = json_body_of(8000);
    char *body = NULL;

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{}"), 0);
    assert_int_equal(ehem_proto_request_raw(ctx, EHEM_HTTP_POST, CLOUD_URL, big,
                                            NULL, EHEM_TLS_REQ_VERIFY, &body),
                     EHEM_OK);
    free(body);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_int_equal(fake_transport_request(fake, 0)->body_len, 8000);

    free(big);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* On an http:// context /api/keymgmt/ and /api/crypto/ are refused locally
 * (the device would 418 after seeing the bearer); auth / system requests —
 * status, the auth/token login, the wipeout's POST /api/system/config — are
 * still sent (the wipe after the 1.3.1 upgrade, OAS 452-463).
 * verifies: REQ-NET-007 */
static void test_http_context_tls_only_paths(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_at("http://hem.local", fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    static const char tls_detail[] =
        "TLS required: the device serves /api/keymgmt/ and /api/crypto/ only "
        "over https://";

    ehem_key_page *page = NULL;
    assert_int_equal(ehem_key_list(ctx, 0, 0, 0, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, tls_detail));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    const uint8_t msg[1] = { 0x41 };
    ehem_signature *sig = NULL;
    assert_int_equal(ehem_sign(ctx, TEST_KID, "Ed25519", msg, 1, NULL, 0, 0,
                               &sig), EHEM_ERR_ARG);
    assert_null(sig);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "/api/crypto/"));
    assert_non_null(strstr(ehem_last_error(ctx)->message, tls_detail));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* Still sent over http://: status (unauthenticated) … */
    ehem_status_info *st = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{ \"ctx\": 2, \"fls_state\": 0, \"uptime\": 42, \"temp\": 40,"
        "  \"storage\": [] }"), 0);
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_OK);
    ehem_system_status_free(st);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/system/status");

    /* … the login (GET + POST /api/auth/token) and the wipeout's POST. */
    push_login(fake, "wipe");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    assert_int_equal(ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 1)->path, "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, 1)->method, EHEM_HTTP_GET);
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, 2)->method, EHEM_HTTP_POST);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/system/config");
    assert_string_equal((const char *)fake_transport_request(fake, 3)->body,
                        "{\"wipeout\":true}");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_device_table_every_status),
        cmocka_unit_test(test_device_table_function),
        cmocka_unit_test(test_cloud_leg_generic_table),
        cmocka_unit_test(test_auth_403_rows),
        cmocka_unit_test(test_checkin_on_login_409_state_once),
        cmocka_unit_test(test_device_answered),
        cmocka_unit_test(test_body_limit_7300),
        cmocka_unit_test(test_mldsa87_verify_refused_before_login),
        cmocka_unit_test(test_cloud_leg_body_not_limited),
        cmocka_unit_test(test_http_context_tls_only_paths),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

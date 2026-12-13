/*
 * test_confirm.c — mobile confirmation engine (REQ-AUTH-009) against a
 * scripted fake broker + fake device. No real sleeping (poll-interval seam).
 *
 * verifies: REQ-AUTH-009 (begin fires session→request→event/new and nothing
 *           else; poll surfaces pending; approval redeems /ext/token and
 *           seeds the token cache under the REQUESTED scope so a subsequent
 *           binding call performs zero acquisitions; deny →
 *           EHEM_ERR_USER_REJECTED terminal without any /ext/token call;
 *           wait times out with EHEM_ERR_CONFIRM_TIMEOUT after ≥1 poll and
 *           leaves the handle usable; transient poll errors are retryable;
 *           terminal-handle misuse → EHEM_ERR_ARG; cancel is leak-free in
 *           every state (ASan); rev 4: an authreq whose payload segment is
 *           longer than 1024 chars still yields its iat, so the broker-401
 *           drift recovery fires),
 *           REQ-AUTH-013 (an invalid scope through ehem_ext_confirm_begin →
 *           EHEM_ERR_ARG, http_status 0, the value named, no broker or
 *           device leg, no push notice),
 *           REQ-AUTH-007 (ctx_str 0 / 65 and note 0 / 129 bytes through
 *           ehem_ext_confirm_begin → EHEM_ERR_ARG before any leg; 64 / 128
 *           bytes sent),
 *           REQ-AUTH-014 (a two-value scope: one push, the JSON array on
 *           ext/request, one notice with the set string; the approval seeds
 *           one entry serving both members)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "ejwt.h"             /* internal: craft bearer payloads */
#include "proto_auth.h"       /* internal: ensure-token (the seeded set) */
#include "proto_ext.h"        /* internal: poll-interval seam */
#include "transport.h"
#include "fake_transport.h"

#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

/* Push-notice capture (REQ-AUTH-010 confirm_notice hook, STEP-M9-057). */
static char g_notice_scope[400];
static long g_notice_timeout;
static int  g_notice_calls;
static void capture_notice(const char *scope, long timeout_ms, void *arg)
{
    (void)arg;
    snprintf(g_notice_scope, sizeof g_notice_scope, "%s", scope);
    g_notice_timeout = timeout_ms;
    g_notice_calls++;
}

/* Queue the three begin() legs: session GET, device authreq, event/new. */
static void push_begin(ehem_transport *fake)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"eventid\":\"EV-1\"}"), 0);
}

/* Queue an approved event/check + the /ext/token mint with a bearer whose
 * exp claim is far in the future (so the cache entry is fresh). */
static void push_approved(ehem_transport *fake)
{
    char payload[64], seg[128], reply[512];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld}",
                     (long long)9000000000LL);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m,
                                   seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreply\":\"ar.j.w\"}"), 0);
    snprintf(reply, sizeof reply, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply),
                     0);
}

/* verifies: REQ-AUTH-010 — confirm_notice fires exactly once per DELIVERED
 * push with the REQUESTED scope and the effective wait bound; never on a
 * failed begin; NULL default stays silent (every other case in this file). */
static void test_confirm_notice_hook(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.confirm_timeout_ms = 12000;
    opts.confirm_notice = capture_notice;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    g_notice_calls = 0;

    push_begin(fake);
    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:list", NULL,
                                            NULL, &c), EHEM_OK);
    assert_int_equal(g_notice_calls, 1);
    assert_string_equal(g_notice_scope, "keymgmt:list");
    assert_int_equal((int)g_notice_timeout, 12000);
    ehem_ext_confirm_cancel(c);
    c = NULL;

    /* A failed begin (opaque authreq, terminal 401) never notifies. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:gen", NULL,
                                            NULL, &c),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal(g_notice_calls, 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_begin_poll_approved_seeds_cache(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);   /* NEVER logged in — mobile posture */

    push_begin(fake);
    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "system:config",
                                            "my-ctx", "note", &c), EHEM_OK);
    assert_non_null(c);
    assert_int_equal(fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/session");
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/ext/request");
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/event/new");

    /* Pending first. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    ehem_confirm_status status = EHEM_CONFIRM_APPROVED;
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status), EHEM_OK);
    assert_int_equal(status, EHEM_CONFIRM_PENDING);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/event/check/EV-1");

    /* Approved: event/check + /ext/token. */
    push_approved(fake);
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status), EHEM_OK);
    assert_int_equal(status, EHEM_CONFIRM_APPROVED);
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/auth/ext/token");

    /* The bearer is in the cache under the REQUESTED scope: a binding call
     * for that scope performs exactly ONE request — no acquisition. */
    size_t before = fake_transport_request_count(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"devid\":\"d\",\"hostname\":\"h\",\"user\":\"u\"}"), 0);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    ehem_system_config_free(cfg);
    assert_int_equal(fake_transport_request_count(fake), before + 1);
    const char *authz = fake_transport_request_header(fake, before,
                                                      "Authorization");
    assert_non_null(authz);
    assert_memory_equal(authz, "Bearer hdr.", 11);

    /* Terminal handle: further polls are misuse. */
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status), EHEM_ERR_ARG);

    ehem_ext_confirm_cancel(c);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* ehem_ext_confirm_begin with a two-value scope: ONE push — session,
 * ext/request whose `scope` is the JSON array, event/new — announced once
 * with the set string; the approval seeds ONE cache entry under the
 * requested set that serves both members (and the set in the other order)
 * with no request, and a binding for a member sends that bearer. A value
 * outside the set is no hit (this context holds no session → AUTH_EXPIRED,
 * nothing sent).
 * verifies: REQ-AUTH-014, REQ-AUTH-009 */
static void test_begin_set_one_push_serves_members(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.confirm_notice = capture_notice;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);   /* NEVER logged in */
    g_notice_calls = 0;

    push_begin(fake);
    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL,
                                            "keymgmt:list system:config", NULL,
                                            NULL, &c), EHEM_OK);
    assert_int_equal(fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/ext/request");
    assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                        "{\"epk\":\"" B64_32 "\",\"scope\":[\"keymgmt:list\","
                        "\"system:config\"]}");
    assert_int_equal(g_notice_calls, 1);
    assert_string_equal(g_notice_scope, "keymgmt:list system:config");

    push_approved(fake);
    ehem_confirm_status status = EHEM_CONFIRM_PENDING;
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status), EHEM_OK);
    assert_int_equal(status, EHEM_CONFIRM_APPROVED);
    assert_int_equal(fake_transport_request_count(fake), 5);
    ehem_ext_confirm_cancel(c);

    /* One entry, both members (and the set in the other order). */
    {
        const char *t1 = NULL, *t2 = NULL, *t3 = NULL;
        assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t1),
                         EHEM_OK);
        assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &t2),
                         EHEM_OK);
        assert_int_equal(ehem_auth_ensure_token(ctx,
                                                "system:config keymgmt:list",
                                                &t3), EHEM_OK);
        assert_ptr_equal(t1, t2);
        assert_ptr_equal(t2, t3);
        assert_memory_equal(t1, "hdr.", 4);
        assert_int_equal(fake_transport_request_count(fake), 5);
        assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t1),
                         EHEM_ERR_AUTH_EXPIRED);
        assert_int_equal(fake_transport_request_count(fake), 5);
    }

    /* A binding for a member: one request, that bearer, no acquisition. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"hostname\":\"h\",\"user\":\"u\"}"), 0);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    ehem_system_config_free(cfg);
    assert_int_equal(fake_transport_request_count(fake), 6);
    assert_memory_equal(fake_transport_request_header(fake, 5,
                                                      "Authorization"),
                        "Bearer hdr.", 11);
    assert_int_equal(g_notice_calls, 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_denied_is_terminal_without_token_call(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);

    push_begin(fake);
    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:list", NULL,
                                            NULL, &c), EHEM_OK);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"deny\":true}"), 0);
    ehem_confirm_status status;
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status),
                     EHEM_ERR_USER_REJECTED);
    /* begin(3) + one event/check — NO /ext/token call. */
    assert_int_equal(fake_transport_request_count(fake), 4);
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status), EHEM_ERR_ARG);

    ehem_ext_confirm_cancel(c);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_wait_timeout_and_resume(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_ext_test_set_poll_interval(1);   /* 1 ms — no real waiting */

    push_begin(fake);
    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:gen", NULL,
                                            NULL, &c),
                     EHEM_OK);

    /* timeout 2 ms, interval 1 ms → polls at elapsed 0/1/2 = exactly 3. */
    for (int i = 0; i < 3; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202,
                                                      NULL), 0);
    }
    assert_int_equal(ehem_ext_confirm_wait(ctx, c, 2),
                     EHEM_ERR_CONFIRM_TIMEOUT);
    assert_int_equal(fake_transport_request_count(fake), 6);   /* 3 + 3 */

    /* NOT terminal: resuming works, and an approval completes it. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    push_approved(fake);
    assert_int_equal(ehem_ext_confirm_wait(ctx, c, 1000), EHEM_OK);

    /* A timeout shorter than the interval still polls once. */
    ehem_ext_test_set_poll_interval(0);   /* restore default 5 s */
    push_begin(fake);
    ehem_ext_confirm *c2 = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:del", NULL,
                                            NULL, &c2),
                     EHEM_OK);
    size_t before = fake_transport_request_count(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    assert_int_equal(ehem_ext_confirm_wait(ctx, c2, 1),
                     EHEM_ERR_CONFIRM_TIMEOUT);
    /* polls at elapsed 0 and (after a 1 ms step) 1 — the 5 s interval is
     * clamped to the remaining budget, so the wait still takes ~1 ms. */
    assert_int_equal(fake_transport_request_count(fake), before + 2);

    ehem_ext_confirm_cancel(c);
    ehem_ext_confirm_cancel(c2);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Broker clock-drift recovery (REQ-AUTH-009 rev 2): event/new 401 with the
 * authreq's iat far from local time → ONE check-in + full re-fire; without
 * iat evidence the 401 stays a plain failure. */
static void test_begin_drift_recovery(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);

    /* Authreq whose payload carries a far-future iat (drifted device). */
    char payload[64], seg[128], authreq_resp[512];
    int m = snprintf(payload, sizeof payload, "{\"iat\":%lld}",
                     (long long)9000000000LL);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m,
                                   seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(authreq_resp, sizeof authreq_resp,
             "{\"authreq\":\"h.%s.s\",\"epk\":\"" B64_32 "\"}", seg);

    /* First fire: session, authreq(drifted), event/new 401 → check-in legs
     * → second fire: session, authreq, event/new OK. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  authreq_resp), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
        "{\"err\":\"Cannot handle token prior to (iat 9000000000)\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"check\":\"C\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"checked\":\"V\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"status\":\"ok\",\"newcrt\":\"\"}"), 0);
    push_begin(fake);

    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:gen", NULL,
                                            NULL, &c),
                     EHEM_OK);
    assert_non_null(c);
    assert_int_equal(fake_transport_request_count(fake), 9);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 8)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/event/new");
    ehem_ext_confirm_cancel(c);

    /* The formerly-DEAD window (STEP-M9-055, REQ-AUTH-009 rev 3): iat only
     * a few seconds ahead of local — the broker rejects it (zero future
     * tolerance, live-observed at +14 s) and the recovery must now fire. */
    {
        char p2[64], s2[128], resp2[512];
        int m2 = snprintf(p2, sizeof p2, "{\"iat\":%lld}",
                          (long long)time(NULL) + 8);
        size_t sn2 = ehem_b64url_encode((const uint8_t *)p2, (size_t)m2,
                                        s2, sizeof s2);
        assert_int_not_equal(sn2, (size_t)-1);
        snprintf(resp2, sizeof resp2,
                 "{\"authreq\":\"h.%s.s\",\"epk\":\"" B64_32 "\"}", s2);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"epk\":\"" B64_32 "\"}"), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      resp2), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
            "{\"err\":\"Cannot handle token prior to (iat ...)\"}"), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"check\":\"C\"}"), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"checked\":\"V\"}"), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"status\":\"ok\",\"newcrt\":\"\"}"), 0);
        push_begin(fake);
        size_t base = fake_transport_request_count(fake);
        assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:gen", NULL,
                                                NULL, &c), EHEM_OK);
        assert_non_null(c);
        assert_int_equal(fake_transport_request_count(fake), base + 9);
        assert_string_equal(fake_transport_request(fake, base + 3)->path,
                            "/api/system/checkin");
        ehem_ext_confirm_cancel(c);
        c = NULL;
    }

    /* No iat evidence (opaque authreq): a 401 stays terminal, no check-in. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    size_t before = fake_transport_request_count(fake);
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:gen", NULL,
                                            NULL, &c),
                     EHEM_ERR_AUTH_FAILED);
    assert_null(c);
    assert_int_equal(fake_transport_request_count(fake), before + 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The authreq grows with one sealed entry per paired app (up to 8) plus ctx,
 * note and the scope (OAS 9892-9940): with its payload segment past the 1.x
 * peek's 1024 characters the iat is still read, so an event/new 401 with the
 * iat ahead of local now → exactly one check-in and one re-fire of the three
 * legs.
 * verifies: REQ-AUTH-009 */
static void test_begin_drift_recovery_large_authreq(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);

    /* {"iat":<far future>,"scope":{"<pid>":"A<pad>"}} — ~1300 B of JSON. */
    char payload[1400], seg[1900], resp[2048];
    int m = snprintf(payload, sizeof payload,
                     "{\"iat\":%lld,\"scope\":{\"" B64_32 "\":\"A",
                     (long long)9000000000LL);
    assert_true(m > 0);
    memset(payload + m, 'Q', 1200);
    memcpy(payload + m + 1200, "\"}}", 4);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, strlen(payload),
                                   seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    assert_true(sn > 1024);
    snprintf(resp, sizeof resp,
             "{\"authreq\":\"h.%s.s\",\"epk\":\"" B64_32 "\"}", seg);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
        "{\"err\":\"Cannot handle token prior to (iat 9000000000)\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"check\":\"C\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"checked\":\"V\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"status\":\"ok\",\"newcrt\":\"\"}"), 0);
    push_begin(fake);

    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:list", NULL,
                                            NULL, &c), EHEM_OK);
    assert_non_null(c);
    /* 3 legs + 3 check-in legs + 3 re-fired legs; one check-in. */
    assert_int_equal(fake_transport_request_count(fake), 9);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 6)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/session");
    assert_string_equal(fake_transport_request(fake, 7)->path,
                        "/api/auth/ext/request");
    assert_string_equal(fake_transport_request(fake, 8)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/event/new");
    ehem_ext_confirm_cancel(c);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An invalid scope fires no leg at all — no broker session, no device
 * authreq, no push and no notice — and is EHEM_ERR_ARG with http_status 0
 * and the value named. begin takes the list grammar (scope sets,
 * STEP-M14-160): a valid two-value list is one push for the set
 * (test_begin_set_one_push_serves_members); invalid lists are refused.
 * verifies: REQ-AUTH-013 */
static void test_begin_invalid_scope_no_leg(void **state)
{
    static const char *const bad[] = {
        "keymgmt:all", "storage:disk2", "KEYMGMT:LIST", "",
        "keymgmt:list keymgmt:gen keymgmt:list",
        "keymgmt:list storage:disk2", "keymgmt:list  keymgmt:gen",
    };
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.confirm_notice = capture_notice;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    g_notice_calls = 0;

    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char quoted[96];
        ehem_ext_confirm *c = (ehem_ext_confirm *)0x1;
        assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, bad[i], NULL, NULL,
                                                &c), EHEM_ERR_ARG);
        assert_null(c);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        snprintf(quoted, sizeof quoted, "confirm: invalid scope '%s'", bad[i]);
        assert_non_null(strstr(ehem_last_error(ctx)->message, quoted));
    }
    assert_int_equal(fake_transport_request_count(fake), 0);
    assert_int_equal(g_notice_calls, 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* ctx_str 0 / 65 bytes and note 0 / 129 bytes — a device 400 on ext/request
 * (OAS 1318-1326, 1376-1377) — are refused like an invalid scope: before any
 * leg, so no broker session is opened for a request the device would refuse;
 * the limits themselves (64 / 128 bytes) fire the three legs and reach the
 * device body.
 * verifies: REQ-AUTH-007 (the ctx / note byte limits), REQ-AUTH-009 (no leg
 *           for a refused begin) */
static void test_begin_ctx_note_bounds_no_leg(void **state)
{
    char ctx65[66], note129[130];
    (void)state;
    memset(ctx65, 'c', sizeof ctx65 - 1);
    ctx65[sizeof ctx65 - 1] = '\0';
    memset(note129, 'n', sizeof note129 - 1);
    note129[sizeof note129 - 1] = '\0';

    const struct {
        const char *ctx_str;
        const char *note;
        const char *message;
    } rows[] = {
        { ctx65, NULL, "confirm: ctx must be 1..64 bytes (65 given; the "
                       "device answers 400 otherwise)" },
        { "", NULL, "confirm: ctx must be 1..64 bytes (0 given; the device "
                    "answers 400 otherwise)" },
        { NULL, note129, "confirm: note must be 1..128 bytes (129 given; the "
                         "device answers 400 otherwise)" },
        { "ok", "", "confirm: note must be 1..128 bytes (0 given; the device "
                    "answers 400 otherwise)" },
    };
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.confirm_notice = capture_notice;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    g_notice_calls = 0;

    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        ehem_ext_confirm *c = (ehem_ext_confirm *)0x1;
        assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:list",
                                                rows[i].ctx_str, rows[i].note,
                                                &c), EHEM_ERR_ARG);
        assert_null(c);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message, rows[i].message);
    }
    assert_int_equal(fake_transport_request_count(fake), 0);
    assert_int_equal(g_notice_calls, 0);

    /* The limits go out: session, the device authreq carrying both, push. */
    {
        char want[300];
        ehem_ext_confirm *c = NULL;
        ctx65[64] = '\0';                         /* 64 bytes */
        note129[128] = '\0';                      /* 128 bytes */
        push_begin(fake);
        assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:list",
                                                ctx65, note129, &c), EHEM_OK);
        assert_non_null(c);
        assert_int_equal(fake_transport_request_count(fake), 3);
        snprintf(want, sizeof want,
                 "{\"epk\":\"" B64_32 "\",\"scope\":\"keymgmt:list\","
                 "\"ctx\":\"%s\",\"note\":\"%s\"}", ctx65, note129);
        assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                            want);
        assert_int_equal(g_notice_calls, 1);
        ehem_ext_confirm_cancel(c);
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_transient_poll_error_is_retryable(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);

    push_begin(fake);
    ehem_ext_confirm *c = NULL;
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:gen", NULL,
                                            NULL, &c),
                     EHEM_OK);

    /* Broker 500 → error surfaces, handle NOT terminal. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500,
        "{\"e\":1}"), 0);
    ehem_confirm_status status;
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status), EHEM_ERR_DEVICE);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    assert_int_equal(ehem_ext_confirm_poll(ctx, c, &status), EHEM_OK);
    assert_int_equal(status, EHEM_CONFIRM_PENDING);

    /* A failed begin leaves no handle. */
    ehem_ext_confirm *c2 = NULL;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 503, NULL), 0);
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, "keymgmt:gen", NULL,
                                            NULL, &c2),
                     EHEM_ERR_DEVICE);
    assert_null(c2);

    /* Arg contract. */
    assert_int_equal(ehem_ext_confirm_wait(ctx, c, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_ext_confirm_begin(ctx, NULL, NULL, NULL, NULL, &c2),
                     EHEM_ERR_ARG);
    ehem_ext_confirm_cancel(NULL);

    ehem_ext_confirm_cancel(c);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_begin_poll_approved_seeds_cache),
        cmocka_unit_test(test_begin_set_one_push_serves_members),
        cmocka_unit_test(test_denied_is_terminal_without_token_call),
        cmocka_unit_test(test_wait_timeout_and_resume),
        cmocka_unit_test(test_begin_drift_recovery),
        cmocka_unit_test(test_begin_drift_recovery_large_authreq),
        cmocka_unit_test(test_begin_invalid_scope_no_leg),
        cmocka_unit_test(test_begin_ctx_note_bounds_no_leg),
        cmocka_unit_test(test_confirm_notice_hook),
        cmocka_unit_test(test_transient_poll_error_is_retryable),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

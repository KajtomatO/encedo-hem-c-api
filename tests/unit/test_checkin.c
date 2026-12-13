/*
 * test_checkin.c — the check-in binding and the automatic expired-certificate
 * recovery, driven offline through the fake transport.
 *
 * verifies: REQ-SYS-003 (3-leg flow: verbatim body relay, cloud leg forced
 *           verified, device legs relaxed only in-flow, typed result; rev 2:
 *           cert_updated exactly for leg-3 newcrt "OK" — "ERROR" and an
 *           absent newcrt are false —, status values passed through; a 409
 *           on leg 1 or leg 3 → STATE with no further leg, a device 400 /
 *           401 on leg 3 → ARG / AUTH_FAILED, a cloud 409 / 503 on leg 2 →
 *           DEVICE, the reply-less leg 3 of a remote wipe → NETWORK, an
 *           expired cloud certificate on leg 2 → NETWORK with tls_expired
 *           0, the detail naming the leg; Content-Type on legs 2 and 3),
 *           REQ-NET-005 (auto-recovery: expired-only trigger, opt-out,
 *           single fresh-connection retry, recursion guard, original error
 *           preserved on recovery failure, ehem_cert_refreshed; rev 2: a
 *           not-yet-valid certificate is returned unchanged, no check-in;
 *           rev 6: a retry that still meets the expired certificate returns
 *           the original error with the detail for leg-3 newcrt OK / ERROR
 *           / absent, and no recovery sequence ever sends
 *           /api/system/reboot),
 *           REQ-SYS-006 (harvest: newcrt_chain + current_serial from the
 *           leg-2/leg-1 JWT payloads; present, absent, unparseable),
 *           REQ-API-013 (a busy 409 met by the recovery's check-in →
 *           EHEM_ERR_STATE / 409 once, tls_expired kept, no loop)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/system.h"
#include "transport.h"        /* internal: ehem_tls_req_override values */
#include "fake_transport.h"
#include "fixtures/cert_fixture.h"

/* Canned bodies. Leg 3 as firmware 1.3.1 answers it (SystemCheckinReply, OAS
 * 1.3.1 10291-10320): `status` the decoded action, `newcrt` OK / ERROR only
 * when the cloud delivered a certificate. */
static const char CHALLENGE[] = "{\"check\":\"CHALLENGE-BLOB\"}";
static const char VERIFIED[]  = "{\"checked\":\"CLOUD-VERIFIED-BLOB\"}";
static const char CHECKIN_OK[] =
    "{\"status\":\"OK\",\"newcrt\":\"OK\",\"newfws\":\"\","
    "\"ignored_future\":1}";
static const char CHECKIN_CRT_ERROR[] = "{\"status\":\"OK\",\"newcrt\":\"ERROR\"}";
static const char CHECKIN_NO_CRT[]    = "{\"status\":\"OK\"}";
static const char STATUS_MIN[] =
    "{ \"ctx\": 2, \"fls_state\": 0, \"uptime\": 42, \"temp\": 40 }";

/* The device table's 409 class (REQ-API-013), as the request path records
 * it for a device leg. */
#define CLASS_409 \
    "device state: not initialised / already initialised / busy / " \
    "self-test failure / exists / read-only / repository not ready or full"

/* REQ-NET-005 rev 6 (D18): no recovery sequence may reboot the device — not
 * one request of the run goes to the reboot route. */
static void assert_no_reboot(const ehem_transport *fake)
{
    size_t i;
    for (i = 0; i < fake_transport_request_count(fake); i++) {
        const fake_captured_request *r = fake_transport_request(fake, i);
        assert_non_null(r);
        assert_null(strstr(r->path, "/api/system/reboot"));
    }
}

static ehem_ctx *ctx_with(ehem_transport *fake, const ehem_options *extra)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    if (extra != NULL) {
        opts = *extra;
    } else {
        ehem_options_init(&opts);
    }
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

/* --- explicit check-in (REQ-SYS-003) -------------------------------------- */

static void test_checkin_happy_flow(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHECKIN_OK), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_checkin_info *res = NULL;
    assert_int_equal(ehem_system_checkin(ctx, &res), EHEM_OK);
    assert_non_null(res);

    /* Typed result: tolerant parsing, cert_updated derived from newcrt "OK". */
    assert_string_equal(res->status, "OK");
    assert_string_equal(res->newcrt, "OK");
    assert_true(res->cert_updated);
    assert_string_equal(res->newfws, "");  /* present but empty */
    assert_null(res->newuis);              /* absent */

    /* The three legs, in order, with the mandated TLS posture. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    const fake_captured_request *leg1 = fake_transport_request(fake, 0);
    assert_int_equal(leg1->method, EHEM_HTTP_GET);
    assert_string_equal(leg1->path, "/api/system/checkin");
    assert_int_equal(leg1->tls_override, EHEM_TLS_REQ_RELAX);
    assert_null(leg1->body);

    const fake_captured_request *leg2 = fake_transport_request(fake, 1);
    assert_int_equal(leg2->method, EHEM_HTTP_POST);
    assert_string_equal(leg2->path, EHEM_DEFAULT_CHECKIN_URL);   /* absolute URL */
    assert_int_equal(leg2->tls_override, EHEM_TLS_REQ_VERIFY);   /* forced secure */
    assert_non_null(leg2->body);
    assert_string_equal((const char *)leg2->body, CHALLENGE);    /* verbatim relay */
    assert_string_equal(fake_transport_request_header(fake, 1, "Content-Type"),
                        "application/json");

    const fake_captured_request *leg3 = fake_transport_request(fake, 2);
    assert_int_equal(leg3->method, EHEM_HTTP_POST);
    assert_string_equal(leg3->path, "/api/system/checkin");
    assert_int_equal(leg3->tls_override, EHEM_TLS_REQ_RELAX);
    assert_string_equal((const char *)leg3->body, VERIFIED);     /* verbatim relay */
    assert_string_equal(fake_transport_request_header(fake, 2, "Content-Type"),
                        "application/json");

    /* An explicit check-in is not an "automatic" refresh. */
    assert_false(ehem_cert_refreshed(ctx));

    ehem_checkin_result_free(res);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_checkin_custom_cloud_url(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHECKIN_OK), 0);

    ehem_options opts;
    ehem_options_init(&opts);
    opts.checkin_url = "https://cloud.example/checkin";
    ehem_ctx *ctx = ctx_with(fake, &opts);

    ehem_checkin_info *res = NULL;
    assert_int_equal(ehem_system_checkin(ctx, &res), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "https://cloud.example/checkin");

    ehem_checkin_result_free(res);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* REQ-SYS-003 rev 2 (D17): cert_updated is true exactly for leg-3 newcrt
 * "OK"; "ERROR" (refused) and an absent newcrt (the cloud sent none) are
 * false; the status values pass through as the device sends them. */
static void test_checkin_cert_updated_from_newcrt(void **state)
{
    (void)state;
    static const struct {
        const char *leg3;
        const char *status;
        const char *newcrt;    /* NULL = absent */
        bool        cert_updated;
    } cases[] = {
        { "{\"status\":\"OK\",\"newcrt\":\"OK\"}",    "OK",  "OK",    true  },
        { "{\"status\":\"OK\",\"newcrt\":\"ERROR\"}", "OK",  "ERROR", false },
        { "{\"status\":\"OK\"}",                      "OK",  NULL,    false },
        { "{\"status\":\"???\"}",                     "???", NULL,    false },
        { "{\"status\":\"R\",\"newcrt\":\"OK\"}",     "R",   "OK",    true  },
        { "{\"status\":\"L\",\"newcrt\":\"\"}",       "L",   "",      false },
    };
    size_t i;

    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHALLENGE), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, VERIFIED), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      cases[i].leg3), 0);

        ehem_ctx *ctx = ctx_with(fake, NULL);
        ehem_checkin_info *res = NULL;
        assert_int_equal(ehem_system_checkin(ctx, &res), EHEM_OK);
        assert_non_null(res);
        assert_string_equal(res->status, cases[i].status);
        if (cases[i].newcrt == NULL) {
            assert_null(res->newcrt);
        } else {
            assert_string_equal(res->newcrt, cases[i].newcrt);
        }
        assert_int_equal(res->cert_updated, cases[i].cert_updated);
        assert_int_equal((int)fake_transport_request_count(fake), 3);
        assert_no_reboot(fake);   /* an accepted certificate reboots nothing */

        ehem_checkin_result_free(res);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* REQ-SYS-003 rev 2: a failing leg ends the flow — no further leg — with the
 * device table on the device legs (REQ-API-013: 409 → STATE, 400 → ARG, 401
 * → AUTH_FAILED), the generic table on the cloud leg (409 / 503 → DEVICE),
 * the reply's status and body kept, and the detail naming the leg; *out
 * stays NULL. A remote wipe (`W` with trusted_backend on) ends leg 3 with no
 * HTTP reply: the transport's EHEM_ERR_NETWORK. An expired CLOUD certificate
 * on leg 2 is the transport's NETWORK with tls_expired 0 — that flag means
 * the device certificate (ehem.h), and nothing runs a recovery for it. */
static void test_checkin_leg_errors(void **state)
{
    (void)state;
    static const struct {
        int         fail_leg;     /* 1..3 */
        ehem_rc     transport_rc; /* EHEM_OK = an HTTP reply */
        int         tls_expired;  /* 1 = the transport reports an expired peer */
        long        status;
        const char *body;
        ehem_rc     rc;
        const char *message;
    } cases[] = {
        { 1, EHEM_OK, 0, 409, NULL, EHEM_ERR_STATE,
          "system/checkin leg 1 (device challenge): /api/system/checkin: "
          "HTTP 409 (" CLASS_409 ")" },
        { 3, EHEM_OK, 0, 409, NULL, EHEM_ERR_STATE,
          "system/checkin leg 3 (device apply): /api/system/checkin: "
          "HTTP 409 (" CLASS_409 ")" },
        { 3, EHEM_OK, 0, 400, NULL, EHEM_ERR_ARG,
          "system/checkin leg 3 (device apply): /api/system/checkin: "
          "HTTP 400 (rejected input)" },
        { 3, EHEM_OK, 0, 401, NULL, EHEM_ERR_AUTH_FAILED,
          "system/checkin leg 3 (device apply): /api/system/checkin: "
          "HTTP 401 (authentication)" },
        { 2, EHEM_OK, 0, 409, "{\"error\":\"conflict\"}", EHEM_ERR_DEVICE,
          "system/checkin leg 2 (cloud relay): " EHEM_DEFAULT_CHECKIN_URL
          ": HTTP 409" },
        { 2, EHEM_OK, 0, 503, "maintenance", EHEM_ERR_DEVICE,
          "system/checkin leg 2 (cloud relay): " EHEM_DEFAULT_CHECKIN_URL
          ": HTTP 503" },
        { 3, EHEM_ERR_NETWORK, 0, 0, NULL, EHEM_ERR_NETWORK,
          "system/checkin leg 3 (device apply): /api/system/checkin: "
          "connection closed without a reply" },
        { 2, EHEM_ERR_NETWORK, 1, 0, NULL, EHEM_ERR_NETWORK,
          "system/checkin leg 2 (cloud relay): " EHEM_DEFAULT_CHECKIN_URL
          ": certificate has expired" },
    };
    size_t i;

    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        int leg;
        assert_non_null(fake);
        fake_transport_set_detail(fake, cases[i].tls_expired
                                            ? "certificate has expired"
                                            : "connection closed without a reply");
        for (leg = 1; leg < cases[i].fail_leg; leg++) {
            assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                 leg == 1 ? CHALLENGE : VERIFIED), 0);
        }
        if (cases[i].tls_expired) {
            assert_int_equal(fake_transport_push_tls_expired(fake,
                                 cases[i].transport_rc), 0);
        } else {
            assert_int_equal(fake_transport_push_response(fake,
                                 cases[i].transport_rc, cases[i].status,
                                 cases[i].body), 0);
        }
        /* A further leg would get this — it must never be sent. */
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      CHECKIN_OK), 0);

        ehem_ctx *ctx = ctx_with(fake, NULL);
        ehem_checkin_info *res = (ehem_checkin_info *)0x1;
        assert_int_equal(ehem_system_checkin(ctx, &res), cases[i].rc);
        assert_null(res);
        assert_int_equal((int)fake_transport_request_count(fake),
                         cases[i].fail_leg);
        assert_int_equal(ehem_last_error(ctx)->http_status, cases[i].status);
        assert_string_equal(ehem_last_error(ctx)->message, cases[i].message);
        if (cases[i].body == NULL) {
            assert_null(ehem_last_error(ctx)->device_payload);
        } else {
            assert_string_equal(ehem_last_error(ctx)->device_payload,
                                cases[i].body);
        }
        assert_int_equal(ehem_last_error(ctx)->tls_expired, 0);
        assert_false(ehem_cert_refreshed(ctx));

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* --- certificate harvest (REQ-SYS-006) ------------------------------------ */

/* Leg-2 carries a `newcrt` chain and leg-1 a matching `csn`: both are harvested
 * onto the result while the leg-3 relay stays verbatim. */
static void test_checkin_harvests_chain_and_serial(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  EHEM_FX_CHECK_CSN_MATCH), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  EHEM_FX_CHECKED_WITH_NEWCRT), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHECKIN_OK), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_checkin_info *res = NULL;
    assert_int_equal(ehem_system_checkin(ctx, &res), EHEM_OK);
    assert_non_null(res);

    /* Harvested cloud-delivered chain (distinct from the leg-3 status string). */
    assert_non_null(res->newcrt_chain);
    assert_string_equal(res->newcrt_chain, EHEM_FX_LEAF_B64);
    assert_string_equal(res->newcrt, "OK");   /* the leg-3 answer intact */
    /* Device's current serial from the leg-1 `csn`, normalized hex. */
    assert_non_null(res->current_serial);
    assert_string_equal(res->current_serial, EHEM_FX_LEAF_SERIAL);

    /* Leg-3 body relayed verbatim (the cloud's leg-2 response), untouched by the
     * harvest of its payload. */
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        EHEM_FX_CHECKED_WITH_NEWCRT);

    ehem_checkin_result_free(res);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* No `newcrt` claim and no `csn`: the harvested fields are NULL and the check-in
 * still succeeds (tolerant). */
static void test_checkin_harvest_absent(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  EHEM_FX_CHECK_NO_CSN), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  EHEM_FX_CHECKED_NO_NEWCRT), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHECKIN_OK), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_checkin_info *res = NULL;
    assert_int_equal(ehem_system_checkin(ctx, &res), EHEM_OK);
    assert_non_null(res);
    assert_null(res->newcrt_chain);
    assert_null(res->current_serial);

    ehem_checkin_result_free(res);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A leg-2 JWT whose payload segment is undecodable → newcrt_chain NULL, still
 * a successful check-in (harvest never fails the flow). */
static void test_checkin_harvest_unparseable_payload(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  EHEM_FX_CHECK_CSN_OTHER), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  EHEM_FX_CHECKED_BADPAYLOAD), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHECKIN_OK), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_checkin_info *res = NULL;
    assert_int_equal(ehem_system_checkin(ctx, &res), EHEM_OK);
    assert_non_null(res);
    assert_null(res->newcrt_chain);
    /* The leg-1 `csn` still parses even though leg-2's payload did not. */
    assert_non_null(res->current_serial);
    assert_string_equal(res->current_serial, EHEM_FX_OTHER_SERIAL);

    ehem_checkin_result_free(res);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* --- automatic recovery (REQ-NET-005) ------------------------------------- */

static void test_auto_recovery(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* Original request fails "cert expired" → 3 check-in legs → retry OK. */
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHECKIN_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, STATUS_MIN), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_status_info *st = NULL;

    assert_int_equal(ehem_system_status(ctx, &st), EHEM_OK);   /* recovered */
    assert_non_null(st);
    assert_int_equal(st->uptime, 42);
    assert_true(ehem_cert_refreshed(ctx));

    /* Full request sequence. */
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 0)->path, "/api/system/status");
    assert_int_equal(fake_transport_request(fake, 0)->tls_override,
                     EHEM_TLS_REQ_DEFAULT);
    assert_string_equal(fake_transport_request(fake, 1)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 2)->path, EHEM_DEFAULT_CHECKIN_URL);
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/system/checkin");
    /* The retry runs under the normal posture but on a fresh connection. */
    const fake_captured_request *retry = fake_transport_request(fake, 4);
    assert_string_equal(retry->path, "/api/system/status");
    assert_int_equal(retry->tls_override, EHEM_TLS_REQ_DEFAULT);
    assert_true(retry->fresh_connection);
    assert_no_reboot(fake);   /* REQ-NET-005 rev 6 */

    ehem_system_status_free(st);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_auto_recovery_optout(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);

    ehem_options opts;
    ehem_options_init(&opts);
    opts.no_auto_checkin = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);

    ehem_status_info *st = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_ERR_NETWORK);
    assert_null(st);
    assert_int_equal((int)fake_transport_request_count(fake), 1);  /* no extras */
    assert_false(ehem_cert_refreshed(ctx));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Only the expired classification triggers recovery — a generic network/TLS
 * failure does not (REQ-NET-005 trigger scope). */
static void test_non_expired_failure_no_recovery(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(
        fake_transport_push_response(fake, EHEM_ERR_NETWORK, 0, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_status_info *st = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_ERR_NETWORK);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_false(ehem_cert_refreshed(ctx));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* REQ-NET-005 rev 2: a certificate that is NOT YET valid (wolfSSL -150 /
 * OpenSSL 9 — the transport's verdict is "not expired", pinned in
 * test_transport_curl.c) is returned unchanged: the original TLS error and
 * its text, no check-in leg, tls_expired 0. */
static void test_not_yet_valid_no_recovery(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    fake_transport_set_detail(fake,
        "SSL certificate problem: certificate is not yet valid");
    assert_int_equal(
        fake_transport_push_response(fake, EHEM_ERR_NETWORK, 0, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_status_info *st = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_ERR_NETWORK);
    assert_null(st);
    assert_int_equal((int)fake_transport_request_count(fake), 1);  /* no legs */
    assert_false(ehem_cert_refreshed(ctx));
    assert_int_equal(ehem_last_error(ctx)->tls_expired, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "not yet valid"));
    assert_null(strstr(ehem_last_error(ctx)->message, "check-in"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Recovery fails → the ORIGINAL error comes back, detail says why. */
static void test_recovery_failure_reports_original(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    fake_transport_set_detail(fake, "certificate has expired");
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    /* Check-in leg 1 fails outright. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, "boom"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_status_info *st = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_ERR_NETWORK);  /* original */
    assert_null(st);
    assert_false(ehem_cert_refreshed(ctx));
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(ehem_last_error(ctx)->tls_expired, 1);
    /* The whole detail: the check-in's message is copied out before the
     * last-error buffer it lives in is rewritten (no overlapping copy). */
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/system/status: certificate has expired "
                        "(automatic check-in recovery failed: "
                        "/api/system/checkin: HTTP 500)");
    assert_no_reboot(fake);   /* REQ-NET-005 rev 6: a failed check-in */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The recovery's check-in meets a busy device (1.3.1 answers 409 on check-in
 * during a software install or the post-init disk format, OAS 157-166): the
 * outcome is that EHEM_ERR_STATE with the check-in's status — the expired
 * certificate stays reported (tls_expired 1, the TLS detail first) — and
 * nothing loops.
 * verifies: REQ-API-013 */
static void test_recovery_checkin_409_state(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    fake_transport_set_detail(fake, "certificate has expired");
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_status_info *st = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_ERR_STATE);
    assert_null(st);
    assert_false(ehem_cert_refreshed(ctx));
    assert_int_equal((int)fake_transport_request_count(fake), 2);  /* no retry */
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/system/checkin");
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_int_equal(ehem_last_error(ctx)->tls_expired, 1);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/system/status: certificate has expired "
                        "(automatic check-in recovery failed: "
                        "/api/system/checkin: HTTP 409 (device state: not "
                        "initialised / already initialised / busy / "
                        "self-test failure / exists / read-only / repository "
                        "not ready or full))");
    assert_no_reboot(fake);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The check-in completes, the retry still meets the expired certificate:
 * `leg3` is the check-in's leg-3 reply. The ORIGINAL error comes back
 * (EHEM_ERR_NETWORK, tls_expired 1), NO cert_refreshed (the refresh did not
 * take effect), and the detail is exactly `expected` — what the check-in
 * said about the delivered certificate. Five requests, none a reboot. */
static void run_still_expired(const char *leg3, const char *expected)
{
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    fake_transport_set_detail(fake, "certificate has expired");
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, leg3), 0);
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    /* Anything after the retry (a reboot would be the sixth request) gets
     * this — and must never be sent. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_status_info *st = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_ERR_NETWORK);
    assert_null(st);
    assert_false(ehem_cert_refreshed(ctx));   /* not effective — not reported */
    assert_int_equal(ehem_last_error(ctx)->tls_expired, 1);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message, expected);
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/system/status");
    assert_true(fake_transport_request(fake, 4)->fresh_connection);
    assert_no_reboot(fake);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* REQ-NET-005 rev 6 (D18): firmware 1.3.x stores an accepted renewal but
 * serves it only after a reboot (OAS 1.3.1 1949), so the retry still meets
 * the expired certificate — leg-3 newcrt "OK": "reboot required to apply",
 * and the SDK does not reboot. (Firmware 1.2.2 never installed it at all —
 * the 2026-07-15 live finding of REQ-SYS-003.) */
static void test_device_still_serves_old_cert(void **state)
{
    (void)state;
    run_still_expired(CHECKIN_OK,
                      "/api/system/status: certificate has expired; check-in "
                      "completed: the device accepted the renewed certificate; "
                      "reboot required to apply (ehem_system_reboot)");
}

/* Leg-3 newcrt "ERROR": the device refused the delivered certificate. */
static void test_still_expired_cert_refused(void **state)
{
    (void)state;
    run_still_expired(CHECKIN_CRT_ERROR,
                      "/api/system/status: certificate has expired; check-in "
                      "completed, but the device refused the delivered "
                      "certificate");
}

/* No newcrt in leg 3: the cloud delivered no certificate. */
static void test_still_expired_no_cert_delivered(void **state)
{
    (void)state;
    run_still_expired(CHECKIN_NO_CRT,
                      "/api/system/status: certificate has expired; check-in "
                      "completed, but the cloud delivered no certificate");
}

/* A cert-expired failure INSIDE the check-in must not recurse into another
 * check-in (the in_checkin guard) — it fails the recovery, which reports the
 * original error after exactly two sends. */
static void test_recursion_guard(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    ehem_status_info *st = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_ERR_NETWORK);
    /* original attempt + check-in leg 1 only — no runaway loop. */
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_false(ehem_cert_refreshed(ctx));
    assert_no_reboot(fake);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_result_free_null_safe(void **state)
{
    (void)state;
    ehem_checkin_result_free(NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_checkin_happy_flow),
        cmocka_unit_test(test_checkin_custom_cloud_url),
        cmocka_unit_test(test_checkin_cert_updated_from_newcrt),
        cmocka_unit_test(test_checkin_leg_errors),
        cmocka_unit_test(test_checkin_harvests_chain_and_serial),
        cmocka_unit_test(test_checkin_harvest_absent),
        cmocka_unit_test(test_checkin_harvest_unparseable_payload),
        cmocka_unit_test(test_auto_recovery),
        cmocka_unit_test(test_auto_recovery_optout),
        cmocka_unit_test(test_non_expired_failure_no_recovery),
        cmocka_unit_test(test_not_yet_valid_no_recovery),
        cmocka_unit_test(test_recovery_failure_reports_original),
        cmocka_unit_test(test_recovery_checkin_409_state),
        cmocka_unit_test(test_device_still_serves_old_cert),
        cmocka_unit_test(test_still_expired_cert_refused),
        cmocka_unit_test(test_still_expired_no_cert_delivered),
        cmocka_unit_test(test_recursion_guard),
        cmocka_unit_test(test_result_free_null_safe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

/*
 * test_auth.c — the session engine (src/proto_auth.c) driven offline through
 * the fake transport.
 *
 * verifies: REQ-AUTH-001 (challenge→derive→POST sequence, no Authorization on
 *           the challenge GET, eJWT body byte-exact vs the python fixture,
 *           exp = now+lifetime, not capped by challenge.exp (STEP-M2-045),
 *           POST 401 → AUTH_FAILED,
 *           RTC-unset 403 → check-in → retry + opt-out; a standing 403 →
 *           EHEM_ERR_DEVICE "device RTC not set"; challenge 409 → STATE),
 *           REQ-AUTH-002 (scope-keyed cache: same-scope reuse, per-scope
 *           isolation, skew-window + device-shortened exp re-acquisition,
 *           retention-off → AUTH_EXPIRED without network, logout drops the
 *           cache and zeroizes credentials; rev 2: a ~1500-char payload
 *           segment and a 2048-char bearer honoured to their own exp, a
 *           seeded bearer with an unreadable exp expires after 300 s, a login
 *           bearer with an unreadable exp keeps 3600 s),
 *           REQ-AUTH-013 (the scope value and list grammar; an invalid scope
 *           through ehem_auth_ensure_token — passphrase and mobile mode — is
 *           EHEM_ERR_ARG, http_status 0, the value in the detail, zero
 *           requests; a device 400 on the token POST → EHEM_ERR_ARG,
 *           http_status 400, the requested scope named),
 *           REQ-AUTH-003 (authenticated request path: bearer injection, 401
 *           re-acquire+retry on a fresh connection, 403 → SCOPE_DENIED naming
 *           the declared scope, auth×check-in composition; the 2.0 auth rows:
 *           the RTC 403 of GET / POST /api/auth/token → EHEM_ERR_DEVICE "device
 *           RTC not set" with the recovery off, spent, failed or met by a
 *           second 403; the challenge 409 and the token-POST 409 →
 *           EHEM_ERR_STATE with the login detail and no check-in),
 *           REQ-AUTH-004 (clock-drift login recovery: drifted 401 → one
 *           check-in → one full retry; un-drifted 401 stays AUTH_FAILED with
 *           zero check-ins; opt-out; shared one-recovery budget with the
 *           challenge-403 path; a failed recovery check-in keeps
 *           AUTH_FAILED; rev 2: an uptime-clock challenge exp below
 *           1631050000 + 401 → AUTH_FAILED with zero check-in legs, an exp
 *           of exactly 1631050000 still judged by the drift rule),
 *           REQ-API-013 (a busy 409 met by the RTC-403 or the drift
 *           recovery's own check-in → EHEM_ERR_STATE / 409 once, no loop),
 *           REQ-AUTH-005 (checkin_on_login: one proactive check-in before the
 *           first acquisition only; failure non-fatal with breadcrumb),
 *           REQ-AUTH-014 (scope sets: ehem_auth_prefetch of a two-value set
 *           is one challenge GET + one token POST with the array claim, each
 *           member and the set in another order then hit that bearer, a
 *           non-member gets an entry of its own; a covered prefetch sends
 *           nothing, an extended one acquires the full new set; a binding
 *           declaring a two-value set gets one bearer; a 401 drops the set's
 *           entry for every member and re-acquires the dropped set — and
 *           the drop holds when that re-acquisition fails (no later call
 *           resends the rejected bearer); the scoped ehem_auth_invalidate
 *           drops every set covering the value; a member
 *           lookup inside the skew window re-acquires the value alone; the
 *           prefetch argument / grammar / no-session refusals with zero
 *           requests; the RTC 403 of a set login → EHEM_ERR_DEVICE)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "proto_auth.h"       /* internal: ensure-token + the clock seam */
#include "proto_common.h"     /* internal: scoped request path (REQ-AUTH-003) */
#include "ejwt.h"             /* internal: base64url encoder for crafted tokens */
#include "json.h"             /* internal: inspect a scoped response body */
#include "transport.h"        /* internal: ehem_http_method, TLS overrides */
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

/* A scope + path for the authenticated-request-path tests (no real keymgmt
 * binding exists until M3; the scoped call is driven straight through
 * ehem_proto_request_json). */
#define SCOPED_PATH  "/api/keymgmt/list"
#define SCOPED_SCOPE "keymgmt:list"

/* The challenge the fake device serves: the fixture inputs, so the eJWT the
 * login POSTs is byte-identical to EJWT_FX_EXPECT_EJWT when the clock is
 * pinned to EJWT_FX_NOW (challenge.exp = EJWT_FX_CHALLENGE_EXP = 2000000000).
 * NB: that far-future exp doubles as massive device-clock-drift evidence for
 * the REQ-AUTH-004 tests — a 401 after THIS challenge is drift-classified. */
#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

/* The same challenge with a HEALTHY device clock: exp = now + 60 exactly, so
 * there is no drift evidence and a 401 must stay a plain credential failure. */
#define CHALLENGE_JSON_SYNCED \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":1700000060,\"lbl\":\"alice\"}"

/* What the login POST body must serialize to (compact, key order from the
 * builder): the single "auth" field carrying the fixture eJWT. */
#define EXPECT_POST_BODY "{\"auth\":\"" EJWT_FX_EXPECT_EJWT "\"}"

/* Check-in canned bodies (three legs), reused from the check-in suite. */
static const char CI_CHALLENGE[] = "{\"check\":\"CHALLENGE-BLOB\"}";
static const char CI_VERIFIED[]  = "{\"checked\":\"CLOUD-VERIFIED-BLOB\"}";
static const char CI_OK[]        = "{\"status\":\"ok\",\"newcrt\":\"\"}";

/* -------------------------------------------------------------------------- */
/* Test clock                                                                 */
/* -------------------------------------------------------------------------- */

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

/* Cheap PBKDF2 count for tests that don't check derived bytes: a 600k-round
 * login KDF is ~0.5s, and this suite performs ~20 acquisitions. */
#define FAST_KDF_ITERS 1000

/* Per-test env setup: pin the auth clock and default to the cheap KDF count.
 * Every test calls this at its top, so no test depends on another's cleanup of
 * the global seams. The one byte-exact test overrides the KDF count back to the
 * production value. */
static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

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

/* Build a crafted bearer "hdr.<b64url({"exp":N,"k":tag})>.sig": the `exp` claim
 * is what the cache reads back; `tag` distinguishes otherwise-equal tokens so a
 * re-acquisition is observable. */
static void make_token(int64_t token_exp, const char *tag, char *out, size_t cap)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                     (long long)token_exp, tag);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m,
                                   seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(out, cap, "hdr.%s.sig", seg);
}

/* Queue a {"token":"<make_token>"} response. */
static void push_token(ehem_transport *fake, int64_t token_exp, const char *tag)
{
    char tok[256], resp[768];
    make_token(token_exp, tag, tok, sizeof tok);
    snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

/* Assert request `i` carries Authorization: Bearer <the token made from these
 * args> — i.e. the binding sent exactly the token the cache acquired. */
static void assert_bearer(ehem_transport *fake, size_t i,
                          int64_t token_exp, const char *tag)
{
    char tok[256], expect[300];
    make_token(token_exp, tag, tok, sizeof tok);
    snprintf(expect, sizeof expect, "Bearer %s", tok);
    assert_string_equal(fake_transport_request_header(fake, i, "Authorization"),
                        expect);
}

/* Decode the payload segment of an eJWT into a NUL-terminated JSON string. */
static void decode_payload(const char *ejwt, char *buf, size_t buf_cap)
{
    const char *d1 = strchr(ejwt, '.');
    const char *d2;
    uint8_t raw[1024];
    size_t n;
    assert_non_null(d1);
    d2 = strchr(d1 + 1, '.');
    assert_non_null(d2);
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    assert_int_not_equal(n, (size_t)-1);
    assert_true(n < buf_cap);
    memcpy(buf, raw, n);
    buf[n] = '\0';
}

/* The eJWT `scope` claim that login POST `i` carried, as its JSON text —
 * "\"keymgmt:list\"" for one value, "[\"a\",\"b\"]" for a set (the claim is
 * the payload's last member, ejwt.h). */
static void post_scope_claim(ehem_transport *fake, size_t i, char *out,
                             size_t cap)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    const char *q, *s;
    char ejwt[1024], payload[1024];
    size_t len;

    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/auth/token");
    assert_memory_equal(r->body, "{\"auth\":\"", 9);
    q = (const char *)r->body + 9;
    len = strcspn(q, "\"");
    assert_true(len < sizeof ejwt);
    memcpy(ejwt, q, len);
    ejwt[len] = '\0';
    decode_payload(ejwt, payload, sizeof payload);
    s = strstr(payload, "\"scope\":");
    assert_non_null(s);
    s += 8;
    len = strlen(s);
    assert_true(len >= 2 && s[len - 1] == '}');
    len--;
    assert_true(len < cap);
    memcpy(out, s, len);
    out[len] = '\0';
}

/* Assert login POST `i` carried exactly the scope claim `expect_json`. */
static void assert_post_scope(ehem_transport *fake, size_t i,
                              const char *expect_json)
{
    char claim[512];
    post_scope_claim(fake, i, claim, sizeof claim);
    assert_string_equal(claim, expect_json);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-001: login sequence                                               */
/* -------------------------------------------------------------------------- */

static void test_login_full_sequence(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);
    /* This is the byte-exact check against the python fixture, so it must use
     * the real 600 000-round KDF (the fixture was captured with it). */
    ehem_auth_test_set_kdf_iters(600000);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "login");   /* long-lived */

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_non_null(tok);

    /* Exactly two exchanges: the challenge GET then the token POST. */
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    const fake_captured_request *get = fake_transport_request(fake, 0);
    assert_int_equal(get->method, EHEM_HTTP_GET);
    assert_string_equal(get->path, "/api/auth/token");
    assert_int_equal(get->tls_override, EHEM_TLS_REQ_DEFAULT);
    assert_null(get->body);
    /* The challenge GET is unauthenticated — no bearer yet. */
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));

    const fake_captured_request *post = fake_transport_request(fake, 1);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/auth/token");
    assert_non_null(post->body);
    /* The eJWT is byte-for-byte the python-client fixture. */
    assert_string_equal((const char *)post->body, EXPECT_POST_BODY);
    assert_string_equal(fake_transport_request_header(fake, 1, "Content-Type"),
                        "application/json");

    /* exp = now + lifetime = now + 3600 (not capped by challenge.exp). */
    char payload[400];
    decode_payload(EJWT_FX_EXPECT_EJWT, payload, sizeof payload);
    assert_non_null(strstr(payload, "\"iat\":1700000000"));
    assert_non_null(strstr(payload, "\"exp\":1700003600"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The token's exp claim is the requested lifetime (now + 3600), NOT capped by
 * the challenge's short response deadline (STEP-M2-045). */
static void test_login_exp_is_requested_lifetime(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* challenge.exp = now + 10 (a short SUBMIT deadline) must NOT shorten the
     * token; the eJWT exp should still be now + 3600. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\","
        "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":1700000010}"), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "life");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);

    const char *body = (const char *)fake_transport_request(fake, 1)->body;
    /* Pull the eJWT out of {"auth":"<ejwt>"} and inspect its payload. */
    const char *q = strchr(body, ':') + 2;   /* first char of the eJWT */
    char ejwt[600];
    size_t len = strcspn(q, "\"");
    assert_true(len < sizeof ejwt);
    memcpy(ejwt, q, len);
    ejwt[len] = '\0';

    char payload[400];
    decode_payload(ejwt, payload, sizeof payload);
    assert_non_null(strstr(payload, "\"exp\":1700003600"));   /* now + 3600, uncapped */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 401 with an UN-DRIFTED challenge clock (wrong passphrase) fails straight
 * through — REQ-AUTH-004's gate must not spend a check-in on it. The token
 * POST is a secret-bearing request (its reply is the bearer), so the error
 * body is not copied into device_payload (REQ-API-014; 1.3.1 error bodies
 * are empty anyway, OAS 327).
 * verifies: REQ-AUTH-004, REQ-API-014 */
static void test_login_post_401_auth_failed(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON_SYNCED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"bad passphrase\"}"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_FAILED);
    assert_null(tok);
    /* challenge + POST only: no check-in legs without drift evidence. */
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    const ehem_error *err = ehem_last_error(ctx);
    assert_int_equal(err->http_status, 401);
    assert_null(err->device_payload);
    assert_non_null(strstr(err->message, "HTTP 401"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Challenge GET 403 (device RTC unset) → one check-in → retry the challenge. */
static void test_rtc_unset_recovery(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
                     "{\"error\":\"rtc not set\"}"), 0);          /* challenge */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);   /* retry */
    push_token(fake, EJWT_FX_NOW + 100000, "rtc");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_non_null(tok);

    /* challenge(403) + 3 check-in legs + challenge(retry) + token POST = 6. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_string_equal(fake_transport_request(fake, 0)->path, "/api/auth/token");
    assert_string_equal(fake_transport_request(fake, 1)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 2)->path, EHEM_DEFAULT_CHECKIN_URL);
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 4)->path, "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, 4)->method, EHEM_HTTP_GET);
    assert_string_equal(fake_transport_request(fake, 5)->path, "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, 5)->method, EHEM_HTTP_POST);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* With auto check-in disabled, a 403 challenge fails immediately (no legs):
 * the RTC row of the device table, EHEM_ERR_DEVICE "device RTC not set".
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_rtc_unset_optout(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
                     "{\"error\":\"rtc not set\"}"), 0);

    ehem_options opts;
    ehem_options_init(&opts);
    opts.no_auto_checkin = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);

    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_DEVICE);   /* the RTC row, no recovery */
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device RTC not set"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The one recovery check-in runs and the retried challenge still meets 403:
 * EHEM_ERR_DEVICE "device RTC not set", no second check-in.
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_rtc_unset_recovery_still_403(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_DEVICE);
    assert_null(tok);
    /* challenge(403) + 3 check-in legs + challenge(403) = 5, nothing more. */
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 4)->path, "/api/auth/token");
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device RTC not set"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The recovery check-in itself fails: the outcome keeps the table's rc for the
 * 403 (EHEM_ERR_DEVICE) and names both causes.
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_rtc_unset_checkin_fails(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_DEVICE);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device RTC not set"));
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "automatic check-in failed"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 403 on the token POST (trusted_ts on, RTC not set) is the RTC row too:
 * EHEM_ERR_DEVICE, and the POST has no recovery of its own.
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_token_post_403_rtc(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON_SYNCED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_DEVICE);
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(fake_transport_request(fake, 1)->method, EHEM_HTTP_POST);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device RTC not set"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A challenge 409 (not initialised, or busy with a software install / the
 * post-init disk format, OAS 643-646) → EHEM_ERR_STATE with that cause and no
 * check-in leg: a check-in cures neither.
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_challenge_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_STATE);
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "device not initialised, or busy (software install "
                           "/ disk format after init)"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The whole detail of a device check-in leg's 409 (the table's class). */
#define CHECKIN_409_MSG \
    "/api/system/checkin: HTTP 409 (device state: not initialised / already " \
    "initialised / busy / self-test failure / exists / read-only / " \
    "repository not ready or full)"

/* A 409 on the token POST (OAS 716-717: not initialised, then busy) gets the
 * same login detail as the challenge's: EHEM_ERR_STATE, no check-in leg.
 * verifies: REQ-AUTH-003, REQ-API-013 */
static void test_token_post_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON_SYNCED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_STATE);
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(fake_transport_request(fake, 1)->method, EHEM_HTTP_POST);
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/token");
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/token: HTTP 409 (device not initialised, "
                        "or busy (software install / disk format after "
                        "init))");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* RTC unset AND busy (OAS 152-156: the auth handlers check the RTC before
 * the 409; 1.3.1 checks busy on check-in too, OAS 157-166): the challenge
 * 403's recovery check-in meets 409 → EHEM_ERR_STATE with the check-in's
 * status, the RTC cause kept in the detail, and nothing loops.
 * verifies: REQ-API-013, REQ-AUTH-003 */
static void test_rtc_unset_checkin_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_STATE);
    assert_null(tok);
    /* challenge + check-in leg 1 = 2; no retry, no second check-in. */
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/system/checkin");
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/token: HTTP 403 (device RTC not set; "
                        "automatic check-in failed: " CHECKIN_409_MSG ")");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-004: clock-drift login recovery                                   */
/* -------------------------------------------------------------------------- */

/* The drift recovery's check-in meets 409 (the device turned busy after the
 * challenge) → EHEM_ERR_STATE with the check-in's status, the drift cause
 * kept in the detail; no retry, no second check-in.
 * verifies: REQ-API-013 */
static void test_drift_checkin_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_STATE);
    assert_null(tok);
    /* challenge + 401 POST + check-in leg 1 = 3. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/system/checkin");
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/token: HTTP 401 with device clock drift; "
                        "recovery check-in failed: " CHECKIN_409_MSG);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Any other failure of the drift recovery's check-in keeps the login failure
 * as the outcome (REQ-AUTH-004), the check-in's error in the detail. */
static void test_drift_checkin_fails_keeps_auth_failed(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/token: HTTP 401 with device clock drift; "
                        "recovery check-in failed: /api/system/checkin: "
                        "HTTP 500");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Drifted challenge (CHALLENGE_JSON's far-future exp) + POST 401 → one
 * check-in → one full re-login (fresh challenge, fresh POST) → success. */
static void test_drift_401_recovery_success(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"exp in the past\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "drift");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_non_null(tok);

    /* challenge + 401 POST + 3 check-in legs + fresh challenge + POST = 7. */
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_string_equal(fake_transport_request(fake, 1)->path, "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, 1)->method, EHEM_HTTP_POST);
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 4)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 5)->path, "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, 5)->method, EHEM_HTTP_GET);
    assert_string_equal(fake_transport_request(fake, 6)->path, "/api/auth/token");
    assert_int_equal(fake_transport_request(fake, 6)->method, EHEM_HTTP_POST);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Drifted 401, recovery runs, the retry 401s again → AUTH_FAILED, and no
 * second check-in is attempted. */
static void test_drift_401_recovery_still_401(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"exp in the past\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"still bad\"}"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_FAILED);
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Drift recovery honors no_auto_checkin: drifted 401 fails straight through. */
static void test_drift_401_optout(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"exp in the past\"}"), 0);

    ehem_options opts;
    ehem_options_init(&opts);
    opts.no_auto_checkin = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One recovery check-in per ensure-token call, TOTAL: after the drift
 * recovery's check-in, a 403 on the retry's challenge must NOT trigger the
 * RTC-unset recovery a second time — the spent recovery leaves the RTC row,
 * EHEM_ERR_DEVICE "device RTC not set".
 * verifies: REQ-AUTH-003 */
static void test_drift_recovery_budget_composes(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"exp in the past\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
                     "{\"error\":\"rtc not set\"}"), 0);   /* retry challenge */

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_DEVICE);   /* the 403 maps straight out */
    assert_null(tok);
    /* challenge + POST + 3 legs + retry challenge = 6; budget spent, no more. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device RTC not set"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-005: checkin_on_login                                             */
/* -------------------------------------------------------------------------- */

/* The proactive check-in runs exactly once — before the FIRST acquisition,
 * and not again when a later expiry forces a re-acquisition. */
static void test_checkin_on_login_once(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* First ensure: check-in legs, then the login exchange. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 200, "first");   /* short-lived */
    /* Second ensure (after expiry): login exchange ONLY — no more check-ins. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "second");

    ehem_options opts;
    ehem_options_init(&opts);
    opts.checkin_on_login = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_non_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 0)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/auth/token");

    /* Expire the cached token (cache exp = token exp − 60s skew). */
    g_now = EJWT_FX_NOW + 150;
    tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_non_null(tok);
    /* Exactly two more requests (challenge + POST), zero check-in legs. */
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_string_equal(fake_transport_request(fake, 5)->path, "/api/auth/token");
    assert_string_equal(fake_transport_request(fake, 6)->path, "/api/auth/token");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A failing proactive check-in never blocks the login; the failure leaves a
 * breadcrumb in the last-error message while rc stays EHEM_OK. */
static void test_checkin_on_login_failure_nonfatal(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* Check-in leg 1 fails hard; the login exchange then succeeds. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500,
                     "{\"error\":\"boom\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "rescueless");

    ehem_options opts;
    ehem_options_init(&opts);
    opts.checkin_on_login = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_non_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "checkin_on_login"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-002: token cache                                                  */
/* -------------------------------------------------------------------------- */

static void test_cache_same_scope_reuse(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "reuse");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *t1 = NULL, *t2 = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &t1), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* Second call for the same scope → cache hit, no new traffic. */
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &t2), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_string_equal(t1, t2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_cache_per_scope_isolation(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "scopeA");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "scopeB");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *ta = NULL, *tb = NULL;
    char a_copy[768];
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &ta), EHEM_OK);
    snprintf(a_copy, sizeof a_copy, "%s", ta);   /* copy: tb may realloc cache */
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &tb), EHEM_OK);

    /* Two distinct scopes → two acquisitions, two distinct tokens. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_not_equal(a_copy, tb);

    /* First scope still cached (no third acquisition). */
    const char *ta2 = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &ta2), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(ta2, a_copy);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A token whose exp lands inside the 60 s skew is treated as already expired
 * and re-acquired on the next use (no clock advance needed). */
static void test_cache_skew_window_reacquire(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 30, "t1");      /* 30s < 60s skew */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "t2");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *t1 = NULL, *t2 = NULL;
    char first[768];
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &t1), EHEM_OK);
    snprintf(first, sizeof first, "%s", t1);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* Skew makes it stale → re-acquired, a different token comes back. */
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &t2), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_not_equal(first, t2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The cache honors a short device-issued exp over the requested lifetime: a
 * 120 s token is stale at now+90, whereas the 3600 s lifetime would not be. */
static void test_cache_device_shortened_exp(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 120, "short");   /* cache_exp = now+60 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "fresh");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* Advance past the device exp (but well within a 3600 s lifetime). */
    set_now(EJWT_FX_NOW + 90);
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);   /* re-acquired */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Retention disabled: after the passphrase is used once it is scrubbed, so a
 * later cache miss/expiry fails AUTH_EXPIRED with NO network attempt. */
static void test_retention_off_expired_no_network(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 30, "once");   /* stale immediately (skew) */
    /* NOTE: no second challenge/token queued — a re-login attempt would 404. */

    ehem_options opts;
    ehem_options_init(&opts);
    opts.no_credential_retention = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);

    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    /* First acquisition works (passphrase still present), then it is scrubbed. */
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* Stale token + no retained credential → AUTH_EXPIRED, no traffic. */
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* logout drops the cache and zeroizes credentials: a later call fails without
 * network, and a re-login re-arms the session. (ASan/LSan cover zeroization.) */
static void test_logout_drops_cache(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "s1");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    assert_int_equal(ehem_logout(ctx), EHEM_OK);

    /* No credential, no cache → AUTH_EXPIRED with no traffic. */
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A second ehem_login drops the prior scope cache; the next call re-acquires. */
static void test_relogin_resets_cache(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "first");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "second");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *t1 = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &t1), EHEM_OK);
    char first[768];
    snprintf(first, sizeof first, "%s", t1);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* Re-login → cache dropped → next ensure re-acquires. */
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *t2 = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &t2), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_not_equal(first, t2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* Argument validation / degenerate states                                    */
/* -------------------------------------------------------------------------- */

static void test_arg_validation(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    const char *tok = (const char *)0x1;
    assert_int_equal(ehem_login(NULL, "pw"), EHEM_ERR_ARG);
    assert_int_equal(ehem_logout(NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_auth_ensure_token(NULL, SCOPED_SCOPE, &tok),
                     EHEM_ERR_ARG);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake, NULL);

    assert_int_equal(ehem_login(ctx, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_auth_ensure_token(ctx, NULL, &tok), EHEM_ERR_ARG);
    assert_int_equal(ehem_auth_ensure_token(ctx, SCOPED_SCOPE, NULL),
                     EHEM_ERR_ARG);

    /* ensure-token before any login → AUTH_EXPIRED, no traffic. */
    tok = (const char *)0x1;
    assert_int_equal(ehem_auth_ensure_token(ctx, SCOPED_SCOPE, &tok),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* logout on a never-logged-in context is a no-op success. */
    assert_int_equal(ehem_logout(ctx), EHEM_OK);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-003: authenticated request path                                   */
/* -------------------------------------------------------------------------- */

/* A scoped request carries Authorization: Bearer <token>; the unauthenticated
 * login exchange that precedes it does not. */
static void test_scoped_request_sends_bearer(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "sc");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    assert_non_null(root);

    /* login GET + login POST + the scoped GET. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));  /* challenge */
    assert_null(fake_transport_request_header(fake, 1, "Authorization"));  /* token POST */
    assert_string_equal(fake_transport_request(fake, 2)->path, SCOPED_PATH);
    assert_bearer(fake, 2, EJWT_FX_NOW + 100000, "sc");

    ehem_json_free(root);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 401 with a cached token → one re-acquire + one retry → still 401 →
 * EHEM_ERR_AUTH_FAILED. */
static void test_scoped_401_reacquire_then_failed(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "t1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"revoked\"}"), 0);              /* first try  */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);   /* re-acq */
    push_token(fake, EJWT_FX_NOW + 100000, "t2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"still bad\"}"), 0);            /* retry      */

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_AUTH_FAILED);
    assert_null(root);

    /* login(2) + scoped(401) + re-login(2) + scoped-retry(401) = 6, one retry. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_string_equal(fake_transport_request(fake, 2)->path, SCOPED_PATH);
    assert_bearer(fake, 2, EJWT_FX_NOW + 100000, "t1");
    assert_string_equal(fake_transport_request(fake, 5)->path, SCOPED_PATH);
    assert_true(fake_transport_request(fake, 5)->fresh_connection);
    assert_bearer(fake, 5, EJWT_FX_NOW + 100000, "t2");
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 401 then a fresh token succeeds on the single retry. */
static void test_scoped_401_reacquire_then_success(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "t1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"revoked\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "t2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    assert_non_null(root);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_bearer(fake, 5, EJWT_FX_NOW + 100000, "t2");   /* retry used new token */

    ehem_json_free(root);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 403 → EHEM_ERR_SCOPE_DENIED with the device payload and the declared scope
 * named in the detail (1.3.1 error bodies are empty, OAS 327); no retry.
 * verifies: REQ-AUTH-003 */
static void test_scoped_403_scope_denied(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "t1");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
                     "{\"error\":\"scope not granted\"}"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_SCOPE_DENIED);
    assert_null(root);
    /* No auth retry on 403 — just login(2) + the scoped GET. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->device_payload, "scope not granted"));
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "HTTP 403 (scope, role or device policy; declared "
                           "scope '" SCOPED_SCOPE "')"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Composition guard (REQ-AUTH-003 × REQ-NET-005): a scoped request that first
 * hits an expired cert (→ one check-in recovery) and then a 401 (→ one
 * re-acquire retry) runs each recovery exactly once and then succeeds. */
static void test_auth_and_checkin_compose_once_each(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* Initial token acquisition. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "t1");
    /* Scoped send: expired cert → check-in (3 legs). */
    assert_int_equal(fake_transport_push_tls_expired(fake, EHEM_ERR_NETWORK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    /* Cert-recovery resend → 401 → auth re-acquire (2) → retry → 200. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"revoked\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "t2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    assert_non_null(root);
    assert_true(ehem_cert_refreshed(ctx));

    /* login(0,1) scoped(2,expired) checkin(3,4,5) resend(6,401) re-login(7,8)
     * retry(9,200) — 10 total: exactly one check-in and one auth retry. */
    assert_int_equal((int)fake_transport_request_count(fake), 10);
    assert_string_equal(fake_transport_request(fake, 2)->path, SCOPED_PATH);
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 5)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 6)->path, SCOPED_PATH);
    assert_bearer(fake, 6, EJWT_FX_NOW + 100000, "t1");   /* recovery resend, old token */
    assert_string_equal(fake_transport_request(fake, 9)->path, SCOPED_PATH);
    assert_bearer(fake, 9, EJWT_FX_NOW + 100000, "t2");   /* auth retry, new token */

    ehem_json_free(root);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A NULL-scope request through the shared path sends no Authorization and does
 * not auth-retry on 401 (it maps straight through). */
static void test_unscoped_no_bearer_no_retry(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401,
                     "{\"error\":\"nope\"}"), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    /* No login at all: a NULL-scope request never touches the auth layer. */
    ehem_json *root = NULL;
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, "/api/system/status",
                                             NULL, NULL, EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_AUTH_FAILED);   /* 401 mapped, no retry */
    assert_null(root);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The unauthenticated bindings — status, version, check-in — send no
 * Authorization header even on a context holding a cached bearer.
 * verifies: REQ-AUTH-003 */
static void test_unauthenticated_bindings_no_bearer(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "ub");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{ \"ctx\": 2, \"fls_state\": 0, \"uptime\": 42, \"temp\": 40,"
        "  \"storage\": [] }"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"hwv\":\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1\","
        "\"fwk\":\"K\",\"fws\":\"S\",\"blv\":\"B\",\"blk\":\"K\","
        "\"bls\":\"S\",\"uis\":\"u\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, SCOPED_SCOPE, &tok), EHEM_OK);

    ehem_status_info *st = NULL;
    ehem_version_info *ver = NULL;
    ehem_checkin_info *ci = NULL;
    assert_int_equal(ehem_system_status(ctx, &st), EHEM_OK);
    assert_int_equal(ehem_system_version(ctx, &ver), EHEM_OK);
    assert_int_equal(ehem_system_checkin(ctx, &ci), EHEM_OK);
    ehem_system_status_free(st);
    ehem_system_version_free(ver);
    ehem_checkin_result_free(ci);

    /* login (2) + status + version + 3 check-in legs = 7. */
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    for (size_t i = 2; i < 7; i++) {
        assert_null(fake_transport_request_header(fake, i, "Authorization"));
    }
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/system/status");
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/system/version");
    assert_string_equal(fake_transport_request(fake, 4)->path, "/api/system/checkin");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-004 rev 2: an uptime-clock challenge is no drift evidence         */
/* -------------------------------------------------------------------------- */

/* Queue a challenge whose device-side deadline `exp` is the given value. */
static void push_challenge_exp(ehem_transport *fake, int64_t exp)
{
    char json[512];
    snprintf(json, sizeof json,
             "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\","
             "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":%lld,\"lbl\":\"alice\"}",
             (long long)exp);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, json), 0);
}

/* While the RTC is not set (trusted_ts off) the device clock is its uptime:
 * the challenge exp is uptime + 60, e.g. 101 (OAS 9389). By the 1.x test that
 * is an enormous "drift"; it is no evidence (the device accepts every epoch
 * exp by design, OAS 747-749), so a 401 — a wrong passphrase — costs no
 * check-in. The floor is the firmware's own (api_auth.c:480): 1631049999
 * still counts as uptime, 1631050000 is judged by the drift rule.
 * verifies: REQ-AUTH-004 */
static void test_drift_uptime_clock_no_recovery(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    /* exp 101 (uptime 41 s) + POST 401. */
    push_challenge_exp(fake, 101);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    /* exp one below the floor + POST 401. */
    push_challenge_exp(fake, 1631049999);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    /* exp AT the floor: an epoch value far behind local now → the drift
     * rule finds evidence → one check-in + one full retry. */
    push_challenge_exp(fake, 1631050000);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_CHALLENGE), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_VERIFIED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CI_OK), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON_SYNCED), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "floor");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;

    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_FAILED);
    assert_null(tok);
    /* One challenge GET + ONE POST; zero check-in legs. */
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(fake_transport_request(fake, 0)->method, EHEM_HTTP_GET);
    assert_int_equal(fake_transport_request(fake, 1)->method, EHEM_HTTP_POST);
    assert_string_equal(fake_transport_request(fake, 1)->path, "/api/auth/token");
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);

    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_non_null(tok);
    /* challenge + 401 POST + 3 check-in legs + fresh challenge + POST = 7. */
    assert_int_equal((int)fake_transport_request_count(fake), 11);
    assert_string_equal(fake_transport_request(fake, 6)->path, "/api/system/checkin");
    assert_string_equal(fake_transport_request(fake, 8)->path, "/api/system/checkin");
    for (size_t i = 0; i < 6; i++) {
        assert_string_equal(fake_transport_request(fake, i)->path,
                            "/api/auth/token");
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-002 rev 2: payload size and the fallback lifetimes                */
/* -------------------------------------------------------------------------- */

/* Build "hdr.<seg>.sig" whose payload segment is exactly `seg_len` base64url
 * characters (a multiple of 4): {"exp":N,"p":"aaa…"} padded to seg_len*3/4
 * bytes. */
static void make_sized_token(int64_t token_exp, size_t seg_len,
                             char *out, size_t cap)
{
    char payload[2048];
    char seg[2800];
    size_t want = seg_len / 4 * 3;
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"p\":\"",
                     (long long)token_exp);
    size_t pad;

    assert_true(seg_len % 4 == 0);
    assert_true(m > 0 && (size_t)m + 2 <= want && want < sizeof payload);
    pad = want - (size_t)m - 2;
    memset(payload + m, 'a', pad);
    memcpy(payload + (size_t)m + pad, "\"}", 3);
    assert_int_equal(ehem_b64url_encode((const uint8_t *)payload, want,
                                        seg, sizeof seg), seg_len);
    assert_true(4 + seg_len + 4 < cap);
    snprintf(out, cap, "hdr.%s.sig", seg);
}

/* 1.3.1 bearers reach ~1.3 KB (array scope, ctx, org, actx — OAS 240-243)
 * and the device takes up to 2048 chars (OAS 209): a ~1500-char payload
 * segment and a bearer of exactly 2048 chars are cached until THEIR exp
 * (now + 120 → stale at now + 60), not the 3600 s fallback the 1.x decoder's
 * 1024-char buffer fell back to.
 * verifies: REQ-AUTH-002 */
static void test_cache_large_bearer_payload(void **state)
{
    static const size_t seg_lens[] = { 1500, 2040 };   /* 2040 → 2048 chars */
    (void)state;

    for (size_t k = 0; k < sizeof seg_lens / sizeof seg_lens[0]; k++) {
        char tok_big[2900], resp[3000];
        set_now(EJWT_FX_NOW);
        make_sized_token(EJWT_FX_NOW + 120, seg_lens[k], tok_big, sizeof tok_big);
        snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok_big);

        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      CHALLENGE_JSON), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp),
                         0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      CHALLENGE_JSON), 0);
        push_token(fake, EJWT_FX_NOW + 100000, "fresh");

        ehem_ctx *ctx = ctx_with(fake, NULL);
        assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
        const char *tok = NULL;
        assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                         EHEM_OK);
        assert_string_equal(tok, tok_big);
        assert_int_equal((int)strlen(tok), (int)(seg_lens[k] + 8));
        assert_int_equal((int)fake_transport_request_count(fake), 2);

        /* Inside its own exp − skew: a hit. */
        set_now(EJWT_FX_NOW + 59);
        assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                         EHEM_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 2);

        /* At exp − skew: re-acquired (the 3600 s fallback would still hit). */
        set_now(EJWT_FX_NOW + 60);
        assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok),
                         EHEM_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 4);

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* A bearer seeded from outside the passphrase exchange (the confirm engine,
 * ehem_device_init) whose exp cannot be read gets the firmware default of
 * 300 s (OAS 231, 1455-1458), minus the 60 s skew: a hit at +239, gone at
 * +240 — here a context with no credential, so the miss is AUTH_EXPIRED
 * with no traffic. Both an undecodable payload and one without `exp`.
 * verifies: REQ-AUTH-002 */
static void test_seeded_unreadable_exp_300s(void **state)
{
    static const char *const seeded[2] = {
        "hdr.!!!not-base64url!!!.sig",
        NULL,   /* a payload without exp — built below */
    };
    char no_exp[160];
    (void)state;

    {
        static const char claims[] = "{\"sub\":\"QUJD\",\"scope\":\"keymgmt:list\"}";
        char seg[96];
        assert_int_not_equal(ehem_b64url_encode((const uint8_t *)claims,
                                                sizeof claims - 1, seg,
                                                sizeof seg), (size_t)-1);
        snprintf(no_exp, sizeof no_exp, "hdr.%s.sig", seg);
    }

    for (size_t k = 0; k < 2; k++) {
        const char *bearer = (seeded[k] != NULL) ? seeded[k] : no_exp;
        set_now(EJWT_FX_NOW);
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        ehem_ctx *ctx = ctx_with(fake, NULL);   /* never logged in */

        assert_int_equal(ehem_auth_cache_seed(ctx, SCOPED_SCOPE, bearer),
                         EHEM_OK);
        const char *tok = NULL;
        set_now(EJWT_FX_NOW + 239);
        assert_int_equal(ehem_auth_ensure_token(ctx, SCOPED_SCOPE, &tok),
                         EHEM_OK);
        assert_string_equal(tok, bearer);

        set_now(EJWT_FX_NOW + 240);
        assert_int_equal(ehem_auth_ensure_token(ctx, SCOPED_SCOPE, &tok),
                         EHEM_ERR_AUTH_EXPIRED);
        assert_null(tok);
        assert_int_equal((int)fake_transport_request_count(fake), 0);

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* A bearer THIS SDK logged in for keeps the requested lifetime as its
 * fallback: an unreadable exp → now + 3600 − 60 (a hit at +3539, re-acquired
 * at +3540).
 * verifies: REQ-AUTH-002 */
static void test_login_unreadable_exp_keeps_3600s(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                     "{\"token\":\"hdr.@@@opaque@@@.sig\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "second");

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_string_equal(tok, "hdr.@@@opaque@@@.sig");
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    set_now(EJWT_FX_NOW + 3539);
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    set_now(EJWT_FX_NOW + 3540);
    assert_int_equal(ehem_auth_ensure_token(ctx, EJWT_FX_SCOPE, &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-013: the scope grammar                                            */
/* -------------------------------------------------------------------------- */

#define KID32_LOWER "00112233445566778899aabbccddeeff"
#define KID32_UPPER "00112233445566778899AABBCCDDEEFF"

/* verifies: REQ-AUTH-013 (the value grammar) */
static void test_scope_value_grammar(void **state)
{
    static const char *const fixed[] = {
        "auth:ext:pair", "system:config", "system:upgrade", "system:shutdown",
        "logger:get", "logger:del", "keymgmt:list", "keymgmt:search",
        "keymgmt:get", "keymgmt:del", "keymgmt:gen", "keymgmt:upd",
        "keymgmt:imp", "keymgmt:derive",
    };
    static const char *const accepted[] = {
        "keymgmt:use:" KID32_LOWER,
        "keymgmt:use:" KID32_UPPER,
        "keymgmt:use:00112233445566778899AaBbCcDdEeFf",
        "storage:disk0", "storage:disk1",
        "storage:disk1:ro", "storage:disk0:rw",
        "storage:disk0:ro", "storage:disk1:rw",
    };
    static const char *const refused[] = {
        "keymgmt:use:00112233445566778899aabbccddeef",     /* 31 hex */
        "keymgmt:use:00112233445566778899aabbccddeeff0",   /* 33 hex, 45 chars */
        "keymgmt:use:00112233445566778899aabbccddeefg",    /* one non-hex */
        "keymgmt:use:",
        "keymgmt:use",
        "storage:disk2", "storage:disk2:rw",               /* DEBUG builds only */
        "storage:disk1:xx", "storage:disk", "storage:disk1:",
        "storage:disk01", "storage:disk1:RW",
        "keymgmt:all", "KEYMGMT:LIST", "Keymgmt:list",
        "x509:ca", "x509:tls", "x509:cert",                /* x509 scopes */
        "keymgmt:list ", " keymgmt:list", "keymgmt:listx", /* trailing data */
        "keymgmt:list keymgmt:gen",                        /* a list, not a value */
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",    /* 45 chars */
        "",
    };
    (void)state;

    for (size_t i = 0; i < sizeof fixed / sizeof fixed[0]; i++) {
        assert_true(ehem_scope_value_is_valid(fixed[i]));
    }
    assert_int_equal((int)(sizeof fixed / sizeof fixed[0]), 14);
    for (size_t i = 0; i < sizeof accepted / sizeof accepted[0]; i++) {
        assert_true(ehem_scope_value_is_valid(accepted[i]));
    }
    /* keymgmt:use: + 32 hex = 44 chars, the longest valid value. */
    assert_int_equal((int)strlen("keymgmt:use:" KID32_LOWER), EHEM_SCOPE_VALUE_MAX);
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        if (ehem_scope_value_is_valid(refused[i])) {
            fail_msg("accepted invalid scope value '%s'", refused[i]);
        }
    }
    assert_int_equal((int)strlen(refused[1]), 45);
    assert_int_equal((int)strlen(refused[sizeof refused / sizeof refused[0] - 2]), 45);
    assert_false(ehem_scope_value_is_valid(NULL));
}

/* verifies: REQ-AUTH-013 (the list grammar) */
static void test_scope_list_grammar(void **state)
{
    /* Eight distinct values (incl. one storage value), and the longest list:
     * 8 x 44 + 7 = 359 bytes. */
    static const char eight[] =
        "keymgmt:list keymgmt:gen keymgmt:del keymgmt:upd keymgmt:imp "
        "logger:get system:config storage:disk1:rw";
    static const char longest[] =
        "keymgmt:use:00000000000000000000000000000001 "
        "keymgmt:use:00000000000000000000000000000002 "
        "keymgmt:use:00000000000000000000000000000003 "
        "keymgmt:use:00000000000000000000000000000004 "
        "keymgmt:use:00000000000000000000000000000005 "
        "keymgmt:use:00000000000000000000000000000006 "
        "keymgmt:use:00000000000000000000000000000007 "
        "keymgmt:use:00000000000000000000000000000008";
    static const char nine[] =
        "keymgmt:list keymgmt:gen keymgmt:del keymgmt:upd keymgmt:imp "
        "logger:get system:config storage:disk1:rw keymgmt:search";
    static const char *const refused[] = {
        nine,                                             /* nine values */
        "keymgmt:list keymgmt:gen keymgmt:list",          /* duplicate */
        "storage:disk0 storage:disk1:ro",                 /* two storage values */
        "storage:disk0 storage:disk0:rw",
        " keymgmt:list keymgmt:gen",                      /* leading space */
        "keymgmt:list keymgmt:gen ",                      /* trailing space */
        "keymgmt:list  keymgmt:gen",                      /* double space */
        "keymgmt:list\tkeymgmt:gen",                      /* not a space */
        "keymgmt:list storage:disk2",                     /* invalid member */
        "keymgmt:list KEYMGMT:GEN",
        " ",
        "",
    };
    (void)state;

    assert_true(ehem_scope_list_is_valid(eight));
    assert_true(ehem_scope_list_is_valid(longest));
    assert_int_equal((int)strlen(longest), 8 * 44 + 7);
    assert_true(ehem_scope_list_is_valid("keymgmt:list"));          /* one value */
    assert_true(ehem_scope_list_is_valid("keymgmt:list keymgmt:search"));
    assert_true(ehem_scope_list_is_valid("storage:disk0 keymgmt:list"));
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        if (ehem_scope_list_is_valid(refused[i])) {
            fail_msg("accepted invalid scope list '%s'", refused[i]);
        }
    }
    assert_false(ehem_scope_list_is_valid(NULL));
}

/* An invalid scope through the token chokepoint — the path of every
 * authenticated binding — is EHEM_ERR_ARG with http_status 0 and the value in
 * the detail, before the cache, a check-in or any request: in passphrase mode
 * (no challenge GET) and in mobile mode (no broker leg). The chokepoint takes
 * the list grammar (scope sets, STEP-M14-160): a valid two-value list is no
 * longer refused here (test_set_binding_one_acquisition), the invalid lists
 * are — each detail naming the scope and, for a list, the offending value.
 * verifies: REQ-AUTH-013 */
static void test_ensure_token_invalid_scope_no_io(void **state)
{
    static const char *const bad[] = {
        "keymgmt:all", "KEYMGMT:LIST", "storage:disk2",
        "keymgmt:use:00112233445566778899aabbccddeef",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "x509:ca", "",
        /* invalid lists */
        "keymgmt:list keymgmt:gen keymgmt:list",
        "storage:disk0 storage:disk1:ro",
        "keymgmt:list  keymgmt:gen", "keymgmt:list KEYMGMT:GEN",
    };
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_options opts;
    ehem_options_init(&opts);
    opts.checkin_on_login = 1;   /* not even the proactive check-in runs */
    ehem_ctx *ctx = ctx_with(fake, &opts);

    for (int mode = 0; mode < 2; mode++) {
        if (mode == 0) {
            assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
        } else {
            assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);
        }
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            char quoted[96];
            const char *tok = (const char *)0x1;
            assert_int_equal(ehem_auth_ensure_token(ctx, bad[i], &tok),
                             EHEM_ERR_ARG);
            assert_null(tok);
            assert_int_equal(ehem_last_error(ctx)->http_status, 0);
            snprintf(quoted, sizeof quoted, "invalid scope '%s'", bad[i]);
            if (strstr(ehem_last_error(ctx)->message, quoted) == NULL) {
                fail_msg("detail does not name the value: %s",
                         ehem_last_error(ctx)->message);
            }
            assert_int_equal((int)fake_transport_request_count(fake), 0);
        }
    }

    /* A long invalid value is cut in the detail, the explanation kept. */
    {
        char longv[300];
        const char *tok = NULL;
        memset(longv, 'k', sizeof longv - 1);
        longv[sizeof longv - 1] = '\0';
        assert_int_equal(ehem_auth_ensure_token(ctx, longv, &tok), EHEM_ERR_ARG);
        assert_non_null(strstr(ehem_last_error(ctx)->message, "...'"));
        assert_non_null(strstr(ehem_last_error(ctx)->message,
                               "storage:disk<0|1>[:ro|:rw]"));
    }
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A device 400 on the token POST — after the JWT checks the scope is its only
 * cause (OAS 812-817): a target whose rules are narrower than the client
 * check — is the table's EHEM_ERR_ARG with http_status 400 and the requested
 * scope named; no check-in, no retry.
 * verifies: REQ-AUTH-013 */
static void test_token_post_400_names_scope(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "storage:disk1:rw", &tok),
                     EHEM_ERR_ARG);
    assert_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(fake_transport_request(fake, 1)->method, EHEM_HTTP_POST);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "/api/auth/token: HTTP 400 (device refused the "
                        "requested scope 'storage:disk1:rw')");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* REQ-AUTH-014: scope sets and ehem_auth_prefetch                            */
/* -------------------------------------------------------------------------- */

#define SET_LG     "keymgmt:list keymgmt:gen"
#define SET_LG_ARR "[\"keymgmt:list\",\"keymgmt:gen\"]"

/* ehem_auth_prefetch of a two-value set: ONE challenge GET + ONE token POST
 * whose eJWT scope claim is the JSON array; afterwards each member, and the
 * set in the other order, is a cache hit with that bearer (zero requests),
 * and a binding for a member sends it; a non-member (keymgmt:del) acquires
 * an entry of its own (a string claim) and the set entry keeps serving its
 * members.
 * verifies: REQ-AUTH-014, REQ-AUTH-002 */
static void test_prefetch_set_one_login(void **state)
{
    const char *t = NULL;
    char set_tok[256], del_tok[256];
    ehem_json *root = NULL;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "set");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "del");
    make_token(EJWT_FX_NOW + 100000, "set", set_tok, sizeof set_tok);
    make_token(EJWT_FX_NOW + 100000, "del", del_tok, sizeof del_tok);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(fake_transport_request(fake, 0)->method, EHEM_HTTP_GET);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    assert_post_scope(fake, 1, SET_LG_ARR);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t), EHEM_OK);
    assert_string_equal(t, set_tok);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t), EHEM_OK);
    assert_string_equal(t, set_tok);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen keymgmt:list",
                                            &t), EHEM_OK);
    assert_string_equal(t, set_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* A binding for a member sends that bearer, with no acquisition. */
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    ehem_json_free(root);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path, SCOPED_PATH);
    assert_bearer(fake, 2, EJWT_FX_NOW + 100000, "set");

    /* A non-member: an entry of its own, one value → the string claim. */
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:del", &t), EHEM_OK);
    assert_string_equal(t, del_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_post_scope(fake, 4, "\"keymgmt:del\"");

    /* ...and the set entry still serves its members. */
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t), EHEM_OK);
    assert_string_equal(t, set_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A second prefetch of a covered set — in the other order, or a subset —
 * sends nothing; one that adds a value acquires the FULL new set in one
 * exchange (the values already cached included), and the newest entry then
 * serves the members.
 * verifies: REQ-AUTH-014 */
static void test_prefetch_covered_and_extended(void **state)
{
    const char *t = NULL;
    char lgd_tok[256];
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "lg");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "lgd");
    make_token(EJWT_FX_NOW + 100000, "lgd", lgd_tok, sizeof lgd_tok);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:gen keymgmt:list"),
                     EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:gen"), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:list keymgmt:gen "
                                             "keymgmt:del"), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_post_scope(fake, 3,
                      "[\"keymgmt:list\",\"keymgmt:gen\",\"keymgmt:del\"]");

    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:del", &t), EHEM_OK);
    assert_string_equal(t, lgd_tok);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t), EHEM_OK);
    assert_string_equal(t, lgd_tok);   /* the newest covering entry */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

#define KID_A "00112233445566778899aabbccddeeff"
#define KID_B "ffeeddccbbaa99887766554433221100"
#define SET_AB "keymgmt:use:" KID_A " keymgmt:use:" KID_B
#define SET_BA "keymgmt:use:" KID_B " keymgmt:use:" KID_A
#define XWING_PATH "/api/crypto/xwing/encaps"

/* A binding that declares a two-value set (X-Wing / HPKE with ext_kid
 * through the internal space-separated form of ehem_proto_request_json)
 * obtains ONE bearer for the set in one acquisition — the eJWT claim the
 * array of both values in the declared order — and sends it; each member
 * alone is then a hit, and a later call declaring the set in the other order
 * reuses the bearer (its 403 names the declared set).
 * verifies: REQ-AUTH-003, REQ-AUTH-014 */
static void test_set_binding_one_acquisition(void **state)
{
    const char *t = NULL;
    char ab_tok[256];
    ehem_json *root = NULL;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "ab");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL),
                     0);
    make_token(EJWT_FX_NOW + 100000, "ab", ab_tok, sizeof ab_tok);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_POST, XWING_PATH,
                                             "{\"kid\":\"" KID_A "\"}", SET_AB,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    ehem_json_free(root);
    root = NULL;
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_post_scope(fake, 1, "[\"keymgmt:use:" KID_A "\",\"keymgmt:use:"
                               KID_B "\"]");
    assert_string_equal(fake_transport_request(fake, 2)->path, XWING_PATH);
    assert_bearer(fake, 2, EJWT_FX_NOW + 100000, "ab");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:use:" KID_B, &t),
                     EHEM_OK);
    assert_string_equal(t, ab_tok);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:use:" KID_A, &t),
                     EHEM_OK);
    assert_string_equal(t, ab_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_POST, XWING_PATH,
                                             "{\"kid\":\"" KID_B "\"}", SET_BA,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_SCOPE_DENIED);
    assert_null(root);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_bearer(fake, 3, EJWT_FX_NOW + 100000, "ab");
    assert_string_equal(ehem_last_error(ctx)->message,
                        XWING_PATH ": HTTP 403 (scope, role or device policy; "
                        "declared scope '" SET_BA "')");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A 401 on a request sent with the set's bearer drops the entry for EVERY
 * member and re-acquires the dropped set once — the re-login's eJWT claim is
 * the set's array, not the declared value — and the single retry (fresh
 * connection) carries the new bearer; afterwards both members are hits on
 * the new bearer with no further acquisition.
 * verifies: REQ-AUTH-003, REQ-AUTH-014 */
static void test_set_401_reacquires_dropped_set(void **state)
{
    const char *t = NULL;
    char new_tok[256];
    ehem_json *root = NULL;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "old");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "new");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    make_token(EJWT_FX_NOW + 100000, "new", new_tok, sizeof new_tok);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);

    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    ehem_json_free(root);
    /* prefetch(2) + GET(401) + re-login(2) + retry(200) = 6. */
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_bearer(fake, 2, EJWT_FX_NOW + 100000, "old");
    assert_int_equal(fake_transport_request(fake, 3)->method, EHEM_HTTP_GET);
    assert_post_scope(fake, 4, SET_LG_ARR);   /* the dropped set, whole */
    assert_string_equal(fake_transport_request(fake, 5)->path, SCOPED_PATH);
    assert_true(fake_transport_request(fake, 5)->fresh_connection);
    assert_bearer(fake, 5, EJWT_FX_NOW + 100000, "new");

    /* The old bearer is gone for every member; the other member is a hit on
     * the new one. */
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t), EHEM_OK);
    assert_string_equal(t, new_tok);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t), EHEM_OK);
    assert_string_equal(t, new_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The 401 drop does not depend on the re-acquisition succeeding: when it
 * fails, the rejected set bearer is still gone for EVERY member, so no later
 * call resends it. Retention off — the passphrase was scrubbed by the
 * prefetch, the re-acquisition is AUTH_EXPIRED with no request, and the
 * other member, the set and a binding for the other member are then
 * AUTH_EXPIRED with no request either. Retention on, the re-login's
 * challenge GET answered 500 — the other member's binding then runs a fresh
 * login of its own (the string claim) and sends the new bearer, never the
 * rejected one.
 * verifies: REQ-AUTH-003, REQ-AUTH-014 */
static void test_set_401_failed_reacquire_drops_every_member(void **state)
{
    const char *t = NULL;
    ehem_json *root = NULL;
    ehem_options opts;
    (void)state;
    set_now(EJWT_FX_NOW);

    /* Leg 1: retention off. */
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "old");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL),
                     0);
    ehem_options_init(&opts);
    opts.no_credential_retention = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);

    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_null(root);
    /* prefetch(2) + GET(401); the re-acquisition sent nothing. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_bearer(fake, 2, EJWT_FX_NOW + 100000, "old");

    t = (const char *)0x1;
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_null(t);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, "keymgmt:gen",
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_null(root);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Leg 2: retention on, the re-login fails at its challenge. */
    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "old");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "fresh");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);

    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, SCOPED_SCOPE,
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_ERR_DEVICE);
    assert_null(root);
    /* prefetch(2) + GET(401) + the re-login's challenge GET (500). */
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_int_equal(fake_transport_request(fake, 3)->method, EHEM_HTTP_GET);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/auth/token");

    assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET, SCOPED_PATH,
                                             NULL, "keymgmt:gen",
                                             EHEM_TLS_REQ_DEFAULT, &root),
                     EHEM_OK);
    ehem_json_free(root);
    /* + a login of its own (GET, POST with the string claim) + the call. */
    assert_int_equal((int)fake_transport_request_count(fake), 7);
    assert_post_scope(fake, 5, "\"keymgmt:gen\"");
    assert_bearer(fake, 6, EJWT_FX_NOW + 100000, "fresh");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* ehem_auth_invalidate with a scope drops EVERY entry whose set contains
 * every value of it — all the members of those sets at once — and keeps the
 * others; a value no entry covers drops nothing; NULL ctx is a no-op.
 * verifies: REQ-AUTH-014 */
static void test_invalidate_scoped_drops_covering_sets(void **state)
{
    const char *t = NULL;
    char lg_tok[256], gs_tok[256], del_tok[256], l2_tok[256], s2_tok[256];
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    static const char *const tags[] = { "lg", "gs", "del", "l2", "s2" };
    for (size_t i = 0; i < sizeof tags / sizeof tags[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      CHALLENGE_JSON), 0);
        push_token(fake, EJWT_FX_NOW + 100000, tags[i]);
    }
    make_token(EJWT_FX_NOW + 100000, "lg", lg_tok, sizeof lg_tok);
    make_token(EJWT_FX_NOW + 100000, "gs", gs_tok, sizeof gs_tok);
    make_token(EJWT_FX_NOW + 100000, "del", del_tok, sizeof del_tok);
    make_token(EJWT_FX_NOW + 100000, "l2", l2_tok, sizeof l2_tok);
    make_token(EJWT_FX_NOW + 100000, "s2", s2_tok, sizeof s2_tok);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:gen keymgmt:search"),
                     EHEM_OK);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:del", &t), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 6);

    ehem_auth_invalidate(NULL, "keymgmt:gen");              /* no-op */
    ehem_auth_invalidate(ctx, "keymgmt:gen keymgmt:del");   /* none covers */
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t), EHEM_OK);
    assert_string_equal(t, lg_tok);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t), EHEM_OK);
    assert_string_equal(t, gs_tok);                         /* the newest */
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:del", &t), EHEM_OK);
    assert_string_equal(t, del_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 6);

    /* keymgmt:gen is in both sets: both entries go, keymgmt:del stays. */
    ehem_auth_invalidate(ctx, "keymgmt:gen");
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:del", &t), EHEM_OK);
    assert_string_equal(t, del_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t), EHEM_OK);
    assert_string_equal(t, l2_tok);
    assert_post_scope(fake, 7, "\"keymgmt:list\"");
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:search", &t),
                     EHEM_OK);
    assert_string_equal(t, s2_tok);
    assert_post_scope(fake, 9, "\"keymgmt:search\"");
    assert_int_equal((int)fake_transport_request_count(fake), 10);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Once the set's entry is inside the skew window (its bearer's exp minus
 * 60 s), a member lookup is the Lookup rule's miss: ONE acquisition for the
 * looked-up value alone (a string claim), not the set — crafted bearer
 * payloads, pinned clock.
 * verifies: REQ-AUTH-014, REQ-AUTH-002 */
static void test_set_skew_window_member_reacquires(void **state)
{
    const char *t = NULL;
    char set_tok[256], gen_tok[256];
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 120, "set");      /* cache exp = now + 60 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "gen");
    make_token(EJWT_FX_NOW + 120, "set", set_tok, sizeof set_tok);
    make_token(EJWT_FX_NOW + 100000, "gen", gen_tok, sizeof gen_tok);

    ehem_ctx *ctx = ctx_with(fake, NULL);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    set_now(EJWT_FX_NOW + 59);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t), EHEM_OK);
    assert_string_equal(t, set_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    set_now(EJWT_FX_NOW + 60);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:gen", &t), EHEM_OK);
    assert_string_equal(t, gen_tok);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_post_scope(fake, 3, "\"keymgmt:gen\"");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The prefetch entry point: a NULL ctx, a NULL / "" scopes and every list
 * fault — nine values, a duplicate, two storage values (also in a list
 * longer than the 48 quoted characters), an invalid member, a leading /
 * trailing / double space — are EHEM_ERR_ARG, http_status 0, the whole
 * detail asserted (it names the ninth, the repeated, the second storage and
 * the invalid value; the spacing rule), in passphrase and mobile mode, zero
 * requests (not even the proactive check-in); a context with no session is
 * EHEM_ERR_AUTH_EXPIRED with zero requests; with the passphrase scrubbed
 * (no_credential_retention) a covered set is EHEM_OK and an uncovered one
 * AUTH_EXPIRED, both with no request.
 * verifies: REQ-AUTH-014, REQ-AUTH-013 (the ehem_auth_prefetch entry point) */
static void test_prefetch_arg_and_no_session(void **state)
{
    static const char nine[] =
        "keymgmt:list keymgmt:gen keymgmt:del keymgmt:upd keymgmt:imp "
        "logger:get system:config storage:disk1:rw keymgmt:search";
    static const char value_rule[] =
        "a fixed name such as keymgmt:list, keymgmt:use:<32 hex> or "
        "storage:disk<0|1>[:ro|:rw] (at most 44 chars)";
    static const char spacing[] =
        "values are separated by exactly one space (no leading, trailing or "
        "double space)";
    /* Longer than the 48 quoted characters: the detail still names the
     * second storage value, which lies past the cut. */
    static const char long_storage[] =
        "keymgmt:use:00112233445566778899aabbccddeeff storage:disk0 "
        "storage:disk1";
    struct { const char *scopes; const char *why; } cases[] = {
        { NULL, NULL },
        { "", NULL },
        { nine, "value 'keymgmt:search' is a ninth value (at most 8)" },
        { "keymgmt:list keymgmt:gen keymgmt:list",
          "value 'keymgmt:list' appears twice" },
        { "storage:disk0 storage:disk1:ro",
          "value 'storage:disk1:ro' is a second storage:* value (one disk "
          "per token)" },
        { long_storage,
          "value 'storage:disk1' is a second storage:* value (one disk per "
          "token)" },
        { "keymgmt:list KEYMGMT:GEN", NULL },
        { " keymgmt:list", spacing },
        { "keymgmt:list ", spacing },
        { "keymgmt:list  keymgmt:gen", spacing },
    };
    char want[300];
    (void)state;
    set_now(EJWT_FX_NOW);

    assert_int_equal(ehem_auth_prefetch(NULL, SET_LG), EHEM_ERR_ARG);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_options opts;
    ehem_options_init(&opts);
    opts.checkin_on_login = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);

    for (int mode = 0; mode < 2; mode++) {
        if (mode == 0) {
            assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
        } else {
            assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);
        }
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            const char *s = cases[i].scopes;
            assert_int_equal(ehem_auth_prefetch(ctx, s), EHEM_ERR_ARG);
            assert_int_equal(ehem_last_error(ctx)->http_status, 0);
            if (s == NULL || s[0] == '\0') {
                snprintf(want, sizeof want, "prefetch: invalid scope '%s' - "
                         "expected 1..8 values separated by single spaces, "
                         "each %s", s == NULL ? "(null)" : "", value_rule);
            } else if (strlen(s) > 48) {
                snprintf(want, sizeof want, "prefetch: invalid scope "
                         "'%.48s...' - %s", s, cases[i].why);
            } else if (cases[i].why == NULL) {
                snprintf(want, sizeof want, "prefetch: invalid scope '%s' - "
                         "value 'KEYMGMT:GEN' is not %s", s, value_rule);
            } else {
                snprintf(want, sizeof want, "prefetch: invalid scope '%s' - "
                         "%s", s, cases[i].why);
            }
            assert_string_equal(ehem_last_error(ctx)->message, want);
        }
    }
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* No session: never logged in, and after a logout. */
    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    {
        ehem_ctx *fresh = ctx_with(fake, NULL);
        assert_int_equal(ehem_auth_prefetch(fresh, SET_LG),
                         EHEM_ERR_AUTH_EXPIRED);
        ehem_ctx_destroy(fresh);
    }
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);

    /* Retention off: the first prefetch logs in, then the passphrase is
     * gone — a covered set is still EHEM_OK, an uncovered one AUTH_EXPIRED,
     * neither sends anything. */
    ehem_options_init(&opts);
    opts.no_credential_retention = 1;
    ctx = ctx_with(fake, &opts);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    push_token(fake, EJWT_FX_NOW + 100000, "once");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:gen keymgmt:list"),
                     EHEM_OK);
    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:del"),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The RTC-403 rule of STEP-M14-030 holds for a set login: a challenge 403
 * with no_auto_checkin, and a token-POST 403 (its eJWT the set's array), are
 * EHEM_ERR_DEVICE "device RTC not set", http_status 403 — no entry cached.
 * verifies: REQ-AUTH-003, REQ-AUTH-014 */
static void test_set_login_rtc_403_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON_SYNCED), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL),
                     0);

    ehem_options opts;
    ehem_options_init(&opts);
    opts.no_auto_checkin = 1;
    ehem_ctx *ctx = ctx_with(fake, &opts);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);

    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_ERR_DEVICE);
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device RTC not set"));

    assert_int_equal(ehem_auth_prefetch(ctx, SET_LG), EHEM_ERR_DEVICE);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_post_scope(fake, 2, SET_LG_ARR);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "device RTC not set"));
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_login_full_sequence),
        cmocka_unit_test(test_login_exp_is_requested_lifetime),
        cmocka_unit_test(test_login_post_401_auth_failed),
        cmocka_unit_test(test_rtc_unset_recovery),
        cmocka_unit_test(test_rtc_unset_optout),
        cmocka_unit_test(test_rtc_unset_recovery_still_403),
        cmocka_unit_test(test_rtc_unset_checkin_fails),
        cmocka_unit_test(test_token_post_403_rtc),
        cmocka_unit_test(test_challenge_409_state),
        cmocka_unit_test(test_token_post_409_state),
        cmocka_unit_test(test_rtc_unset_checkin_409_state),
        /* REQ-AUTH-004: clock-drift login recovery. */
        cmocka_unit_test(test_drift_401_recovery_success),
        cmocka_unit_test(test_drift_401_recovery_still_401),
        cmocka_unit_test(test_drift_401_optout),
        cmocka_unit_test(test_drift_recovery_budget_composes),
        cmocka_unit_test(test_drift_checkin_409_state),
        cmocka_unit_test(test_drift_checkin_fails_keeps_auth_failed),
        cmocka_unit_test(test_drift_uptime_clock_no_recovery),
        /* REQ-AUTH-005: checkin_on_login. */
        cmocka_unit_test(test_checkin_on_login_once),
        cmocka_unit_test(test_checkin_on_login_failure_nonfatal),
        cmocka_unit_test(test_cache_same_scope_reuse),
        cmocka_unit_test(test_cache_per_scope_isolation),
        cmocka_unit_test(test_cache_skew_window_reacquire),
        cmocka_unit_test(test_cache_device_shortened_exp),
        cmocka_unit_test(test_retention_off_expired_no_network),
        cmocka_unit_test(test_logout_drops_cache),
        cmocka_unit_test(test_relogin_resets_cache),
        cmocka_unit_test(test_cache_large_bearer_payload),
        cmocka_unit_test(test_seeded_unreadable_exp_300s),
        cmocka_unit_test(test_login_unreadable_exp_keeps_3600s),
        cmocka_unit_test(test_arg_validation),
        /* REQ-AUTH-013: the scope grammar. */
        cmocka_unit_test(test_scope_value_grammar),
        cmocka_unit_test(test_scope_list_grammar),
        cmocka_unit_test(test_ensure_token_invalid_scope_no_io),
        cmocka_unit_test(test_token_post_400_names_scope),
        /* REQ-AUTH-003: authenticated request path. */
        cmocka_unit_test(test_scoped_request_sends_bearer),
        cmocka_unit_test(test_scoped_401_reacquire_then_failed),
        cmocka_unit_test(test_scoped_401_reacquire_then_success),
        cmocka_unit_test(test_scoped_403_scope_denied),
        cmocka_unit_test(test_auth_and_checkin_compose_once_each),
        cmocka_unit_test(test_unscoped_no_bearer_no_retry),
        cmocka_unit_test(test_unauthenticated_bindings_no_bearer),
        /* REQ-AUTH-014: scope sets and ehem_auth_prefetch. */
        cmocka_unit_test(test_prefetch_set_one_login),
        cmocka_unit_test(test_prefetch_covered_and_extended),
        cmocka_unit_test(test_set_binding_one_acquisition),
        cmocka_unit_test(test_set_401_reacquires_dropped_set),
        cmocka_unit_test(test_set_401_failed_reacquire_drops_every_member),
        cmocka_unit_test(test_invalidate_scoped_drops_covering_sets),
        cmocka_unit_test(test_set_skew_window_member_reacquires),
        cmocka_unit_test(test_prefetch_arg_and_no_session),
        cmocka_unit_test(test_set_login_rtc_403_device),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

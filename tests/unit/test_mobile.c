/*
 * test_mobile.c — mobile login mode (REQ-AUTH-010): ehem_login_mobile +
 * confirm_timeout_ms wired through the ensure-token chokepoint. Scripted
 * fake device + broker — for the scope-set test with the simulated device
 * and phone (ext_sim) computing the authreq, the authreply and the redeem
 * check; the poll-interval seam keeps waits at ~1 ms.
 *
 * verifies: REQ-AUTH-010 (a binding call on a cache miss runs the full
 *           confirm flow and succeeds end-to-end; a cache hit performs no
 *           broker traffic; rejected/timeout surface from the binding call;
 *           passphrase↔mobile switching scrubs the losing mode and the last
 *           call wins; logout ends the mobile session; the 401 retry
 *           composes with (does not multiply) the mobile acquisition; the
 *           pairing trio fails fast with no push; confirm_timeout_ms
 *           default/override honored; rev 4: ehem_auth_prefetch of a
 *           three-value set is ONE confirmation — one ext/request with the
 *           JSON-array scope, one notice with the set string, the simulated
 *           phone opening exactly the space-joined set from the relayed
 *           authreq — and a binding per member then needs no broker leg),
 *           REQ-AUTH-014 (the mobile set path),
 *           REQ-OPS-014 (ehem_xwing_encaps after ehem_login_mobile: exactly
 *           one confirmation, its ext/request `scope` the two-value JSON
 *           array; the X-Wing request then carries that bearer)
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
#include "ehem/system.h"
#include "ejwt.h"
#include "ext_sim.h"          /* the simulated device / phone of the set test */
#include "json.h"
#include "proto_auth.h"
#include "proto_common.h"
#include "proto_ext.h"
#include "transport.h"
#include "fake_transport.h"

#define B64_32 "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define CONFIG_OK "{\"devid\":\"d\",\"hostname\":\"h\",\"user\":\"u\"}"

static ehem_ctx *ctx_with_opts(ehem_transport *fake, long confirm_timeout_ms)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    opts.confirm_timeout_ms = confirm_timeout_ms;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

/* Queue a full successful mobile acquisition: session, authreq, event/new,
 * event/check(approved), /ext/token. */
static void push_acquisition(ehem_transport *fake)
{
    char payload[64], seg[128], reply[512];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld}",
                     (long long)9000000000LL);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m,
                                   seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"eventid\":\"EV-1\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreply\":\"ar.j.w\"}"), 0);
    snprintf(reply, sizeof reply, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply),
                     0);
}

static void test_binding_triggers_confirm_flow(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with_opts(fake, 0);
    ehem_ext_test_set_poll_interval(1);

    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);

    /* Miss → 5 acquisition legs + the config GET itself. */
    push_acquisition(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CONFIG_OK), 0);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    ehem_system_config_free(cfg);
    cfg = NULL;
    assert_int_equal(fake_transport_request_count(fake), 6);
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/system/config");
    assert_non_null(fake_transport_request_header(fake, 5, "Authorization"));

    /* Hit → exactly one request, same bearer, zero broker traffic. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CONFIG_OK), 0);
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    ehem_system_config_free(cfg);
    assert_int_equal(fake_transport_request_count(fake), 7);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_rejected_and_timeout_surface_from_binding(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with_opts(fake, 2);   /* 2 ms override */
    ehem_ext_test_set_poll_interval(1);

    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);

    /* Deny on the phone → USER_REJECTED from the binding call. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"eventid\":\"EV-1\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"deny\":true}"), 0);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg),
                     EHEM_ERR_USER_REJECTED);
    assert_null(cfg);

    /* Unanswered → CONFIRM_TIMEOUT from the binding call (timeout 2 ms,
     * interval 1 ms → exactly 3 event/check polls). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"authreq\":\"a.b.c\",\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"eventid\":\"EV-2\"}"), 0);
    for (int i = 0; i < 3; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202,
                                                      NULL), 0);
    }
    assert_int_equal(ehem_system_config(ctx, &cfg),
                     EHEM_ERR_CONFIRM_TIMEOUT);
    assert_null(cfg);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_mode_switching_and_logout(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with_opts(fake, 0);
    ehem_ext_test_set_poll_interval(1);

    /* Passphrase first, then mobile: the mobile path runs (no challenge GET
     * — its first leg is the broker session, an absolute URL). */
    assert_int_equal(ehem_login(ctx, "secret"), EHEM_OK);
    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);
    push_acquisition(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CONFIG_OK), 0);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    ehem_system_config_free(cfg);
    cfg = NULL;
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/session");

    /* Mobile → passphrase: cache dropped, next call is the eJWT exchange
     * (challenge GET fails here — proving the passphrase path runs). A
     * DEVICE 503 is the remote soft brick: EHEM_ERR_STATE under the 2.0
     * device table (verifies: REQ-API-013). */
    assert_int_equal(ehem_login(ctx, "secret"), EHEM_OK);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 503, NULL), 0);
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 503);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "soft brick"));
    size_t n = fake_transport_request_count(fake);
    assert_string_equal(fake_transport_request(fake, n - 1)->path,
                        "/api/auth/token");

    /* Logout ends the mobile session: no credential, no network. */
    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);
    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal(fake_transport_request_count(fake), n);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_401_retry_composes_with_mobile(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with_opts(fake, 0);
    ehem_ext_test_set_poll_interval(1);

    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);

    /* First acquisition succeeds; the device then 401s the config GET
     * (token invalidated server-side): the sanctioned retry re-acquires via
     * ONE new confirm flow and retries the GET once. */
    push_acquisition(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    push_acquisition(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CONFIG_OK), 0);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    ehem_system_config_free(cfg);
    /* 5 + 1 (401) + 5 + 1 (retry) = 12 — one retry, no multiplication. */
    assert_int_equal(fake_transport_request_count(fake), 12);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

#define XW_KID_M "09bd0958e1499ecfd51ea62a3f49a84c"
#define XW_KID_X "A1B2C3D4E5F60718293A4B5C6D7E8F90"

/* Mobile mode: an X-Wing encapsulation on a cache miss runs exactly ONE
 * confirmation for its two keys — one broker session, one ext/request
 * whose `scope` is the JSON array of both keymgmt:use values (kid first,
 * each as given), one event/new, one ext/token — and the X-Wing request
 * then carries the confirmed bearer.
 * verifies: REQ-OPS-014, REQ-AUTH-010, REQ-AUTH-014 */
static void test_xwing_one_confirmation(void **state)
{
    static uint8_t ct[EHEM_XWING_CT_LEN];
    char ct_b64[1600], reply[1700];
    size_t i, n_request = 0, n_new = 0, n_token = 0;
    ehem_mlkem_encaps_result *er = NULL;
    (void)state;

    assert_int_not_equal(ehem_b64_std_encode(ct, sizeof ct, ct_b64,
                                             sizeof ct_b64), (size_t)-1);
    snprintf(reply, sizeof reply,
             "{\"alg\":\"X-Wing\",\"ss\":\"" B64_32 "\",\"ct\":\"%s\"}",
             ct_b64);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with_opts(fake, 0);
    ehem_ext_test_set_poll_interval(1);
    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);

    push_acquisition(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply),
                     0);
    assert_int_equal(ehem_xwing_encaps(ctx, XW_KID_M, XW_KID_X, &er), EHEM_OK);
    assert_non_null(er);
    assert_string_equal(er->alg, "X-Wing");
    assert_int_equal((int)er->ct_len, EHEM_XWING_CT_LEN);

    /* 5 acquisition legs + the X-Wing request. */
    assert_int_equal(fake_transport_request_count(fake), 6);
    for (i = 0; i < fake_transport_request_count(fake); i++) {
        const char *path = fake_transport_request(fake, i)->path;
        size_t len = strlen(path);
        n_request += (strcmp(path, "/api/auth/ext/request") == 0);
        n_token += (strcmp(path, "/api/auth/ext/token") == 0);
        n_new += (len >= 10 && strcmp(path + len - 10, "/event/new") == 0);
    }
    assert_int_equal((int)n_request, 1);
    assert_int_equal((int)n_new, 1);
    assert_int_equal((int)n_token, 1);
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/ext/request");
    assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                        "{\"epk\":\"" B64_32 "\",\"scope\":[\"keymgmt:use:"
                        XW_KID_M "\",\"keymgmt:use:" XW_KID_X "\"]}");
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/crypto/pqc/xwing/encaps");
    assert_non_null(fake_transport_request_header(fake, 5, "Authorization"));
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_mlkem_encaps_result_free(er);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Push-notice capture (the confirm_notice hook). */
static char g_notice[400];
static int  g_notice_calls;
static void capture_notice(const char *scope, long timeout_ms, void *arg)
{
    (void)timeout_ms;
    (void)arg;
    snprintf(g_notice, sizeof g_notice, "%s", scope);
    g_notice_calls++;
}

#define SET3      "keymgmt:list keymgmt:search system:config"
#define SET3_JSON "[\"keymgmt:list\",\"keymgmt:search\",\"system:config\"]"

/* -------------------------------------------------------------------------- */
/* A simulated device and phone around the fake transport (ext_sim)           */
/* -------------------------------------------------------------------------- */

/*
 * The fake transport scripts each leg's status and captures every request;
 * this wrapper then computes three 200 bodies the way the real parties do,
 * with the simulated authenticator (tests/support/ext_sim.h):
 *   - POST /api/auth/ext/request — the DEVICE: joins the request's `scope`
 *     (a string, or the array's values) with single spaces (OAS 1342),
 *     seals that for its one paired authenticator under scheme A and
 *     answers an authreq JWT (HS256 over ECDH(eid, epk)) carrying it;
 *   - GET <broker>/event/check/<id> — the PHONE: opens its entry of the
 *     authreq the SDK relayed on event/new (what it would show the user)
 *     and answers an authreply re-sealing it (HS256 over ECDH(identity,
 *     eid));
 *   - POST /api/auth/ext/token — the DEVICE: verifies and opens the
 *     authreply the SDK forwarded and records its scope.
 * The bearer ext/token answers stays the scripted one.
 */
typedef struct sim_net {
    ehem_transport  *fake;
    ehem_sim_keypair eid;        /* the device's ExtAuth key */
    ehem_sim_keypair identity;   /* the paired authenticator */
    char            *pid_b64;
    uint8_t          jti[EHEM_SIM_KEY_SIZE];
    char            *sealed;     /* the device sealed it (ext/request) */
    char            *shown;      /* the phone opened it (event/new body) */
    char            *redeemed;   /* the device opened it (ext/token) */
} sim_net;

static char *sim_dup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    assert_non_null(p);
    memcpy(p, s, n);
    return p;
}

/* Replace a response body with the compact print of `obj` (freed). */
static void sim_set_body(ehem_response *resp, ehem_json *obj)
{
    char *s = ehem_json_print(obj);
    assert_non_null(s);
    free(resp->body);
    resp->body = (uint8_t *)sim_dup(s);
    resp->body_len = strlen(s);
    ehem_json_string_free(s);
    ehem_json_free(obj);
}

static void sim_device_authreq(sim_net *s, const ehem_request *req,
                               ehem_response *resp)
{
    ehem_json *body = ehem_json_parse((const char *)req->body, req->body_len);
    ehem_json *claims, *entries, *reply;
    const ehem_json *scope;
    const char *epk = NULL, *v = NULL;
    char joined[400];
    size_t pos = 0;
    uint8_t epk_raw[EHEM_SIM_KEY_SIZE], key[EHEM_SIM_KEY_SIZE];
    char *value = NULL, *jwt = NULL, *eid_b64, *jti_b64;

    assert_non_null(body);
    assert_true(ehem_json_get_string(body, "epk", &epk));
    scope = ehem_json_get(body, "scope");
    if (ehem_json_is_array(scope)) {
        for (size_t i = 0; i < ehem_json_array_size(scope); i++) {
            size_t len;
            assert_true(ehem_json_as_string(ehem_json_array_get(scope, i),
                                            &v));
            len = strlen(v);
            assert_true(pos + 1 + len < sizeof joined);
            if (i > 0) {
                joined[pos++] = ' ';
            }
            memcpy(joined + pos, v, len);
            pos += len;
        }
        joined[pos] = '\0';
    } else {
        assert_true(ehem_json_as_string(scope, &v));
        assert_true(strlen(v) < sizeof joined);
        memcpy(joined, v, strlen(v) + 1);
    }
    s->sealed = sim_dup(joined);

    {
        uint8_t ecdh[EHEM_SIM_KEY_SIZE];
        assert_int_equal(ehem_sim_shared(&s->eid, s->identity.pub, ecdh), 0);
        assert_int_equal(ehem_sim_scheme_a_encrypt(joined, s->jti, ecdh,
                                                   &value), 0);
    }
    eid_b64 = ehem_sim_b64(s->eid.pub, EHEM_SIM_KEY_SIZE);
    jti_b64 = ehem_sim_b64(s->jti, EHEM_SIM_KEY_SIZE);
    claims = ehem_json_new_object();
    assert_non_null(claims);
    assert_true(ehem_json_add_string(claims, "iss", eid_b64));
    assert_true(ehem_json_add_string(claims, "aud", epk));
    assert_true(ehem_json_add_string(claims, "jti", jti_b64));
    entries = ehem_json_add_object(claims, "scope");
    assert_non_null(entries);
    assert_true(ehem_json_add_string(entries, s->pid_b64, value));
    assert_true(ehem_json_add_int64(claims, "exp", 9000000000LL));
    assert_int_equal(ehem_sim_b64_key(epk, epk_raw), 0);
    assert_int_equal(ehem_sim_shared(&s->eid, epk_raw, key), 0);
    assert_int_equal(ehem_sim_jwt_build(claims, key, &jwt), 0);

    reply = ehem_json_new_object();
    assert_non_null(reply);
    assert_true(ehem_json_add_string(reply, "authreq", jwt));
    assert_true(ehem_json_add_string(reply, "epk", epk));
    sim_set_body(resp, reply);

    free(jwt);
    free(value);
    free(eid_b64);
    free(jti_b64);
    ehem_json_free(claims);
    ehem_json_free(body);
}

static void sim_phone_authreply(sim_net *s, ehem_response *resp)
{
    const fake_captured_request *r = NULL;
    size_t n = fake_transport_request_count(s->fake);
    ehem_json *body, *payload, *claims, *reply;
    const char *authreq = NULL, *jti_b64 = NULL, *value = NULL;
    uint8_t jti[EHEM_SIM_KEY_SIZE], ecdh[EHEM_SIM_KEY_SIZE];
    char *iss_b64, *resealed = NULL, *jwt = NULL;

    /* The authreq exactly as the SDK relayed it to the broker. */
    while (n-- > 0) {
        const fake_captured_request *c = fake_transport_request(s->fake, n);
        size_t len = strlen(c->path);
        if (len >= 10 && strcmp(c->path + len - 10, "/event/new") == 0) {
            r = c;
            break;
        }
    }
    assert_non_null(r);
    body = ehem_json_parse((const char *)r->body, r->body_len);
    assert_non_null(body);
    assert_true(ehem_json_get_string(body, "authreq", &authreq));
    payload = ehem_sim_jwt_peek(authreq);
    assert_non_null(payload);
    assert_true(ehem_json_get_string(payload, "jti", &jti_b64));
    assert_int_equal(ehem_sim_b64_key(jti_b64, jti), 0);
    assert_true(ehem_json_as_string(
        ehem_json_get(ehem_json_get(payload, "scope"), s->pid_b64), &value));
    assert_int_equal(ehem_sim_shared(&s->identity, s->eid.pub, ecdh), 0);
    assert_int_equal(ehem_sim_scheme_a_decrypt(value, jti, ecdh, &s->shown),
                     0);

    assert_int_equal(ehem_sim_scheme_a_encrypt(s->shown, jti, ecdh,
                                               &resealed), 0);
    iss_b64 = ehem_sim_b64(s->identity.pub, EHEM_SIM_KEY_SIZE);
    claims = ehem_json_new_object();
    assert_non_null(claims);
    assert_true(ehem_json_add_string(claims, "jti", jti_b64));
    assert_true(ehem_json_add_string(claims, "iss", iss_b64));
    assert_true(ehem_json_add_string(claims, "pid", s->pid_b64));
    assert_true(ehem_json_add_string(claims, "scope", resealed));
    assert_true(ehem_json_add_int64(claims, "exp", 9000000000LL));
    assert_int_equal(ehem_sim_jwt_build(claims, ecdh, &jwt), 0);

    reply = ehem_json_new_object();
    assert_non_null(reply);
    assert_true(ehem_json_add_string(reply, "authreply", jwt));
    sim_set_body(resp, reply);

    free(jwt);
    free(resealed);
    free(iss_b64);
    ehem_json_free(claims);
    ehem_json_free(payload);
    ehem_json_free(body);
}

static void sim_device_redeem(sim_net *s, const ehem_request *req)
{
    ehem_json *body = ehem_json_parse((const char *)req->body, req->body_len);
    ehem_json *payload;
    const char *authreply = NULL, *jti_b64 = NULL, *value = NULL;
    uint8_t jti[EHEM_SIM_KEY_SIZE], ecdh[EHEM_SIM_KEY_SIZE];

    assert_non_null(body);
    assert_true(ehem_json_get_string(body, "authreply", &authreply));
    assert_int_equal(ehem_sim_shared(&s->eid, s->identity.pub, ecdh), 0);
    payload = ehem_sim_jwt_open(authreply, ecdh);   /* HS256 verified */
    assert_non_null(payload);
    assert_true(ehem_json_get_string(payload, "jti", &jti_b64));
    assert_int_equal(ehem_sim_b64_key(jti_b64, jti), 0);
    assert_memory_equal(jti, s->jti, EHEM_SIM_KEY_SIZE);
    assert_true(ehem_json_get_string(payload, "scope", &value));
    assert_int_equal(ehem_sim_scheme_a_decrypt(value, jti, ecdh,
                                               &s->redeemed), 0);
    ehem_json_free(payload);
    ehem_json_free(body);
}

static ehem_rc sim_send(void *state, const ehem_request *req,
                        ehem_response *resp)
{
    sim_net *s = state;
    ehem_rc rc = ehem_transport_send(s->fake, req, resp);
    if (rc != EHEM_OK || resp->status != 200) {
        return rc;
    }
    if (strcmp(req->path, "/api/auth/ext/request") == 0) {
        sim_device_authreq(s, req, resp);
    } else if (strstr(req->path, "/event/check/") != NULL) {
        sim_phone_authreply(s, resp);
    } else if (strcmp(req->path, "/api/auth/ext/token") == 0) {
        sim_device_redeem(s, req);
    }
    return rc;
}

static const char *sim_last_detail(void *state)
{
    return ehem_transport_last_detail(((sim_net *)state)->fake);
}

static int sim_last_tls_expired(void *state)
{
    return ehem_transport_last_tls_expired(((sim_net *)state)->fake);
}

static const ehem_transport_ops sim_ops = {
    sim_send, sim_last_detail, sim_last_tls_expired, NULL,
};

static void sim_net_init(sim_net *s)
{
    uint8_t seed[EHEM_SIM_KEY_SIZE], pid[EHEM_SIM_KEY_SIZE];
    memset(s, 0, sizeof *s);
    s->fake = fake_transport_new();
    assert_non_null(s->fake);
    memset(seed, 0x11, sizeof seed);
    assert_int_equal(ehem_sim_keypair_from_seed(seed, &s->eid), 0);
    memset(seed, 0x22, sizeof seed);
    assert_int_equal(ehem_sim_keypair_from_seed(seed, &s->identity), 0);
    memset(pid, 0x33, sizeof pid);
    s->pid_b64 = ehem_sim_b64(pid, sizeof pid);
    assert_non_null(s->pid_b64);
    for (size_t i = 0; i < sizeof s->jti; i++) {
        s->jti[i] = (uint8_t)(0xA0 + i);
    }
}

static void sim_net_free(sim_net *s)
{
    fake_transport_free(s->fake);
    free(s->pid_b64);
    free(s->sealed);
    free(s->shown);
    free(s->redeemed);
}

/* Mobile mode prefetch of a three-value set: exactly ONE confirmation — one
 * broker session, one ext/request whose `scope` is the JSON array, one
 * event/new, the polls (one pending, one approved), one ext/token — and
 * confirm_notice called once with the set string. With the simulated device
 * and phone (ext_sim): the device seals the space-joined set it received,
 * the phone opens exactly that set from the authreq the SDK relayed (the
 * string the notice announced), and the authreply the SDK forwards opens on
 * the device to the set. Afterwards a binding per member (system config, the
 * keymgmt list and search paths) causes no broker leg and no device auth
 * request — one request each, the prefetched bearer; a second prefetch of
 * the set sends nothing.
 * verifies: REQ-AUTH-010, REQ-AUTH-014 */
static void test_prefetch_set_one_push(void **state)
{
    static const char *const member_path[2] = {
        "/api/keymgmt/list", "/api/keymgmt/search",
    };
    static const char *const member_scope[2] = {
        "keymgmt:list", "keymgmt:search",
    };
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    const char *bearer;
    sim_net net;
    ehem_transport wire;
    (void)state;
    sim_net_init(&net);
    ehem_transport *fake = net.fake;
    wire.ops = &sim_ops;
    wire.state = &net;
    ehem_options_init(&opts);
    opts.transport = &wire;
    opts.confirm_notice = capture_notice;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    ehem_ext_test_set_poll_interval(1);
    g_notice_calls = 0;

    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);

    /* session, ext/request (the sim device's authreq), event/new,
     * event/check 202, event/check 200 (the sim phone's authreply),
     * ext/token. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"epk\":\"" B64_32 "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{}"),
                     0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"eventid\":\"EV-3\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 202, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, "{}"),
                     0);
    {
        char payload[64], seg[128], reply[512];
        int m = snprintf(payload, sizeof payload, "{\"exp\":%lld}",
                         (long long)9000000000LL);
        size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m,
                                       seg, sizeof seg);
        assert_int_not_equal(sn, (size_t)-1);
        snprintf(reply, sizeof reply, "{\"token\":\"hdr.%s.sig\"}", seg);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      reply), 0);
    }

    assert_int_equal(ehem_auth_prefetch(ctx, SET3), EHEM_OK);
    assert_int_equal(fake_transport_request_count(fake), 6);
    /* One seal of the space-joined set; the phone opened that set from the
     * relayed authreq — what the notice announced; the forwarded authreply
     * opens to it on the device. */
    assert_non_null(net.sealed);
    assert_string_equal(net.sealed, SET3);
    assert_non_null(net.shown);
    assert_string_equal(net.shown, SET3);
    assert_non_null(net.redeemed);
    assert_string_equal(net.redeemed, SET3);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/session");
    assert_string_equal(fake_transport_request(fake, 1)->path,
                        "/api/auth/ext/request");
    assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                        "{\"epk\":\"" B64_32 "\",\"scope\":" SET3_JSON "}");
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/event/new");
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/event/check/EV-3");
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        EHEM_DEFAULT_NOTIFY_URL "/event/check/EV-3");
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/auth/ext/token");
    assert_int_equal(g_notice_calls, 1);
    assert_string_equal(g_notice, SET3);
    assert_string_equal(g_notice, net.shown);   /* what the phone shows */
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    /* A binding per member: one request each, the prefetched bearer, no
     * broker leg, no device auth request. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CONFIG_OK), 0);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    ehem_system_config_free(cfg);
    assert_int_equal(fake_transport_request_count(fake), 7);
    assert_string_equal(fake_transport_request(fake, 6)->path,
                        "/api/system/config");
    bearer = fake_transport_request_header(fake, 6, "Authorization");
    assert_non_null(bearer);
    assert_memory_equal(bearer, "Bearer hdr.", 11);
    for (size_t i = 0; i < 2; i++) {
        ehem_json *root = NULL;
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      "{\"list\":[]}"), 0);
        assert_int_equal(ehem_proto_request_json(ctx, EHEM_HTTP_GET,
                                                 member_path[i], NULL,
                                                 member_scope[i],
                                                 EHEM_TLS_REQ_DEFAULT, &root),
                         EHEM_OK);
        ehem_json_free(root);
        assert_int_equal(fake_transport_request_count(fake), 8 + i);
        assert_string_equal(fake_transport_request(fake, 7 + i)->path,
                            member_path[i]);
        assert_string_equal(fake_transport_request_header(fake, 7 + i,
                                                          "Authorization"),
                            bearer);
    }

    /* The set again (another order): covered, nothing sent, no push. */
    assert_int_equal(ehem_auth_prefetch(ctx, "system:config keymgmt:list"),
                     EHEM_OK);
    assert_int_equal(fake_transport_request_count(fake), 9);
    assert_int_equal(g_notice_calls, 1);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    sim_net_free(&net);
}

static void test_pairing_trio_fails_fast_in_mobile_mode(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with_opts(fake, 0);

    assert_int_equal(ehem_login_mobile(ctx), EHEM_OK);

    ehem_ext_init_info *init = NULL;
    ehem_ext_validate_info *val = NULL;
    ehem_ext_mac_info *mac = NULL;
    assert_int_equal(ehem_ext_init(ctx, B64_32, &init),
                     EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_ext_validate(ctx, B64_32, "r.j.w", &val),
                     EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_ext_mac(ctx, B64_32, &mac), EHEM_ERR_SCOPE_DENIED);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "no push was sent"));
    assert_int_equal(fake_transport_request_count(fake), 0);
    assert_null(init);
    assert_null(val);
    assert_null(mac);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_binding_triggers_confirm_flow),
        cmocka_unit_test(test_rejected_and_timeout_surface_from_binding),
        cmocka_unit_test(test_mode_switching_and_logout),
        cmocka_unit_test(test_401_retry_composes_with_mobile),
        cmocka_unit_test(test_xwing_one_confirmation),
        cmocka_unit_test(test_prefetch_set_one_push),
        cmocka_unit_test(test_pairing_trio_fails_fast_in_mobile_mode),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

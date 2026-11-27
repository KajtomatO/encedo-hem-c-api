/*
 * test_ext_login_live.c — the complete ExtAuth login round-trip against the
 * real device via the simulated authenticator: pair → request → decrypt our
 * scheme-A scope entry → countersign → token → USE the bearer. No broker, no
 * phone (REQ-TEST-006). Closes the core of ARCHITECTURE §12 risk 6.
 *
 * verifies: REQ-AUTH-007 (request: reachable with NO Authorization on a
 *           never-logged-in context; authreq signature verifies with
 *           ECDH(our ephemeral, eid); iss/aud/jti/iat/exp claims; exp−iat =
 *           3600 s for a plain scope and 900 s for a keymgmt:use:<kid>
 *           scope, whose decrypted entry carries the "#<base64{t,l}>"
 *           rewrite; ctx/note echoed; the scope object is keyed by
 *           base64(pid) and its entry decrypts+authenticates with K =
 *           HMAC(ECDH(identity, eid), jti); token: the issued bearer's
 *           sub = base64(kid), scope #-stripped, exp = the authreply's exp
 *           below the 12 h cap, ctx = the requested one; the bearer
 *           AUTHENTICATES a real GET /api/system/config (hostname + eid, no
 *           devid on 1.3.x); a tampered authreply → EHEM_ERR_AUTH_FAILED with
 *           HTTP 401; the ctx binding — an authreply with ctx "other",
 *           without ctx, or with a ctx the request did not name → 401, after
 *           which the right authreply still redeems (the jti was not
 *           consumed), a second redeem → 401 (single use); the bearer
 *           lifetime — an authreply exp of now + 2 days → a bearer capped at
 *           now + 12 h, no exp → now + 5 min; a sealed scope that breaks the
 *           scope rules ("bogus") → 406 → EHEM_ERR_AUTH_FAILED; a scope SET
 *           "keymgmt:list system:config" → the decrypted entry is that
 *           string, the redeemed bearer's scope claim the JSON array of
 *           both, and the bearer serves both GET /api/system/config and
 *           GET /api/keymgmt/list),
 *           REQ-AUTH-014 (the set path through ext/request and ext/token),
 *           REQ-TEST-006 (the full simulated login cycle runs unattended
 *           with zero broker traffic; the sim only echoes the request's ctx)
 *
 * Internal-linking exception (test_auth_live precedent): needs the crypto
 * shim + ext_sim, and drives the transport directly for the bearer-use leg.
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 199309L   /* clock_gettime under -std=c99 */
#endif
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#include <windows.h>
#endif
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/keymgmt.h"
#include "context.h"          /* internal: ctx->transport for the bearer leg */
#include "crypto_shim.h"
#include "ejwt.h"             /* internal: base64url decode (bearer payload) */
#include "ext_sim.h"
#include "json.h"
#include "transport.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

#define SIM_LABEL "EHEMTEST-extsim-login"

static ehem_ctx *g_ctx;
static ehem_test_keyreg g_reg;

/* Pair the simulated authenticator; returns the kid (tracked for cleanup)
 * and fills identity/eid_raw/pid_b64 (caller frees pid_b64). */
static char *pair_sim(ehem_sim_keypair *identity, uint8_t eid_raw[32],
                      char **pid_b64_out)
{
    ehem_sim_keypair eph, confirm, pid_src;
    assert_int_equal(ehem_sim_keypair_gen(&eph), 0);
    assert_int_equal(ehem_sim_keypair_gen(identity), 0);
    assert_int_equal(ehem_sim_keypair_gen(&confirm), 0);
    assert_int_equal(ehem_sim_keypair_gen(&pid_src), 0);

    char *epk_b64 = ehem_sim_b64(eph.pub, 32);
    ehem_ext_init_info *init = NULL;
    assert_int_equal(ehem_ext_init(g_ctx, epk_b64, &init), EHEM_OK);
    assert_int_equal(ehem_sim_b64_key(init->eid, eid_raw), 0);

    uint8_t secret[32], jti_raw[32];
    assert_int_equal(ehem_sim_shared(&eph, eid_raw, secret), 0);
    ehem_json *payload = ehem_sim_jwt_open(init->request, secret);
    assert_non_null(payload);
    const char *jti_b64 = NULL;
    assert_true(ehem_json_get_string(payload, "jti", &jti_b64));
    assert_int_equal(ehem_sim_b64_key(jti_b64, jti_raw), 0);

    char *jti_copy = ehem_sim_b64(jti_raw, 32);
    char *iss_b64 = ehem_sim_b64(identity->pub, 32);
    char *cepk_b64 = ehem_sim_b64(confirm.pub, 32);
    ehem_json *claims = ehem_json_new_object();
    assert_non_null(claims);
    assert_true(ehem_json_add_string(claims, "jti", jti_copy));
    assert_true(ehem_json_add_string(claims, "iss", iss_b64));
    assert_true(ehem_json_add_string(claims, "label", SIM_LABEL));
    assert_true(ehem_json_add_string(claims, "epk", cepk_b64));
    uint8_t sign_key[32];
    assert_int_equal(ehem_sim_shared(identity, eid_raw, sign_key), 0);
    char *reply = NULL;
    assert_int_equal(ehem_sim_jwt_build(claims, sign_key, &reply), 0);

    char *pid_b64 = ehem_sim_b64(pid_src.pub, 32);
    ehem_ext_validate_info *val = NULL;
    assert_int_equal(ehem_ext_validate(g_ctx, pid_b64, reply, &val), EHEM_OK);
    char *kid = val->kid;
    val->kid = NULL;   /* steal */
    ehem_test_track(&g_reg, kid);

    ehem_json_free(payload);
    ehem_json_free(claims);
    ehem_ext_validate_free(val);
    ehem_ext_init_free(init);
    free(epk_b64);
    free(jti_copy);
    free(iss_b64);
    free(cepk_b64);
    free(reply);
    *pid_b64_out = pid_b64;
    return kid;
}

/* Run one /ext/request on `req_ctx`, verify the authreq signature with
 * ECDH(fresh ephemeral, eid), and return the parsed payload + raw jti. */
static ehem_json *run_request(ehem_ctx *req_ctx, const char *scope,
                              const char *ctx_str, const char *note,
                              const uint8_t eid_raw[32], uint8_t jti_raw[32])
{
    ehem_sim_keypair eph;
    assert_int_equal(ehem_sim_keypair_gen(&eph), 0);
    char *epk_b64 = ehem_sim_b64(eph.pub, 32);

    ehem_ext_request_info *info = NULL;
    assert_int_equal(ehem_ext_request(req_ctx, epk_b64, scope, ctx_str, note,
                                      &info), EHEM_OK);
    assert_non_null(info);
    assert_string_equal(info->epk, epk_b64);

    uint8_t secret[32];
    assert_int_equal(ehem_sim_shared(&eph, eid_raw, secret), 0);
    ehem_json *payload = ehem_sim_jwt_open(info->authreq, secret);
    assert_non_null(payload);   /* signature valid → construction proven */

    const char *aud = NULL, *jti_b64 = NULL;
    assert_true(ehem_json_get_string(payload, "aud", &aud));
    assert_string_equal(aud, epk_b64);
    assert_true(ehem_json_get_string(payload, "jti", &jti_b64));
    assert_int_equal(ehem_sim_b64_key(jti_b64, jti_raw), 0);

    ehem_ext_request_free(info);
    free(epk_b64);
    return payload;
}

/* Fetch + decrypt this authenticator's scope-object entry. Caller frees. */
static char *decrypt_own_entry(const ehem_json *payload, const char *pid_b64,
                               const ehem_sim_keypair *identity,
                               const uint8_t eid_raw[32],
                               const uint8_t jti_raw[32])
{
    const ehem_json *scope_obj = ehem_json_get(payload, "scope");
    assert_true(ehem_json_is_object(scope_obj));
    const ehem_json *entry = ehem_json_get(scope_obj, pid_b64);
    assert_non_null(entry);
    const char *value = NULL;
    assert_true(ehem_json_as_string(entry, &value));

    uint8_t ecdh[32];
    assert_int_equal(ehem_sim_shared(identity, eid_raw, ecdh), 0);
    char *plain = NULL;
    assert_int_equal(ehem_sim_scheme_a_decrypt(value, jti_raw, ecdh, &plain),
                     0);
    return plain;
}

/* Monotonic wall clock in milliseconds (the ext/token reply timing). */
static long mono_ms(void)
{
#if defined(_WIN32)
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (long)(c.QuadPart * 1000 / f.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + (long)(ts.tv_nsec / 1000000L);
#endif
}

/* The authenticator's countersigned authreply for one authreq: echo `jti`,
 * present the identity key as iss, the pid, the scheme-A seal of `sealed`
 * under K = HMAC(ECDH(identity, eid), jti), `ctx_claim` when non-NULL and
 * `exp` when has_exp. HS256 over ECDH(identity, eid). Caller frees. */
static char *build_authreply(const ehem_sim_keypair *identity,
                             const uint8_t eid_raw[32],
                             const uint8_t jti_raw[32], const char *pid_b64,
                             const char *sealed, const char *ctx_claim,
                             int has_exp, int64_t exp)
{
    uint8_t ecdh[32];
    char *scope_value = NULL, *authreply = NULL;
    char *jti_b64 = ehem_sim_b64(jti_raw, 32);
    char *iss_b64 = ehem_sim_b64(identity->pub, 32);
    ehem_json *claims = ehem_json_new_object();

    assert_non_null(jti_b64);
    assert_non_null(iss_b64);
    assert_non_null(claims);
    assert_int_equal(ehem_sim_shared(identity, eid_raw, ecdh), 0);
    assert_int_equal(ehem_sim_scheme_a_encrypt(sealed, jti_raw, ecdh,
                                               &scope_value), 0);
    assert_true(ehem_json_add_string(claims, "jti", jti_b64));
    assert_true(ehem_json_add_string(claims, "iss", iss_b64));
    assert_true(ehem_json_add_string(claims, "pid", pid_b64));
    assert_true(ehem_json_add_string(claims, "scope", scope_value));
    if (ctx_claim != NULL) {
        assert_true(ehem_json_add_string(claims, "ctx", ctx_claim));
    }
    if (has_exp) {
        assert_true(ehem_json_add_int64(claims, "exp", exp));
    }
    assert_int_equal(ehem_sim_jwt_build(claims, ecdh, &authreply), 0);

    ehem_json_free(claims);
    free(jti_b64);
    free(iss_b64);
    free(scope_value);
    return authreply;
}

/* One ext/token call on `c`, timed (the device pads its replies, OAS
 * 1440-1444) and printed with its outcome. */
static ehem_rc timed_token(ehem_ctx *c, const char *what,
                           const char *authreply, char **token)
{
    long t0 = mono_ms(), ms;
    ehem_rc rc = ehem_ext_token(c, authreply, token);
    ms = mono_ms() - t0;
    fprintf(stderr, "[test_ext_login_live] ext/token %-28s -> %s, HTTP %ld, "
            "%ld ms\n", what, ehem_rc_str(rc), ehem_last_error(c)->http_status,
            ms);
    return rc;
}

/* GET `path` on the device with `Authorization: Bearer <token>` (the raw
 * transport, as the config leg below); returns the HTTP status. */
static long get_with_bearer(const char *token, const char *path)
{
    char authz[2100];
    int m = snprintf(authz, sizeof authz, "Bearer %s", token);
    ehem_header hdr;
    ehem_request req;
    ehem_response resp;
    long status;

    assert_true(m > 0 && (size_t)m < sizeof authz);
    hdr.name = "Authorization";
    hdr.value = authz;
    memset(&req, 0, sizeof req);
    req.method = EHEM_HTTP_GET;
    req.path = path;
    req.headers = &hdr;
    req.header_count = 1;
    memset(&resp, 0, sizeof resp);
    assert_int_equal(ehem_transport_send(g_ctx->transport, &req, &resp),
                     EHEM_OK);
    status = resp.status;
    ehem_response_free(&resp);
    ehem_zeroize(authz, sizeof authz);
    return status;
}

/* A bearer's iat / exp claims. */
static void bearer_times(const char *token, int64_t *iat, int64_t *exp)
{
    ehem_json *bearer = ehem_sim_jwt_peek(token);
    assert_non_null(bearer);
    assert_true(ehem_json_get_int64(bearer, "iat", iat));
    assert_true(ehem_json_get_int64(bearer, "exp", exp));
    ehem_json_free(bearer);
}

static void test_full_login_roundtrip(void **state)
{
    (void)state;
    ehem_sim_keypair identity;
    uint8_t eid_raw[32], jti_raw[32];
    char *pid_b64 = NULL;
    char *kid = pair_sim(&identity, eid_raw, &pid_b64);

    /* --- request on a NEVER-LOGGED-IN context: the no-auth probe ---------- */
    ehem_ctx *anon = NULL;
    assert_int_equal(ehem_test_ctx(&anon), EHEM_OK);
    ehem_json *payload = run_request(anon, "system:config", "ehemtest",
                                     "EHEMTEST simulated login", eid_raw,
                                     jti_raw);

    /* Claims: iss = eid, 60-min authreq lifetime, ctx/note echoed. */
    const char *sv = NULL;
    int64_t iat = 0, exp = 0;
    char *eid_b64 = ehem_sim_b64(eid_raw, 32);
    assert_true(ehem_json_get_string(payload, "iss", &sv));
    assert_string_equal(sv, eid_b64);
    assert_true(ehem_json_get_int64(payload, "iat", &iat));
    assert_true(ehem_json_get_int64(payload, "exp", &exp));
    assert_int_equal(exp - iat, 3600);
    assert_true(ehem_json_get_string(payload, "ctx", &sv));
    assert_string_equal(sv, "ehemtest");
    assert_true(ehem_json_get_string(payload, "note", &sv));
    assert_string_equal(sv, "EHEMTEST simulated login");

    /* --- decrypt our entry, countersign, redeem --------------------------- */
    char *plain = decrypt_own_entry(payload, pid_b64, &identity, eid_raw,
                                    jti_raw);
    assert_string_equal(plain, "system:config");

    char *authreply = build_authreply(&identity, eid_raw, jti_raw, pid_b64,
                                      "system:config", "ehemtest", 1, exp);
    char *token = NULL;

    /* Tampered reply first: change one signature character → 401
     * AUTH_FAILED. Not the LAST character: the signature segment is the
     * 43-character base64url form of a 32-byte HS256 tag, and its last
     * character carries 4 data bits and 2 padding bits — swapping an
     * original 'A'..'D' for 'A' / 'B' left the decoded tag unchanged and the
     * device rightly issued a token (one run in 16; STEP-M14-285). The
     * second-to-last character carries 6 data bits: 'A' <-> 'B' flips a bit
     * of the tag's last byte, whatever the original character. */
    {
        size_t n = strlen(authreply);
        char saved = authreply[n - 2];
        authreply[n - 2] = (saved == 'A') ? 'B' : 'A';
        assert_int_equal(timed_token(anon, "tampered signature", authreply,
                                     &token), EHEM_ERR_AUTH_FAILED);
        assert_int_equal(ehem_last_error(anon)->http_status, 401);
        assert_null(token);
        authreply[n - 2] = saved;
    }

    /* ctx binding (1.3.0, DEV-514; OAS 1432-1438): the device recomputes the
     * jti MAC with the authreply's ctx, so another ctx or none → 401 —
     * WITHOUT consuming the jti. */
    {
        char *other = build_authreply(&identity, eid_raw, jti_raw, pid_b64,
                                      "system:config", "other", 1, exp);
        char *none = build_authreply(&identity, eid_raw, jti_raw, pid_b64,
                                     "system:config", NULL, 1, exp);
        assert_int_equal(timed_token(anon, "ctx \"other\"", other, &token),
                         EHEM_ERR_AUTH_FAILED);
        assert_int_equal(ehem_last_error(anon)->http_status, 401);
        assert_non_null(strstr(ehem_last_error(anon)->message,
                               "ctx differs from the request's"));
        assert_null(token);
        assert_int_equal(timed_token(anon, "no ctx", none, &token),
                         EHEM_ERR_AUTH_FAILED);
        assert_int_equal(ehem_last_error(anon)->http_status, 401);
        assert_null(token);
        free(other);
        free(none);
    }

    /* ... so the right authreply still redeems. */
    assert_int_equal(timed_token(anon, "right authreply", authreply, &token),
                     EHEM_OK);
    assert_non_null(token);

    /* One authreq yields one token: the same authreply again → 401. */
    {
        char *again = NULL;
        assert_int_equal(timed_token(anon, "replay", authreply, &again),
                         EHEM_ERR_AUTH_FAILED);
        assert_int_equal(ehem_last_error(anon)->http_status, 401);
        assert_null(again);
    }

    /* --- bearer claims ----------------------------------------------------- */
    ehem_json *bearer = ehem_sim_jwt_peek(token);
    assert_non_null(bearer);
    uint8_t kid_raw[16];
    for (size_t i = 0; i < sizeof kid_raw; i++) {
        unsigned b;
        assert_int_equal(sscanf(kid + 2 * i, "%2x", &b), 1);
        kid_raw[i] = (uint8_t)b;
    }
    char *sub_expect = ehem_sim_b64(kid_raw, sizeof kid_raw);
    assert_true(ehem_json_get_string(bearer, "sub", &sv));
    assert_string_equal(sv, sub_expect);          /* sub = base64(kid) */
    assert_true(ehem_json_get_string(bearer, "scope", &sv));
    assert_string_equal(sv, "system:config");
    int64_t bearer_exp = 0;
    assert_true(ehem_json_get_int64(bearer, "exp", &bearer_exp));
    assert_int_equal(bearer_exp, exp);   /* the authreply's exp (< 12 h cap) */
    assert_true(ehem_json_get_string(bearer, "ctx", &sv));
    assert_string_equal(sv, "ehemtest");          /* the requested ctx */
    free(sub_expect);
    ehem_json_free(bearer);

    /* --- the bearer WORKS: authenticated config GET ------------------------ */
    {
        char authz[2048];
        int m = snprintf(authz, sizeof authz, "Bearer %s", token);
        assert_true(m > 0 && (size_t)m < sizeof authz);
        ehem_header hdr = { "Authorization", authz };
        ehem_request req;
        memset(&req, 0, sizeof req);
        req.method = EHEM_HTTP_GET;
        req.path = "/api/system/config";
        req.headers = &hdr;
        req.header_count = 1;
        ehem_response resp;
        memset(&resp, 0, sizeof resp);
        assert_int_equal(ehem_transport_send(g_ctx->transport, &req, &resp),
                         EHEM_OK);
        assert_int_equal(resp.status, 200);
        assert_non_null(resp.body);
        /* 1.3.x: `devid` is gone (OAS 437); hostname and eid remain. */
        assert_non_null(strstr((const char *)resp.body, "\"hostname\""));
        assert_non_null(strstr((const char *)resp.body, "\"eid\""));
        assert_null(strstr((const char *)resp.body, "\"devid\""));
        ehem_response_free(&resp);
    }

    /* --- lifetime: an authreply exp of now + 2 days → capped at 12 h ------- */
    {
        uint8_t jti_l[32];
        int64_t req_iat = 0, b_iat = 0, b_exp = 0;
        char *tok = NULL;
        ehem_json *pl = run_request(anon, "system:config", "ehemtest-life",
                                    NULL, eid_raw, jti_l);
        assert_true(ehem_json_get_int64(pl, "iat", &req_iat));
        char *ar = build_authreply(&identity, eid_raw, jti_l, pid_b64,
                                   "system:config", "ehemtest-life", 1,
                                   req_iat + 2 * 86400);
        assert_int_equal(timed_token(anon, "exp now + 2 days", ar, &tok),
                         EHEM_OK);
        bearer_times(tok, &b_iat, &b_exp);
        fprintf(stderr, "[test_ext_login_live] exp now+2d: bearer exp - iat "
                "= %lld s (authreq iat %lld, bearer iat %lld)\n",
                (long long)(b_exp - b_iat), (long long)req_iat,
                (long long)b_iat);
        assert_true(b_exp - b_iat >= 43199 && b_exp - b_iat <= 43200);
        assert_true(b_exp >= req_iat + 43200);
        assert_true(b_exp <= req_iat + 43200 + 60);   /* a minute of skew */
        ehem_zeroize(tok, strlen(tok));
        ehem_ext_token_free(tok);
        free(ar);
        ehem_json_free(pl);
    }

    /* --- lifetime: no exp → now + 5 min; a ctx the request did not name ---- */
    {
        uint8_t jti_d[32];
        int64_t req_iat = 0, b_iat = 0, b_exp = 0;
        char *tok = NULL;
        ehem_json *pl = run_request(anon, "system:config", NULL, NULL,
                                    eid_raw, jti_d);
        assert_false(ehem_json_has(pl, "ctx"));
        assert_true(ehem_json_get_int64(pl, "iat", &req_iat));
        /* An added ctx breaks the binding as well (401, jti kept). */
        char *added = build_authreply(&identity, eid_raw, jti_d, pid_b64,
                                      "system:config", "added", 0, 0);
        assert_int_equal(timed_token(anon, "ctx added", added, &tok),
                         EHEM_ERR_AUTH_FAILED);
        assert_int_equal(ehem_last_error(anon)->http_status, 401);
        assert_null(tok);
        char *ar = build_authreply(&identity, eid_raw, jti_d, pid_b64,
                                   "system:config", NULL, 0, 0);
        assert_int_equal(timed_token(anon, "no exp, no ctx", ar, &tok),
                         EHEM_OK);
        bearer_times(tok, &b_iat, &b_exp);
        fprintf(stderr, "[test_ext_login_live] no exp: bearer exp - iat = "
                "%lld s\n", (long long)(b_exp - b_iat));
        assert_true(b_exp - b_iat >= 299 && b_exp - b_iat <= 300);
        assert_true(b_exp >= req_iat + 300 && b_exp <= req_iat + 300 + 60);
        {
            ehem_json *bj = ehem_sim_jwt_peek(tok);
            assert_non_null(bj);
            assert_false(ehem_json_has(bj, "ctx"));   /* none requested */
            ehem_json_free(bj);
        }
        ehem_zeroize(tok, strlen(tok));
        ehem_ext_token_free(tok);
        free(added);
        free(ar);
        ehem_json_free(pl);
    }

    /* --- the sealed scope must pass the scope rules (1.3.1, OAS 1446-1454):
     *     the sim seals "bogus" → 406 → EHEM_ERR_AUTH_FAILED ---------------- */
    {
        uint8_t jti_b[32];
        char *tok = NULL;
        ehem_json *pl = run_request(anon, "system:config", "ehemtest-bogus",
                                    NULL, eid_raw, jti_b);
        char *ar = build_authreply(&identity, eid_raw, jti_b, pid_b64,
                                   "bogus", "ehemtest-bogus", 0, 0);
        assert_int_equal(timed_token(anon, "sealed scope \"bogus\"", ar, &tok),
                         EHEM_ERR_AUTH_FAILED);
        assert_int_equal(ehem_last_error(anon)->http_status, 406);
        assert_non_null(strstr(ehem_last_error(anon)->message,
                               "breaks the scope rules"));
        assert_null(tok);
        free(ar);
        ehem_json_free(pl);
    }

    /* --- a scope SET (REQ-AUTH-007, REQ-AUTH-014): ehem_ext_request with
     *     two values sends the JSON array; the device seals them joined by
     *     one space (OAS 1342) and ext/token issues an array scope for more
     *     than one value (OAS 1446-1448) — one approval, both scopes ------- */
    {
        static const char set2[] = "keymgmt:list system:config";
        uint8_t jti_s[32];
        int64_t s_iat = 0, s_exp = 0;
        char *tok = NULL;
        const char *v0 = NULL, *v1 = NULL;
        const ehem_json *sc;
        ehem_json *pl = run_request(anon, set2, "ehemtest-set", NULL, eid_raw,
                                    jti_s);
        assert_true(ehem_json_get_int64(pl, "iat", &s_iat));
        assert_true(ehem_json_get_int64(pl, "exp", &s_exp));
        assert_int_equal(s_exp - s_iat, 3600);   /* no keymgmt:use rewrite */
        char *plain_s = decrypt_own_entry(pl, pid_b64, &identity, eid_raw,
                                          jti_s);
        fprintf(stderr, "[test_ext_login_live] ext/request [\"keymgmt:list\","
                "\"system:config\"]: the sealed entry decrypts to \"%s\"\n",
                plain_s);
        assert_string_equal(plain_s, set2);
        char *ar = build_authreply(&identity, eid_raw, jti_s, pid_b64, plain_s,
                                   "ehemtest-set", 1, s_exp);
        assert_int_equal(timed_token(anon, "scope set (2 values)", ar, &tok),
                         EHEM_OK);
        ehem_json *bj = ehem_sim_jwt_peek(tok);
        assert_non_null(bj);
        sc = ehem_json_get(bj, "scope");
        assert_true(ehem_json_is_array(sc));
        assert_int_equal((int)ehem_json_array_size(sc), 2);
        assert_true(ehem_json_as_string(ehem_json_array_get(sc, 0), &v0));
        assert_true(ehem_json_as_string(ehem_json_array_get(sc, 1), &v1));
        assert_string_equal(v0, "keymgmt:list");
        assert_string_equal(v1, "system:config");
        fprintf(stderr, "[test_ext_login_live] the redeemed bearer's scope "
                "claim: [\"%s\",\"%s\"] (array)\n", v0, v1);
        /* Both scopes work with the one bearer. */
        {
            long st_cfg = get_with_bearer(tok, "/api/system/config");
            long st_list = get_with_bearer(tok, "/api/keymgmt/list");
            fprintf(stderr, "[test_ext_login_live] set bearer: GET "
                    "/api/system/config -> %ld, GET /api/keymgmt/list -> "
                    "%ld\n", st_cfg, st_list);
            assert_int_equal(st_cfg, 200);
            assert_int_equal(st_list, 200);
        }
        ehem_json_free(bj);
        ehem_zeroize(tok, strlen(tok));
        ehem_ext_token_free(tok);
        free(ar);
        free(plain_s);
        ehem_json_free(pl);
    }

    /* --- scope rewrite: keymgmt:use:<kid> → #-meta + a 15-min AUTHREQ
     *     lifetime (the authreq's, not the bearer's) ------------------------ */
    {
        char use_scope[64];
        snprintf(use_scope, sizeof use_scope, "keymgmt:use:%s", kid);
        uint8_t jti2[32];
        ehem_json *p2 = run_request(anon, use_scope, NULL, NULL, eid_raw,
                                    jti2);
        int64_t iat2 = 0, exp2 = 0;
        assert_true(ehem_json_get_int64(p2, "iat", &iat2));
        assert_true(ehem_json_get_int64(p2, "exp", &exp2));
        assert_int_equal(exp2 - iat2, 900);   /* 15 min */

        char *plain2 = decrypt_own_entry(p2, pid_b64, &identity, eid_raw,
                                         jti2);
        /* "keymgmt:use:<kid>#<base64 {"t":...,"l":...}>" */
        assert_memory_equal(plain2, use_scope, strlen(use_scope));
        char *hash = strchr(plain2, '#');
        assert_non_null(hash);
        uint8_t meta[128];
        size_t mn = ehem_b64_std_decode(hash + 1, strlen(hash + 1), meta,
                                        sizeof meta);
        assert_int_not_equal(mn, (size_t)-1);
        ehem_json *meta_doc = ehem_json_parse((const char *)meta, mn);
        assert_non_null(meta_doc);
        assert_true(ehem_json_get_string(meta_doc, "l", &sv));
        assert_string_equal(sv, SIM_LABEL);
        assert_true(ehem_json_has(meta_doc, "t"));
        ehem_json_free(meta_doc);
        free(plain2);
        ehem_json_free(p2);
    }

    ehem_zeroize(token, strlen(token));
    ehem_ext_token_free(token);
    free(authreply);
    free(plain);
    free(eid_b64);
    ehem_json_free(payload);
    ehem_ctx_destroy(anon);
    free(pid_b64);
    free(kid);
}

static int setup(void **state)
{
    (void)state;
    memset(&g_reg, 0, sizeof g_reg);
    if (ehem_test_ctx(&g_ctx) != EHEM_OK) {
        return -1;
    }
    if (ehem_login(g_ctx, ehem_test_passphrase()) != EHEM_OK) {
        return -1;
    }
    return 0;
}

static int teardown(void **state)
{
    (void)state;
    ehem_test_cleanup(g_ctx, &g_reg);
    ehem_ctx_destroy(g_ctx);
    g_ctx = NULL;
    return 0;
}

int main(void)
{
    ehem_require_test_url();   /* skip, firmware gate, optional reboot */
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return 77;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_full_login_roundtrip,
                                        setup, teardown),
    };
    if (ehem_global_init() != EHEM_OK) {
        return 1;
    }
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    ehem_global_cleanup();
    return failed;
}

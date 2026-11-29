/*
 * test_auth_live.c — live authenticated token acquisition against the
 * configured live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-AUTH-001 / REQ-AUTH-002 / REQ-AUTH-003 end-to-end — a real
 *           passphrase login (challenge → PBKDF2/X25519/ECDH → eJWT POST)
 *           yields a device-signed bearer whose `scope` claim is the one we
 *           requested; records the `sub` claim for the REQ-AUTH-001 M2-gate
 *           criterion. Gated on EHEM_TEST_URL + EHEM_TEST_PASSPHRASE
 *           (REQ-TEST-002): skipped (exit 77) when either is unset.
 *           REQ-AUTH-005: a checkin_on_login context runs the proactive
 *           check-in (device clock resync) and the login still lands.
 *           (REQ-AUTH-004's drift recovery is unit-proven; live it fires
 *           opportunistically inside these logins whenever the device has
 *           actually drifted past the TTL — no way to fabricate drift
 *           remotely.)
 *           REQ-AUTH-013: two raw logins built with the internal eJWT
 *           builder past the client scope check — scope storage:disk2 and a
 *           nine-value array — are refused by the target with 400 (a target
 *           that accepts storage:disk2 is a DEBUG build: printed, that leg
 *           not asserted); the wall time of each login POST is printed (the
 *           device's reply padding, recorded in docs/FW-1.3.1-DIFFERENCES.md).
 *           REQ-AUTH-014: ehem_auth_prefetch("keymgmt:list keymgmt:search")
 *           is one login whose bearer carries the array scope claim of both;
 *           ensure-token for each member returns that bearer, and
 *           ehem_key_list + ehem_key_search run on it with no second login.
 *
 * EXCEPTION to the "integration tests use only the public API" rule: there is
 * no public authenticated binding until M2-050, so this test drives the
 * internal ehem_auth_ensure_token() directly and links the static library
 * (like the unit suite). It is replaced/augmented by a public-API live test
 * once a scoped binding (config GET) exists.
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
#include "ehem/keymgmt.h"      /* the two bindings on one prefetched bearer */
#include "proto_auth.h"        /* internal: ehem_auth_ensure_token, the
                                * acquisition counter */
#include "proto_common.h"      /* internal: the raw login exchange */
#include "crypto_shim.h"       /* internal: the login derivation */
#include "ejwt.h"              /* internal: base64 codecs, eJWT signer */
#include "json.h"              /* internal: parse the bearer payload */
#include "transport.h"         /* internal: ehem_http_method, TLS override */
#include "integration_env.h"

/* A read-only scope every provisioned user key can obtain. */
#define LIVE_SCOPE "keymgmt:list"

/* Monotonic wall clock in milliseconds (the login POST timing). */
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

/* Decode a bearer JWT's payload segment into a parsed JSON object (caller frees
 * with ehem_json_free), or NULL on any structural failure. */
static ehem_json *decode_bearer_payload(const char *token)
{
    const char *d1 = strchr(token, '.');
    const char *d2 = d1 ? strchr(d1 + 1, '.') : NULL;
    uint8_t raw[2048];
    size_t n;
    if (d1 == NULL || d2 == NULL) {
        return NULL;
    }
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    if (n == (size_t)-1) {
        return NULL;
    }
    return ehem_json_parse((const char *)raw, n);
}

static void test_live_token_scope_claim(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    const char *token = NULL;
    const char *scope_claim = NULL, *sub = NULL;
    int64_t iat = 0, exp = 0, ttl;
    ehem_json *payload;
    ehem_rc rc;

    rc = ehem_test_ctx(&ctx);
    assert_int_equal(rc, EHEM_OK);
    assert_non_null(ctx);

    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_auth_ensure_token(ctx, LIVE_SCOPE, &token);
    if (rc != EHEM_OK) {
        fail_msg("ehem_auth_ensure_token(%s) failed: %s (%s)", LIVE_SCOPE,
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(token);

    payload = decode_bearer_payload(token);
    assert_non_null(payload);                 /* a well-formed 3-segment JWT */

    /* The device echoes the requested scope and stamps in `sub` which stored
     * key matched the token's `iss` (U = UserKey, M = MasterKey — firmware
     * api_auth.c; see REQ-AUTH-001). */
    assert_true(ehem_json_get_string(payload, "scope", &scope_claim));
    assert_string_equal(scope_claim, LIVE_SCOPE);
    assert_true(ehem_json_get_string(payload, "sub", &sub));

    /* The token is LONG-LIVED, not the ~60 s challenge deadline: STEP-M2-045
     * stopped capping the eJWT `exp` at challenge.exp, so the device grants the
     * full requested lifetime (~3600 s). Before the fix this was ~59 s. */
    assert_true(ehem_json_get_int64(payload, "iat", &iat));
    assert_true(ehem_json_get_int64(payload, "exp", &exp));
    ttl = exp - iat;
    printf("[test_auth_live] scope=%s sub=%s TTL=%llds — long-lived token OK\n",
           scope_claim, sub, (long long)ttl);
    assert_true(ttl >= 3000);   /* ~3600 in practice; far above the 60 s deadline */

    /* TTL >> the 60 s skew now, so same-scope reuse reliably hits the cache: a
     * second ensure returns the SAME token with no re-login (REQ-AUTH-002). A
     * cache hit does not re-acquire, so `token` stays valid across this call. */
    const char *token2 = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, LIVE_SCOPE, &token2), EHEM_OK);
    assert_string_equal(token, token2);

    ehem_json_free(payload);
    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    ehem_ctx_destroy(ctx);
}

/* A two-value scope set every provisioned user key can obtain. */
#define LIVE_SET "keymgmt:list keymgmt:search"

/* ehem_auth_prefetch of a two-value set is ONE login on the target: the
 * issued bearer's scope claim is the JSON array of both values in the
 * requested order (the device keeps the requested type, OAS 770-772);
 * ensure-token for each member and for the set in the other order returns
 * that same bearer; ehem_key_list and ehem_key_search (an EHEMTEST prefix)
 * both succeed on it with no further acquisition (counted through the
 * internal seam); TTL >= 3000. A second prefetch of the set sends nothing.
 * verifies: REQ-AUTH-014, REQ-AUTH-002 */
static void test_live_prefetch_set(void **state)
{
    ehem_ctx *ctx = NULL;
    const char *t = NULL;
    char bearer[EHEM_BEARER_MAX + 1];
    ehem_json *payload;
    const ehem_json *scope;
    const char *v0 = NULL, *v1 = NULL;
    int64_t iat = 0, exp = 0;
    ehem_key_page *page = NULL;
    ehem_rc rc;
    (void)state;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_auth_prefetch(ctx, LIVE_SET);
    if (rc != EHEM_OK) {
        fail_msg("ehem_auth_prefetch(%s) failed: %s (%s)", LIVE_SET,
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t), EHEM_OK);
    assert_true(strlen(t) < sizeof bearer);
    snprintf(bearer, sizeof bearer, "%s", t);
    payload = decode_bearer_payload(bearer);
    assert_non_null(payload);
    scope = ehem_json_get(payload, "scope");
    assert_true(ehem_json_is_array(scope));
    assert_int_equal((int)ehem_json_array_size(scope), 2);
    assert_true(ehem_json_as_string(ehem_json_array_get(scope, 0), &v0));
    assert_true(ehem_json_as_string(ehem_json_array_get(scope, 1), &v1));
    assert_string_equal(v0, "keymgmt:list");
    assert_string_equal(v1, "keymgmt:search");
    assert_true(ehem_json_get_int64(payload, "iat", &iat));
    assert_true(ehem_json_get_int64(payload, "exp", &exp));
    printf("[test_auth_live] prefetch \"%s\": scope claim = [\"%s\",\"%s\"] "
           "(array), TTL=%llds, bearer %u chars\n", LIVE_SET, v0, v1,
           (long long)(exp - iat), (unsigned)strlen(bearer));
    assert_true(exp - iat >= 3000);
    ehem_json_free(payload);

    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:search", &t),
                     EHEM_OK);
    assert_string_equal(t, bearer);
    assert_int_equal(ehem_auth_ensure_token(ctx,
                                            "keymgmt:search keymgmt:list", &t),
                     EHEM_OK);
    assert_string_equal(t, bearer);

    rc = ehem_key_list(ctx, 0, 0, 0, &page);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_list on the prefetched bearer failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    printf("[test_auth_live] ehem_key_list: %u entries on the set's bearer\n",
           (unsigned)page->listed);
    ehem_key_page_free(page);
    page = NULL;
    {
        ehem_key_search_params sp;
        memset(&sp, 0, sizeof sp);
        sp.pattern     = (const uint8_t *)"EHEMTEST";
        sp.pattern_len = 8;
        sp.match       = EHEM_KEY_SEARCH_PREFIX;
        rc = ehem_key_search(ctx, &sp, 0, 0, &page);
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_search on the prefetched bearer failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    printf("[test_auth_live] ehem_key_search(^EHEMTEST): %u matches\n",
           (unsigned)page->listed);
    ehem_key_page_free(page);

    /* Both bindings ran on the one login; the entry is the same. */
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &t), EHEM_OK);
    assert_string_equal(t, bearer);
    assert_int_equal(ehem_auth_prefetch(ctx, "keymgmt:search keymgmt:list"),
                     EHEM_OK);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_zeroize(bearer, sizeof bearer);
    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    ehem_ctx_destroy(ctx);
}

/* Like ehem_test_ctx(), plus checkin_on_login (REQ-AUTH-005). */
static ehem_rc test_ctx_checkin_on_login(ehem_ctx **out)
{
    ehem_options opts;
    const char *cacert   = getenv("EHEM_TEST_CACERT");
    const char *insecure = getenv("EHEM_TEST_INSECURE");

    ehem_options_init(&opts);
    if (insecure != NULL && insecure[0] == '1') {
        opts.tls_mode = EHEM_TLS_INSECURE;
    } else if (cacert != NULL) {
        opts.tls_mode = EHEM_TLS_CA_FILE;
        opts.ca_file  = cacert;
    }
    ehem_test_apply_pace(&opts);
    opts.checkin_on_login = 1;
    return ehem_ctx_create(ehem_test_url(), &opts, out);
}

/* checkin_on_login: the proactive check-in runs (3-leg handshake against the
 * real device + cloud relay, resyncing the device RTC) and the first token
 * acquisition on the context still succeeds. */
static void test_live_checkin_on_login(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    const char *token = NULL;
    ehem_rc rc;

    assert_int_equal(test_ctx_checkin_on_login(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_auth_ensure_token(ctx, LIVE_SCOPE, &token);
    if (rc != EHEM_OK) {
        fail_msg("checkin_on_login ensure_token failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(token);
    /* A successful proactive check-in leaves no breadcrumb; a best-effort
     * failure would (and must not have failed the login). Either way we log
     * what happened for the evidence record. */
    printf("[test_auth_live] checkin_on_login: login OK; note='%s'\n",
           ehem_last_error(ctx)->message);

    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    ehem_ctx_destroy(ctx);
}

/*
 * One raw passphrase login that bypasses the client scope check: the
 * challenge GET, the REQ-AUTH-001 derivation (PBKDF2-HMAC-SHA256 at the
 * harness count — 600 000 rounds, or EHEM_TEST_KDF_ITERS where the run set
 * it, REQ-BUILD-012 rev 3 —, salt = eid; X25519; ECDH with spk), an eJWT built with the internal
 * signer in the login builder's claim order (jti, aud, exp, iat, iss, scope)
 * whose `scope` claim is `scope_json` VERBATIM (a JSON string or array), and
 * the token POST. Returns the POST's rc (last-error on ctx); *get_ms and
 * *post_ms are the wall times of the challenge GET (not delayed by the
 * device, OAS 645 — the round-trip baseline) and of the POST.
 */
static ehem_rc raw_login(ehem_ctx *ctx, const char *scope_json, long *get_ms,
                         long *post_ms)
{
    ehem_json *challenge = NULL, *result = NULL;
    const char *eid = NULL, *spk = NULL, *jti = NULL;
    const char *pw = ehem_test_passphrase();
    uint8_t peer[EHEM_X25519_KEYSIZE], seed[EHEM_X25519_KEYSIZE];
    uint8_t priv[EHEM_X25519_KEYSIZE], pub[EHEM_X25519_KEYSIZE];
    uint8_t shared[EHEM_X25519_KEYSIZE];
    char iss[64], payload[1024], body[2048];
    char *jwt = NULL;
    long long now = (long long)time(NULL);
    long t0;
    ehem_rc rc;

    t0 = mono_ms();
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, "/api/auth/token", NULL,
                                 NULL, EHEM_TLS_REQ_DEFAULT, &challenge);
    *get_ms = mono_ms() - t0;
    if (rc != EHEM_OK) {
        fail_msg("raw login: challenge GET failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    assert_true(ehem_json_get_string(challenge, "eid", &eid));
    assert_true(ehem_json_get_string(challenge, "spk", &spk));
    assert_true(ehem_json_get_string(challenge, "jti", &jti));
    assert_int_equal(ehem_b64_std_decode(spk, strlen(spk), peer, sizeof peer),
                     EHEM_X25519_KEYSIZE);

    /* The count the SDK's own sign-ins of this process use (the harness's
     * ehem_test_kdf_iters: 600 000, or EHEM_TEST_KDF_ITERS): the module was
     * initialised at it, so only it derives the key the module knows. The
     * 600 000-round bytes themselves are test_auth.c's fixture test. */
    assert_int_equal(ehem_kdf_pbkdf2_sha256((const uint8_t *)pw, strlen(pw),
                                            (const uint8_t *)eid, strlen(eid),
                                            ehem_test_kdf_iters(), seed,
                                            sizeof seed),
                     EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, priv, pub), EHEM_OK);
    assert_int_equal(ehem_x25519_shared(priv, peer, shared), EHEM_OK);
    assert_int_not_equal(ehem_b64_std_encode(pub, sizeof pub, iss, sizeof iss),
                         (size_t)-1);

    assert_true(snprintf(payload, sizeof payload,
                         "{\"jti\":\"%s\",\"aud\":\"%s\",\"exp\":%lld,"
                         "\"iat\":%lld,\"iss\":\"%s\",\"scope\":%s}",
                         jti, spk, now + 3600, now, iss, scope_json)
                < (int)sizeof payload);
    assert_int_equal(ehem_ejwt_sign(EHEM_EJWT_HEADER, payload, shared,
                                    sizeof shared, &jwt), EHEM_OK);
    assert_true(snprintf(body, sizeof body, "{\"auth\":\"%s\"}", jwt)
                < (int)sizeof body);
    ehem_zeroize(seed, sizeof seed);
    ehem_zeroize(priv, sizeof priv);
    ehem_zeroize(shared, sizeof shared);
    ehem_zeroize(jwt, strlen(jwt));
    ehem_ejwt_free(jwt);
    ehem_json_free(challenge);

    t0 = mono_ms();
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/auth/token", body,
                                 NULL, EHEM_TLS_REQ_DEFAULT, &result);
    *post_ms = mono_ms() - t0;
    ehem_zeroize(body, sizeof body);
    ehem_json_free(result);   /* a bearer on success: discarded unprinted */
    return rc;
}

/* A nine-value array: every value valid and distinct — only the count (more
 * than 8, OAS 263-268) is wrong. */
#define NINE_SCOPES \
    "[\"keymgmt:list\",\"keymgmt:search\",\"keymgmt:get\",\"keymgmt:del\"," \
    "\"keymgmt:gen\",\"keymgmt:upd\",\"keymgmt:imp\",\"keymgmt:derive\"," \
    "\"logger:get\"]"

/* The firmware 1.3.x scope grammar on the target: the device refuses what the
 * client check refuses. A raw login with a valid scope first proves the raw
 * builder (200); then storage:disk2 (valid only in a DEBUG build, OAS 287)
 * and a nine-value array (OAS 263-268) → 400 → EHEM_ERR_ARG / 400. Two
 * refusals stay under the device-wide delay escalation (more than 3 failures
 * → 1500 ms, OAS 736-737). The POST times show the device's reply padding
 * (>= 500 ms for every reply, OAS 734-739) — printed, not asserted. Finally
 * the SDK's own path refuses storage:disk2 with nothing sent.
 * verifies: REQ-AUTH-013 */
static void test_live_scope_grammar_refusals(void **state)
{
    ehem_ctx *ctx = NULL;
    const char *tok = NULL;
    long get_ms = 0, ms = 0;
    ehem_rc rc;
    (void)state;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);

    rc = raw_login(ctx, "\"" LIVE_SCOPE "\"", &get_ms, &ms);
    printf("[test_auth_live] raw login scope \"%s\": rc=%s http=%ld, "
           "challenge GET %ld ms, POST %ld ms\n", LIVE_SCOPE, ehem_rc_str(rc),
           ehem_last_error(ctx)->http_status, get_ms, ms);
    if (rc != EHEM_OK) {
        fail_msg("raw login with a valid scope failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }

    rc = raw_login(ctx, "\"storage:disk2\"", &get_ms, &ms);
    printf("[test_auth_live] raw login scope \"storage:disk2\": rc=%s "
           "http=%ld, challenge GET %ld ms, POST %ld ms\n", ehem_rc_str(rc),
           ehem_last_error(ctx)->http_status, get_ms, ms);
    if (rc == EHEM_OK) {
        printf("[test_auth_live] NOTE: the target ACCEPTS storage:disk2 - a "
               "DEBUG firmware build (OAS 287); leg not asserted, the client "
               "keeps the release rule\n");
    } else {
        assert_int_equal(rc, EHEM_ERR_ARG);
        assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    }

    rc = raw_login(ctx, NINE_SCOPES, &get_ms, &ms);
    printf("[test_auth_live] raw login with a nine-value scope array: rc=%s "
           "http=%ld, challenge GET %ld ms, POST %ld ms\n", ehem_rc_str(rc),
           ehem_last_error(ctx)->http_status, get_ms, ms);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);

    /* The SDK path: refused before any I/O (http_status 0). */
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);
    assert_int_equal(ehem_auth_ensure_token(ctx, "storage:disk2", &tok),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(tok);

    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    ehem_ctx_destroy(ctx);
}

int main(void)
{
    /* No device or no passphrase → skip (reported skipped, not failed). */
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live auth test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        /* checkin_on_login runs FIRST deliberately: its check-in resyncs the
         * device clock, so the TTL assertion in the scope-claim test holds
         * whatever drift the target's RTC has accumulated — no unit's clock
         * offset or speed is assumed (REQ-TEST-009). History: on the fw-1.2.2
         * unit, whose RTC ran ~8 % fast, 24 min of drift shrank the
         * device-stamped TTL to 2164 s — the pathology REQ-AUTH-005 exists to
         * heal. */
        cmocka_unit_test(test_live_checkin_on_login),
        cmocka_unit_test(test_live_token_scope_claim),
        cmocka_unit_test(test_live_prefetch_set),
        /* Last: its two refused logins are the only failures this binary
         * adds to the device-wide failure counter. */
        cmocka_unit_test(test_live_scope_grammar_refusals),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

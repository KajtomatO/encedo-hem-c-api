/*
 * proto_ext.c — bindings for the ExtAuth (auth/ext) API group: the pairing
 * trio init / validate / mac, the unauthenticated login pair request /
 * token, and the confirm engine composing them with the broker client.
 *
 * implements: REQ-AUTH-006, REQ-AUTH-007, REQ-AUTH-009, REQ-AUTH-013,
 *             REQ-API-005
 *
 * Firmware ground truth (encedo_firmware api_auth.c): all three endpoints
 * check fls_state==0 and initialised (else 409) before auth; auth is a
 * Bearer with sub=="U" and a scope PREFIX-matching "auth:ext:pair" or
 * "system:config" — the SDK requests the exact scope "auth:ext:pair"
 * through the ordinary ensure-token path, so 401/403 map per REQ-AUTH-003
 * (no clock check on the pairing trio: its 403 stays EHEM_ERR_SCOPE_DENIED).
 * Claim-value base64 is the STANDARD alphabet with padding (libjwt
 * jwt_Base64encode / wolfSSL Base64_Decode), not base64url.
 */
#include "ehem/auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "context.h"
#include "crypto_shim.h"   /* ehem_zeroize — bearers are sensitive material */
#include "ejwt.h"          /* standard-base64 decoder for arg validation */
#include "json.h"
#include "proto_auth.h"    /* ehem_auth_cache_seed — confirm engine */
#include "proto_common.h"
#include "proto_ext.h"     /* poll-interval test seam */
#include "transport.h"

#define EXT_PAIR_SCOPE "auth:ext:pair"

static char *dup_str(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

/* True iff `s` is standard base64 decoding to exactly 32 bytes (a Curve25519
 * public key or a pairing id). */
static bool is_b64_of_32(const char *s)
{
    uint8_t buf[48];
    size_t n = strlen(s);
    if (n < 43 || n > 46) {   /* 32 bytes → 44 chars padded (43 unpadded) */
        return false;
    }
    return ehem_b64_std_decode(s, n, buf, sizeof buf) == 32;
}

/* Copy REQUIRED string field `key` of `root` into *dst; on a missing field
 * records PROTOCOL detail, on alloc failure NOMEM. Returns EHEM_OK or the
 * failure rc (caller cleans up). */
static ehem_rc req_str(ehem_ctx *ctx, const ehem_json *root, const char *what,
                       const char *key, char **dst)
{
    const char *s;
    if (!ehem_json_get_string(root, key, &s)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing '%s'", what, key);
    }
    *dst = dup_str(s);
    if (*dst == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    return EHEM_OK;
}

/* Serialize {"epk": epk_b64} — shared by init and mac. */
static char *epk_body(const char *epk_b64)
{
    ehem_json *obj = ehem_json_new_object();
    char *body = NULL;
    if (obj != NULL && ehem_json_add_string(obj, "epk", epk_b64)) {
        body = ehem_json_print(obj);
    }
    ehem_json_free(obj);
    return body;
}

/* -------------------------------------------------------------------------- */
/* init                                                                       */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_ext_init(ehem_ctx *ctx, const char *epk_b64,
                      ehem_ext_init_info **out)
{
    ehem_json *root = NULL;
    ehem_ext_init_info *info;
    char *body;
    ehem_rc rc;

    if (ctx == NULL || epk_b64 == NULL || out == NULL) {
        return EHEM_ERR_ARG;
    }
    *out = NULL;
    ehem_ctx_clear_error(ctx);

    /* REQ-AUTH-010: fail fast instead of firing a doomed push. */
    if (ehem_auth_is_mobile(ctx)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_SCOPE_DENIED, 0, NULL,
                             "ext/init: pairing requires a passphrase "
                             "session - the device demands sub=\"U\" and "
                             "mobile bearers carry the authenticator kid; "
                             "call ehem_login() (no push was sent)");
    }

    if (!is_b64_of_32(epk_b64)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/init: epk must be standard base64 of "
                             "exactly 32 bytes");
    }

    body = epk_body(epk_b64);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/auth/ext/init",
                                 body, EXT_PAIR_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    rc = req_str(ctx, root, "auth/ext/init", "request", &info->request);
    if (rc == EHEM_OK) {
        rc = req_str(ctx, root, "auth/ext/init", "eid", &info->eid);
    }
    ehem_json_free(root);
    if (rc != EHEM_OK) {
        ehem_ext_init_free(info);
        return rc;
    }
    *out = info;
    return EHEM_OK;
}

void ehem_ext_init_free(ehem_ext_init_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->request);
    free(info->eid);
    free(info);
}

/* -------------------------------------------------------------------------- */
/* validate                                                                   */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_ext_validate(ehem_ctx *ctx, const char *pid_b64,
                          const char *reply_jwt, ehem_ext_validate_info **out)
{
    ehem_json *root = NULL, *obj;
    ehem_ext_validate_info *info;
    char *body = NULL;
    ehem_rc rc;

    if (ctx == NULL || pid_b64 == NULL || reply_jwt == NULL || out == NULL) {
        return EHEM_ERR_ARG;
    }
    *out = NULL;
    ehem_ctx_clear_error(ctx);

    /* REQ-AUTH-010: fail fast instead of firing a doomed push. */
    if (ehem_auth_is_mobile(ctx)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_SCOPE_DENIED, 0, NULL,
                             "ext/validate: pairing requires a passphrase "
                             "session - the device demands sub=\"U\" and "
                             "mobile bearers carry the authenticator kid; "
                             "call ehem_login() (no push was sent)");
    }

    if (!is_b64_of_32(pid_b64)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/validate: pid must be standard base64 of "
                             "exactly 32 bytes (the device stores the decoded "
                             "pid as a fixed 32-byte descriptor suffix)");
    }
    if (reply_jwt[0] == '\0') {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/validate: reply JWT is empty");
    }

    obj = ehem_json_new_object();
    if (obj != NULL && ehem_json_add_string(obj, "pid", pid_b64) &&
        ehem_json_add_string(obj, "reply", reply_jwt)) {
        body = ehem_json_print(obj);
    }
    ehem_json_free(obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/auth/ext/validate",
                                 body, EXT_PAIR_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* 406 = repo import failed: ExtAuth slot table full (8) OR an
         * identical public key already paired (repo dedup) — the wire does
         * not distinguish them (empty payload); name both in the detail. */
        if (ehem_last_error(ctx)->http_status == 406) {
            return ehem_ctx_fail(ctx, EHEM_ERR_DEVICE, 406, NULL,
                                 "auth/ext/validate: import refused (406) - "
                                 "ExtAuth slots full (max 8) or this "
                                 "authenticator key is already paired");
        }
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    rc = req_str(ctx, root, "auth/ext/validate", "kid", &info->kid);
    if (rc == EHEM_OK) {
        rc = req_str(ctx, root, "auth/ext/validate", "code", &info->code);
    }
    ehem_json_free(root);
    if (rc != EHEM_OK) {
        ehem_ext_validate_free(info);
        return rc;
    }
    *out = info;
    return EHEM_OK;
}

void ehem_ext_validate_free(ehem_ext_validate_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->kid);
    free(info->code);
    free(info);
}

/* -------------------------------------------------------------------------- */
/* mac                                                                        */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_ext_mac(ehem_ctx *ctx, const char *epk_b64,
                     ehem_ext_mac_info **out)
{
    ehem_json *root = NULL;
    ehem_ext_mac_info *info;
    char *body;
    ehem_rc rc;

    if (ctx == NULL || epk_b64 == NULL || out == NULL) {
        return EHEM_ERR_ARG;
    }
    *out = NULL;
    ehem_ctx_clear_error(ctx);

    /* REQ-AUTH-010: fail fast instead of firing a doomed push. */
    if (ehem_auth_is_mobile(ctx)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_SCOPE_DENIED, 0, NULL,
                             "ext/mac: pairing requires a passphrase "
                             "session - the device demands sub=\"U\" and "
                             "mobile bearers carry the authenticator kid; "
                             "call ehem_login() (no push was sent)");
    }

    if (!is_b64_of_32(epk_b64)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/mac: epk must be standard base64 of "
                             "exactly 32 bytes");
    }

    body = epk_body(epk_b64);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/auth/ext/mac",
                                 body, EXT_PAIR_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    rc = req_str(ctx, root, "auth/ext/mac", "nonce", &info->nonce);
    if (rc == EHEM_OK) {
        rc = req_str(ctx, root, "auth/ext/mac", "mac", &info->mac);
    }
    if (rc == EHEM_OK) {
        rc = req_str(ctx, root, "auth/ext/mac", "eid", &info->eid);
    }
    ehem_json_free(root);
    if (rc != EHEM_OK) {
        ehem_ext_mac_free(info);
        return rc;
    }
    *out = info;
    return EHEM_OK;
}

void ehem_ext_mac_free(ehem_ext_mac_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->nonce);
    free(info->mac);
    free(info->eid);
    free(info);
}

/* -------------------------------------------------------------------------- */
/* login pair: request / token (REQ-AUTH-007)                                 */
/* -------------------------------------------------------------------------- */

/*
 * POST an unauthenticated ext-login request with the RTC-403 recovery: the
 * firmware checks "RTC set" before anything else on these endpoints and 403s
 * a device whose clock is unset (fresh boot — KNOWN-ISSUES). Mirror the
 * fetch_challenge pattern (proto_auth.c, REQ-AUTH-004): at most ONE recovery
 * check-in + one retry per binding call, honoring no_auto_checkin and the
 * in_checkin recursion guard. A 403 that stands (recovery off, a second 403,
 * a failed check-in) is the device table's EHEM_ERR_DEVICE "device RTC not
 * set" for both paths (REQ-API-013) — except a check-in the device itself
 * refuses for its state (409: busy, OAS 157-166), which ends the recovery in
 * that EHEM_ERR_STATE (REQ-API-013: a 409 met during a recovery surfaces as
 * STATE); a 409 on the request itself is EHEM_ERR_STATE, no check-in.
 * implements: REQ-AUTH-003 (the RTC 403 of ext/request and ext/token),
 *             REQ-API-013 (a busy 409 met by the recovery's check-in)
 */
static ehem_rc ext_login_post(ehem_ctx *ctx, const char *path,
                              const char *body, ehem_json **root_out)
{
    ehem_rc rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, path, body,
                                         NULL, EHEM_TLS_REQ_DEFAULT, root_out);
    if (rc == EHEM_OK) {
        return EHEM_OK;
    }
    if (ehem_last_error(ctx)->http_status == 403 &&
        !ctx->no_auto_checkin && !ctx->in_checkin) {
        /* Device legs run relaxed: an RTC-broken device's view of its own
         * certificate validity is unreliable (same posture as the login
         * challenge recovery). */
        ehem_rc crc = ehem_checkin_run(ctx, /*relax_device_tls=*/1, NULL);
        if (crc != EHEM_OK) {
            /* Copy the check-in's message out before ehem_ctx_fail overwrites
             * the shared last-error buffer it lives in (no aliasing). A
             * check-in refused for the device state (EHEM_ERR_STATE, a device
             * leg's 409) is the outcome: STATE with the check-in's status, the
             * RTC cause kept in the detail; any other failure keeps the
             * table's rc for the 403. */
            char checkin_detail[EHEM_ERR_MSG_MAX];
            bool busy = (crc == EHEM_ERR_STATE);
            long checkin_status = ehem_last_error(ctx)->http_status;
            snprintf(checkin_detail, sizeof checkin_detail, "%s",
                     ehem_last_error(ctx)->message);
            return ehem_ctx_fail(ctx, busy ? EHEM_ERR_STATE : rc,
                                 busy ? checkin_status : 403, NULL,
                                 "%s: HTTP 403 (device RTC not set; automatic "
                                 "check-in failed: %s)", path, checkin_detail);
        }
        rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, path, body,
                                     NULL, EHEM_TLS_REQ_DEFAULT, root_out);
    }
    return rc;
}

ehem_rc ehem_ext_request(ehem_ctx *ctx, const char *epk_b64, const char *scope,
                         const char *ctx_str, const char *note,
                         ehem_ext_request_info **out)
{
    ehem_json *root = NULL, *obj;
    ehem_ext_request_info *info;
    char *body = NULL;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL || epk_b64 == NULL || scope == NULL || out == NULL) {
        return EHEM_ERR_ARG;
    }
    *out = NULL;
    ehem_ctx_clear_error(ctx);

    if (!is_b64_of_32(epk_b64)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/request: epk must be standard base64 of "
                             "exactly 32 bytes");
    }
    /* The firmware 1.3.x scope grammar replaces the 1.x free-text rule
     * (<= 1023 bytes): ext/request validates the scope like auth/token and
     * answers 400 (OAS 1374-1379), so it is checked here, before any I/O.
     * implements: REQ-AUTH-013 */
    rc = ehem_scope_check(ctx, "ext/request", scope);
    if (rc != EHEM_OK) {
        return rc;
    }
    n = (ctx_str != NULL) ? strlen(ctx_str) : 1;
    if (n < 1 || n > 64) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/request: ctx must be 1..64 chars (the "
                             "firmware silently drops out-of-range values)");
    }
    n = (note != NULL) ? strlen(note) : 1;
    if (n < 1 || n > 128) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/request: note must be 1..128 chars (the "
                             "firmware silently drops out-of-range values)");
    }

    obj = ehem_json_new_object();
    if (obj != NULL && ehem_json_add_string(obj, "epk", epk_b64) &&
        ehem_json_add_string(obj, "scope", scope) &&
        (ctx_str == NULL || ehem_json_add_string(obj, "ctx", ctx_str)) &&
        (note == NULL || ehem_json_add_string(obj, "note", note))) {
        body = ehem_json_print(obj);
    }
    ehem_json_free(obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ext_login_post(ctx, "/api/auth/ext/request", body, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* A 400 after the client checks: the device refused the scope (a
         * target whose rules are narrower) or the epk, which it can still
         * refuse as no valid X25519 key or a low-order point (OAS 1374-1376)
         * — the table's ARG, http 400, both named.
         * implements: REQ-AUTH-013 (the residual device 400) */
        if (rc == EHEM_ERR_ARG && ehem_last_error(ctx)->http_status == 400) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 400, NULL,
                                 "/api/auth/ext/request: HTTP 400 (device "
                                 "refused the request: scope '%s', or the "
                                 "epk - not a valid X25519 key, or a "
                                 "low-order point)", scope);
        }
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    rc = req_str(ctx, root, "auth/ext/request", "authreq", &info->authreq);
    if (rc == EHEM_OK) {
        rc = req_str(ctx, root, "auth/ext/request", "epk", &info->epk);
    }
    ehem_json_free(root);
    if (rc != EHEM_OK) {
        ehem_ext_request_free(info);
        return rc;
    }
    *out = info;
    return EHEM_OK;
}

void ehem_ext_request_free(ehem_ext_request_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->authreq);
    free(info->epk);
    free(info);
}

ehem_rc ehem_ext_token(ehem_ctx *ctx, const char *authreply_jwt,
                       char **token_out)
{
    ehem_json *root = NULL, *obj;
    char *body = NULL;
    const char *s;
    ehem_rc rc;

    if (ctx == NULL || authreply_jwt == NULL || token_out == NULL) {
        return EHEM_ERR_ARG;
    }
    *token_out = NULL;
    ehem_ctx_clear_error(ctx);

    if (authreply_jwt[0] == '\0') {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "ext/token: authreply JWT is empty");
    }

    obj = ehem_json_new_object();
    if (obj != NULL && ehem_json_add_string(obj, "authreply", authreply_jwt)) {
        body = ehem_json_print(obj);
    }
    ehem_json_free(obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ext_login_post(ctx, "/api/auth/ext/token", body, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* 401 = JWT decode/validate/jti failure (incl. an expired or replayed
         * reply); 406 = the reply is well-signed but not acceptable (unknown
         * authenticator, non-"A" scheme, ciphertext fails decrypt/HMAC). Both
         * are "the authenticator's reply did not authenticate" to a caller. */
        long status = ehem_last_error(ctx)->http_status;
        if (status == 401) {
            return ehem_ctx_fail(ctx, EHEM_ERR_AUTH_FAILED, 401, NULL,
                                 "auth/ext/token: reply JWT rejected (401 - "
                                 "bad signature, expired, or replayed nonce)");
        }
        if (status == 406) {
            return ehem_ctx_fail(ctx, EHEM_ERR_AUTH_FAILED, 406, NULL,
                                 "auth/ext/token: reply not acceptable (406 - "
                                 "unknown authenticator, unsupported scheme, "
                                 "or scope ciphertext failed to authenticate)");
        }
        return rc;
    }

    if (!ehem_json_get_string(root, "token", &s)) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "auth/ext/token: response missing 'token'");
    }
    *token_out = dup_str(s);
    ehem_json_free(root);
    if (*token_out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    return EHEM_OK;
}

void ehem_ext_token_free(char *token)
{
    free(token);
}

/* -------------------------------------------------------------------------- */
/* confirm engine (REQ-AUTH-009)                                              */
/* -------------------------------------------------------------------------- */

#define CONFIRM_POLL_INTERVAL_MS 5000L   /* the tester's cadence */

static long g_poll_interval_ms = CONFIRM_POLL_INTERVAL_MS;

void ehem_ext_test_set_poll_interval(long ms)
{
    g_poll_interval_ms = (ms > 0) ? ms : CONFIRM_POLL_INTERVAL_MS;
}

struct ehem_ext_confirm {
    char *notify_url;   /* owned copy, or NULL for the default base */
    char *scope;        /* the cache key the bearer will be seeded under */
    char *eventid;
    int   terminal;     /* approved, denied, or token-redemption failed */
};

/* Local-vs-device clock disagreement (via the authreq's iat) beyond which a
 * broker 401 on event/new is treated as drift, not refusal. The broker has
 * ~ZERO tolerance for a FUTURE iat — live-observed rejecting +14 s
 * (2026-08-06, STEP-M9-055; M8-080 had seen +51 s and picked a 15 s gate,
 * which left a (0,15] s DEAD WINDOW re-entered ~3 min after every resync
 * at the ~8%-fast RTC) — so anything meaningfully ahead of local wall
 * time is evidence; 2 s covers transmission and clock-read jitter. A PAST
 * iat is acceptable to the broker (tokens are valid from iat onward), so
 * the backward gate stays wide: a strongly negative reading means a wrong
 * LOCAL clock, still worth the one resync try. */
#define EXT_BROKER_IAT_FUTURE_SKEW  2
#define EXT_BROKER_IAT_PAST_SKEW   15

/* Best-effort read of a compact JWT's payload `iat` claim (the device's
 * clock as stamped into the authreq), whatever the payload segment's length:
 * an authreq carries one sealed entry per paired app (up to 8) plus ctx,
 * note and the scope (OAS 1305-1307, 9892-9940), so with a few pairings it
 * passes the 1024 characters the 1.x peek stopped at — which then read as
 * "no evidence" and the broker-401 drift recovery silently did not fire.
 * implements: REQ-AUTH-009 (the iat peek sized from the segment) */
static bool peek_jwt_iat(const char *jwt, int64_t *iat_out)
{
    return ehem_jwt_payload_int64(jwt, "iat", 0, iat_out);
}

/* One push attempt: anonymous broker session (event/new REJECTS eid-bound
 * session keys with 404 — probed live) → device authreq → event/new. On
 * success c->eventid is set; the request info and epk are handed back for
 * the caller's drift inspection and freed by the caller either way. */
static ehem_rc confirm_fire_push(ehem_ctx *ctx, struct ehem_ext_confirm *c,
                                 const char *scope, const char *ctx_str,
                                 const char *note,
                                 ehem_ext_request_info **reqi_out,
                                 char **epk_out)
{
    ehem_rc rc;

    *reqi_out = NULL;
    *epk_out = NULL;
    ehem_notify_string_free(c->eventid);
    c->eventid = NULL;

    rc = ehem_notify_session(ctx, c->notify_url, NULL, epk_out);
    if (rc == EHEM_OK) {
        rc = ehem_ext_request(ctx, *epk_out, scope, ctx_str, note, reqi_out);
    }
    if (rc == EHEM_OK) {
        rc = ehem_notify_event_new(ctx, c->notify_url, (*reqi_out)->authreq,
                                   (*reqi_out)->epk, &c->eventid);
    }
    return rc;
}

ehem_rc ehem_ext_confirm_begin(ehem_ctx *ctx, const char *notify_url,
                               const char *scope, const char *ctx_str,
                               const char *note, ehem_ext_confirm **out)
{
    ehem_ext_confirm *c;
    ehem_ext_request_info *reqi = NULL;
    char *epk = NULL;
    ehem_rc rc;

    if (ctx == NULL || scope == NULL || out == NULL) {
        return EHEM_ERR_ARG;
    }
    *out = NULL;

    /* A refused scope fires no leg — no broker session, no device authreq,
     * no push (the device would 400 the ext/request).
     * implements: REQ-AUTH-013 */
    rc = ehem_scope_check(ctx, "confirm", scope);
    if (rc != EHEM_OK) {
        return rc;
    }

    c = calloc(1, sizeof *c);
    if (c == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    c->scope = dup_str(scope);
    if (c->scope == NULL ||
        (notify_url != NULL && (c->notify_url = dup_str(notify_url)) == NULL)) {
        ehem_ext_confirm_cancel(c);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* session (credential-free GET) → device authreq → broker push. */
    rc = confirm_fire_push(ctx, c, scope, ctx_str, note, &reqi, &epk);

    /*
     * Broker clock-drift recovery (REQ-AUTH-009 rev 2, found live at
     * STEP-M8-080): the broker validates the authreq's `iat` against ITS
     * clock with ~zero tolerance for the future — and the device RTC runs
     * ~8% fast (KNOWN-ISSUES), so within minutes of the last sync every
     * event/new 401s with "Cannot handle token prior to (iat …)". Evidence
     * = the authreq's own iat vs local wall time; with drift in evidence,
     * ONE check-in (the firmware resyncs its RTC as a side effect) and one
     * full re-fire — a fresh authreq is mandatory, the old iat stays bad.
     * Without evidence a 401 is a real broker refusal and stays terminal.
     */
    if (rc != EHEM_OK && ehem_last_error(ctx)->http_status == 401 &&
        reqi != NULL && !ctx->no_auto_checkin && !ctx->in_checkin) {
        int64_t iat = 0, drift = 0;
        if (peek_jwt_iat(reqi->authreq, &iat)) {
            drift = iat - (int64_t)time(NULL);
        }
        if (drift > EXT_BROKER_IAT_FUTURE_SKEW ||
            drift < -EXT_BROKER_IAT_PAST_SKEW) {
            if (ehem_checkin_run(ctx, /*relax_device_tls=*/1, NULL)
                    == EHEM_OK) {
                ehem_ext_request_free(reqi);
                ehem_notify_string_free(epk);
                reqi = NULL;
                epk = NULL;
                rc = confirm_fire_push(ctx, c, scope, ctx_str, note,
                                       &reqi, &epk);
            }
        }
    }

    ehem_ext_request_free(reqi);
    ehem_notify_string_free(epk);
    if (rc != EHEM_OK) {
        ehem_ext_confirm_cancel(c);
        return rc;
    }

    /* Push notice (REQ-AUTH-010): the broker accepted the request — tell
     * the consumer WHAT is now waiting on the phone (once per push, incl.
     * after a drift-recovery re-fire). */
    if (ctx->confirm_notice != NULL) {
        ctx->confirm_notice(c->scope, ctx->confirm_timeout_ms,
                            ctx->confirm_notice_arg);
    }

    *out = c;
    return EHEM_OK;
}

ehem_rc ehem_ext_confirm_poll(ehem_ctx *ctx, ehem_ext_confirm *c,
                              ehem_confirm_status *status_out)
{
    ehem_notify_event_result *r = NULL;
    char *token = NULL;
    ehem_rc rc;

    if (ctx == NULL || c == NULL || status_out == NULL) {
        return EHEM_ERR_ARG;
    }
    *status_out = EHEM_CONFIRM_PENDING;
    if (c->terminal) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "confirm: handle already finished (single-use)");
    }

    rc = ehem_notify_event_check(ctx, c->notify_url, c->eventid, &r);
    if (rc != EHEM_OK) {
        return rc;   /* transient: NOT terminal, the caller may poll again */
    }

    if (r->pending) {
        ehem_notify_event_result_free(r);
        return EHEM_OK;
    }

    if (r->denied) {
        ehem_notify_event_result_free(r);
        c->terminal = 1;
        return ehem_ctx_fail(ctx, EHEM_ERR_USER_REJECTED, 0, NULL,
                             "confirm: rejected on the authenticator");
    }

    /* Approved: redeem the authreply and seed the ordinary token cache under
     * the scope the caller asked to confirm (the pre-rewrite string — the
     * cache key bindings look up). */
    rc = ehem_ext_token(ctx, r->authreply, &token);
    ehem_notify_event_result_free(r);
    if (rc != EHEM_OK) {
        c->terminal = 1;   /* re-redeeming the same reply cannot succeed */
        return rc;
    }
    rc = ehem_auth_cache_seed(ctx, c->scope, token);
    ehem_zeroize(token, strlen(token));
    ehem_ext_token_free(token);
    c->terminal = 1;
    if (rc != EHEM_OK) {
        return rc;
    }
    *status_out = EHEM_CONFIRM_APPROVED;
    return EHEM_OK;
}

ehem_rc ehem_ext_confirm_wait(ehem_ctx *ctx, ehem_ext_confirm *c,
                              long timeout_ms)
{
    long elapsed = 0;

    if (ctx == NULL || c == NULL || timeout_ms <= 0) {
        return EHEM_ERR_ARG;
    }

    for (;;) {
        ehem_confirm_status status = EHEM_CONFIRM_PENDING;
        ehem_rc rc = ehem_ext_confirm_poll(ctx, c, &status);
        if (rc != EHEM_OK) {
            return rc;   /* rejected (terminal) or a poll failure (retryable) */
        }
        if (status == EHEM_CONFIRM_APPROVED) {
            return EHEM_OK;
        }
        if (elapsed >= timeout_ms) {
            /* Deliberately NOT terminal: the caller may resume waiting. */
            return ehem_ctx_fail(ctx, EHEM_ERR_CONFIRM_TIMEOUT, 0, NULL,
                                 "confirm: not answered within %ld ms",
                                 timeout_ms);
        }
        {
            long step = g_poll_interval_ms;
            if (step > timeout_ms - elapsed) {
                step = timeout_ms - elapsed;
            }
            ehem_proto_sleep_ms(step);
            elapsed += step;
        }
    }
}

void ehem_ext_confirm_cancel(ehem_ext_confirm *c)
{
    if (c == NULL) {
        return;
    }
    free(c->notify_url);
    free(c->scope);
    free(c->eventid);
    free(c);
}

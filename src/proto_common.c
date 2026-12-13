/*
 * proto_common.c — shared request path for protocol bindings: bearer injection
 * (REQ-AUTH-003), the automatic expired-certificate recovery (REQ-NET-005), the
 * HTTP→rc mapping (the device table of REQ-API-013 beside the generic 1.x
 * table for the cloud legs), the device request limits checked before
 * anything is sent (REQ-NET-007), the optional client-side request pace
 * (REQ-NET-006), the secret-bearing request flag (REQ-API-014), and the
 * any-token posture of EHEM_PROTO_SCOPE_ANY (REQ-OPS-010).
 */
#define _POSIX_C_SOURCE 199309L   /* nanosleep / struct timespec under -std=c99 */

#include "proto_common.h"
#include "proto_auth.h"
#include "crypto_shim.h"          /* ehem_zeroize */
#include "ehem/system.h"          /* ehem_checkin_info — the recovery's leg 3 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#  include <windows.h>            /* Sleep() — MinGW has no POSIX nanosleep */
#else
#  include <time.h>               /* nanosleep / struct timespec */
#endif

/* implements: REQ-NET-006 (client-side request pacing) */
void ehem_proto_sleep_ms(long ms)
{
    if (ms <= 0) {
        return;
    }
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    {
        struct timespec ts;
        ts.tv_sec  = (time_t)(ms / 1000);
        ts.tv_nsec = (long)(ms % 1000) * 1000000L;
        (void)nanosleep(&ts, NULL);
    }
#endif
}

/* The generic 1.x table — kept for the cloud legs (absolute URLs: the check-in
 * relay, the tls-recover register call) and the notification broker, whose
 * statuses say nothing about the device's state (REQ-API-013). */
ehem_rc ehem_proto_map_http_status(long status)
{
    switch (status) {
    case 401: return EHEM_ERR_AUTH_FAILED;
    case 403: return EHEM_ERR_SCOPE_DENIED;
    case 404: return EHEM_ERR_NOT_FOUND;
    default:
        if (status >= 400) {
            return EHEM_ERR_DEVICE;   /* other 4xx/5xx: service-reported error */
        }
        return EHEM_ERR_PROTOCOL;     /* unexpected 1xx/3xx for this API */
    }
}

/* The four auth endpoints that check the device clock first: a 403 there is
 * "RTC not set" (OAS 345, 643-646, 716, 863, 934, 1312, 1417), a device-state
 * precondition, not an authorisation failure. Exact paths: ext/init,
 * ext/validate and ext/mac check no clock (their 403 is scope / role). */
static bool is_rtc_path(const char *path)
{
    return strcmp(path, "/api/auth/token") == 0 ||
           strcmp(path, "/api/auth/init") == 0 ||
           strcmp(path, "/api/auth/ext/request") == 0 ||
           strcmp(path, "/api/auth/ext/token") == 0;
}

/*
 * The 2.0 device status table (firmware 1.3.x, OAS 334-358; the status
 * clean-up "not found -> 404, device state -> 409, wrong JSON type -> 400",
 * OAS 434-435).
 * implements: REQ-API-013 (the device table), REQ-AUTH-003 (its auth rows:
 *             the RTC 403 of the four clock-checking auth endpoints)
 */
ehem_rc ehem_proto_map_device_status(const char *path, long status)
{
    switch (status) {
    case 400:                 /* bad input */
    case 413:                 /* JSON body > 7300 B */
    case 418:                 /* TLS required (plain HTTP on keymgmt / crypto) */
        return EHEM_ERR_ARG;
    case 401:
        return EHEM_ERR_AUTH_FAILED;
    case 403:
        return (path != NULL && is_rtc_path(path)) ? EHEM_ERR_DEVICE
                                                   : EHEM_ERR_SCOPE_DENIED;
    case 404:
        return EHEM_ERR_NOT_FOUND;
    case 409:                 /* state conflict */
    case 503:                 /* remote soft brick (FLS 0x80) */
        return EHEM_ERR_STATE;
    default:
        if (status >= 400) {
            return EHEM_ERR_DEVICE;   /* 405 / 406 / 411 / 412 / 414 / 5xx */
        }
        return EHEM_ERR_PROTOCOL;     /* unexpected 1xx/3xx for this API */
    }
}

/* The message class of a device status (REQ-API-013's table, row by row), or
 * NULL for the rows that read plain "HTTP <n>". */
static const char *device_status_class(const char *path, long status)
{
    switch (status) {
    case 400: return "rejected input";
    case 401: return "authentication";
    case 403:
        return (path != NULL && is_rtc_path(path))
                   ? "device RTC not set"
                   : "scope, role or device policy";
    case 404: return "not found";
    case 406: return "operation failed";
    case 409: return "device state: not initialised / already initialised / "
                     "busy / self-test failure / exists / read-only / "
                     "repository not ready or full";
    case 413: return "request body too large";
    case 418: return "TLS required: use an https:// URL";
    case 503: return "device remotely locked (soft brick); only check-in is "
                     "served";
    default:  return NULL;
    }
}

/* A device request names a path on the context's base URL; an absolute
 * http(s):// URL is a cloud leg (the test join_url applies). */
static bool is_device_path(const char *path)
{
    return path != NULL && path[0] == '/';
}

/* True iff `scope` is the any-token sentinel (proto_common.h, REQ-OPS-010). */
static bool is_scope_any(const char *scope)
{
    return scope != NULL && strcmp(scope, EHEM_PROTO_SCOPE_ANY) == 0;
}

/*
 * A 401 to an any-token request that the request path does not retry: sent
 * without a bearer (rule 3 — the device is initialised), or with one while no
 * session can acquire another. EHEM_ERR_AUTH_FAILED, http_status 401, the
 * log-in hint; a secret-bearing request keeps the body out of
 * device_payload (REQ-API-014).
 * implements: REQ-OPS-010 (the "log in first" 401)
 */
static ehem_rc fail_any_401(ehem_ctx *ctx, const char *path,
                            const ehem_response *resp, unsigned flags,
                            bool sent_bearer)
{
    const char *payload = ((flags & EHEM_PROTO_SECRET) != 0u)
                              ? NULL : (const char *)resp->body;
    if (!sent_bearer) {
        return ehem_ctx_fail(ctx, EHEM_ERR_AUTH_FAILED, 401, payload,
                             "%s: HTTP 401 (device is initialised: log in "
                             "first (ehem_login or ehem_login_mobile))", path);
    }
    return ehem_ctx_fail(ctx, EHEM_ERR_AUTH_FAILED, 401, payload,
                         "%s: HTTP 401 (the cached bearer was refused and no "
                         "session is in effect to acquire another: log in "
                         "first (ehem_login or ehem_login_mobile))", path);
}

/* Record a non-2xx response on the context: the device table with its message
 * class (and, on a scope 403, the declared scope — 1.3.1 error bodies are
 * empty, OAS 327) for a device request, the generic table for a cloud leg.
 * A secret-bearing request records no device_payload (REQ-API-014). */
static ehem_rc fail_http_status(ehem_ctx *ctx, const char *path,
                                const char *scope, const ehem_response *resp,
                                unsigned flags)
{
    const char *payload = ((flags & EHEM_PROTO_SECRET) != 0u)
                              ? NULL : (const char *)resp->body;
    const char *cls;

    if (!is_device_path(path)) {
        return ehem_ctx_fail(ctx, ehem_proto_map_http_status(resp->status),
                             resp->status, payload, "%s: HTTP %ld",
                             path, resp->status);
    }
    cls = device_status_class(path, resp->status);
    if (cls == NULL) {
        return ehem_ctx_fail(ctx,
                             ehem_proto_map_device_status(path, resp->status),
                             resp->status, payload, "%s: HTTP %ld",
                             path, resp->status);
    }
    if (resp->status == 403 && scope != NULL && !is_rtc_path(path)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_SCOPE_DENIED, 403, payload,
                             "%s: HTTP 403 (%s; declared scope '%s')",
                             path, cls,
                             is_scope_any(scope) ? "any valid token" : scope);
    }
    return ehem_ctx_fail(ctx, ehem_proto_map_device_status(path, resp->status),
                         resp->status, payload, "%s: HTTP %ld (%s)",
                         path, resp->status, cls);
}

/* Every record above (and fail_any_401's) starts "<path>: HTTP "; a binding
 * recognises the route's own answer by that prefix (proto_common.h). */
#define DEVICE_RECORD_SEP ": HTTP "

bool ehem_proto_device_answered(ehem_ctx *ctx, const char *path, long status)
{
    const ehem_error *e = ehem_last_error(ctx);
    size_t n = strlen(path);
    return e->http_status == status && strncmp(e->message, path, n) == 0 &&
           strncmp(e->message + n, DEVICE_RECORD_SEP,
                   sizeof DEVICE_RECORD_SEP - 1u) == 0;
}

/*
 * The device request limits (firmware 1.3.x), checked before a token is
 * acquired or anything is sent: a JSON body over MAX_POST_JSON_BODY is
 * refused with 413 before the device reads it (OAS 104, 352), and
 * /api/keymgmt/ and /api/crypto/ answer 418 over plain HTTP (OAS 289-296) —
 * after the device has seen the bearer (it checks the token first,
 * Firmware/src/api_keymgmt.c:226-235), so sending would put a keymgmt /
 * crypto token on a cleartext link. Device requests only: a cloud leg
 * (absolute URL) is not bound by either rule. /api/auth/ and /api/system/
 * stay usable over http:// (the wipe after the 1.3.1 upgrade, OAS 452-463).
 * implements: REQ-NET-007
 */
static ehem_rc precheck_device_request(ehem_ctx *ctx, const char *path,
                                       const char *json_body)
{
    if (!is_device_path(path)) {
        return EHEM_OK;
    }
    if (json_body != NULL) {
        size_t n = strlen(json_body);
        if (n > EHEM_DEVICE_JSON_BODY_MAX) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: request body %lu B exceeds the device "
                                 "limit of %lu B", path, (unsigned long)n,
                                 (unsigned long)EHEM_DEVICE_JSON_BODY_MAX);
        }
    }
    if (ctx->url != NULL && strncmp(ctx->url, "http://", 7) == 0 &&
        (strncmp(path, "/api/keymgmt/", 13) == 0 ||
         strncmp(path, "/api/crypto/", 12) == 0)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: TLS required: the device serves "
                             "/api/keymgmt/ and /api/crypto/ only over "
                             "https://", path);
    }
    return EHEM_OK;
}

bool ehem_proto_is_kid_hex(const char *s)
{
    size_t i;
    for (i = 0; i < EHEM_PROTO_KID_HEX_LEN; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return s[EHEM_PROTO_KID_HEX_LEN] == '\0';
}

/* Build an "Authorization: Bearer <token>" header value (heap; release with
 * free_bearer). */
static char *make_bearer(const char *token)
{
    size_t n = strlen(token);
    char *v = malloc(7 + n + 1);   /* "Bearer " is 7 chars */
    if (v != NULL) {
        memcpy(v, "Bearer ", 7);
        memcpy(v + 7, token, n + 1);
    }
    return v;
}

/* The header value is a copy of a bearer: wiped like the cache's own copy
 * (REQ-AUTH-002) before it is released. NULL-safe. */
static void free_bearer(char *value)
{
    if (value != NULL) {
        ehem_zeroize(value, strlen(value));
        free(value);
    }
}

/* Release a response body handed out by the request path: zeroized first —
 * for a secret-bearing request that is the reply's secret, for any other a
 * few bytes of hygiene (REQ-API-014). NULL-safe. */
static void free_body(char *body, size_t len)
{
    if (body != NULL) {
        ehem_zeroize(body, len);
        free(body);
    }
}

/*
 * The end of the recovery's detail when the retry after a completed check-in
 * still meets the expired certificate: what the check-in's leg-3 `newcrt`
 * said about the delivered certificate (OAS 1.3.1 10304-10314; decision
 * D18) — "OK" (cert_updated: accepted, served after the next reboot, OAS
 * 1949), any other value (refused; the contract's other value is "ERROR"),
 * or absent (the cloud sent none). The SDK never reboots the device itself:
 * a reboot ends every bearer of every user of the module (OAS 216-221).
 * implements: REQ-NET-005
 */
static const char *recovery_outcome(const ehem_checkin_info *info)
{
    if (info == NULL || info->newcrt == NULL) {
        return ", but the cloud delivered no certificate";
    }
    if (info->cert_updated) {
        return ": the device accepted the renewed certificate; reboot "
               "required to apply (ehem_system_reboot)";
    }
    return ", but the device refused the delivered certificate";
}

/* One transport send with the request assembled from ctx + args. `bearer`, when
 * non-NULL, is the full "Bearer <token>" Authorization value. */
static ehem_rc do_send(ehem_ctx *ctx, const ehem_transport *t,
                       ehem_http_method method, const char *path,
                       const char *json_body, const char *bearer,
                       ehem_tls_req_override tls_override,
                       int fresh_connection, ehem_response *resp)
{
    ehem_header headers[3];
    size_t header_count = 0;
    ehem_request req;

    headers[header_count].name  = "Accept";
    headers[header_count].value = "application/json";
    header_count++;
    if (json_body != NULL) {
        headers[header_count].name  = "Content-Type";
        headers[header_count].value = "application/json";
        header_count++;
    }
    if (bearer != NULL) {
        headers[header_count].name  = "Authorization";
        headers[header_count].value = bearer;
        header_count++;
    }

    memset(&req, 0, sizeof req);
    req.method             = method;
    req.path               = path;
    req.headers            = headers;
    req.header_count       = header_count;
    req.body               = (const uint8_t *)json_body;
    req.body_len           = (json_body != NULL) ? strlen(json_body) : 0;
    req.connect_timeout_ms = ctx->connect_timeout_ms;
    req.total_timeout_ms   = ctx->total_timeout_ms;
    req.tls_override       = tls_override;
    req.fresh_connection   = fresh_connection;

    memset(resp, 0, sizeof *resp);
    /* Client-side pacing (REQ-NET-006): throttle back-to-back requests for
     * rate-sensitive devices. Applies to every dispatch, retries included. */
    ehem_proto_sleep_ms(ctx->request_pace_ms);
    return ehem_transport_send(t, &req, resp);
}

/* The shared request path behind ehem_proto_request_raw / _json / _json_flags
 * and ehem_proto_request_any_2xx: the body handed out in *body_out, its length
 * (body_len, the NUL excluded) in *len_out. `flags` EHEM_PROTO_SECRET keeps
 * the reply out of device_payload. `empty_2xx_ok`: an empty 2xx body is
 * success (*body_out NULL, *len_out 0) instead of EHEM_ERR_PROTOCOL.
 * `status_out`, when non-NULL, receives the status of `path`'s own final
 * reply: the 2xx of a success, or the non-2xx status the device table mapped;
 * it is left alone when the failure did not come from such a reply
 * (precheck, auth layer, transport, recovery).
 * implements: REQ-API-014 (the request path's part: no device_payload for a
 *             secret-bearing request, every bearer copy wiped) */
static ehem_rc request_raw(ehem_ctx *ctx, ehem_http_method method,
                           const char *path, const char *json_body,
                           const char *scope,
                           ehem_tls_req_override tls_override,
                           unsigned flags, bool empty_2xx_ok,
                           char **body_out, size_t *len_out,
                           long *status_out)
{
    const ehem_transport *t = ehem_ctx_transport(ctx);
    ehem_response resp;
    char *bearer = NULL;
    ehem_rc rc;

    if (t == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL, "no transport configured");
    }

    /* Device request limits (REQ-NET-007): refused before the bearer below is
     * acquired, so a doomed request costs no login and no network I/O. */
    rc = precheck_device_request(ctx, path, json_body);
    if (rc != EHEM_OK) {
        return rc;
    }

    /* Authenticated request (REQ-AUTH-003): acquire a bearer for the declared
     * scope — one value, or the set an operation needs in one token
     * (REQ-AUTH-014) — up front so it rides on every attempt (incl. a
     * cert-recovery resend). A NULL scope is an unauthenticated binding / the
     * login itself. EHEM_PROTO_SCOPE_ANY takes the any-token choice
     * (REQ-OPS-010): a cached bearer, a keymgmt:search one, or no header
     * (token NULL).
     * implements: REQ-OPS-010 (the any-token header in the shared path) */
    if (scope != NULL) {
        const char *token = NULL;
        rc = is_scope_any(scope) ? ehem_auth_any_token(ctx, &token)
                                 : ehem_auth_ensure_token(ctx, scope, &token);
        if (rc != EHEM_OK) {
            return rc;   /* auth layer already recorded last-error */
        }
        if (token != NULL) {
            bearer = make_bearer(token);
            if (bearer == NULL) {
                return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL,
                                     "out of memory");
            }
        }
    }

    rc = do_send(ctx, t, method, path, json_body, bearer, tls_override, 0, &resp);

    /*
     * Automatic certificate recovery (REQ-NET-005): only when the failure is
     * classified as "peer certificate EXPIRED", recovery is enabled, and this
     * request is not itself part of a check-in (recursion guard). The check-in
     * refreshes the device certificate; the original request is then retried
     * once on a fresh connection under the normal TLS posture (carrying the
     * same bearer). A failed check-in returns the original error — except a
     * check-in the device refused for its state (EHEM_ERR_STATE, a device
     * leg's 409: busy with a software install or the post-init disk format,
     * OAS 157-166), which surfaces as that STATE (REQ-API-013: a 409 met
     * during a recovery surfaces as STATE, nothing loops). A retry that still
     * meets the expired certificate returns the original error with what the
     * check-in's leg 3 said about the delivered certificate (recovery_outcome)
     * — firmware 1.3.x serves an accepted renewal only after a reboot, and
     * this path never sends one (no /api/system/reboot, decision D18).
     * implements: REQ-API-013 (a busy 409 met by the recovery's check-in),
     *             REQ-NET-005 (the check-in run with a result; the detail per
     *             leg-3 newcrt; never an automatic reboot)
     */
    if (rc != EHEM_OK && ehem_transport_last_tls_expired(t) &&
        !ctx->no_auto_checkin && !ctx->in_checkin &&
        tls_override == EHEM_TLS_REQ_DEFAULT) {
        char orig_detail[256];
        ehem_checkin_info *delivered = NULL;
        ehem_rc orig_rc = rc;
        ehem_rc crc;

        snprintf(orig_detail, sizeof orig_detail, "%s",
                 ehem_transport_last_detail(t));

        crc = ehem_checkin_run(ctx, /*relax_device_tls=*/1, &delivered);
        if (crc != EHEM_OK) {
            /* Copy the check-in's message out before ehem_ctx_fail writes the
             * context's last-error buffer it lives in (no aliasing). */
            char checkin_detail[EHEM_ERR_MSG_MAX];
            bool busy = (crc == EHEM_ERR_STATE);
            long checkin_status = ehem_last_error(ctx)->http_status;
            snprintf(checkin_detail, sizeof checkin_detail, "%s",
                     ehem_last_error(ctx)->message);
            ehem_checkin_result_free(delivered);   /* NULL on a failed run */
            free_bearer(bearer);
            rc = ehem_ctx_fail(ctx, busy ? EHEM_ERR_STATE : orig_rc,
                               busy ? checkin_status : 0, NULL,
                               "%s: %s (automatic check-in recovery failed: %s)",
                               path, orig_detail, checkin_detail);
            ctx->last_error.tls_expired = 1;   /* the verdict that started this */
            return rc;
        }
        rc = do_send(ctx, t, method, path, json_body, bearer, tls_override,
                     /*fresh_connection=*/1, &resp);
        if (rc == EHEM_OK) {
            /* The retry verified against the device: the refresh took effect. */
            ctx->cert_refreshed = true;
        } else if (ehem_transport_last_tls_expired(t)) {
            free_bearer(bearer);
            rc = ehem_ctx_fail(ctx, orig_rc, 0, NULL,
                               "%s: %s; check-in completed%s",
                               path, orig_detail, recovery_outcome(delivered));
            ehem_checkin_result_free(delivered);
            ctx->last_error.tls_expired = 1;
            return rc;
        }
        ehem_checkin_result_free(delivered);
    }

    if (rc != EHEM_OK) {
        int expired = ehem_transport_last_tls_expired(t);
        free_bearer(bearer);
        rc = ehem_ctx_fail(ctx, rc, 0, NULL, "%s: %s",
                           path, ehem_transport_last_detail(t));
        /* Public classification of the one recoverable TLS failure
         * (ehem_error.tls_expired) — also when auto-recovery is off. */
        ctx->last_error.tls_expired = expired ? 1 : 0;
        return rc;
    }

    /*
     * Sanctioned auth retry (REQ-AUTH-003): a 401 on an authenticated request
     * means the device rejected the token we sent (typically invalidated
     * server-side, e.g. after a reboot). Drop the cache entry that served it
     * — for every member of its scope set — re-acquire once for that entry's
     * whole set, and retry once — fresh connection, and WITHOUT re-running
     * cert recovery, so it composes with (does not multiply) the REQ-NET-005
     * retry. A second 401 falls through to the mapping below →
     * EHEM_ERR_AUTH_FAILED.
     * implements: REQ-AUTH-003 (the 401 set retry), REQ-AUTH-014 (the 401
     *             rule: the dropped entry's set comes back in one
     *             acquisition)
     *
     * An any-token request (REQ-OPS-010) sent WITHOUT a bearer has nothing
     * to retry: its 401 is the initialised device asking for a login. Sent
     * with one, the retry's bearer is a fresh keymgmt:search acquisition
     * when a session is in effect (ehem_auth_any_reacquire); without a
     * session the 401 stands.
     * implements: REQ-OPS-010 (the any-token 401 handling)
     */
    if (resp.status == 401 && scope != NULL) {
        const char *token = NULL;
        bool any = is_scope_any(scope);

        if (any && (bearer == NULL || !ehem_auth_has_session(ctx))) {
            bool sent = (bearer != NULL);
            if (sent) {
                /* Drop the refused bearer; without a session nothing is
                 * acquired (token stays NULL). */
                (void)ehem_auth_any_reacquire(ctx, bearer + 7, &token);
                free_bearer(bearer);
                bearer = NULL;
            }
            if (status_out != NULL) {
                *status_out = 401;       /* this path's own refusal */
            }
            rc = fail_any_401(ctx, path, &resp, flags, sent);
            ehem_response_free(&resp);
            return rc;
        }
        ehem_response_free(&resp);

        /* `bearer` is "Bearer <token>": the cache entry is found by the
         * token it sent. */
        rc = any ? ehem_auth_any_reacquire(ctx, bearer + 7, &token)
                 : ehem_auth_reacquire(ctx, scope, bearer + 7, &token);
        free_bearer(bearer);
        bearer = NULL;
        if (rc != EHEM_OK) {
            return rc;
        }
        bearer = make_bearer(token);
        if (bearer == NULL) {
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
        rc = do_send(ctx, t, method, path, json_body, bearer, tls_override,
                     /*fresh_connection=*/1, &resp);
        if (rc != EHEM_OK) {
            free_bearer(bearer);
            return ehem_ctx_fail(ctx, rc, 0, NULL, "%s: %s",
                                 path, ehem_transport_last_detail(t));
        }
    }

    free_bearer(bearer);

    /* A device request maps through the 2.0 device table, a cloud leg
     * (absolute URL) through the generic 1.x table (REQ-API-013). */
    if (resp.status < 200 || resp.status >= 300) {
        if (status_out != NULL) {
            *status_out = resp.status;   /* this path's own refusal */
        }
        rc = fail_http_status(ctx, path, scope, &resp, flags);
        ehem_response_free(&resp);
        return rc;
    }

    if (resp.body == NULL || resp.body_len == 0) {
        if (status_out != NULL) {
            *status_out = resp.status;   /* the path's own (empty) 2xx */
        }
        if (empty_2xx_ok) {
            ehem_response_free(&resp);
            return EHEM_OK;          /* *body_out stays NULL, *len_out 0 */
        }
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, resp.status, NULL,
                           "%s: empty response body", path);
        ehem_response_free(&resp);
        return rc;
    }

    /* Hand the body to the caller; free the rest of the response. */
    if (status_out != NULL) {
        *status_out = resp.status;
    }
    *body_out = (char *)resp.body;
    *len_out = resp.body_len;
    resp.body = NULL;
    resp.body_len = 0;
    ehem_response_free(&resp);
    return EHEM_OK;
}

ehem_rc ehem_proto_request_raw(ehem_ctx *ctx, ehem_http_method method,
                               const char *path, const char *json_body,
                               const char *scope,
                               ehem_tls_req_override tls_override,
                               char **body_out)
{
    size_t len = 0;
    return request_raw(ctx, method, path, json_body, scope, tls_override, 0u,
                       false, body_out, &len, NULL);
}

/* implements: REQ-SYS-017 (the internal empty-2xx variant: a 202 or 200 with
 * an empty body is a success; the cross-cutting study's empty-2xx-helper),
 * REQ-SYS-016 (the reply status that tells a defrag route's own 503 from an
 * auth-layer one) */
ehem_rc ehem_proto_request_any_2xx(ehem_ctx *ctx, ehem_http_method method,
                                   const char *path, const char *json_body,
                                   const char *scope,
                                   ehem_tls_req_override tls_override,
                                   char **body_out, long *status_out)
{
    size_t len = 0;
    *body_out = NULL;
    *status_out = 0;
    return request_raw(ctx, method, path, json_body, scope, tls_override, 0u,
                       true, body_out, &len, status_out);
}

/* implements: REQ-API-014 (EHEM_PROTO_SECRET: the reply parsed with the
 *             pre-check, never copied into device_payload, the body wiped
 *             before release on every path), REQ-API-013 (the reply status
 *             a binding keys route-specific detail on — REQ-OPS-012) */
ehem_rc ehem_proto_request_json_status(ehem_ctx *ctx, ehem_http_method method,
                                       const char *path, const char *json_body,
                                       const char *scope,
                                       ehem_tls_req_override tls_override,
                                       unsigned flags, ehem_json **root_out,
                                       long *status_out)
{
    bool secret = (flags & EHEM_PROTO_SECRET) != 0u;
    char *body = NULL;
    size_t body_len = 0;
    ehem_json *root;
    ehem_rc rc;

    *status_out = 0;
    rc = request_raw(ctx, method, path, json_body, scope, tls_override, flags,
                     false, &body, &body_len, status_out);
    if (rc != EHEM_OK) {
        return rc;
    }

    root = secret ? ehem_json_parse_secret(body, strlen(body))
                  : ehem_json_parse(body, strlen(body));
    if (root == NULL || !ehem_json_is_object(root)) {
        /* A secret-bearing reply names the path and the reason only. */
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, secret ? NULL : body,
                           "%s: %s", path,
                           (root == NULL) ? "malformed JSON response"
                                          : "response is not a JSON object");
        if (secret) {
            ehem_json_free_secret(root);   /* NULL-safe */
        } else {
            ehem_json_free(root);
        }
        free_body(body, body_len);
        return rc;
    }

    free_body(body, body_len);
    *root_out = root;
    return EHEM_OK;
}

ehem_rc ehem_proto_request_json_flags(ehem_ctx *ctx, ehem_http_method method,
                                      const char *path, const char *json_body,
                                      const char *scope,
                                      ehem_tls_req_override tls_override,
                                      unsigned flags, ehem_json **root_out)
{
    long status = 0;
    return ehem_proto_request_json_status(ctx, method, path, json_body, scope,
                                          tls_override, flags, root_out,
                                          &status);
}

ehem_rc ehem_proto_request_json(ehem_ctx *ctx, ehem_http_method method,
                                const char *path, const char *json_body,
                                const char *scope,
                                ehem_tls_req_override tls_override,
                                ehem_json **root_out)
{
    return ehem_proto_request_json_flags(ctx, method, path, json_body, scope,
                                         tls_override, 0u, root_out);
}

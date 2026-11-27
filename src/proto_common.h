/*
 * proto_common.h — shared request/response machinery for protocol bindings.
 *
 * implements: REQ-AUTH-003 (the authenticated request path — bearer injection
 *             for a scoped request, single 401 re-acquire+retry, 403 →
 *             SCOPE_DENIED), REQ-NET-005 (the automatic certificate recovery
 *             lives in the common send path so every binding — M1 system, M2+
 *             auth/keymgmt — inherits it), REQ-API-013 (the device status
 *             table beside the generic cloud table, shared by all bindings)
 *             and REQ-NET-007 (the device request limits).
 *
 * INTERNAL header. A binding calls ehem_proto_request_json() (or _raw for
 * verbatim-body flows like check-in) and gets back either a parsed JSON
 * object / raw body, or a mapped ehem_rc with last-error detail already
 * recorded on the context.
 */
#ifndef EHEM_PROTO_COMMON_H
#define EHEM_PROTO_COMMON_H

#include "context.h"
#include "json.h"
#include "transport.h"

/* Public typedef lives in <ehem/system.h>; forward-declared here so this
 * header need not pull a public binding header. */
struct ehem_checkin_info;

/*
 * Map a non-2xx HTTP status to an ehem_rc — two tables (REQ-API-013):
 *
 * ehem_proto_map_device_status() — the 2.0 table for a DEVICE request (a
 * `path` starting with '/'): 400 / 413 / 418 → EHEM_ERR_ARG; 401 →
 * EHEM_ERR_AUTH_FAILED; 403 → EHEM_ERR_SCOPE_DENIED, except on the four
 * clock-checking auth endpoints (GET / POST /api/auth/token, GET / POST
 * /api/auth/init, POST /api/auth/ext/request, POST /api/auth/ext/token),
 * where it is EHEM_ERR_DEVICE "device RTC not set"; 404 →
 * EHEM_ERR_NOT_FOUND; 409 / 503 → EHEM_ERR_STATE; any other status ≥ 400 →
 * EHEM_ERR_DEVICE; 1xx / 3xx → EHEM_ERR_PROTOCOL. `path` may be NULL (no
 * RTC exception then).
 *
 * ehem_proto_map_http_status() — the generic 1.x table for the cloud legs
 * (absolute URLs: the check-in relay, the tls-recover register call) and the
 * notification broker: 401 → AUTH_FAILED, 403 → SCOPE_DENIED, 404 →
 * NOT_FOUND, other ≥ 400 → DEVICE, 1xx / 3xx → PROTOCOL.
 */
ehem_rc ehem_proto_map_device_status(const char *path, long status);
ehem_rc ehem_proto_map_http_status(long status);

/* The device's JSON body limit (firmware MAX_POST_JSON_BODY = 5 × MSS,
 * Firmware/src/api.h:78; OAS 104, 352): a device request whose body is longer
 * is refused locally with EHEM_ERR_ARG (REQ-NET-007). Internal — documented
 * in docs/API-GUIDE.md, no public macro. */
#define EHEM_DEVICE_JSON_BODY_MAX 7300

/* Portable millisecond sleep (nanosleep / Sleep). <=0 is a no-op. Shared by
 * request pacing (REQ-NET-006) and the confirm engine's poll cadence
 * (REQ-AUTH-009) — the strict-C99 tree has exactly one sleep primitive. */
void ehem_proto_sleep_ms(long ms);

/* A key id on the wire is exactly 32 hex chars (16 bytes). Shared by every
 * binding that takes a kid (keymgmt, crypto). Stops at the first non-hex
 * byte, so a short string is safe. */
#define EHEM_PROTO_KID_HEX_LEN 32
bool ehem_proto_is_kid_hex(const char *s);

/*
 * Perform one JSON exchange: send `method` to `path` (relative to the device
 * base URL, or an absolute http(s):// URL for the check-in cloud leg) with an
 * optional NUL-terminated JSON body, and return the response body in
 * *body_out (malloc'd, NUL-terminated; caller frees).
 *
 * `scope` selects the authentication posture (REQ-AUTH-003):
 *   - NULL       → unauthenticated request (status, version, check-in, and the
 *                  login exchange itself); no Authorization header is sent.
 *   - non-NULL   → one scope value, or a SET of up to 8 values separated by
 *                  single spaces for an operation that needs several scopes
 *                  in ONE token (X-Wing, HPKE with ext_kid: "keymgmt:use:<kid>
 *                  keymgmt:use:<ext_kid>" — REQ-AUTH-014, proto_auth.h):
 *                  obtain a bearer covering it from the cache (REQ-AUTH-002)
 *                  and send `Authorization: Bearer <token>`. A 401 with that
 *                  token triggers exactly one re-acquire + retry (the token
 *                  was invalidated server-side): the cache entry that served
 *                  it is dropped for every member of its set and that whole
 *                  set re-acquired once (ehem_auth_reacquire); a second 401
 *                  maps to EHEM_ERR_AUTH_FAILED. A scope 403 names the
 *                  declared value or set in the detail.
 *
 * Handles uniformly, recording ehem_last_error detail and returning the
 * mapped rc on every failure path:
 *   - the device request limits (REQ-NET-007), checked first — before the
 *     token acquisition and any I/O — for a device path only: a JSON body
 *     over EHEM_DEVICE_JSON_BODY_MAX bytes, or a /api/keymgmt/ or
 *     /api/crypto/ path on an http:// context → EHEM_ERR_ARG, http_status 0;
 *   - token acquisition failure for a non-NULL scope (EHEM_ERR_AUTH_* etc.);
 *   - transport-level failure (incl. the automatic expired-cert check-in
 *     recovery + single retry, REQ-NET-005 — unless this request itself is
 *     part of a check-in, ctx->in_checkin);
 *   - non-2xx HTTP status: a device path through the device table (with the
 *     row's message class; a scope 403 names the declared scope), an
 *     absolute URL through the generic table — both keep the payload;
 *   - empty response body (EHEM_ERR_PROTOCOL).
 * The auth retry and the check-in retry compose but do not multiply: at most
 * one of each per request.
 *
 * `tls_override` is EHEM_TLS_REQ_DEFAULT for normal binding traffic; the
 * check-in flow passes RELAX (device legs) / VERIFY (cloud leg).
 */
ehem_rc ehem_proto_request_raw(ehem_ctx *ctx, ehem_http_method method,
                               const char *path, const char *json_body,
                               const char *scope,
                               ehem_tls_req_override tls_override,
                               char **body_out);

/*
 * ehem_proto_request_raw + parse: hands back the response as a parsed JSON
 * object in *root_out (caller frees with ehem_json_free). A malformed or
 * non-object body is EHEM_ERR_PROTOCOL with detail. `scope` has the same
 * meaning as in ehem_proto_request_raw.
 */
ehem_rc ehem_proto_request_json(ehem_ctx *ctx, ehem_http_method method,
                                const char *path, const char *json_body,
                                const char *scope,
                                ehem_tls_req_override tls_override,
                                ehem_json **root_out);

/*
 * The three-leg check-in flow (REQ-SYS-003), shared by the public
 * ehem_system_checkin() and the automatic recovery hook. Implemented in
 * proto_system.c (it is a `system` group endpoint). `relax_device_tls`
 * selects RELAX for the device legs — true when recovering from an invalid
 * certificate, false for an explicit call on a healthy connection.
 * `out` may be NULL when the caller only needs the side effect.
 */
ehem_rc ehem_checkin_run(ehem_ctx *ctx, int relax_device_tls,
                         struct ehem_checkin_info **out);

#endif /* EHEM_PROTO_COMMON_H */

/*
 * proto_common.h — shared request/response machinery for protocol bindings.
 *
 * implements: REQ-AUTH-003 (the authenticated request path — bearer injection
 *             for a scoped request, single 401 re-acquire+retry, 403 →
 *             SCOPE_DENIED), REQ-NET-005 (the automatic certificate recovery
 *             lives in the common send path so every binding — M1 system, M2+
 *             auth/keymgmt — inherits it), REQ-API-013 (the device status
 *             table beside the generic cloud table, shared by all bindings)
 *             and REQ-NET-007 (the device request limits), REQ-API-014 (the
 *             secret-bearing request flag EHEM_PROTO_SECRET); REQ-SYS-017 (the
 *             internal empty-2xx variant ehem_proto_request_any_2xx) and
 *             REQ-SYS-016 (its reply status on a failure); REQ-OPS-010 (the
 *             any-token posture EHEM_PROTO_SCOPE_ANY).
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

/*
 * True when the failure last recorded on `ctx` is the device's own answer
 * `status` to `path`: a record of the shared request path, whose detail
 * starts "<path>: HTTP <status>" — not a status met on the way there (the
 * login of the bearer acquisition, a recovery check-in), whose detail names
 * another path. A binding uses it to re-describe one route's status (the
 * auth/ext pairing and token replies, the logger's open-file 409) and to
 * leave the login's own record as it is. The record format is defined next
 * to this function in proto_common.c, so the two cannot drift apart.
 */
bool ehem_proto_device_answered(ehem_ctx *ctx, const char *path, long status);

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
 * The any-token scope sentinel (REQ-OPS-010, user decision D11): a binding
 * whose endpoint checks no scope, only that a sent bearer is valid (OAS
 * 252-257), passes EHEM_PROTO_SCOPE_ANY as the `scope` of
 * ehem_proto_request_raw / _json / _json_flags / _any_2xx. The endpoints:
 * GET /api/crypto/random[/<n>] and POST system/config/attestation without
 * kid (ehem_system_attest) — no token at all while the device is
 * uninitialised, any valid bearer of every role once it is initialised — and
 * hpke/seal to a pubkey, which always needs a token (409 while
 * uninitialised, OAS 7390) and refuses role M (403, OAS 256-257, 7384);
 * proto_auth.h has the detail.
 * The header follows the any-token rule of proto_auth.h: the newest
 * unexpired cached bearer of any scope set (no login, no push); else, with a
 * session, one "keymgmt:search" bearer (EHEM_AUTH_ANY_SCOPE: one login, or
 * one push in mobile mode — a credential-less session is
 * EHEM_ERR_AUTH_EXPIRED with no traffic); else NO Authorization header. A
 * 401 on a request sent without a bearer is EHEM_ERR_AUTH_FAILED, the
 * status kept, with the detail "<path>: HTTP 401 (device is initialised:
 * log in first (ehem_login or ehem_login_mobile))" and no retry; a 401 on a
 * sent bearer drops it and retries once with a fresh "keymgmt:search"
 * bearer when a session is in effect (ehem_auth_any_reacquire) — a session
 * without a retained credential ends instead with that acquisition's
 * EHEM_ERR_AUTH_EXPIRED, http_status 0, nothing resent — and without a
 * session stays EHEM_ERR_AUTH_FAILED with a log-in hint. "*" is no valid
 * scope value (REQ-AUTH-013), so the sentinel never reaches the token cache
 * or the wire.
 */
#define EHEM_PROTO_SCOPE_ANY "*"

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
 *   - EHEM_PROTO_SCOPE_ANY → the any-token posture (above): a cached bearer,
 *                  a "keymgmt:search" bearer, or no header at all.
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
 * The empty-2xx variant of ehem_proto_request_raw (REQ-SYS-017; the
 * cross-cutting study's empty-2xx-helper item): the same request path, but
 * ANY 2xx is a success — *body_out is the body (malloc'd, caller frees) or
 * NULL when the reply had none, and *status_out the 2xx status (200, 202,
 * ...). For a binding whose device answers several 2xx codes with or without
 * a body (GET /api/system/defrag/start: 200 or 202, the report omitted when
 * it could not be allocated). Every other outcome — a non-2xx status, a
 * transport failure, a precheck refusal, an auth-layer failure — is
 * ehem_proto_request_raw's, with *body_out NULL. On such a failure
 * *status_out tells where it came from: the non-2xx status of `path`'s OWN
 * final reply when the device answered the request with one (mapped through
 * the device table into the returned rc), else 0 — the request was never
 * answered: a precheck refusal, the bearer acquisition (its login challenge's
 * 503 or 409 included), a transport failure, a failed certificate recovery.
 * A binding that adds route-specific detail to a status (REQ-API-013) keys it
 * on this value, not on ehem_last_error()->http_status, which an auth-layer
 * failure sets too. ehem_proto_request_raw itself is unchanged: an empty 2xx
 * body there is still EHEM_ERR_PROTOCOL.
 */
ehem_rc ehem_proto_request_any_2xx(ehem_ctx *ctx, ehem_http_method method,
                                   const char *path, const char *json_body,
                                   const char *scope,
                                   ehem_tls_req_override tls_override,
                                   char **body_out, long *status_out);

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
 * Request flags (internal). EHEM_PROTO_SECRET marks a request whose reply
 * carries secret material (REQ-API-014: a shared secret, a plaintext,
 * unwrapped key material, a bearer token, random bytes): the reply is parsed
 * with ehem_json_parse_secret (a malformed body is refused before the parser
 * allocates), it is never copied into ehem_last_error()->device_payload (a
 * non-2xx status and a malformed / non-object body record the path and the
 * reason only — device_payload NULL), and the response body is zeroized
 * before release on every path. The caller frees *root_out with
 * ehem_json_free_secret. Every body the transport releases is wiped too
 * (ehem_response_free), and so is every reply body this JSON path parsed,
 * flag or not; a body ehem_proto_request_raw hands out is its caller's to
 * free. The request body is the caller's to build and release through the
 * secret JSON helpers (json.h).
 */
#define EHEM_PROTO_SECRET 0x1u

/* ehem_proto_request_json with `flags` (0 = ehem_proto_request_json). */
ehem_rc ehem_proto_request_json_flags(ehem_ctx *ctx, ehem_http_method method,
                                      const char *path, const char *json_body,
                                      const char *scope,
                                      ehem_tls_req_override tls_override,
                                      unsigned flags, ehem_json **root_out);

/*
 * ehem_proto_request_json_flags that also reports where the outcome came
 * from, as ehem_proto_request_any_2xx does: *status_out is the status of
 * `path`'s OWN final reply — its 2xx (also when the body is empty or then
 * fails to parse: EHEM_ERR_PROTOCOL), or the non-2xx status the device table
 * mapped into the returned
 * rc — and 0 when the request was never answered by such a reply (a
 * precheck refusal, the bearer acquisition — its login challenge's 409
 * included —, a transport failure, a failed certificate recovery). A
 * binding that adds route-specific detail to a status (REQ-API-013: the
 * TOTP device clock behind an OTP 409, REQ-OPS-012) keys it on this value.
 */
ehem_rc ehem_proto_request_json_status(ehem_ctx *ctx, ehem_http_method method,
                                       const char *path, const char *json_body,
                                       const char *scope,
                                       ehem_tls_req_override tls_override,
                                       unsigned flags, ehem_json **root_out,
                                       long *status_out);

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

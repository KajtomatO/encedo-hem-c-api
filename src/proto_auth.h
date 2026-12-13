/*
 * proto_auth.h — internal session engine: login, token cache, ensure-token.
 *
 * implements: REQ-AUTH-001 (the eJWT challenge–response), REQ-AUTH-002 (the
 *             cache keyed by scope set, with silent refresh + credential
 *             retention), REQ-AUTH-014 (scope sets: the internal set form),
 *             REQ-OPS-010 (the any-token posture: ehem_auth_any_token and
 *             its 401 retry, below)
 *
 * SCOPE SETS (REQ-AUTH-014). Everywhere this header (and proto_common.h)
 * takes a `scope`, it is ONE value or a SET in the public space-separated
 * form: 1..8 values joined by single spaces ("keymgmt:list keymgmt:gen"),
 * the form the firmware itself seals (OAS 1342). A binding that needs two
 * scopes in ONE token — X-Wing, and HPKE with `ext_kid`, need both
 * keymgmt:use values (OAS 7197-7198, 7275-7276, 7376-7377, 7507-7508) —
 * declares the set as its scope:
 *     ehem_proto_request_json(ctx, EHEM_HTTP_POST, path, body,
 *         "keymgmt:use:<kid> keymgmt:use:<ext_kid>", ...)
 * and gets one bearer for both. The cache holds one entry per acquired set
 * and serves a lookup (one value or a set) from any unexpired entry whose
 * set contains every looked-up value, in any order — the newest such entry
 * first; on a miss exactly the looked-up set is acquired. On the wire a
 * one-value set is a JSON string (the 1.x bytes) and a larger set a JSON
 * array in the caller's order (the eJWT `scope` claim, the ext/request
 * `scope` member).
 *
 * INTERNAL header. The public entry points (ehem_login/ehem_logout) live in
 * <ehem/auth.h>; this header adds the pieces other internal components use:
 * ehem_auth_ensure_token() — the chokepoint every authenticated binding will
 * call (M2-040) — and ehem_auth_destroy() for context teardown. All credential
 * state is contained here so the crypto shim and passphrase never leak upward.
 */
#ifndef EHEM_PROTO_AUTH_H
#define EHEM_PROTO_AUTH_H

#include <stdint.h>

#include "context.h"

/*
 * The firmware 1.3.x scope grammar (REQ-AUTH-013; OAS 9199-9226, firmware
 * isvalid_scope api.c:86-130 and scope_parse api_auth.c:223-274; the rules
 * are documented once in <ehem/auth.h>, "Scopes").
 *
 * ehem_scope_value_is_valid: true iff `v` is ONE scope value of at most
 * EHEM_SCOPE_VALUE_MAX characters, exact and case-sensitive — one of the 14
 * fixed names, "keymgmt:use:" + exactly 32 hex digits (either case), or
 * "storage:disk0" / "storage:disk1", each optionally followed by ":ro" or
 * ":rw" (disk 2 is DEBUG-firmware-only and refused). NULL and "" are false.
 *
 * ehem_scope_list_is_valid: true iff `s` is 1..EHEM_SCOPE_LIST_MAX valid
 * values joined by exactly one ASCII space (no leading, trailing or double
 * space), no value twice, at most one "storage:" value — the form a scope
 * set takes (REQ-AUTH-014). NULL and "" are false.
 */
#define EHEM_SCOPE_VALUE_MAX 44   /* firmware SCOPE_MAX_LEN (api.h:70) */
#define EHEM_SCOPE_LIST_MAX  8    /* firmware SCOPE_MAX (api.h:69) */
bool ehem_scope_value_is_valid(const char *v);
bool ehem_scope_list_is_valid(const char *s);

/*
 * The client-side scope check every entry point that sends a requested scope
 * runs before any network I/O (REQ-AUTH-013): ehem_auth_ensure_token,
 * ehem_auth_prefetch, ehem_ext_request and ehem_ext_confirm_begin. Each takes
 * one value or a set — the list grammar of ehem_scope_list_is_valid (the
 * wire form of a set, a JSON array, is REQ-AUTH-014's). A violation is
 * recorded on `ctx` as EHEM_ERR_ARG, http_status 0, with a detail prefixed
 * `what` that quotes the scope as given (cut to its first 48 characters)
 * and, for a list, names the offending value and the rule it breaks (the
 * invalid member, the repeated value, the ninth value, the second storage:*
 * value) — for a spacing fault, which has no value, the spacing rule.
 * Returns EHEM_OK or EHEM_ERR_ARG.
 */
ehem_rc ehem_scope_check(ehem_ctx *ctx, const char *what, const char *scope);

/*
 * Read the int64 claim `claim` from the payload segment of a compact JWT
 * ("<header>.<payload>.<signature>"), decoding a segment of any length up to
 * `max_seg` base64url characters (0 = no limit) into a buffer sized from the
 * segment (REQ-AUTH-002 bearers, REQ-AUTH-009 the authreq `iat`). Best
 * effort: false on a missing / malformed claim, a segment over the limit or
 * an allocation failure (nothing is recorded on any context).
 */
bool ehem_jwt_payload_int64(const char *jwt, const char *claim,
                            size_t max_seg, int64_t *out);

/* The device's bearer cap: a token longer than this many characters after
 * "Bearer " is refused with 401 on every use (OAS 209). */
#define EHEM_BEARER_MAX 2048

/*
 * Ensure a valid bearer token covering `scope` — one value or a set (above)
 * — is available and hand back a borrowed pointer to it in *token_out (owned
 * by the context's cache; valid until the next auth operation on the same
 * context — the caller copies it into an Authorization header immediately
 * and does not retain it).
 *
 * `scope` is first checked by ehem_scope_check (the list grammar): an
 * invalid one is EHEM_ERR_ARG (http_status 0, the value in the detail) with
 * no network traffic. Returns the bearer of the newest unexpired entry
 * (outside the 60 s skew) whose set contains every value of `scope`, in any
 * order; otherwise acquires ONE bearer for exactly `scope` — the
 * REQ-AUTH-001 flow (challenge GET → derive → POST eJWT with the set's
 * scope claim), or one push confirmation in mobile mode — and caches it as
 * one entry for the set. With no retained credential (never logged in,
 * logged out, or the passphrase was scrubbed under no_credential_retention)
 * a cache miss is EHEM_ERR_AUTH_EXPIRED with no network traffic. Other
 * failures map per REQ-API-013 (POST 401 → EHEM_ERR_AUTH_FAILED; POST 400 →
 * EHEM_ERR_ARG, http_status 400, the requested scope named) with
 * ehem_last_error detail. EHEM_ERR_ARG on a NULL argument. The public
 * ehem_auth_prefetch (<ehem/auth.h>) is this lookup without the token.
 */
ehem_rc ehem_auth_ensure_token(ehem_ctx *ctx, const char *scope,
                               const char **token_out);

/*
 * The REQ-AUTH-003 401 retry for a request that declared `scope` and was
 * sent with the bearer `sent_token` (REQ-AUTH-014's 401 rule): every cache
 * entry holding that bearer is dropped — for all members of its set at once
 * — and ONE acquisition requests the dropped (newest) entry's whole set, or
 * `scope` when no entry holds the bearer any more. Never a cache hit: the
 * retry always gets a fresh bearer. *token_out as ehem_auth_ensure_token (a
 * bearer covering `scope`). Failures as ehem_auth_ensure_token's
 * acquisition; EHEM_ERR_ARG on a NULL ctx / scope / token_out.
 */
ehem_rc ehem_auth_reacquire(ehem_ctx *ctx, const char *scope,
                            const char *sent_token, const char **token_out);

/*
 * Drop, scrubbing them, every cached entry whose set contains every value of
 * `scope` (the whole cache when `scope` is NULL — the reboot / wipe paths).
 * NULL-safe on ctx / an unlogged-in context (no-op).
 */
void ehem_auth_invalidate(ehem_ctx *ctx, const char *scope);

/*
 * THE ANY-TOKEN POSTURE (REQ-OPS-010, user decision D11). Some endpoints
 * check no scope, only that a bearer sent to them is valid (OAS 252-257).
 * A binding for one declares EHEM_PROTO_SCOPE_ANY (proto_common.h) instead
 * of a scope, and the request path picks the Authorization header with
 * ehem_auth_any_token() and, on a 401 to a sent bearer,
 * ehem_auth_any_reacquire(). What the DEVICE accepts differs per endpoint:
 *   - GET /api/crypto/random[/<n>] and POST system/config/attestation
 *     without kid: no token at all while the device is uninitialised, any
 *     valid bearer of every role (M included) once it is initialised (OAS
 *     252-257, 616, 2707-2710);
 *   - hpke/seal to a pubkey (STEP-M14-230): a token is always needed — an
 *     uninitialised device answers 409 before it looks at the token (OAS
 *     7390) — and role M is refused with 403 (OAS 256-257, 616, 7384); how
 *     a role-M bearer picked by rule 1 is handled is that binding's call.
 * The header choice is the same for all of them:
 *   1. the cache holds an unexpired bearer — any scope set, seeded or
 *      logged in for, with or without a session → the most recently stored
 *      one (no login, no phone push);
 *   2. none, but a session is in effect (ehem_auth_has_session) → ONE
 *      bearer for EHEM_AUTH_ANY_SCOPE ("keymgmt:search", the narrowest
 *      real read-only grant) through ehem_auth_ensure_token — one
 *      passphrase exchange, or one push in mobile mode; it then serves
 *      later any-token requests by rule 1. A session without a retained
 *      credential (no_credential_retention after its first login) makes
 *      this EHEM_ERR_AUTH_EXPIRED with no traffic, as for every miss;
 *   3. neither → no Authorization header at all, what an uninitialised
 *      device expects on random and attestation; an initialised device
 *      answers 401 → EHEM_ERR_AUTH_FAILED with the detail "device is
 *      initialised: log in first (ehem_login or ehem_login_mobile)" and no
 *      retry (nothing was sent to retry).
 * A 401 to a SENT bearer (reused or acquired) drops every entry holding it
 * and acquires EHEM_AUTH_ANY_SCOPE once — rule 2, never the dropped entry's
 * set (the accepted exception to REQ-AUTH-014's 401 rule). Without a session
 * there is no retry and the 401 stays EHEM_ERR_AUTH_FAILED. A session
 * without a retained credential cannot acquire one either: the call ends
 * with that acquisition's EHEM_ERR_AUTH_EXPIRED, http_status 0, nothing
 * resent — as the scoped path's ehem_auth_reacquire does.
 */
#define EHEM_AUTH_ANY_SCOPE "keymgmt:search"

/*
 * Rule 1: the most recently stored unexpired cache entry (outside the 60 s
 * skew), whatever its scope set. True with *token (the bearer) and *key (the
 * entry's scope set) borrowed from the cache — valid until the next auth
 * operation on `ctx`; false (both NULL) when the cache holds none. Either
 * out pointer may be NULL. NULL-safe on ctx.
 */
bool ehem_auth_any_cached(ehem_ctx *ctx, const char **token, const char **key);

/*
 * True iff a session is in effect on `ctx`: ehem_login() or
 * ehem_login_mobile() was called since the context was created or since the
 * last ehem_logout() — whether or not its passphrase is still retained. A
 * bearer seeded without a login (a direct ehem_ext_confirm_* call) is no
 * session. NULL-safe (false).
 */
bool ehem_auth_has_session(const ehem_ctx *ctx);

/*
 * The any-token header choice (rules 1-3 above). EHEM_OK with *token_out the
 * bearer to send (borrowed, as ehem_auth_ensure_token's), or NULL for rule
 * 3 — send no Authorization header; otherwise the rule-2 acquisition's
 * failure, recorded on `ctx`. EHEM_ERR_ARG on a NULL ctx / token_out.
 */
ehem_rc ehem_auth_any_token(ehem_ctx *ctx, const char **token_out);

/*
 * The 401 retry of an any-token request that was sent with `sent_token`:
 * every cache entry holding that bearer is dropped (scrubbed); then, with a
 * session in effect, ONE fresh acquisition of EHEM_AUTH_ANY_SCOPE — never a
 * cache hit — whose bearer comes back in *token_out (failures as
 * ehem_auth_ensure_token's acquisition); without a session EHEM_OK with
 * *token_out NULL — no retry, the caller keeps the 401. EHEM_ERR_ARG on a
 * NULL ctx / token_out.
 */
ehem_rc ehem_auth_any_reacquire(ehem_ctx *ctx, const char *sent_token,
                                const char **token_out);

/*
 * Seed the set-keyed cache with an externally-acquired bearer (the ExtAuth
 * confirm engine, REQ-AUTH-009; the ehem_device_init bearer, REQ-AUTH-011)
 * as the newest entry for the value or set `scope` (an entry for the same
 * set, in any order, is replaced). Entry expiry from the bearer's own exp
 * claim minus skew; when the exp cannot be read, the firmware's default
 * lifetime of 300 s minus skew (never the 3600 s a passphrase login requests
 * — REQ-AUTH-002). Creates the auth state if absent — mobile mode holds no
 * passphrase. EHEM_ERR_ARG / EHEM_ERR_NOMEM.
 */
ehem_rc ehem_auth_cache_seed(ehem_ctx *ctx, const char *scope,
                             const char *token);

/* True iff the context's session is in mobile (push-confirm) mode
 * (REQ-AUTH-010). Bindings the device restricts to sub=="U" (the pairing
 * trio) use this to fail fast instead of firing a doomed push. */
bool ehem_auth_is_mobile(const ehem_ctx *ctx);

/*
 * Scrub and free the session state behind `ctx->auth` (zeroizing the retained
 * passphrase and every cached token). NULL-safe. Used by ehem_logout() and
 * ehem_ctx_destroy(); after it returns the pointer must not be reused.
 */
void ehem_auth_destroy(struct ehem_auth *auth);

/*
 * Test-only clock seam (never exported; hidden visibility). When `fn` is
 * non-NULL the auth layer reads "now" from it instead of time(NULL), so unit
 * tests can pin timestamps and craft expiry windows deterministically. Pass
 * NULL to restore the real clock. Not thread-safe — unit-test use only.
 */
void ehem_auth_test_set_clock(int64_t (*fn)(void));

/*
 * Test-only override for the PBKDF2 iteration count (never exported; hidden
 * visibility). When `iters` is non-zero both passphrase derivations — every
 * passphrase sign-in (acquire_token: ehem_login and the session engine's
 * acquisitions) and the device init (ehem_device_init) — use it instead of
 * the pinned 600 000 rounds, process-wide. Pass 0 to restore the
 * production value. The byte-exact fixture test keeps 600 000. Two callers:
 * the unit tests, so the cache / retry / bearer tests — which do not depend
 * on the exact derived bytes — run fast (a 600 000-round PBKDF2 is ~0.5 s
 * each, and the suite performs ~20 acquisitions); and the SDK's own live-test
 * harness (tests/support/integration_env.h under EHEM_TEST_KDF_SEAM,
 * REQ-BUILD-012 rev 3), which passes EHEM_TEST_KDF_ITERS once per process
 * before its first context, for a virtual HEM the run initialised at the
 * same count (the live CI job). That header declares this prototype itself;
 * tests/unit/test_kdf_env.c checks that the two agree. Not thread-safe —
 * set it before any context is in use; never from production code.
 */
void ehem_auth_test_set_kdf_iters(uint32_t iters);

/*
 * Test-only acquisition counter (never exported; hidden visibility): the
 * number of bearers the session engine of `ctx` has acquired — successful
 * passphrase logins and mobile confirmations through ensure-token, prefetch
 * and the 401 retry — since its session state was created (ehem_logout
 * resets it; a bearer seeded by a direct ehem_ext_confirm_* call is not
 * counted). 0 for a NULL ctx or one without session state. Lets a live test
 * count logins without wrapping the transport.
 */
unsigned long ehem_auth_test_acquisitions(const ehem_ctx *ctx);

#endif /* EHEM_PROTO_AUTH_H */

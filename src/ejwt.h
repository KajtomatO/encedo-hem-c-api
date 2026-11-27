/*
 * ejwt.h — base64 codecs + compact eJWT builder for the login flow.
 *
 * implements: REQ-AUTH-001 (the eJWT the passphrase login POSTs to
 *             /api/auth/token — ARCHITECTURE.md §5), REQ-AUTH-014 (its scope
 *             claim for a scope set)
 *
 * INTERNAL header — not shipped in include/ehem/, never part of the public ABI.
 *
 * Two base64 conventions the HEM protocol mixes (kept as distinct named pairs,
 * matching the python client's _base64.py):
 *   - standard base64 WITH padding  — API fields and the eJWT `iss` claim;
 *   - base64url WITHOUT padding      — the three eJWT segments.
 */
#ifndef EHEM_EJWT_H
#define EHEM_EJWT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <ehem/ehem.h>   /* ehem_rc */

/* Exact encoded length (chars, excluding the NUL terminator) for `n` input
 * bytes, for buffer sizing. */
size_t ehem_b64_std_encoded_len(size_t n);   /* standard, padded   */
size_t ehem_b64url_encoded_len(size_t n);     /* base64url, no pad  */

/*
 * Encode `in_len` bytes to a NUL-terminated string in `out` (capacity `out_cap`
 * including the NUL). Returns the string length (excl. NUL), or (size_t)-1 if
 * the arguments are invalid or `out_cap` is too small. `in` may be NULL only
 * when in_len is 0.
 */
size_t ehem_b64_std_encode(const uint8_t *in, size_t in_len,
                           char *out, size_t out_cap);
size_t ehem_b64url_encode(const uint8_t *in, size_t in_len,
                          char *out, size_t out_cap);

/*
 * Decode `in_len` base64 chars into `out` (capacity `out_cap`); returns the
 * number of bytes written, or (size_t)-1 on invalid input (a character outside
 * the variant's alphabet, an impossible length, or insufficient capacity). The
 * decoded byte count never exceeds in_len, so out_cap >= in_len always fits.
 * Trailing '=' padding is accepted (and required-length-agnostic); the std
 * decoder rejects '-'/'_' and the url decoder rejects '+'/'/'.
 */
size_t ehem_b64_std_decode(const char *in, size_t in_len,
                           uint8_t *out, size_t out_cap);
size_t ehem_b64url_decode(const char *in, size_t in_len,
                          uint8_t *out, size_t out_cap);

/*
 * The firmware 1.3.x strict check for standard base64 input (OAS 1.3.1
 * "Encodings", 362-372): true when the `n` chars at `s` are non-empty, a
 * multiple of 4 long, use only the standard alphabet (A-Z a-z 0-9 + /, so
 * '-' / '_' and every whitespace character are refused), carry '=' padding
 * only at the end (at most two), and are canonical — the unused low bits of
 * the last data character are zero ("Zg==" passes, "Zh==" does not). A
 * NULL `s` is false. The device answers 400 to anything else, so a binding
 * that forwards caller base64 checks it first.
 *
 * implements: REQ-SYS-004 (the install-cert chain, D26)
 */
bool ehem_b64_std_is_canonical(const char *s, size_t n);

/*
 * Build the compact eJWT for a login challenge (REQ-AUTH-001). Mirrors the
 * python client's build_ejwt boundary, except the passphrase-derived material
 * (shared secret + user public key) is produced by the crypto shim and passed
 * in rather than derived here.
 *
 *   jti           challenge.jti           → "jti" claim (string)
 *   spk           challenge.spk           → "aud" claim (verbatim passthrough)
 *   scope         requested scope set     → "scope" claim: one value → a
 *                 (values joined by one    JSON string (the 1.x bytes); more
 *                 space, REQ-AUTH-014)     → a JSON array in that order
 *   user_pub[32]  user X25519 public key  → "iss" (standard base64, padded)
 *   shared[32]    ECDH shared secret      → HMAC-SHA256 key
 *   now           current unix time       → "iat" claim
 *   requested_exp now + desired lifetime  → "exp" claim (verbatim)
 *
 * The "exp" claim is `requested_exp` as given — it is NOT capped at the
 * challenge's `exp`. The challenge `exp` is the response DEADLINE (enforced by
 * the time-based `jti` nonce server-side), not a token-lifetime bound; the
 * device copies our `exp` into the issued bearer, so capping it produced
 * ~60 s tokens and re-login per request (STEP-M2-045). The caller passes
 * `now + lifetime`, which keeps the eJWT itself un-expired at the device.
 *
 * The header is EHEM_EJWT_HEADER (below, base64url, no pad) — both its
 * `alg` and its `ecdh` field are required by the firmware. Claims are emitted compactly in order
 * jti/aud/exp/iat/iss/scope; the signature is HMAC-SHA256 over
 * "<header>.<payload>". On success *out_ejwt is a freshly allocated,
 * NUL-terminated token — free it with ehem_ejwt_free(). Returns EHEM_ERR_ARG on
 * a NULL argument or a `scope` with an empty value (a leading, trailing or
 * double space — the grammar itself is the caller's, REQ-AUTH-013),
 * EHEM_ERR_NOMEM on allocation failure, EHEM_ERR_PROTOCOL if a crypto step
 * fails.
 */
ehem_rc ehem_ejwt_build(const char *jti, const char *spk,
                        const char *scope,
                        const uint8_t user_pub[32], const uint8_t shared[32],
                        int64_t now, int64_t requested_exp,
                        char **out_ejwt);

/* Free a token returned by ehem_ejwt_build / ehem_ejwt_sign. NULL-safe. */
void ehem_ejwt_free(char *ejwt);

/*
 * The eJWT header, byte-exact — what login AND init send, and what Encedo
 * Manager sends: its callers pass {"ecdh":"x25519"}, but jwt_generate_hs256
 * adds alg and typ before encoding (build.js:1981-1987). The firmware needs
 * both fields: jwt_decode → jwt_verify_head reads `alg` (libjwt jwt.c:512),
 * and a header without it is JWT_ALG_INVAL → the request is refused with 401
 * before any signature check (api_auth.c:424-430 for init); jwt_validate
 * then demands HS256 (jwt.c:1399). `"ecdh":"x25519"` makes the device key
 * the HMAC with ECDH(session key, iss) (jwt-wolfssl.c:144-166) — without it
 * the key is its raw session private key, which no client can know.
 * (The M10 init binding first shipped the bare {"ecdh":"x25519"} — read off
 * the Manager's call site, not its function — and every init got 401;
 * found on the first live init, 2026-10-10.)
 */
#define EHEM_EJWT_HEADER "{\"ecdh\":\"x25519\",\"alg\":\"HS256\",\"typ\":\"JWT\"}"

/*
 * Sign an arbitrary compact JWT (the init JWT, REQ-AUTH-011): `header_json`
 * and `payload_json` are emitted verbatim as base64url (no pad) segments and
 * the tag is HMAC-SHA256 over "<header>.<payload>" keyed with `key`
 * (`key_len` bytes — the ECDH shared secret). Output rules as ehem_ejwt_build;
 * free with ehem_ejwt_free().
 */
ehem_rc ehem_ejwt_sign(const char *header_json, const char *payload_json,
                       const uint8_t *key, size_t key_len, char **out_jwt);

#endif /* EHEM_EJWT_H */

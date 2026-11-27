/*
 * crypto.h — Encedo HEM C SDK, cryptographic-operation protocol bindings.
 *
 * implements: REQ-OPS-001, REQ-OPS-002, REQ-OPS-003, REQ-OPS-004,
 *             REQ-OPS-005, REQ-OPS-006, REQ-OPS-007, REQ-OPS-008
 *
 * The `crypto` API group (ARCHITECTURE.md §6, §11 M4/M6): single-shot
 * operations against keys that never leave the device — the SDK sends the
 * inputs and receives the result. Every endpoint here authenticates with the
 * EXACT per-key scope "keymgmt:use:<kid>" (firmware strcmp; one cached token
 * per key serves get + every crypto op on that key).
 */
#ifndef EHEM_CRYPTO_H
#define EHEM_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "ehem/ehem.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Algorithm selectors — the device's literal `alg` vocabulary, passed
 * verbatim (the SDK keeps no allowlist). The device checks only the format
 * (1..24 printable chars) before the key lookup, and the name and its fit
 * to the key after it, both 400 — so an unknown name on a kid the device
 * does not hold is its 404 (EHEM_ERR_NOT_FOUND), not a 400.
 *   - SHA256WithECDSA / SHA384WithECDSA / SHA512WithECDSA (P-256, P-384,
 *     P-521, secp256k1): the device hashes `msg` with the named digest. The
 *     conventional pairing is SHA-256 for the 256-bit curves, SHA-384 for
 *     P-384 and SHA-512 for P-521.
 *   - EHEM_SIGN_ALG_ECDSA ("ECDSA", the same four curves): PREHASHED — `msg`
 *     IS the digest the host made (PKCS#11 CKM_ECDSA style), 20..64 bytes,
 *     exactly 32 / 48 / 64 with EHEM_SIGN_DETERMINISTIC; a digest longer
 *     than the curve order is truncated (FIPS 186-5). The device checks the
 *     length after the key lookup (400 → EHEM_ERR_ARG); the SDK does not.
 *   - Ed25519 / Ed25519ph / Ed25519ctx (Ed25519), Ed448 / Ed448ph (Ed448):
 *     the RFC 8032 variants; `ph` (pre-hash) and `ctx` take the signature
 *     context parameter.
 */
#define EHEM_SIGN_ALG_SHA256_ECDSA "SHA256WithECDSA"
#define EHEM_SIGN_ALG_SHA384_ECDSA "SHA384WithECDSA"
#define EHEM_SIGN_ALG_SHA512_ECDSA "SHA512WithECDSA"
#define EHEM_SIGN_ALG_ECDSA        "ECDSA"
#define EHEM_SIGN_ALG_ED25519      "Ed25519"
#define EHEM_SIGN_ALG_ED25519PH    "Ed25519ph"
#define EHEM_SIGN_ALG_ED25519CTX   "Ed25519ctx"
#define EHEM_SIGN_ALG_ED448        "Ed448"
#define EHEM_SIGN_ALG_ED448PH      "Ed448ph"

/* Device limits (firmware 1.3.x): message 1..2048 bytes decoded — an empty
 * message is not valid base64 to the device — and the RFC 8032 context
 * 1..255 bytes. */
#define EHEM_SIGN_MSG_MAX     2048
#define EHEM_SIGN_SIG_CTX_MAX 255

/*
 * ehem_sign() `flags` (OR them; 0 = none):
 *   EHEM_SIGN_DETERMINISTIC — deterministic ECDSA: the device takes the
 *     nonce k from RFC 6979 (HMAC hash = the hash of `alg`; for
 *     EHEM_SIGN_ALG_ECDSA the one of the digest's length), so one key and
 *     one message always give the same signature. Sent as `"det": true`;
 *     the device ignores it for EdDSA, which is deterministic anyway.
 * Every other bit is reserved: EHEM_ERR_ARG with no network I/O.
 */
#define EHEM_SIGN_DETERMINISTIC (1u << 0)

/*
 * A signature as the device produced it, byte-for-byte (REQ-OPS-001):
 *   - ECDSA selectors → raw r ‖ s (IEEE P1363 — the form of JWS
 *     ES256/384/512, WebCrypto and PKCS#11 CKM_ECDSA), each half zero-padded
 *     big-endian to the curve size: 64 bytes (P-256, secp256k1), 96 (P-384),
 *     132 (P-521) — a fixed length, no ASN.1 wrapping. The exact length per
 *     key type is ehem_key_type_info.sig_len;
 *   - Ed* selectors  → raw RFC 8032 bytes (Ed25519 64, Ed448 114).
 * Caller-owned; release with ehem_signature_free().
 */
typedef struct ehem_signature {
    uint8_t *sig;
    size_t   sig_len;
} ehem_signature;

/*
 * Sign `msg` with the device key `kid`: POST /api/crypto/exdsa/sign.
 *
 * The call authenticates with the EXACT per-key scope "keymgmt:use:<kid>" —
 * the same scope ehem_key_get() uses, so one cached token per key serves
 * both (the device compares the scope exactly: no broader scope is
 * accepted, and Manager-issued tokens — sub "M" — are refused).
 *
 * `msg` (1..EHEM_SIGN_MSG_MAX bytes) is the full message for the
 * SHA*WithECDSA and Ed* selectors — the device hashes it — and the digest
 * for EHEM_SIGN_ALG_ECDSA (prehashed, 20..64 bytes; see the selectors).
 * The key must be an asymmetric private key with the ExDSA mode (a NIST key
 * created without it cannot sign).
 *
 * `sig_ctx`/`sig_ctx_len` is the optional RFC 8032 context for the
 * Ed25519ctx (required there)/Ed25519ph/Ed448/Ed448ph selectors
 * (≤ EHEM_SIGN_SIG_CTX_MAX bytes), ignored for Ed25519 and ECDSA; pass
 * NULL/0 to omit the field. `flags` is 0 or EHEM_SIGN_DETERMINISTIC; with 0
 * the request carries no `det` member, so it is byte-identical to the
 * 1.x body.
 *
 * Returns EHEM_ERR_ARG with no network I/O on: NULL ctx/kid/alg/msg/out, a
 * kid that is not exactly 32 hex chars, an empty alg, msg_len outside
 * 1..EHEM_SIGN_MSG_MAX, sig_ctx_len > EHEM_SIGN_SIG_CTX_MAX, a NULL sig_ctx
 * with a nonzero length, or a `flags` bit other than
 * EHEM_SIGN_DETERMINISTIC. Device statuses (the 2.0 table, REQ-API-013):
 * 400 (a malformed field; a key that is not an ExDSA private key; an `alg`
 * that does not fit the key's curve; an ECDSA digest of a bad length;
 * Ed25519ctx without a context) → EHEM_ERR_ARG, http_status 400; 401/403
 * per REQ-AUTH-003 (403 → EHEM_ERR_SCOPE_DENIED); 404 (kid not found) →
 * EHEM_ERR_NOT_FOUND; 406 (the signing library failed) → EHEM_ERR_DEVICE;
 * 409 (self-test failure, not initialised, busy, repository not ready) →
 * EHEM_ERR_STATE.
 *
 * On success writes *out (caller frees with ehem_signature_free()).
 */
EHEM_API ehem_rc ehem_sign(ehem_ctx *ctx, const char *kid, const char *alg,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig_ctx, size_t sig_ctx_len,
                           unsigned flags, ehem_signature **out);

/* Release a signature from ehem_sign(). NULL is a no-op. */
EHEM_API void ehem_signature_free(ehem_signature *sig);

/* Largest signature the verify endpoint accepts, decoded: the device's cap
 * of 148 bytes (firmware 1.3.x). Every real signature is shorter — ECDSA
 * raw r ‖ s 64 / 96 / 132, Ed25519 64, Ed448 114. */
#define EHEM_VERIFY_SIG_MAX 148

/*
 * Verify a signature with the device key `kid`: POST /api/crypto/exdsa/verify
 * (REQ-OPS-003). Mirror of ehem_sign(): same scope ("keymgmt:use:<kid>",
 * shared cached token), same `alg` vocabulary passed verbatim — `msg` is the
 * full message for the SHA*WithECDSA and Ed* selectors and the 20..64-byte
 * digest for EHEM_SIGN_ALG_ECDSA (the device checks the length) — same
 * optional RFC 8032 `sig_ctx`. The key is a key pair or an imported public
 * key with the ExDSA mode. `sig`/`sig_len` is the signature as ehem_sign()
 * produced it: ECDSA raw r ‖ s of exactly 2 × the curve size (64 / 96 / 132
 * / 64 bytes for P-256 / P-384 / P-521 / secp256k1 — any other length, an
 * ASN.1-encoded signature included, is the device's 400; the SDK does not
 * know the key's curve and does not pre-check it), EdDSA raw (Ed25519 64,
 * Ed448 114). A
 * signature made with EHEM_SIGN_ALG_ECDSA over a digest of `m` verifies
 * with EHEM_SIGN_ALG_ECDSA and that digest, and with the matching
 * SHA*WithECDSA selector and `m` itself.
 *
 * The result (firmware 1.3.x answers every completed verification with 200
 * and a boolean `verified`; the SDK reads it and fails closed):
 *   - EHEM_OK — the device checked the signature and it is VALID
 *     ({"verified": true}); the only reply that yields EHEM_OK;
 *   - EHEM_ERR_VERIFY_FAILED — the device checked it and it is NOT valid
 *     ({"verified": false}): http_status 200, detail "signature not valid".
 *     A wrong EdDSA signature length and every library failure inside the
 *     check are a `false` too;
 *   - EHEM_ERR_PROTOCOL — the 200 reply carries no JSON boolean `verified`
 *     (missing, null, "true", 1) or has it more than once, or is empty or
 *     not exactly one JSON object (trailing data after it included).
 * There is no boolean output: a caller that tests only `rc == EHEM_OK`
 * never takes a rejected signature for a valid one.
 *
 * Device statuses (the 2.0 table, REQ-API-013): 400 (a malformed field; a
 * key without a public part or without the ExDSA mode; an `alg` that does
 * not fit the key; an ECDSA digest of a bad length; an ECDSA signature that
 * is not 2 × the curve size) → EHEM_ERR_ARG, http_status 400; 403 →
 * EHEM_ERR_SCOPE_DENIED; 404 (kid not found, repository read error) →
 * EHEM_ERR_NOT_FOUND; 409 (self-test failure, not initialised, busy,
 * repository not ready) → EHEM_ERR_STATE.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx/kid/alg/msg/sig, kid not 32
 * hex chars, empty alg, msg_len outside 1..EHEM_SIGN_MSG_MAX, sig_len outside
 * 1..EHEM_VERIFY_SIG_MAX, sig_ctx_len > EHEM_SIGN_SIG_CTX_MAX, or a NULL
 * sig_ctx with nonzero length.
 */
EHEM_API ehem_rc ehem_verify(ehem_ctx *ctx, const char *kid, const char *alg,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *sig_ctx, size_t sig_ctx_len,
                             const uint8_t *sig, size_t sig_len);

/*
 * Hash selectors shared by the ECDH and HMAC endpoints — the device's literal
 * vocabulary, passed verbatim.
 */
#define EHEM_HASH_ALG_SHA2_256 "SHA2-256"
#define EHEM_HASH_ALG_SHA2_384 "SHA2-384"
#define EHEM_HASH_ALG_SHA2_512 "SHA2-512"
#define EHEM_HASH_ALG_SHA3_256 "SHA3-256"
#define EHEM_HASH_ALG_SHA3_384 "SHA3-384"
#define EHEM_HASH_ALG_SHA3_512 "SHA3-512"

/* Largest raw peer public key the crypto endpoints accept (P-521 compressed
 * x963: 66-byte curve size + 1 parity byte). */
#define EHEM_ECDH_PUBKEY_MAX 67

/*
 * An ECDH shared secret (or its hash) from ehem_ecdh(). Caller-owned; release
 * with ehem_ecdh_secret_free(), which ZEROIZES the bytes before freeing.
 */
typedef struct ehem_ecdh_secret {
    uint8_t *secret;
    size_t   secret_len;
} ehem_ecdh_secret;

/*
 * Raw ECDH between the device key `kid` and a peer: POST /api/crypto/ecdh
 * (REQ-OPS-004). Nothing is stored on the device — the shared bytes come back
 * to the caller (contrast /api/keymgmt/derive, M7).
 *
 * `kid` must name an ECDH-capable private key (Curve25519/Curve448, or a
 * NIST-P / secp256k1 key created with a mode containing "ECDH"). The peer is
 * EXACTLY ONE of:
 *   - `ext_kid`             — a key already on the device (public half used);
 *                             must be the same family as `kid`;
 *   - `pubkey`/`pubkey_len` — a caller-supplied raw public key: NIST curves
 *                             take COMPRESSED x963 of exactly curve_size+1
 *                             bytes (33/49/67/33 — the format ehem_key_get()
 *                             returns), X25519/X448 take raw little-endian
 *                             32/56 bytes. Wrong length/format is the
 *                             device's 406.
 * Pass NULL / (NULL,0) for the unused one; both or neither → EHEM_ERR_ARG.
 *
 * `alg` (optional, NULL omits): one of the EHEM_HASH_ALG_* literals — the
 * device then returns that hash of the shared secret instead of the raw
 * bytes. CAUTION, raw mode (fw v1.2.2): the firmware reports the raw secret
 * with a FIXED 32-byte length — for curves whose shared secret is longer
 * (P-384: 48, P-521: 66, X448: 56) the returned bytes are TRUNCATED to the
 * first 32 (firmware crypto.c:1679; LIVE-CONFIRMED on fw v1.2.2-DIAG
 * 2026-07-17 — the API doc's "full curve length" is wrong, REQ-OPS-004).
 * The hashed variants digest the FULL secret. Use an alg for >256-bit
 * curves.
 *
 * Scope: exact "keymgmt:use:<kid>" on the primary kid only (shared cached
 * token; no scope is checked on ext_kid). Errors: 403 →
 * EHEM_ERR_SCOPE_DENIED; 400 and 406 (not found / not ECDH-capable / family
 * mismatch / crypto failure, indistinguishable) → EHEM_ERR_DEVICE with
 * detail. EHEM_ERR_ARG with no I/O on: NULL ctx/kid/out, malformed kid or
 * ext_kid, pubkey_len 0 or > EHEM_ECDH_PUBKEY_MAX, a NULL pubkey with
 * nonzero length, an empty alg string, or a peer violation (both/neither).
 *
 * On success writes *out (caller frees with ehem_ecdh_secret_free()).
 */
EHEM_API ehem_rc ehem_ecdh(ehem_ctx *ctx, const char *kid,
                           const char *ext_kid,
                           const uint8_t *pubkey, size_t pubkey_len,
                           const char *alg,
                           ehem_ecdh_secret **out);

/* Release (and zeroize) a secret from ehem_ecdh(). NULL is a no-op. */
EHEM_API void ehem_ecdh_secret_free(ehem_ecdh_secret *s);

/* Largest MAC the hmac endpoints handle (SHA-512/SHA3-512: 64 bytes). */
#define EHEM_HMAC_MAC_MAX 64

/* A MAC from ehem_hmac(). Caller-owned; release with ehem_mac_free(). */
typedef struct ehem_mac {
    uint8_t *mac;
    size_t   mac_len;
} ehem_mac;

/*
 * MAC a message with a device key: POST /api/crypto/hmac/hash (REQ-OPS-005).
 * Two key flows, selected by the peer arguments:
 *
 *   - DIRECT, mode 0 (ext_kid NULL, pubkey NULL/0): `kid` names a stored
 *     HMAC key (type SHA2-256 … SHA3-512). The hash is IMPLIED BY THE KEY'S
 *     TYPE: the device validates a given `alg` (one of the six
 *     EHEM_HASH_ALG_* names, else its 400) and then ignores it — pass
 *     alg=NULL. A SHA1 key (an OTP seed) and an AES key are refused (406
 *     here; 404 on ehem_hmac_verify).
 *
 *   - ECDH-DERIVED, modes 1 / 2 (exactly one of ext_kid / pubkey, same peer
 *     rules and formats as ehem_ecdh(); Ed25519 with ECDH works as
 *     X25519): `kid` is an ECDH-capable private key; the RAW ECDH shared
 *     secret becomes the HMAC key (firmware 1.3.1 applies NO HKDF here,
 *     unlike the cipher endpoints — crypto.c CRYPTO_Hash; see REQ-OPS-005).
 *     `alg` (an EHEM_HASH_ALG_* literal) is REQUIRED in this flow — the SDK
 *     pre-validates that (EHEM_ERR_ARG).
 *
 * The MAC length follows the effective hash (32/48/64). Scope: exact
 * "keymgmt:use:<kid>" (shared cached token). Device statuses (REQ-API-013):
 * 400 → EHEM_ERR_ARG (http_status 400); 403 → EHEM_ERR_SCOPE_DENIED; 409
 * (self-test failure, not initialised, busy) → EHEM_ERR_STATE; 500 →
 * EHEM_ERR_DEVICE. UNLIKE the other crypto endpoints, EVERY failure of the
 * operation is the device's 406 here — also "kid not found", repository
 * not ready, a key that is not an HMAC key, a bad peer and an ECDH failure
 * — → EHEM_ERR_DEVICE; the SDK cannot tell these apart and does not remap
 * them (ehem_hmac_verify answers 404 for a missing kid instead).
 * EHEM_ERR_ARG with no I/O on: NULL ctx/kid/msg/out, malformed kid/peer
 * args (see ehem_ecdh), msg_len outside 1..EHEM_SIGN_MSG_MAX, an empty alg
 * string, or a derived flow without alg.
 *
 * On success writes *out (caller frees with ehem_mac_free()).
 */
EHEM_API ehem_rc ehem_hmac(ehem_ctx *ctx, const char *kid, const char *alg,
                           const uint8_t *msg, size_t msg_len,
                           const char *ext_kid,
                           const uint8_t *pubkey, size_t pubkey_len,
                           ehem_mac **out);

/* Release a MAC from ehem_hmac(). NULL is a no-op. */
EHEM_API void ehem_mac_free(ehem_mac *m);

/*
 * Verify a MAC: POST /api/crypto/hmac/verify (REQ-OPS-005). Mirror of
 * ehem_hmac() — same key flows, same alg rules — plus the MAC to check
 * (`mac`/`mac_len`, 1..EHEM_HMAC_MAC_MAX bytes; any length other than the
 * digest size is a mismatch). The device compares in constant time and
 * answers every completed check with 200 and a boolean `verified`; the SDK
 * reads it and fails closed:
 *   - EHEM_OK — {"verified": true}, the MAC matches; the only reply that
 *     yields EHEM_OK;
 *   - EHEM_ERR_VERIFY_FAILED — {"verified": false}: http_status 200, detail
 *     "MAC does not match". In mode 0 an asymmetric `kid` is a `false` too;
 *     in the ECDH-DERIVED modes EVERY key or ECDH failure (also a kid or
 *     ext_kid that does not exist) is a `false` — there VERIFY_FAILED also
 *     means "no MAC could be computed";
 *   - EHEM_ERR_PROTOCOL — the 200 reply carries no JSON boolean `verified`
 *     (missing, null, "true", 1) or has it more than once, or is empty or
 *     not exactly one JSON object (trailing data after it included).
 * Device statuses (REQ-API-013): mode 0 only — kid not found, repository
 * not ready or read error, or a symmetric key that is not an HMAC key (AES,
 * SHA1) → 404 → EHEM_ERR_NOT_FOUND (the hash endpoint says 406 for these);
 * 400 → EHEM_ERR_ARG (http_status 400); 403 → EHEM_ERR_SCOPE_DENIED; 409 →
 * EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE. EHEM_ERR_ARG with no I/O: as
 * ehem_hmac(), plus a NULL mac or mac_len outside 1..EHEM_HMAC_MAC_MAX
 * (no valid MAC is longer than 64 bytes).
 */
EHEM_API ehem_rc ehem_hmac_verify(ehem_ctx *ctx, const char *kid,
                                  const char *alg,
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t *mac, size_t mac_len,
                                  const char *ext_kid,
                                  const uint8_t *pubkey, size_t pubkey_len);

/* ==========================================================================
 * ECDH-derived key inputs, shared by the cipher calls (REQ-OPS-006) and —
 * from their 2.0 forms on — wrap / unwrap (REQ-OPS-009), plus the HKDF
 * limits the ECDH HKDF and KDF bindings reuse (REQ-OPS-013, REQ-OPS-011).
 * ========================================================================== */

/* Largest decoded `hkdf_ctx` (the caller's part of the HKDF info, appended
 * to the endpoint's fixed label) and `hkdf_salt` the device accepts:
 * 1..128 bytes each (firmware 1.3.1 CRYPTO_HKDF_CTX_MAX_LENGTH /
 * CRYPTO_HKDF_SALT_MAX_LENGTH, OAS 11662-11679). */
#define EHEM_HKDF_CTX_MAX  128
#define EHEM_HKDF_SALT_MAX 128

/*
 * The peer and the HKDF inputs of an ECDH-derived key (key modes 1 / 2).
 * Passing a NULL `const ehem_derive_args *` selects the stored key `kid`
 * (mode 0); a non-NULL one selects the key the device derives by ECDH of
 * the private key `kid` with the peer, then HKDF.
 *
 *   ext_kid             — the peer as a key on the device (32 hex chars;
 *                         mode 1), or NULL;
 *   pubkey / pubkey_len — the peer as a raw public key (1..
 *                         EHEM_ECDH_PUBKEY_MAX bytes, formats as
 *                         ehem_ecdh(); mode 2), or NULL / 0.
 *                         EXACTLY ONE of ext_kid / pubkey — both or neither
 *                         is EHEM_ERR_ARG (the device would let ext_kid win,
 *                         and neither would be mode 0 with HKDF inputs the
 *                         device validates and then ignores);
 *   hkdf_ctx / _len     — 1..EHEM_HKDF_CTX_MAX bytes appended to the HKDF
 *                         info label, or NULL / 0 for none. Its first 7
 *                         bytes must not be "encedo-" (the prefix of the
 *                         device's own labels; the device answers 400, the
 *                         SDK refuses it first — "encedo" alone is fine);
 *   hkdf_salt / _len    — the HKDF salt, 1..EHEM_HKDF_SALT_MAX bytes, or
 *                         NULL / 0 for no salt.
 * A NULL pointer with a nonzero length is EHEM_ERR_ARG. The inverse call
 * (decrypt for encrypt) needs the same peer, hkdf_ctx and hkdf_salt.
 *
 * Caller-allocated and read only during the call. It has no `abi_size`
 * member: its layout is fixed for the whole 2.x line (REQ-API-012) —
 * initialise every member (e.g. `ehem_derive_args d = {0};` then set the
 * ones you need).
 */
typedef struct ehem_derive_args {
    const char    *ext_kid;
    const uint8_t *pubkey;
    size_t         pubkey_len;
    const uint8_t *hkdf_ctx;
    size_t         hkdf_ctx_len;
    const uint8_t *hkdf_salt;
    size_t         hkdf_salt_len;
} ehem_derive_args;

/*
 * Cipher selectors (REQ-OPS-006) — the seven literals firmware 1.3.x
 * takes, case-sensitive. The SDK accepts exactly these: any other string,
 * a lower-case spelling and the 1.x AES*-ECB selectors included (ECB is
 * compiled out of firmware 1.3.x), is EHEM_ERR_ARG with no network I/O.
 *   - AES*-CBC — PKCS#7 padding added and checked by the device; NOT
 *     authenticated: a modified ciphertext block whose padding stays valid
 *     decrypts to changed data with EHEM_OK; no `aad`, no tag.
 *   - AES*-GCM — authenticates the ciphertext and `aad`; 12-byte IV, 16-byte
 *     tag.
 *   - CHACHA20-POLY1305 — RFC 8439 (IETF variant, 256-bit key);
 *     authenticates the ciphertext and `aad`; 12-byte nonce, 16-byte tag.
 */
#define EHEM_CIPHER_ALG_AES128_CBC        "AES128-CBC"
#define EHEM_CIPHER_ALG_AES192_CBC        "AES192-CBC"
#define EHEM_CIPHER_ALG_AES256_CBC        "AES256-CBC"
#define EHEM_CIPHER_ALG_AES128_GCM        "AES128-GCM"
#define EHEM_CIPHER_ALG_AES192_GCM        "AES192-GCM"
#define EHEM_CIPHER_ALG_AES256_GCM        "AES256-GCM"
#define EHEM_CIPHER_ALG_CHACHA20_POLY1305 "CHACHA20-POLY1305"

/* Device cipher limits (firmware 1.3.1, OAS 12023-12149). */
#define EHEM_CIPHER_MSG_MAX          2048  /* encrypt plaintext, decoded */
#define EHEM_CIPHER_CT_MAX           2064  /* decrypt ciphertext (+1 CBC pad block) */
#define EHEM_CIPHER_AAD_MAX          256   /* GCM / ChaCha20-Poly1305 additional data */
#define EHEM_CIPHER_IV_MAX           16    /* size of ehem_ciphertext.iv */
#define EHEM_CIPHER_CBC_IV_LEN       16    /* CBC IV */
#define EHEM_CIPHER_GCM_IV_LEN       12    /* GCM IV the device generates */
#define EHEM_CIPHER_CHACHA_NONCE_LEN 12    /* ChaCha20-Poly1305 nonce */
#define EHEM_CIPHER_TAG_LEN          16    /* GCM / ChaCha20-Poly1305 tag */

/*
 * Encrypt output. The device ALWAYS generates the IV / nonce (callers
 * cannot supply one): `iv_len` is EHEM_CIPHER_CBC_IV_LEN (16) for CBC and
 * EHEM_CIPHER_GCM_IV_LEN / EHEM_CIPHER_CHACHA_NONCE_LEN (12) for GCM /
 * ChaCha20-Poly1305. `tag_len` is EHEM_CIPHER_TAG_LEN (16) for GCM /
 * ChaCha20-Poly1305 and 0 for CBC. `ciphertext_len` is the padded length
 * (the next multiple of 16 above msg_len) for CBC and msg_len otherwise
 * (the tag is separate). Caller-owned; ehem_ciphertext_free().
 */
typedef struct ehem_ciphertext {
    uint8_t *ciphertext;
    size_t   ciphertext_len;
    uint8_t  iv[EHEM_CIPHER_IV_MAX];
    size_t   iv_len;
    uint8_t  tag[EHEM_CIPHER_TAG_LEN];
    size_t   tag_len;
} ehem_ciphertext;

/* Decrypt output; the bytes are ZEROIZED on free. */
typedef struct ehem_plaintext {
    uint8_t *plaintext;
    size_t   plaintext_len;
} ehem_plaintext;

/*
 * Encrypt with a device key: POST /api/crypto/cipher/encrypt (REQ-OPS-006).
 *
 * Key flows, selected by `derive`:
 *   - derive NULL — STORED KEY (mode 0): `kid` names an AES key whose size
 *     EQUALS the key size of `alg` (AES128-* needs an AES128 key, AES256-*
 *     an AES256 key; CHACHA20-POLY1305 needs an AES256 key). A mismatch is
 *     the device's 400 after its key lookup → EHEM_ERR_ARG with
 *     http_status 400 — firmware 1.3.x no longer cuts a smaller key out of
 *     a larger stored one. The SDK does not know the stored key's size and
 *     leaves this check to the device.
 *   - derive non-NULL — ECDH-DERIVED (modes 1 / 2): `kid` is an ECDH
 *     private key (P-256, P-384, P-521, secp256k1, X25519, X448, or
 *     Ed25519 with mode ECDH), the peer is derive->ext_kid or
 *     derive->pubkey (see ehem_derive_args). The device derives
 *         key = HKDF-SHA512(IKM  = the full ECDH shared secret,
 *                           salt = hkdf_salt (none when absent),
 *                           info = "encedo-encrypt:v1:<alg>:" ‖ hkdf_ctx,
 *                           L    = 16 / 24 / 32 bytes by the AES size,
 *                                  32 for CHACHA20-POLY1305)
 *     with <alg> the selector in lower case ("aes128-cbc" … "aes256-gcm",
 *     "chacha20-poly1305") — the key is reproducible outside the device
 *     from the same inputs. Encrypt and decrypt derive the same key from
 *     the same alg, peer, hkdf_ctx and hkdf_salt.
 *
 * `msg` is the plaintext, 1..EHEM_CIPHER_MSG_MAX bytes (CBC: any length,
 * the device pads). `aad` (GCM / ChaCha20-Poly1305 only; NULL / 0 omits)
 * is 1..EHEM_CIPHER_AAD_MAX bytes and must be given again to decrypt.
 * The reply's `iv` must decode to exactly 16 bytes (CBC) or 12 bytes (GCM,
 * ChaCha20-Poly1305), and an AEAD reply must carry a 16-byte `tag` —
 * anything else is EHEM_ERR_PROTOCOL (http_status 200).
 *
 * Scope: exact "keymgmt:use:<kid>" (the shared per-KID cached token;
 * role M refused). Device statuses (REQ-API-013; the device picks the
 * status by looking `kid` up a second time): 400 (a field error, a mode-0
 * key that is not AES or not of the alg's size, a modes-1/2 `kid` that is
 * not an ECDH private key) → EHEM_ERR_ARG, http_status 400; 403 →
 * EHEM_ERR_SCOPE_DENIED; 404 (kid not found) → EHEM_ERR_NOT_FOUND; 406 (a
 * library, HKDF or ECDH failure; in modes 1/2 an ext_kid that is missing,
 * without ECDH or on another curve, or a bad peer point — an unknown
 * ext_kid is 406 here, 404 on ehem_ecdh) → EHEM_ERR_DEVICE; 409
 * (self-test failure, not initialised, busy, repository not ready, record
 * CRC failure) → EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx/kid/alg/msg/out; kid not
 * 32 hex chars; alg not one of the seven EHEM_CIPHER_ALG_* literals;
 * msg_len outside 1..EHEM_CIPHER_MSG_MAX; aad_len above
 * EHEM_CIPHER_AAD_MAX, a NULL aad with a nonzero length, or any aad with a
 * CBC alg (the device would validate it and then ignore it); a `derive`
 * that breaks the ehem_derive_args rules (both or neither peer, ext_kid
 * not 32 hex, pubkey_len 0 or above EHEM_ECDH_PUBKEY_MAX, hkdf_ctx_len
 * above EHEM_HKDF_CTX_MAX, hkdf_salt_len above EHEM_HKDF_SALT_MAX, a NULL
 * pointer with a nonzero length, an hkdf_ctx starting "encedo-"); an
 * http:// context (REQ-NET-007).
 *
 * On success writes *out (caller frees with ehem_ciphertext_free()).
 *
 * implements: REQ-OPS-006
 */
EHEM_API ehem_rc ehem_encrypt(ehem_ctx *ctx, const char *kid, const char *alg,
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t *aad, size_t aad_len,
                              const ehem_derive_args *derive /* NULL = stored key */,
                              ehem_ciphertext **out);

/* Release ciphertext from ehem_encrypt(). NULL is a no-op. */
EHEM_API void ehem_ciphertext_free(ehem_ciphertext *c);

/*
 * Decrypt with a device key: POST /api/crypto/cipher/decrypt (REQ-OPS-006).
 * Mirror of ehem_encrypt(): the same key flows (`derive` NULL = the stored
 * key, which must be of the alg's size; non-NULL = the same HKDF-SHA512
 * derivation) and the same seven selectors.
 *
 *   - `msg` is the ciphertext, 1..EHEM_CIPHER_CT_MAX bytes; with a CBC alg a
 *     multiple of 16.
 *   - `iv` is REQUIRED: CBC exactly 16 bytes; GCM 12 bytes (what
 *     ehem_encrypt returns) or 16 bytes (ciphertexts made by firmware
 *     before 1.3.x or by other implementations); ChaCha20-Poly1305 exactly
 *     12 bytes. Pass the ehem_ciphertext's iv / iv_len.
 *   - `tag` is REQUIRED for GCM / ChaCha20-Poly1305 (exactly
 *     EHEM_CIPHER_TAG_LEN bytes). For CBC `tag_len` must be 0 and the
 *     pointer is then ignored (no tag is sent). Pass the ehem_ciphertext's
 *     tag / tag_len for every alg.
 *   - `aad` as ehem_encrypt (AEAD only; the value the encryption used).
 *
 * Outcomes on top of ehem_encrypt's statuses: an AEAD authentication
 * failure (wrong key, IV, tag, aad or modified data) and a CBC padding
 * failure are the device's 406 → EHEM_ERR_DEVICE (the device zeroes its
 * output). CBC has NO integrity: a ciphertext modified so that the padding
 * stays valid — or a wrong `iv`, which changes only the first block —
 * decrypts with EHEM_OK to changed data; authenticate CBC ciphertexts
 * yourself or use GCM / ChaCha20-Poly1305. In modes 1/2 a failed load of
 * the own key is 400 here (406 in ehem_encrypt).
 *
 * EHEM_ERR_ARG with no network I/O on ehem_encrypt's list (with msg_len
 * outside 1..EHEM_CIPHER_CT_MAX) plus: a CBC msg_len that is not a multiple
 * of 16; a NULL iv or an iv_len the alg does not take; an AEAD alg without
 * a 16-byte tag (NULL, or tag_len other than 16); a nonzero tag_len with a
 * CBC alg.
 *
 * On success writes *out (caller frees with ehem_plaintext_free(), which
 * zeroizes). A zero-length plaintext (a CBC ciphertext of one all-padding
 * block) is legal: plaintext_len 0.
 *
 * implements: REQ-OPS-006
 */
EHEM_API ehem_rc ehem_decrypt(ehem_ctx *ctx, const char *kid, const char *alg,
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t *iv, size_t iv_len,
                              const uint8_t *tag, size_t tag_len,
                              const uint8_t *aad, size_t aad_len,
                              const ehem_derive_args *derive,
                              ehem_plaintext **out);

/* Release (and zeroize) plaintext from ehem_decrypt(). NULL is a no-op. */
EHEM_API void ehem_plaintext_free(ehem_plaintext *p);

/* ==========================================================================
 * AES key wrap / unwrap (authenticated, per-key scope "keymgmt:use:<kid>").
 * implements: REQ-OPS-009
 *
 * RFC 3394 AES Key Wrap under a device-held KEK: POST /api/crypto/cipher/
 * wrap and /unwrap. Two KEK flows:
 *   - DIRECT (no peer): `kid` names an AES key; the requested width must be
 *     ≤ the stored key's width (an AES-256 key serves AES128/192/256 by
 *     truncation; a narrower key with a wider alg → 406).
 *   - ECDH-DERIVED (exactly one of ext_kid / pubkey): KEK =
 *     HKDF-SHA256(ECDH secret, salt=∅, info = "encedo-kek" ‖ ctx-bytes,
 *     L = width). NOTE the info prefix (firmware crypto.c:57
 *     CRYPTO_HKDF_CONTEXT_KEK): it is "encedo-kek" — NOT the doc/handler
 *     comment's "encedo". Unlike keymgmt
 *     derive, this HKDF uses the ECDH secret's REAL length, so the KEK is
 *     externally reproducible.
 *
 * `alg` selects the KEK width: exact literals "AES128" / "AES192" /
 * "AES256"; NULL omits the field and the DEVICE defaults to AES256
 * (api_crypto.c:820 — a real default, unlike encrypt's unreachable one).
 * `msg` is the secret to wrap: 1..2048 bytes and (device-enforced, RFC
 * 3394) a multiple of 8, at least 16. `iv` optionally overrides the RFC
 * 3394 initial value (exactly 8 bytes; omitted → A6A6A6A6A6A6A6A6).
 * The wrapped blob is msg_len + 8 bytes; unwrap returns the original.
 * ========================================================================== */

#define EHEM_WRAP_IV_LEN  8     /* RFC 3394 initial-value length */
#define EHEM_WRAP_MSG_MAX 2048  /* device cap on the decoded msg */

/* A wrapped blob from ehem_wrap(). Caller-owned; ehem_wrapped_free(). */
typedef struct ehem_wrapped {
    uint8_t *data;
    size_t   data_len;   /* msg_len + 8 */
} ehem_wrapped;

/* An unwrapped secret from ehem_unwrap(). Caller-owned; zeroized on free. */
typedef struct ehem_unwrapped {
    uint8_t *data;
    size_t   data_len;
} ehem_unwrapped;

/*
 * Wrap `msg` under the KEK selected by kid/alg/peer: returns {"wrapped"} as
 * a caller-owned blob. EHEM_ERR_ARG (no I/O) on: kid not 32 hex; NULL/empty
 * msg or msg_len > EHEM_WRAP_MSG_MAX; an alg that is not one of the three
 * literals; both ext_kid and pubkey; pubkey_len > EHEM_ECDH_PUBKEY_MAX;
 * hkdf_ctx_len > EHEM_HKDF_CTX_MAX; iv given but not exactly 8
 * bytes. Alignment (multiple-of-8, ≥ 16) is enforced by the device: 406 →
 * EHEM_ERR_DEVICE. 403 → EHEM_ERR_SCOPE_DENIED (exact per-KID scope, as
 * sign/encrypt — one cached token serves all uses of the key).
 */
EHEM_API ehem_rc ehem_wrap(ehem_ctx *ctx, const char *kid, const char *alg,
                           const uint8_t *msg, size_t msg_len,
                           const char *ext_kid,
                           const uint8_t *pubkey, size_t pubkey_len,
                           const uint8_t *hkdf_ctx, size_t hkdf_ctx_len,
                           const uint8_t *iv, size_t iv_len,
                           ehem_wrapped **out);

/* Release a wrapped blob. NULL is a no-op. */
EHEM_API void ehem_wrapped_free(ehem_wrapped *w);

/*
 * Unwrap a wrapped blob (same KEK selection as ehem_wrap): returns
 * {"unwrapped"} as a caller-owned buffer, ZEROIZED on free. `msg` here is
 * the wrapped blob (its 8-byte integrity register is checked device-side: a
 * tampered blob or wrong KEK is 406 → EHEM_ERR_DEVICE). Same argument
 * contract as ehem_wrap.
 */
EHEM_API ehem_rc ehem_unwrap(ehem_ctx *ctx, const char *kid, const char *alg,
                             const uint8_t *msg, size_t msg_len,
                             const char *ext_kid,
                             const uint8_t *pubkey, size_t pubkey_len,
                             const uint8_t *hkdf_ctx, size_t hkdf_ctx_len,
                             const uint8_t *iv, size_t iv_len,
                             ehem_unwrapped **out);

/* Release (and zeroize) an unwrapped secret. NULL is a no-op. */
EHEM_API void ehem_unwrapped_free(ehem_unwrapped *u);

/* ML-KEM sizes (FIPS 203, fw v1.2.2): the shared secret is always 32; the
 * ciphertext is 768/1088/1568 by parameter set (the key decides the set). */
#define EHEM_MLKEM_SS_LEN 32
#define EHEM_MLKEM_CT_MAX 1568

/* Parameter-set name buffer for the PQC responses ("MLKEM768", "MLDSA65",
 * ...). May be EMPTY: the field is informational and, on mlkem/decaps, fw
 * v1.2.2 echoes an uninitialized buffer (REQ-OPS-007) — the SDK stores a
 * best-effort truncated copy and never interprets it. */
#define EHEM_PQC_ALG_SIZE 16

/*
 * ML-KEM encapsulation output: a fresh 32-byte shared secret (zeroized on
 * free) + the ciphertext for the peer + the key's parameter set. Caller-
 * owned; release with ehem_mlkem_encaps_result_free().
 */
typedef struct ehem_mlkem_encaps_result {
    char     alg[EHEM_PQC_ALG_SIZE];
    uint8_t  ss[EHEM_MLKEM_SS_LEN];
    uint8_t *ct;
    size_t   ct_len;
} ehem_mlkem_encaps_result;

/* ML-KEM decapsulation output (ss zeroized on free). */
typedef struct ehem_mlkem_secret {
    char    alg[EHEM_PQC_ALG_SIZE];
    uint8_t ss[EHEM_MLKEM_SS_LEN];
} ehem_mlkem_secret;

/*
 * ML-KEM encapsulate against the device key `kid`:
 * POST /api/crypto/pqc/mlkem/encaps (REQ-OPS-007). The body is {kid} only —
 * the parameter set is fixed by the key. NOTE the shared secret crosses the
 * wire (inside TLS) by the endpoint's design; the SDK zeroizes its struct
 * copy on free. Scope: exact "keymgmt:use:<kid>". Errors: 403 →
 * EHEM_ERR_SCOPE_DENIED; 400/406 (not ML-KEM / not found / crypto failure)
 * → EHEM_ERR_DEVICE. EHEM_ERR_ARG (no I/O): NULL ctx/kid/out, malformed kid.
 */
EHEM_API ehem_rc ehem_mlkem_encaps(ehem_ctx *ctx, const char *kid,
                                   ehem_mlkem_encaps_result **out);

/* Release (ss zeroized) an encaps result. NULL is a no-op. */
EHEM_API void ehem_mlkem_encaps_result_free(ehem_mlkem_encaps_result *r);

/*
 * ML-KEM decapsulate `ct` with the device key `kid`:
 * POST /api/crypto/pqc/mlkem/decaps (REQ-OPS-007). The device requires
 * ct_len to match the key's set EXACTLY (768/1088/1568 — a mismatch is its
 * 406); the SDK pre-validates only 1..EHEM_MLKEM_CT_MAX (it does not know
 * the key's set). The response `alg` is unreliable on fw v1.2.2 (see
 * EHEM_PQC_ALG_SIZE). On success writes *out (free with
 * ehem_mlkem_secret_free(), which zeroizes).
 */
EHEM_API ehem_rc ehem_mlkem_decaps(ehem_ctx *ctx, const char *kid,
                                   const uint8_t *ct, size_t ct_len,
                                   ehem_mlkem_secret **out);

/* Release (and zeroize) a decaps secret. NULL is a no-op. */
EHEM_API void ehem_mlkem_secret_free(ehem_mlkem_secret *s);

/* ML-DSA signature sizes (FIPS 204): 2420/3309/4627 by set. */
#define EHEM_MLDSA_SIG_MAX 4627

/* An ML-DSA signature + the key's parameter set ("MLDSA44/65/87").
 * Caller-owned; release with ehem_mldsa_signature_free(). */
typedef struct ehem_mldsa_signature {
    char     alg[EHEM_PQC_ALG_SIZE];
    uint8_t *sig;
    size_t   sig_len;
} ehem_mldsa_signature;

/*
 * ML-DSA sign: POST /api/crypto/pqc/mldsa/sign (REQ-OPS-008). `msg` is the
 * full message (1..EHEM_SIGN_MSG_MAX — the device hashes internally);
 * `sig_ctx` is the optional FIPS 204 context (≤ EHEM_SIGN_SIG_CTX_MAX
 * bytes, NULL omits) — a signature made with a ctx verifies only with the
 * same ctx. No client-side `alg` selector exists: the key's set decides and
 * the response reports it. Scope/errors as ehem_mlkem_encaps.
 */
EHEM_API ehem_rc ehem_mldsa_sign(ehem_ctx *ctx, const char *kid,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig_ctx, size_t sig_ctx_len,
                                 ehem_mldsa_signature **out);

/* Release an ML-DSA signature. NULL is a no-op. */
EHEM_API void ehem_mldsa_signature_free(ehem_mldsa_signature *sig);

/*
 * ML-DSA verify: POST /api/crypto/pqc/mldsa/verify (REQ-OPS-008). The
 * device answers every request it could check with 200 and a boolean
 * `verified`; the SDK reads it and fails closed:
 *   - EHEM_OK — {"verified": true}, the signature is valid; the only reply
 *     that yields EHEM_OK;
 *   - EHEM_ERR_VERIFY_FAILED — {"verified": false}: http_status 200, detail
 *     "signature not valid (or not the key's signature size, or the device
 *     could not run the check)" — the device folds all three into `false`.
 *     A signature made with a sig_ctx verifies only with the same sig_ctx;
 *   - EHEM_ERR_PROTOCOL — the 200 reply carries no JSON boolean `verified`
 *     (missing, null, "true", 1) or has it more than once, or is empty or
 *     not exactly one JSON object (trailing data after it included).
 * Device statuses (REQ-API-013, no remap): 400 (a malformed field, a key
 * that is not an ML-DSA key with a public part) → EHEM_ERR_ARG,
 * http_status 400; 403 → EHEM_ERR_SCOPE_DENIED; 404 (kid not found, record
 * unreadable) → EHEM_ERR_NOT_FOUND; 409 (self-test failure, not
 * initialised, busy, repository not ready, or the device-wide ML-DSA lock
 * not obtained within 30 s) → EHEM_ERR_STATE; 500 (only from the request
 * dispatcher) → EHEM_ERR_DEVICE.
 *
 * Body limit (REQ-NET-007): the device accepts at most 7300 B of JSON per
 * request, and the SDK's maxima add up to more — with an ML-DSA-87
 * signature (4627 B) at most 798 B of message fit (fewer with a sig_ctx). A
 * longer request is refused locally: EHEM_ERR_ARG, http_status 0, nothing
 * sent and no login.
 */
EHEM_API ehem_rc ehem_mldsa_verify(ehem_ctx *ctx, const char *kid,
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *sig_ctx, size_t sig_ctx_len,
                                   const uint8_t *sig, size_t sig_len);

/*
 * Fill `buf` with `len` bytes of DEVICE hardware-RNG output (REQ-OPS-002).
 *
 * fw v1.2.2 has no random endpoint; the only reachable device-RNG source is
 * the fresh 16-byte IV `cipher/encrypt` generates on every call. This
 * routine performs ⌈len/16⌉ AES128-CBC encryptions of a throwaway
 * single-zero-byte payload with the caller-designated AES key `kid` and
 * concatenates the returned IVs; the ciphertexts are discarded. Firmware
 * 1.3.x requires the stored key size to equal the alg's (ehem_encrypt), so
 * `kid` must be an AES128 key there — any other key is the device's 400 →
 * EHEM_ERR_ARG. COST: one authenticated
 * round-trip per 16 bytes — budget accordingly (REQ-NET-006 pacing applies
 * between requests when configured).
 *
 * `kid` must name an existing AES key; the SDK never creates or deletes
 * keys implicitly (hem-tool `random` orchestrates a transient key when the
 * caller has none). Scope: exact "keymgmt:use:<kid>" (one cached token
 * serves all round-trips). Errors map as ehem_encrypt; EHEM_ERR_ARG with
 * no I/O on NULL ctx/kid/buf, malformed kid, or len 0.
 */
EHEM_API ehem_rc ehem_random(ehem_ctx *ctx, const char *kid,
                             uint8_t *buf, size_t len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_CRYPTO_H */

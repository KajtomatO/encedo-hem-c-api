/*
 * crypto.h — Encedo HEM C SDK, cryptographic-operation protocol bindings.
 *
 * implements: REQ-OPS-001, REQ-OPS-003, REQ-OPS-004, REQ-OPS-010,
 *             REQ-OPS-005, REQ-OPS-006, REQ-OPS-007, REQ-OPS-008,
 *             REQ-OPS-011, REQ-OPS-012, REQ-OPS-013, REQ-OPS-014,
 *             REQ-OPS-015, REQ-OPS-016
 *
 * The `crypto` API group (ARCHITECTURE.md §6, §11 M4/M6): single-shot
 * operations against keys that never leave the device — the SDK sends the
 * inputs and receives the result. Every endpoint here authenticates with the
 * EXACT per-key scope "keymgmt:use:<kid>" (firmware strcmp; one cached token
 * per key serves get + every crypto op on that key). The X-Wing calls and an
 * HPKE call with `ext_kid` need the values of both their keys in ONE token (a
 * scope set, REQ-AUTH-014). ehem_random() and ehem_hpke_seal() to an
 * external public key take no key: their endpoints accept any valid token
 * (the HPKE section and the end of this header).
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

/* Largest raw peer public key the SDK sends (P-521 compressed x963: 66-byte
 * curve size + 1 parity byte — the largest valid key; the device decodes up
 * to 70 bytes, anything longer than a valid point is its 400 anyway). */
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
 * ECDH between the device key `kid` and a peer: POST /api/crypto/ecdh
 * (REQ-OPS-004). Nothing is stored on the device — the shared secret Z (or
 * its digest) comes back to the caller (contrast ehem_key_derive(), which
 * stores the derived key). For HKDF output use ehem_ecdh_hkdf() below.
 *
 * `kid` must name an ECDH private key: P-256, P-384, P-521, secp256k1,
 * X25519 or X448 created with a mode that carries ECDH ("ECDH",
 * "ECDH,ExDSA", "ECDH_RAW", "ECDH_RAW,ExDSA"; CURVE25519 / CURVE448 have it
 * unless created or derived with mode "HPKE", which makes an HPKE-only key
 * without ECDH — see ehem_key_create_params.mode), or an Ed25519 key with
 * ECDH, which the device converts to X25519.
 * The peer is EXACTLY ONE of:
 *   - `ext_kid`             — a key already on the device (its public half):
 *                             it must carry ECDH and the curve of `kid`
 *                             (X25519 and Ed25519 + ECDH are interchangeable);
 *   - `pubkey`/`pubkey_len` — a caller-supplied raw public key in the curve's
 *                             format: NIST curves and secp256k1 COMPRESSED
 *                             x963 of exactly curve_size + 1 bytes (33 / 49 /
 *                             67 / 33 — the format ehem_key_get() returns, so
 *                             get(peer) → ecdh(pubkey) composes), X25519 /
 *                             X448 raw little-endian 32 / 56 bytes, and for an
 *                             Ed25519 `kid` the 32-byte X25519 u-coordinate
 *                             (not an Ed25519 point).
 * Pass NULL / (NULL, 0) for the unused one; both or neither → EHEM_ERR_ARG
 * (the device would let ext_kid win when both are sent).
 *
 * `alg` (optional, passed verbatim; NULL omits it):
 *   - NULL — RAW Z at its FULL length: 32 bytes for P-256, secp256k1 and
 *     X25519, 48 for P-384, 66 for P-521, 56 for X448 — the value a local
 *     ECDH computes (firmware 1.2.2 truncated it to 32 bytes; 1.3.x does
 *     not). RAW-SECRET RULE: the device returns Z only when it has the
 *     device policy raw_ecdh_enabled (set once at personalisation,
 *     ehem_device_init(); EHEM_POLICY_RAW_ECDH_ENABLED in
 *     ehem_config_info.policy) or when `kid` was created with mode
 *     "ECDH_RAW" / "ECDH_RAW,ExDSA" (ehem_key_create() / ehem_key_derive());
 *     otherwise it answers 403, checked after a successful agreement (every
 *     400 / 404 / 406 / 409 below comes first) with Z wiped. The SDK keeps
 *     EHEM_ERR_SCOPE_DENIED (http_status 403; the device audits it as a scope
 *     failure) and, on a 403 without alg, adds to the detail "raw ECDH needs
 *     device policy raw_ecdh_enabled or a key created with mode ECDH_RAW";
 *   - an EHEM_HASH_ALG_* literal (SHA2-256 / -384 / -512, SHA3-256 / -384 /
 *     -512) — that digest of the full Z (32 / 48 / 64 bytes). Not gated by
 *     the raw-secret rule: any ECDH key works;
 *   - an alg starting with "HKDF-" is refused locally (EHEM_ERR_ARG, no
 *     I/O): this call sends no HKDF inputs — use ehem_ecdh_hkdf().
 *
 * Scope: exact "keymgmt:use:<kid>" on the primary kid only (shared cached
 * token; no scope is checked on ext_kid; role M refused). Device statuses
 * (the 2.0 table, REQ-API-013): 400 (a field error; `kid` not an ECDH
 * private key; an ext_kid without ECDH or on another curve; a pubkey of the
 * wrong length, not a valid point, or a low-order X25519 / X448 point —
 * all-zero Z) → EHEM_ERR_ARG, http_status 400; 403 (scope / role, or the
 * raw-secret rule above) → EHEM_ERR_SCOPE_DENIED; 404 (kid not found, and
 * EVERY ext_kid lookup failure — not found, repository not ready or read
 * error) → EHEM_ERR_NOT_FOUND; 406 (the agreement or the digest failed) →
 * EHEM_ERR_DEVICE; 409 (self-test failure, not initialised, busy,
 * repository not ready) → EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE. The reply
 * is secret: no device_payload is kept on a failure.
 *
 * EHEM_ERR_ARG with no I/O on: NULL ctx/kid/out, malformed kid or ext_kid,
 * pubkey_len 0 or > EHEM_ECDH_PUBKEY_MAX, a NULL pubkey with nonzero length,
 * an empty alg string, an alg starting with "HKDF-", or a peer violation
 * (both/neither).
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

/*
 * The HKDF selectors of ehem_ecdh_hkdf() (REQ-OPS-013) — HKDF (RFC 5869)
 * with SHA-256 / SHA-384 / SHA-512; the SDK accepts exactly these three
 * literals (it needs the hash for the default output length).
 */
#define EHEM_ECDH_HKDF_SHA2_256 "HKDF-SHA2-256"
#define EHEM_ECDH_HKDF_SHA2_384 "HKDF-SHA2-384"
#define EHEM_ECDH_HKDF_SHA2_512 "HKDF-SHA2-512"

/* Most derivations one ehem_ecdh_hkdf() call takes (firmware 1.3.1
 * CRYPTO_ECDH_HKDF_ARGS_MAX), and the range of one output's length. */
#define EHEM_ECDH_HKDF_ITEMS_MAX 8
#define EHEM_HKDF_LEN_MIN        16
#define EHEM_HKDF_LEN_MAX        128

/*
 * One HKDF derivation of ehem_ecdh_hkdf():
 *   salt / salt_len — the HKDF salt, 1..EHEM_HKDF_SALT_MAX (128) bytes, or
 *                     NULL / 0 for no salt;
 *   info / info_len — the HKDF info, 1..EHEM_HKDF_CTX_MAX (128) bytes, or
 *                     NULL / 0 for an empty info; used AS IS (no Encedo
 *                     label, unlike the cipher / wrap / derive HKDFs). Its
 *                     first 7 bytes must not be "encedo-" (the prefix of the
 *                     device's own labels — the device's 400, refused
 *                     locally first; "encedo" alone is fine);
 *   len             — the output length, EHEM_HKDF_LEN_MIN..EHEM_HKDF_LEN_MAX
 *                     bytes, or 0 for the alg's default: 32 / 48 / 64 for
 *                     HKDF-SHA2-256 / -384 / -512.
 * A NULL pointer with a nonzero length is EHEM_ERR_ARG. Caller-allocated and
 * read only during the call; no `abi_size` member — its layout is fixed for
 * the whole 2.x line (REQ-API-012): zero it (`ehem_hkdf_item it = {0};`) and
 * set the members you need.
 */
typedef struct ehem_hkdf_item {
    const uint8_t *salt;
    size_t         salt_len;
    const uint8_t *info;
    size_t         info_len;
    size_t         len;
} ehem_hkdf_item;

/*
 * The outputs of ehem_ecdh_hkdf(), in item order: okm[i] holds okm_len[i]
 * bytes (item i's len, or the alg default) for i < count (count = n_items);
 * the slots from count on are NULL / 0. Library-allocated, caller-owned;
 * release with ehem_hkdf_outputs_free(), which ZEROIZES every output.
 */
typedef struct ehem_hkdf_outputs {
    size_t   count;
    uint8_t *okm[EHEM_ECDH_HKDF_ITEMS_MAX];
    size_t   okm_len[EHEM_ECDH_HKDF_ITEMS_MAX];
} ehem_hkdf_outputs;

/*
 * ECDH, then HKDF inside the device: POST /api/crypto/ecdh with an
 * "HKDF-SHA2-*" `alg` and `hkdf_args` (REQ-OPS-013). One agreement of `kid`
 * with the peer gives the full-length Z, then for each of the `n_items`
 * items (1..EHEM_ECDH_HKDF_ITEMS_MAX) the device computes
 *     okm_i = HKDF-<hash of alg>(IKM = Z, salt = item salt or none,
 *                                info = item info as is, L = item len
 *                                or 32 / 48 / 64)
 * and returns only the okm_i — never Z — so the raw-secret rule of
 * ehem_ecdh() does not apply: plain "ECDH"-mode keys work without the
 * raw_ecdh_enabled policy. A single derivation is one item (the device makes
 * the same HKDF call as for its single hkdf_* fields, which the SDK never
 * sends). No Encedo label is added to `info`, so the outputs are what any
 * RFC 5869 HKDF over the same Z computes. Every item is validated before
 * anything is derived: one bad item fails the whole call.
 *
 * `kid`, the peer (`ext_kid` XOR `pubkey`/`pubkey_len`) and the scope are
 * those of ehem_ecdh() (exact "keymgmt:use:<kid>", the per-KID cached token
 * shared with the other uses of the key). The request is about 3.3 KB for
 * eight full items, inside the device's 7300-byte limit.
 *
 * EHEM_ERR_ARG with no I/O on: NULL ctx/kid/items/out, malformed kid or
 * ext_kid, a peer violation (both / neither), pubkey_len 0 or above
 * EHEM_ECDH_PUBKEY_MAX, a NULL pubkey with a length, an `alg` other than the
 * three EHEM_ECDH_HKDF_* literals (NULL, a hash selector and
 * "HKDF-SHA3-*" included), n_items 0 or above EHEM_ECDH_HKDF_ITEMS_MAX, and
 * per item a salt / info above 128 bytes, a NULL pointer with a nonzero
 * length, an info starting with "encedo-", a len other than 0 and
 * EHEM_HKDF_LEN_MIN..EHEM_HKDF_LEN_MAX. Device statuses (REQ-API-013): 400
 * (a field error; `kid` not an ECDH private key; an ext_kid without ECDH or
 * on another curve; a bad or low-order pubkey) → EHEM_ERR_ARG, http_status
 * 400; 403 (scope / role) → EHEM_ERR_SCOPE_DENIED; 404 (kid not found, any
 * ext_kid lookup failure) → EHEM_ERR_NOT_FOUND; 406 (the ECDH or an HKDF
 * failed) → EHEM_ERR_DEVICE; 409 → EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE.
 * A 200 reply whose `hkdf` is not an array of exactly n_items strict-base64
 * strings each decoding to its item's length — or that carries `ecdh`
 * (Z) — is EHEM_ERR_PROTOCOL; outputs decoded before the failure is found
 * are zeroized and freed. The request, the reply and its JSON tree are
 * wiped before release (REQ-API-014); no device_payload is kept.
 *
 * On success writes *out (caller frees with ehem_hkdf_outputs_free());
 * *out is NULL on every failure.
 */
EHEM_API ehem_rc ehem_ecdh_hkdf(ehem_ctx *ctx, const char *kid,
                                const char *ext_kid,
                                const uint8_t *pubkey, size_t pubkey_len,
                                const char *alg,
                                const ehem_hkdf_item *items, size_t n_items,
                                ehem_hkdf_outputs **out);

/* Release ehem_ecdh_hkdf() outputs, every okm zeroized first. NULL is a
 * no-op. */
EHEM_API void ehem_hkdf_outputs_free(ehem_hkdf_outputs *o);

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

/* Release a MAC from ehem_hmac(), zeroized first (2.0.0). NULL is a no-op. */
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
 * ECDH-derived key inputs, shared by the cipher calls (REQ-OPS-006) and
 * wrap / unwrap (REQ-OPS-009), plus the HKDF limits the ECDH HKDF and KDF
 * bindings reuse (REQ-OPS-013, REQ-OPS-011).
 * ========================================================================== */

/* Largest decoded `hkdf_ctx` (the caller's part of the HKDF info, appended
 * to the endpoint's fixed label; ehem_ecdh_hkdf()'s whole info, no label)
 * and `hkdf_salt` the device accepts: 1..128 bytes each (firmware 1.3.1
 * CRYPTO_HKDF_CTX_MAX_LENGTH / CRYPTO_HKDF_SALT_MAX_LENGTH, OAS
 * 11662-11679). */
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
 * (decrypt for encrypt, unwrap for wrap) needs the same peer, hkdf_ctx and
 * hkdf_salt.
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
 * wrap and /unwrap. The KEK flows, selected by `derive` (the
 * ehem_derive_args of the cipher calls):
 *   - derive NULL — STORED KEK (mode 0): `kid` names an AES key whose size
 *     EQUALS the KEK size of `alg`. `alg` NULL means AES256 (the device's
 *     default), so an AES128 or AES192 key needs `alg` sent. A mismatch —
 *     `alg` NULL on a smaller key included — is the device's 400 after its
 *     key lookup → EHEM_ERR_ARG with http_status 400: firmware 1.3.x no
 *     longer cuts a smaller KEK out of a larger stored key. The SDK does not
 *     know the stored key's size and leaves this check to the device.
 *   - derive non-NULL — ECDH-DERIVED KEK (modes 1 / 2): `kid` is an ECDH
 *     private key (P-256, P-384, P-521, secp256k1, X25519, X448, or Ed25519
 *     with mode ECDH), the peer is derive->ext_kid or derive->pubkey (see
 *     ehem_derive_args). The device derives
 *         KEK = HKDF-SHA512(IKM  = the full ECDH shared secret,
 *                           salt = hkdf_salt (none when absent),
 *                           info = "encedo-wrap:v1:aes<bits>:" ‖ hkdf_ctx,
 *                           L    = 16 / 24 / 32 bytes)
 *     with <bits> = 128 / 192 / 256, the KEK size of `alg` (256 when
 *     NULL) — the KEK is reproducible outside the device from the same
 *     inputs. The size in the label is new in firmware 1.3.1: blobs wrapped
 *     in modes 1 / 2 by firmware 1.3.0 (one label for every size) or 1.2.2
 *     (another KDF) do not unwrap. Wrap and unwrap derive the same KEK from
 *     the same alg, peer, hkdf_ctx and hkdf_salt.
 *
 * `alg` selects the KEK size: exactly "AES128", "AES192" or "AES256"
 * (case-sensitive); NULL omits the field (AES256). `iv` optionally replaces
 * the RFC 3394 initial value: exactly EHEM_WRAP_IV_LEN (8) bytes, or
 * NULL / 0 for the default A6A6A6A6A6A6A6A6; unwrap needs the IV of the
 * wrap.
 *
 * RFC 3394 alignment is the device's check — the SDK sends every length in
 * range: a wrap `msg` must be whole 8-byte blocks (else the device's 400
 * after its key lookup → EHEM_ERR_ARG, http_status 400) and at least 16
 * bytes (8 bytes → 406 → EHEM_ERR_DEVICE); an unwrap `msg` whole 8-byte
 * blocks (else 400, before the lookup) and at least 24 bytes (shorter →
 * 406). The wrapped blob is msg_len + 8 bytes, so the 2056-byte blob of a
 * 2048-byte wrap unwraps (unwrap takes up to EHEM_UNWRAP_MSG_MAX).
 *
 * Scope: exact "keymgmt:use:<kid>" (the shared per-KID cached token — one
 * token serves every use of the key; role M refused). Device statuses
 * (REQ-API-013; the device picks the status by looking `kid` up a second
 * time): 400 (a field error, a mode-0 key that is not AES or not of the KEK
 * size, a modes-1/2 `kid` that is not an ECDH private key, a `msg` that is
 * not whole 8-byte blocks) → EHEM_ERR_ARG, http_status 400; 403 →
 * EHEM_ERR_SCOPE_DENIED; 404 (kid not found) → EHEM_ERR_NOT_FOUND; 406 (a
 * wrap of 8 bytes, an unwrap under 24 bytes, the RFC 3394 integrity check —
 * a wrong KEK, alg, iv, peer, hkdf_ctx or hkdf_salt, or a modified blob —,
 * an HKDF or ECDH failure; in modes 1/2 an ext_kid that is missing, without
 * ECDH or on another curve, or a bad peer point) → EHEM_ERR_DEVICE; 409
 * (self-test failure, not initialised, busy, repository not ready, record
 * CRC failure) → EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE.
 * ========================================================================== */

#define EHEM_WRAP_IV_LEN    8     /* RFC 3394 initial-value length */
#define EHEM_WRAP_MSG_MAX   2048  /* wrap input, decoded */
#define EHEM_UNWRAP_MSG_MAX 2064  /* unwrap input, decoded: the 2056-byte
                                     blob of a 2048-byte wrap fits */

/* A wrapped blob from ehem_wrap(). Caller-owned; ehem_wrapped_free(). */
typedef struct ehem_wrapped {
    uint8_t *data;
    size_t   data_len;   /* msg_len + 8 */
} ehem_wrapped;

/* An unwrapped secret from ehem_unwrap(). Caller-owned; zeroized on free. */
typedef struct ehem_unwrapped {
    uint8_t *data;
    size_t   data_len;   /* the wrapped blob's length - 8 */
} ehem_unwrapped;

/*
 * Wrap `msg` (typically key material) under the KEK selected by kid, alg
 * and derive: POST /api/crypto/cipher/wrap. Returns {"wrapped"} (msg_len + 8
 * bytes) as a caller-owned blob.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx/kid/msg/out; kid not 32
 * hex chars; msg_len outside 1..EHEM_WRAP_MSG_MAX; an alg that is not one of
 * the three literals; an iv with iv_len other than EHEM_WRAP_IV_LEN, or a
 * NULL iv with a nonzero length; a `derive` that breaks the
 * ehem_derive_args rules (both or neither peer, ext_kid not 32 hex,
 * pubkey_len 0 or above EHEM_ECDH_PUBKEY_MAX, hkdf_ctx_len above
 * EHEM_HKDF_CTX_MAX, hkdf_salt_len above EHEM_HKDF_SALT_MAX, a NULL pointer
 * with a nonzero length, an hkdf_ctx starting "encedo-"); an http://
 * context (REQ-NET-007). The alignment and the stored key's size are the
 * device's checks (the block above).
 *
 * On success writes *out (caller frees with ehem_wrapped_free()).
 *
 * implements: REQ-OPS-009
 */
EHEM_API ehem_rc ehem_wrap(ehem_ctx *ctx, const char *kid, const char *alg,
                           const uint8_t *msg, size_t msg_len,
                           const ehem_derive_args *derive /* NULL = stored KEK */,
                           const uint8_t *iv, size_t iv_len,
                           ehem_wrapped **out);

/* Release a wrapped blob. NULL is a no-op. */
EHEM_API void ehem_wrapped_free(ehem_wrapped *w);

/*
 * Unwrap a blob from ehem_wrap() (or any RFC 3394 implementation) under the
 * same KEK selection: POST /api/crypto/cipher/unwrap. `msg` is the wrapped
 * blob, 1..EHEM_UNWRAP_MSG_MAX bytes. Returns {"unwrapped"} (msg_len - 8
 * bytes) as a caller-owned buffer, ZEROIZED on free. The device checks the
 * RFC 3394 integrity register: a wrong KEK (alg, peer, hkdf_ctx,
 * hkdf_salt), a wrong iv or a modified blob is its 406 → EHEM_ERR_DEVICE,
 * and the device wipes its output.
 *
 * EHEM_ERR_ARG with no network I/O on ehem_wrap's list, with msg_len
 * outside 1..EHEM_UNWRAP_MSG_MAX.
 *
 * On success writes *out (caller frees with ehem_unwrapped_free()).
 *
 * implements: REQ-OPS-009
 */
EHEM_API ehem_rc ehem_unwrap(ehem_ctx *ctx, const char *kid, const char *alg,
                             const uint8_t *msg, size_t msg_len,
                             const ehem_derive_args *derive /* NULL = stored KEK */,
                             const uint8_t *iv, size_t iv_len,
                             ehem_unwrapped **out);

/* Release (and zeroize) an unwrapped secret. NULL is a no-op. */
EHEM_API void ehem_unwrapped_free(ehem_unwrapped *u);

/* ==========================================================================
 * Keying material from a stored HMAC key (POST /api/crypto/kdf) and HOTP /
 * TOTP one-time passwords on a stored SHA1 key (POST /api/crypto/hmac/otp) —
 * firmware 1.3.1; per-key scope "keymgmt:use:<kid>".
 * implements: REQ-OPS-011, REQ-OPS-012
 * ========================================================================== */

/*
 * ehem_kdf() `alg` selectors — the device's two literals, case-sensitive;
 * any other string ("hkdf", "SP800-56C", "") is EHEM_ERR_ARG with no network
 * I/O:
 *   EHEM_KDF_ALG_HKDF      — HKDF (RFC 5869): IKM = the stored key, with the
 *                            optional salt and info;
 *   EHEM_KDF_ALG_SP800_108 — the NIST SP 800-108r1 KDF in counter mode with
 *                            an HMAC PRF (PKCS#11 CKM_SP800_108_COUNTER_KDF):
 *                            K(i) = HMAC(key, [i]32 ‖ info ‖ [L]32) for
 *                            i = 1, 2, …, L = okm_len × 8, both 32-bit
 *                            big-endian; the output is K(1) ‖ K(2) ‖ … cut to
 *                            okm_len bytes. No salt.
 * The HKDF hash and the PRF hash are the stored key's: SHA-256 / SHA-384 /
 * SHA-512 for an HMAC SHA2-256 / SHA2-384 / SHA2-512 key.
 */
#define EHEM_KDF_ALG_HKDF      "HKDF"
#define EHEM_KDF_ALG_SP800_108 "SP800-108"

/* The ehem_kdf() output length the device takes: 16..128 bytes (firmware
 * CRYPTO_KDF_OUT_MIN / _MAX). The salt and info caps are the shared
 * EHEM_HKDF_SALT_MAX / EHEM_HKDF_CTX_MAX (128 bytes each). */
#define EHEM_KDF_LEN_MIN 16
#define EHEM_KDF_LEN_MAX 128

/*
 * Derive `okm_len` bytes from the stored HMAC key `kid` and return them:
 * POST /api/crypto/kdf (REQ-OPS-011). The bytes leave the device — to keep
 * derived material inside it as a new stored key, use ehem_key_derive().
 *
 * `kid` names an HMAC SHA2-256 / SHA2-384 / SHA2-512 key (created, imported
 * or derived); the key type's hash is the HKDF / PRF hash. A SHA3-*, SHA1
 * (the OTP seed), AES or asymmetric key is the device's 400 after its key
 * lookup → EHEM_ERR_ARG with http_status 400 (the SDK does not know the
 * key's type and leaves this check to the device).
 *
 * `alg` is EHEM_KDF_ALG_HKDF or EHEM_KDF_ALG_SP800_108.
 *   - `salt` / `salt_len`: the HKDF salt, 1..EHEM_HKDF_SALT_MAX bytes, or
 *     NULL / 0 for none (RFC 5869: HashLen zero bytes). SP800-108 takes no
 *     salt (the device answers 400; the SDK refuses it first).
 *   - `info` / `info_len`: 1..EHEM_HKDF_CTX_MAX bytes, or NULL / 0 for an
 *     empty one — HKDF's info, or SP 800-108's fixed input data between the
 *     counter and L, normally Label ‖ 0x00 ‖ Context, built by the caller.
 *     Its first 7 bytes must not be "encedo-" (the prefix of the device's
 *     own HKDF labels — "encedo-derive:v1:", "encedo-encrypt:v1:", …; the
 *     device answers 400, the SDK refuses it first — "encedo" alone is fine).
 *
 * `okm` must point to `okm_len` writable bytes — whatever okm_len is, a
 * refused one included: on EVERY failure (argument errors, an okm_len
 * outside EHEM_KDF_LEN_MIN..EHEM_KDF_LEN_MAX and a NULL ctx included) all
 * okm_len bytes of `okm` are overwritten with zeros (when okm is non-NULL),
 * so never pass a length larger than the buffer. On success it holds the
 * derived bytes. The reply must decode to EXACTLY okm_len bytes, else
 * EHEM_ERR_PROTOCOL (http_status 200). `okm` is written only after the
 * request went out, so it may share memory with `salt` or `info` (derive
 * in place, feed the last output back as the next info). The derived bytes
 * are secret: the SDK wipes its wire copies (REQ-API-014; the reply never
 * lands in ehem_last_error()->device_payload); wipe `okm` yourself when
 * done.
 *
 * Scope: exact "keymgmt:use:<kid>" (the per-KID cached token shared with
 * ehem_key_get, ehem_hmac and the key's other uses; role M refused). Device
 * statuses (REQ-API-013): 400 (a field error; a key that is not an HMAC SHA2
 * key) → EHEM_ERR_ARG, http_status 400; 403 → EHEM_ERR_SCOPE_DENIED; 404
 * (kid not found) → EHEM_ERR_NOT_FOUND; 406 (the KDF failed — the device
 * zeroes its output — or the key material could not be loaded) →
 * EHEM_ERR_DEVICE; 409 (self-test failure, not initialised, busy,
 * repository not ready, record CRC failure) → EHEM_ERR_STATE; 500 →
 * EHEM_ERR_DEVICE.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx / kid / alg / okm; a kid
 * that is not exactly 32 hex chars; an alg other than the two literals;
 * okm_len outside EHEM_KDF_LEN_MIN..EHEM_KDF_LEN_MAX; salt_len above
 * EHEM_HKDF_SALT_MAX or info_len above EHEM_HKDF_CTX_MAX; a NULL salt or
 * info with a nonzero length; a salt (salt_len > 0) with
 * EHEM_KDF_ALG_SP800_108; an info starting "encedo-"; an http:// context
 * (REQ-NET-007).
 */
EHEM_API ehem_rc ehem_kdf(ehem_ctx *ctx, const char *kid, const char *alg,
                          const uint8_t *salt, size_t salt_len,
                          const uint8_t *info, size_t info_len,
                          uint8_t *okm, size_t okm_len);

/* ehem_otp_params.mode: TOTP (RFC 6238, the step T = floor(time / period))
 * or HOTP (RFC 4226, the moving factor `counter`). */
typedef enum ehem_otp_mode {
    EHEM_OTP_TOTP = 0,
    EHEM_OTP_HOTP = 1
} ehem_otp_mode;

/*
 * The inputs of one HOTP / TOTP computation — ehem_otp_generate() and
 * ehem_otp_verify():
 *   mode     — EHEM_OTP_TOTP or EHEM_OTP_HOTP;
 *   digits   — 0 = the device default (6), else 6 or 8;
 *   period   — TOTP: 0 = the device default (30 s), else 15..300 s.
 *              HOTP: 0;
 *   use_time — TOTP: nonzero = send `time`; 0 = the DEVICE CLOCK, which
 *              must be set (ehem_system_checkin sets it) — an unset clock is
 *              the device's 409. HOTP: 0;
 *   time     — TOTP with use_time: unix seconds, 0..2^53 - 1. Without
 *              use_time it is not sent and not used (the device clock
 *              counts), only range-checked;
 *   counter  — HOTP: the moving factor, 0..2^53 - 1 (always sent). TOTP: 0.
 * Caller-allocated and read only during the call. It has no `abi_size`
 * member: its layout is fixed for the whole 2.x line (REQ-API-012) —
 * initialise every member (e.g. `ehem_otp_params p = {0};`, then set the
 * ones you need).
 */
typedef struct ehem_otp_params {
    ehem_otp_mode mode;
    unsigned      digits;
    unsigned      period;
    int           use_time;
    uint64_t      time;
    uint64_t      counter;
} ehem_otp_params;

/* Size of the ehem_otp_generate() code buffer: up to 8 digits + the NUL. */
#define EHEM_OTP_CODE_SIZE  9

/* Largest ehem_otp_verify() window (firmware CRYPTO_OTP_WINDOW_MAX). */
#define EHEM_OTP_WINDOW_MAX 10

/*
 * Compute a HOTP / TOTP code with the stored SHA1 key `kid`: POST
 * /api/crypto/hmac/otp without `code` (REQ-OPS-012). The 20-byte seed never
 * leaves the device: HMAC-SHA1 over the 8-byte big-endian counter (HOTP)
 * or step T (TOTP), RFC 4226 dynamic truncation, mod 10^digits.
 *
 * `kid` names a stored SHA1 key — ehem_key_create() with type "SHA1", or
 * ehem_key_derive() with target "SHA1". Any other key is the device's 400
 * after its key lookup → EHEM_ERR_ARG with http_status 400.
 *
 * Body {kid, mode[, digits][, period][, time][, counter]}: `digits` and
 * `period` only when nonzero, `time` only with use_time, `counter` always
 * for HOTP (JSON integers, exact below 2^53). On success `code` holds the
 * code — exactly the effective number of digits (6, or 8 with digits 8),
 * leading zeros kept, NUL-terminated — and *step (may be NULL) the step it
 * belongs to: the HOTP counter, or the TOTP step T (from `time`, or the
 * device clock's). A reply whose `code` is not exactly that many decimal
 * digits, without an integer `step` ≥ 0, or with a step other than the one
 * the request names (HOTP: `counter`; TOTP with use_time: time / period,
 * period 0 = 30), is EHEM_ERR_PROTOCOL (http_status 200) — the firmware
 * source of 1.3.1 prints the step as a 32-bit int, so a step above
 * 2^31 - 1 may come back wrong; that reply is refused, never returned. The
 * code is secret: on EVERY failure code[] is all zeros (when non-NULL) and
 * *step 0, and the SDK wipes its wire copies (REQ-API-014; the reply never
 * lands in ehem_last_error()->device_payload).
 *
 * Scope: exact "keymgmt:use:<kid>" (the per-KID cached token shared with
 * the key's other uses; role M refused). Device statuses (REQ-API-013):
 * 400 (a field error; a key that is not SHA1) → EHEM_ERR_ARG, http_status
 * 400; 403 → EHEM_ERR_SCOPE_DENIED; 404 (kid not found) →
 * EHEM_ERR_NOT_FOUND; 406 (the HMAC failed, the key material could not be
 * loaded) → EHEM_ERR_DEVICE; 409 (self-test failure, not initialised, busy,
 * repository not ready, record CRC failure, and — TOTP on the device clock
 * — the clock not set) → EHEM_ERR_STATE, http_status 409; for a TOTP on
 * the device clock the detail says "… or the device clock is not set: run
 * ehem_system_checkin or pass a time"; 500 → EHEM_ERR_DEVICE.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx / kid / p / code; a kid that
 * is not exactly 32 hex chars; p->mode not an ehem_otp_mode value; digits
 * other than 0, 6 or 8; TOTP with a period other than 0 or 15..300 or with
 * a nonzero counter; HOTP with a nonzero period or with use_time; time or
 * counter above 2^53 - 1; an http:// context (REQ-NET-007).
 */
EHEM_API ehem_rc ehem_otp_generate(ehem_ctx *ctx, const char *kid,
                                   const ehem_otp_params *p,
                                   char code[EHEM_OTP_CODE_SIZE],
                                   uint64_t *step /* may be NULL */);

/*
 * Verify a HOTP / TOTP code with the stored SHA1 key `kid`: POST
 * /api/crypto/hmac/otp with `code` and `window` (REQ-OPS-012). `p` is
 * ehem_otp_generate()'s; `code` is exactly the effective number of decimal
 * digits (6, or 8 with digits 8). `window` (0..EHEM_OTP_WINDOW_MAX) is
 * ALWAYS sent — 0 checks the exact step only (the device's own default of
 * 1 is never relied on):
 *   TOTP — the steps T - window .. T + window (never below 0), T from
 *          `time` or the device clock;
 *   HOTP — the counters counter .. counter + window (look-ahead).
 * The device compares the code against every step in the window in
 * constant time; the first match counts.
 *
 * The result (the SDK reads the reply and fails closed):
 *   - EHEM_OK — {"verified": true, "step": n}: the code matches; *step_out
 *     (may be NULL) is the matching step n. The only reply that yields
 *     EHEM_OK;
 *   - EHEM_ERR_VERIFY_FAILED — {"verified": false}: no step in the window
 *     matches; http_status 200, detail "OTP code does not match within the
 *     window";
 *   - EHEM_ERR_PROTOCOL — the 200 reply carries no JSON boolean `verified`
 *     (missing, null, "true", 1) or has it more than once, a `true` without
 *     an integer `step` ≥ 0 (or with it more than once), a `true` whose step
 *     lies outside the window above (HOTP, or TOTP with use_time — the
 *     device clock's T is unknown to the SDK), or is empty or not exactly
 *     one JSON object (trailing data after it included).
 * *step_out is 0 unless the call returns EHEM_OK. On the 1.3.1 firmware
 * source the step is printed as a 32-bit int (see ehem_otp_generate): keep
 * counter + window below 2^31 there, as a misprinted step that still falls
 * inside the window cannot be told apart.
 *
 * REPLAY PROTECTION IS THE HOST'S: the device keeps no replay state — a
 * code verifies again for as long as its step stays inside the window
 * (OAS 1.3.1 5578-5583). Store the step of the last accepted code per seed
 * and refuse a match whose *step_out is not larger than it; for HOTP,
 * resynchronise the stored counter from *step_out (the next code is
 * *step_out + 1).
 *
 * Scope and device statuses as ehem_otp_generate() (the clock detail for a
 * device-clock TOTP included). The code sent is wiped from the SDK's wire
 * copies too. EHEM_ERR_ARG with no network I/O on ehem_otp_generate()'s
 * list (a NULL code instead of the buffer) plus: window above
 * EHEM_OTP_WINDOW_MAX; a code that is not exactly the effective number of
 * decimal digits (6 when digits is 0) — a 5-digit code, "12345a", a 6-digit
 * code with digits 8.
 */
EHEM_API ehem_rc ehem_otp_verify(ehem_ctx *ctx, const char *kid,
                                 const ehem_otp_params *p,
                                 const char *code, unsigned window,
                                 uint64_t *step_out /* may be NULL */);

/* ==========================================================================
 * Post-quantum and hybrid KEMs and signatures (per-key scope
 * "keymgmt:use:<kid>"): ML-KEM (FIPS 203), X-Wing (ML-KEM-768 + X25519,
 * draft-connolly-cfrg-xwing-kem) and ML-DSA (FIPS 204).
 * implements: REQ-OPS-007, REQ-OPS-014, REQ-OPS-008
 * ========================================================================== */

/* ML-KEM sizes (FIPS 203): the shared secret is always 32 bytes; the
 * ciphertext is 768 / 1088 / 1568 bytes for ML-KEM-512 / -768 / -1024 (the
 * key decides the set). */
#define EHEM_MLKEM_SS_LEN 32
#define EHEM_MLKEM_CT_MAX 1568

/* Parameter-set name buffer of the PQC results: "MLKEM512" / "MLKEM768" /
 * "MLKEM1024", "MLDSA44" / "MLDSA65" / "MLDSA87", and "X-Wing" from the
 * ehem_xwing_* calls. Firmware 1.3.x reports the name reliably in every
 * reply (encaps, decaps, sign); the SDK copies it without interpreting it,
 * and a reply without it leaves the field empty (no failure). */
#define EHEM_PQC_ALG_SIZE 16

/*
 * KEM encapsulation output — shared by ehem_mlkem_encaps() and
 * ehem_xwing_encaps(): a fresh 32-byte shared secret (zeroized on free), the
 * ciphertext for the holder of the private key (ML-KEM 768 / 1088 / 1568 B,
 * X-Wing EHEM_XWING_CT_LEN) and `alg` (the ML-KEM set, or "X-Wing").
 * Caller-owned; release with ehem_mlkem_encaps_result_free().
 */
typedef struct ehem_mlkem_encaps_result {
    char     alg[EHEM_PQC_ALG_SIZE];
    uint8_t  ss[EHEM_MLKEM_SS_LEN];
    uint8_t *ct;
    size_t   ct_len;
} ehem_mlkem_encaps_result;

/* KEM decapsulation output — shared by ehem_mlkem_decaps() and
 * ehem_xwing_decaps(): the 32-byte shared secret and `alg` (as above).
 * Caller-owned; ehem_mlkem_secret_free() zeroizes `ss`. */
typedef struct ehem_mlkem_secret {
    char    alg[EHEM_PQC_ALG_SIZE];
    uint8_t ss[EHEM_MLKEM_SS_LEN];
} ehem_mlkem_secret;

/*
 * ML-KEM encapsulate to the device key `kid`:
 * POST /api/crypto/pqc/mlkem/encaps (REQ-OPS-007). The body is {kid} only —
 * the parameter set is fixed by the key.
 *
 * Keys: any ML-KEM key with a public part — a key pair made by
 * ehem_key_create(), a public key imported with ehem_key_import() (800 /
 * 1184 / 1568 B for MLKEM512 / 768 / 1024: encapsulating to someone else's
 * key), or a key created with mode "HPKE" (only decapsulation refuses
 * those).
 *
 * On success *out holds a fresh 32-byte `ss`, the ciphertext `ct` (768 /
 * 1088 / 1568 B) and `alg` ("MLKEM512" / "MLKEM768" / "MLKEM1024"). The
 * shared secret crosses the wire (inside TLS) by the endpoint's design; the
 * SDK zeroizes its struct copy on free. A reply whose `ss` is not 32 bytes
 * or whose `ct` is missing or not base64 is EHEM_ERR_PROTOCOL (nothing in
 * *out).
 *
 * Scope: exact "keymgmt:use:<kid>" (the per-KID cached token shared with
 * the key's other uses; role M refused); a cached scope-set entry that
 * contains it — the X-Wing pair, say — serves as well. Device statuses
 * (REQ-API-013): 400 (a malformed kid; not an ML-KEM key with a public part
 * — ML-DSA, ECC, symmetric) → EHEM_ERR_ARG, http_status 400; 403 →
 * EHEM_ERR_SCOPE_DENIED; 404 (kid not found, record unreadable) →
 * EHEM_ERR_NOT_FOUND; 406 (the encapsulation itself failed) →
 * EHEM_ERR_DEVICE; 409 (self-test failure, not initialised, busy,
 * repository not ready) → EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx/kid/out, a kid that is not
 * exactly 32 hex chars; an http:// context (REQ-NET-007).
 */
EHEM_API ehem_rc ehem_mlkem_encaps(ehem_ctx *ctx, const char *kid,
                                   ehem_mlkem_encaps_result **out);

/* Release (ss zeroized) an encaps result of ehem_mlkem_encaps() or
 * ehem_xwing_encaps(). NULL is a no-op. */
EHEM_API void ehem_mlkem_encaps_result_free(ehem_mlkem_encaps_result *r);

/*
 * ML-KEM decapsulate `ct` with the device key `kid`:
 * POST /api/crypto/pqc/mlkem/decaps (REQ-OPS-007). Body {kid, ct}.
 *
 * Key: an ML-KEM private key generated in the HEM (ATTESTED) WITHOUT the
 * HPKE flag. An imported public key, another family and an HPKE-mode key
 * (its shared secret is reserved to HPKE open) are the device's 400 →
 * EHEM_ERR_ARG.
 *
 * `ct_len` must be the ciphertext size of the key's set: 768 (MLKEM512),
 * 1088 (MLKEM768) or 1568 (MLKEM1024). Any other length fits no key and is
 * refused locally; one of the three sizes that is not THIS key's is the
 * device's 400 (the SDK does not know the key's set).
 *
 * IMPLICIT REJECTION (FIPS 203): a correctly sized but wrong or tampered
 * `ct` still decapsulates — EHEM_OK with an unrelated pseudorandom `ss`.
 * EHEM_OK is no proof that the ciphertext is genuine: authenticate what you
 * derive from `ss` (an AEAD tag, a MAC) downstream.
 *
 * On success *out holds `ss` and `alg` (the key's set). Statuses as
 * ehem_mlkem_encaps(), with 400 also for a `ct` that is not the key's size
 * and 406 = the decapsulation call itself failed.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx/kid/ct/out, a kid that is
 * not exactly 32 hex chars, ct_len other than 768, 1088 or 1568; an http://
 * context (REQ-NET-007). Free the result with ehem_mlkem_secret_free(),
 * which zeroizes.
 */
EHEM_API ehem_rc ehem_mlkem_decaps(ehem_ctx *ctx, const char *kid,
                                   const uint8_t *ct, size_t ct_len,
                                   ehem_mlkem_secret **out);

/* Release (and zeroize) a decaps secret of ehem_mlkem_decaps() or
 * ehem_xwing_decaps(). NULL is a no-op. */
EHEM_API void ehem_mlkem_secret_free(ehem_mlkem_secret *s);

/* X-Wing sizes: the ciphertext is ct_M (ML-KEM-768, 1088 B) ‖ ct_X (the
 * ephemeral X25519 public key, 32 B); the X-Wing public key is pk_M (the
 * MLKEM768 key's 1184 B) ‖ pk_X (the CURVE25519 key's 32 B, little-endian)
 * — the caller assembles it from the two ehem_key_get() pubkeys when it
 * publishes the pair (the SDK has no helper for it). */
#define EHEM_XWING_CT_LEN     1120
#define EHEM_XWING_PUBKEY_LEN 1216

/*
 * X-Wing hybrid KEM encapsulation: POST /api/crypto/pqc/xwing/encaps
 * (REQ-OPS-014). X-Wing stays secure while either ML-KEM-768 or X25519
 * holds. There is no X-Wing key type — an X-Wing key is a PAIR of device
 * keys:
 *   kid     — an MLKEM768 key with a public part: a key pair, an imported
 *             public key, or a key created with mode "HPKE";
 *   ext_kid — a CURVE25519 key with the ECDH flag: created (the default
 *             mode ECDH, or ECDH_RAW), derived or imported.
 * Both may be public-only (imported): encapsulating to someone else's
 * X-Wing key. Another ML-KEM size, an ED25519 key and an HPKE-mode
 * CURVE25519 key (it has no ECDH flag) are the device's 400. The raw-ECDH
 * policy does not apply: no X25519 secret leaves the device.
 *
 * The device computes ss_M, ct_M = ML-KEM-768.Encaps(pk_M); an ephemeral
 * X25519 key e; ct_X = X25519(e, 9); ss_X = X25519(e, pk_X);
 *     ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)
 * with the 6-byte label 5c 2e 2f 2f 5e 5c (the ASCII backslash, dot, slash,
 * slash, caret, backslash of the draft); ct = ct_M ‖ ct_X. On success *out
 * holds `ss` (32 B), `ct` (exactly EHEM_XWING_CT_LEN bytes) and `alg`
 * "X-Wing" — the ML-KEM result type, released (ss zeroized) by
 * ehem_mlkem_encaps_result_free(). A reply whose `ss` is not 32 bytes, whose
 * `ct` is not EHEM_XWING_CT_LEN bytes, or with either missing or not base64
 * is EHEM_ERR_PROTOCOL (nothing in *out).
 *
 * Authentication: the device wants ONE bearer whose scopes contain both
 * "keymgmt:use:<kid>" and "keymgmt:use:<ext_kid>" (role M refused). The
 * binding declares that scope set (REQ-AUTH-014): a cached entry whose set
 * holds both values serves it; otherwise ONE acquisition — one passphrase
 * login, or one phone confirmation in mobile mode — gets the pair, and that
 * entry also serves later single-key calls on either key (ehem_key_get,
 * ehem_mlkem_*, ehem_ecdh, ...). A token for one of the keys alone does not
 * serve the pair. ehem_auth_prefetch(ctx, "keymgmt:use:<kid>
 * keymgmt:use:<ext_kid>") acquires it ahead of time. The KIDs are sent as
 * given: the device compares each scope case-sensitively with the KID in
 * the body, and the SDK builds the set from the same strings.
 *
 * Device statuses (REQ-API-013): 400 (a malformed KID; a key of the wrong
 * type or flags) → EHEM_ERR_ARG, http_status 400; 403 (a scope of either
 * key missing, role M) → EHEM_ERR_SCOPE_DENIED; 404 (either key not found
 * or unreadable) → EHEM_ERR_NOT_FOUND; 406 (the ML-KEM, X25519 or combiner
 * step failed) → EHEM_ERR_DEVICE; 409 (self-test failure, not initialised,
 * busy, repository not ready) → EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE.
 *
 * EHEM_ERR_ARG with no network I/O and no token request on: NULL ctx / kid
 * / ext_kid / out; a kid or ext_kid that is not exactly 32 hex chars; kid
 * equal to ext_kid ignoring case (they cannot form a pair, and the device
 * refuses a duplicate scope); an http:// context (REQ-NET-007).
 */
EHEM_API ehem_rc ehem_xwing_encaps(ehem_ctx *ctx, const char *kid,
                                   const char *ext_kid,
                                   ehem_mlkem_encaps_result **out);

/*
 * X-Wing decapsulation: POST /api/crypto/pqc/xwing/decaps (REQ-OPS-014).
 * `ct` is ct_M ‖ ct_X, exactly EHEM_XWING_CT_LEN bytes. The device
 * computes ss_M = ML-KEM-768.Decaps(ct_M), ss_X = X25519(sk_X, ct_X) and
 * the combiner of ehem_xwing_encaps().
 *
 * Keys: kid = an ATTESTED MLKEM768 private key (made by ehem_key_create)
 * WITHOUT the HPKE flag; ext_kid = a CURVE25519 private key with the ECDH
 * flag. Public-only (imported) keys, other types and HPKE-mode keys (HPKE
 * key pairs open only through HPKE) are the device's 400.
 *
 * IMPLICIT REJECTION applies to ct_M as in ML-KEM: a correctly sized but
 * altered ct_M yields EHEM_OK with an unrelated `ss` — authenticate what
 * you derive from it downstream. An X25519 failure (ct_X a low-order point,
 * all zero say) is the device's 406 → EHEM_ERR_DEVICE.
 *
 * On success *out holds `ss` and `alg` "X-Wing" (the ML-KEM secret type;
 * ehem_mlkem_secret_free() zeroizes). Authentication and the statuses as
 * ehem_xwing_encaps(), with 400 also for a public-only key, and 406 also
 * for a key-load failure. EHEM_ERR_ARG with no network I/O and no token
 * request on ehem_xwing_encaps()'s list plus a NULL ct or ct_len other than
 * EHEM_XWING_CT_LEN.
 */
EHEM_API ehem_rc ehem_xwing_decaps(ehem_ctx *ctx, const char *kid,
                                   const char *ext_kid,
                                   const uint8_t *ct, size_t ct_len,
                                   ehem_mlkem_secret **out);

/* ML-DSA signature sizes (FIPS 204): 2420 / 3309 / 4627 B for ML-DSA-44 /
 * -65 / -87. */
#define EHEM_MLDSA_SIG_MAX 4627

/*
 * ML-DSA modes — the `mode` argument of ehem_mldsa_sign() and
 * ehem_mldsa_verify(): the device's literals, sent verbatim as the request's
 * last member; NULL sends no `mode` (pure ML-DSA, the device default — the
 * body is then byte-identical to 1.x).
 *   EHEM_MLDSA_MODE_PURE ("ML-DSA") — pure ML-DSA: `msg` is the message,
 *     1..EHEM_SIGN_MSG_MAX bytes; optional sig_ctx.
 *   EHEM_MLDSA_MODE_HASH_SHA256 / _SHA384 / _SHA512 — HashML-DSA (FIPS 204
 *     §5.4, PKCS#11 CKM_HASH_ML_DSA): `msg` is the digest the host made,
 *     exactly 32 / 48 / 64 bytes; optional sig_ctx. The signature covers
 *     the hash OID and the context and verifies only as HashML-DSA with the
 *     same hash — not in pure mode, not with another hash.
 *   EHEM_MLDSA_MODE_MU ("ML-DSA-mu") — external mu (FIPS 204 Alg. 7 line
 *     6): `msg` is mu = SHAKE256(SHAKE256(pk, 64) ‖ 0x00 ‖ len(ctx) ‖ ctx ‖
 *     message, 64), exactly 64 bytes, computed by the host from the key's
 *     public key (ehem_key_get) and the context; no sig_ctx (the context is
 *     inside mu). The result is an ORDINARY pure ML-DSA signature of the
 *     message: it verifies in pure mode with the message and that context,
 *     and in mu mode with mu — the way to sign or verify messages longer
 *     than EHEM_SIGN_MSG_MAX. The SDK has no mu helper.
 * For these five literals the SDK checks the `msg` length (and mu's missing
 * sig_ctx) before any I/O. Any other non-empty string is sent verbatim and
 * the device's 400 decides, so a mode a later firmware adds needs no SDK
 * change; an empty string is EHEM_ERR_ARG.
 */
#define EHEM_MLDSA_MODE_PURE        "ML-DSA"
#define EHEM_MLDSA_MODE_HASH_SHA256 "HashML-DSA-SHA256"
#define EHEM_MLDSA_MODE_HASH_SHA384 "HashML-DSA-SHA384"
#define EHEM_MLDSA_MODE_HASH_SHA512 "HashML-DSA-SHA512"
#define EHEM_MLDSA_MODE_MU          "ML-DSA-mu"

/* An ML-DSA signature + the key's parameter set ("MLDSA44/65/87").
 * Caller-owned; release with ehem_mldsa_signature_free(). */
typedef struct ehem_mldsa_signature {
    char     alg[EHEM_PQC_ALG_SIZE];
    uint8_t *sig;
    size_t   sig_len;
} ehem_mldsa_signature;

/*
 * ML-DSA sign: POST /api/crypto/pqc/mldsa/sign (REQ-OPS-008). Body {kid,
 * msg[, ctx][, mode]}. `mode` is NULL (pure) or an EHEM_MLDSA_MODE_*
 * literal, which decides what `msg` is (the message, a digest or mu — see
 * the modes above). `sig_ctx` is the optional FIPS 204 context (1..
 * EHEM_SIGN_SIG_CTX_MAX bytes, NULL / 0 omits; not with the mu mode) — a
 * signature made with a context verifies only with the same context.
 * There is no client-side `alg` selector: the key's set decides, the reply
 * reports it ("MLDSA44" / "MLDSA65" / "MLDSA87") and the signature is 2420 /
 * 3309 / 4627 bytes. Signatures are HEDGED: the device mixes in fresh
 * randomness, so signing the same input twice gives two different valid
 * signatures.
 *
 * Key: an ML-DSA private key generated in the HEM (ATTESTED); a public-only
 * (imported) key and other families are the device's 400. Scope: exact
 * "keymgmt:use:<kid>" (shared per-KID token, role M refused).
 *
 * Device statuses (REQ-API-013): 400 (`msg`, `ctx` or `mode` invalid, a
 * `msg` length that does not fit the mode, a context with mu, a key that is
 * not an ATTESTED ML-DSA private key) → EHEM_ERR_ARG, http_status 400; 403
 * → EHEM_ERR_SCOPE_DENIED; 404 (kid not found, record unreadable — and,
 * for a key stored in the seed format, the device-wide ML-DSA lock not
 * obtained within 30 s to regenerate the key) → EHEM_ERR_NOT_FOUND; 406
 * (the signing call failed) → EHEM_ERR_DEVICE; 409 (self-test failure, not
 * initialised, busy, repository not ready, or the ML-DSA lock not obtained
 * within 30 s at the signing step) → EHEM_ERR_STATE; 500 (DRBG / memory) →
 * EHEM_ERR_DEVICE.
 *
 * THE ML-DSA LOCK and timeouts: the device serialises all ML-DSA work
 * under one lock with a 30 s wait, and a seed-format key's load may wait up
 * to another 30 s for it first. With the default total timeout
 * (EHEM_DEFAULT_TOTAL_TIMEOUT_MS, 30 s) a contended lock surfaces as
 * EHEM_ERR_NETWORK (the SDK's timeout) or as the device's 404 / 409,
 * depending on the race. An application that runs ML-DSA from several
 * sessions at once should set ehem_options.total_timeout_ms to at least
 * 65000; the SDK does not extend the timeout per call.
 *
 * EHEM_ERR_ARG with no network I/O on: NULL ctx/kid/msg/out; a kid that is
 * not exactly 32 hex chars; an empty `mode`; msg_len outside
 * 1..EHEM_SIGN_MSG_MAX, and for the known literals msg_len other than 32 /
 * 48 / 64 with the three HashML-DSA modes or other than 64 with the mu mode;
 * sig_ctx_len > EHEM_SIGN_SIG_CTX_MAX, a NULL sig_ctx with a nonzero
 * length, or a non-empty sig_ctx (sig_ctx_len > 0) with the mu mode; an
 * http:// context (REQ-NET-007).
 *
 * On success writes *out (caller frees with ehem_mldsa_signature_free()).
 */
EHEM_API ehem_rc ehem_mldsa_sign(ehem_ctx *ctx, const char *kid,
                                 const char *mode,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig_ctx, size_t sig_ctx_len,
                                 ehem_mldsa_signature **out);

/* Release an ML-DSA signature. NULL is a no-op. */
EHEM_API void ehem_mldsa_signature_free(ehem_mldsa_signature *sig);

/*
 * ML-DSA verify: POST /api/crypto/pqc/mldsa/verify (REQ-OPS-008). Body
 * {kid, msg, sign[, ctx][, mode]}; `mode`, `msg` and `sig_ctx` as in
 * ehem_mldsa_sign() — the mode, the context (and for HashML-DSA the hash)
 * must be the signing ones; the mu mode verifies an ordinary pure signature
 * from mu.
 *
 * Key: any ML-DSA-44 / -65 / -87 key with a public part — a key pair, or a
 * raw public key imported with ehem_key_import() (1312 / 1952 / 2592 B), so
 * signatures made elsewhere (OpenSSL 3.5, a PKCS#11 peer) can be checked on
 * the device; the request carries only the kid.
 *
 * The device answers every request it could check with 200 and a boolean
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
 * Device statuses (REQ-API-013, no remap): 400 (a malformed field, the mode
 * rules, a key that is not an ML-DSA key with a public part) →
 * EHEM_ERR_ARG, http_status 400; 403 → EHEM_ERR_SCOPE_DENIED; 404 (kid not
 * found, record unreadable) → EHEM_ERR_NOT_FOUND; 409 (self-test failure,
 * not initialised, busy, repository not ready, or the device-wide ML-DSA
 * lock not obtained within 30 s — see "THE ML-DSA LOCK" at
 * ehem_mldsa_sign() for the timeout advice) → EHEM_ERR_STATE; no 406; 500
 * (only from the request dispatcher) → EHEM_ERR_DEVICE.
 *
 * Body limit (REQ-NET-007): the device accepts at most 7300 B of JSON per
 * request, and only a verify can exceed it. The largest pure `msg` that
 * fits (mode NULL; EHEM_MLDSA_MODE_PURE spelled out costs 16 B of JSON,
 * ML-DSA-87 then 786 B): ML-DSA-87 798 B without a context, 726 B with a
 * 64-byte one, 537 B with 255; ML-DSA-65 2048 B (EHEM_SIGN_MSG_MAX) without
 * a context, 2046 B with 64, 1857 B with 255; ML-DSA-44 and every
 * HashML-DSA / mu request always fit. A longer request is refused locally:
 * EHEM_ERR_ARG, http_status 0, nothing sent and no login, the detail
 * pointing to HashML-DSA or ML-DSA-mu for long messages.
 *
 * EHEM_ERR_ARG with no network I/O on ehem_mldsa_sign()'s list (with a NULL
 * sig instead of a NULL out) plus sig_len outside 1..EHEM_MLDSA_SIG_MAX.
 */
EHEM_API ehem_rc ehem_mldsa_verify(ehem_ctx *ctx, const char *kid,
                                   const char *mode,
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *sig_ctx, size_t sig_ctx_len,
                                   const uint8_t *sig, size_t sig_len);

/* ==========================================================================
 * HPKE (RFC 9180) seal / open, firmware 1.3.1: POST /api/crypto/hpke/seal and
 * POST /api/crypto/hpke/open.
 * implements: REQ-OPS-015 (seal), REQ-OPS-016 (open)
 *
 * PROFILE (device-side): Base mode only (mode_base; PSK, Auth and AuthPSK are
 * not implemented) and single shot — one message per HPKE context, sequence
 * number 0. `info` is the raw key-schedule info, used as it is (no Encedo
 * label: the reserved "encedo-" prefix of the cipher / KDF calls does not
 * apply); `aad` is the AEAD associated data; the ciphertext `ct` is the AEAD
 * ciphertext ‖ the 16-byte tag (msg_len + EHEM_HPKE_TAG_LEN). A sealed
 * message opens in any RFC 9180 implementation with the same suite — the
 * receiver needs `enc`, `ct`, the suite (names or IANA ids, both in the
 * result), `info` and `aad`. Larger data: seal a data key with HPKE and
 * encrypt the data with it.
 *
 * SUITES — the device's names (case-sensitive) with their IANA ids. KEM:
 * the recipient key's type decides it for a `kid`, the caller names it with
 * `kem` for a `pubkey`:
 *   KEM name      id      enc (Nenc)  recipient key (Npk)          default
 *   DHKEM-P256    0x0010  65 B        65 B (or 33 B compressed)    SHA256 / AES128-GCM
 *   DHKEM-P384    0x0011  97 B        97 B (or 49 B)               SHA384 / AES256-GCM
 *   DHKEM-P521    0x0012  133 B       133 B (or 67 B)              SHA512 / AES256-GCM
 *   DHKEM-X25519  0x0020  32 B        32 B                         SHA256 / AES128-GCM
 *   DHKEM-X448    0x0021  56 B        56 B                         SHA512 / AES256-GCM
 *   MLKEM512      0x0040  768 B       800 B                        SHA256 / AES128-GCM
 *   MLKEM768      0x0041  1088 B      1184 B                       SHA256 / AES256-GCM
 *   MLKEM1024     0x0042  1568 B      1568 B                       SHA512 / AES256-GCM
 *   X-Wing        0x647A  1120 B      1216 B (pk_M ‖ pk_X)         SHA256 / AES256-GCM
 * KDFs HKDF-SHA256 / -SHA384 / -SHA512 (0x0001-0x0003); AEADs AES128-GCM,
 * AES256-GCM, CHACHA20-POLY1305 (0x0001-0x0003). A NULL `kdf` / `aead`
 * selects the KEM's default (the right-hand column, "HKDF-" left out — the
 * MLS cipher suites of RFC 9420). ML-KEM follows
 * draft-connolly-cfrg-hpke-mlkem, X-Wing draft-connolly-cfrg-xwing-kem (the
 * KEM shared secret used as it is); the DHKEM shared secret is RFC 9180's
 * ExtractAndExpand(DH, enc ‖ pkRm) with the uncompressed pkRm.
 * ========================================================================== */

#define EHEM_HPKE_KEM_P256        "DHKEM-P256"        /* 0x0010 */
#define EHEM_HPKE_KEM_P384        "DHKEM-P384"        /* 0x0011 */
#define EHEM_HPKE_KEM_P521        "DHKEM-P521"        /* 0x0012 */
#define EHEM_HPKE_KEM_X25519      "DHKEM-X25519"      /* 0x0020 */
#define EHEM_HPKE_KEM_X448        "DHKEM-X448"        /* 0x0021 */
#define EHEM_HPKE_KEM_MLKEM512    "MLKEM512"          /* 0x0040 */
#define EHEM_HPKE_KEM_MLKEM768    "MLKEM768"          /* 0x0041 */
#define EHEM_HPKE_KEM_MLKEM1024   "MLKEM1024"         /* 0x0042 */
#define EHEM_HPKE_KEM_XWING       "X-Wing"            /* 0x647A */
#define EHEM_HPKE_KDF_SHA256      "HKDF-SHA256"       /* 0x0001 */
#define EHEM_HPKE_KDF_SHA384      "HKDF-SHA384"       /* 0x0002 */
#define EHEM_HPKE_KDF_SHA512      "HKDF-SHA512"       /* 0x0003 */
#define EHEM_HPKE_AEAD_AES128_GCM        "AES128-GCM"        /* 0x0001 */
#define EHEM_HPKE_AEAD_AES256_GCM        "AES256-GCM"        /* 0x0002 */
#define EHEM_HPKE_AEAD_CHACHA20_POLY1305 "CHACHA20-POLY1305" /* 0x0003 */

/* Device limits (firmware 1.3.1, decoded bytes): msg 1..2048; info 1..128
 * and aad 1..256 (0 = absent); the tag; ct = msg + tag at most; enc and an
 * external public key at most 1568 (ML-KEM-1024's); the size of the suite
 * name buffers (the longest name, "CHACHA20-POLY1305", is 17). */
#define EHEM_HPKE_MSG_MAX    2048
#define EHEM_HPKE_INFO_MAX   128
#define EHEM_HPKE_AAD_MAX    256
#define EHEM_HPKE_TAG_LEN    16
#define EHEM_HPKE_CT_MAX     2064   /* EHEM_HPKE_MSG_MAX + EHEM_HPKE_TAG_LEN */
#define EHEM_HPKE_ENC_MAX    1568
#define EHEM_HPKE_PUBKEY_MAX 1568
#define EHEM_HPKE_NAME_SIZE  24

/*
 * The inputs of ehem_hpke_seal() and ehem_hpke_open() — one struct for both,
 * so the suite, `info` and `aad` of a seal / open pair live in one value (HPKE
 * opens only with the values it was sealed with). Caller-allocated, read
 * only during the call; call ehem_hpke_params_init() first, then set the
 * members you need. `abi_size` follows the discipline of ehem_init_params
 * (<ehem/auth.h>): an abi_size smaller than the member itself is
 * EHEM_ERR_ARG, and a member that the caller's abi_size does not cover in
 * full reads as zero / NULL — so the struct can grow in a 2.x minor.
 *   kid        — the recipient key in the HEM (32 hex chars): seal to it, or
 *                open with it;
 *   ext_kid    — X-Wing only: the CURVE25519 key, with kid the MLKEM768 key
 *                (X-Wing is chosen only by ext_kid; a lone MLKEM768 kid is
 *                the MLKEM768 KEM);
 *   pubkey     — seal only: an external recipient's HPKE public key
 *                (SerializePublicKey: NIST uncompressed 04 ‖ X ‖ Y or
 *                compressed, X25519 / X448 little-endian, the ML-KEM
 *                encapsulation key, X-Wing pk_M ‖ pk_X), with `kem`;
 *   kem        — seal only, with pubkey: an EHEM_HPKE_KEM_* name;
 *   kdf, aead  — NULL = the KEM's default; an EHEM_HPKE_KDF_* /
 *                EHEM_HPKE_AEAD_* name (sent verbatim: the device's 400
 *                judges a name it does not know);
 *   info, aad  — NULL / 0 = empty (the member is not sent).
 */
typedef struct ehem_hpke_params {
    size_t         abi_size;      /* set by ehem_hpke_params_init(); do not touch */
    const char    *kid;           /* recipient key in the HEM (32 hex) */
    const char    *ext_kid;       /* X-Wing only: the CURVE25519 key; kid = MLKEM768 */
    const uint8_t *pubkey;        /* seal only: external recipient (SerializePublicKey) */
    size_t         pubkey_len;
    const char    *kem;           /* seal only, with pubkey: EHEM_HPKE_KEM_* */
    const char    *kdf;           /* NULL = the KEM's default */
    const char    *aead;          /* NULL = the KEM's default */
    const uint8_t *info;          /* NULL / 0 = empty info */
    size_t         info_len;
    const uint8_t *aad;           /* NULL / 0 = empty aad */
    size_t         aad_len;
} ehem_hpke_params;

/* Zero `p` and stamp abi_size. Call before setting members. NULL is a
 * no-op. */
EHEM_API void ehem_hpke_params_init(ehem_hpke_params *p);

/* The suite the device used, as its names (each NUL-terminated, shorter than
 * EHEM_HPKE_NAME_SIZE) and as the IANA HPKE registry ids — the form another
 * RFC 9180 library takes. */
typedef struct ehem_hpke_suite {
    char     kem[EHEM_HPKE_NAME_SIZE];
    char     kdf[EHEM_HPKE_NAME_SIZE];
    char     aead[EHEM_HPKE_NAME_SIZE];
    uint16_t kem_id, kdf_id, aead_id;   /* IANA HPKE registry ids */
} ehem_hpke_suite;

/* A sealed message: the suite, the encapsulated key and the ciphertext.
 * Caller-owned (not secret); release with ehem_hpke_sealed_free(). */
typedef struct ehem_hpke_sealed {
    ehem_hpke_suite suite;
    uint8_t *enc;  size_t enc_len;      /* encapsulated key (Nenc of the KEM) */
    uint8_t *ct;   size_t ct_len;       /* AEAD ciphertext || 16 B tag = msg_len + 16 */
} ehem_hpke_sealed;

/*
 * HPKE seal: POST /api/crypto/hpke/seal (REQ-OPS-015). Seals `msg`
 * (1..EHEM_HPKE_MSG_MAX bytes) to EXACTLY ONE recipient:
 *   - a key in the HEM — params->kid (+ params->ext_kid for X-Wing): a
 *     SECP256R1 / SECP384R1 / SECP521R1, CURVE25519, CURVE448, MLKEM512 /
 *     768 / 1024 key, or the pair MLKEM768 kid + CURVE25519 ext_kid. A
 *     public-only (imported) key needs no flag. A KEY PAIR must carry the
 *     `HPKE` mode flag — created or derived with mode "HPKE"
 *     (ehem_key_create / ehem_key_derive; the type string then reads
 *     "ATT,PKEY,HPKE,CURVE25519", EHEM_KEY_MODE_HPKE): the HEM is then the
 *     only party that can open the message (without the flag it could also
 *     be opened through raw ECDH or decapsulation), else the device's 403;
 *   - an external public key — params->pubkey + params->kem: no HEM key is
 *     used (the HEM's DRBG and key schedule seal to anyone's key).
 * On success *out holds the suite, `enc` and `ct` (ct_len = msg_len + 16) —
 * send them, with `info` and `aad`, to the recipient.
 *
 * Authentication:
 *   - kid → the exact scope "keymgmt:use:<kid>" (the per-KID cached token
 *     shared with the key's other uses);
 *   - kid + ext_kid → ONE bearer for the scope set "keymgmt:use:<kid>
 *     keymgmt:use:<ext_kid>", as the X-Wing calls (one login, or one phone
 *     confirmation in mobile mode, for the pair);
 *   - pubkey → no scope, but the device needs a valid token: the any-token
 *     rule of ehem_random() (below) — the newest unexpired cached bearer of
 *     any scope; else, with a session (ehem_login / ehem_login_mobile), ONE
 *     "keymgmt:search" bearer; else no Authorization header, which the
 *     initialised device answers with 401 → EHEM_ERR_AUTH_FAILED,
 *     http_status 401, detail "… log in first (ehem_login or
 *     ehem_login_mobile)". An uninitialised device answers 409 before it
 *     looks at the token. Role M is refused (403; the SDK never holds an M
 *     bearer).
 *
 * Device statuses (REQ-API-013): 400 (a field, the recipient combination, a
 * `pubkey` the device refuses, an unknown kem / kdf / aead name, a stored
 * key that is no HPKE KEM type — secp256k1, Ed25519 / Ed448, ML-DSA,
 * symmetric — or has no public part, an X-Wing pair of other types) →
 * EHEM_ERR_ARG, http_status 400; 403 → EHEM_ERR_SCOPE_DENIED with the detail
 * "… scope keymgmt:use of the recipient key missing, or the recipient key
 * pair lacks the HPKE mode (create it with mode "HPKE")" — the device does
 * not say which (a kid recipient; a pubkey recipient's 403 is role M only,
 * which the SDK never holds, so it keeps the generic 403 detail "… declared
 * scope 'any valid token'"); 404 (kid or ext_kid not found) →
 * EHEM_ERR_NOT_FOUND; 406
 * (the encapsulation failed: a pubkey that is no valid point, a low-order
 * X25519 / X448 key, an ML-KEM key that does not decode) → EHEM_ERR_DEVICE;
 * 409 (not initialised, self-test failure, busy) → EHEM_ERR_STATE; 500 →
 * EHEM_ERR_DEVICE.
 *
 * A reply whose `mode` is not "base", whose `suite` is not three groups of
 * four hex digits, whose names are missing or do not fit
 * EHEM_HPKE_NAME_SIZE, whose `enc` is not strict base64 of
 * 1..EHEM_HPKE_ENC_MAX bytes or whose `ct` is not strict base64 of exactly
 * msg_len + 16 bytes is EHEM_ERR_PROTOCOL; nothing is left in *out. The
 * request body (the base64 plaintext) is wiped before release.
 *
 * EHEM_ERR_ARG with no network I/O and no token request on: NULL ctx /
 * params / msg / out; params->abi_size smaller than a size_t; neither or both
 * of kid and pubkey; ext_kid without kid; ext_kid equal to kid ignoring case;
 * kem with kid; pubkey without kem; a kid / ext_kid that is not exactly 32 hex
 * chars; pubkey_len outside 1..EHEM_HPKE_PUBKEY_MAX, and for the nine
 * EHEM_HPKE_KEM_* names a pubkey_len that is not that KEM's Npk (the three
 * NIST KEMs: the uncompressed or the compressed length) — an unknown kem
 * string is sent as it is; an empty kem / kdf / aead string; msg_len outside
 * 1..EHEM_HPKE_MSG_MAX; info_len above EHEM_HPKE_INFO_MAX; aad_len above
 * EHEM_HPKE_AAD_MAX; a NULL pubkey / info / aad with a nonzero length; an
 * http:// context (REQ-NET-007).
 */
EHEM_API ehem_rc ehem_hpke_seal(ehem_ctx *ctx, const ehem_hpke_params *params,
                                const uint8_t *msg, size_t msg_len,
                                ehem_hpke_sealed **out);

/* Release a sealed message. NULL is a no-op. */
EHEM_API void ehem_hpke_sealed_free(ehem_hpke_sealed *s);

/* An opened message: the suite and the plaintext (ct_len - 16 bytes).
 * Caller-owned; ehem_hpke_opened_free() zeroizes the plaintext. */
typedef struct ehem_hpke_opened {
    ehem_hpke_suite suite;
    uint8_t *plaintext;  size_t plaintext_len;   /* = ct_len - EHEM_HPKE_TAG_LEN */
} ehem_hpke_opened;

/*
 * HPKE open: POST /api/crypto/hpke/open (REQ-OPS-016). Opens a Base-mode,
 * single-shot message — from ehem_hpke_seal() or any RFC 9180
 * implementation with a suite of the table above — with the HEM key
 * params->kid (+ params->ext_kid for X-Wing).
 *
 * Keys: kid (and ext_kid) must be PRIVATE keys carrying the `HPKE` mode flag
 * (created or derived with mode "HPKE"; an X-Wing pair is an MLKEM768 kid +
 * a CURVE25519 ext_kid, both with the flag). Such a key has neither ECDH nor
 * ExDSA and every raw agreement / decapsulation path refuses it, so a
 * message sealed to it opens only here, inside the HEM. A private key
 * without the flag is the device's 403; a public-only (imported) key or a
 * type that is no HPKE KEM, its 400. The KEM follows from the key type;
 * params->kdf / aead (NULL = the KEM's defaults), info and aad must EQUAL
 * the values used to seal.
 *
 * params->pubkey and params->kem belong to seal and are refused here
 * (EHEM_ERR_ARG), so a seal parameter set reused by mistake fails loudly
 * instead of being ignored as the device would.
 *
 * Authentication: kid → the exact scope "keymgmt:use:<kid>"; kid + ext_kid
 * → one bearer for the set "keymgmt:use:<kid> keymgmt:use:<ext_kid>". There
 * is no any-token path here.
 *
 * On success *out holds the suite and the plaintext (exactly ct_len - 16
 * bytes; a reply with another length, a missing `plaintext`, `mode` or
 * suite member, or bad base64 is EHEM_ERR_PROTOCOL, the decoded bytes wiped
 * and nothing left in *out). The response body and its parsed form are
 * wiped before release (REQ-API-014); ehem_hpke_opened_free() zeroizes the
 * plaintext.
 *
 * Device statuses (REQ-API-013): 400 (a field; `enc` not the KEM's Nenc,
 * checked after the key lookup; a public-only key or a non-HPKE type; an
 * X-Wing pair of the wrong types) → EHEM_ERR_ARG, http_status 400; 403 →
 * EHEM_ERR_SCOPE_DENIED with the detail "… scope keymgmt:use of the key
 * missing, or the key lacks the HPKE mode (open needs a key created with
 * mode "HPKE")"; 404 (kid or ext_kid not found) → EHEM_ERR_NOT_FOUND; 406 →
 * EHEM_ERR_DEVICE with the detail "… HPKE open failed: authentication (ct,
 * info, aad, kdf / aead or key differ from the sealing side) or an invalid
 * enc" — the ML-KEM / X-Wing implicit rejection of a changed enc shows as
 * this tag failure; 409 → EHEM_ERR_STATE; 500 → EHEM_ERR_DEVICE.
 *
 * EHEM_ERR_ARG with no network I/O and no token request on: NULL ctx /
 * params / enc / ct / out; params->abi_size smaller than a size_t; no kid;
 * pubkey (or pubkey_len) or kem set; ext_kid equal to kid ignoring case; a
 * kid / ext_kid that is not exactly 32 hex chars; enc_len outside
 * 1..EHEM_HPKE_ENC_MAX; ct_len outside EHEM_HPKE_TAG_LEN + 1..
 * EHEM_HPKE_CT_MAX (17..2064); info_len above EHEM_HPKE_INFO_MAX, aad_len
 * above EHEM_HPKE_AAD_MAX, a NULL info / aad with a nonzero length; an empty
 * kdf / aead string; an http:// context (REQ-NET-007). The exact enc length
 * (Nenc) depends on the key type and stays the device's check.
 */
EHEM_API ehem_rc ehem_hpke_open(ehem_ctx *ctx, const ehem_hpke_params *params,
                                const uint8_t *enc, size_t enc_len,
                                const uint8_t *ct, size_t ct_len,
                                ehem_hpke_opened **out);

/* Release an opened message, zeroizing the plaintext. NULL is a no-op. */
EHEM_API void ehem_hpke_opened_free(ehem_hpke_opened *o);

/*
 * The most bytes one GET /api/crypto/random/<n> returns (firmware
 * API_CRYPTO_RANDOM_MAX; OAS 1.3.1 9038-9047): ehem_random() sends one
 * request per EHEM_RANDOM_MAX_PER_REQUEST bytes.
 */
#define EHEM_RANDOM_MAX_PER_REQUEST 8192

/*
 * Fill `buf` with exactly `len` bytes of DEVICE DRBG output (REQ-OPS-010):
 * the device's wolfCrypt Hash_DRBG, seeded from its TRNG — never raw TRNG
 * bytes (OAS 1.3.1 6872-7000, 12419-12428). No key is involved, nothing is
 * created or deleted, and the device writes no audit entry.
 *
 * One `GET /api/crypto/random/<n>` per EHEM_RANDOM_MAX_PER_REQUEST (8192)
 * bytes, in order (n = the remaining length, at most 8192, so 8193 bytes
 * are two requests: 8192 and 1); each reply's `rnd` must be base64 of
 * exactly n bytes, else EHEM_ERR_PROTOCOL. On EVERY failure — local,
 * transport, device or protocol, in any chunk — the whole of `buf` is
 * zeroed before the call returns, so a short or partial value is never
 * handed out. The reply and its parsed form are wiped (REQ-API-014).
 *
 * Authentication — the endpoint checks no scope and accepts every role; an
 * uninitialised device needs no token, an initialised one any valid token.
 * Each request picks its bearer in this order:
 *   1. the newest unexpired bearer the context has cached, of any scope
 *      (e.g. the keymgmt:use:<kid> of an earlier ehem_key_get) — no login,
 *      no phone push;
 *   2. none cached, but ehem_login() / ehem_login_mobile() was called
 *      (and no ehem_logout() since): ONE bearer for "keymgmt:search", the
 *      narrowest read-only grant — one passphrase login, or ONE phone push
 *      in mobile mode — reused by later calls. A session whose passphrase
 *      was scrubbed (no_credential_retention) has none to log in with:
 *      EHEM_ERR_AUTH_EXPIRED with no I/O;
 *   3. neither: no Authorization header at all — what a fresh
 *      (uninitialised) device expects; an initialised device answers 401
 *      → EHEM_ERR_AUTH_FAILED, http_status 401, detail "device is
 *      initialised: log in first (ehem_login or ehem_login_mobile)".
 * A 401 to a sent bearer drops it and retries once with a fresh
 * "keymgmt:search" bearer when a session is in effect. A session without a
 * retained credential cannot acquire one: EHEM_ERR_AUTH_EXPIRED,
 * http_status 0, nothing resent (as in rule 2). Without a session the 401
 * is EHEM_ERR_AUTH_FAILED.
 *
 * TLS only: on an http:// context the call is EHEM_ERR_ARG before any
 * token or I/O (REQ-NET-007). Device statuses: 401 above; 409 (self-test
 * failure state or busy) → EHEM_ERR_STATE; 418 (TLS required) →
 * EHEM_ERR_ARG; 500 (allocation, DRBG or encoding failure) →
 * EHEM_ERR_DEVICE; each with http_status. COST: one round trip per 8192
 * bytes (REQ-NET-006 pacing applies between them when configured).
 *
 * EHEM_ERR_ARG with no network I/O on a NULL ctx or buf, or len 0.
 */
EHEM_API ehem_rc ehem_random(ehem_ctx *ctx, uint8_t *buf, size_t len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_CRYPTO_H */

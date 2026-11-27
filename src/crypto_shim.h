/*
 * crypto_shim.h — minimal internal crypto API for the auth flow.
 *
 * implements: REQ-AUTH-001 (the PBKDF2 / HMAC-SHA256 / X25519 primitives the
 *             passphrase login derivation is built from — ARCHITECTURE.md §5)
 *
 * INTERNAL header — not shipped in include/ehem/, never part of the public ABI.
 * It wraps wolfCrypt (wolfSSL) behind byte-buffer functions so that no wolfSSL
 * type or header ever appears in a public header or the export table (same
 * containment rule as libcurl and cJSON; enforced by the public-header check).
 *
 * All multi-byte X25519 values are little-endian (RFC 7748 byte order).
 */
#ifndef EHEM_CRYPTO_SHIM_H
#define EHEM_CRYPTO_SHIM_H

#include <stddef.h>
#include <stdint.h>

#include <ehem/ehem.h>   /* ehem_rc */

#define EHEM_X25519_KEYSIZE 32   /* X25519 scalar / point size */
#define EHEM_SHA256_SIZE    32   /* SHA-256 / HMAC-SHA256 output size */
#define EHEM_SHA512_SIZE    64   /* SHA-512 / PBKDF2-HMAC-SHA512 (BIP39 seed) */

/*
 * PBKDF2-HMAC-SHA256. Derives `out_len` bytes into `out` from the passphrase
 * and salt over `iterations` rounds. REQ-AUTH-001 pins the login to 600 000
 * iterations and a 32-byte output; those values are supplied by the caller
 * (the auth layer) so this primitive stays vector-testable.
 *
 * Returns EHEM_ERR_ARG on a NULL buffer, zero length, or zero iterations.
 */
ehem_rc ehem_kdf_pbkdf2_sha256(const uint8_t *passwd, size_t passwd_len,
                               const uint8_t *salt, size_t salt_len,
                               uint32_t iterations,
                               uint8_t *out, size_t out_len);

/*
 * HMAC-SHA256 over `msg` keyed with `key`; writes the 32-byte tag to `out`.
 * `msg` may be NULL only when msg_len is 0. Returns EHEM_ERR_ARG on a NULL
 * key/out (or NULL msg with nonzero length).
 */
ehem_rc ehem_hmac_sha256(const uint8_t *key, size_t key_len,
                         const uint8_t *msg, size_t msg_len,
                         uint8_t out[EHEM_SHA256_SIZE]);

/*
 * Derive an X25519 keypair from a 32-byte seed (the KDF output). Writes the
 * clamped private scalar to `priv_out` (RFC 7748 clamping applied) and the
 * public key to `pub_out`; either output pointer may be NULL if not wanted.
 * The clamped `priv_out` is what ehem_x25519_shared() expects.
 *
 * Returns EHEM_ERR_ARG on a NULL seed; EHEM_ERR_PROTOCOL if the crypto engine
 * unexpectedly rejects the inputs.
 */
ehem_rc ehem_x25519_keypair_from_seed(const uint8_t seed[EHEM_X25519_KEYSIZE],
                                      uint8_t priv_out[EHEM_X25519_KEYSIZE],
                                      uint8_t pub_out[EHEM_X25519_KEYSIZE]);

/*
 * X25519 ECDH: out = X25519(priv, peer_pub), 32 bytes little-endian. `priv` is
 * a scalar (clamped or not — X25519 clamps internally); `peer_pub` is the peer
 * public key / u-coordinate.
 *
 * Returns EHEM_ERR_ARG on a NULL buffer; EHEM_ERR_PROTOCOL if the engine
 * rejects the peer key (e.g. a small-order / all-zero point).
 */
ehem_rc ehem_x25519_shared(const uint8_t priv[EHEM_X25519_KEYSIZE],
                           const uint8_t peer_pub[EHEM_X25519_KEYSIZE],
                           uint8_t out[EHEM_X25519_KEYSIZE]);

/*
 * Zeroize `n` bytes at `p` in a way the compiler may not elide (used to scrub
 * key material, KDF output, and shared secrets). NULL-safe (no-op when p is
 * NULL). Not a constant-time compare — purely a scrub.
 */
void ehem_zeroize(void *p, size_t n);

/*
 * PBKDF2-HMAC-SHA512 — the BIP39 seed step (REQ-AUTH-012: 2048 rounds, salt
 * "mnemonic", 64-byte output). Parameters are the caller's so the primitive
 * stays vector-testable. Returns EHEM_ERR_ARG on a NULL buffer, zero length,
 * or zero iterations.
 */
ehem_rc ehem_kdf_pbkdf2_sha512(const uint8_t *passwd, size_t passwd_len,
                               const uint8_t *salt, size_t salt_len,
                               uint32_t iterations,
                               uint8_t *out, size_t out_len);

/*
 * SHA-256 digest of `in` (the BIP39 checksum, REQ-AUTH-012). `in` may be NULL
 * only when in_len is 0. Returns EHEM_ERR_ARG on a NULL out.
 */
ehem_rc ehem_sha256(const uint8_t *in, size_t in_len,
                    uint8_t out[EHEM_SHA256_SIZE]);

/*
 * `n` cryptographically strong random bytes from the backend DRBG (wolfCrypt
 * RNG, OS-seeded). Callers run ehem_global_init() first — the RNG mutex needs
 * wolfCrypt_Init on Windows; idempotent. Returns EHEM_ERR_ARG on NULL / 0,
 * EHEM_ERR_PROTOCOL if the DRBG cannot be seeded.
 */
ehem_rc ehem_random_bytes(uint8_t *out, size_t n);

/* --------------------------------------------------------------------------
 * X.509 leaf inspection — REQ-SYS-006 harvest / hem-tool's cert-install
 * skip-if-current (encedo-hem-tool).
 *
 * The check-in cert-install path needs three facts about the cloud-delivered
 * certificate: its serial (to compare with the device's currently-loaded one),
 * and its validity window (for the summary). Rather than hand-roll an ASN.1
 * walk we lean on wolfCrypt's cert decoder — the same containment rule as the
 * rest of the shim, so no ASN.1/wolfSSL type escapes into a public header.
 * -------------------------------------------------------------------------- */

#define EHEM_CERT_SERIAL_HEX_CAP 67  /* 33 serial bytes * 2 + NUL (generous) */
#define EHEM_CERT_CN_CAP         128 /* subject CN, truncated if longer */
#define EHEM_CERT_DATE_CAP       21  /* "YYYY-MM-DDTHH:MM:SSZ" + NUL */

typedef struct ehem_cert_fields {
    char serial_hex[EHEM_CERT_SERIAL_HEX_CAP];  /* uppercase hex, no separators;
                                                 * a single leading 0x00 DER
                                                 * sign byte is dropped so the
                                                 * value is convention-stable */
    char subject_cn[EHEM_CERT_CN_CAP];          /* "" if the cert carries none */
    char not_before[EHEM_CERT_DATE_CAP];        /* UTC ISO-8601 (…Z); "" if
                                                 * the date could not be read */
    char not_after[EHEM_CERT_DATE_CAP];
} ehem_cert_fields;

/*
 * Parse the leaf certificate at the START of `der` (the first cert of a
 * concatenated DER chain). On success fills *out and returns EHEM_OK. Returns
 * EHEM_ERR_ARG on a NULL/empty argument, EHEM_ERR_PROTOCOL if the bytes do not
 * parse as an X.509 certificate. Structure only — no signature/date validation.
 */
ehem_rc ehem_cert_parse_leaf(const uint8_t *der, size_t der_len,
                             ehem_cert_fields *out);

/*
 * Format raw serial-number bytes as an uppercase hex string in `out` (capacity
 * `cap`, always NUL-terminated). A single leading 0x00 DER sign byte is dropped
 * so the two producers of a serial (this shim's cert parse, and the device's
 * base64 `csn` claim decoded by the caller) yield the SAME string for the same
 * certificate regardless of sign-byte convention — that equality is what
 * skip-if-current relies on (hem-tool cert-install, encedo-hem-tool).
 */
void ehem_serial_hex(const uint8_t *serial, size_t len, char *out, size_t cap);

/* --------------------------------------------------------------------------
 * Local signature verification — the M4 gate criterion (REQ-OPS-001): a
 * signature produced via ehem_sign() must verify locally with wolfCrypt.
 *
 * Inputs are exactly what the device puts on the wire: the public key as
 * ehem_key_get() returns it (NIST curves: an X9.63 point — the firmware
 * exports COMPRESSED form, and uncompressed is accepted too; Ed25519: raw
 * 32 bytes) and the signature as ehem_sign() returns it (NIST ECDSA: raw
 * r || s — IEEE P1363, each half zero-padded big-endian to the curve size,
 * 64 / 96 / 132 / 64 bytes for P-256 / P-384 / P-521 / secp256k1 (firmware
 * 1.3.x, decision D6) — over the message hashed with the curve's paired
 * digest, SHA-256/384/512 for 256/384/521-bit curves; Ed25519: raw 64
 * bytes, pure RFC 8032). A prehashed device signature (alg "ECDSA") over
 * H(m) with the paired digest H verifies here as the signature of m.
 *
 * Every function distinguishes "the crypto ran and the signature does not
 * match" (EHEM_OK with *valid_out = 0 — also an ECDSA r or s of 0 or not
 * below the group order, and the Ed25519 inputs named at
 * ehem_ed25519_verify) from "the inputs could not be processed"
 * (EHEM_ERR_PROTOCOL: an unparseable ECDSA point, Ed448's malformed inputs
 * on wolfSSL — see ehem_ed448_verify — an engine failure). EHEM_ERR_ARG on
 * NULL buffers (msg may be NULL only when msg_len is 0), an ECDSA sig_len
 * other than 2 x the curve size (a DER signature included) or, for
 * Ed25519 / Ed448, a sig_len other than 64 / 114.
 * -------------------------------------------------------------------------- */

/* NIST curves the exdsa endpoint signs with (device vocabulary order). */
typedef enum ehem_ecdsa_curve {
    EHEM_ECDSA_SECP256R1 = 0,   /* pairs with SHA-256 ("SHA256WithECDSA") */
    EHEM_ECDSA_SECP384R1,       /* pairs with SHA-384 */
    EHEM_ECDSA_SECP521R1,       /* pairs with SHA-512 */
    EHEM_ECDSA_SECP256K1        /* pairs with SHA-256 */
} ehem_ecdsa_curve;

#define EHEM_ED25519_PUB_SIZE 32
#define EHEM_ED25519_SIG_SIZE 64
#define EHEM_ED448_PUB_SIZE   57
#define EHEM_ED448_SIG_SIZE   114

/* `sig` is raw r || s of exactly 2 x the curve size (above). */
ehem_rc ehem_ecdsa_verify(ehem_ecdsa_curve curve,
                          const uint8_t *pub_x963, size_t pub_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len,
                          int *valid_out);

/* Ed25519 pure RFC 8032. A `pub` that does not decode to a curve point and an
 * S (the signature's second half) not below the group order are clean
 * mismatches (EHEM_OK, *valid_out 0) on both backends — no signature
 * verifies under either; EHEM_ERR_PROTOCOL is an engine failure only. The
 * library's own caller is ehem_logger_key_verify (REQ-SYS-021). */
ehem_rc ehem_ed25519_verify(const uint8_t pub[EHEM_ED25519_PUB_SIZE],
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig, size_t sig_len,
                            int *valid_out);

/* Ed448 pure RFC 8032 (public 57 bytes, signature 114 bytes). The same
 * argument and size contract as ehem_ed25519_verify, but malformed input is
 * NOT folded: a `pub` that is not a curve point or an S not below the group
 * order is EHEM_ERR_PROTOCOL on wolfSSL and a clean mismatch (EHEM_OK,
 * *valid_out 0) on OpenSSL — the backends disagree there (no library caller
 * today; fold it as ehem_ed25519_verify does before one relies on it). A
 * wolfSSL build without HAVE_ED448 reports EHEM_ERR_UNSUPPORTED
 * (NOT_COMPILED_IN). Both the Debian and MSYS2 builds ship HAVE_ED448, so
 * that path is a guard for exotic builds only. */
ehem_rc ehem_ed448_verify(const uint8_t pub[EHEM_ED448_PUB_SIZE],
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len,
                          int *valid_out);

/* --------------------------------------------------------------------------
 * AES-128-CBC — the ExtAuth scheme-A payload cipher (REQ-TEST-006).
 *
 * implements: REQ-TEST-006 (the simulated authenticator's scheme-A codec —
 *             fw api_auth.c encrypts each authreq scope entry with
 *             AES-128-CBC under a per-authenticator key derived as
 *             HMAC-SHA256(key=ECDH secret, msg=jti); tests reproduce and
 *             invert that construction locally)
 *
 * Raw block-aligned CBC: `len` must be a nonzero multiple of 16 — padding is
 * the CALLER's job (scheme A uses the firmware's pad-byte=pad-count scheme,
 * applied in the test-support codec, not here). `in`/`out` may alias.
 * Returns EHEM_ERR_ARG on NULL buffers or a bad length, EHEM_ERR_PROTOCOL if
 * the engine rejects the operation.
 * -------------------------------------------------------------------------- */

#define EHEM_AES128_KEY_SIZE 16
#define EHEM_AES_BLOCK_SIZE  16

ehem_rc ehem_aes128_cbc_encrypt(const uint8_t key[EHEM_AES128_KEY_SIZE],
                                const uint8_t iv[EHEM_AES_BLOCK_SIZE],
                                const uint8_t *in, size_t len, uint8_t *out);

ehem_rc ehem_aes128_cbc_decrypt(const uint8_t key[EHEM_AES128_KEY_SIZE],
                                const uint8_t iv[EHEM_AES_BLOCK_SIZE],
                                const uint8_t *in, size_t len, uint8_t *out);

/*
 * Process-global wolfCrypt init/cleanup (REQ-API-002). Idempotency is the
 * caller's (ehem_global_init/cleanup); these run the raw wolfCrypt_Init /
 * wolfCrypt_Cleanup step, same contract as the transport backend pair.
 *
 * wolfCrypt_Init() is REQUIRED before any wolfCrypt call on platforms whose
 * mutexes lack a static initializer (Windows CRITICAL_SECTION): the X25519
 * path runs the wolfCrypt RNG (curve25519 blinding, default-on since wolfSSL
 * 5.8.2), and locking its uninitialized global mutex crashes. pthread builds
 * initialize those mutexes statically, which masks a missing init on Linux.
 *
 * Init is also the backend compatibility check (REQ-API-010): the library
 * loaded at run time must be the exact version the SDK was compiled against
 * AND pass a guard-banded known-answer probe of every wolfCrypt struct the
 * shim allocates itself (Hmac, WC_RNG, DecodedCert, Aes, ed25519_key,
 * ed448_key). Anything else is EHEM_ERR_BACKEND_MISMATCH, and the refusal
 * leaves wolfCrypt's global state as it found it. EHEM_ERR_NOMEM if a probe
 * could not allocate its box (never reported as a mismatch); EHEM_ERR_PROTOCOL
 * if wolfCrypt_Init itself fails.
 */
ehem_rc ehem_crypto_backend_global_init(void);
void ehem_crypto_backend_global_cleanup(void);

/*
 * The crypto half of ehem_build_info_get() (REQ-API-011): fills the four
 * crypto_* fields of *out with static strings — the backend name, the version
 * from its headers, the version the loaded library reports, and the link mode
 * the build resolved ("static" when configured with EHEM_CRYPTO_LINK_STATIC).
 * Asks the library only for a version string, so it is safe on any library,
 * before ehem_crypto_backend_global_init() and after a refused one.
 */
void ehem_crypto_backend_describe(ehem_build_info *out);

/*
 * Test-only seam for the compatibility check (never exported; hidden
 * visibility). EHEM_CRYPTO_FORCE_VERSION makes the version comparison see a
 * foreign library (the refusal happens before wolfCrypt_Init — no wolfCrypt
 * call runs); EHEM_CRYPTO_FORCE_PROBE corrupts the first probe's known answer
 * so the probe path refuses (wolfCrypt_Init + that probe + wolfCrypt_Cleanup
 * run, nothing else). EHEM_CRYPTO_FORCE_NONE restores the real check. Not
 * thread-safe — unit-test use only; the global init must not be "ready" when
 * forcing, or the (idempotent) wrapper never reaches the check.
 */
#define EHEM_CRYPTO_FORCE_NONE    0
#define EHEM_CRYPTO_FORCE_VERSION 1
#define EHEM_CRYPTO_FORCE_PROBE   2
void ehem_crypto_test_force_mismatch(int mode);

#endif /* EHEM_CRYPTO_SHIM_H */

/*
 * crypto_ref.h — reference computations for the live tests: what the device
 * computes (HKDF, HMAC, the SP 800-108 KDF, AES-GCM, AES-CBC,
 * ChaCha20-Poly1305, AES key wrap, SHA-256, SHA-1, SHA3-256 / SHAKE256,
 * X25519, X448, EC P-256 / P-384 / P-521, ML-KEM, ML-DSA, the X-Wing KEM),
 * reproduced with the build's crypto library directly — not through the
 * SDK's crypto shim, so a local result is an independent check of the
 * device's. One implementation per backend (crypto_ref_wolfssl.c /
 * crypto_ref_openssl.c, EHEM_CRYPTO_BACKEND); they are the only files under
 * tests/ that include a crypto library header (the tests_backend_free gate).
 * xwing_ref.c builds the X-Wing KEM, kdf_ref.c (kdf_ref.h) SP 800-108 and
 * HOTP / TOTP and hpke_ref.c (hpke_ref.h) the RFC 9180 HPKE key schedule on
 * these primitives without a backend header.
 *
 * supports: REQ-BUILD-007, REQ-OPS-004 (SHA-256 / SHA-384 of the ECDH
 *           secret), REQ-OPS-007, REQ-OPS-008, REQ-OPS-011, REQ-OPS-012,
 *           REQ-OPS-013 (HKDF over the ECDH secret), REQ-OPS-014,
 *           REQ-OPS-015, REQ-OPS-016 (the EC / X448 key agreements and the
 *           AEAD opens of the HPKE reference)
 *
 * Every function returns 0 on success, CRYPTO_REF_UNSUPPORTED when this build
 * of the library lacks the primitive (MSYS2's wolfSSL has no AES key wrap; a
 * library built without ChaCha20 / Poly1305 or SHA-384 / SHA-512; ML-KEM and
 * ML-DSA exist only on OpenSSL >= 3.5 — wolfSSL and OpenSSL 3.0 builds report
 * CRYPTO_REF_UNSUPPORTED; X448 and compressed EC points need a wolfSSL built
 * with HAVE_CURVE448 / HAVE_COMP_KEY), -1 on any other failure. A live test
 * that gets CRYPTO_REF_UNSUPPORTED prints a skip message and leaves that
 * check out.
 */
#ifndef EHEM_CRYPTO_REF_H
#define EHEM_CRYPTO_REF_H

#include <stddef.h>
#include <stdint.h>

#define CRYPTO_REF_UNSUPPORTED 1
/* ref_mldsa_verify: the signature does not verify; the AEAD opens: the tag
 * does not match (not an error). */
#define CRYPTO_REF_INVALID     2

/* The library behind these functions, for probe messages ("wolfSSL"). */
const char *ref_backend(void);

int ref_sha256(const uint8_t *in, size_t len, uint8_t out[32]);

/* SHA-384 (FIPS 180-4) — the ECDH `SHA2-384` digest of a P-384 shared
 * secret; CRYPTO_REF_UNSUPPORTED on a library built without SHA-384. */
int ref_sha384(const uint8_t *in, size_t len, uint8_t out[48]);

/* SHA-1 (FIPS 180-4) — the device's KID is the first 16 bytes of SHA-1 of
 * the stored key's public part or secret; CRYPTO_REF_UNSUPPORTED on a library
 * built without SHA-1. */
int ref_sha1(const uint8_t *in, size_t len, uint8_t out[20]);

/* The hash of ref_hkdf, ref_hmac and ref_kbkdf_counter_hmac. */
typedef enum ref_hash {
    REF_SHA256,
    REF_SHA384,
    REF_SHA512,
    REF_SHA1
} ref_hash;

/* The digest length of `h` (20 / 32 / 48 / 64), 0 for an unknown value. */
size_t ref_hash_len(ref_hash h);

/* HKDF (RFC 5869) over `h`; salt may be NULL / 0 (= HashLen zeros, the same
 * key as an empty salt), info may be NULL / 0. */
int ref_hkdf(ref_hash h, const uint8_t *ikm, size_t ikm_len,
             const uint8_t *salt, size_t salt_len,
             const uint8_t *info, size_t info_len,
             uint8_t *out, size_t out_len);

/* HMAC (RFC 2104) over `h` — SHA-1 (the device's HOTP / TOTP PRF), SHA-256,
 * SHA-384, SHA-512 (its KDF PRF): ref_hash_len(h) bytes into `out`. `msg`
 * may be NULL / 0. CRYPTO_REF_UNSUPPORTED on a library built without the
 * hash. kdf_ref.c builds SP 800-108 and HOTP / TOTP on it. */
int ref_hmac(ref_hash h, const uint8_t *key, size_t key_len,
             const uint8_t *msg, size_t msg_len, uint8_t *out);

/* The library's own NIST SP 800-108 counter-mode KDF with an HMAC PRF — an
 * independent check of kdf_ref.c's: K(i) = HMAC(key, [i]32 ‖ label ‖ 0x00 ‖
 * context ‖ [L]32), L = out_len × 8. OpenSSL 3 (EVP_KDF "KBKDF");
 * CRYPTO_REF_UNSUPPORTED on wolfSSL, which has no SP 800-108. */
int ref_kbkdf_counter_hmac(ref_hash h, const uint8_t *key, size_t key_len,
                           const uint8_t *label, size_t label_len,
                           const uint8_t *context, size_t context_len,
                           uint8_t *out, size_t out_len);

/* HKDF-SHA256 — ref_hkdf(REF_SHA256, ...). */
int ref_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *out, size_t out_len);

/* AES-GCM encryption, key 16/24/32 bytes, any IV length (the device makes 12,
 * decrypt also takes 16), optional AAD; writes pt_len bytes of ciphertext to
 * `ct` and `tag_len` bytes to `tag`. */
int ref_aes_gcm_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t *iv, size_t iv_len,
                        const uint8_t *pt, size_t pt_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *ct, uint8_t *tag, size_t tag_len);

/* AES-GCM decryption, the mirror of ref_aes_gcm_encrypt: ct_len bytes of
 * plaintext into `pt` when the `tag_len`-byte tag verifies (0), else
 * CRYPTO_REF_INVALID (pt is then zeroed). */
int ref_aes_gcm_decrypt(const uint8_t *key, size_t key_len,
                        const uint8_t *iv, size_t iv_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *tag, size_t tag_len, uint8_t *pt);

/* AES-CBC encryption with PKCS#7 padding (1..16 bytes, as the device adds
 * it), key 16/24/32 bytes, 16-byte IV: the padded ciphertext
 * ((pt_len / 16 + 1) * 16 bytes) into `ct` (capacity ct_cap); *ct_len set on
 * success. */
int ref_aes_cbc_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t iv[16],
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct, size_t ct_cap, size_t *ct_len);

/* ChaCha20-Poly1305 (RFC 8439, the IETF variant): 32-byte key, 12-byte
 * nonce, optional AAD; pt_len bytes of ciphertext into `ct` and the 16-byte
 * tag into `tag`. */
int ref_chacha20_poly1305_encrypt(const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *pt, size_t pt_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *ct, uint8_t tag[16]);

/* ChaCha20-Poly1305 decryption: ct_len bytes of plaintext into `pt` when the
 * tag verifies (0), else CRYPTO_REF_INVALID (pt is then zeroed). */
int ref_chacha20_poly1305_decrypt(const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *ct, size_t ct_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t tag[16], uint8_t *pt);

/* AES key wrap (RFC 3394, default IV), KEK 16/24/32 bytes: in_len + 8 bytes
 * into `out` (capacity out_cap); *out_len set on success. */
int ref_aes_keywrap(const uint8_t *kek, size_t kek_len,
                    const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len);

/* `len` bytes from the library's RNG (test keys, ephemeral X25519 keys). */
int ref_random(uint8_t *out, size_t len);

/* One input part of a multi-part hash: the hash runs over the parts'
 * concatenation (a NULL `data` with `len` 0 is an empty part). */
typedef struct ref_part {
    const uint8_t *data;
    size_t         len;
} ref_part;

/* SHA3-256 (FIPS 202) over the parts. */
int ref_sha3_256(const ref_part *parts, size_t n_parts, uint8_t out[32]);

/* SHAKE256 (FIPS 202) over the parts, `out_len` bytes of output (the
 * ML-DSA mu of FIPS 204 Alg. 7 uses 64). */
int ref_shake256(const ref_part *parts, size_t n_parts,
                 uint8_t *out, size_t out_len);

/* X25519 (RFC 7748; every value 32 bytes, little-endian). ref_x25519_keygen:
 * a fresh private scalar from the RNG and its public key X25519(priv, 9).
 * ref_x25519: out = X25519(priv, peer); a peer of small order (an all-zero
 * result) is -1. */
int ref_x25519_keygen(uint8_t priv[32], uint8_t pub[32]);
int ref_x25519(const uint8_t priv[32], const uint8_t peer[32],
               uint8_t out[32]);

/* X448 (RFC 7748; every value 56 bytes, little-endian), as the X25519 pair:
 * ref_x448_keygen — a fresh private key and X448(priv, 5); ref_x448 — out =
 * X448(priv, peer), an all-zero result (a small-order peer) is -1. A wolfSSL
 * built without HAVE_CURVE448 (the deps build) reports
 * CRYPTO_REF_UNSUPPORTED. */
int ref_x448_keygen(uint8_t priv[56], uint8_t pub[56]);
int ref_x448(const uint8_t priv[56], const uint8_t peer[56],
             uint8_t out[56]);

/*
 * NIST EC P-256 / P-384 / P-521, `bits` 256 / 384 / 521 (any other value is
 * -1). Points are SEC1 octet strings: uncompressed 04 ‖ X ‖ Y (65 / 97 / 133
 * B, the HPKE SerializePublicKey form) or compressed 02 / 03 ‖ X (33 / 49 /
 * 67 B, the form ehem_key_get exports); scalars and X are big-endian, padded
 * to the field size (32 / 48 / 66 B).
 *   ref_ec_keygen     — a fresh key pair: the private scalar (*priv_len
 *                       bytes, buffer REF_EC_PRIV_MAX) and the uncompressed
 *                       public point (*pub_len, buffer REF_EC_PUB_MAX);
 *   ref_ec_dh         — ECDH: the X coordinate of priv × peer (peer in
 *                       either form, checked to be on the curve) into `z`
 *                       (a buffer of REF_EC_PRIV_MAX), *z_len = the field
 *                       size;
 *   ref_ec_decompress — any SEC1 form of a point on the curve into its
 *                       uncompressed form (*out_len).
 * A compressed point on a wolfSSL built without HAVE_COMP_KEY is
 * CRYPTO_REF_UNSUPPORTED.
 */
#define REF_EC_PRIV_MAX 66
#define REF_EC_PUB_MAX  133
int ref_ec_keygen(int bits, uint8_t *priv, size_t *priv_len,
                  uint8_t *pub, size_t *pub_len);
int ref_ec_dh(int bits, const uint8_t *priv, size_t priv_len,
              const uint8_t *peer, size_t peer_len,
              uint8_t *z, size_t *z_len);
int ref_ec_decompress(int bits, const uint8_t *in, size_t in_len,
                      uint8_t *out, size_t *out_len);

/*
 * ML-KEM (FIPS 203), `set` 512 / 768 / 1024 — OpenSSL >= 3.5 only.
 * Keygen writes the encapsulation key (800 / 1184 / 1568 B — the form the
 * device imports and ehem_key_get returns) and the decapsulation key (1632 /
 * 2400 / 3168 B) into buffers of REF_MLKEM_PUB_MAX / REF_MLKEM_PRIV_MAX
 * bytes; encaps writes the ciphertext (768 / 1088 / 1568 B, a buffer of
 * REF_MLKEM_CT_MAX) and the 32-byte shared secret; decaps the shared secret.
 */
#define REF_MLKEM_PUB_MAX  1568
#define REF_MLKEM_PRIV_MAX 3168
#define REF_MLKEM_CT_MAX   1568
int ref_mlkem_keygen(int set, uint8_t *pub, size_t *pub_len,
                     uint8_t *priv, size_t *priv_len);
int ref_mlkem_encaps(int set, const uint8_t *pub, size_t pub_len,
                     uint8_t *ct, size_t *ct_len, uint8_t ss[32]);
int ref_mlkem_decaps(int set, const uint8_t *priv, size_t priv_len,
                     const uint8_t *ct, size_t ct_len, uint8_t ss[32]);

/*
 * ML-DSA (FIPS 204), `set` 44 / 65 / 87, pure mode with an optional context
 * (NULL / 0 = the empty context) — OpenSSL >= 3.5 only. Keygen writes the
 * raw public key (1312 / 1952 / 2592 B — the device's import form and its
 * ehem_key_get pubkey) and the private key into buffers of
 * REF_MLDSA_PUB_MAX / REF_MLDSA_PRIV_MAX bytes; sign writes 2420 / 3309 /
 * 4627 B into a buffer of REF_MLDSA_SIG_MAX. ref_mldsa_verify returns 0 for
 * a valid signature and CRYPTO_REF_INVALID for one that does not verify.
 */
#define REF_MLDSA_PUB_MAX  2592
#define REF_MLDSA_PRIV_MAX 4896
#define REF_MLDSA_SIG_MAX  4627
int ref_mldsa_keygen(int set, uint8_t *pub, size_t *pub_len,
                     uint8_t *priv, size_t *priv_len);
int ref_mldsa_sign(int set, const uint8_t *priv, size_t priv_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   uint8_t *sig, size_t *sig_len);
int ref_mldsa_verify(int set, const uint8_t *pub, size_t pub_len,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sig, size_t sig_len);

/*
 * X-Wing (draft-connolly-cfrg-xwing-kem; the device's computation, OAS
 * 7183-7188) on the primitives above — xwing_ref.c, backend-free, so the
 * HPKE reference (STEP-M14-230) reuses it. pk = pk_M (1184) ‖ pk_X (32),
 * ct = ct_M (1088) ‖ ct_X (32), ss 32 B.
 *   ref_xwing_combine — ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label),
 *     the label the 6 bytes 5c 2e 2f 2f 5e 5c;
 *   ref_xwing_encaps  — to pk (ML-KEM-768 encaps, a fresh X25519 key);
 *   ref_xwing_decaps  — with the ML-KEM-768 decapsulation key and the
 *     X25519 private scalar.
 * Return CRYPTO_REF_UNSUPPORTED where ML-KEM is (encaps / decaps) or SHA3
 * is (all three).
 */
#define REF_XWING_PUB_LEN 1216
#define REF_XWING_CT_LEN  1120
int ref_xwing_combine(const uint8_t ss_m[32], const uint8_t ss_x[32],
                      const uint8_t ct_x[32], const uint8_t pk_x[32],
                      uint8_t ss[32]);
int ref_xwing_encaps(const uint8_t pk[REF_XWING_PUB_LEN],
                     uint8_t ct[REF_XWING_CT_LEN], uint8_t ss[32]);
int ref_xwing_decaps(const uint8_t *sk_m, size_t sk_m_len,
                     const uint8_t sk_x[32],
                     const uint8_t ct[REF_XWING_CT_LEN], uint8_t ss[32]);

#endif /* EHEM_CRYPTO_REF_H */

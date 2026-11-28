/*
 * hpke_ref.h — an RFC 9180 HPKE reference for the hpke/seal and hpke/open
 * live cross-checks, built on the crypto_ref primitives (ref_hmac, X25519,
 * X448, EC P-256 / P-384 / P-521, ML-KEM, the X-Wing KEM of xwing_ref.c,
 * AES-GCM, ChaCha20-Poly1305) with no crypto library header (hpke_ref.c; the
 * tests_backend_free gate). It reproduces what the device computes
 * (Firmware/src/hem_hpke.c at tag 1.3.1) independently, from the RFC text:
 *   - LabeledExtract / LabeledExpand (RFC 9180 §4) on HMAC, HKDF-Expand
 *     written out on ref_hmac (RFC 5869 §2.3);
 *   - DHKEM (§4.1): Encap / Decap, ExtractAndExpand(dh, enc ‖ pkRm) with
 *     the suite_id "KEM" ‖ I2OSP(kem_id, 2) and the KEM's own hash; the
 *     NIST kem_context uses the UNCOMPRESSED pkRm (a compressed recipient
 *     key is decompressed first — the device does the same,
 *     hem_hpke.c:508-511, 633-634); DeriveKeyPair for X25519 (§7.1.3);
 *   - ML-KEM-512 / 768 / 1024 (draft-connolly-cfrg-hpke-mlkem) and X-Wing
 *     (draft-connolly-cfrg-xwing-kem): the KEM shared secret as it is, enc =
 *     the KEM ciphertext;
 *   - the Base-mode key schedule (§5.1, psk = psk_id = ""), the AEAD with
 *     the nonce base_nonce XOR I2OSP(seq, Nn) (§5.2) and the secret export
 *     (§5.3);
 *   - single-shot Base-mode seal / open at sequence number 0 (the device's
 *     profile).
 * tests/unit/test_hpke_ref.c proves it offline on the RFC 9180 Appendix A
 * vectors (A.1, A.2, A.3, A.6, Base) before a live test judges the device
 * with it.
 *
 * Every function returns 0 on success, CRYPTO_REF_UNSUPPORTED when the
 * build's library lacks a primitive the suite needs (ML-KEM / X-Wing below
 * OpenSSL 3.5 and on wolfSSL; X448 on a wolfSSL without Curve448),
 * CRYPTO_REF_INVALID when an open fails authentication, -1 on any other
 * failure (an unknown id, a wrong length, an invalid point).
 *
 * supports: REQ-OPS-015, REQ-OPS-016
 */
#ifndef EHEM_HPKE_REF_H
#define EHEM_HPKE_REF_H

#include <stddef.h>
#include <stdint.h>

#include "crypto_ref.h"

/* IANA HPKE registry ids (RFC 9180 §7; the device's table, OAS 7347-7368). */
#define REF_HPKE_KEM_P256      0x0010u
#define REF_HPKE_KEM_P384      0x0011u
#define REF_HPKE_KEM_P521      0x0012u
#define REF_HPKE_KEM_X25519    0x0020u
#define REF_HPKE_KEM_X448      0x0021u
#define REF_HPKE_KEM_MLKEM512  0x0040u
#define REF_HPKE_KEM_MLKEM768  0x0041u
#define REF_HPKE_KEM_MLKEM1024 0x0042u
#define REF_HPKE_KEM_XWING     0x647Au
#define REF_HPKE_KDF_SHA256    0x0001u
#define REF_HPKE_KDF_SHA384    0x0002u
#define REF_HPKE_KDF_SHA512    0x0003u
#define REF_HPKE_AEAD_AES128GCM 0x0001u
#define REF_HPKE_AEAD_AES256GCM 0x0002u
#define REF_HPKE_AEAD_CHACHA20  0x0003u

#define REF_HPKE_NN       12     /* the AEAD nonce of all three AEADs */
#define REF_HPKE_NT       16     /* the AEAD tag */
#define REF_HPKE_NH_MAX   64     /* HKDF-SHA512 */
#define REF_HPKE_NK_MAX   32     /* AES-256-GCM / ChaCha20-Poly1305 */
#define REF_HPKE_ENC_MAX  1568   /* ML-KEM-1024's ciphertext */
#define REF_HPKE_PK_MAX   1568   /* ML-KEM-1024's encapsulation key */
#define REF_HPKE_SS_MAX   64     /* DHKEM(P-521) / DHKEM(X448) Nsecret */

/* The KEM sizes of RFC 9180 §7.1 and the drafts: Nenc, Npk (the
 * uncompressed / encoded form), Nsecret; 0 for an unknown id. */
size_t ref_hpke_kem_nenc(uint16_t kem);
size_t ref_hpke_kem_npk(uint16_t kem);
size_t ref_hpke_kem_nsecret(uint16_t kem);

/* LabeledExtract(salt, label, ikm) = HKDF-Extract(salt, "HPKE-v1" ‖ suite_id
 * ‖ label ‖ ikm) over `h` (salt NULL / 0 = Nh zero bytes): Nh bytes into
 * `prk`. */
int ref_hpke_labeled_extract(ref_hash h, const uint8_t *suite_id,
                             size_t suite_id_len,
                             const uint8_t *salt, size_t salt_len,
                             const char *label,
                             const uint8_t *ikm, size_t ikm_len,
                             uint8_t *prk);

/* LabeledExpand(prk, label, info, L) = HKDF-Expand(prk, I2OSP(L, 2) ‖
 * "HPKE-v1" ‖ suite_id ‖ label ‖ info, L): L (≤ 255 × Nh) bytes into
 * `out`. */
int ref_hpke_labeled_expand(ref_hash h, const uint8_t *prk,
                            const uint8_t *suite_id, size_t suite_id_len,
                            const char *label,
                            const uint8_t *info, size_t info_len,
                            uint8_t *out, size_t L);

/* DHKEM ExtractAndExpand(dh, kem_context = enc ‖ pkRm) of `kem` (one of the
 * five DHKEMs): Nsecret bytes into `ss`. `pkrm` is used as given (the
 * caller passes the serialized, uncompressed form). */
int ref_hpke_dhkem_ss(uint16_t kem, const uint8_t *dh, size_t dh_len,
                      const uint8_t *enc, size_t enc_len,
                      const uint8_t *pkrm, size_t pkrm_len, uint8_t *ss);

/* DeriveKeyPair(ikm) of DHKEM(X25519, HKDF-SHA256) (RFC 9180 §7.1.3):
 * sk = LabeledExpand(LabeledExtract("", "dkp_prk", ikm), "sk", "", 32),
 * pk = X25519(sk, 9). */
int ref_hpke_derive_keypair_x25519(const uint8_t *ikm, size_t ikm_len,
                                   uint8_t sk[32], uint8_t pk[32]);

/* Encap(pkR) with a FRESH ephemeral key (DHKEM) or the KEM's own
 * encapsulation (ML-KEM, X-Wing): enc (Nenc bytes, *enc_len, a buffer of
 * REF_HPKE_ENC_MAX) and the shared secret (Nsecret bytes, a buffer of
 * REF_HPKE_SS_MAX). A NIST pkR may be compressed or uncompressed. */
int ref_hpke_encap(uint16_t kem, const uint8_t *pkr, size_t pkr_len,
                   uint8_t *enc, size_t *enc_len, uint8_t *ss);

/* The DHKEM Encap with a GIVEN ephemeral key pair (skE, pkE uncompressed —
 * the RFC vectors): ss of ExtractAndExpand(DH(skE, pkR), pkE ‖ pkRm). */
int ref_hpke_dhkem_encap_with(uint16_t kem, const uint8_t *ske,
                              size_t ske_len, const uint8_t *pke,
                              size_t pke_len, const uint8_t *pkr,
                              size_t pkr_len, uint8_t *ss);

/*
 * A recipient's private key for Decap / open:
 *   sk, sk_len — DHKEM: the private scalar (X25519 32 B, X448 56 B, NIST
 *                32 / 48 / 66 B big-endian); ML-KEM: the decapsulation key;
 *                X-Wing: the ML-KEM-768 decapsulation key;
 *   sk_x       — X-Wing only: the 32-byte X25519 private scalar (NULL
 *                otherwise);
 *   pk, pk_len — DHKEM: the recipient's public key (pkRm of the
 *                kem_context; a NIST key compressed or uncompressed) —
 *                required for the NIST KEMs, optional for X25519 / X448
 *                (NULL: computed from sk); unused by ML-KEM / X-Wing.
 */
typedef struct ref_hpke_recipient {
    const uint8_t *sk;
    size_t         sk_len;
    const uint8_t *sk_x;
    const uint8_t *pk;
    size_t         pk_len;
} ref_hpke_recipient;

/* Decap(enc, skR): the shared secret (Nsecret bytes, a buffer of
 * REF_HPKE_SS_MAX). enc_len must be the KEM's Nenc. */
int ref_hpke_decap(uint16_t kem, const ref_hpke_recipient *r,
                   const uint8_t *enc, size_t enc_len, uint8_t *ss);

/* The context of a Base-mode key schedule (RFC 9180 §5.1), with its
 * intermediates for the vector check. */
typedef struct ref_hpke_ctx {
    uint16_t kem, kdf, aead;
    size_t   nk, nh;
    uint8_t  key[REF_HPKE_NK_MAX];
    uint8_t  base_nonce[REF_HPKE_NN];
    uint8_t  exporter_secret[REF_HPKE_NH_MAX];
    uint8_t  key_schedule_context[1 + 2 * REF_HPKE_NH_MAX];
    size_t   key_schedule_context_len;
    uint8_t  secret[REF_HPKE_NH_MAX];
} ref_hpke_ctx;

/* KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = "") for
 * the suite (kem, kdf, aead) into *c. `ss_len` is the KEM's Nsecret. */
int ref_hpke_key_schedule(uint16_t kem, uint16_t kdf, uint16_t aead,
                          const uint8_t *ss, size_t ss_len,
                          const uint8_t *info, size_t info_len,
                          ref_hpke_ctx *c);

/* The context's AEAD at sequence number `seq`: seal writes pt_len + 16 bytes
 * (ciphertext ‖ tag) into `ct`; open reads ct_len (≥ 16) bytes and writes
 * ct_len - 16 bytes of plaintext into `pt` (CRYPTO_REF_INVALID on a tag
 * mismatch). */
int ref_hpke_ctx_seal(const ref_hpke_ctx *c, uint64_t seq,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t pt_len, uint8_t *ct);
int ref_hpke_ctx_open(const ref_hpke_ctx *c, uint64_t seq,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *ct, size_t ct_len, uint8_t *pt);

/* Context.Export(exporter_context, L) = LabeledExpand(exporter_secret,
 * "sec", exporter_context, L). */
int ref_hpke_ctx_export(const ref_hpke_ctx *c, const uint8_t *exp_ctx,
                        size_t exp_ctx_len, uint8_t *out, size_t L);

/* Single-shot Base mode (sequence number 0 — the device's profile):
 * SealBase(pkR, info, aad, pt) → enc (*enc_len, a buffer of
 * REF_HPKE_ENC_MAX) and ct (pt_len + 16 bytes); OpenBase(enc, skR, info,
 * aad, ct) → pt (ct_len - 16 bytes; CRYPTO_REF_INVALID when the tag does
 * not verify). info / aad may be NULL / 0. */
int ref_hpke_seal(uint16_t kem, uint16_t kdf, uint16_t aead,
                  const uint8_t *pkr, size_t pkr_len,
                  const uint8_t *info, size_t info_len,
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *pt, size_t pt_len,
                  uint8_t *enc, size_t *enc_len, uint8_t *ct);
int ref_hpke_open(uint16_t kem, uint16_t kdf, uint16_t aead,
                  const ref_hpke_recipient *r,
                  const uint8_t *enc, size_t enc_len,
                  const uint8_t *info, size_t info_len,
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *ct, size_t ct_len, uint8_t *pt);

#endif /* EHEM_HPKE_REF_H */

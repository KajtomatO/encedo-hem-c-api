/*
 * crypto_ref_wolfssl.c — crypto_ref.h on wolfCrypt (EHEM_CRYPTO_BACKEND=wolfssl).
 *
 * supports: REQ-BUILD-007, REQ-OPS-011, REQ-OPS-012 (ref_hmac)
 */
#include "crypto_ref.h"

#include <string.h>

#include <wolfssl/options.h>            /* build config — must precede wolfcrypt */
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/random.h>
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#endif
#ifdef WOLFSSL_SHA3
#include <wolfssl/wolfcrypt/sha3.h>
#endif
#ifdef HAVE_CURVE25519
#include <wolfssl/wolfcrypt/curve25519.h>
#endif

const char *ref_backend(void)
{
    return "wolfSSL";
}

int ref_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
    return wc_Sha256Hash(in, (word32)len, out) == 0 ? 0 : -1;
}

int ref_sha384(const uint8_t *in, size_t len, uint8_t out[48])
{
#ifdef WOLFSSL_SHA384
    return wc_Sha384Hash(in, (word32)len, out) == 0 ? 0 : -1;
#else
    (void)in;
    (void)len;
    (void)out;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

int ref_sha1(const uint8_t *in, size_t len, uint8_t out[20])
{
#ifndef NO_SHA
    return wc_ShaHash(in, (word32)len, out) == 0 ? 0 : -1;
#else
    (void)in;
    (void)len;
    (void)out;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

/* The wolfCrypt hash type of `h`: 0 and *type, CRYPTO_REF_UNSUPPORTED for a
 * hash this build lacks, -1 for an unknown value. */
static int wc_type_of(ref_hash h, int *type)
{
    switch (h) {
    case REF_SHA1:
#ifndef NO_SHA
        *type = WC_SHA;
        return 0;
#else
        return CRYPTO_REF_UNSUPPORTED;
#endif
    case REF_SHA256:
        *type = WC_SHA256;
        return 0;
    case REF_SHA384:
#ifdef WOLFSSL_SHA384
        *type = WC_SHA384;
        return 0;
#else
        return CRYPTO_REF_UNSUPPORTED;
#endif
    case REF_SHA512:
#ifdef WOLFSSL_SHA512
        *type = WC_SHA512;
        return 0;
#else
        return CRYPTO_REF_UNSUPPORTED;
#endif
    default:
        return -1;
    }
}

int ref_hkdf(ref_hash h, const uint8_t *ikm, size_t ikm_len,
             const uint8_t *salt, size_t salt_len,
             const uint8_t *info, size_t info_len,
             uint8_t *out, size_t out_len)
{
    int type = 0;
    int ret = wc_type_of(h, &type);

    if (ret != 0) {
        return ret;
    }
    return wc_HKDF(type, ikm, (word32)ikm_len, salt, (word32)salt_len,
                   info, (word32)info_len, out, (word32)out_len) == 0 ? 0 : -1;
}

int ref_hmac(ref_hash h, const uint8_t *key, size_t key_len,
             const uint8_t *msg, size_t msg_len, uint8_t *out)
{
    Hmac hmac;
    int type = 0;
    int ret = wc_type_of(h, &type);

    if (ret != 0) {
        return ret;
    }
    if (wc_HmacInit(&hmac, NULL, INVALID_DEVID) != 0) {
        return -1;
    }
    ret = wc_HmacSetKey(&hmac, type, key, (word32)key_len);
    if (ret == 0 && msg_len > 0) {
        ret = wc_HmacUpdate(&hmac, msg, (word32)msg_len);
    }
    if (ret == 0) {
        ret = wc_HmacFinal(&hmac, out);
    }
    wc_HmacFree(&hmac);
    return ret == 0 ? 0 : -1;
}

/* wolfCrypt has no SP 800-108 KDF (the firmware builds its own on
 * wc_Hmac*, crypto.c CRYPTO_KDF): kdf_ref.c's is checked against the RFC /
 * stdlib vectors there, and against OpenSSL's KBKDF on an OpenSSL build. */
int ref_kbkdf_counter_hmac(ref_hash h, const uint8_t *key, size_t key_len,
                           const uint8_t *label, size_t label_len,
                           const uint8_t *context, size_t context_len,
                           uint8_t *out, size_t out_len)
{
    (void)h; (void)key; (void)key_len; (void)label; (void)label_len;
    (void)context; (void)context_len; (void)out; (void)out_len;
    return CRYPTO_REF_UNSUPPORTED;
}

int ref_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *out, size_t out_len)
{
    return ref_hkdf(REF_SHA256, ikm, ikm_len, salt, salt_len, info, info_len,
                    out, out_len);
}

int ref_aes_gcm_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t *iv, size_t iv_len,
                        const uint8_t *pt, size_t pt_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *ct, uint8_t *tag, size_t tag_len)
{
    Aes aes;
    int ret;

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        return -1;
    }
    ret = wc_AesGcmSetKey(&aes, key, (word32)key_len);
    if (ret == 0) {
        ret = wc_AesGcmEncrypt(&aes, ct, pt, (word32)pt_len, iv, (word32)iv_len,
                               tag, (word32)tag_len, aad, (word32)aad_len);
    }
    wc_AesFree(&aes);
    return ret == 0 ? 0 : -1;
}

int ref_aes_cbc_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t iv[16],
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct, size_t ct_cap, size_t *ct_len)
{
#ifndef NO_AES_CBC
    Aes aes;
    size_t padded = (pt_len / 16 + 1) * 16;   /* PKCS#7: 1..16 pad bytes */
    uint8_t pad = (uint8_t)(padded - pt_len);
    int ret;

    if (ct_cap < padded) {
        return -1;
    }
    if (pt_len > 0) {
        memcpy(ct, pt, pt_len);
    }
    memset(ct + pt_len, pad, pad);
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        return -1;
    }
    ret = wc_AesSetKey(&aes, key, (word32)key_len, iv, AES_ENCRYPTION);
    if (ret == 0) {
        ret = wc_AesCbcEncrypt(&aes, ct, ct, (word32)padded);   /* in place */
    }
    wc_AesFree(&aes);
    if (ret != 0) {
        return -1;
    }
    *ct_len = padded;
    return 0;
#else
    (void)key;
    (void)key_len;
    (void)iv;
    (void)pt;
    (void)pt_len;
    (void)ct;
    (void)ct_cap;
    (void)ct_len;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

int ref_chacha20_poly1305_encrypt(const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *pt, size_t pt_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *ct, uint8_t tag[16])
{
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    return wc_ChaCha20Poly1305_Encrypt(key, nonce, aad, (word32)aad_len,
                                       pt, (word32)pt_len, ct, tag) == 0
               ? 0 : -1;
#else
    /* A wolfSSL built without ChaCha20 or Poly1305 (the MSYS2 package's
     * configuration is unverified). */
    (void)key;
    (void)nonce;
    (void)pt;
    (void)pt_len;
    (void)aad;
    (void)aad_len;
    (void)ct;
    (void)tag;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

int ref_aes_keywrap(const uint8_t *kek, size_t kek_len,
                    const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len)
{
#ifdef HAVE_AES_KEYWRAP
    /* Returns the wrapped length on success. */
    int ret = wc_AesKeyWrap(kek, (word32)kek_len, in, (word32)in_len,
                            out, (word32)out_cap, NULL);
    if (ret <= 0) {
        return -1;
    }
    *out_len = (size_t)ret;
    return 0;
#else
    /* MSYS2's wolfSSL is built without HAVE_AES_KEYWRAP (wc_AesKeyWrap is not
     * even declared). */
    (void)kek;
    (void)kek_len;
    (void)in;
    (void)in_len;
    (void)out;
    (void)out_cap;
    (void)out_len;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

int ref_random(uint8_t *out, size_t len)
{
    WC_RNG rng;
    int ret;

    if (wc_InitRng(&rng) != 0) {
        return -1;
    }
    ret = wc_RNG_GenerateBlock(&rng, out, (word32)len);
    wc_FreeRng(&rng);
    return ret == 0 ? 0 : -1;
}

int ref_sha3_256(const ref_part *parts, size_t n_parts, uint8_t out[32])
{
#ifdef WOLFSSL_SHA3
    wc_Sha3 sha3;
    size_t i;
    int ret = wc_InitSha3_256(&sha3, NULL, INVALID_DEVID);

    for (i = 0; ret == 0 && i < n_parts; i++) {
        if (parts[i].len > 0) {
            ret = wc_Sha3_256_Update(&sha3, parts[i].data,
                                     (word32)parts[i].len);
        }
    }
    if (ret == 0) {
        ret = wc_Sha3_256_Final(&sha3, out);
    }
    wc_Sha3_256_Free(&sha3);
    return ret == 0 ? 0 : -1;
#else
    (void)parts;
    (void)n_parts;
    (void)out;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

int ref_shake256(const ref_part *parts, size_t n_parts,
                 uint8_t *out, size_t out_len)
{
#if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
    wc_Shake shake;
    size_t i;
    int ret;

    if (out_len == 0) {
        return -1;
    }
    ret = wc_InitShake256(&shake, NULL, INVALID_DEVID);
    for (i = 0; ret == 0 && i < n_parts; i++) {
        if (parts[i].len > 0) {
            ret = wc_Shake256_Update(&shake, parts[i].data,
                                     (word32)parts[i].len);
        }
    }
    if (ret == 0) {
        ret = wc_Shake256_Final(&shake, out, (word32)out_len);
    }
    wc_Shake256_Free(&shake);
    return ret == 0 ? 0 : -1;
#else
    (void)parts;
    (void)n_parts;
    (void)out;
    (void)out_len;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

#ifdef HAVE_CURVE25519
/* out = X25519(priv, u) through the byte-buffer API (no curve25519_key
 * struct crosses the library boundary — the shim's reason, crypto_shim_
 * wolfssl.c); the scalar is clamped first, as RFC 7748 does. */
static int x25519_mult(const uint8_t priv[32], const uint8_t u[32],
                       uint8_t out[32])
{
    uint8_t k[32];
    int ret;

    memcpy(k, priv, 32);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    ret = wc_curve25519_generic(32, out, 32, k, 32, u);
    memset(k, 0, sizeof k);
    return ret == 0 ? 0 : -1;
}
#endif

int ref_x25519_keygen(uint8_t priv[32], uint8_t pub[32])
{
#ifdef HAVE_CURVE25519
    static const uint8_t basepoint[32] = { 9 };

    if (ref_random(priv, 32) != 0) {
        return -1;
    }
    return x25519_mult(priv, basepoint, pub);
#else
    (void)priv;
    (void)pub;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

int ref_x25519(const uint8_t priv[32], const uint8_t peer[32],
               uint8_t out[32])
{
#ifdef HAVE_CURVE25519
    /* wc_curve25519_generic computes a small-order peer's all-zero result
     * without complaint (wolfSSL 5.6.6); refuse it as OpenSSL does. */
    uint8_t acc = 0;
    size_t i;

    if (x25519_mult(priv, peer, out) != 0) {
        return -1;
    }
    for (i = 0; i < 32; i++) {
        acc |= out[i];
    }
    return acc != 0 ? 0 : -1;
#else
    (void)priv;
    (void)peer;
    (void)out;
    return CRYPTO_REF_UNSUPPORTED;
#endif
}

/* ML-KEM and ML-DSA: the deps wolfSSL (5.7.2) and the system ones are built
 * without them — the external cross-checks run on an OpenSSL >= 3.5 build. */
int ref_mlkem_keygen(int set, uint8_t *pub, size_t *pub_len,
                     uint8_t *priv, size_t *priv_len)
{
    (void)set; (void)pub; (void)pub_len; (void)priv; (void)priv_len;
    return CRYPTO_REF_UNSUPPORTED;
}

int ref_mlkem_encaps(int set, const uint8_t *pub, size_t pub_len,
                     uint8_t *ct, size_t *ct_len, uint8_t ss[32])
{
    (void)set; (void)pub; (void)pub_len; (void)ct; (void)ct_len; (void)ss;
    return CRYPTO_REF_UNSUPPORTED;
}

int ref_mlkem_decaps(int set, const uint8_t *priv, size_t priv_len,
                     const uint8_t *ct, size_t ct_len, uint8_t ss[32])
{
    (void)set; (void)priv; (void)priv_len; (void)ct; (void)ct_len; (void)ss;
    return CRYPTO_REF_UNSUPPORTED;
}

int ref_mldsa_keygen(int set, uint8_t *pub, size_t *pub_len,
                     uint8_t *priv, size_t *priv_len)
{
    (void)set; (void)pub; (void)pub_len; (void)priv; (void)priv_len;
    return CRYPTO_REF_UNSUPPORTED;
}

int ref_mldsa_sign(int set, const uint8_t *priv, size_t priv_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   uint8_t *sig, size_t *sig_len)
{
    (void)set; (void)priv; (void)priv_len; (void)msg; (void)msg_len;
    (void)ctx; (void)ctx_len; (void)sig; (void)sig_len;
    return CRYPTO_REF_UNSUPPORTED;
}

int ref_mldsa_verify(int set, const uint8_t *pub, size_t pub_len,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sig, size_t sig_len)
{
    (void)set; (void)pub; (void)pub_len; (void)msg; (void)msg_len;
    (void)ctx; (void)ctx_len; (void)sig; (void)sig_len;
    return CRYPTO_REF_UNSUPPORTED;
}

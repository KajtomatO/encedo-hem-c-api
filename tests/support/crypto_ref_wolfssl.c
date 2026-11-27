/*
 * crypto_ref_wolfssl.c — crypto_ref.h on wolfCrypt (EHEM_CRYPTO_BACKEND=wolfssl).
 *
 * supports: REQ-BUILD-007
 */
#include "crypto_ref.h"

#include <string.h>

#include <wolfssl/options.h>            /* build config — must precede wolfcrypt */
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/kdf.h>
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#endif

const char *ref_backend(void)
{
    return "wolfSSL";
}

int ref_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
    return wc_Sha256Hash(in, (word32)len, out) == 0 ? 0 : -1;
}

int ref_hkdf(ref_hash h, const uint8_t *ikm, size_t ikm_len,
             const uint8_t *salt, size_t salt_len,
             const uint8_t *info, size_t info_len,
             uint8_t *out, size_t out_len)
{
    int type;

    switch (h) {
    case REF_SHA256:
        type = WC_SHA256;
        break;
    case REF_SHA384:
#ifdef WOLFSSL_SHA384
        type = WC_SHA384;
        break;
#else
        return CRYPTO_REF_UNSUPPORTED;
#endif
    case REF_SHA512:
#ifdef WOLFSSL_SHA512
        type = WC_SHA512;
        break;
#else
        return CRYPTO_REF_UNSUPPORTED;
#endif
    default:
        return -1;
    }
    return wc_HKDF(type, ikm, (word32)ikm_len, salt, (word32)salt_len,
                   info, (word32)info_len, out, (word32)out_len) == 0 ? 0 : -1;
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

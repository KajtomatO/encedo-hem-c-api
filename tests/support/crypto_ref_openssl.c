/*
 * crypto_ref_openssl.c — crypto_ref.h on OpenSSL 3 (EHEM_CRYPTO_BACKEND=openssl).
 *
 * supports: REQ-BUILD-007
 */
#include "crypto_ref.h"

#include <limits.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

const char *ref_backend(void)
{
    return "OpenSSL";
}

int ref_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
    unsigned int n = 0;
    return (EVP_Digest(in, len, out, &n, EVP_sha256(), NULL) == 1 && n == 32)
               ? 0 : -1;
}

int ref_hkdf(ref_hash h, const uint8_t *ikm, size_t ikm_len,
             const uint8_t *salt, size_t salt_len,
             const uint8_t *info, size_t info_len,
             uint8_t *out, size_t out_len)
{
    const char *digest;
    EVP_KDF *kdf;
    EVP_KDF_CTX *ctx;
    OSSL_PARAM params[5];
    size_t n = 0;
    int ret = -1;

    switch (h) {
    case REF_SHA256: digest = "SHA256"; break;
    case REF_SHA384: digest = "SHA384"; break;
    case REF_SHA512: digest = "SHA512"; break;
    default:         return -1;
    }
    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    ctx = (kdf != NULL) ? EVP_KDF_CTX_new(kdf) : NULL;

    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                                   (char *)digest, 0);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                                    (void *)ikm, ikm_len);
    if (salt != NULL && salt_len > 0) {   /* absent = HashLen zeros */
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                                        (void *)salt, salt_len);
    }
    if (info != NULL && info_len > 0) {
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                                        (void *)info, info_len);
    }
    params[n] = OSSL_PARAM_construct_end();
    if (ctx != NULL && EVP_KDF_derive(ctx, out, out_len, params) == 1) {
        ret = 0;
    }
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ret;
}

int ref_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *out, size_t out_len)
{
    return ref_hkdf(REF_SHA256, ikm, ikm_len, salt, salt_len, info, info_len,
                    out, out_len);
}

static const EVP_CIPHER *gcm_for(size_t key_len)
{
    switch (key_len) {
    case 16: return EVP_aes_128_gcm();
    case 24: return EVP_aes_192_gcm();
    case 32: return EVP_aes_256_gcm();
    default: return NULL;
    }
}

int ref_aes_gcm_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t *iv, size_t iv_len,
                        const uint8_t *pt, size_t pt_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *ct, uint8_t *tag, size_t tag_len)
{
    const EVP_CIPHER *cipher = gcm_for(key_len);
    EVP_CIPHER_CTX *ctx;
    int n = 0;
    int ret = -1;

    if (cipher == NULL || iv_len > INT_MAX || pt_len > INT_MAX ||
        aad_len > INT_MAX || tag_len > 16) {
        return -1;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx != NULL &&
        EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
        (aad_len == 0 ||
         EVP_EncryptUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1) &&
        EVP_EncryptUpdate(ctx, ct, &n, pt, (int)pt_len) == 1 &&
        EVP_EncryptFinal_ex(ctx, ct + n, &n) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)tag_len, tag) == 1) {
        ret = 0;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static const EVP_CIPHER *cbc_for(size_t key_len)
{
    switch (key_len) {
    case 16: return EVP_aes_128_cbc();
    case 24: return EVP_aes_192_cbc();
    case 32: return EVP_aes_256_cbc();
    default: return NULL;
    }
}

int ref_aes_cbc_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t iv[16],
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct, size_t ct_cap, size_t *ct_len)
{
    const EVP_CIPHER *cipher = cbc_for(key_len);
    size_t padded = (pt_len / 16 + 1) * 16;   /* PKCS#7: 1..16 pad bytes */
    EVP_CIPHER_CTX *ctx;
    int n = 0;
    int fin = 0;
    int ret = -1;

    if (cipher == NULL || pt_len > INT_MAX - 16 || ct_cap < padded) {
        return -1;
    }
    ctx = EVP_CIPHER_CTX_new();
    /* EVP's default padding is PKCS#7. */
    if (ctx != NULL &&
        EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) == 1 &&
        EVP_EncryptUpdate(ctx, ct, &n, pt, (int)pt_len) == 1 &&
        EVP_EncryptFinal_ex(ctx, ct + n, &fin) == 1 &&
        (size_t)n + (size_t)fin == padded) {
        *ct_len = padded;
        ret = 0;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

int ref_chacha20_poly1305_encrypt(const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *pt, size_t pt_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *ct, uint8_t tag[16])
{
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    const EVP_CIPHER *cipher = EVP_chacha20_poly1305();
    EVP_CIPHER_CTX *ctx;
    int n = 0;
    int ret = -1;

    if (cipher == NULL || pt_len > INT_MAX || aad_len > INT_MAX) {
        return -1;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx != NULL &&
        EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
        (aad_len == 0 ||
         EVP_EncryptUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1) &&
        EVP_EncryptUpdate(ctx, ct, &n, pt, (int)pt_len) == 1 &&
        EVP_EncryptFinal_ex(ctx, ct + n, &n) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1) {
        ret = 0;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ret;
#else
    /* An OpenSSL configured without ChaCha20 or Poly1305. */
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

static const EVP_CIPHER *wrap_for(size_t kek_len)
{
    switch (kek_len) {
    case 16: return EVP_aes_128_wrap();
    case 24: return EVP_aes_192_wrap();
    case 32: return EVP_aes_256_wrap();
    default: return NULL;
    }
}

int ref_aes_keywrap(const uint8_t *kek, size_t kek_len,
                    const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len)
{
    const EVP_CIPHER *cipher = wrap_for(kek_len);
    EVP_CIPHER_CTX *ctx;
    int n = 0;
    int fin = 0;
    int ret = -1;

    if (cipher == NULL || in_len > INT_MAX - 8 || out_cap < in_len + 8) {
        return -1;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx != NULL) {
        /* The wrap modes refuse to run without this flag. */
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        if (EVP_EncryptInit_ex(ctx, cipher, NULL, kek, NULL) == 1 &&
            EVP_EncryptUpdate(ctx, out, &n, in, (int)in_len) == 1 &&
            EVP_EncryptFinal_ex(ctx, out + n, &fin) == 1) {
            *out_len = (size_t)n + (size_t)fin;
            ret = 0;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

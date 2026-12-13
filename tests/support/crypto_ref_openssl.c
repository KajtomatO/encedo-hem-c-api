/*
 * crypto_ref_openssl.c — crypto_ref.h on OpenSSL 3 (EHEM_CRYPTO_BACKEND=openssl).
 *
 * supports: REQ-BUILD-007, REQ-OPS-011, REQ-OPS-012 (ref_hmac, the KBKDF
 *           cross-check), REQ-OPS-015, REQ-OPS-016 (EC / X448 agreements,
 *           the AEAD opens)
 */
#include "crypto_ref.h"

#include <limits.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/kdf.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/rand.h>

/* ML-KEM and ML-DSA are in OpenSSL from 3.5 on; an older library (the dev
 * host's 3.0.13) reports CRYPTO_REF_UNSUPPORTED for them. */
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#define REF_HAVE_PQC 1
#else
#define REF_HAVE_PQC 0
#endif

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

int ref_sha384(const uint8_t *in, size_t len, uint8_t out[48])
{
    unsigned int n = 0;
    return (EVP_Digest(in, len, out, &n, EVP_sha384(), NULL) == 1 && n == 48)
               ? 0 : -1;
}

int ref_sha1(const uint8_t *in, size_t len, uint8_t out[20])
{
    unsigned int n = 0;
    return (EVP_Digest(in, len, out, &n, EVP_sha1(), NULL) == 1 && n == 20)
               ? 0 : -1;
}

/* The OpenSSL digest name of `h`, or NULL for an unknown value. */
static const char *digest_of(ref_hash h)
{
    switch (h) {
    case REF_SHA1:   return "SHA1";
    case REF_SHA256: return "SHA256";
    case REF_SHA384: return "SHA384";
    case REF_SHA512: return "SHA512";
    default:         return NULL;
    }
}

int ref_hkdf(ref_hash h, const uint8_t *ikm, size_t ikm_len,
             const uint8_t *salt, size_t salt_len,
             const uint8_t *info, size_t info_len,
             uint8_t *out, size_t out_len)
{
    const char *digest = digest_of(h);
    EVP_KDF *kdf;
    EVP_KDF_CTX *ctx;
    OSSL_PARAM params[5];
    size_t n = 0;
    int ret = -1;

    if (digest == NULL) {
        return -1;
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

int ref_hmac(ref_hash h, const uint8_t *key, size_t key_len,
             const uint8_t *msg, size_t msg_len, uint8_t *out)
{
    const char *digest = digest_of(h);
    size_t want = ref_hash_len(h);
    EVP_MAC *mac;
    EVP_MAC_CTX *ctx;
    OSSL_PARAM params[2];
    size_t outl = 0;
    int ret = -1;

    if (digest == NULL || want == 0) {
        return -1;
    }
    mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    ctx = (mac != NULL) ? EVP_MAC_CTX_new(mac) : NULL;
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                 (char *)digest, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx != NULL && EVP_MAC_init(ctx, key, key_len, params) == 1 &&
        (msg_len == 0 || EVP_MAC_update(ctx, msg, msg_len) == 1) &&
        EVP_MAC_final(ctx, out, &outl, want) == 1 && outl == want) {
        ret = 0;
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ret;
}

/* OpenSSL's KBKDF in counter mode: K(i) = HMAC(key, [i]32 ‖ Label ‖ 0x00 ‖
 * Context ‖ [L]32) — the "salt" parameter is the Label, "info" the Context,
 * the separator and L on by default (OpenSSL's EVP_KDF-KB). */
int ref_kbkdf_counter_hmac(ref_hash h, const uint8_t *key, size_t key_len,
                           const uint8_t *label, size_t label_len,
                           const uint8_t *context, size_t context_len,
                           uint8_t *out, size_t out_len)
{
    const char *digest = digest_of(h);
    EVP_KDF *kdf;
    EVP_KDF_CTX *ctx;
    OSSL_PARAM params[7];
    size_t n = 0;
    int ret = -1;

    if (digest == NULL) {
        return -1;
    }
    kdf = EVP_KDF_fetch(NULL, "KBKDF", NULL);
    ctx = (kdf != NULL) ? EVP_KDF_CTX_new(kdf) : NULL;
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE,
                                                   (char *)"counter", 0);
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC,
                                                   (char *)"HMAC", 0);
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                                   (char *)digest, 0);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                                    (void *)key, key_len);
    if (label != NULL && label_len > 0) {
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                                        (void *)label,
                                                        label_len);
    }
    if (context != NULL && context_len > 0) {
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                                        (void *)context,
                                                        context_len);
    }
    params[n] = OSSL_PARAM_construct_end();
    if (ctx != NULL && EVP_KDF_derive(ctx, out, out_len, params) == 1) {
        ret = 0;
    }
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ret;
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

int ref_aes_gcm_decrypt(const uint8_t *key, size_t key_len,
                        const uint8_t *iv, size_t iv_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *tag, size_t tag_len, uint8_t *pt)
{
    const EVP_CIPHER *cipher = gcm_for(key_len);
    EVP_CIPHER_CTX *ctx;
    int n = 0;
    int ret = -1;

    if (cipher == NULL || iv_len > INT_MAX || ct_len > INT_MAX ||
        aad_len > INT_MAX || tag_len == 0 || tag_len > 16) {
        return -1;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx != NULL &&
        EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
        (aad_len == 0 ||
         EVP_DecryptUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1) &&
        EVP_DecryptUpdate(ctx, pt, &n, ct, (int)ct_len) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tag_len,
                            (void *)tag) == 1) {
        /* Final verifies the tag. */
        ret = (EVP_DecryptFinal_ex(ctx, pt + n, &n) == 1) ? 0
                                                          : CRYPTO_REF_INVALID;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ret != 0 && ct_len > 0) {
        memset(pt, 0, ct_len);
    }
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

int ref_chacha20_poly1305_decrypt(const uint8_t key[32],
                                  const uint8_t nonce[12],
                                  const uint8_t *ct, size_t ct_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t tag[16], uint8_t *pt)
{
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    const EVP_CIPHER *cipher = EVP_chacha20_poly1305();
    EVP_CIPHER_CTX *ctx;
    int n = 0;
    int ret = -1;

    if (cipher == NULL || ct_len > INT_MAX || aad_len > INT_MAX) {
        return -1;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx != NULL &&
        EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
        (aad_len == 0 ||
         EVP_DecryptUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1) &&
        EVP_DecryptUpdate(ctx, pt, &n, ct, (int)ct_len) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                            (void *)tag) == 1) {
        ret = (EVP_DecryptFinal_ex(ctx, pt + n, &n) == 1) ? 0
                                                          : CRYPTO_REF_INVALID;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ret != 0 && ct_len > 0) {
        memset(pt, 0, ct_len);
    }
    return ret;
#else
    (void)key;
    (void)nonce;
    (void)ct;
    (void)ct_len;
    (void)aad;
    (void)aad_len;
    (void)tag;
    (void)pt;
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

int ref_random(uint8_t *out, size_t len)
{
    if (len > INT_MAX) {
        return -1;
    }
    return RAND_bytes(out, (int)len) == 1 ? 0 : -1;
}

/* One digest over the parts; `out_len` 0 = the fixed-size digest, else the
 * XOF output length. */
static int digest_parts(const EVP_MD *md, const ref_part *parts,
                        size_t n_parts, uint8_t *out, size_t out_len)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t i;
    int ok = (md != NULL && ctx != NULL &&
              EVP_DigestInit_ex(ctx, md, NULL) == 1);

    for (i = 0; ok && i < n_parts; i++) {
        if (parts[i].len > 0 &&
            EVP_DigestUpdate(ctx, parts[i].data, parts[i].len) != 1) {
            ok = 0;
        }
    }
    if (ok) {
        ok = (out_len == 0) ? (EVP_DigestFinal_ex(ctx, out, NULL) == 1)
                            : (EVP_DigestFinalXOF(ctx, out, out_len) == 1);
    }
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

int ref_sha3_256(const ref_part *parts, size_t n_parts, uint8_t out[32])
{
    return digest_parts(EVP_sha3_256(), parts, n_parts, out, 0);
}

int ref_shake256(const ref_part *parts, size_t n_parts,
                 uint8_t *out, size_t out_len)
{
    if (out_len == 0) {
        return -1;
    }
    return digest_parts(EVP_shake256(), parts, n_parts, out, out_len);
}

int ref_x25519_keygen(uint8_t priv[32], uint8_t pub[32])
{
    EVP_PKEY *pk;
    size_t len = 32;
    int ret = -1;

    if (ref_random(priv, 32) != 0) {
        return -1;
    }
    pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    if (pk != NULL && EVP_PKEY_get_raw_public_key(pk, pub, &len) == 1 &&
        len == 32) {
        ret = 0;
    }
    EVP_PKEY_free(pk);
    return ret;
}

int ref_x25519(const uint8_t priv[32], const uint8_t peer[32],
               uint8_t out[32])
{
    EVP_PKEY *mine = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                                  priv, 32);
    EVP_PKEY *other = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                  peer, 32);
    EVP_PKEY_CTX *ctx = (mine != NULL) ? EVP_PKEY_CTX_new(mine, NULL) : NULL;
    size_t len = 32;
    int ret = -1;

    /* OpenSSL refuses an all-zero result (a small-order peer). */
    if (ctx != NULL && other != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
        EVP_PKEY_derive_set_peer(ctx, other) == 1 &&
        EVP_PKEY_derive(ctx, out, &len) == 1 && len == 32) {
        ret = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(other);
    EVP_PKEY_free(mine);
    return ret;
}

int ref_x448_keygen(uint8_t priv[56], uint8_t pub[56])
{
    EVP_PKEY *pk;
    size_t len = 56;
    int ret = -1;

    if (ref_random(priv, 56) != 0) {
        return -1;
    }
    pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL, priv, 56);
    if (pk != NULL && EVP_PKEY_get_raw_public_key(pk, pub, &len) == 1 &&
        len == 56) {
        ret = 0;
    }
    EVP_PKEY_free(pk);
    return ret;
}

int ref_x448(const uint8_t priv[56], const uint8_t peer[56], uint8_t out[56])
{
    EVP_PKEY *mine = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL,
                                                  priv, 56);
    EVP_PKEY *other = EVP_PKEY_new_raw_public_key(EVP_PKEY_X448, NULL,
                                                  peer, 56);
    EVP_PKEY_CTX *ctx = (mine != NULL) ? EVP_PKEY_CTX_new(mine, NULL) : NULL;
    size_t len = 56;
    int ret = -1;

    /* OpenSSL refuses an all-zero result (a small-order peer). */
    if (ctx != NULL && other != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
        EVP_PKEY_derive_set_peer(ctx, other) == 1 &&
        EVP_PKEY_derive(ctx, out, &len) == 1 && len == 56) {
        ret = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(other);
    EVP_PKEY_free(mine);
    return ret;
}

/* The OpenSSL curve of `bits` and its field size in bytes (0: unknown). */
static int ec_nid(int bits, size_t *field)
{
    switch (bits) {
    case 256: *field = 32; return NID_X9_62_prime256v1;
    case 384: *field = 48; return NID_secp384r1;
    case 521: *field = 66; return NID_secp521r1;
    default:  *field = 0;  return 0;
    }
}

/* Parse a SEC1 point of the curve (either form) that is on the curve and not
 * the point at infinity; NULL otherwise. */
static EC_POINT *ec_point_in(const EC_GROUP *g, const uint8_t *in,
                             size_t in_len, BN_CTX *bc)
{
    EC_POINT *p = EC_POINT_new(g);
    if (p != NULL &&
        (EC_POINT_oct2point(g, p, in, in_len, bc) != 1 ||
         EC_POINT_is_at_infinity(g, p) == 1 ||
         EC_POINT_is_on_curve(g, p, bc) != 1)) {
        EC_POINT_free(p);
        p = NULL;
    }
    return p;
}

int ref_ec_keygen(int bits, uint8_t *priv, size_t *priv_len,
                  uint8_t *pub, size_t *pub_len)
{
    size_t field = 0;
    int nid = ec_nid(bits, &field);
    const char *name = (bits == 256) ? "P-256"
                       : (bits == 384) ? "P-384" : "P-521";
    EVP_PKEY *pk;
    BIGNUM *d = NULL;
    uint8_t raw[REF_EC_PUB_MAX];
    size_t rl = 0;
    int ret = -1;

    if (nid == 0) {
        return -1;
    }
    pk = EVP_PKEY_Q_keygen(NULL, NULL, "EC", name);
    if (pk != NULL &&
        EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1 &&
        BN_bn2binpad(d, priv, (int)field) == (int)field &&
        EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, raw,
                                        sizeof raw, &rl) == 1 &&
        ref_ec_decompress(bits, raw, rl, pub, pub_len) == 0) {
        *priv_len = field;
        ret = 0;
    }
    BN_clear_free(d);
    EVP_PKEY_free(pk);
    return ret;
}

int ref_ec_dh(int bits, const uint8_t *priv, size_t priv_len,
              const uint8_t *peer, size_t peer_len,
              uint8_t *z, size_t *z_len)
{
    size_t field = 0;
    int nid = ec_nid(bits, &field);
    EC_GROUP *g = (nid != 0) ? EC_GROUP_new_by_curve_name(nid) : NULL;
    BN_CTX *bc = BN_CTX_new();
    EC_POINT *p = (g != NULL && bc != NULL)
                      ? ec_point_in(g, peer, peer_len, bc) : NULL;
    EC_POINT *r = (g != NULL) ? EC_POINT_new(g) : NULL;
    BIGNUM *d = (priv_len > 0 && priv_len <= REF_EC_PRIV_MAX)
                    ? BN_bin2bn(priv, (int)priv_len, NULL) : NULL;
    BIGNUM *x = BN_new();
    int ret = -1;

    if (p != NULL && r != NULL && d != NULL && x != NULL &&
        EC_POINT_mul(g, r, NULL, p, d, bc) == 1 &&
        EC_POINT_is_at_infinity(g, r) != 1 &&
        EC_POINT_get_affine_coordinates(g, r, x, NULL, bc) == 1 &&
        BN_bn2binpad(x, z, (int)field) == (int)field) {
        *z_len = field;
        ret = 0;
    }
    BN_free(x);
    BN_clear_free(d);
    EC_POINT_clear_free(r);
    EC_POINT_free(p);
    BN_CTX_free(bc);
    EC_GROUP_free(g);
    return ret;
}

int ref_ec_decompress(int bits, const uint8_t *in, size_t in_len,
                      uint8_t *out, size_t *out_len)
{
    size_t field = 0;
    int nid = ec_nid(bits, &field);
    EC_GROUP *g = (nid != 0) ? EC_GROUP_new_by_curve_name(nid) : NULL;
    BN_CTX *bc = BN_CTX_new();
    EC_POINT *p = (g != NULL && bc != NULL) ? ec_point_in(g, in, in_len, bc)
                                            : NULL;
    size_t n;
    int ret = -1;

    if (p != NULL) {
        n = EC_POINT_point2oct(g, p, POINT_CONVERSION_UNCOMPRESSED, out,
                               REF_EC_PUB_MAX, bc);
        if (n == 2 * field + 1) {
            *out_len = n;
            ret = 0;
        }
    }
    EC_POINT_free(p);
    BN_CTX_free(bc);
    EC_GROUP_free(g);
    return ret;
}

#if REF_HAVE_PQC

static const char *mlkem_name(int set)
{
    switch (set) {
    case 512:  return "ML-KEM-512";
    case 768:  return "ML-KEM-768";
    case 1024: return "ML-KEM-1024";
    default:   return NULL;
    }
}

static const char *mldsa_name(int set)
{
    switch (set) {
    case 44: return "ML-DSA-44";
    case 65: return "ML-DSA-65";
    case 87: return "ML-DSA-87";
    default: return NULL;
    }
}

/* A fresh key pair of the named type; its raw public and private keys. */
static int pqc_keygen(const char *name, uint8_t *pub, size_t pub_cap,
                      size_t *pub_len, uint8_t *priv, size_t priv_cap,
                      size_t *priv_len)
{
    EVP_PKEY *pk = (name != NULL) ? EVP_PKEY_Q_keygen(NULL, NULL, name)
                                  : NULL;
    size_t pl = pub_cap, sl = priv_cap;
    int ret = -1;

    if (pk != NULL && EVP_PKEY_get_raw_public_key(pk, pub, &pl) == 1 &&
        EVP_PKEY_get_raw_private_key(pk, priv, &sl) == 1) {
        *pub_len = pl;
        *priv_len = sl;
        ret = 0;
    }
    EVP_PKEY_free(pk);
    return ret;
}

int ref_mlkem_keygen(int set, uint8_t *pub, size_t *pub_len,
                     uint8_t *priv, size_t *priv_len)
{
    return pqc_keygen(mlkem_name(set), pub, REF_MLKEM_PUB_MAX, pub_len,
                      priv, REF_MLKEM_PRIV_MAX, priv_len);
}

int ref_mlkem_encaps(int set, const uint8_t *pub, size_t pub_len,
                     uint8_t *ct, size_t *ct_len, uint8_t ss[32])
{
    const char *name = mlkem_name(set);
    EVP_PKEY *pk = (name != NULL)
        ? EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pub, pub_len)
        : NULL;
    EVP_PKEY_CTX *ctx = (pk != NULL) ? EVP_PKEY_CTX_new_from_pkey(NULL, pk,
                                                                  NULL)
                                     : NULL;
    size_t cl = REF_MLKEM_CT_MAX, sl = 32;
    int ret = -1;

    if (ctx != NULL && EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
        EVP_PKEY_encapsulate(ctx, ct, &cl, ss, &sl) == 1 && sl == 32) {
        *ct_len = cl;
        ret = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return ret;
}

int ref_mlkem_decaps(int set, const uint8_t *priv, size_t priv_len,
                     const uint8_t *ct, size_t ct_len, uint8_t ss[32])
{
    const char *name = mlkem_name(set);
    EVP_PKEY *pk = (name != NULL)
        ? EVP_PKEY_new_raw_private_key_ex(NULL, name, NULL, priv, priv_len)
        : NULL;
    EVP_PKEY_CTX *ctx = (pk != NULL) ? EVP_PKEY_CTX_new_from_pkey(NULL, pk,
                                                                  NULL)
                                     : NULL;
    size_t sl = 32;
    int ret = -1;

    if (ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
        EVP_PKEY_decapsulate(ctx, ss, &sl, ct, ct_len) == 1 && sl == 32) {
        ret = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return ret;
}

int ref_mldsa_keygen(int set, uint8_t *pub, size_t *pub_len,
                     uint8_t *priv, size_t *priv_len)
{
    return pqc_keygen(mldsa_name(set), pub, REF_MLDSA_PUB_MAX, pub_len,
                      priv, REF_MLDSA_PRIV_MAX, priv_len);
}

/* An ML-DSA sign / verify context of the pure message interface with the
 * FIPS 204 context string (none when ctx_len is 0). */
static EVP_PKEY_CTX *mldsa_ctx(const char *name, EVP_PKEY *pk, int sign,
                               const uint8_t *ctx, size_t ctx_len)
{
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, name, NULL);
    EVP_PKEY_CTX *c = (alg != NULL) ? EVP_PKEY_CTX_new_from_pkey(NULL, pk,
                                                                 NULL)
                                    : NULL;
    OSSL_PARAM params[2];
    int ok;

    params[0] = OSSL_PARAM_construct_end();
    if (ctx_len > 0) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctx_len);
        params[1] = OSSL_PARAM_construct_end();
    }
    ok = (c != NULL) &&
         ((sign ? EVP_PKEY_sign_message_init(c, alg, params)
                : EVP_PKEY_verify_message_init(c, alg, params)) == 1);
    EVP_SIGNATURE_free(alg);
    if (!ok) {
        EVP_PKEY_CTX_free(c);
        return NULL;
    }
    return c;
}

int ref_mldsa_sign(int set, const uint8_t *priv, size_t priv_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   uint8_t *sig, size_t *sig_len)
{
    const char *name = mldsa_name(set);
    EVP_PKEY *pk = (name != NULL)
        ? EVP_PKEY_new_raw_private_key_ex(NULL, name, NULL, priv, priv_len)
        : NULL;
    EVP_PKEY_CTX *c = (pk != NULL) ? mldsa_ctx(name, pk, 1, ctx, ctx_len)
                                   : NULL;
    size_t sl = REF_MLDSA_SIG_MAX;
    int ret = -1;

    if (c != NULL && EVP_PKEY_sign(c, sig, &sl, msg, msg_len) == 1) {
        *sig_len = sl;
        ret = 0;
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(pk);
    return ret;
}

int ref_mldsa_verify(int set, const uint8_t *pub, size_t pub_len,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sig, size_t sig_len)
{
    const char *name = mldsa_name(set);
    EVP_PKEY *pk = (name != NULL)
        ? EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pub, pub_len)
        : NULL;
    EVP_PKEY_CTX *c = (pk != NULL) ? mldsa_ctx(name, pk, 0, ctx, ctx_len)
                                   : NULL;
    int ret = -1;

    if (c != NULL) {
        int r = EVP_PKEY_verify(c, sig, sig_len, msg, msg_len);
        ret = (r == 1) ? 0 : (r == 0) ? CRYPTO_REF_INVALID : -1;
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(pk);
    return ret;
}

#else /* OpenSSL < 3.5: no ML-KEM / ML-DSA */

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

#endif /* REF_HAVE_PQC */

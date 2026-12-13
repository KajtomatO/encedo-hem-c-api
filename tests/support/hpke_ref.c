/*
 * hpke_ref.c — RFC 9180 HPKE (Base mode) on the crypto_ref primitives, with
 * no crypto library header (hpke_ref.h has the contract). Written from the
 * RFC text, not from the firmware: the device's hem_hpke.c is what this
 * checks.
 *
 * supports: REQ-OPS-015, REQ-OPS-016
 */
#include "hpke_ref.h"

#include <stdlib.h>
#include <string.h>

/* "HPKE-v1", the version label of every labeled call (RFC 9180 §4). */
static const uint8_t HPKE_V1[7] = { 'H', 'P', 'K', 'E', '-', 'v', '1' };

typedef enum kem_kind { K_NIST, K_X25519, K_X448, K_MLKEM, K_XWING } kem_kind;

typedef struct kem_info {
    uint16_t id;
    kem_kind kind;
    ref_hash hash;      /* DHKEM: the KEM's KDF (ExtractAndExpand) */
    size_t   nsecret, nenc, npk;
    int      param;     /* NIST: 256 / 384 / 521; ML-KEM: 512 / 768 / 1024 */
} kem_info;

/* RFC 9180 §7.1 Table 2; draft-connolly-cfrg-hpke-mlkem; the X-Wing draft. */
static const kem_info KEMS[] = {
    { REF_HPKE_KEM_P256,      K_NIST,   REF_SHA256, 32, 65,   65,   256 },
    { REF_HPKE_KEM_P384,      K_NIST,   REF_SHA384, 48, 97,   97,   384 },
    { REF_HPKE_KEM_P521,      K_NIST,   REF_SHA512, 64, 133,  133,  521 },
    { REF_HPKE_KEM_X25519,    K_X25519, REF_SHA256, 32, 32,   32,   0 },
    { REF_HPKE_KEM_X448,      K_X448,   REF_SHA512, 64, 56,   56,   0 },
    { REF_HPKE_KEM_MLKEM512,  K_MLKEM,  REF_SHA256, 32, 768,  800,  512 },
    { REF_HPKE_KEM_MLKEM768,  K_MLKEM,  REF_SHA256, 32, 1088, 1184, 768 },
    { REF_HPKE_KEM_MLKEM1024, K_MLKEM,  REF_SHA256, 32, 1568, 1568, 1024 },
    { REF_HPKE_KEM_XWING,     K_XWING,  REF_SHA256, 32, 1120, 1216, 0 },
};

static const kem_info *kem_get(uint16_t id)
{
    size_t i;
    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++) {
        if (KEMS[i].id == id) {
            return &KEMS[i];
        }
    }
    return NULL;
}

/* The KDF hash of a kdf id (RFC 9180 §7.2); 0 = unknown (*ok false). */
static ref_hash kdf_hash(uint16_t kdf, int *ok)
{
    *ok = 1;
    switch (kdf) {
    case REF_HPKE_KDF_SHA256: return REF_SHA256;
    case REF_HPKE_KDF_SHA384: return REF_SHA384;
    case REF_HPKE_KDF_SHA512: return REF_SHA512;
    default: *ok = 0; return REF_SHA256;
    }
}

/* Nk of an AEAD id (RFC 9180 §7.3), 0 = unknown. */
static size_t aead_nk(uint16_t aead)
{
    switch (aead) {
    case REF_HPKE_AEAD_AES128GCM: return 16;
    case REF_HPKE_AEAD_AES256GCM: return 32;
    case REF_HPKE_AEAD_CHACHA20:  return 32;
    default: return 0;
    }
}

size_t ref_hpke_kem_nenc(uint16_t kem)
{
    const kem_info *k = kem_get(kem);
    return (k != NULL) ? k->nenc : 0;
}

size_t ref_hpke_kem_npk(uint16_t kem)
{
    const kem_info *k = kem_get(kem);
    return (k != NULL) ? k->npk : 0;
}

size_t ref_hpke_kem_nsecret(uint16_t kem)
{
    const kem_info *k = kem_get(kem);
    return (k != NULL) ? k->nsecret : 0;
}

/* Append `n` bytes at *p (a NULL `src` only with n 0). */
static void put(uint8_t **p, const void *src, size_t n)
{
    if (n > 0) {
        memcpy(*p, src, n);
        *p += n;
    }
}

static void wipe_free(uint8_t *buf, size_t n)
{
    if (buf != NULL) {
        memset(buf, 0, n);
        free(buf);
    }
}

int ref_hpke_labeled_extract(ref_hash h, const uint8_t *suite_id,
                             size_t suite_id_len,
                             const uint8_t *salt, size_t salt_len,
                             const char *label,
                             const uint8_t *ikm, size_t ikm_len,
                             uint8_t *prk)
{
    static const uint8_t zeros[REF_HPKE_NH_MAX] = { 0 };
    size_t nh = ref_hash_len(h);
    size_t label_len = strlen(label);
    size_t n = sizeof HPKE_V1 + suite_id_len + label_len + ikm_len;
    uint8_t *msg, *p;
    int ret;

    if (nh == 0 || nh > REF_HPKE_NH_MAX) {
        return -1;
    }
    msg = malloc(n);
    if (msg == NULL) {
        return -1;
    }
    p = msg;
    put(&p, HPKE_V1, sizeof HPKE_V1);
    put(&p, suite_id, suite_id_len);
    put(&p, label, label_len);
    put(&p, ikm, ikm_len);
    /* HKDF-Extract(salt, IKM) = HMAC-Hash(salt, IKM); no salt = Nh zeros
     * (RFC 5869 §2.2). */
    if (salt == NULL || salt_len == 0) {
        ret = ref_hmac(h, zeros, nh, msg, n, prk);
    } else {
        ret = ref_hmac(h, salt, salt_len, msg, n, prk);
    }
    wipe_free(msg, n);
    return ret;
}

int ref_hpke_labeled_expand(ref_hash h, const uint8_t *prk,
                            const uint8_t *suite_id, size_t suite_id_len,
                            const char *label,
                            const uint8_t *info, size_t info_len,
                            uint8_t *out, size_t L)
{
    size_t nh = ref_hash_len(h);
    size_t label_len = strlen(label);
    size_t info2_len = 2 + sizeof HPKE_V1 + suite_id_len + label_len +
                       info_len;
    size_t cap = REF_HPKE_NH_MAX + info2_len + 1;
    uint8_t t[REF_HPKE_NH_MAX];
    uint8_t *buf, *p;
    size_t done = 0, t_len = 0;
    unsigned i;
    int ret = 0;

    if (nh == 0 || nh > REF_HPKE_NH_MAX || L == 0 || L > 255 * nh ||
        L > 0xFFFFu) {
        return -1;
    }
    buf = malloc(cap);
    if (buf == NULL) {
        return -1;
    }
    /* HKDF-Expand (RFC 5869 §2.3): T(i) = HMAC-Hash(PRK, T(i-1) ‖ info ‖
     * i), with the labeled info I2OSP(L, 2) ‖ "HPKE-v1" ‖ suite_id ‖ label
     * ‖ info. */
    for (i = 1; ret == 0 && done < L; i++) {
        size_t take;
        p = buf;
        put(&p, t, t_len);
        *p++ = (uint8_t)(L >> 8);
        *p++ = (uint8_t)L;
        put(&p, HPKE_V1, sizeof HPKE_V1);
        put(&p, suite_id, suite_id_len);
        put(&p, label, label_len);
        put(&p, info, info_len);
        *p++ = (uint8_t)i;
        ret = ref_hmac(h, prk, nh, buf, (size_t)(p - buf), t);
        if (ret == 0) {
            t_len = nh;
            take = (L - done < nh) ? L - done : nh;
            memcpy(out + done, t, take);
            done += take;
        }
    }
    memset(t, 0, sizeof t);
    wipe_free(buf, cap);
    if (ret != 0) {
        memset(out, 0, L);
    }
    return ret;
}

int ref_hpke_dhkem_ss(uint16_t kem, const uint8_t *dh, size_t dh_len,
                      const uint8_t *enc, size_t enc_len,
                      const uint8_t *pkrm, size_t pkrm_len, uint8_t *ss)
{
    const kem_info *k = kem_get(kem);
    uint8_t sid[5];
    uint8_t prk[REF_HPKE_NH_MAX];
    uint8_t *ctx, *p;
    size_t ctx_len = enc_len + pkrm_len;
    int ret;

    if (k == NULL || k->kind == K_MLKEM || k->kind == K_XWING) {
        return -1;
    }
    /* suite_id = "KEM" ‖ I2OSP(kem_id, 2) (RFC 9180 §4.1). */
    sid[0] = 'K';
    sid[1] = 'E';
    sid[2] = 'M';
    sid[3] = (uint8_t)(kem >> 8);
    sid[4] = (uint8_t)kem;
    ctx = malloc(ctx_len);
    if (ctx == NULL) {
        return -1;
    }
    p = ctx;
    put(&p, enc, enc_len);
    put(&p, pkrm, pkrm_len);
    ret = ref_hpke_labeled_extract(k->hash, sid, sizeof sid, NULL, 0,
                                   "eae_prk", dh, dh_len, prk);
    if (ret == 0) {
        ret = ref_hpke_labeled_expand(k->hash, prk, sid, sizeof sid,
                                      "shared_secret", ctx, ctx_len, ss,
                                      k->nsecret);
    }
    memset(prk, 0, sizeof prk);
    wipe_free(ctx, ctx_len);
    return ret;
}

int ref_hpke_derive_keypair_x25519(const uint8_t *ikm, size_t ikm_len,
                                   uint8_t sk[32], uint8_t pk[32])
{
    static const uint8_t basepoint[32] = { 9 };
    const uint8_t sid[5] = { 'K', 'E', 'M', 0x00, 0x20 };
    uint8_t prk[32];
    int ret;

    ret = ref_hpke_labeled_extract(REF_SHA256, sid, sizeof sid, NULL, 0,
                                   "dkp_prk", ikm, ikm_len, prk);
    if (ret == 0) {
        ret = ref_hpke_labeled_expand(REF_SHA256, prk, sid, sizeof sid, "sk",
                                      NULL, 0, sk, 32);
    }
    if (ret == 0) {
        ret = ref_x25519(sk, basepoint, pk);
    }
    memset(prk, 0, sizeof prk);
    return ret;
}

/* The uncompressed pkRm of a NIST recipient key given in either form. */
static int nist_pkrm(const kem_info *k, const uint8_t *pk, size_t pk_len,
                     uint8_t pkrm[REF_EC_PUB_MAX], size_t *pkrm_len)
{
    int ret;
    if (pk == NULL ||
        (pk_len != k->npk && pk_len != (k->npk + 1) / 2)) {
        return -1;
    }
    ret = ref_ec_decompress(k->param, pk, pk_len, pkrm, pkrm_len);
    if (ret == 0 && *pkrm_len != k->npk) {
        ret = -1;
    }
    return ret;
}

int ref_hpke_dhkem_encap_with(uint16_t kem, const uint8_t *ske,
                              size_t ske_len, const uint8_t *pke,
                              size_t pke_len, const uint8_t *pkr,
                              size_t pkr_len, uint8_t *ss)
{
    const kem_info *k = kem_get(kem);
    uint8_t dh[REF_EC_PRIV_MAX];
    uint8_t pkrm[REF_EC_PUB_MAX];
    size_t dh_len = 0, pkrm_len = 0;
    int ret = -1;

    if (k == NULL || pke_len != k->nenc) {
        return -1;
    }
    switch (k->kind) {
    case K_NIST:
        ret = nist_pkrm(k, pkr, pkr_len, pkrm, &pkrm_len);
        if (ret == 0) {
            ret = ref_ec_dh(k->param, ske, ske_len, pkrm, pkrm_len, dh,
                            &dh_len);
        }
        if (ret == 0) {
            ret = ref_hpke_dhkem_ss(kem, dh, dh_len, pke, pke_len, pkrm,
                                    pkrm_len, ss);
        }
        break;
    case K_X25519:
        if (ske_len == 32 && pkr_len == 32) {
            ret = ref_x25519(ske, pkr, dh);
            if (ret == 0) {
                ret = ref_hpke_dhkem_ss(kem, dh, 32, pke, pke_len, pkr, 32,
                                        ss);
            }
        }
        break;
    case K_X448:
        if (ske_len == 56 && pkr_len == 56) {
            ret = ref_x448(ske, pkr, dh);
            if (ret == 0) {
                ret = ref_hpke_dhkem_ss(kem, dh, 56, pke, pke_len, pkr, 56,
                                        ss);
            }
        }
        break;
    default:
        ret = -1;
        break;
    }
    memset(dh, 0, sizeof dh);
    return ret;
}

int ref_hpke_encap(uint16_t kem, const uint8_t *pkr, size_t pkr_len,
                   uint8_t *enc, size_t *enc_len, uint8_t *ss)
{
    const kem_info *k = kem_get(kem);
    uint8_t ske[REF_EC_PUB_MAX];   /* NIST scalar / X25519 / X448 key */
    size_t ske_len = 0, pke_len = 0;
    int ret;

    if (k == NULL || pkr == NULL) {
        return -1;
    }
    switch (k->kind) {
    case K_NIST:
        ret = ref_ec_keygen(k->param, ske, &ske_len, enc, &pke_len);
        if (ret == 0) {
            ret = ref_hpke_dhkem_encap_with(kem, ske, ske_len, enc, pke_len,
                                            pkr, pkr_len, ss);
        }
        break;
    case K_X25519:
        ret = ref_x25519_keygen(ske, enc);
        pke_len = 32;
        if (ret == 0) {
            ret = ref_hpke_dhkem_encap_with(kem, ske, 32, enc, 32, pkr,
                                            pkr_len, ss);
        }
        break;
    case K_X448:
        ret = ref_x448_keygen(ske, enc);
        pke_len = 56;
        if (ret == 0) {
            ret = ref_hpke_dhkem_encap_with(kem, ske, 56, enc, 56, pkr,
                                            pkr_len, ss);
        }
        break;
    case K_MLKEM:
        if (pkr_len != k->npk) {
            return -1;
        }
        ret = ref_mlkem_encaps(k->param, pkr, pkr_len, enc, &pke_len, ss);
        if (ret == 0 && pke_len != k->nenc) {
            ret = -1;
        }
        break;
    default: /* X-Wing: pkR = pk_M ‖ pk_X, enc = ct_M ‖ ct_X */
        if (pkr_len != k->npk) {
            return -1;
        }
        ret = ref_xwing_encaps(pkr, enc, ss);
        pke_len = k->nenc;
        break;
    }
    memset(ske, 0, sizeof ske);
    if (ret == 0) {
        *enc_len = pke_len;
    }
    return ret;
}

int ref_hpke_decap(uint16_t kem, const ref_hpke_recipient *r,
                   const uint8_t *enc, size_t enc_len, uint8_t *ss)
{
    static const uint8_t base25519[32] = { 9 };
    static const uint8_t base448[56] = { 5 };
    const kem_info *k = kem_get(kem);
    uint8_t dh[REF_EC_PUB_MAX];
    uint8_t pkrm[REF_EC_PUB_MAX];
    size_t dh_len = 0, pkrm_len = 0;
    int ret = -1;

    if (k == NULL || r == NULL || r->sk == NULL || enc == NULL ||
        enc_len != k->nenc) {
        return -1;
    }
    switch (k->kind) {
    case K_NIST:
        ret = nist_pkrm(k, r->pk, r->pk_len, pkrm, &pkrm_len);
        if (ret == 0) {
            ret = ref_ec_dh(k->param, r->sk, r->sk_len, enc, enc_len, dh,
                            &dh_len);
        }
        if (ret == 0) {
            ret = ref_hpke_dhkem_ss(kem, dh, dh_len, enc, enc_len, pkrm,
                                    pkrm_len, ss);
        }
        break;
    case K_X25519:
    case K_X448: {
        size_t n = (k->kind == K_X25519) ? 32 : 56;
        if (r->sk_len != n) {
            break;
        }
        if (r->pk != NULL) {
            if (r->pk_len != n) {
                break;
            }
            memcpy(pkrm, r->pk, n);
            ret = 0;
        } else {
            ret = (n == 32) ? ref_x25519(r->sk, base25519, pkrm)
                            : ref_x448(r->sk, base448, pkrm);
        }
        if (ret == 0) {
            ret = (n == 32) ? ref_x25519(r->sk, enc, dh)
                            : ref_x448(r->sk, enc, dh);
        }
        if (ret == 0) {
            ret = ref_hpke_dhkem_ss(kem, dh, n, enc, n, pkrm, n, ss);
        }
        break;
    }
    case K_MLKEM:
        ret = ref_mlkem_decaps(k->param, r->sk, r->sk_len, enc, enc_len, ss);
        break;
    default: /* X-Wing */
        if (r->sk_x == NULL) {
            break;
        }
        ret = ref_xwing_decaps(r->sk, r->sk_len, r->sk_x, enc, ss);
        break;
    }
    memset(dh, 0, sizeof dh);
    return ret;
}

/* suite_id = "HPKE" ‖ I2OSP(kem_id, 2) ‖ I2OSP(kdf_id, 2) ‖ I2OSP(aead_id,
 * 2) (RFC 9180 §5.1). */
static void hpke_suite_id(uint16_t kem, uint16_t kdf, uint16_t aead,
                          uint8_t sid[10])
{
    sid[0] = 'H';
    sid[1] = 'P';
    sid[2] = 'K';
    sid[3] = 'E';
    sid[4] = (uint8_t)(kem >> 8);
    sid[5] = (uint8_t)kem;
    sid[6] = (uint8_t)(kdf >> 8);
    sid[7] = (uint8_t)kdf;
    sid[8] = (uint8_t)(aead >> 8);
    sid[9] = (uint8_t)aead;
}

int ref_hpke_key_schedule(uint16_t kem, uint16_t kdf, uint16_t aead,
                          const uint8_t *ss, size_t ss_len,
                          const uint8_t *info, size_t info_len,
                          ref_hpke_ctx *c)
{
    uint8_t sid[10];
    int ok = 0;
    ref_hash h = kdf_hash(kdf, &ok);
    size_t nh = ref_hash_len(h);
    size_t nk = aead_nk(aead);
    int ret;

    memset(c, 0, sizeof *c);
    if (!ok || nk == 0 || kem_get(kem) == NULL || ss == NULL ||
        ss_len == 0) {
        return -1;
    }
    hpke_suite_id(kem, kdf, aead, sid);
    c->kem = kem;
    c->kdf = kdf;
    c->aead = aead;
    c->nk = nk;
    c->nh = nh;
    /* key_schedule_context = mode ‖ psk_id_hash ‖ info_hash, mode_base 0. */
    c->key_schedule_context[0] = 0x00;
    ret = ref_hpke_labeled_extract(h, sid, sizeof sid, NULL, 0, "psk_id_hash",
                                   NULL, 0, c->key_schedule_context + 1);
    if (ret == 0) {
        ret = ref_hpke_labeled_extract(h, sid, sizeof sid, NULL, 0,
                                       "info_hash", info, info_len,
                                       c->key_schedule_context + 1 + nh);
    }
    c->key_schedule_context_len = 1 + 2 * nh;
    /* secret = LabeledExtract(shared_secret, "secret", psk = ""). */
    if (ret == 0) {
        ret = ref_hpke_labeled_extract(h, sid, sizeof sid, ss, ss_len,
                                       "secret", NULL, 0, c->secret);
    }
    if (ret == 0) {
        ret = ref_hpke_labeled_expand(h, c->secret, sid, sizeof sid, "key",
                                      c->key_schedule_context,
                                      c->key_schedule_context_len, c->key,
                                      nk);
    }
    if (ret == 0) {
        ret = ref_hpke_labeled_expand(h, c->secret, sid, sizeof sid,
                                      "base_nonce", c->key_schedule_context,
                                      c->key_schedule_context_len,
                                      c->base_nonce, REF_HPKE_NN);
    }
    if (ret == 0) {
        ret = ref_hpke_labeled_expand(h, c->secret, sid, sizeof sid, "exp",
                                      c->key_schedule_context,
                                      c->key_schedule_context_len,
                                      c->exporter_secret, nh);
    }
    if (ret != 0) {
        memset(c, 0, sizeof *c);
    }
    return ret;
}

/* ComputeNonce(seq) = base_nonce XOR I2OSP(seq, Nn) (RFC 9180 §5.2). */
static void compute_nonce(const ref_hpke_ctx *c, uint64_t seq,
                          uint8_t nonce[REF_HPKE_NN])
{
    int i;
    memcpy(nonce, c->base_nonce, REF_HPKE_NN);
    for (i = 0; i < 8; i++) {
        nonce[REF_HPKE_NN - 1 - i] ^= (uint8_t)(seq >> (8 * i));
    }
}

int ref_hpke_ctx_seal(const ref_hpke_ctx *c, uint64_t seq,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t pt_len, uint8_t *ct)
{
    uint8_t nonce[REF_HPKE_NN];

    compute_nonce(c, seq, nonce);
    if (c->aead == REF_HPKE_AEAD_CHACHA20) {
        return ref_chacha20_poly1305_encrypt(c->key, nonce, pt, pt_len, aad,
                                             aad_len, ct, ct + pt_len);
    }
    if (c->aead == REF_HPKE_AEAD_AES128GCM ||
        c->aead == REF_HPKE_AEAD_AES256GCM) {
        return ref_aes_gcm_encrypt(c->key, c->nk, nonce, REF_HPKE_NN, pt,
                                   pt_len, aad, aad_len, ct, ct + pt_len,
                                   REF_HPKE_NT);
    }
    return -1;
}

int ref_hpke_ctx_open(const ref_hpke_ctx *c, uint64_t seq,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *ct, size_t ct_len, uint8_t *pt)
{
    uint8_t nonce[REF_HPKE_NN];
    size_t n;

    if (ct_len < REF_HPKE_NT) {
        return -1;
    }
    n = ct_len - REF_HPKE_NT;
    compute_nonce(c, seq, nonce);
    if (c->aead == REF_HPKE_AEAD_CHACHA20) {
        return ref_chacha20_poly1305_decrypt(c->key, nonce, ct, n, aad,
                                             aad_len, ct + n, pt);
    }
    if (c->aead == REF_HPKE_AEAD_AES128GCM ||
        c->aead == REF_HPKE_AEAD_AES256GCM) {
        return ref_aes_gcm_decrypt(c->key, c->nk, nonce, REF_HPKE_NN, ct, n,
                                   aad, aad_len, ct + n, REF_HPKE_NT, pt);
    }
    return -1;
}

int ref_hpke_ctx_export(const ref_hpke_ctx *c, const uint8_t *exp_ctx,
                        size_t exp_ctx_len, uint8_t *out, size_t L)
{
    uint8_t sid[10];
    int ok = 0;
    ref_hash h = kdf_hash(c->kdf, &ok);

    if (!ok) {
        return -1;
    }
    hpke_suite_id(c->kem, c->kdf, c->aead, sid);
    return ref_hpke_labeled_expand(h, c->exporter_secret, sid, sizeof sid,
                                   "sec", exp_ctx, exp_ctx_len, out, L);
}

int ref_hpke_seal(uint16_t kem, uint16_t kdf, uint16_t aead,
                  const uint8_t *pkr, size_t pkr_len,
                  const uint8_t *info, size_t info_len,
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *pt, size_t pt_len,
                  uint8_t *enc, size_t *enc_len, uint8_t *ct)
{
    uint8_t ss[REF_HPKE_SS_MAX];
    ref_hpke_ctx c;
    int ret;

    memset(&c, 0, sizeof c);
    ret = ref_hpke_encap(kem, pkr, pkr_len, enc, enc_len, ss);
    if (ret == 0) {
        ret = ref_hpke_key_schedule(kem, kdf, aead, ss,
                                    ref_hpke_kem_nsecret(kem), info, info_len,
                                    &c);
    }
    if (ret == 0) {
        ret = ref_hpke_ctx_seal(&c, 0, aad, aad_len, pt, pt_len, ct);
    }
    memset(ss, 0, sizeof ss);
    memset(&c, 0, sizeof c);
    return ret;
}

int ref_hpke_open(uint16_t kem, uint16_t kdf, uint16_t aead,
                  const ref_hpke_recipient *r,
                  const uint8_t *enc, size_t enc_len,
                  const uint8_t *info, size_t info_len,
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *ct, size_t ct_len, uint8_t *pt)
{
    uint8_t ss[REF_HPKE_SS_MAX];
    ref_hpke_ctx c;
    int ret;

    memset(&c, 0, sizeof c);
    ret = ref_hpke_decap(kem, r, enc, enc_len, ss);
    if (ret == 0) {
        ret = ref_hpke_key_schedule(kem, kdf, aead, ss,
                                    ref_hpke_kem_nsecret(kem), info, info_len,
                                    &c);
    }
    if (ret == 0) {
        ret = ref_hpke_ctx_open(&c, 0, aad, aad_len, ct, ct_len, pt);
    }
    memset(ss, 0, sizeof ss);
    memset(&c, 0, sizeof c);
    return ret;
}

/*
 * xwing_ref.c — the X-Wing KEM (draft-connolly-cfrg-xwing-kem) for the live
 * cross-checks, built on the crypto_ref primitives (ML-KEM-768, X25519,
 * SHA3-256) with no crypto library header: the device's computation (OAS
 * 7183-7188; firmware crypto.c xwing_combine / CRYPTO_XWING_Encaps / _Decaps
 * at tag 1.3.1) reproduced independently, and reusable by the HPKE reference
 * of STEP-M14-230 (the X-Wing KEM of HPKE).
 *
 * supports: REQ-OPS-014
 */
#include "crypto_ref.h"

#include <string.h>

#define MLKEM768_PUB_LEN 1184
#define MLKEM768_CT_LEN  1088

/* The combiner label "\.//^\" (OAS 7185), as bytes. */
static const uint8_t xwing_label[6] = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };

int ref_xwing_combine(const uint8_t ss_m[32], const uint8_t ss_x[32],
                      const uint8_t ct_x[32], const uint8_t pk_x[32],
                      uint8_t ss[32])
{
    ref_part parts[5];

    parts[0].data = ss_m;
    parts[0].len = 32;
    parts[1].data = ss_x;
    parts[1].len = 32;
    parts[2].data = ct_x;
    parts[2].len = 32;
    parts[3].data = pk_x;
    parts[3].len = 32;
    parts[4].data = xwing_label;
    parts[4].len = sizeof xwing_label;
    return ref_sha3_256(parts, 5, ss);
}

int ref_xwing_encaps(const uint8_t pk[REF_XWING_PUB_LEN],
                     uint8_t ct[REF_XWING_CT_LEN], uint8_t ss[32])
{
    static const uint8_t basepoint[32] = { 9 };
    const uint8_t *pk_x = pk + MLKEM768_PUB_LEN;
    uint8_t ct_m[REF_MLKEM_CT_MAX];
    uint8_t ss_m[32], ss_x[32], eph[32];
    size_t ct_m_len = 0;
    int ret;

    ret = ref_mlkem_encaps(768, pk, MLKEM768_PUB_LEN, ct_m, &ct_m_len, ss_m);
    if (ret == 0 && ct_m_len != MLKEM768_CT_LEN) {
        ret = -1;
    }
    /* ct_X = X25519(e, 9), ss_X = X25519(e, pk_X). */
    if (ret == 0) {
        ret = ref_random(eph, sizeof eph);
    }
    if (ret == 0) {
        ret = ref_x25519(eph, basepoint, ct + MLKEM768_CT_LEN);
    }
    if (ret == 0) {
        ret = ref_x25519(eph, pk_x, ss_x);
    }
    if (ret == 0) {
        memcpy(ct, ct_m, MLKEM768_CT_LEN);
        ret = ref_xwing_combine(ss_m, ss_x, ct + MLKEM768_CT_LEN, pk_x, ss);
    }
    memset(eph, 0, sizeof eph);
    memset(ss_m, 0, sizeof ss_m);
    memset(ss_x, 0, sizeof ss_x);
    return ret;
}

int ref_xwing_decaps(const uint8_t *sk_m, size_t sk_m_len,
                     const uint8_t sk_x[32],
                     const uint8_t ct[REF_XWING_CT_LEN], uint8_t ss[32])
{
    static const uint8_t basepoint[32] = { 9 };
    const uint8_t *ct_x = ct + MLKEM768_CT_LEN;
    uint8_t ss_m[32], ss_x[32], pk_x[32];
    int ret;

    ret = ref_mlkem_decaps(768, sk_m, sk_m_len, ct, MLKEM768_CT_LEN, ss_m);
    if (ret == 0) {
        ret = ref_x25519(sk_x, ct_x, ss_x);
    }
    if (ret == 0) {
        ret = ref_x25519(sk_x, basepoint, pk_x);
    }
    if (ret == 0) {
        ret = ref_xwing_combine(ss_m, ss_x, ct_x, pk_x, ss);
    }
    memset(ss_m, 0, sizeof ss_m);
    memset(ss_x, 0, sizeof ss_x);
    return ret;
}

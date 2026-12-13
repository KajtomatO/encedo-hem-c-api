/*
 * kdf_ref.c — SP 800-108 counter mode and HOTP / TOTP on crypto_ref's HMAC,
 * with no crypto library header (kdf_ref.h); ref_hash_len for crypto_ref.h.
 *
 * supports: REQ-OPS-011, REQ-OPS-012
 */
#include "kdf_ref.h"

#include <string.h>

size_t ref_hash_len(ref_hash h)
{
    switch (h) {
    case REF_SHA1:   return 20;
    case REF_SHA256: return 32;
    case REF_SHA384: return 48;
    case REF_SHA512: return 64;
    default:         return 0;
    }
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int ref_sp800_108_counter(ref_hash h, const uint8_t *key, size_t key_len,
                          const uint8_t *info, size_t info_len,
                          uint8_t *out, size_t out_len)
{
    uint8_t msg[4 + REF_KDF_INFO_MAX + 4];
    uint8_t block[64];
    size_t hl = ref_hash_len(h);
    size_t done = 0;
    uint32_t i;
    int ret = 0;

    if (hl == 0 || (info == NULL && info_len != 0) ||
        info_len > REF_KDF_INFO_MAX || out == NULL || out_len == 0 ||
        out_len > 0x1fffffffu) {
        return -1;
    }
    /* [i]32 ‖ info ‖ [L]32 — only the counter changes per block. */
    if (info_len > 0) {
        memcpy(msg + 4, info, info_len);
    }
    put_be32(msg + 4 + info_len, (uint32_t)(out_len * 8u));
    for (i = 1; done < out_len; i++) {
        size_t take = out_len - done;
        put_be32(msg, i);
        ret = ref_hmac(h, key, key_len, msg, 4 + info_len + 4, block);
        if (ret != 0) {
            break;
        }
        if (take > hl) {
            take = hl;
        }
        memcpy(out + done, block, take);
        done += take;
    }
    memset(block, 0, sizeof block);
    if (ret != 0) {
        memset(out, 0, out_len);
    }
    return ret;
}

int ref_hotp(ref_hash h, const uint8_t *key, size_t key_len,
             uint64_t counter, unsigned digits,
             char code[REF_OTP_CODE_SIZE])
{
    uint8_t c[8];
    uint8_t mac[64];
    size_t hl = ref_hash_len(h);
    uint32_t bin;
    uint32_t mod = 1;
    unsigned off;
    unsigned j;
    int ret;

    if (hl == 0 || digits < 1 || digits > 8) {
        return -1;
    }
    for (j = 0; j < 8; j++) {
        c[7 - j] = (uint8_t)(counter >> (8 * j));   /* 8 B big-endian */
    }
    ret = ref_hmac(h, key, key_len, c, sizeof c, mac);
    if (ret != 0) {
        return ret;
    }
    /* Dynamic truncation (RFC 4226 5.3): the low nibble of the last byte is
     * the offset of 31 bits, big-endian. */
    off = mac[hl - 1] & 0x0fu;
    bin = ((uint32_t)(mac[off] & 0x7fu) << 24) |
          ((uint32_t)mac[off + 1] << 16) |
          ((uint32_t)mac[off + 2] << 8) |
          (uint32_t)mac[off + 3];
    memset(mac, 0, sizeof mac);
    for (j = 0; j < digits; j++) {
        mod *= 10u;
    }
    bin %= mod;
    for (j = digits; j > 0; j--) {
        code[j - 1] = (char)('0' + (int)(bin % 10u));
        bin /= 10u;
    }
    code[digits] = '\0';
    return 0;
}

int ref_totp(ref_hash h, const uint8_t *key, size_t key_len,
             uint64_t unix_time, unsigned period, unsigned digits,
             char code[REF_OTP_CODE_SIZE], uint64_t *step)
{
    uint64_t t;

    if (period == 0) {
        return -1;
    }
    t = unix_time / period;
    if (step != NULL) {
        *step = t;
    }
    return ref_hotp(h, key, key_len, t, digits, code);
}

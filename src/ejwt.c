/*
 * ejwt.c — base64 codecs + compact eJWT builder.
 *
 * implements: REQ-AUTH-001, REQ-AUTH-014 (the array scope claim of a set)
 *
 * The eJWT is assembled to be byte-identical to the python client's build_ejwt
 * (encedo-hem-python-api auth.py), locked in by tests/unit/test_ejwt.c against
 * a committed fixture. The compact payload JSON goes through the json helper
 * layer (cJSON stays contained to json.c); the HMAC tag through the crypto
 * shim.
 */
#include "ejwt.h"

#include <stdlib.h>
#include <string.h>

#include "crypto_shim.h"
#include "json.h"

/* The fixed JOSE header — a hardcoded byte string, never re-serialized
 * (ejwt.h explains why every field is needed). */
static const char EJWT_HEADER[] = EHEM_EJWT_HEADER;

static const char B64_STD_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char B64_URL_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t ehem_b64_std_encoded_len(size_t n)
{
    return 4 * ((n + 2) / 3);
}

size_t ehem_b64url_encoded_len(size_t n)
{
    size_t rem = n % 3;
    return (n / 3) * 4 + (rem ? rem + 1 : 0);
}

static size_t b64_encode(const uint8_t *in, size_t in_len, char *out,
                         size_t out_cap, const char *alpha, int pad)
{
    if (out == NULL || (in == NULL && in_len != 0)) {
        return (size_t)-1;
    }
    size_t need = pad ? ehem_b64_std_encoded_len(in_len)
                      : ehem_b64url_encoded_len(in_len);
    if (out_cap < need + 1) {
        return (size_t)-1;
    }

    size_t i = 0, o = 0;
    while (in_len - i >= 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        out[o++] = alpha[(v >> 6) & 63];
        out[o++] = alpha[v & 63];
        i += 3;
    }
    size_t rem = in_len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        if (pad) { out[o++] = '='; out[o++] = '='; }
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        out[o++] = alpha[(v >> 6) & 63];
        if (pad) { out[o++] = '='; }
    }
    out[o] = '\0';
    return o;
}

static size_t b64_decode(const char *in, size_t in_len, uint8_t *out,
                         size_t out_cap, const char *alpha)
{
    if (out == NULL || (in == NULL && in_len != 0)) {
        return (size_t)-1;
    }
    signed char rev[256];
    memset(rev, -1, sizeof rev);
    for (int i = 0; i < 64; i++) {
        rev[(unsigned char)alpha[i]] = (signed char)i;
    }

    /* Trailing '=' padding is accepted for either variant. */
    while (in_len > 0 && in[in_len - 1] == '=') {
        in_len--;
    }
    if (in_len % 4 == 1) {   /* one leftover char cannot encode any byte */
        return (size_t)-1;
    }

    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < in_len; i++) {
        int v = rev[(unsigned char)in[i]];
        if (v < 0) {
            return (size_t)-1;   /* char outside this alphabet */
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= out_cap) {
                return (size_t)-1;
            }
            out[o++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    return o;
}

size_t ehem_b64_std_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap)
{
    return b64_encode(in, in_len, out, out_cap, B64_STD_ALPHA, 1);
}

size_t ehem_b64url_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap)
{
    return b64_encode(in, in_len, out, out_cap, B64_URL_ALPHA, 0);
}

size_t ehem_b64_std_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap)
{
    return b64_decode(in, in_len, out, out_cap, B64_STD_ALPHA);
}

size_t ehem_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap)
{
    return b64_decode(in, in_len, out, out_cap, B64_URL_ALPHA);
}

/* Index of `c` in the standard alphabet, or -1. */
static int b64_std_index(char c)
{
    const char *hit;
    if (c == '\0') {
        return -1;
    }
    hit = strchr(B64_STD_ALPHA, c);
    return (hit != NULL) ? (int)(hit - B64_STD_ALPHA) : -1;
}

/* implements: REQ-SYS-004 (the strict check behind the install-cert chain) */
bool ehem_b64_std_is_canonical(const char *s, size_t n)
{
    size_t pad = 0;
    size_t data;
    size_t i;
    int last;

    if (s == NULL || n == 0 || n % 4 != 0) {
        return false;
    }
    if (s[n - 1] == '=') {
        pad = (s[n - 2] == '=') ? 2 : 1;
    }
    data = n - pad;
    for (i = 0; i < data; i++) {
        if (b64_std_index(s[i]) < 0) {
            return false;           /* outside the alphabet, or '=' too early */
        }
    }
    /* Canonical: the bits of the last data character that encode no byte are
     * zero — 4 of them before "==", 2 before "=". */
    last = b64_std_index(s[data - 1]);
    if (pad == 2) {
        return (last & 0x0F) == 0;
    }
    if (pad == 1) {
        return (last & 0x03) == 0;
    }
    return true;
}

/*
 * Shared tail of every compact token: "<b64url(header)>.<b64url(payload)>.
 * <b64url(HMAC-SHA256)>" — the signing input is the first two segments joined
 * by '.', keyed with `key`, tag base64url no-pad (32 bytes → 43 chars).
 */
static ehem_rc sign_compact(const char *header, size_t header_len,
                            const char *payload_json,
                            const uint8_t *key, size_t key_len,
                            char **out_jwt)
{
    /* Header segment (base64url, no pad). */
    char header_seg[256];
    size_t header_n = ehem_b64url_encode((const uint8_t *)header, header_len,
                                         header_seg, sizeof header_seg);

    /* Payload segment (base64url, no pad). */
    size_t payload_len = strlen(payload_json);
    size_t payload_seg_cap = ehem_b64url_encoded_len(payload_len) + 1;
    char *payload_seg = malloc(payload_seg_cap);
    size_t payload_n = payload_seg
        ? ehem_b64url_encode((const uint8_t *)payload_json, payload_len,
                             payload_seg, payload_seg_cap)
        : (size_t)-1;
    if (header_n == (size_t)-1 || payload_seg == NULL || payload_n == (size_t)-1) {
        free(payload_seg);
        return payload_seg == NULL ? EHEM_ERR_NOMEM : EHEM_ERR_PROTOCOL;
    }

    size_t sign_len = header_n + 1 + payload_n;
    size_t sig_len = ehem_b64url_encoded_len(EHEM_SHA256_SIZE);   /* 43 */
    char *jwt = malloc(sign_len + 1 + sig_len + 1);
    if (jwt == NULL) {
        free(payload_seg);
        return EHEM_ERR_NOMEM;
    }

    memcpy(jwt, header_seg, header_n);
    jwt[header_n] = '.';
    memcpy(jwt + header_n + 1, payload_seg, payload_n);
    free(payload_seg);

    uint8_t mac[EHEM_SHA256_SIZE];
    ehem_rc rc = ehem_hmac_sha256(key, key_len, (const uint8_t *)jwt, sign_len, mac);
    if (rc != EHEM_OK) {
        free(jwt);
        return rc;
    }

    jwt[sign_len] = '.';
    if (ehem_b64url_encode(mac, EHEM_SHA256_SIZE,
                           jwt + sign_len + 1, sig_len + 1) == (size_t)-1) {
        free(jwt);
        return EHEM_ERR_PROTOCOL;
    }

    *out_jwt = jwt;
    return EHEM_OK;
}

ehem_rc ehem_ejwt_build(const char *jti, const char *spk,
                        const char *scope,
                        const uint8_t user_pub[32], const uint8_t shared[32],
                        int64_t now, int64_t requested_exp,
                        char **out_ejwt)
{
    if (out_ejwt == NULL) {
        return EHEM_ERR_ARG;
    }
    *out_ejwt = NULL;   /* cleared on every error path (ehem_ctx_create convention) */
    if (jti == NULL || spk == NULL || scope == NULL ||
        user_pub == NULL || shared == NULL) {
        return EHEM_ERR_ARG;
    }

    /* The token's `exp` claim is the requested lifetime verbatim. It is NOT
     * capped at the challenge's `exp`: firmware treats challenge.exp as the
     * response DEADLINE (enforced separately by the time-based `jti` nonce), and
     * copies our `exp` straight into the issued bearer (STEP-M2-045). Capping at
     * the ~60 s challenge deadline is what produced ~60 s bearers + re-login per
     * call. The eJWT itself must still be un-expired when it reaches the device,
     * which requested_exp (now + lifetime) always is. */
    int64_t exp = requested_exp;

    /* iss = user public key in STANDARD base64 (with padding). 32 → 44 chars. */
    char iss[64];
    if (ehem_b64_std_encode(user_pub, EHEM_X25519_KEYSIZE, iss, sizeof iss) == (size_t)-1) {
        return EHEM_ERR_PROTOCOL;
    }

    /* A scope set is single-space separated (REQ-AUTH-013 validated it at the
     * token chokepoint); an empty value cannot be put on the wire. */
    size_t scope_len = strlen(scope);
    if (scope_len > 0 &&
        (scope[0] == ' ' || scope[scope_len - 1] == ' ' ||
         strstr(scope, "  ") != NULL)) {
        return EHEM_ERR_ARG;
    }

    /* Compact payload JSON, keys in order jti/aud/exp/iat/iss/scope. The
     * scope claim is a JSON string for one value — the 1.x bytes, the python
     * fixture — and a JSON array of the values in the caller's order for a
     * set (firmware 1.3.x, OAS 228, 263-268).
     * implements: REQ-AUTH-014 (the eJWT scope claim of a set) */
    ehem_json *obj = ehem_json_new_object();
    if (obj == NULL) {
        return EHEM_ERR_NOMEM;
    }
    bool ok = ehem_json_add_string(obj, "jti", jti) &&
              ehem_json_add_string(obj, "aud", spk) &&
              ehem_json_add_int64 (obj, "exp", exp) &&
              ehem_json_add_int64 (obj, "iat", now) &&
              ehem_json_add_string(obj, "iss", iss) &&
              ehem_json_add_word_list(obj, "scope", scope);
    char *payload_json = ok ? ehem_json_print(obj) : NULL;
    ehem_json_free(obj);
    if (payload_json == NULL) {
        return EHEM_ERR_NOMEM;
    }

    /* Final token: the constant login header + this payload, HMAC-SHA256 keyed
     * with the shared secret (sign_compact). */
    ehem_rc rc = sign_compact(EJWT_HEADER, sizeof EJWT_HEADER - 1, payload_json,
                              shared, EHEM_X25519_KEYSIZE, out_ejwt);
    ehem_json_string_free(payload_json);
    return rc;
}

void ehem_ejwt_free(char *ejwt)
{
    free(ejwt);
}

ehem_rc ehem_ejwt_sign(const char *header_json, const char *payload_json,
                       const uint8_t *key, size_t key_len, char **out_jwt)
{
    if (out_jwt == NULL) {
        return EHEM_ERR_ARG;
    }
    *out_jwt = NULL;
    if (header_json == NULL || payload_json == NULL || key == NULL || key_len == 0) {
        return EHEM_ERR_ARG;
    }
    return sign_compact(header_json, strlen(header_json), payload_json,
                        key, key_len, out_jwt);
}

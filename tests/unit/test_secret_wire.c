/*
 * test_secret_wire.c — REQ-API-014: no block the SDK gives back to the heap
 * during a secret-bearing call still holds the secret, raw or as base64.
 *
 * Linux only, its own binary linked with -Wl,--wrap=free -Wl,--wrap=realloc
 * (tests/unit/CMakeLists.txt): while a window is open, __wrap_free copies
 * every block it is handed (malloc_usable_size bytes, before the real free)
 * into a static log, and __wrap_realloc logs the block it is asked to move —
 * conservatively, since a moved block leaves its old copy behind. After the
 * call the log is searched for the test's marker bytes (the first 16 raw
 * bytes and the base64 of the first 15) and for the marker strings of the
 * token cases. Each case uses a fresh marker, so a block freed unwiped in
 * an earlier case (the fake transport's queued copies, a non-secret
 * payload) can never match. The fake transport's own copies of requests and
 * queued replies are freed after the window (out of scope: test support).
 *
 * verifies: REQ-API-014 (for one request of each secret-bearing binding in
 *           the tree — ehem_encrypt, ehem_decrypt, ehem_wrap, ehem_unwrap
 *           (also in mode 2 at their caps: a 2048-byte wrap with pubkey +
 *           hkdf_ctx + hkdf_salt + iv, a 2064-byte unwrap whose 2056-byte
 *           reply is the secret),
 *           ehem_ecdh, ehem_ecdh_hkdf (the info sent and the okm outputs;
 *           a refused second output after the first was decoded — the
 *           partial outputs wiped), ehem_hmac, ehem_hmac_verify,
 *           ehem_mlkem_encaps,
 *           ehem_mlkem_decaps, ehem_xwing_encaps, ehem_xwing_decaps,
 *           ehem_random, ehem_kdf (the derived okm), ehem_otp_generate (the
 *           code, a digit-string marker), ehem_otp_verify (the code sent;
 *           plain reply), ehem_hpke_seal (the message sent, to a kid and to
 *           a pubkey; plain reply), ehem_hpke_open (the plaintext reply; a
 *           31-byte plaintext decoded, then refused), the auth/token login
 *           (through
 *           ehem_auth_prefetch), ehem_device_init (auth/init) and
 *           ehem_ext_token (ext/token) — on success, on a malformed reply
 *           (PROTOCOL), on a well-formed reply the binding refuses
 *           (PROTOCOL) and on a device error carrying the secret in its
 *           body: no released block holds the marker; a secret reply's
 *           failure leaves device_payload NULL while the same malformed
 *           reply on a normal request (ehem_sign) keeps the payload; a
 *           secret reply whose value starts with the \u0000 escape is
 *           refused before the parser (nothing left unwiped); the
 *           harness itself catches an unwiped free, a realloc of a secret
 *           block, an unwiped tree and a print that grows by realloc)
 */
#define _GNU_SOURCE   /* malloc_usable_size */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <malloc.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "json.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

/* -------------------------------------------------------------------------- */
/* The release log                                                            */
/* -------------------------------------------------------------------------- */

void __real_free(void *p);
void *__real_realloc(void *p, size_t n);
void __wrap_free(void *p);
void *__wrap_realloc(void *p, size_t n);

/* The wrappers' state is volatile: glibc declares free / realloc __THROW
 * (GCC's `leaf` — no access to this file's statics), so in a Release build
 * GCC drops the window's arm store before a direct free() and keeps a
 * g_log_len of 0 across it; the harness self-check then sees nothing. */
static volatile int g_armed;
static unsigned char g_log[8u << 20];
static volatile size_t g_log_len;
static volatile int g_log_overflow;
static volatile size_t g_released;
static volatile size_t g_moved;

static void log_block(const void *p)
{
    size_t n = malloc_usable_size((void *)p);
    if (g_log_len + sizeof n + n > sizeof g_log) {
        g_log_overflow = 1;
        return;
    }
    memcpy(g_log + g_log_len, &n, sizeof n);
    g_log_len += sizeof n;
    memcpy(g_log + g_log_len, p, n);
    g_log_len += n;
}

void __wrap_free(void *p)
{
    if (p != NULL && g_armed) {
        log_block(p);
        g_released++;
    }
    __real_free(p);
}

void *__wrap_realloc(void *p, size_t n)
{
    if (p != NULL && g_armed) {
        log_block(p);
        g_moved++;
    }
    return __real_realloc(p, n);
}

static void window_open(void)
{
    g_log_len = 0;
    g_log_overflow = 0;
    g_released = 0;
    g_moved = 0;
    g_armed = 1;
}

static void window_close(void)
{
    g_armed = 0;
}

/* True iff one logged block contains `needle` (a match across two blocks
 * is not a leak and is not counted). */
static int log_has(const void *needle, size_t n)
{
    size_t off = 0;
    while (off + sizeof(size_t) <= g_log_len) {
        size_t len, i;
        memcpy(&len, g_log + off, sizeof len);
        off += sizeof len;
        for (i = 0; n <= len && i + n <= len; i++) {
            if (memcmp(g_log + off + i, needle, n) == 0) {
                return 1;
            }
        }
        off += len;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Markers                                                                    */
/* -------------------------------------------------------------------------- */

static uint32_t g_seed = 0x6a09e667u;

static void make_marker(uint8_t *m, size_t n)
{
    uint32_t x;
    size_t i;
    g_seed += 0x9e3779b9u;
    x = g_seed | 1u;
    for (i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        m[i] = (uint8_t)(x >> 7);
    }
}

static void to_hex(const uint8_t *m, size_t n, char *out)
{
    static const char H[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = H[m[i] >> 4];
        out[2 * i + 1] = H[m[i] & 15];
    }
    out[2 * n] = '\0';
}

static void b64(const uint8_t *m, size_t n, char *out, size_t cap)
{
    assert_int_not_equal(ehem_b64_std_encode(m, n, out, cap), (size_t)-1);
}

/* The marker of a binary secret is absent from every released block: its
 * first 16 bytes raw, and the base64 of its first 15 bytes (the prefix of
 * the base64 of the whole value — a secret sits at the start of its
 * field). */
static void assert_no_bytes(const char *what, const uint8_t *m, size_t n)
{
    char enc[32];
    size_t raw = n < 16 ? n : 16;
    if (log_has(m, raw)) {
        fail_msg("%s: a released block holds the secret (raw)", what);
    }
    if (n >= 15) {
        b64(m, 15, enc, sizeof enc);
        if (log_has(enc, 20)) {
            fail_msg("%s: a released block holds the secret (base64)", what);
        }
    }
}

static void assert_no_string(const char *what, const char *s)
{
    char enc[64];
    if (log_has(s, strlen(s))) {
        fail_msg("%s: a released block holds the secret string", what);
    }
    if (strlen(s) >= 15) {
        b64((const uint8_t *)s, 15, enc, sizeof enc);
        if (log_has(enc, 20)) {
            fail_msg("%s: a released block holds the secret string (base64)",
                     what);
        }
    }
}

static void assert_window_sane(const char *what)
{
    if (g_log_overflow) {
        fail_msg("%s: release log overflow", what);
    }
    if (g_released == 0) {
        fail_msg("%s: no block was released in the window (wrapper not "
                 "linked?)", what);
    }
}

/* -------------------------------------------------------------------------- */
/* Fixtures                                                                   */
/* -------------------------------------------------------------------------- */

#define KID     "00112233445566778899aabbccddeeff"
#define EXT_KID "ffeeddccbbaa99887766554433221100"
#define FAST_KDF_ITERS 1000

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(void)
{
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

/* The login challenge with the device clock in step with ours (no drift
 * evidence, so a 401 never spends a check-in). */
static void challenge_json(char *out, size_t cap)
{
    snprintf(out, cap,
             "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\","
             "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":%lld}",
             (long long)(EJWT_FX_NOW + 60));
}

/* "hdr.<b64url {"exp":…}>.<sig>" — a bearer the cache can read; `sig` is the
 * marker string of a token case. */
static void make_token(const char *sig, char *out, size_t cap)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld}",
                     (long long)(EJWT_FX_NOW + 100000));
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                                   sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(out, cap, "hdr.%s.%s", seg, sig);
}

static void push(ehem_transport *fake, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);
}

static ehem_ctx *new_ctx(ehem_transport *fake, const char *url)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create(url, &opts, &ctx), EHEM_OK);
    return ctx;
}

/* A context holding a bearer for `scope` (one passphrase login, outside the
 * window) whose signature segment is `sig` — the binding's Authorization
 * header copy of it is released during the call. */
static ehem_ctx *logged_in(ehem_transport *fake, const char *scope,
                           const char *sig)
{
    char ch[256], tok[256], resp[400];
    ehem_ctx *ctx = new_ctx(fake, "https://hem.local");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    challenge_json(ch, sizeof ch);
    push(fake, 200, ch);
    make_token(sig, tok, sizeof tok);
    snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok);
    push(fake, 200, resp);
    assert_int_equal(ehem_auth_prefetch(ctx, scope), EHEM_OK);
    return ctx;
}

/* The four replies of a case. */
typedef enum variant { V_OK = 0, V_MALFORMED, V_REFUSED, V_DEVICE, V_COUNT }
    variant;
static const char *const VNAME[V_COUNT] = {
    "success", "malformed reply", "refused reply", "device error"
};

/* The values one case run uses: a request-side and a reply-side secret. */
typedef struct marks {
    uint8_t req[32];
    uint8_t rsp[32];
    char    req_b64[48];
    char    rsp_b64[48];
    char    req_hex[65];
    char    rsp_hex[65];
    char    req_digits[9];    /* an 8-digit OTP code from the marker bytes */
    char    rsp_digits[9];
    char    bearer_hex[65];   /* the prefetched bearer's signature segment */
} marks;

/* Eight decimal digits from the first bytes of `m`. */
static void to_digits(const uint8_t *m, char out[9])
{
    size_t i;
    for (i = 0; i < 8; i++) {
        out[i] = (char)('0' + m[i] % 10);
    }
    out[8] = '\0';
}

static void new_marks(marks *mk)
{
    make_marker(mk->req, sizeof mk->req);
    make_marker(mk->rsp, sizeof mk->rsp);
    b64(mk->req, sizeof mk->req, mk->req_b64, sizeof mk->req_b64);
    b64(mk->rsp, sizeof mk->rsp, mk->rsp_b64, sizeof mk->rsp_b64);
    to_hex(mk->req, sizeof mk->req, mk->req_hex);
    to_hex(mk->rsp, sizeof mk->rsp, mk->rsp_hex);
    to_digits(mk->req, mk->req_digits);
    to_digits(mk->rsp, mk->rsp_digits);
    {
        uint8_t b[32];
        make_marker(b, sizeof b);
        to_hex(b, sizeof b, mk->bearer_hex);
    }
}

/* The device-error reply: the secret in the body (1.3.1 error bodies are
 * empty, OAS 327 — the body here proves the wipe and the empty payload). */
static void device_body(const marks *mk, char *out, size_t cap)
{
    snprintf(out, cap, "{\"ss\":\"%s\",\"x\":\"%s\"}", mk->rsp_b64,
             mk->rsp_hex);
}

/* A reply value the binding's decoder starts on and then refuses: the
 * secret's base64 without its '=' padding plus one character outside the
 * alphabet — every byte of the secret is decoded into the output buffer
 * before the '!' fails the decode, so the residue must be wiped. */
static void refused_b64(const marks *mk, char *out, size_t cap)
{
    size_t n = strlen(mk->rsp_b64);
    while (n > 0 && mk->rsp_b64[n - 1] == '=') {
        n--;
    }
    snprintf(out, cap, "%.*s!", (int)n, mk->rsp_b64);
}

/* A run's outcome as the driver checks it. */
typedef struct outcome {
    ehem_rc rc;
    int     have_payload;
    void   *out;                  /* the binding's output, or NULL */
    void  (*free_out)(void *);    /* its ehem_*_free */
} outcome;

static outcome finish(ehem_ctx *ctx, ehem_rc rc)
{
    outcome o;
    o.rc = rc;
    o.have_payload = ehem_last_error(ctx)->device_payload != NULL;
    o.out = NULL;
    o.free_out = NULL;
    return o;
}

static void fr_ciphertext(void *p) { ehem_ciphertext_free((ehem_ciphertext *)p); }
static void fr_plaintext(void *p)  { ehem_plaintext_free((ehem_plaintext *)p); }
static void fr_wrapped(void *p)    { ehem_wrapped_free((ehem_wrapped *)p); }
static void fr_unwrapped(void *p)  { ehem_unwrapped_free((ehem_unwrapped *)p); }
static void fr_ecdh(void *p)       { ehem_ecdh_secret_free((ehem_ecdh_secret *)p); }
static void fr_hkdf(void *p)       { ehem_hkdf_outputs_free((ehem_hkdf_outputs *)p); }
static void fr_mac(void *p)        { ehem_mac_free((ehem_mac *)p); }
static void fr_encaps(void *p)
{
    ehem_mlkem_encaps_result_free((ehem_mlkem_encaps_result *)p);
}
static void fr_secret(void *p)     { ehem_mlkem_secret_free((ehem_mlkem_secret *)p); }
static void fr_init(void *p)       { ehem_init_info_free((ehem_init_info *)p); }
static void fr_token(void *p)      { ehem_ext_token_free((char *)p); }

/* -------------------------------------------------------------------------- */
/* The bindings                                                               */
/* -------------------------------------------------------------------------- */

/* ehem_encrypt: the plaintext (request) is the secret; the reply is
 * requested with EHEM_PROTO_SECRET too (its IV was 1.x ehem_random's
 * output). */
static outcome run_encrypt(ehem_transport *fake, ehem_ctx *ctx, variant v,
                           const marks *mk)
{
    char r[512], ivb[32], ctb[48];
    uint8_t iv[16], c[16];
    ehem_ciphertext *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(iv, sizeof iv);
    make_marker(c, sizeof c);
    b64(iv, sizeof iv, ivb, sizeof ivb);
    b64(c, sizeof c, ctb, sizeof ctb);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"ciphertext\":\"%s\",\"iv\":\"%s\"}", ctb, ivb);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"ciphertext\":\"%s\",\"iv\":\"%s\"", ctb, ivb);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        snprintf(r, sizeof r, "{\"ciphertext\":\"%s\"}", ctb);   /* no iv */
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    window_open();
    rc = ehem_encrypt(ctx, KID, EHEM_CIPHER_ALG_AES256_CBC, mk->req,
                      sizeof mk->req, NULL, 0, NULL, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_ciphertext;
    return o;
}

/* ehem_decrypt: the reply plaintext is the secret. */
static outcome run_decrypt(ehem_transport *fake, ehem_ctx *ctx, variant v,
                           const marks *mk)
{
    char r[512], bad[64];
    uint8_t c[32], iv[16];
    ehem_plaintext *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(c, sizeof c);
    make_marker(iv, sizeof iv);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"plaintext\":\"%s\"}", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"plaintext\":\"%s\"", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        /* Not base64 at the end: decoded up to there, then refused. */
        refused_b64(mk, bad, sizeof bad);
        snprintf(r, sizeof r, "{\"plaintext\":\"%s\"}", bad);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    window_open();
    rc = ehem_decrypt(ctx, KID, EHEM_CIPHER_ALG_AES256_CBC, c, sizeof c,
                      iv, sizeof iv, NULL, 0, NULL, 0, NULL, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_plaintext;
    return o;
}

/* ehem_wrap: the key material (request) is the secret; the wrapped reply
 * is not (plain request path). */
static outcome run_wrap(ehem_transport *fake, ehem_ctx *ctx, variant v,
                        const marks *mk)
{
    char r[512], wb[64];
    uint8_t w[40];
    ehem_wrapped *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(w, sizeof w);
    b64(w, sizeof w, wb, sizeof wb);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"wrapped\":\"%s\"}", wb);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"wrapped\":\"%s\"", wb);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        push(fake, 200, "{\"wrapped\":\"\"}");
        break;
    default:
        push(fake, 409, "{}");
        break;
    }
    window_open();
    rc = ehem_wrap(ctx, KID, "AES256", mk->req, sizeof mk->req, NULL, NULL, 0,
                   &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_wrapped;
    return o;
}

/* ehem_unwrap: the unwrapped key material (reply) is the secret. */
static outcome run_unwrap(ehem_transport *fake, ehem_ctx *ctx, variant v,
                          const marks *mk)
{
    char r[512], bad[64];
    uint8_t w[40];
    ehem_unwrapped *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(w, sizeof w);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"unwrapped\":\"%s\"}", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"unwrapped\":\"%s\"", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        refused_b64(mk, bad, sizeof bad);
        snprintf(r, sizeof r, "{\"unwrapped\":\"%s\"}", bad);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    window_open();
    rc = ehem_unwrap(ctx, KID, "AES256", w, sizeof w, NULL, NULL, 0, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_unwrapped;
    return o;
}

/* The derive of the two derived wrap cases: a raw X25519-sized peer, an
 * hkdf_ctx and an hkdf_salt (all sent; none of them is the secret). */
static void wrap_derive(ehem_derive_args *d, uint8_t pub[32],
                        uint8_t hctx[16], uint8_t salt[16])
{
    make_marker(pub, 32);
    make_marker(hctx, 16);
    hctx[0] = 'h';   /* never the reserved prefix "encedo-" */
    make_marker(salt, 16);
    memset(d, 0, sizeof *d);
    d->pubkey = pub;
    d->pubkey_len = 32;
    d->hkdf_ctx = hctx;
    d->hkdf_ctx_len = 16;
    d->hkdf_salt = salt;
    d->hkdf_salt_len = 16;
}

/* ehem_wrap, mode 2 at the cap: 2048 bytes of key material (the marker
 * first) with pubkey + hkdf_ctx + hkdf_salt + iv — a body of about 2.9 KB,
 * every copy of which (the base64, the tree, the printed body) is wiped. */
static outcome run_wrap_derived(ehem_transport *fake, ehem_ctx *ctx,
                                variant v, const marks *mk)
{
    static uint8_t msg[EHEM_WRAP_MSG_MAX];
    char r[512], wb[64];
    uint8_t w[40], pub[32], hctx[16], salt[16], iv[EHEM_WRAP_IV_LEN];
    ehem_derive_args d;
    ehem_wrapped *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(msg, sizeof msg);
    memcpy(msg, mk->req, sizeof mk->req);
    make_marker(w, sizeof w);
    make_marker(iv, sizeof iv);
    b64(w, sizeof w, wb, sizeof wb);
    wrap_derive(&d, pub, hctx, salt);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"wrapped\":\"%s\"}", wb);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"wrapped\":\"%s\"", wb);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        push(fake, 200, "{\"wrapped\":\"\"}");
        break;
    default:
        push(fake, 409, "{}");
        break;
    }
    window_open();
    rc = ehem_wrap(ctx, KID, "AES128", msg, sizeof msg, &d, iv, sizeof iv,
                   &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_wrapped;
    return o;
}

/* ehem_unwrap, mode 2 at the 2.0 cap: a 2064-byte blob (EHEM_UNWRAP_MSG_MAX)
 * with pubkey + hkdf_ctx + hkdf_salt; the reply is 2056 bytes of key
 * material with the marker first — the large secret reply wiped on every
 * path and by ehem_unwrapped_free. */
static outcome run_unwrap_derived(ehem_transport *fake, ehem_ctx *ctx,
                                  variant v, const marks *mk)
{
    static uint8_t blob[EHEM_UNWRAP_MSG_MAX];
    static uint8_t plain[EHEM_UNWRAP_MSG_MAX - 8];
    static char pb[2800];
    static char r[2900];
    uint8_t pub[32], hctx[16], salt[16];
    ehem_derive_args d;
    ehem_unwrapped *out = NULL;
    ehem_rc rc;
    size_t n;
    outcome o;

    make_marker(blob, sizeof blob);
    make_marker(plain, sizeof plain);
    memcpy(plain, mk->rsp, sizeof mk->rsp);
    b64(plain, sizeof plain, pb, sizeof pb);
    wrap_derive(&d, pub, hctx, salt);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"unwrapped\":\"%s\"}", pb);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"unwrapped\":\"%s\"", pb);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        /* As refused_b64: the whole value decoded before the '!' fails. */
        n = strlen(pb);
        while (n > 0 && pb[n - 1] == '=') {
            n--;
        }
        snprintf(r, sizeof r, "{\"unwrapped\":\"%.*s!\"}", (int)n, pb);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    window_open();
    rc = ehem_unwrap(ctx, KID, NULL, blob, sizeof blob, &d, NULL, 0, &out);
    window_close();
    o = finish(ctx, rc);
    if (rc == EHEM_OK) {
        assert_int_equal((int)out->data_len, (int)sizeof plain);
    }
    o.out = out;
    o.free_out = fr_unwrapped;
    return o;
}

/* ehem_ecdh: the shared secret (reply). */
static outcome run_ecdh(ehem_transport *fake, ehem_ctx *ctx, variant v,
                        const marks *mk)
{
    char r[512], bad[64];
    uint8_t pub[32];
    ehem_ecdh_secret *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(pub, sizeof pub);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"ecdh\":\"%s\"}", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"ecdh\":\"%s\",", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        refused_b64(mk, bad, sizeof bad);
        snprintf(r, sizeof r, "{\"ecdh\":\"%s\"}", bad);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    window_open();
    rc = ehem_ecdh(ctx, KID, NULL, pub, sizeof pub, NULL, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_ecdh;
    return o;
}

/* ehem_ecdh_hkdf: the HKDF info (request — the body is built, printed and
 * released secret) and the derived okm (reply). Two items of 32 bytes; the
 * refused reply decodes the marker into okm[0] and then finds okm[1] one
 * byte short, so the partial outputs must be wiped on the way out. */
static outcome run_ecdh_hkdf(ehem_transport *fake, ehem_ctx *ctx, variant v,
                             const marks *mk)
{
    char r[512], other[48], short31[48];
    uint8_t pub[32], o2[32];
    ehem_hkdf_item items[2];
    ehem_hkdf_outputs *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(pub, sizeof pub);
    make_marker(o2, sizeof o2);
    b64(o2, sizeof o2, other, sizeof other);
    b64(o2, 31, short31, sizeof short31);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"hkdf\":[\"%s\",\"%s\"]}", mk->rsp_b64,
                 other);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"hkdf\":[\"%s\",", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        snprintf(r, sizeof r, "{\"hkdf\":[\"%s\",\"%s\"]}", mk->rsp_b64,
                 short31);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    memset(items, 0, sizeof items);
    items[0].info = mk->req;
    items[0].info_len = sizeof mk->req;
    items[0].len = 32;
    items[1].salt = mk->req;
    items[1].salt_len = 16;
    window_open();
    rc = ehem_ecdh_hkdf(ctx, KID, NULL, pub, sizeof pub,
                        EHEM_ECDH_HKDF_SHA2_256, items, 2, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_hkdf;
    return o;
}

/* ehem_hmac: the message (request) and the MAC (reply). */
static outcome run_hmac(ehem_transport *fake, ehem_ctx *ctx, variant v,
                        const marks *mk)
{
    char r[512], bad[64];
    ehem_mac *out = NULL;
    ehem_rc rc;
    outcome o;

    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"mac\":\"%s\"}", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "[\"%s\"", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        refused_b64(mk, bad, sizeof bad);
        snprintf(r, sizeof r, "{\"mac\":\"%s\"}", bad);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    window_open();
    rc = ehem_hmac(ctx, KID, NULL, mk->req, sizeof mk->req, NULL, NULL, 0,
                   &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_mac;
    return o;
}

/* ehem_hmac_verify: the message (request); the {"verified"} reply is not
 * secret (plain request path, the payload kept). */
static outcome run_hmac_verify(ehem_transport *fake, ehem_ctx *ctx, variant v,
                               const marks *mk)
{
    uint8_t mac[32];
    ehem_rc rc;

    make_marker(mac, sizeof mac);
    switch (v) {
    case V_OK:        push(fake, 200, "{\"verified\":true}"); break;
    case V_MALFORMED: push(fake, 200, "{\"verified\":tru"); break;
    case V_REFUSED:   push(fake, 200, "{\"verified\":1}"); break;
    default:          push(fake, 409, "{}"); break;
    }
    window_open();
    rc = ehem_hmac_verify(ctx, KID, NULL, mk->req, sizeof mk->req, mac,
                          sizeof mac, NULL, NULL, 0);
    window_close();
    return finish(ctx, rc);
}

/* The ML-KEM / X-Wing encaps reply: a public ct and the secret ss. */
static void encaps_reply(variant v, const marks *mk, size_t ct_len,
                         const char *alg, char *r, size_t cap)
{
    static uint8_t ct[EHEM_MLKEM_CT_MAX];
    static char ctb[2200];
    make_marker(ct, ct_len);
    b64(ct, ct_len, ctb, sizeof ctb);
    switch (v) {
    case V_OK:
        snprintf(r, cap, "{\"ct\":\"%s\",\"ss\":\"%s\",\"alg\":\"%s\"}", ctb,
                 mk->rsp_b64, alg);
        break;
    case V_MALFORMED:
        snprintf(r, cap, "{\"ct\":\"%s\",\"ss\":\"%s\"", ctb, mk->rsp_b64);
        break;
    default: {
        /* A 31-byte ss: well-formed, refused by the length check. */
        char ss31[48];
        b64(mk->rsp, 31, ss31, sizeof ss31);
        snprintf(r, cap, "{\"ct\":\"%s\",\"ss\":\"%s\"}", ctb, ss31);
        break;
    }
    }
}

static void decaps_reply(variant v, const marks *mk, char *r, size_t cap)
{
    char ss31[48];
    switch (v) {
    case V_OK:
        snprintf(r, cap, "{\"ss\":\"%s\",\"alg\":\"X\"}", mk->rsp_b64);
        break;
    case V_MALFORMED:
        snprintf(r, cap, "{\"ss\":\"%s\"", mk->rsp_b64);
        break;
    default:
        b64(mk->rsp, 31, ss31, sizeof ss31);
        snprintf(r, cap, "{\"ss\":\"%s\"}", ss31);
        break;
    }
}

static outcome run_mlkem_encaps(ehem_transport *fake, ehem_ctx *ctx, variant v,
                                const marks *mk)
{
    static char r[2600];
    ehem_mlkem_encaps_result *out = NULL;
    ehem_rc rc;
    outcome o;

    if (v == V_DEVICE) {
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
    } else {
        encaps_reply(v, mk, 1088, "MLKEM768", r, sizeof r);
        push(fake, 200, r);
    }
    window_open();
    rc = ehem_mlkem_encaps(ctx, KID, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_encaps;
    return o;
}

static outcome run_mlkem_decaps(ehem_transport *fake, ehem_ctx *ctx, variant v,
                                const marks *mk)
{
    static uint8_t ct[1088];
    char r[512];
    ehem_mlkem_secret *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(ct, sizeof ct);
    if (v == V_DEVICE) {
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
    } else {
        decaps_reply(v, mk, r, sizeof r);
        push(fake, 200, r);
    }
    window_open();
    rc = ehem_mlkem_decaps(ctx, KID, ct, sizeof ct, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_secret;
    return o;
}

static outcome run_xwing_encaps(ehem_transport *fake, ehem_ctx *ctx, variant v,
                                const marks *mk)
{
    static char r[2600];
    ehem_mlkem_encaps_result *out = NULL;
    ehem_rc rc;
    outcome o;

    if (v == V_DEVICE) {
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
    } else {
        encaps_reply(v, mk, EHEM_XWING_CT_LEN, "X-Wing", r, sizeof r);
        push(fake, 200, r);
    }
    window_open();
    rc = ehem_xwing_encaps(ctx, KID, EXT_KID, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_encaps;
    return o;
}

static outcome run_xwing_decaps(ehem_transport *fake, ehem_ctx *ctx, variant v,
                                const marks *mk)
{
    static uint8_t ct[EHEM_XWING_CT_LEN];
    char r[512];
    ehem_mlkem_secret *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(ct, sizeof ct);
    if (v == V_DEVICE) {
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
    } else {
        decaps_reply(v, mk, r, sizeof r);
        push(fake, 200, r);
    }
    window_open();
    rc = ehem_xwing_decaps(ctx, KID, EXT_KID, ct, sizeof ct, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_secret;
    return o;
}

/* ehem_random (GET /api/crypto/random/32, REQ-OPS-010): the reply's `rnd`
 * is the random output — the 32-byte marker. The any-token rule reuses the
 * prefetched keymgmt:use:<kid> bearer, so the window holds the one GET. The
 * refused reply is one byte short: decoded into buf, then refused — buf must
 * come back all zero, as on every failure. */
static outcome run_random(ehem_transport *fake, ehem_ctx *ctx, variant v,
                          const marks *mk)
{
    char r[512], short_b64[48];
    uint8_t buf[32];
    size_t i;
    ehem_rc rc;
    outcome o;

    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"rnd\":\"%s\"}", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"rnd\":\"%s\"", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        b64(mk->rsp, 31, short_b64, sizeof short_b64);   /* 31 bytes */
        snprintf(r, sizeof r, "{\"rnd\":\"%s\"}", short_b64);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    memset(buf, 0xA5, sizeof buf);
    window_open();
    rc = ehem_random(ctx, buf, sizeof buf);
    window_close();
    o = finish(ctx, rc);
    if (rc == EHEM_OK) {
        assert_memory_equal(buf, mk->rsp, sizeof buf);
    } else {
        for (i = 0; i < sizeof buf; i++) {
            assert_int_equal(buf[i], 0);
        }
    }
    return o;
}

/* ehem_kdf: the derived okm (reply) is the secret — 32 bytes, decoded into
 * the caller's buffer, which must be the marker on success and all zero on
 * every failure. */
static outcome run_kdf(ehem_transport *fake, ehem_ctx *ctx, variant v,
                       const marks *mk)
{
    char r[512], bad[64];
    uint8_t okm[32];
    const uint8_t info[4] = { 1, 2, 3, 4 };
    ehem_rc rc;
    size_t i;

    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"okm\":\"%s\"}", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"okm\":\"%s\"", mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        /* Decoded into okm up to the '!', then refused: wiped. */
        refused_b64(mk, bad, sizeof bad);
        snprintf(r, sizeof r, "{\"okm\":\"%s\"}", bad);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    memset(okm, 0xA5, sizeof okm);
    window_open();
    rc = ehem_kdf(ctx, KID, EHEM_KDF_ALG_HKDF, NULL, 0, info, sizeof info,
                  okm, sizeof okm);
    window_close();
    if (rc == EHEM_OK) {
        assert_memory_equal(okm, mk->rsp, sizeof okm);
    } else {
        for (i = 0; i < sizeof okm; i++) {
            assert_int_equal(okm[i], 0);
        }
    }
    return finish(ctx, rc);
}

/* ehem_otp_generate: the code (reply) is the secret — an 8-digit marker
 * string; code[] holds it on success and is all zero on every failure. */
static outcome run_otp_generate(ehem_transport *fake, ehem_ctx *ctx,
                                variant v, const marks *mk)
{
    char r[512];
    char code[EHEM_OTP_CODE_SIZE];
    ehem_otp_params p;
    ehem_rc rc;
    size_t i;

    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{\"code\":\"%s\",\"step\":42}",
                 mk->rsp_digits);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{\"code\":\"%s\",\"step\":42",
                 mk->rsp_digits);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        snprintf(r, sizeof r, "{\"code\":\"%s\"}", mk->rsp_digits);   /* no step */
        push(fake, 200, r);
        break;
    default:
        snprintf(r, sizeof r, "{\"code\":\"%s\"}", mk->rsp_digits);
        push(fake, 409, r);
        break;
    }
    memset(&p, 0, sizeof p);
    p.mode = EHEM_OTP_HOTP;
    p.digits = 8;
    p.counter = 42;
    memset(code, 'X', sizeof code);
    window_open();
    rc = ehem_otp_generate(ctx, KID, &p, code, NULL);
    window_close();
    if (rc == EHEM_OK) {
        assert_string_equal(code, mk->rsp_digits);
    } else {
        for (i = 0; i < sizeof code; i++) {
            assert_int_equal(code[i], 0);
        }
    }
    return finish(ctx, rc);
}

/* ehem_otp_verify: the code sent (request) — wiped from the body and its
 * tree; the {verified, step} reply is not secret (plain path, payload
 * kept). */
static outcome run_otp_verify(ehem_transport *fake, ehem_ctx *ctx, variant v,
                              const marks *mk)
{
    ehem_otp_params p;
    ehem_rc rc;

    switch (v) {
    case V_OK:        push(fake, 200, "{\"verified\":true,\"step\":43}"); break;
    case V_MALFORMED: push(fake, 200, "{\"verified\":tru"); break;
    case V_REFUSED:   push(fake, 200, "{\"verified\":true}"); break;
    default:          push(fake, 409, "{}"); break;
    }
    memset(&p, 0, sizeof p);
    p.mode = EHEM_OTP_HOTP;
    p.digits = 8;
    p.counter = 42;
    window_open();
    rc = ehem_otp_verify(ctx, KID, &p, mk->req_digits, 1, NULL);
    window_close();
    return finish(ctx, rc);
}

/* The suite members of an HPKE reply. */
#define HPKE_SUITE "\"mode\":\"base\",\"suite\":\"0020-0001-0001\"," \
                   "\"kem\":\"DHKEM-X25519\",\"kdf\":\"HKDF-SHA256\"," \
                   "\"aead\":\"AES128-GCM\""

static void fr_sealed(void *p) { ehem_hpke_sealed_free((ehem_hpke_sealed *)p); }
static void fr_opened(void *p) { ehem_hpke_opened_free((ehem_hpke_opened *)p); }

/* ehem_hpke_seal (REQ-OPS-015): the message (request) is the secret — the
 * base64 plaintext in the body, its scratch encoding and the body tree; the
 * reply {suite, enc, ct} is public (plain path, payload kept). `pubkey`: an
 * external recipient (the any-token rule reuses the prefetched bearer), else
 * the kid. The refused reply's ct is one byte short. */
static outcome hpke_seal_case(ehem_transport *fake, ehem_ctx *ctx, variant v,
                              const marks *mk, int pubkey)
{
    char r[512], e[64], c[96];
    uint8_t enc[32], ct[48];
    uint8_t pub[32];
    ehem_hpke_params p;
    ehem_hpke_sealed *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(enc, sizeof enc);
    make_marker(ct, sizeof ct);
    make_marker(pub, sizeof pub);
    b64(enc, sizeof enc, e, sizeof e);
    b64(ct, (v == V_REFUSED) ? sizeof ct - 1 : sizeof ct, c, sizeof c);
    switch (v) {
    case V_OK:
    case V_REFUSED:
        snprintf(r, sizeof r, "{" HPKE_SUITE ",\"enc\":\"%s\",\"ct\":\"%s\"}",
                 e, c);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{" HPKE_SUITE ",\"enc\":\"%s\",\"ct\":\"%s\"",
                 e, c);
        push(fake, 200, r);
        break;
    default:
        push(fake, 409, "{}");
        break;
    }
    ehem_hpke_params_init(&p);
    if (pubkey) {
        p.pubkey = pub;
        p.pubkey_len = sizeof pub;
        p.kem = EHEM_HPKE_KEM_X25519;
    } else {
        p.kid = KID;
    }
    window_open();
    rc = ehem_hpke_seal(ctx, &p, mk->req, sizeof mk->req, &out);
    window_close();
    o = finish(ctx, rc);
    o.out = out;
    o.free_out = fr_sealed;
    return o;
}

static outcome run_hpke_seal(ehem_transport *fake, ehem_ctx *ctx, variant v,
                             const marks *mk)
{
    return hpke_seal_case(fake, ctx, v, mk, 0);
}

static outcome run_hpke_seal_pubkey(ehem_transport *fake, ehem_ctx *ctx,
                                    variant v, const marks *mk)
{
    return hpke_seal_case(fake, ctx, v, mk, 1);
}

/* ehem_hpke_open (REQ-OPS-016): the plaintext (reply) is the secret — 32
 * marker bytes for a 48-byte ct. The refused reply carries 31 of them:
 * decoded into the output buffer, then refused (the length) — the residue
 * must be wiped; the output's free zeroizes the plaintext. */
static outcome run_hpke_open(ehem_transport *fake, ehem_ctx *ctx, variant v,
                             const marks *mk)
{
    char r[512], short_b64[48];
    uint8_t enc[32], ct[48];
    ehem_hpke_params p;
    ehem_hpke_opened *out = NULL;
    ehem_rc rc;
    outcome o;

    make_marker(enc, sizeof enc);
    make_marker(ct, sizeof ct);
    switch (v) {
    case V_OK:
        snprintf(r, sizeof r, "{" HPKE_SUITE ",\"plaintext\":\"%s\"}",
                 mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_MALFORMED:
        snprintf(r, sizeof r, "{" HPKE_SUITE ",\"plaintext\":\"%s\"",
                 mk->rsp_b64);
        push(fake, 200, r);
        break;
    case V_REFUSED:
        b64(mk->rsp, 31, short_b64, sizeof short_b64);
        snprintf(r, sizeof r, "{" HPKE_SUITE ",\"plaintext\":\"%s\"}",
                 short_b64);
        push(fake, 200, r);
        break;
    default:
        device_body(mk, r, sizeof r);
        push(fake, 409, r);
        break;
    }
    ehem_hpke_params_init(&p);
    p.kid = KID;
    window_open();
    rc = ehem_hpke_open(ctx, &p, enc, sizeof enc, ct, sizeof ct, &out);
    window_close();
    o = finish(ctx, rc);
    if (rc == EHEM_OK) {
        assert_int_equal((int)out->plaintext_len, 32);
        assert_memory_equal(out->plaintext, mk->rsp, 32);
    }
    o.out = out;
    o.free_out = fr_opened;
    return o;
}

/* The JWT a login / init POST carried: the value of `member` in captured
 * request `i`, its signature segment (after the last '.') copied out. */
static void captured_jwt_sig(ehem_transport *fake, size_t i, const char *member,
                             char *sig, size_t cap)
{
    const fake_captured_request *rq = fake_transport_request(fake, i);
    ehem_json *root;
    const char *jwt, *dot;

    assert_non_null(rq);
    assert_non_null(rq->body);
    root = ehem_json_parse((const char *)rq->body, rq->body_len);
    assert_non_null(root);
    assert_true(ehem_json_get_string(root, member, &jwt));
    dot = strrchr(jwt, '.');
    assert_non_null(dot);
    assert_true(strlen(dot + 1) >= 40 && strlen(dot + 1) < cap);
    snprintf(sig, cap, "%s", dot + 1);
    ehem_json_free(root);
}

/* The token reply of the login / init / ext-token cases: the bearer's
 * signature segment is the reply marker string. */
static void token_reply(variant v, const marks *mk, const char *extra,
                        char *r, size_t cap)
{
    char tok[320];
    make_token(mk->rsp_hex, tok, sizeof tok);
    switch (v) {
    case V_OK:
        snprintf(r, cap, "{\"token\":\"%s\"%s}", tok, extra);
        break;
    case V_MALFORMED:
        snprintf(r, cap, "{\"token\":\"%s\"%s", tok, extra);
        break;
    case V_REFUSED:
        snprintf(r, cap, "{\"tok\":\"%s\"}", tok);   /* no token member */
        break;
    default:
        snprintf(r, cap, "{\"token\":\"%s\"}", tok);
        break;
    }
}

/* The auth/token login, run by ehem_auth_prefetch: the eJWT (request) and
 * the bearer (reply). */
static char g_sig[128];

static outcome run_login(ehem_transport *fake, ehem_ctx *ctx, variant v,
                         const marks *mk)
{
    char ch[256], r[600];
    ehem_rc rc;

    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    challenge_json(ch, sizeof ch);
    push(fake, 200, ch);
    token_reply(v, mk, "", r, sizeof r);
    push(fake, v == V_DEVICE ? 409 : 200, r);
    window_open();
    rc = ehem_auth_prefetch(ctx, "keymgmt:list");
    window_close();
    captured_jwt_sig(fake, 1, "auth", g_sig, sizeof g_sig);
    return finish(ctx, rc);
}

/* auth/init, ehem_device_init: the init JWT (request) and the bearer
 * (reply). */
static const uint8_t MASTER[EHEM_MASTER_SECRET_SIZE] = { 7, 7, 7, 1, 2, 3 };

static outcome run_init(ehem_transport *fake, ehem_ctx *ctx, variant v,
                        const marks *mk)
{
    char r[700];
    ehem_init_params p;
    ehem_init_info *info = NULL;
    ehem_rc rc;
    outcome o;

    push(fake, 200,
         "{\"exp\":2000000000,\"spk\":\"" EJWT_FX_SPK "\",\"jti\":\""
         EJWT_FX_JTI "\",\"eid\":\"" EJWT_FX_EID "\"}");
    token_reply(v, mk, ",\"instanceid\":\"uuid-1\"", r, sizeof r);
    push(fake, v == V_DEVICE ? 409 : 200, r);
    ehem_init_params_init(&p);
    p.passphrase        = EJWT_FX_PASSPHRASE;
    p.master_secret     = MASTER;
    p.user              = "alice";
    p.email             = "alice@example.com";
    p.hostname          = "my.ence.do";
    p.ip                = "192.168.7.1/24";
    p.storage_mode      = 83;
    p.storage_disk0size = 8388608;
    window_open();
    rc = ehem_device_init(ctx, &p, &info);
    window_close();
    captured_jwt_sig(fake, 1, "init", g_sig, sizeof g_sig);
    o = finish(ctx, rc);
    o.out = info;
    o.free_out = fr_init;
    return o;
}

/* ext/token: the countersigned authreply (request) and the bearer
 * (reply). */
static outcome run_ext_token(ehem_transport *fake, ehem_ctx *ctx, variant v,
                             const marks *mk)
{
    char r[600], authreply[96];
    char *token = NULL;
    ehem_rc rc;
    outcome o;

    snprintf(authreply, sizeof authreply, "h.p.%s", mk->req_hex);
    token_reply(v, mk, "", r, sizeof r);
    push(fake, v == V_DEVICE ? 409 : 200, r);
    window_open();
    rc = ehem_ext_token(ctx, authreply, &token);
    window_close();
    o = finish(ctx, rc);
    o.out = token;
    o.free_out = fr_token;
    return o;
}

/* -------------------------------------------------------------------------- */
/* The driver                                                                 */
/* -------------------------------------------------------------------------- */

enum { SECRET_REQ = 1, SECRET_RSP = 2, SECRET_REQ_JWT = 4, SECRET_RSP_TOKEN = 8,
       SECRET_REQ_STRING = 16, PLAIN_REPLY = 32, SECRET_REQ_DIGITS = 64,
       SECRET_RSP_DIGITS = 128 };

typedef struct wire_case {
    const char *name;
    const char *scope;      /* bearer prefetched outside the window; NULL: none */
    const char *url;        /* context URL */
    unsigned    what;       /* which secrets the case checks */
    outcome   (*run)(ehem_transport *, ehem_ctx *, variant, const marks *);
    ehem_rc     expect[V_COUNT];
} wire_case;

static void run_case(const wire_case *c)
{
    variant v;

    set_now();
    for (v = V_OK; v < V_COUNT; v++) {
        ehem_transport *fake = fake_transport_new();
        ehem_ctx *ctx;
        marks mk;
        outcome o;
        char what[96];

        assert_non_null(fake);
        new_marks(&mk);
        g_sig[0] = '\0';
        ctx = (c->scope != NULL) ? logged_in(fake, c->scope, mk.bearer_hex)
                                 : new_ctx(fake, c->url);
        o = c->run(fake, ctx, v, &mk);
        snprintf(what, sizeof what, "%s, %s", c->name, VNAME[v]);

        if (o.rc != c->expect[v]) {
            fail_msg("%s: rc %d, expected %d (%s)", what, (int)o.rc,
                     (int)c->expect[v], ehem_last_error(ctx)->message);
        }
        assert_window_sane(what);
        /* Every moved block (a realloc in the window — non-secret JSON
         * still grows that way) was logged and is searched below. */
        if ((c->what & SECRET_REQ) != 0u) {
            assert_no_bytes(what, mk.req, sizeof mk.req);
        }
        if ((c->what & SECRET_RSP) != 0u) {
            assert_no_bytes(what, mk.rsp, sizeof mk.rsp);
        }
        if ((c->what & SECRET_REQ_STRING) != 0u) {
            assert_no_string(what, mk.req_hex);
        }
        if ((c->what & SECRET_RSP_TOKEN) != 0u) {
            assert_no_string(what, mk.rsp_hex);
        }
        if ((c->what & SECRET_REQ_DIGITS) != 0u) {
            assert_no_string(what, mk.req_digits);
        }
        if ((c->what & SECRET_RSP_DIGITS) != 0u) {
            assert_no_string(what, mk.rsp_digits);
        }
        if ((c->what & SECRET_REQ_JWT) != 0u) {
            assert_true(g_sig[0] != '\0');
            assert_no_string(what, g_sig);
        }
        if (c->scope != NULL) {
            /* The Authorization header's copy of the bearer. */
            assert_no_string(what, mk.bearer_hex);
        }
        /* A failure of a secret-bearing reply records no device_payload;
         * a plain reply keeps today's copy of a device error body. */
        if (v != V_OK) {
            if ((c->what & PLAIN_REPLY) != 0u && v != V_REFUSED) {
                if (!o.have_payload) {
                    fail_msg("%s: the plain reply lost its device_payload",
                             what);
                }
            } else if ((c->what & PLAIN_REPLY) == 0u && o.have_payload) {
                fail_msg("%s: device_payload set for a secret reply", what);
            }
        }
        /* The output's own free wipes the secret it holds (ARCHITECTURE
         * §4 — outside REQ-API-014's wire buffers, checked here too). */
        if (o.out != NULL) {
            char ow[128];
            window_open();
            o.free_out(o.out);
            window_close();
            snprintf(ow, sizeof ow, "%s, output free", what);
            if ((c->what & SECRET_RSP) != 0u) {
                assert_no_bytes(ow, mk.rsp, sizeof mk.rsp);
            }
            if ((c->what & SECRET_RSP_TOKEN) != 0u) {
                assert_no_string(ow, mk.rsp_hex);
            }
        }
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

#define SCOPE_KID "keymgmt:use:" KID
#define SCOPE_PAIR "keymgmt:use:" KID " keymgmt:use:" EXT_KID

static const wire_case CASES[] = {
    { "ehem_encrypt", SCOPE_KID, NULL, SECRET_REQ, run_encrypt,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_decrypt", SCOPE_KID, NULL, SECRET_RSP, run_decrypt,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_wrap", SCOPE_KID, NULL, SECRET_REQ | PLAIN_REPLY, run_wrap,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_unwrap", SCOPE_KID, NULL, SECRET_RSP, run_unwrap,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_ecdh", SCOPE_KID, NULL, SECRET_RSP, run_ecdh,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_hmac", SCOPE_KID, NULL, SECRET_REQ | SECRET_RSP, run_hmac,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_hmac_verify", SCOPE_KID, NULL, SECRET_REQ | PLAIN_REPLY,
      run_hmac_verify,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_mlkem_encaps", SCOPE_KID, NULL, SECRET_RSP, run_mlkem_encaps,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_mlkem_decaps", SCOPE_KID, NULL, SECRET_RSP, run_mlkem_decaps,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_xwing_encaps", SCOPE_PAIR, NULL, SECRET_RSP, run_xwing_encaps,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_xwing_decaps", SCOPE_PAIR, NULL, SECRET_RSP, run_xwing_decaps,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_random", SCOPE_KID, NULL, SECRET_RSP, run_random,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_kdf", SCOPE_KID, NULL, SECRET_RSP, run_kdf,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_otp_generate", SCOPE_KID, NULL, SECRET_RSP_DIGITS,
      run_otp_generate,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_otp_verify", SCOPE_KID, NULL, SECRET_REQ_DIGITS | PLAIN_REPLY,
      run_otp_verify,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "auth/token login", NULL, "https://hem.local",
      SECRET_REQ_JWT | SECRET_RSP_TOKEN, run_login,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "auth/init ehem_device_init", NULL, "http://hem.local",
      SECRET_REQ_JWT | SECRET_RSP_TOKEN, run_init,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ext/token ehem_ext_token", NULL, "https://hem.local",
      SECRET_REQ_STRING | SECRET_RSP_TOKEN, run_ext_token,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_ecdh_hkdf", SCOPE_KID, NULL, SECRET_REQ | SECRET_RSP,
      run_ecdh_hkdf,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_wrap (mode 2, 2048 B)", SCOPE_KID, NULL, SECRET_REQ | PLAIN_REPLY,
      run_wrap_derived,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_unwrap (mode 2, 2064 B)", SCOPE_KID, NULL, SECRET_RSP,
      run_unwrap_derived,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_hpke_seal (kid)", SCOPE_KID, NULL, SECRET_REQ | PLAIN_REPLY,
      run_hpke_seal,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_hpke_seal (pubkey)", SCOPE_KID, NULL, SECRET_REQ | PLAIN_REPLY,
      run_hpke_seal_pubkey,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
    { "ehem_hpke_open", SCOPE_KID, NULL, SECRET_RSP, run_hpke_open,
      { EHEM_OK, EHEM_ERR_PROTOCOL, EHEM_ERR_PROTOCOL, EHEM_ERR_STATE } },
};

#define CASE_TEST(fn, idx) \
    static void fn(void **state) { (void)state; run_case(&CASES[idx]); }

/* verifies: REQ-API-014 */
CASE_TEST(test_wire_encrypt, 0)
CASE_TEST(test_wire_decrypt, 1)
CASE_TEST(test_wire_wrap, 2)
CASE_TEST(test_wire_unwrap, 3)
CASE_TEST(test_wire_ecdh, 4)
CASE_TEST(test_wire_hmac, 5)
CASE_TEST(test_wire_hmac_verify, 6)
CASE_TEST(test_wire_mlkem_encaps, 7)
CASE_TEST(test_wire_mlkem_decaps, 8)
CASE_TEST(test_wire_xwing_encaps, 9)
CASE_TEST(test_wire_xwing_decaps, 10)
CASE_TEST(test_wire_random, 11)
CASE_TEST(test_wire_kdf, 12)
CASE_TEST(test_wire_otp_generate, 13)
CASE_TEST(test_wire_otp_verify, 14)
CASE_TEST(test_wire_login, 15)
CASE_TEST(test_wire_init, 16)
CASE_TEST(test_wire_ext_token, 17)
CASE_TEST(test_wire_ecdh_hkdf, 18)
CASE_TEST(test_wire_wrap_derived, 19)
CASE_TEST(test_wire_unwrap_derived, 20)
CASE_TEST(test_wire_hpke_seal, 21)
CASE_TEST(test_wire_hpke_seal_pubkey, 22)
CASE_TEST(test_wire_hpke_open, 23)

/* -------------------------------------------------------------------------- */
/* device_payload: a secret reply vs a normal one                             */
/* -------------------------------------------------------------------------- */

/* The same malformed body: on a secret-bearing request (ehem_ecdh) →
 * PROTOCOL with device_payload NULL and the path + reason only; on a normal
 * request (ehem_sign) → PROTOCOL with the body copied into device_payload,
 * as before. A non-object reply on the secret path too.
 * verifies: REQ-API-014, REQ-API-004 */
static void test_payload_secret_vs_normal(void **state)
{
    static const char BODY[] = "not json, ecdh=c2VjcmV0";
    const uint8_t pub[32] = { 1 };
    const uint8_t msg[4] = { 1, 2, 3, 4 };
    ehem_transport *fake;
    ehem_ctx *ctx;
    ehem_ecdh_secret *s = NULL;
    ehem_signature *sig = NULL;
    const ehem_error *e;

    (void)state;
    set_now();
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in(fake, SCOPE_KID, "presig");

    push(fake, 200, BODY);
    assert_int_equal(ehem_ecdh(ctx, KID, NULL, pub, sizeof pub, NULL, &s),
                     EHEM_ERR_PROTOCOL);
    assert_null(s);
    e = ehem_last_error(ctx);
    assert_null(e->device_payload);
    assert_int_equal(e->http_status, 0);
    assert_string_equal(e->message,
                        "/api/crypto/ecdh: malformed JSON response");

    push(fake, 200, "[\"c2VjcmV0\"]");
    assert_int_equal(ehem_ecdh(ctx, KID, NULL, pub, sizeof pub, NULL, &s),
                     EHEM_ERR_PROTOCOL);
    e = ehem_last_error(ctx);
    assert_null(e->device_payload);
    assert_string_equal(e->message,
                        "/api/crypto/ecdh: response is not a JSON object");

    push(fake, 200, BODY);
    assert_int_equal(ehem_sign(ctx, KID, "Ed25519", msg, sizeof msg, NULL, 0,
                               0, &sig), EHEM_ERR_PROTOCOL);
    assert_null(sig);
    e = ehem_last_error(ctx);
    assert_non_null(e->device_payload);
    assert_string_equal(e->device_payload, BODY);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A secret reply whose value starts with the escape \u0000: cJSON would
 * decode it to a NUL inside the string, so a strlen-bounded wipe of the tree
 * would miss the secret after it — and ehem_decrypt would read an empty
 * plaintext as EHEM_OK. The pre-check refuses the escape: PROTOCOL /
 * http_status 0, `malformed JSON response`, device_payload NULL, no output,
 * and no released block holds the secret (raw or base64).
 * verifies: REQ-API-014 */
static void test_wire_escaped_nul(void **state)
{
    static const char *const PATH[2] = { "/api/crypto/cipher/decrypt",
                                         "/api/crypto/ecdh" };
    int which;

    (void)state;
    set_now();
    for (which = 0; which < 2; which++) {
        ehem_transport *fake = fake_transport_new();
        ehem_ctx *ctx;
        marks mk;
        char r[256], msg[96];
        const uint8_t pub[32] = { 1 };
        const uint8_t c[32] = { 2 };
        const uint8_t iv[16] = { 3 };
        ehem_plaintext *pt = NULL;
        ehem_ecdh_secret *ss = NULL;
        const ehem_error *e;
        ehem_rc rc;

        assert_non_null(fake);
        new_marks(&mk);
        ctx = logged_in(fake, SCOPE_KID, mk.bearer_hex);
        snprintf(r, sizeof r, "{\"%s\":\"\\u0000%s\"}",
                 which == 0 ? "plaintext" : "ecdh", mk.rsp_b64);
        push(fake, 200, r);
        window_open();
        if (which == 0) {
            rc = ehem_decrypt(ctx, KID, EHEM_CIPHER_ALG_AES256_CBC, c,
                              sizeof c, iv, sizeof iv, NULL, 0, NULL, 0, NULL,
                              &pt);
        } else {
            rc = ehem_ecdh(ctx, KID, NULL, pub, sizeof pub, NULL, &ss);
        }
        window_close();
        assert_int_equal(rc, EHEM_ERR_PROTOCOL);
        assert_null(pt);
        assert_null(ss);
        e = ehem_last_error(ctx);
        assert_null(e->device_payload);
        assert_int_equal(e->http_status, 0);
        snprintf(msg, sizeof msg, "%s: malformed JSON response", PATH[which]);
        assert_string_equal(e->message, msg);
        assert_window_sane(PATH[which]);
        assert_no_bytes(PATH[which], mk.rsp, sizeof mk.rsp);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* -------------------------------------------------------------------------- */
/* The harness catches what it is meant to catch                              */
/* -------------------------------------------------------------------------- */

/* An unwiped free, a realloc of a secret block, an unwiped JSON tree and a
 * print grown by realloc are all seen; the secret helpers are not.
 * verifies: REQ-API-014 (the free / realloc wrappers detect a leak) */
static void test_harness_detects_leaks(void **state)
{
    uint8_t m[32];
    char mb64[48], json[600], *p, *q;
    ehem_json *root;
    size_t len = 0;
    int i;

    (void)state;
    make_marker(m, sizeof m);
    b64(m, sizeof m, mb64, sizeof mb64);

    /* 1. A plain free of a secret block. */
    p = malloc(64);
    assert_non_null(p);
    memcpy(p, m, sizeof m);
    window_open();
    free(p);
    window_close();
    assert_true(log_has(m, 16));

    /* 2. A realloc of a secret block. */
    p = malloc(32);
    assert_non_null(p);
    memcpy(p, m, sizeof m);
    window_open();
    q = realloc(p, 4096);
    window_close();
    assert_non_null(q);
    assert_true(log_has(m, 16));
    memset(q, 0, 4096);
    free(q);

    /* 3. A tree freed without the wipe — and with it. */
    snprintf(json, sizeof json, "{\"a\":{\"b\":[\"%s\"]}}", mb64);
    root = ehem_json_parse(json, strlen(json));
    assert_non_null(root);
    window_open();
    ehem_json_free(root);
    window_close();
    assert_true(log_has(mb64, 20));
    root = ehem_json_parse(json, strlen(json));
    assert_non_null(root);
    window_open();
    ehem_json_free_secret(root);
    window_close();
    assert_false(log_has(mb64, 20));

    /* 4. A print that outgrows cJSON's first buffer: ehem_json_print leaves
     * copies behind (realloc), ehem_json_print_secret does not. */
    root = ehem_json_new_object();
    assert_non_null(root);
    assert_true(ehem_json_add_string(root, "msg", mb64));
    for (i = 0; i < 8; i++) {
        char key[8];
        snprintf(key, sizeof key, "k%d", i);
        assert_true(ehem_json_add_string(root, key,
                    "pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad"));
    }
    window_open();
    p = ehem_json_print(root);
    window_close();
    assert_non_null(p);
    assert_true(g_moved > 0 && log_has(mb64, 20));
    ehem_json_string_free_secret(p);
    window_open();
    p = ehem_json_print_secret(root, &len);
    window_close();
    assert_non_null(p);
    assert_true(len > 400);
    assert_int_equal((int)g_moved, 0);
    assert_false(log_has(mb64, 20));
    window_open();
    ehem_json_string_free_secret(p);
    ehem_json_free_secret(root);
    window_close();
    assert_false(log_has(mb64, 20));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_harness_detects_leaks),
        cmocka_unit_test(test_wire_encrypt),
        cmocka_unit_test(test_wire_decrypt),
        cmocka_unit_test(test_wire_wrap),
        cmocka_unit_test(test_wire_unwrap),
        cmocka_unit_test(test_wire_wrap_derived),
        cmocka_unit_test(test_wire_unwrap_derived),
        cmocka_unit_test(test_wire_ecdh),
        cmocka_unit_test(test_wire_ecdh_hkdf),
        cmocka_unit_test(test_wire_hmac),
        cmocka_unit_test(test_wire_hmac_verify),
        cmocka_unit_test(test_wire_mlkem_encaps),
        cmocka_unit_test(test_wire_mlkem_decaps),
        cmocka_unit_test(test_wire_xwing_encaps),
        cmocka_unit_test(test_wire_xwing_decaps),
        cmocka_unit_test(test_wire_random),
        cmocka_unit_test(test_wire_kdf),
        cmocka_unit_test(test_wire_otp_generate),
        cmocka_unit_test(test_wire_otp_verify),
        cmocka_unit_test(test_wire_login),
        cmocka_unit_test(test_wire_init),
        cmocka_unit_test(test_wire_ext_token),
        cmocka_unit_test(test_wire_hpke_seal),
        cmocka_unit_test(test_wire_hpke_seal_pubkey),
        cmocka_unit_test(test_wire_hpke_open),
        cmocka_unit_test(test_payload_secret_vs_normal),
        cmocka_unit_test(test_wire_escaped_nul),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

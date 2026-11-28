/*
 * test_logger_storage.c — the logger (key/list/get) and storage
 * (unlock/lock) bindings driven offline through the fake transport.
 *
 * verifies: REQ-SYS-009 (logger key strict 32/32/64 base64 decode +
 *           PROTOCOL on deviation, nonce_len 32, the 1.3.1 macros; key
 *           409 / 403; list paths for limit 0 / 10 / 200, the 999999999
 *           guards, the page statistics offset / listed / oldest / newest /
 *           current (-1 / NULL when absent, 8 hex else PROTOCOL), an empty
 *           page; list 400 / 404 / 409; get: exactly 8 hex digits (either
 *           case) or ARG with no I/O, the format-v2 body verbatim via the
 *           non-JSON path, 409 → STATE "in use", 404 → NOT_FOUND),
 *           REQ-SYS-010 (storage scope COMPOSITION — the disk index and rw
 *           mode ride in the requested token scope; plain URL paths;
 *           empty-200 success — a 2xx of the route's own reply, an empty
 *           204 too, never a token-less login 200 or an empty challenge;
 *           403 / 409 / 404 mapping; disks 2, 3, -1 → ARG no I/O),
 *           REQ-SYS-021 (ehem_logger_key_verify on RFC 8032 TEST 1
 *           fixtures: label proofs over a 32- and a 64-byte nonce OK; the
 *           raw-nonce proof, flipped key / nonce / signature bits and a
 *           short nonce_len VERIFY_FAILED with the detail; NULL / length
 *           guards ARG; the label macro; zero transport calls),
 *           REQ-SYS-020 (ehem_logger_key_challenge: 32- and 64-byte
 *           challenges → GET /api/logger/key/<43 / 86 chars>, unpadded
 *           base64url byte-exact against reference encodings made offline,
 *           scope logger:get; the echo → OK, nonce = the challenge, nonce_len
 *           = len; len 0 / 31 / 65, NULL challenge / out / ctx → ARG with
 *           zero transport calls; an echo one bit off, 31 / 33 / 64 bytes,
 *           in base64url, not base64 or missing → PROTOCOL "echoed nonce
 *           differs from the challenge", *out NULL; a 31-byte key or a
 *           63-byte nonce_signed → PROTOCOL; 409 → STATE, 403 →
 *           SCOPE_DENIED, 400 → ARG, 500 → DEVICE; the 64-byte challenge
 *           0x00..0x3f answered with the TEST 1 label proof → OK and
 *           ehem_logger_key_verify OK, the same reply for another challenge
 *           refused)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/logger.h"
#include "ehem/storage.h"
#include "proto_auth.h"       /* internal: clock/KDF seams */
#include "ejwt.h"             /* internal: base64url for crafted tokens */
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

static void push_login(ehem_transport *fake, const char *tag)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                 (long long)(EJWT_FX_NOW + 100000), tag);
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, resp), 0);
}

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

/* Assert the token POST at request `token_req` requested `scope` (the eJWT
 * payload carries it) — mirrors test_keymgmt.c. */
static void assert_token_scope(ehem_transport *fake, size_t token_req,
                               const char *scope)
{
    const fake_captured_request *r = fake_transport_request(fake, token_req);
    const char *q;
    const char *end;
    const char *d1;
    const char *d2;
    uint8_t raw[512];
    char payload[512];
    char needle[80];
    size_t len, n;

    assert_non_null(r);
    assert_non_null(r->body);
    q = strstr((const char *)r->body, "\"auth\":\"");
    assert_non_null(q);
    q += 8;
    end = strchr(q, '"');
    assert_non_null(end);
    len = (size_t)(end - q);

    d1 = memchr(q, '.', len);
    assert_non_null(d1);
    d2 = memchr(d1 + 1, '.', (size_t)(end - (d1 + 1)));
    assert_non_null(d2);
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    assert_int_not_equal(n, (size_t)-1);
    assert_true(n < sizeof payload);
    memcpy(payload, raw, n);
    payload[n] = '\0';
    snprintf(needle, sizeof needle, "\"scope\":\"%s\"", scope);
    assert_non_null(strstr(payload, needle));
}

/* -------------------------------------------------------------------------- */
/* logger key                                                                 */
/* -------------------------------------------------------------------------- */

/* 32 bytes of 0x01 / 0x02 and 64 bytes of 0x03, all std base64. */
#define B64_32_ONES  "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
#define B64_32_TWOS  "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
#define B64_64_THREES \
    "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw=="

static void test_logger_key_ok(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "lk");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" B64_32_TWOS "\","
        "\"nonce_signed\":\"" B64_64_THREES "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_logger_key_info *info = NULL;
    assert_int_equal(ehem_logger_key(ctx, &info), EHEM_OK);
    assert_non_null(info);
    assert_int_equal(info->key[0], 0x01);
    assert_int_equal(info->key[31], 0x01);
    assert_int_equal(info->nonce[0], 0x02);
    assert_int_equal(info->nonce[31], 0x02);
    assert_int_equal(info->nonce_signed[63], 0x03);
    /* The 1.3.1 struct: a 64-byte nonce buffer, the device nonce's length. */
    assert_int_equal((int)info->nonce_len, EHEM_LOGGER_NONCE_SIZE);
    assert_int_equal((int)sizeof info->nonce, EHEM_LOGGER_NONCE_MAX);
    assert_int_equal(EHEM_LOGGER_NONCE_MAX, 64);
    assert_int_equal(EHEM_LOGGER_NONCE_SIZE, 32);

    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/logger/key");
    assert_token_scope(fake, 1, "logger:get");

    ehem_logger_key_free(info);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The key route's refusals through the device table: 403 (no logger:get)
 * → SCOPE_DENIED, 409 (not initialised / busy) → STATE; *out stays NULL. */
static void test_logger_key_statuses(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "lks");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_logger_key_info *info = NULL;
    assert_int_equal(ehem_logger_key(ctx, &info), EHEM_ERR_SCOPE_DENIED);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_int_equal(ehem_logger_key(ctx, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path, "/api/logger/key");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Wrong-size members for the 32 / 32 / 64 enforcement (std base64). */
#define B64_16_TWOS "AgICAgICAgICAgICAgICAg=="
#define B64_33_TWOS "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"
#define B64_64_TWOS \
    "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=="
#define B64_32_THREES "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
#define B64_63_THREES \
    "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD"

/* The plain route's triple must decode to exactly 32 / 32 / 64 bytes: a
 * deviation in any member → PROTOCOL / 200 and *out NULL (also when it was
 * set before the call). The nonce sizes matter beyond the length check: the
 * nonce buffer holds 64 bytes and ehem_logger_key() sets nonce_len 32, so a
 * 33..64-byte device nonce accepted here would leave a wrong nonce_len. */
static void test_logger_key_bad_size(void **state)
{
    static const struct {
        const char *what;
        const char *body;
    } cases[] = {
        { "3-byte key",
          "{\"key\":\"AQEB\",\"nonce\":\"" B64_32_TWOS "\","
          "\"nonce_signed\":\"" B64_64_THREES "\"}" },
        { "64-byte nonce (a challenge size, not the device nonce)",
          "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" B64_64_TWOS "\","
          "\"nonce_signed\":\"" B64_64_THREES "\"}" },
        { "33-byte nonce",
          "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" B64_33_TWOS "\","
          "\"nonce_signed\":\"" B64_64_THREES "\"}" },
        { "16-byte nonce",
          "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" B64_16_TWOS "\","
          "\"nonce_signed\":\"" B64_64_THREES "\"}" },
        { "no nonce",
          "{\"key\":\"" B64_32_ONES "\","
          "\"nonce_signed\":\"" B64_64_THREES "\"}" },
        { "32-byte nonce_signed",
          "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" B64_32_TWOS "\","
          "\"nonce_signed\":\"" B64_32_THREES "\"}" },
        { "63-byte nonce_signed",
          "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" B64_32_TWOS "\","
          "\"nonce_signed\":\"" B64_63_THREES "\"}" },
    };
    const size_t ncases = sizeof cases / sizeof cases[0];
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "lkb");
    for (i = 0; i < ncases; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      cases[i].body), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < ncases; i++) {
        ehem_logger_key_info before;
        ehem_logger_key_info *info = &before;
        memset(&before, 0, sizeof before);
        print_message("logger/key bad size: %s\n", cases[i].what);
        assert_int_equal(ehem_logger_key(ctx, &info), EHEM_ERR_PROTOCOL);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_non_null(strstr(ehem_last_error(ctx)->message,
                               "32/32/64 bytes"));
    }
    /* One login, then one key request per case. */
    assert_int_equal((int)fake_transport_request_count(fake),
                     2 + (int)ncases);
    assert_string_equal(fake_transport_request(fake, 2 + ncases - 1)->path,
                        "/api/logger/key");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* logger key proof (ehem_logger_key_verify)                                  */
/* -------------------------------------------------------------------------- */

/*
 * Fixtures: the RFC 8032 §7.1 TEST 1 key pair (secret
 * 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60, public
 * PROOF_PUB below). Ed25519 is deterministic, so each signature is a fixed
 * value. Made offline on 2026-11-27 with OpenSSL 3.0.13 and cross-checked
 * with python cryptography (Ed25519PrivateKey.sign, same bytes):
 *   printf '302e020100300506032b657004220420<secret hex>' | xxd -r -p > k.der
 *   openssl pkey -inform DER -in k.der -out k.pem
 *   printf 'encedo-logger-key:v1:' > label.bin
 *   cat label.bin nonce32.bin > m32.bin       (PROOF_NONCE32)
 *   cat label.bin chal64.bin  > m64.bin       (bytes 0x00..0x3f)
 *   openssl pkeyutl -sign -inkey k.pem -rawin -in m32.bin -out m32.sig
 *   openssl pkeyutl -sign -inkey k.pem -rawin -in m64.bin -out m64.sig
 *   openssl pkeyutl -sign -inkey k.pem -rawin -in nonce32.bin -out raw.sig
 * PROOF_NONCE32 is the device-nonce example of OAS 1.3.1 8032 (base64
 * "1MjRsr9tNYevalNq8rb/guosQc4/9Jtkb2tDIhE0YOE="); raw.sig is the firmware
 * 1.2.2 form of the proof (no label).
 */
#define PROOF_PUB \
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
#define PROOF_NONCE32 \
    "d4c8d1b2bf6d3587af6a536af2b6ff82ea2c41ce3ff49b646f6b4322113460e1"
#define PROOF_SIG_LABEL32 \
    "c40c7ef1d501148a80905041605957769cbf5fe84ed0cd291e47e9cfc1d04c17" \
    "175393952f9b9e256fff3ab52547c914ee6a314beb7a7376be17c429d83bb408"
#define PROOF_SIG_LABEL64 \
    "ad0d29e0e74a166d77fb9aecbf11adb504de952e8b8973e61d429e6d303c0181" \
    "77b8a62ab975f857389a5f0733a4c7327d8d3173a2d761fa41df4522592c2306"
#define PROOF_SIG_RAW32 \
    "a667734158dca8b7ac995e2b718205c179706789b91cf9c71af4eaf726482b3c" \
    "2e7b26f97e333b6f2ceb38d4eb86b9a6438a659faa23c346ba185ec96421880e"
/* The same three values as std base64 — the device's reply encoding. */
#define PROOF_PUB_B64     "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
#define PROOF_NONCE32_B64 "1MjRsr9tNYevalNq8rb/guosQc4/9Jtkb2tDIhE0YOE="
#define PROOF_SIG_LABEL32_B64 \
    "xAx+8dUBFIqAkFBBYFlXdpy/X+hO0M0pHkfpz8HQTBcXU5OVL5ueJW//OrUlR8kU7moxS+t6c3a+F8Qp2Du0CA=="

/* Decode a hex string into `out` (out must hold strlen(hex)/2 bytes). */
static void unhex(const char *hex, uint8_t *out)
{
    size_t n = 0;
    const char *p;
    for (p = hex; p[0] != '\0' && p[1] != '\0'; p += 2) {
        unsigned hi = (p[0] <= '9') ? (unsigned)(p[0] - '0')
                                    : (unsigned)((p[0] | 0x20) - 'a' + 10);
        unsigned lo = (p[1] <= '9') ? (unsigned)(p[1] - '0')
                                    : (unsigned)((p[1] | 0x20) - 'a' + 10);
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
}

/* A proof over label ‖ nonce32 (sig_hex over that message). */
static void proof32(ehem_logger_key_info *info, const char *sig_hex)
{
    memset(info, 0, sizeof *info);
    unhex(PROOF_PUB, info->key);
    unhex(PROOF_NONCE32, info->nonce);
    info->nonce_len = 32;
    unhex(sig_hex, info->nonce_signed);
}

/* `rc` is the clean "not valid" answer: VERIFY_FAILED, http_status 0, the
 * detail, no device payload. */
static void assert_proof_fails(ehem_ctx *ctx, ehem_rc rc)
{
    assert_int_equal(rc, EHEM_ERR_VERIFY_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message,
                        "logger key proof does not verify");
    assert_null(ehem_last_error(ctx)->device_payload);
}

static void test_logger_key_verify_label(void **state)
{
    (void)state;
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_logger_key_info info;
    size_t i;

    /* The label macro: exactly the 21 ASCII bytes the firmware signs. */
    assert_int_equal((int)(sizeof EHEM_LOGGER_KEY_PROOF_LABEL - 1), 21);
    assert_int_equal((int)strlen(EHEM_LOGGER_KEY_PROOF_LABEL), 21);
    assert_memory_equal(EHEM_LOGGER_KEY_PROOF_LABEL, "encedo-logger-key:v1:",
                        21);

    /* label ‖ a 32-byte device nonce → OK, with a clean detail. */
    proof32(&info, PROOF_SIG_LABEL32);
    assert_int_equal(ehem_logger_key_verify(ctx, &info), EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal(ehem_last_error(ctx)->message[0], '\0');

    /* label ‖ a 64-byte challenge (bytes 0x00..0x3f) → OK. */
    memset(&info, 0, sizeof info);
    unhex(PROOF_PUB, info.key);
    for (i = 0; i < 64; i++) {
        info.nonce[i] = (uint8_t)i;
    }
    info.nonce_len = 64;
    unhex(PROOF_SIG_LABEL64, info.nonce_signed);
    assert_int_equal(ehem_logger_key_verify(ctx, &info), EHEM_OK);
    /* ... and the same proof read as a 32-byte nonce does not verify. */
    info.nonce_len = 32;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));

    /* The firmware 1.2.2 proof (over the raw nonce, no label). */
    proof32(&info, PROOF_SIG_RAW32);
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));

    /* One flipped bit in key — a key that is still a curve point (bit 1)
     * and one that is not (bit 0) —, in nonce, and in nonce_signed (R, the
     * low bit of S, and the top bit of S, which puts S above the group
     * order): every one a clean VERIFY_FAILED on both backends. */
    proof32(&info, PROOF_SIG_LABEL32);
    info.key[0] ^= 0x02;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));
    proof32(&info, PROOF_SIG_LABEL32);
    info.key[0] ^= 0x01;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));
    proof32(&info, PROOF_SIG_LABEL32);
    info.nonce[5] ^= 0x10;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));
    proof32(&info, PROOF_SIG_LABEL32);
    info.nonce_signed[0] ^= 0x01;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));
    proof32(&info, PROOF_SIG_LABEL32);
    info.nonce_signed[32] ^= 0x01;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));
    proof32(&info, PROOF_SIG_LABEL32);
    info.nonce_signed[63] ^= 0x80;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));

    /* A short nonce_len is checked, not refused: 31 of the 32 signed bytes. */
    proof32(&info, PROOF_SIG_LABEL32);
    info.nonce_len = 31;
    assert_proof_fails(ctx, ehem_logger_key_verify(ctx, &info));

    /* Guards: NULL ctx / info, nonce_len 0 and above 64 → ARG. */
    proof32(&info, PROOF_SIG_LABEL32);
    assert_int_equal(ehem_logger_key_verify(NULL, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_logger_key_verify(ctx, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "logger/key_verify"));
    info.nonce_len = 0;
    assert_int_equal(ehem_logger_key_verify(ctx, &info), EHEM_ERR_ARG);
    info.nonce_len = EHEM_LOGGER_NONCE_MAX + 1;
    assert_int_equal(ehem_logger_key_verify(ctx, &info), EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "nonce_len"));
    info.nonce_len = (size_t)-1;
    assert_int_equal(ehem_logger_key_verify(ctx, &info), EHEM_ERR_ARG);

    /* A local check: nothing reached the transport. */
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The whole chain on a fake device: ehem_logger_key decodes a 1.3.1 reply
 * (the TEST 1 key, the OAS example nonce, the labelled proof) and
 * ehem_logger_key_verify accepts it with no further request. */
static void test_logger_key_then_verify(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "lkv");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"key\":\"" PROOF_PUB_B64 "\",\"nonce\":\"" PROOF_NONCE32_B64 "\","
        "\"nonce_signed\":\"" PROOF_SIG_LABEL32_B64 "\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_logger_key_info *info = NULL;
    assert_int_equal(ehem_logger_key(ctx, &info), EHEM_OK);
    assert_int_equal((int)info->nonce_len, 32);
    assert_int_equal(ehem_logger_key_verify(ctx, info), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_logger_key_free(info);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* logger key challenge (ehem_logger_key_challenge, REQ-SYS-020)              */
/* -------------------------------------------------------------------------- */

/* The challenge pattern c[i] = 0xA2 + i and its encodings, made offline with
 * python (base64.urlsafe_b64encode(...).rstrip(b'='), base64.b64encode): the
 * path form has '-' and '_', the echo is standard base64. */
#define CHAL32_URL "oqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wME"
#define CHAL64_URL \
    "oqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU" \
    "1dbX2Nna29zd3t_g4Q"
#define CHAL32_STD "oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wME="
#define CHAL64_STD \
    "oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU" \
    "1dbX2Nna29zd3t/g4Q=="
#define CHAL31_STD "oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wA=="
#define CHAL33_STD "oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHC"
/* The 32-byte challenge with bit 0 of byte 17 flipped. */
#define CHAL32_FLIP_STD "oqOkpaanqKmqq6ytrq+wsbKytLW2t7i5uru8vb6/wME="
/* 31 bytes of 0x01 (a short key). */
#define B64_31_ONES "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=="

static void chal_pattern(uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(0xA2u + i);
    }
}

/* {"key":…,"nonce":<echo>,"nonce_signed":…} with the 0x01 / 0x03 fillers. */
#define CHAL_REPLY(echo) \
    "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" echo "\"," \
    "\"nonce_signed\":\"" B64_64_THREES "\"}"

/* 32 and 64 bytes → GET /api/logger/key/<43 / 86 chars> byte-exact, no body,
 * scope logger:get (one login for both); the echo → OK with nonce = the
 * challenge, nonce_len = len, key / nonce_signed decoded. */
static void test_logger_key_challenge_paths(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_logger_key_info *info = NULL;
    uint8_t chal[64];
    const fake_captured_request *r;
    (void)state;
    set_now(EJWT_FX_NOW);

    assert_non_null(fake);
    chal_pattern(chal, sizeof chal);
    push_login(fake, "lc");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHAL_REPLY(CHAL32_STD)), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHAL_REPLY(CHAL64_STD)), 0);
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_logger_key_challenge(ctx, chal, 32, &info), EHEM_OK);
    assert_non_null(info);
    assert_int_equal((int)info->nonce_len, 32);
    assert_memory_equal(info->nonce, chal, 32);
    assert_int_equal(info->key[0], 0x01);
    assert_int_equal(info->key[31], 0x01);
    assert_int_equal(info->nonce_signed[0], 0x03);
    assert_int_equal(info->nonce_signed[63], 0x03);
    ehem_logger_key_free(info);
    r = fake_transport_request(fake, 2);
    assert_int_equal(r->method, EHEM_HTTP_GET);
    assert_string_equal(r->path, "/api/logger/key/" CHAL32_URL);
    assert_int_equal((int)strlen(r->path), 16 + 43);
    assert_null(strpbrk(r->path + 16, "+/="));
    assert_null(r->body);
    assert_token_scope(fake, 1, "logger:get");

    info = NULL;
    assert_int_equal(ehem_logger_key_challenge(ctx, chal, 64, &info), EHEM_OK);
    assert_int_equal((int)info->nonce_len, 64);
    assert_memory_equal(info->nonce, chal, 64);
    ehem_logger_key_free(info);
    r = fake_transport_request(fake, 3);
    assert_string_equal(r->path, "/api/logger/key/" CHAL64_URL);
    assert_int_equal((int)strlen(r->path), 16 + 86);
    assert_null(strpbrk(r->path + 16, "+/="));
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* len 0 / 31 / 65, NULL challenge / out / ctx → ARG with zero transport
 * calls (no login either), *out NULL. */
static void test_logger_key_challenge_guards(void **state)
{
    static const size_t bad_len[] = { 0, 31, 65 };
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_logger_key_info *info;
    uint8_t chal[65];
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    assert_non_null(fake);
    memset(chal, 0x42, sizeof chal);
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_logger_key_challenge(NULL, chal, 32, &info),
                     EHEM_ERR_ARG);
    for (i = 0; i < sizeof bad_len / sizeof bad_len[0]; i++) {
        info = (ehem_logger_key_info *)0x1;
        assert_int_equal(ehem_logger_key_challenge(ctx, chal, bad_len[i],
                                                   &info), EHEM_ERR_ARG);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_non_null(strstr(ehem_last_error(ctx)->message, "32..64"));
    }
    info = (ehem_logger_key_info *)0x1;
    assert_int_equal(ehem_logger_key_challenge(ctx, NULL, 32, &info),
                     EHEM_ERR_ARG);
    assert_null(info);
    assert_int_equal(ehem_logger_key_challenge(ctx, chal, 32, NULL),
                     EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "logger/key"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An echo that is not exactly the challenge — one bit flipped, 31 or 33 or
 * 64 bytes, the base64url form (not standard base64), not base64, missing —
 * → PROTOCOL "echoed nonce differs" and *out NULL; a 31-byte key or a
 * 63-byte nonce_signed → PROTOCOL as for ehem_logger_key. */
static void test_logger_key_challenge_bad_reply(void **state)
{
    static const struct {
        const char *what;
        const char *body;
        const char *in_message;
    } rows[] = {
        { "one bit flipped", CHAL_REPLY(CHAL32_FLIP_STD), "echoed nonce" },
        { "31 bytes", CHAL_REPLY(CHAL31_STD), "echoed nonce" },
        { "33 bytes", CHAL_REPLY(CHAL33_STD), "echoed nonce" },
        { "64 bytes", CHAL_REPLY(CHAL64_STD), "echoed nonce" },
        { "the base64url form", CHAL_REPLY(CHAL32_URL), "echoed nonce" },
        { "not base64", CHAL_REPLY("not base64!"), "echoed nonce" },
        { "no nonce",
          "{\"key\":\"" B64_32_ONES "\","
          "\"nonce_signed\":\"" B64_64_THREES "\"}", "echoed nonce" },
        { "a 31-byte key",
          "{\"key\":\"" B64_31_ONES "\",\"nonce\":\"" CHAL32_STD "\","
          "\"nonce_signed\":\"" B64_64_THREES "\"}", "32/64 bytes" },
        { "a 63-byte nonce_signed",
          "{\"key\":\"" B64_32_ONES "\",\"nonce\":\"" CHAL32_STD "\","
          "\"nonce_signed\":\"" B64_63_THREES "\"}", "32/64 bytes" },
    };
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t chal[32];
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    assert_non_null(fake);
    chal_pattern(chal, sizeof chal);
    push_login(fake, "lcb");
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      rows[i].body), 0);
    }
    ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        ehem_logger_key_info *info = (ehem_logger_key_info *)0x1;
        print_message("logger/key challenge reply: %s\n", rows[i].what);
        assert_int_equal(ehem_logger_key_challenge(ctx, chal, 32, &info),
                         EHEM_ERR_PROTOCOL);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_non_null(strstr(ehem_last_error(ctx)->message,
                               rows[i].in_message));
    }
    assert_string_equal(ehem_last_error(ctx)->message,
                        "logger/key: key/nonce_signed must base64-decode to "
                        "32/64 bytes");
    {
        /* The detail of the echo check, verbatim. */
        ehem_logger_key_info *info = NULL;
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                             CHAL_REPLY(CHAL31_STD)), 0);
        assert_int_equal(ehem_logger_key_challenge(ctx, chal, 32, &info),
                         EHEM_ERR_PROTOCOL);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "logger/key: echoed nonce differs from the "
                            "challenge");
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The challenge route's statuses through the device table: 409 → STATE,
 * 403 → SCOPE_DENIED, 400 → ARG, 500 → DEVICE; *out NULL each time. */
static void test_logger_key_challenge_statuses(void **state)
{
    static const struct { long st; ehem_rc rc; } rows[] = {
        { 409, EHEM_ERR_STATE }, { 403, EHEM_ERR_SCOPE_DENIED },
        { 400, EHEM_ERR_ARG }, { 500, EHEM_ERR_DEVICE },
    };
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t chal[40];
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    assert_non_null(fake);
    chal_pattern(chal, sizeof chal);
    push_login(fake, "lcs");
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      rows[i].st, NULL), 0);
    }
    ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        ehem_logger_key_info *info = (ehem_logger_key_info *)0x1;
        assert_int_equal(ehem_logger_key_challenge(ctx, chal, sizeof chal,
                                                   &info), rows[i].rc);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, rows[i].st);
    }
    /* 40 bytes → 54 characters. */
    assert_int_equal((int)strlen(fake_transport_request(fake, 2)->path),
                     16 + 54);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The challenge-then-verify sequence on a fake device: the RFC 8032 TEST 1
 * key's proof over label ‖ bytes 0x00..0x3f (PROOF_SIG_LABEL64) arrives for
 * the 64-byte challenge 0x00..0x3f; the echo check passes and
 * ehem_logger_key_verify accepts it with no further request — and the same
 * reply for another challenge fails the echo check. */
#define SEQ64_URL \
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEy" \
    "MzQ1Njc4OTo7PD0-Pw"
#define SEQ64_STD \
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEy" \
    "MzQ1Njc4OTo7PD0+Pw=="
#define PROOF_SIG_LABEL64_B64 \
    "rQ0p4OdKFm13+5rsvxGttQTelS6LiXPmHUKebTA8AYF3uKYquXX4VziaXwczpMcyfY0x" \
    "c6LXYfpB30UiWSwjBg=="
#define SEQ64_REPLY \
    "{\"key\":\"" PROOF_PUB_B64 "\",\"nonce\":\"" SEQ64_STD "\"," \
    "\"nonce_signed\":\"" PROOF_SIG_LABEL64_B64 "\"}"

static void test_logger_key_challenge_then_verify(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_logger_key_info *info = NULL;
    uint8_t chal[64];
    size_t i;
    (void)state;
    set_now(EJWT_FX_NOW);

    assert_non_null(fake);
    for (i = 0; i < sizeof chal; i++) {
        chal[i] = (uint8_t)i;
    }
    push_login(fake, "lcv");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEQ64_REPLY), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SEQ64_REPLY), 0);
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_logger_key_challenge(ctx, chal, 64, &info), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/logger/key/" SEQ64_URL);
    assert_int_equal((int)info->nonce_len, 64);
    assert_int_equal(ehem_logger_key_verify(ctx, info), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_logger_key_free(info);

    /* The same (replayed) reply to a different challenge: refused. */
    chal[63] ^= 0x01;
    info = (ehem_logger_key_info *)0x1;
    assert_int_equal(ehem_logger_key_challenge(ctx, chal, 64, &info),
                     EHEM_ERR_PROTOCOL);
    assert_null(info);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* logger list                                                                */
/* -------------------------------------------------------------------------- */

static void test_logger_list_page_and_empty(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ll");
    /* The OAS 1.3.1 example (OAS 8130-8136). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":0,\"total\":3,\"listed\":3,\"oldest\":\"62310b2b\","
        "\"newest\":\"62324f10\",\"current\":\"6232a1d0\","
        "\"id\":[\"62310b2b\",\"6231a0c4\",\"62324f10\"]}"), 0);
    /* Without the optional members (and without offset / listed). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"total\":2,\"id\":[\"62310b2b\",\"6231a0c4\"]}"), 0);
    /* No downloadable file: total 0, listed 0, id [], current present. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":20,\"total\":0,\"listed\":0,\"current\":\"6232A1D0\","
        "\"id\":[]}"), 0);
    /* The largest offset and limit the device takes. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"offset\":999999999,\"total\":3,\"listed\":0,\"id\":[]}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_logger_page *page = NULL;

    /* limit 0: the device default — no limit segment. */
    assert_int_equal(ehem_logger_list(ctx, 0, 0, &page), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/logger/list/0");
    assert_int_equal((int)page->offset, 0);
    assert_int_equal((int)page->total, 3);
    assert_int_equal((int)page->listed, 3);
    assert_int_equal((int)page->count, 3);
    assert_string_equal(page->ids[0], "62310b2b");
    assert_string_equal(page->ids[1], "6231a0c4");
    assert_string_equal(page->ids[2], "62324f10");
    assert_string_equal(page->oldest, "62310b2b");
    assert_string_equal(page->newest, "62324f10");
    assert_string_equal(page->current, "6232a1d0");
    ehem_logger_page_free(page);

    /* offset 5, limit 10. Absent members read -1 / NULL. */
    page = NULL;
    assert_int_equal(ehem_logger_list(ctx, 5, 10, &page), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/logger/list/5/10");
    assert_int_equal((int)page->offset, -1);
    assert_int_equal((int)page->listed, -1);
    assert_int_equal((int)page->total, 2);
    assert_int_equal((int)page->count, 2);
    assert_null(page->oldest);
    assert_null(page->newest);
    assert_null(page->current);
    ehem_logger_page_free(page);

    /* A limit over 128 is sent as given (the device caps it); the empty
     * page keeps `current` (either case is a valid id). */
    page = NULL;
    assert_int_equal(ehem_logger_list(ctx, 20, 200, &page), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/logger/list/20/200");
    assert_int_equal((int)page->offset, 20);
    assert_int_equal((int)page->total, 0);
    assert_int_equal((int)page->listed, 0);
    assert_int_equal((int)page->count, 0);
    assert_null(page->ids);
    assert_null(page->oldest);
    assert_null(page->newest);
    assert_string_equal(page->current, "6232A1D0");
    ehem_logger_page_free(page);

    page = NULL;
    assert_int_equal(ehem_logger_list(ctx, 999999999, 999999999, &page),
                     EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/logger/list/999999999/999999999");
    ehem_logger_page_free(page);

    /* Above the device's bound → ARG, nothing sent. */
    page = NULL;
    assert_int_equal(ehem_logger_list(ctx, 1000000000, 0, &page),
                     EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "999999999"));
    assert_int_equal(ehem_logger_list(ctx, 0, 1000000000, &page),
                     EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal((int)fake_transport_request_count(fake), 6);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An oldest / newest / current that is not 8 hex digits → PROTOCOL, no
 * page. */
static void test_logger_list_bad_file_ids(void **state)
{
    static const char *const replies[] = {
        "{\"total\":1,\"listed\":1,\"oldest\":\"62310b2\",\"id\":[\"62310b2b\"]}",
        "{\"total\":1,\"listed\":1,\"newest\":\"6232zz10\",\"id\":[\"62310b2b\"]}",
        "{\"total\":1,\"listed\":1,\"current\":\"6232a1d00\",\"id\":[]}",
        "{\"total\":1,\"listed\":1,\"current\":6232,\"id\":[]}",
    };
    static const char *const member[] = { "oldest", "newest", "current",
                                          "current" };
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "llb");
    for (i = 0; i < sizeof replies / sizeof replies[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      replies[i]), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof replies / sizeof replies[0]; i++) {
        ehem_logger_page *page = NULL;
        assert_int_equal(ehem_logger_list(ctx, 0, 0, &page),
                         EHEM_ERR_PROTOCOL);
        assert_null(page);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_non_null(strstr(ehem_last_error(ctx)->message, member[i]));
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 404 (EPA build or listing failure) → NOT_FOUND; 409 (not initialised /
 * busy) → STATE; 400 (a bad offset or limit) → ARG — the device table. */
static void test_logger_list_404(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ll4");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_logger_page *page = NULL;
    assert_int_equal(ehem_logger_list(ctx, 0, 0, &page), EHEM_ERR_NOT_FOUND);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 404);
    assert_int_equal(ehem_logger_list(ctx, 0, 1, &page), EHEM_ERR_STATE);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_int_equal(ehem_logger_list(ctx, 7, 0, &page), EHEM_ERR_ARG);
    assert_null(page);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* logger get                                                                 */
/* -------------------------------------------------------------------------- */

static void test_logger_get_raw_and_guards(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    /* The format-v2 sample of OAS 1.3.1 8321-8324, CRLF line ends. */
    static const char LOG_TEXT[] =
        "# Encedo nGINE FW v1.3.1\r\n"
        "0|62324f16|0|0|v2|<base64url 96 B>|<base64url 64 B sig>\r\n"
        "1|62324f16|1|0|||<base64url 64 B sig>\r\n";
    static const char *const bad_ids[] = {
        "62324f1",      /* 7 hex digits */
        "62324f100",    /* 9 hex digits */
        "62324g10",     /* a non-hex character */
        "62324f1 ",     /* 8 characters, the last one not hex */
        "list",
        "../cfg",
        "",
    };
    size_t i;

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "lg");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  LOG_TEXT), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  LOG_TEXT), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    uint8_t *data = NULL;
    size_t len = 0;
    assert_int_equal(ehem_logger_get(ctx, "62324f10", &data, &len), EHEM_OK);
    assert_int_equal((int)len, (int)(sizeof LOG_TEXT - 1));
    assert_memory_equal(data, LOG_TEXT, len);   /* verbatim, unparsed */
    ehem_logger_file_free(data);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/logger/62324f10");

    /* Upper-case hex is a valid id too; it goes out as given. */
    data = NULL;
    assert_int_equal(ehem_logger_get(ctx, "62324F10", &data, &len), EHEM_OK);
    assert_int_equal((int)len, (int)(sizeof LOG_TEXT - 1));
    assert_memory_equal(data, LOG_TEXT, len);
    ehem_logger_file_free(data);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/logger/62324F10");

    /* Guards: anything but exactly 8 hex digits never reaches the wire. */
    for (i = 0; i < sizeof bad_ids / sizeof bad_ids[0]; i++) {
        static uint8_t stale;
        data = &stale;                  /* reset to NULL on the refusal */
        len = 7;
        assert_int_equal(ehem_logger_get(ctx, bad_ids[i], &data, &len),
                         EHEM_ERR_ARG);
        assert_null(data);
        assert_int_equal((int)len, 0);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "logger/get: id must be exactly 8 hex digits");
    }
    assert_int_equal(ehem_logger_get(ctx, NULL, &data, &len), EHEM_ERR_ARG);
    assert_int_equal(ehem_logger_get(ctx, "62324f10", NULL, &len),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_logger_get(ctx, "62324f10", &data, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The download's statuses: the route's 409 (the open file of the current
 * session, DEV-438 — was 406) → STATE with the "in use" detail; 404 →
 * NOT_FOUND; a 409 met by the bearer acquisition (the login) keeps the
 * login's own detail. */
static void test_logger_get_statuses(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "lgs");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    uint8_t *data = NULL;
    size_t len = 0;
    assert_int_equal(ehem_logger_get(ctx, "6232a1d0", &data, &len),
                     EHEM_ERR_STATE);
    assert_null(data);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/logger/6232a1d0: HTTP 409"));
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "in use by the current session"));
    assert_int_equal(ehem_logger_get(ctx, "62310b2b", &data, &len),
                     EHEM_ERR_NOT_FOUND);
    assert_null(data);
    assert_int_equal(ehem_last_error(ctx)->http_status, 404);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* The login's 409 (the challenge GET: not initialised / busy). */
    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_logger_get(ctx, "6232a1d0", &data, &len),
                     EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_null(strstr(ehem_last_error(ctx)->message, "in use"));
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* storage                                                                    */
/* -------------------------------------------------------------------------- */

/* The scope carries the arguments: each (disk, mode) is its own token. */
static void test_storage_scope_composition(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "s0");                                          /* 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    push_login(fake, "s1");                                          /* 3,4 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    push_login(fake, "s2");                                          /* 6,7 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);

    /* Read-only disk 0. */
    assert_int_equal(ehem_storage_unlock(ctx, 0, 0), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/storage/unlock");        /* plain path, no /ro */
    assert_token_scope(fake, 1, "storage:disk0");

    /* Read-write disk 1 — a DIFFERENT scope, so a fresh login. */
    assert_int_equal(ehem_storage_unlock(ctx, 1, 1), EHEM_OK);
    assert_token_scope(fake, 4, "storage:disk1:rw");

    /* Lock disk 1 — the no-mode scope, a third token. */
    assert_int_equal(ehem_storage_lock(ctx, 1), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 8)->path,
                        "/api/storage/lock");
    assert_token_scope(fake, 7, "storage:disk1");

    assert_int_equal((int)fake_transport_request_count(fake), 9);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-010, REQ-API-013 (storage 403 → SCOPE_DENIED — the
 * firmware 1.3.1 disk / mode / role refusal, was 406 —, 409 → STATE and the
 * EPA 404 → NOT_FOUND under the 2.0 device table, each with the device
 * status; disks 2, 3 and -1 refused before any I/O) */
static void test_storage_errors_and_guards(void **state)
{
    static const int bad_disks[] = { 2, 3, -1 };
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "se");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 404, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);

    /* Disk range guard → ARG, no I/O, unlock (both modes) and lock. Disk 2
     * (DEBUG firmware builds only) is refused by the binding's own 0..1
     * range check, before any scope is built — the message proves it is
     * that check (REQ-SYS-010, the file header's tag), not the scope
     * validator, which refuses storage:disk2 on its own (test_auth
     * test_scope_value_grammar). */
    for (i = 0; i < sizeof bad_disks / sizeof bad_disks[0]; i++) {
        assert_int_equal(ehem_storage_unlock(ctx, bad_disks[i], 0),
                         EHEM_ERR_ARG);
        assert_int_equal(ehem_storage_unlock(ctx, bad_disks[i], 1),
                         EHEM_ERR_ARG);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "storage/unlock: disk must be 0..1");
        assert_int_equal(ehem_storage_lock(ctx, bad_disks[i]), EHEM_ERR_ARG);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "storage/lock: disk must be 0..1");
    }
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* 403 (scope, role M or a disk digit this build lacks) → SCOPE_DENIED,
     * 409 (FLS / not initialised / busy) → STATE, 404 (EPA) → NOT_FOUND;
     * same-scope token reuse means only ONE login for the three calls. */
    assert_int_equal(ehem_storage_unlock(ctx, 0, 0), EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "storage:disk0"));
    assert_int_equal(ehem_storage_unlock(ctx, 0, 0), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_int_equal(ehem_storage_unlock(ctx, 0, 0), EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(ctx)->http_status, 404);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The lock call's statuses: 403 → SCOPE_DENIED, 409 → STATE.
 * verifies: REQ-SYS-010 */
static void test_storage_lock_statuses(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "sl");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_storage_lock(ctx, 1), EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_int_equal(ehem_storage_lock(ctx, 1), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "/api/storage/lock");
    assert_token_scope(fake, 1, "storage:disk1");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One storage call — `lock` nonzero: ehem_storage_lock(ctx, 1), else
 * ehem_storage_unlock(ctx, 0, 0) — and its route. */
static ehem_rc storage_op(ehem_ctx *ctx, int lock)
{
    return lock ? ehem_storage_lock(ctx, 1) : ehem_storage_unlock(ctx, 0, 0);
}

/* The success rule of one storage call (STEP-M14-195): an empty 200 and an
 * empty 204 from the route → EHEM_OK with a clean detail, the GET sent as
 * request 2; a token-less login 200 (the token POST's {"ok":1}) → the
 * login's EHEM_ERR_PROTOCOL / 200 with the route never sent (two requests,
 * both the login's); an empty challenge 200 → the same, one request. */
static void storage_route_2xx_case(int lock)
{
    static const long ok_status[] = { 200, 204 };
    const char *path = lock ? "/api/storage/lock" : "/api/storage/unlock";
    size_t i;

    set_now(EJWT_FX_NOW);
    for (i = 0; i < sizeof ok_status / sizeof ok_status[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "sr");                                       /* 0,1 */
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      ok_status[i], NULL), 0);
        ehem_ctx *ctx = logged_in_ctx(fake);
        assert_int_equal(storage_op(ctx, lock), EHEM_OK);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_int_equal(ehem_last_error(ctx)->message[0], '\0');
        assert_int_equal((int)fake_transport_request_count(fake), 3);
        assert_int_equal(fake_transport_request(fake, 2)->method, EHEM_HTTP_GET);
        assert_string_equal(fake_transport_request(fake, 2)->path, path);
        assert_token_scope(fake, 1, lock ? "storage:disk1" : "storage:disk0");
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    /* the token POST answers 200 without a token */
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(storage_op(ctx, lock), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "no 'token'"));
    assert_int_equal((int)fake_transport_request_count(fake), 2);
    for (i = 0; i < 2; i++) {
        assert_string_equal(fake_transport_request(fake, i)->path,
                            "/api/auth/token");
    }
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* the challenge GET answers an empty 200 */
    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    ctx = logged_in_ctx(fake);
    assert_int_equal(storage_op(ctx, lock), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_null(strstr(ehem_last_error(ctx)->message, path));
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Success is a 2xx of the storage route's OWN reply, for unlock and lock —
 * never a 200 the bearer acquisition met (the 1.x reading of any PROTOCOL /
 * http_status 200 as success reported a lock that was never sent).
 * verifies: REQ-SYS-010 */
static void test_storage_success_is_route_2xx(void **state)
{
    (void)state;
    storage_route_2xx_case(0);
    storage_route_2xx_case(1);
}

static void test_free_null_safe(void **state)
{
    (void)state;
    ehem_logger_key_free(NULL);
    ehem_logger_page_free(NULL);
    ehem_logger_file_free(NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_logger_key_ok),
        cmocka_unit_test(test_logger_key_statuses),
        cmocka_unit_test(test_logger_key_bad_size),
        cmocka_unit_test(test_logger_key_verify_label),
        cmocka_unit_test(test_logger_key_then_verify),
        cmocka_unit_test(test_logger_key_challenge_paths),
        cmocka_unit_test(test_logger_key_challenge_guards),
        cmocka_unit_test(test_logger_key_challenge_bad_reply),
        cmocka_unit_test(test_logger_key_challenge_statuses),
        cmocka_unit_test(test_logger_key_challenge_then_verify),
        cmocka_unit_test(test_logger_list_page_and_empty),
        cmocka_unit_test(test_logger_list_bad_file_ids),
        cmocka_unit_test(test_logger_list_404),
        cmocka_unit_test(test_logger_get_raw_and_guards),
        cmocka_unit_test(test_logger_get_statuses),
        cmocka_unit_test(test_storage_scope_composition),
        cmocka_unit_test(test_storage_errors_and_guards),
        cmocka_unit_test(test_storage_lock_statuses),
        cmocka_unit_test(test_storage_success_is_route_2xx),
        cmocka_unit_test(test_free_null_safe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

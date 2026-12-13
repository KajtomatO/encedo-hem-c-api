/*
 * test_attest.c — the attestation bindings of firmware 1.3.1 beyond the
 * nonce-less GET (src/proto_system.c): the nonce-bound GET and the signed
 * attestation POST, driven offline through the fake transport.
 *
 * verifies: REQ-SYS-018 (ehem_system_attestation_nonce: a 32- and a 64-byte
 *           challenge → GET /api/system/config/attestation/<43 / 86
 *           chars>, unpadded base64url with '-' and '_' and no '+', '/',
 *           '=', byte-exact against reference encodings made offline, no
 *           body, scope system:config; the OAS 1.3.1 nonce example reply
 *           verbatim; nonce_len 0 / 31 / 65, NULL nonce / out / ctx → ARG
 *           with zero transport calls and a fresh detail; a genuine without
 *           the prefix, with another nonce, a longer nonce segment, three or
 *           five segments, an empty segment, or no genuine → PROTOCOL with
 *           *out NULL; 409 → STATE, 400 → ARG / 400, 500 atecc_5 → DEVICE
 *           with the tag in device_payload; a never-logged-in context →
 *           EHEM_ERR_AUTH_EXPIRED with nothing sent, as the nonce-less GET:
 *           scope system:config, D11),
 *           REQ-SYS-019 (ehem_system_attest: the device-only bodies
 *           {"nonce","aud"} for 32- and 64-byte nonces byte-exact; kid,
 *           include_metadata and the four pop methods — pop_args {},
 *           verifier_eph_pub, ciphertext, enc — byte-exact, none for NONE
 *           even with a pop_arg (with and without kid), the 70 / 1568
 *           byte boundaries sent; the token choice: without kid no header
 *           before any login and a 401 → AUTH_FAILED with the log-in hint, a
 *           cached keymgmt:use bearer of another key reused with no
 *           acquisition, a session with an empty cache → one keymgmt:search
 *           login; with kid exactly keymgmt:use:<kid> in the caller's hex
 *           case, the per-KID bearer of an earlier ehem_sign reused; every
 *           pre-validation case → ARG with zero transport calls and no
 *           acquisition, kid on an http:// context included; abi_size: too
 *           small → ARG, fields beyond it read as zero; the OAS example JWT
 *           → jwt verbatim, header_json / payload_json the decoded
 *           segments; a reply without attestation, a non-string, two or
 *           four segments, an empty segment, padding or a '+' in a segment,
 *           a header or a signature of 1 mod 4 characters (one / five),
 *           a header that is an array / not JSON / has a NUL / trailing
 *           bytes, a payload that is a string → PROTOCOL with *out NULL;
 *           400 → ARG, 403 → SCOPE_DENIED with the kid detail, 409 → STATE,
 *           418 → ARG, 500 atecc_6 → DEVICE with the tag, empty 500 →
 *           DEVICE; ehem_attest_params_init stamps abi_size and zeroes;
 *           the frees NULL-safe)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "ehem/system.h"
#include "proto_auth.h"       /* internal: clock / KDF seams, acquisitions */
#include "ejwt.h"             /* internal: base64url for crafted tokens */
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

#define FAST_KDF_ITERS 1000
#define FAR_EXP ((int64_t)EJWT_FX_NOW + 100000)

#define ATT_PATH "/api/system/config/attestation"
#define KID_LO   "65d73cc0f9e79dfaf2371f97fc5799e4"
#define KID_UP   "65D73CC0F9E79DFAF2371F97FC5799E4"
#define KID_B    "09bd0958e1499ecfd51ea62a3f49a84c"

#define HINT "device is initialised: log in first (ehem_login or " \
             "ehem_login_mobile)"

/* The challenge pattern p[i] = 0xA2 + i and its encodings, made offline with
 * python (base64.urlsafe_b64encode(...).rstrip(b'='), base64.b64encode). */
#define NONCE32_URL "oqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wME"
#define NONCE64_URL \
    "oqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU" \
    "1dbX2Nna29zd3t_g4Q"
#define NONCE32_STD "oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wME="
#define NONCE64_STD \
    "oqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU" \
    "1dbX2Nna29zd3t/g4Q=="

/* The <SKID>.<TS>.<SIG> tail of the OAS 1.3.1 nonce example (2931). */
#define GEN_TAIL \
    ".FgGbp8ddkg5JjxKlt36pUNHKKQQ=.MTc5NDU3NjI0MQ==.7c5ee794usph3MBmjgiyW4h" \
    "FzxC3A8NCv4SQrmmhyHxuJA9RI9TZZnzEZjWwiFkxr2b2lX/gIRmMcmjp8Qa4Dg=="
/* Its nonce segment (OAS 9005) and those 32 bytes. */
#define OAS_NONCE_URL "0_Q1mVztdnCQ79uYI4mKmM6OvgopFAeaj5z5IKOkzRA"
static const uint8_t OAS_NONCE[32] = {
    0xd3, 0xf4, 0x35, 0x99, 0x5c, 0xed, 0x76, 0x70, 0x90, 0xef, 0xdb, 0x98,
    0x23, 0x89, 0x8a, 0x98, 0xce, 0x8e, 0xbe, 0x0a, 0x29, 0x14, 0x07, 0x9a,
    0x8f, 0x9c, 0xf9, 0x20, 0xa3, 0xa4, 0xcd, 0x10
};
/* The crt of the same example (OAS 2930). */
#define OAS_CRT \
    "MIICBTCCAaugAwIBAgICAK8wCgYIKoZIzj0EAwIwQTELMAkGA1UEBhMCVUsxEzARBgNV" \
    "BAoMCkVuY2VkbyBMdGQxHTAbBgNVBAMMFEVuY2VkbyBQUEEgRGV2aWNlIENBMCAXDTI2" \
    "MDMwMjAwMDAwMFoYDzIwNTEwMzAyMDAwMDAwWjBAMQswCQYDVQQGEwJVSzETMBEGA1UE" \
    "CgwKRW5jZWRvIEx0ZDEcMBoGA1UEAwwTIzAxMjNhNWY2MWM5ZTJkNGJlZTBZMBMGByqG" \
    "SM49AgEGCCqGSM49AwEHA0IABPEun7kkLNMTgPS5OhOhVyF0ZtLg/st4jIdY+pbcJeMY" \
    "aV0KWJmOFDkpVB2Q5mv3C8B4v/BrPqiT+nWVPjpas9ejgZEwgY4wDAYDVR0TAQH/BAIw" \
    "ADAdBgNVHQ4EFgQU3Osd456KNpsy49XnydzOCL+KWr0wHwYDVR0jBBgwFoAU91TkFGP4" \
    "b5BTMfw9MUbwkR99DGwwDgYDVR0PAQH/BAQDAgeAMC4GA1UdEQQnMCWgIwYJKwYBBAGD" \
    "tycBoBYEFKUkvJfX3EHnOB6bd6TrpNWAIdl6MAoGCCqGSM49BAMCA0gAMEUCIQD0NsEn" \
    "Yx0itdSMpkrvpVav/oZGX3cTsFR53J88pa/5PAIgJRkcJMV8/C/zdKCgKHaTFYlU2cpu" \
    "9dRzCXx7g44BiWw="

/* The OAS 1.3.1 JWT header / payload examples (10871-10877, 10914-10945) as
 * compact JSON, their base64url segments and a 64-byte signature segment
 * (bytes 0x40..0x7f), made offline with python. */
#define JWT_HDR \
    "{\"alg\":\"ES256\",\"typ\":\"encedo-attest+jwt\",\"kid\":" \
    "\"16019ba7c75d920e498f12a5b77ea950d1ca2904\",\"jwk\":{\"kty\":\"EC\"," \
    "\"crv\":\"P-256\",\"x\":\"nC5nH5eFaR_NLJ5YNtpyHyyO-5V0L4R6frdJlt2N1-I\"," \
    "\"y\":\"av6YNjpKUsTnevSa6how-5Wp5NjWLFO_4ehXGpAif88\"}}"
#define JWT_PL \
    "{\"iss\":\"https://attest.encedo.com\",\"aud\":\"encedo-cctest-t13\"," \
    "\"iat\":1794576183,\"exp\":1794576483,\"nonce\":" \
    "\"kahb5gWnPbLS3e6EVvlqhVqQbbRHI780OUNnQQAJUAY=\",\"jti\":" \
    "\"c5e747b6-822e-4515-8d1f-6cc2f1b1c0f0\",\"device\":{\"hwv\":" \
    "\"PPA rev 2.2\",\"fwv\":\"Encedo nGINE FW v1.3.1-DIAG-DEBUG\",\"blv\":" \
    "\"Encedo Secure Bootloader v2.0.2\",\"assurance\":\"hard\",\"cc_mode\":0," \
    "\"policy\":[\"raw_ecdh_enabled\",\"pubkey_in_search\"," \
    "\"pubkey_in_list\"]},\"auth\":{\"v\":1,\"iat\":1794576182,\"age\":1," \
    "\"mth\":\"pwd\",\"tts\":true},\"key\":{\"type\":\"SECP256R1\"," \
    "\"pubkey\":{\"primary\":\"Avr0+OGWpKaPRRFRv4O5KEPfFuLs2+vcNmtHyffXueVB\"}," \
    "\"modes\":[\"ExDSA\"],\"properties\":{\"privatekey\":true," \
    "\"derived\":false},\"created\":1794576182,\"updated\":1794576182," \
    "\"label\":\"T-13 SECP256R1-ExDSA doc\",\"descr\":" \
    "\"Q0NURVNUOlQtMTMgU0VDUDI1NlIxLUV4RFNBIGRvYw==\",\"kid\":" \
    "\"65d73cc0f9e79dfaf2371f97fc5799e4\"},\"pop\":{\"signature\":" \
    "\"vvfBxndJ40jN7ihSveSdBLodhkvvmYFJr+9gaGlDmG+Cd4QF3H5fitEKtoDpIQsRekEv5" \
    "gJhCW6c/o7j02J5jA==\"}}"
#define JWT_HDR_SEG \
    "eyJhbGciOiJFUzI1NiIsInR5cCI6ImVuY2Vkby1hdHRlc3Qrand0Iiwia2lkIjoiMTYw" \
    "MTliYTdjNzVkOTIwZTQ5OGYxMmE1Yjc3ZWE5NTBkMWNhMjkwNCIsImp3ayI6eyJrdHki" \
    "OiJFQyIsImNydiI6IlAtMjU2IiwieCI6Im5DNW5INWVGYVJfTkxKNVlOdHB5SHl5Ty01" \
    "VjBMNFI2ZnJkSmx0Mk4xLUkiLCJ5IjoiYXY2WU5qcEtVc1RuZXZTYTZob3ctNVdwNU5q" \
    "V0xGT180ZWhYR3BBaWY4OCJ9fQ"
#define JWT_PL_SEG \
    "eyJpc3MiOiJodHRwczovL2F0dGVzdC5lbmNlZG8uY29tIiwiYXVkIjoiZW5jZWRvLWNj" \
    "dGVzdC10MTMiLCJpYXQiOjE3OTQ1NzYxODMsImV4cCI6MTc5NDU3NjQ4Mywibm9uY2Ui" \
    "OiJrYWhiNWdXblBiTFMzZTZFVnZscWhWcVFiYlJISTc4ME9VTm5RUUFKVUFZPSIsImp0" \
    "aSI6ImM1ZTc0N2I2LTgyMmUtNDUxNS04ZDFmLTZjYzJmMWIxYzBmMCIsImRldmljZSI6" \
    "eyJod3YiOiJQUEEgcmV2IDIuMiIsImZ3diI6IkVuY2VkbyBuR0lORSBGVyB2MS4zLjEt" \
    "RElBRy1ERUJVRyIsImJsdiI6IkVuY2VkbyBTZWN1cmUgQm9vdGxvYWRlciB2Mi4wLjIi" \
    "LCJhc3N1cmFuY2UiOiJoYXJkIiwiY2NfbW9kZSI6MCwicG9saWN5IjpbInJhd19lY2Ro" \
    "X2VuYWJsZWQiLCJwdWJrZXlfaW5fc2VhcmNoIiwicHVia2V5X2luX2xpc3QiXX0sImF1" \
    "dGgiOnsidiI6MSwiaWF0IjoxNzk0NTc2MTgyLCJhZ2UiOjEsIm10aCI6InB3ZCIsInR0" \
    "cyI6dHJ1ZX0sImtleSI6eyJ0eXBlIjoiU0VDUDI1NlIxIiwicHVia2V5Ijp7InByaW1h" \
    "cnkiOiJBdnIwK09HV3BLYVBSUkZSdjRPNUtFUGZGdUxzMit2Y05tdEh5ZmZYdWVWQiJ9" \
    "LCJtb2RlcyI6WyJFeERTQSJdLCJwcm9wZXJ0aWVzIjp7InByaXZhdGVrZXkiOnRydWUs" \
    "ImRlcml2ZWQiOmZhbHNlfSwiY3JlYXRlZCI6MTc5NDU3NjE4MiwidXBkYXRlZCI6MTc5" \
    "NDU3NjE4MiwibGFiZWwiOiJULTEzIFNFQ1AyNTZSMS1FeERTQSBkb2MiLCJkZXNjciI6" \
    "IlEwTlVSVk5VT2xRdE1UTWdVMFZEVURJMU5sSXhMVVY0UkZOQklHUnZZdz09Iiwia2lk" \
    "IjoiNjVkNzNjYzBmOWU3OWRmYWYyMzcxZjk3ZmM1Nzk5ZTQifSwicG9wIjp7InNpZ25h" \
    "dHVyZSI6InZ2ZkJ4bmRKNDBqTjdpaFN2ZVNkQkxvZGhrdnZtWUZKcis5Z2FHbERtRytD" \
    "ZDRRRjNINWZpdEVLdG9EcElRc1Jla0V2NWdKaENXNmMvbzdqMDJKNWpBPT0ifX0"
#define JWT_SIG_SEG \
    "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFy" \
    "c3R1dnd4eXp7fH1-fw"
#define JWT_OAS JWT_HDR_SEG "." JWT_PL_SEG "." JWT_SIG_SEG

/* A 33-byte verifier argument (bytes 0x10..0x30) and its standard base64. */
#define ARG33_STD "EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8w"

/* -------------------------------------------------------------------------- */
/* helpers                                                                    */
/* -------------------------------------------------------------------------- */

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

static ehem_ctx *ctx_url(ehem_transport *fake, const char *url)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create(url, &opts, &ctx), EHEM_OK);
    return ctx;
}

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    return ctx_url(fake, "https://hem.local");
}

static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

static void push(ehem_transport *fake, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, body),
                     0);
}

/* "hdr.<b64url {"exp":…,"k":tag}>.sig" — a bearer whose exp the cache reads. */
static void make_token(int64_t exp, const char *tag, char *out, size_t cap)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                     (long long)exp, tag);
    size_t sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                                   sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(out, cap, "hdr.%s.sig", seg);
}

/* One passphrase login's two replies: the challenge, then the token. */
static void push_login(ehem_transport *fake, const char *tag)
{
    char tok[256], resp[400];
    push(fake, 200, CHALLENGE_JSON);
    make_token(FAR_EXP, tag, tok, sizeof tok);
    snprintf(resp, sizeof resp, "{\"token\":\"%s\"}", tok);
    push(fake, 200, resp);
}

static void assert_bearer(ehem_transport *fake, size_t i, const char *tag)
{
    char tok[256], want[300];
    make_token(FAR_EXP, tag, tok, sizeof tok);
    snprintf(want, sizeof want, "Bearer %s", tok);
    assert_non_null(fake_transport_request_header(fake, i, "Authorization"));
    assert_string_equal(fake_transport_request_header(fake, i, "Authorization"),
                        want);
}

/* The eJWT `scope` claim of login POST `i`, as JSON text (the payload's last
 * member) — the helper of test_random.c. */
static void assert_post_scope(ehem_transport *fake, size_t i,
                              const char *want_json)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    const char *q, *d1, *d2, *s;
    char ejwt[1024], payload[1024];
    uint8_t raw[1024];
    size_t len, n;

    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/auth/token");
    assert_memory_equal(r->body, "{\"auth\":\"", 9);
    q = (const char *)r->body + 9;
    len = strcspn(q, "\"");
    assert_true(len < sizeof ejwt);
    memcpy(ejwt, q, len);
    ejwt[len] = '\0';
    d1 = strchr(ejwt, '.');
    assert_non_null(d1);
    d2 = strchr(d1 + 1, '.');
    assert_non_null(d2);
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    assert_int_not_equal(n, (size_t)-1);
    assert_true(n < sizeof payload);
    memcpy(payload, raw, n);
    payload[n] = '\0';
    s = strstr(payload, "\"scope\":");
    assert_non_null(s);
    s += 8;
    len = strlen(s);
    assert_true(len >= 2 && s[len - 1] == '}');
    assert_int_equal((int)(len - 1), (int)strlen(want_json));
    assert_memory_equal(s, want_json, len - 1);
}

/* p[i] = 0xA2 + i — the challenge pattern of the reference encodings. */
static void pattern(uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(0xA2u + i);
    }
}

/* Bytes 0x10, 0x11, ... — the verifier argument pattern. */
static void arg_pattern(uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(0x10u + i);
    }
}

/* Queue {"attestation":"<b64url hdr>.<b64url pl>.<sig>"} built from texts. */
static void push_jwt(ehem_transport *fake, const char *hdr, const char *pl,
                     const char *sig)
{
    char h[512], p[512], body[1200];
    assert_int_not_equal(ehem_b64url_encode((const uint8_t *)hdr, strlen(hdr),
                                            h, sizeof h), (size_t)-1);
    assert_int_not_equal(ehem_b64url_encode((const uint8_t *)pl, strlen(pl),
                                            p, sizeof p), (size_t)-1);
    snprintf(body, sizeof body, "{\"attestation\":\"%s.%s.%s\"}", h, p, sig);
    push(fake, 200, body);
}

/* A small valid token reply. */
static void push_ok_jwt(ehem_transport *fake)
{
    push_jwt(fake, "{\"alg\":\"ES256\",\"typ\":\"encedo-attest+jwt\"}",
             "{\"aud\":\"ehemtest\",\"device\":{}}", JWT_SIG_SEG);
}

/* Leave a device error with a payload on the context (system/version 500),
 * which a refusal that follows must replace. */
static void stale_500(ehem_transport *fake, ehem_ctx *ctx)
{
    ehem_version_info *v = NULL;
    push(fake, 500, "{\"stale\":1}");
    assert_int_not_equal(ehem_system_version(ctx, &v), EHEM_OK);
    assert_null(v);
    assert_non_null(ehem_last_error(ctx)->device_payload);
}

/* A device-only params set: 32-byte pattern nonce, aud "ehemtest". */
static void base_params(ehem_attest_params *p, uint8_t nonce[64])
{
    pattern(nonce, 64);
    ehem_attest_params_init(p);
    p->nonce = nonce;
    p->nonce_len = 32;
    p->aud = "ehemtest";
}

/* -------------------------------------------------------------------------- */
/* GET attestation with a nonce (REQ-SYS-018)                                 */
/* -------------------------------------------------------------------------- */

/* 32 and 64 bytes → the unpadded base64url path (43 / 86 chars, '-' and '_'
 * present, no '+' '/' '='), byte-exact; GET, no body; the bound reply → OK
 * with the members; scope system:config — one login serves both calls. */
static void test_nonce_paths(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attestation_info *a = NULL;
    uint8_t nonce[64];
    const fake_captured_request *r;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    pattern(nonce, sizeof nonce);
    push_login(fake, "an");
    push(fake, 200, "{\"crt\":\"Q1JU\",\"genuine\":\"" NONCE32_URL GEN_TAIL
                    "\"}");
    push(fake, 200, "{\"csr\":\"Q1NS\",\"key\":\"S0VZ\",\"genuine\":\""
                    NONCE64_URL GEN_TAIL "\"}");
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 32, &a),
                     EHEM_OK);
    assert_non_null(a);
    assert_string_equal(a->crt_b64, "Q1JU");
    assert_null(a->csr_b64);
    assert_null(a->key_b64);
    assert_string_equal(a->genuine, NONCE32_URL GEN_TAIL);
    ehem_attestation_free(a);
    r = fake_transport_request(fake, 2);
    assert_int_equal(r->method, EHEM_HTTP_GET);
    assert_string_equal(r->path, ATT_PATH "/" NONCE32_URL);
    assert_int_equal((int)strlen(r->path), (int)strlen(ATT_PATH "/") + 43);
    assert_null(strpbrk(r->path + strlen(ATT_PATH "/"), "+/="));
    assert_null(r->body);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_post_scope(fake, 1, "\"system:config\"");

    a = NULL;
    assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 64, &a),
                     EHEM_OK);
    assert_null(a->crt_b64);
    assert_string_equal(a->csr_b64, "Q1NS");
    assert_string_equal(a->key_b64, "S0VZ");
    ehem_attestation_free(a);
    r = fake_transport_request(fake, 3);
    assert_string_equal(r->path, ATT_PATH "/" NONCE64_URL);
    assert_int_equal((int)strlen(r->path), (int)strlen(ATT_PATH "/") + 86);
    assert_null(strpbrk(r->path + strlen(ATT_PATH "/"), "+/="));
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The OAS 1.3.1 nonce example (8993-9006, 2928-2931): its 32 bytes → its
 * path segment, and its reply verbatim. */
static void test_nonce_oas_example(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attestation_info *a = NULL;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    push_login(fake, "ao");
    push(fake, 200, "{\"crt\":\"" OAS_CRT "\",\"genuine\":\"" OAS_NONCE_URL
                    GEN_TAIL "\"}");
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_system_attestation_nonce(ctx, OAS_NONCE,
                                                   sizeof OAS_NONCE, &a),
                     EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        ATT_PATH "/" OAS_NONCE_URL);
    assert_string_equal(a->crt_b64, OAS_CRT);
    assert_string_equal(a->genuine, OAS_NONCE_URL GEN_TAIL);
    ehem_attestation_free(a);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* nonce_len 0 / 31 / 65, NULL nonce / out / ctx → ARG with zero transport
 * calls; each refusal replaces a stale device error (http_status 0, no
 * payload, the call named). */
static void test_nonce_guards(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attestation_info *a = (ehem_attestation_info *)0x1;
    uint8_t nonce[65];
    static const size_t bad_len[] = { 0, 31, 65 };
    size_t i, before;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    memset(nonce, 0x5A, sizeof nonce);
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_system_attestation_nonce(NULL, nonce, 32, &a),
                     EHEM_ERR_ARG);
    for (i = 0; i < sizeof bad_len / sizeof bad_len[0]; i++) {
        stale_500(fake, ctx);
        before = fake_transport_request_count(fake);
        a = (ehem_attestation_info *)0x1;
        assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, bad_len[i],
                                                       &a), EHEM_ERR_ARG);
        assert_null(a);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_null(ehem_last_error(ctx)->device_payload);
        assert_non_null(strstr(ehem_last_error(ctx)->message, "32..64"));
        assert_int_equal(fake_transport_request_count(fake), before);
    }
    stale_500(fake, ctx);
    before = fake_transport_request_count(fake);
    a = (ehem_attestation_info *)0x1;
    assert_int_equal(ehem_system_attestation_nonce(ctx, NULL, 32, &a),
                     EHEM_ERR_ARG);
    assert_null(a);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 32, NULL),
                     EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "system/config/attestation"));
    assert_int_equal(fake_transport_request_count(fake), before);
    /* Nothing but the stale version GETs reached the transport: no login. */
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A genuine that is not bound to the sent challenge → PROTOCOL, *out NULL:
 * the nonce-less form, another challenge, the challenge as a prefix of a
 * longer segment, three or five segments, an empty segment; no genuine. */
static void test_nonce_unbound(void **state)
{
    static const char *const bodies[] = {
        "{\"crt\":\"Q1JU\",\"genuine\":\"FgGbp8ddkg5JjxKlt36pUNHKKQQ=."
        "MTc5NDU3NjI0MQ==.c2ln\"}",
        "{\"genuine\":\"" OAS_NONCE_URL GEN_TAIL "\"}",
        "{\"genuine\":\"" NONCE32_URL "A" GEN_TAIL "\"}",
        "{\"genuine\":\"" NONCE32_URL ".FgGbp8ddkg5JjxKlt36pUNHKKQQ=.c2ln\"}",
        "{\"genuine\":\"" NONCE32_URL GEN_TAIL ".eHg=\"}",
        "{\"genuine\":\"" NONCE32_URL ".FgGbp8ddkg5JjxKlt36pUNHKKQQ=..c2ln\"}",
        "{\"genuine\":\"" NONCE32_URL ".FgGbp8ddkg5JjxKlt36pUNHKKQQ=.TS.\"}",
        "{\"genuine\":\"" NONCE32_URL "\"}",
    };
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t nonce[32];
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    pattern(nonce, sizeof nonce);
    push_login(fake, "au");
    for (i = 0; i < sizeof bodies / sizeof bodies[0]; i++) {
        push(fake, 200, bodies[i]);
    }
    push(fake, 200, "{\"crt\":\"Q1JU\"}");
    ctx = logged_in_ctx(fake);

    for (i = 0; i < sizeof bodies / sizeof bodies[0]; i++) {
        ehem_attestation_info *a = (ehem_attestation_info *)0x1;
        print_message("unbound genuine case %u\n", (unsigned)i);
        assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 32, &a),
                         EHEM_ERR_PROTOCOL);
        assert_null(a);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_non_null(strstr(ehem_last_error(ctx)->message,
                               "genuine token is not bound to the sent "
                               "nonce"));
    }
    {
        ehem_attestation_info *a = (ehem_attestation_info *)0x1;
        assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 32, &a),
                         EHEM_ERR_PROTOCOL);
        assert_null(a);
        assert_non_null(strstr(ehem_last_error(ctx)->message, "'genuine'"));
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 409 → STATE, 400 → ARG / 400, 500 atecc_5 → DEVICE with the bare tag in
 * device_payload; *out NULL each time. */
static void test_nonce_statuses(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attestation_info *a = (ehem_attestation_info *)0x1;
    uint8_t nonce[48];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    pattern(nonce, sizeof nonce);
    push_login(fake, "as");
    push(fake, 409, NULL);
    push(fake, 400, NULL);
    push(fake, 500, "atecc_5");
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 48, &a),
                     EHEM_ERR_STATE);
    assert_null(a);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    a = (ehem_attestation_info *)0x1;
    assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 48, &a),
                     EHEM_ERR_ARG);
    assert_null(a);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    a = (ehem_attestation_info *)0x1;
    assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 48, &a),
                     EHEM_ERR_DEVICE);
    assert_null(a);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_string_equal(ehem_last_error(ctx)->device_payload, "atecc_5");
    /* 48 bytes → 64 characters. */
    assert_int_equal((int)strlen(fake_transport_request(fake, 2)->path),
                     (int)strlen(ATT_PATH "/") + 64);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Both GET forms request scope system:config (D11), so a context that never
 * logged in gets EHEM_ERR_AUTH_EXPIRED with nothing sent — no tokenless GET,
 * although the device would answer one before its initialisation (only the
 * POST without kid has that path). */
static void test_nonce_needs_session(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attestation_info *a = (ehem_attestation_info *)0x1;
    uint8_t nonce[64];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    pattern(nonce, sizeof nonce);
    ctx = ctx_url(fake, "http://hem.local");

    assert_int_equal(ehem_system_attestation_nonce(ctx, nonce, 32, &a),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_null(a);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "system:config"));
    a = (ehem_attestation_info *)0x1;
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_ERR_AUTH_EXPIRED);
    assert_null(a);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "system:config"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* POST attestation (REQ-SYS-019)                                             */
/* -------------------------------------------------------------------------- */

/* A device-only token on a context that never logged in: POST exactly
 * {"nonce":<std b64>,"aud":<aud>} (32 and 64 bytes; also for NONE with a
 * stray pop_arg_len), no Authorization header (rule 3), the OAS example JWT
 * → jwt verbatim, header / payload decoded. */
static void test_attest_device_only(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    ehem_attest_token *t = NULL;
    uint8_t nonce[64];
    const fake_captured_request *r;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_with(fake);
    base_params(&p, nonce);
    push(fake, 200, "{\"attestation\":\"" JWT_OAS "\"}");
    push_ok_jwt(fake);

    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    assert_non_null(t);
    assert_string_equal(t->jwt, JWT_OAS);
    assert_string_equal(t->header_json, JWT_HDR);
    assert_string_equal(t->payload_json, JWT_PL);
    ehem_attest_token_free(t);
    r = fake_transport_request(fake, 0);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, ATT_PATH);
    assert_string_equal((const char *)r->body,
                        "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\"ehemtest\"}");
    assert_string_equal(fake_transport_request_header(fake, 0, "Content-Type"),
                        "application/json");
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));

    t = NULL;
    p.nonce_len = 64;
    p.aud = "encedo-cctest-t13";
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    assert_string_equal(t->header_json,
                        "{\"alg\":\"ES256\",\"typ\":\"encedo-attest+jwt\"}");
    assert_string_equal(t->payload_json, "{\"aud\":\"ehemtest\",\"device\":{}}");
    ehem_attest_token_free(t);
    assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                        "{\"nonce\":\"" NONCE64_STD "\","
                        "\"aud\":\"encedo-cctest-t13\"}");
    assert_null(fake_transport_request_header(fake, 1, "Authorization"));

    /* EHEM_ATTEST_POP_NONE does not read pop_arg / pop_arg_len (REQ-SYS-019
     * refuses a pop_arg only with SIGNATURE): a length without bytes is
     * still the device-only body. */
    t = NULL;
    base_params(&p, nonce);
    p.pop_arg_len = 33;
    push_ok_jwt(fake);
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\"ehemtest\"}");
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* With kid: the body carries kid as given, include_metadata true and pop_args
 * per method — {} / verifier_eph_pub / ciphertext / enc (standard base64 of
 * pop_arg), none for NONE even with a pop_arg — byte-exact; one
 * keymgmt:use:<kid> login serves every call; the 70 / 1568-byte boundaries
 * are sent. */
static void test_attest_kid_bodies(void **state)
{
    static const struct {
        ehem_attest_pop pop;
        bool meta;
        const char *tail;
        bool arg;          /* a pop_arg also for a method that takes none */
    } rows[] = {
        { EHEM_ATTEST_POP_NONE, false, "}", false },
        { EHEM_ATTEST_POP_NONE, true, ",\"include_metadata\":true}", false },
        /* NONE sends no pop_args, whatever pop_arg holds (REQ-SYS-019). */
        { EHEM_ATTEST_POP_NONE, false, "}", true },
        { EHEM_ATTEST_POP_SIGNATURE, true,
          ",\"include_metadata\":true,\"pop_args\":{}}", false },
        { EHEM_ATTEST_POP_SIGNATURE, false, ",\"pop_args\":{}}", false },
        { EHEM_ATTEST_POP_ECDH, false,
          ",\"pop_args\":{\"verifier_eph_pub\":\"" ARG33_STD "\"}}", false },
        { EHEM_ATTEST_POP_KEM, true,
          ",\"include_metadata\":true,\"pop_args\":{\"ciphertext\":\""
          ARG33_STD "\"}}", false },
        { EHEM_ATTEST_POP_HPKE, false,
          ",\"pop_args\":{\"enc\":\"" ARG33_STD "\"}}", false },
    };
    static const struct {
        ehem_attest_pop pop;
        size_t len;
        const char *member;
    } edges[] = {
        { EHEM_ATTEST_POP_ECDH, 70, "\"verifier_eph_pub\":\"" },
        { EHEM_ATTEST_POP_KEM, 1568, "\"ciphertext\":\"" },
        { EHEM_ATTEST_POP_HPKE, 1568, "\"enc\":\"" },
    };
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    uint8_t nonce[64];
    uint8_t arg[1568];
    size_t i, n;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    arg_pattern(arg, sizeof arg);
    push_login(fake, "kb");
    for (i = 0; i < sizeof rows / sizeof rows[0] + 3; i++) {
        push_ok_jwt(fake);
    }
    ctx = logged_in_ctx(fake);

    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        char want[512];
        ehem_attest_token *t = NULL;

        base_params(&p, nonce);
        p.kid = KID_LO;
        p.include_metadata = rows[i].meta;
        p.pop = rows[i].pop;
        if (rows[i].pop >= EHEM_ATTEST_POP_ECDH || rows[i].arg) {
            p.pop_arg = arg;
            p.pop_arg_len = 33;
        }
        print_message("kid body row %u\n", (unsigned)i);
        assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
        ehem_attest_token_free(t);
        snprintf(want, sizeof want,
                 "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\"ehemtest\","
                 "\"kid\":\"" KID_LO "\"%s", rows[i].tail);
        assert_string_equal((const char *)fake_transport_request(fake, 2 + i)
                                ->body, want);
        assert_bearer(fake, 2 + i, "kb");
    }
    assert_post_scope(fake, 1, "\"keymgmt:use:" KID_LO "\"");

    n = 2 + sizeof rows / sizeof rows[0];
    for (i = 0; i < sizeof edges / sizeof edges[0]; i++) {
        ehem_attest_token *t = NULL;
        const char *body, *b64;
        size_t want_len = 4 * ((edges[i].len + 2) / 3);

        base_params(&p, nonce);
        p.kid = KID_LO;
        p.pop = edges[i].pop;
        p.pop_arg = arg;
        p.pop_arg_len = edges[i].len;
        assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
        ehem_attest_token_free(t);
        body = (const char *)fake_transport_request(fake, n + i)->body;
        b64 = strstr(body, edges[i].member);
        assert_non_null(b64);
        b64 += strlen(edges[i].member);
        assert_int_equal((int)strcspn(b64, "\""), (int)want_len);
    }
    assert_int_equal((int)fake_transport_request_count(fake), (int)n + 3);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* With kid the scope is keymgmt:use:<kid> in the caller's hex case: an
 * uppercase kid reuses the bearer an ehem_sign on that kid cached (no new
 * login); the lowercase spelling is another scope — one more login whose
 * eJWT requests keymgmt:use:<lowercase>. */
static void test_attest_kid_scope(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    ehem_attest_token *t = NULL;
    ehem_signature *sig = NULL;
    uint8_t nonce[64];
    const uint8_t msg[3] = { 1, 2, 3 };

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    push_login(fake, "su");                                   /* 0, 1 */
    push(fake, 200, "{\"sign\":\"BAULDA==\"}");               /* 2 */
    push_ok_jwt(fake);                                        /* 3 */
    push_login(fake, "sl");                                   /* 4, 5 */
    push_ok_jwt(fake);                                        /* 6 */
    ctx = logged_in_ctx(fake);

    assert_int_equal(ehem_sign(ctx, KID_UP, EHEM_SIGN_ALG_ED25519, msg,
                               sizeof msg, NULL, 0, 0, &sig), EHEM_OK);
    ehem_signature_free(sig);
    assert_post_scope(fake, 1, "\"keymgmt:use:" KID_UP "\"");

    base_params(&p, nonce);
    p.kid = KID_UP;
    p.pop = EHEM_ATTEST_POP_SIGNATURE;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_bearer(fake, 3, "su");
    assert_non_null(strstr((const char *)fake_transport_request(fake, 3)->body,
                           "\"kid\":\"" KID_UP "\""));
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

    t = NULL;
    p.kid = KID_LO;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_post_scope(fake, 5, "\"keymgmt:use:" KID_LO "\"");
    assert_bearer(fake, 6, "sl");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 2);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Without kid, the any-token rule (D11): never logged in → no header and an
 * initialised device's 401 → AUTH_FAILED / 401 with the hint, one request;
 * a cached keymgmt:use bearer of another key (from ehem_key_get) is reused
 * with no acquisition; a session with an empty cache → one keymgmt:search
 * login, its bearer sent. */
static void test_attest_any_token(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    ehem_attest_token *t = (ehem_attest_token *)0x1;
    ehem_key_details *d = NULL;
    uint8_t nonce[64];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);

    /* Rule 3. */
    ctx = ctx_with(fake);
    base_params(&p, nonce);
    push(fake, 401, NULL);
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_ERR_AUTH_FAILED);
    assert_null(t);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_string_equal(ehem_last_error(ctx)->message,
                        ATT_PATH ": HTTP 401 (" HINT ")");
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Rule 1: the keymgmt:use:<KID_B> bearer of an ehem_key_get. */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    push_login(fake, "kg");                                   /* 0, 1 */
    push(fake, 200, "{\"created\":1794823000,\"type\":"
                    "\"ATT,PKEY,ECDH,ExDSA,SECP256R1\",\"label\":\"k1\","
                    "\"updated\":1794823100,\"pubkey\":\"AQID\"}"); /* 2 */
    assert_int_equal(ehem_key_get(ctx, KID_B, &d), EHEM_OK);
    ehem_key_details_free(d);
    push_ok_jwt(fake);                                        /* 3 */
    t = NULL;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_bearer(fake, 3, "kg");
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* Rule 2: a session, nothing cached → one keymgmt:search login. */
    fake = fake_transport_new();
    assert_non_null(fake);
    ctx = logged_in_ctx(fake);
    push_login(fake, "ks");                                   /* 0, 1 */
    push_ok_jwt(fake);                                        /* 2 */
    push_ok_jwt(fake);                                        /* 3 */
    t = NULL;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_post_scope(fake, 1, "\"keymgmt:search\"");
    assert_bearer(fake, 2, "ks");
    t = NULL;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_bearer(fake, 3, "ks");
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* One pre-validation refusal: ARG, *out NULL, http_status 0, no payload (a
 * stale device error replaced), nothing sent and no bearer acquired. */
static void expect_refused(ehem_transport *fake, ehem_ctx *ctx,
                           const ehem_attest_params *p, const char *what,
                           const char *in_message)
{
    ehem_attest_token *t = (ehem_attest_token *)0x1;
    size_t before;

    print_message("refused: %s\n", what);
    stale_500(fake, ctx);
    before = fake_transport_request_count(fake);
    assert_int_equal(ehem_system_attest(ctx, p, &t), EHEM_ERR_ARG);
    assert_null(t);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "system/attest"));
    if (in_message != NULL) {
        assert_non_null(strstr(ehem_last_error(ctx)->message, in_message));
    }
    assert_int_equal(fake_transport_request_count(fake), before);
    assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);
}

/* Every pre-validation case → ARG with zero transport calls and no token
 * request, on a session (whose first scoped call would log in). */
static void test_attest_guards(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    ehem_attest_token *t = (ehem_attest_token *)0x1;
    uint8_t nonce[65];
    uint8_t arg[1569];
    char aud65[66];

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    arg_pattern(arg, sizeof arg);
    memset(aud65, 'a', 65);
    aud65[65] = '\0';
    ctx = logged_in_ctx(fake);

    /* NULL ctx / params / out. */
    base_params(&p, nonce);
    assert_int_equal(ehem_system_attest(NULL, &p, &t), EHEM_ERR_ARG);
    assert_null(t);
    expect_refused(fake, ctx, NULL, "NULL params", "ehem_attest_params_init");
    stale_500(fake, ctx);
    assert_int_equal(ehem_system_attest(ctx, &p, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);

    /* abi_size 0 (a struct never passed through the init) and 1. */
    base_params(&p, nonce);
    p.abi_size = 0;
    expect_refused(fake, ctx, &p, "abi_size 0", "ehem_attest_params_init");
    p.abi_size = 1;
    expect_refused(fake, ctx, &p, "abi_size 1", "ehem_attest_params_init");

    /* The nonce. */
    base_params(&p, nonce);
    p.nonce = NULL;
    expect_refused(fake, ctx, &p, "NULL nonce", "32..64");
    base_params(&p, nonce);
    p.nonce_len = 31;
    expect_refused(fake, ctx, &p, "nonce 31", "32..64");
    p.nonce_len = 65;
    expect_refused(fake, ctx, &p, "nonce 65", "32..64");
    p.nonce_len = 0;
    expect_refused(fake, ctx, &p, "nonce 0", "32..64");

    /* aud: NULL, empty, 65 characters, a control byte, DEL, non-ASCII. */
    base_params(&p, nonce);
    p.aud = NULL;
    expect_refused(fake, ctx, &p, "NULL aud", "aud");
    p.aud = "";
    expect_refused(fake, ctx, &p, "empty aud", "aud");
    p.aud = aud65;
    expect_refused(fake, ctx, &p, "65-char aud", "aud");
    p.aud = "ehem\ttest";
    expect_refused(fake, ctx, &p, "aud with a tab", "aud");
    p.aud = "ehem\x1f";
    expect_refused(fake, ctx, &p, "aud with 0x1f", "aud");
    p.aud = "ehem\x7f";
    expect_refused(fake, ctx, &p, "aud with DEL", "aud");
    p.aud = "caf\xc3\xa9";
    expect_refused(fake, ctx, &p, "non-ASCII aud", "aud");

    /* kid: 31 / 33 characters, a non-hex character. */
    base_params(&p, nonce);
    p.kid = "65d73cc0f9e79dfaf2371f97fc5799e";
    expect_refused(fake, ctx, &p, "kid 31", "kid");
    p.kid = KID_LO "0";
    expect_refused(fake, ctx, &p, "kid 33", "kid");
    p.kid = "65d73cc0f9e79dfaf2371f97fc5799eg";
    expect_refused(fake, ctx, &p, "kid with g", "kid");

    /* The pop value and its argument. */
    base_params(&p, nonce);
    p.kid = KID_LO;
    p.pop = (ehem_attest_pop)5;
    expect_refused(fake, ctx, &p, "pop 5", "unknown pop");
    p.pop = (ehem_attest_pop)-1;
    expect_refused(fake, ctx, &p, "pop -1", "unknown pop");
    p.pop = EHEM_ATTEST_POP_SIGNATURE;
    p.pop_arg = arg;
    p.pop_arg_len = 33;
    expect_refused(fake, ctx, &p, "SIGNATURE with a pop_arg", "SIGNATURE");
    p.pop_arg = NULL;
    expect_refused(fake, ctx, &p, "SIGNATURE with a pop_arg_len",
                   "SIGNATURE");
    /* (NONE with a pop_arg is no refusal: nothing is sent for it — the
     * device-only and kid body tests.) */
    p.pop = EHEM_ATTEST_POP_ECDH;
    p.pop_arg_len = 0;
    expect_refused(fake, ctx, &p, "ECDH without a pop_arg", "ECDH");
    p.pop_arg_len = 33;
    expect_refused(fake, ctx, &p, "ECDH, NULL pop_arg behind a length",
                   "ECDH");
    p.pop_arg = arg;
    p.pop_arg_len = 0;
    expect_refused(fake, ctx, &p, "ECDH, an empty pop_arg", "ECDH");
    p.pop_arg_len = 71;
    expect_refused(fake, ctx, &p, "ECDH 71", "1..70");
    p.pop = EHEM_ATTEST_POP_KEM;
    p.pop_arg_len = 1569;
    expect_refused(fake, ctx, &p, "KEM 1569", "1..1568");
    p.pop_arg = NULL;
    p.pop_arg_len = 0;
    expect_refused(fake, ctx, &p, "KEM without a pop_arg", "KEM");
    p.pop = EHEM_ATTEST_POP_HPKE;
    p.pop_arg = arg;
    p.pop_arg_len = 1569;
    expect_refused(fake, ctx, &p, "HPKE 1569", "1..1568");
    p.pop_arg = NULL;
    p.pop_arg_len = 0;
    expect_refused(fake, ctx, &p, "HPKE without a pop_arg", "HPKE");

    /* A pop method or include_metadata without kid. */
    base_params(&p, nonce);
    p.pop = EHEM_ATTEST_POP_SIGNATURE;
    expect_refused(fake, ctx, &p, "SIGNATURE without kid", "need a kid");
    p.pop = EHEM_ATTEST_POP_ECDH;
    p.pop_arg = arg;
    p.pop_arg_len = 33;
    expect_refused(fake, ctx, &p, "ECDH without kid", "need a kid");
    base_params(&p, nonce);
    p.include_metadata = true;
    expect_refused(fake, ctx, &p, "include_metadata without kid",
                   "need a kid");
    ehem_ctx_destroy(ctx);

    /* kid on an http:// context (the device's 418), even on a session. */
    ctx = ctx_url(fake, "http://hem.local");
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    base_params(&p, nonce);
    p.kid = KID_LO;
    expect_refused(fake, ctx, &p, "kid over http://", "TLS required");
    p.pop = EHEM_ATTEST_POP_SIGNATURE;
    expect_refused(fake, ctx, &p, "kid + PoP over http://", "TLS required");
    /* Without kid the device serves plain HTTP: sent (any token → a
     * keymgmt:search login on this session). */
    base_params(&p, nonce);
    push_login(fake, "hp");
    push_ok_jwt(fake);
    t = NULL;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* abi_size: a caller built against a smaller struct is read only as far as
 * its abi_size reaches — fields beyond it read as zero (here kid, pop and
 * pop_arg sit behind the boundary: a device-only body is sent); 64 printable
 * characters of aud (sent JSON-escaped, byte-exact) and a 64-byte nonce are
 * the upper bounds that pass. */
static void test_attest_abi_and_bounds(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    ehem_attest_token *t = NULL;
    uint8_t nonce[64];
    char aud64[65], want[256];
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_with(fake);
    push_ok_jwt(fake);
    push_ok_jwt(fake);

    base_params(&p, nonce);
    p.abi_size = offsetof(ehem_attest_params, kid);
    p.kid = KID_LO;                              /* beyond abi_size: ignored */
    p.include_metadata = true;
    p.pop = (ehem_attest_pop)99;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_string_equal((const char *)fake_transport_request(fake, 0)->body,
                        "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\"ehemtest\"}");

    for (i = 0; i < 64; i++) {
        aud64[i] = (char)(0x20 + (i * 3) % 0x5F);   /* 0x20..0x7E */
    }
    aud64[64] = '\0';
    aud64[1] = '~';
    aud64[2] = ' ';
    aud64[3] = '"';             /* the pattern holds '\\' (i = 20) and '/' */
    base_params(&p, nonce);
    p.aud = "x";
    p.nonce_len = 64;
    t = NULL;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    snprintf(want, sizeof want, "{\"nonce\":\"%s\",\"aud\":\"x\"}",
             NONCE64_STD);
    assert_string_equal((const char *)fake_transport_request(fake, 1)->body,
                        want);
    ehem_ctx_destroy(ctx);

    /* A 64-character printable aud (62 distinct characters: space, '~',
     * '"', '\\', '/', letters, digits) is sent byte for byte, only '"' and
     * '\\' escaped — the JSON text below made offline with python
     * json.dumps, which escapes '/' no more than cJSON does. */
    ctx = ctx_with(fake);
    push_ok_jwt(fake);
    base_params(&p, nonce);
    p.aud = aud64;
    t = NULL;
    assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_OK);
    ehem_attest_token_free(t);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(
        (const char *)fake_transport_request(fake, 2)->body,
        "{\"nonce\":\"" NONCE32_STD "\",\"aud\":\""
        " ~ \\\",/258;>ADGJMPSVY\\\\_behknqtwz}!$'*-0369<?BEHKNQTWZ]`cfilorux{~"
        "\"}");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The reply must be three non-empty base64url segments whose first two
 * decode to JSON objects; anything else → PROTOCOL / 200, *out NULL. */
static void test_attest_bad_replies(void **state)
{
    static const struct {
        const char *what;
        const char *hdr;   /* NULL: `body` is the whole reply */
        const char *pl;
        const char *body;
    } rows[] = {
        { "no attestation", NULL, NULL, "{\"token\":\"a.b.c\"}" },
        { "attestation a number", NULL, NULL, "{\"attestation\":7}" },
        { "two segments", NULL, NULL,
          "{\"attestation\":\"" JWT_HDR_SEG "." JWT_PL_SEG "\"}" },
        { "four segments", NULL, NULL,
          "{\"attestation\":\"" JWT_OAS ".QUFB\"}" },
        { "an empty signature", NULL, NULL,
          "{\"attestation\":\"" JWT_HDR_SEG "." JWT_PL_SEG ".\"}" },
        { "an empty header", NULL, NULL,
          "{\"attestation\":\"." JWT_PL_SEG "." JWT_SIG_SEG "\"}" },
        { "padding in the payload", NULL, NULL,
          "{\"attestation\":\"" JWT_HDR_SEG ".e30=." JWT_SIG_SEG "\"}" },
        { "a '+' in the signature", NULL, NULL,
          "{\"attestation\":\"" JWT_HDR_SEG "." JWT_PL_SEG ".QU+B\"}" },
        { "a header of one character", NULL, NULL,
          "{\"attestation\":\"e." JWT_PL_SEG "." JWT_SIG_SEG "\"}" },
        /* The signature segment is never decoded: only its length can show
         * that it is no base64url (1 mod 4 characters encode no byte). */
        { "a signature of one character", NULL, NULL,
          "{\"attestation\":\"" JWT_HDR_SEG "." JWT_PL_SEG ".Q\"}" },
        { "a signature of five characters", NULL, NULL,
          "{\"attestation\":\"" JWT_HDR_SEG "." JWT_PL_SEG ".QUFBQ\"}" },
        { "a header that is an array", "[\"ES256\"]", "{}", NULL },
        { "a header that is not JSON", "ES256", "{}", NULL },
        { "a header with trailing bytes", "{\"a\":1}x", "{}", NULL },
        { "a header with a NUL", NULL, NULL,
          "{\"attestation\":\"eyJhIjoxfQA.e30." JWT_SIG_SEG "\"}" },
        /* {"a":"x<NUL>y"}: cJSON takes the raw NUL inside the string, so
         * only the NUL check refuses a header_json that C would cut short. */
        { "a NUL inside a header string", NULL, NULL,
          "{\"attestation\":\"eyJhIjoieAB5In0.e30." JWT_SIG_SEG "\"}" },
        { "a payload that is a string", "{}", "\"x\"", NULL },
        { "an empty JSON payload", "{}", " ", NULL },
    };
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    uint8_t nonce[64];
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    ctx = ctx_with(fake);
    base_params(&p, nonce);
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        if (rows[i].hdr != NULL) {
            push_jwt(fake, rows[i].hdr, rows[i].pl, JWT_SIG_SEG);
        } else {
            push(fake, 200, rows[i].body);
        }
    }
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        ehem_attest_token *t = (ehem_attest_token *)0x1;
        print_message("bad reply: %s\n", rows[i].what);
        assert_int_equal(ehem_system_attest(ctx, &p, &t), EHEM_ERR_PROTOCOL);
        assert_null(t);
        assert_int_equal(ehem_last_error(ctx)->http_status, 200);
        assert_non_null(strstr(ehem_last_error(ctx)->message,
                               "system/attest"));
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 400 → ARG / 400, 403 (kid) → SCOPE_DENIED with the kid rule, 409 → STATE,
 * 418 → ARG / 418, 500 atecc_6 → DEVICE with the tag, an empty 500 → DEVICE;
 * *out NULL each time. */
static void test_attest_statuses(void **state)
{
    static const struct {
        long status;
        const char *body;
        ehem_rc rc;
    } rows[] = {
        { 400, NULL, EHEM_ERR_ARG },
        { 403, NULL, EHEM_ERR_SCOPE_DENIED },
        { 409, NULL, EHEM_ERR_STATE },
        { 418, NULL, EHEM_ERR_ARG },
        { 500, "atecc_6", EHEM_ERR_DEVICE },
        { 500, NULL, EHEM_ERR_DEVICE },
    };
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_attest_params p;
    uint8_t nonce[64];
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_non_null(fake);
    push_login(fake, "st");
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        push(fake, rows[i].status, rows[i].body);
    }
    ctx = logged_in_ctx(fake);
    base_params(&p, nonce);
    p.kid = KID_LO;
    p.pop = EHEM_ATTEST_POP_SIGNATURE;

    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        ehem_attest_token *t = (ehem_attest_token *)0x1;
        const ehem_error *e;
        print_message("status %ld\n", rows[i].status);
        assert_int_equal(ehem_system_attest(ctx, &p, &t), rows[i].rc);
        assert_null(t);
        e = ehem_last_error(ctx);
        assert_int_equal(e->http_status, rows[i].status);
        if (rows[i].status == 403) {
            assert_string_equal(e->message,
                                ATT_PATH ": HTTP 403 (attestation with kid "
                                "needs a bearer scoped exactly "
                                "keymgmt:use:<kid> from a non-master session "
                                "on an initialised device)");
        }
        if (rows[i].body != NULL) {
            assert_string_equal(e->device_payload, rows[i].body);
        }
    }
    /* One login for all six. */
    assert_int_equal((int)fake_transport_request_count(fake), 8);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* ehem_attest_params_init zeroes the struct and stamps abi_size; the frees
 * and the init are NULL-safe. */
static void test_attest_init_and_free(void **state)
{
    ehem_attest_params p;

    (void)state;
    memset(&p, 0xA5, sizeof p);
    ehem_attest_params_init(&p);
    assert_int_equal((int)p.abi_size, (int)sizeof p);
    assert_null(p.nonce);
    assert_int_equal((int)p.nonce_len, 0);
    assert_null(p.aud);
    assert_null(p.kid);
    assert_false(p.include_metadata);
    assert_int_equal(p.pop, EHEM_ATTEST_POP_NONE);
    assert_null(p.pop_arg);
    assert_int_equal((int)p.pop_arg_len, 0);
    ehem_attest_params_init(NULL);
    ehem_attest_token_free(NULL);
    ehem_attestation_free(NULL);
    assert_int_equal(EHEM_ATTEST_NONCE_MIN, 32);
    assert_int_equal(EHEM_ATTEST_NONCE_MAX, 64);
    assert_int_equal(EHEM_ATTEST_POP_NONE, 0);
    assert_int_equal(EHEM_ATTEST_POP_HPKE, 4);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* REQ-SYS-018: GET with a nonce. */
        cmocka_unit_test(test_nonce_paths),
        cmocka_unit_test(test_nonce_oas_example),
        cmocka_unit_test(test_nonce_guards),
        cmocka_unit_test(test_nonce_unbound),
        cmocka_unit_test(test_nonce_statuses),
        cmocka_unit_test(test_nonce_needs_session),
        /* REQ-SYS-019: POST. */
        cmocka_unit_test(test_attest_device_only),
        cmocka_unit_test(test_attest_kid_bodies),
        cmocka_unit_test(test_attest_kid_scope),
        cmocka_unit_test(test_attest_any_token),
        cmocka_unit_test(test_attest_guards),
        cmocka_unit_test(test_attest_abi_and_bounds),
        cmocka_unit_test(test_attest_bad_replies),
        cmocka_unit_test(test_attest_statuses),
        cmocka_unit_test(test_attest_init_and_free),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

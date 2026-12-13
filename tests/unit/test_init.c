/*
 * test_init.c — the device-initialisation binding (src/proto_auth.c
 * ehem_device_init) driven offline through the fake transport.
 *
 * verifies: REQ-AUTH-011 (GET challenge → PBKDF2 user key + master key →
 *           MASTER-signed init JWT → POST sequence; the posted JWT carries the
 *           full eJWT header the firmware requires (alg + ecdh — what the
 *           Manager really sends), the claims jti / aud / exp = the
 *           challenge's / iat / iss = master public key / cfg with the 13
 *           fields the SDK always sends and the Manager defaults, and an
 *           HMAC-SHA256 tag the test recomputes from ECDH(master, spk); the
 *           returned system:config bearer is cached and the passphrase
 *           session is in place; rev 4 (firmware 1.3.1): cfg.policy from the
 *           EHEM_POLICY_* bits as an array in bit order, no member for 0, an
 *           unknown bit → EHEM_ERR_ARG with zero requests; cfg.cc_mode never
 *           sent; user / email > 63, hostname > 55, origin > 127 bytes and a
 *           storage_mode outside 80/81/83/160/161/163 → EHEM_ERR_ARG with zero
 *           requests, the bounds and the six modes accepted and sent as
 *           given; 403 → EHEM_ERR_DEVICE "device RTC not set", 409 →
 *           EHEM_ERR_STATE and exactly ONE unauthenticated
 *           GET /api/system/status naming the cause (already initialised —
 *           with the running disk format when the status shows one — / busy
 *           formatting / self-test failure / the three-way text), 406 →
 *           EHEM_ERR_DEVICE with the retryable-write detail, 500 →
 *           EHEM_ERR_DEVICE "may already be initialised" (commit) / "could
 *           not be built" (challenge), 401 → EHEM_ERR_AUTH_FAILED, 400 →
 *           EHEM_ERR_ARG with http_status 400 — on both legs (the challenge's
 *           dispatcher 400 / 401 with the table's detail); policy unread for
 *           a caller whose abi_size predates it; a 200 without token →
 *           EHEM_OK with no cache entry (the next
 *           ensure_token runs a login exchange); a reply without instanceid →
 *           EHEM_ERR_PROTOCOL; a base64 DER csr returned byte-exact;
 *           REQ-AUTH-003 + REQ-API-013: 403 on either init leg →
 *           EHEM_ERR_DEVICE "device RTC not set", 409 → EHEM_ERR_STATE, 400
 *           → EHEM_ERR_ARG — the 2.0 device table;
 *           required-field and abi_size validation with zero traffic;
 *           optional reply fields and a NULL out)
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
#include "ehem/system.h"      /* EHEM_POLICY_* */
#include "proto_auth.h"       /* internal: ensure-token + clock/KDF seams */
#include "ejwt.h"             /* internal: base64 codecs */
#include "json.h"             /* internal: inspect the posted body */
#include "crypto_shim.h"      /* internal: recompute keys and the tag */
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#define FAST_KDF_ITERS 1000

/* The init challenge the fake device serves (same eid/spk/jti as the login
 * fixture; exp is the challenge deadline the init JWT must echo). */
#define INIT_CHALLENGE_JSON \
    "{\"exp\":2000000000,\"spk\":\"" EJWT_FX_SPK "\",\"jti\":\"" EJWT_FX_JTI "\"," \
    "\"genuine\":\"GENUINE-CHALLENGE\",\"eid\":\"" EJWT_FX_EID "\"}"

/* The login challenge (GET /api/auth/token) for the passphrase session the
 * init leaves behind. */
#define LOGIN_CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

/* A minimal successful init reply (token-less forms are built per test). */
#define INIT_REPLY_MIN "{\"instanceid\":\"uuid-min\",\"token\":\"hdr.e30.sig\"}"

/* GET /api/system/status replies for the 409 probe (OAS 1.3.1 9998-10090):
 * an initialised device omits `inited`; an uninitialised one sends
 * "inited":false. STATUS_INITED is what firmware 1.3.1 shows right after an
 * init (the PPA formats its disks only once initialised); STATUS_FORMATTING
 * (`inited:false` with a running format) is REQ-AUTH-011's busy cause, which
 * 1.3.1 does not produce — kept for the REQ's order. */
#define STATUS_INITED \
    "{\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":0,\"cc_mode\":0," \
    "\"format\":\"status3\"}"
#define STATUS_INITED_DONE \
    "{\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":0,\"cc_mode\":0," \
    "\"format\":\"done\"}"
#define STATUS_INITED_IDLE \
    "{\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":0,\"cc_mode\":0}"
#define STATUS_FORMATTING \
    "{\"inited\":false,\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":0," \
    "\"cc_mode\":0,\"format\":\"status3\"}"
#define STATUS_FLS \
    "{\"inited\":false,\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":4," \
    "\"cc_mode\":0}"
#define STATUS_PLAIN \
    "{\"inited\":false,\"ctx\":0,\"uptime\":100,\"temp\":31,\"fls_state\":0," \
    "\"cc_mode\":0,\"format\":\"done\"}"

#define THREE_WAY "already initialised, busy, or in a self-test failure state"

/* A base64 DER PKCS#10 (version 0) CSR — the OAS 1.3.1 example of the
 * AuthInitReply `csr` (OAS 1000): 384 bytes of DER, no PEM armour. */
#define CSR_B64 \
    "MIIBfDCCASECAQAwdDELMAkGA1UEBhMCVUsxFzAVBgNVBAoMDkVuY2VkbyBMaW1pdGVkMRIw" \
    "EAYDVQQLDAlFbmNlZG9LZXkxFzAVBgNVBAMMDmVwYTExNy5lbmNlLmRvMR8wHQYJKoZIhvcN" \
    "AQkBFhB1c2VyQGV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEoCxBQJZb" \
    "aCb/JbazieQvv9+L4la4kj2Gkt5Z/L2qJOHczLVMoyGhRBTuFYiWS6t0dQxrSLcFuX97C0kk" \
    "AA9586BLMEkGCSqGSIb3DQEJDjE8MDowGQYDVR0RBBIwEIIOZXBhMTE3LmVuY2UuZG8wHQYD" \
    "VR0OBBYEFAVrffX+4vck1dWPck6mGCBxonnAMAoGCCqGSM49BAMCA0kAMEYCIQDFRMqlP6jv" \
    "KH895BZJxYyUz0ZY6cJpu7lj0JWog8GqowIhALdVI4Sq96/IA+A4c8t8kSuORlhVs7BilC2U" \
    "dnLxmJFV"
#define CSR_DER_LEN 384

static const uint8_t MASTER[EHEM_MASTER_SECRET_SIZE] = {
     1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

static void set_now(int64_t now)
{
    g_now = now;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(FAST_KDF_ITERS);
}

/* A wiped device has no HTTPS — the context is created with its http:// URL. */
static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("http://hem.local", &opts, &ctx), EHEM_OK);
    return ctx;
}

/* A bearer with a readable far-future exp, as the device returns one. */
static void make_token(char *out, size_t cap, const char *tag)
{
    char payload[96], seg[160];
    int m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"%s\"}",
                     (long long)(EJWT_FX_NOW + 100000), tag);
    size_t n = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg, sizeof seg);
    assert_int_not_equal(n, (size_t)-1);
    snprintf(out, cap, "hdr.%s.sig", seg);
}

static void fill_params(ehem_init_params *p)
{
    ehem_init_params_init(p);
    p->passphrase        = EJWT_FX_PASSPHRASE;
    p->master_secret     = MASTER;
    p->user              = "alice";
    p->email             = "alice@example.com";
    p->hostname          = "my.ence.do";
    p->ip                = "192.168.7.1/24";
    p->storage_mode      = 83;
    p->storage_disk0size = 8388608;
    p->gen_csr           = 1;
}

/* Split "h.p.s" into NUL-terminated copies (the payload is the long one). */
static void split_jwt(const char *jwt, char *h, size_t hcap,
                      char *p, size_t pcap, char *s, size_t scap)
{
    const char *d1 = strchr(jwt, '.');
    const char *d2 = d1 ? strchr(d1 + 1, '.') : NULL;
    assert_non_null(d1);
    assert_non_null(d2);
    assert_true((size_t)(d1 - jwt) < hcap);
    assert_true((size_t)(d2 - d1 - 1) < pcap);
    assert_true(strlen(d2 + 1) < scap);
    memcpy(h, jwt, (size_t)(d1 - jwt));       h[d1 - jwt] = '\0';
    memcpy(p, d1 + 1, (size_t)(d2 - d1 - 1)); p[d2 - d1 - 1] = '\0';
    strcpy(s, d2 + 1);
}

/* The claims of the init JWT posted as request `i` (the caller frees them;
 * the cfg is ehem_json_get(claims, "cfg")). */
static ehem_json *posted_claims(ehem_transport *fake, size_t i)
{
    static char h[256], pl[4096], sig[128];
    static uint8_t plbuf[4096];
    const fake_captured_request *post = fake_transport_request(fake, i);
    const char *jwt = NULL;
    ehem_json *body, *claims;
    size_t pn;

    assert_non_null(post);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/auth/init");
    body = ehem_json_parse((const char *)post->body, post->body_len);
    assert_non_null(body);
    assert_true(ehem_json_get_string(body, "init", &jwt));
    split_jwt(jwt, h, sizeof h, pl, sizeof pl, sig, sizeof sig);
    ehem_json_free(body);
    pn = ehem_b64url_decode(pl, strlen(pl), plbuf, sizeof plbuf);
    assert_int_not_equal(pn, (size_t)-1);
    claims = ehem_json_parse((const char *)plbuf, pn);
    assert_non_null(claims);
    assert_non_null(ehem_json_get(claims, "cfg"));
    return claims;
}

/* Queue a challenge and the commit's reply. */
static void push_init(ehem_transport *fake, long status, const char *reply)
{
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  INIT_CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, reply), 0);
}

static void expect_detail(const ehem_ctx *ctx, const char *needle)
{
    const char *m = ehem_last_error(ctx)->message;
    if (m == NULL || strstr(m, needle) == NULL) {
        fail_msg("detail '%s' lacks '%s'", m != NULL ? m : "(null)", needle);
    }
}

/* The full happy path: the exact JWT the Manager would have built. */
static void test_init_full(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    char token[256];
    make_token(token, sizeof token, "init");
    char reply[1200];
    snprintf(reply, sizeof reply,
             "{\"reboot_required\":true,\"instanceid\":\"uuid-init-1\","
             "\"token\":\"%s\",\"csr\":\"" CSR_B64 "\",\"genuine\":\"GEN-2\"}",
             token);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, INIT_CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply), 0);

    ehem_ctx *ctx = ctx_with(fake);
    ehem_init_params p;
    fill_params(&p);
    ehem_init_info *info = NULL;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_OK);
    assert_non_null(info);
    assert_true(info->reboot_required);
    assert_string_equal(info->instanceid, "uuid-init-1");
    /* The csr is base64 DER, passed through byte-exact (no PEM armour). */
    assert_non_null(info->csr);
    assert_string_equal(info->csr, CSR_B64);
    {
        uint8_t der[512];
        size_t dn = ehem_b64_std_decode(info->csr, strlen(info->csr), der, sizeof der);
        assert_int_equal(dn, CSR_DER_LEN);
        assert_int_equal(der[0], 0x30);                    /* SEQUENCE */
        assert_int_equal(4 + (((size_t)der[2] << 8) | der[3]), CSR_DER_LEN);
    }
    assert_string_equal(info->genuine, "GEN-2");
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* Leg 1: unauthenticated GET. */
    const fake_captured_request *get = fake_transport_request(fake, 0);
    assert_int_equal(get->method, EHEM_HTTP_GET);
    assert_string_equal(get->path, "/api/auth/init");
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));

    /* Leg 2: POST {"init": "<jwt>"}, no bearer. */
    const fake_captured_request *post = fake_transport_request(fake, 1);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/auth/init");
    assert_null(fake_transport_request_header(fake, 1, "Authorization"));
    assert_string_equal(fake_transport_request_header(fake, 1, "Content-Type"),
                        "application/json");
    ehem_json *body = ehem_json_parse((const char *)post->body, post->body_len);
    assert_non_null(body);
    const char *jwt = NULL;
    assert_true(ehem_json_get_string(body, "init", &jwt));

    static char h[256], pl[2048], sig[128];
    split_jwt(jwt, h, sizeof h, pl, sizeof pl, sig, sizeof sig);

    /* Header: byte-exact what the Manager sends. The firmware refuses a header
     * without "alg":"HS256" with 401 before checking the signature (the bare
     * {"ecdh":"x25519"} this test once pinned failed the first live init), and
     * keys the HMAC with ECDH only when "ecdh":"x25519" is present. */
    uint8_t hdr[256];
    size_t hn = ehem_b64url_decode(h, strlen(h), hdr, sizeof hdr);
    assert_int_equal(hn, strlen(EHEM_EJWT_HEADER));
    assert_memory_equal(hdr, EHEM_EJWT_HEADER, hn);
    hdr[hn] = '\0';
    assert_non_null(strstr((const char *)hdr, "\"alg\":\"HS256\""));
    assert_non_null(strstr((const char *)hdr, "\"ecdh\":\"x25519\""));

    /* The personas, recomputed exactly as the binding must have done. */
    uint8_t seed[32], user_priv[32], user_pub[32], master_priv[32], master_pub[32];
    assert_int_equal(ehem_kdf_pbkdf2_sha256((const uint8_t *)EJWT_FX_PASSPHRASE,
                                            strlen(EJWT_FX_PASSPHRASE),
                                            (const uint8_t *)EJWT_FX_EID, strlen(EJWT_FX_EID),
                                            FAST_KDF_ITERS, seed, sizeof seed), EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, user_priv, user_pub), EHEM_OK);
    assert_int_equal(ehem_x25519_keypair_from_seed(MASTER, master_priv, master_pub), EHEM_OK);
    char user_b64[64], master_b64[64];
    assert_int_not_equal(ehem_b64_std_encode(user_pub, 32, user_b64, sizeof user_b64), (size_t)-1);
    assert_int_not_equal(ehem_b64_std_encode(master_pub, 32, master_b64, sizeof master_b64), (size_t)-1);

    /* Claims. */
    uint8_t plbuf[2048];
    size_t pn = ehem_b64url_decode(pl, strlen(pl), plbuf, sizeof plbuf);
    assert_int_not_equal(pn, (size_t)-1);
    ehem_json *claims = ehem_json_parse((const char *)plbuf, pn);
    assert_non_null(claims);
    const char *s = NULL;
    int64_t n64 = 0;
    bool b = false;
    assert_true(ehem_json_get_string(claims, "jti", &s)); assert_string_equal(s, EJWT_FX_JTI);
    assert_true(ehem_json_get_string(claims, "aud", &s)); assert_string_equal(s, EJWT_FX_SPK);
    assert_true(ehem_json_get_int64(claims, "exp", &n64)); assert_true(n64 == 2000000000);
    assert_true(ehem_json_get_int64(claims, "iat", &n64)); assert_true(n64 == EJWT_FX_NOW);
    assert_true(ehem_json_get_string(claims, "iss", &s)); assert_string_equal(s, master_b64);
    assert_false(ehem_json_has(claims, "scope"));         /* not a login eJWT */

    const ehem_json *cfg = ehem_json_get(claims, "cfg");
    assert_non_null(cfg);
    assert_true(ehem_json_get_string(cfg, "masterkey", &s)); assert_string_equal(s, master_b64);
    assert_true(ehem_json_get_string(cfg, "userkey", &s));   assert_string_equal(s, user_b64);
    assert_true(ehem_json_get_string(cfg, "user", &s));      assert_string_equal(s, "alice");
    assert_true(ehem_json_get_string(cfg, "email", &s));     assert_string_equal(s, "alice@example.com");
    assert_true(ehem_json_get_string(cfg, "hostname", &s));  assert_string_equal(s, "my.ence.do");
    assert_true(ehem_json_get_string(cfg, "ip", &s));        assert_string_equal(s, "192.168.7.1/24");
    assert_true(ehem_json_get_int64(cfg, "storage_mode", &n64));      assert_true(n64 == 83);
    assert_true(ehem_json_get_int64(cfg, "storage_disk0size", &n64)); assert_true(n64 == 8388608);
    assert_true(ehem_json_get_bool(cfg, "dnsd", &b));            assert_false(b);
    assert_true(ehem_json_get_bool(cfg, "trusted_ts", &b));      assert_true(b);
    assert_true(ehem_json_get_bool(cfg, "trusted_backend", &b)); assert_true(b);
    assert_true(ehem_json_get_bool(cfg, "allow_keysearch", &b)); assert_true(b);
    assert_true(ehem_json_get_string(cfg, "origin", &s));        assert_string_equal(s, "*");
    assert_true(ehem_json_get_int64(cfg, "ctx", &n64));          assert_true(n64 == 0);
    assert_true(ehem_json_get_bool(cfg, "gen_csr", &b));         assert_true(b);
    /* policy 0 → no member; cc_mode is never sent (D9). */
    assert_false(ehem_json_has(cfg, "policy"));
    assert_false(ehem_json_has(cfg, "cc_mode"));

    /* Tag: HMAC-SHA256 over "<header>.<payload>" keyed with ECDH(master, spk). */
    uint8_t spk[32], shared[32], mac[32];
    assert_int_equal(ehem_b64_std_decode(EJWT_FX_SPK, strlen(EJWT_FX_SPK), spk, sizeof spk), 32);
    assert_int_equal(ehem_x25519_shared(master_priv, spk, shared), EHEM_OK);
    size_t sign_len = strlen(h) + 1 + strlen(pl);
    assert_int_equal(ehem_hmac_sha256(shared, 32, (const uint8_t *)jwt, sign_len, mac), EHEM_OK);
    char expect_sig[64];
    assert_int_not_equal(ehem_b64url_encode(mac, 32, expect_sig, sizeof expect_sig), (size_t)-1);
    assert_string_equal(sig, expect_sig);

    ehem_json_free(claims);
    ehem_json_free(body);

    /* The returned bearer is cached for system:config: no login traffic. */
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_string_equal(tok, token);
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    ehem_init_info_free(info);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Manager defaults for the optional cfg fields; a minimal reply; out may be
 * NULL; the inverted-flag inputs flip the booleans. */
static void test_init_defaults_and_optional(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    char token[256];
    make_token(token, sizeof token, "init2");
    char reply[384];
    snprintf(reply, sizeof reply, "{\"instanceid\":\"uuid-init-2\",\"token\":\"%s\"}", token);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, INIT_CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, INIT_CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, reply), 0);

    ehem_ctx *ctx = ctx_with(fake);
    ehem_init_params p;
    fill_params(&p);
    p.gen_csr = 0;
    p.origin  = "https://app.example";
    p.dnsd    = 1;
    p.no_trusted_ts = 1;
    p.no_allow_keysearch = 1;
    p.ctx_id  = 7;
    assert_int_equal(ehem_device_init(ctx, &p, NULL), EHEM_OK);    /* NULL out */

    ehem_json *claims = posted_claims(fake, 1);
    const ehem_json *cfg = ehem_json_get(claims, "cfg");
    const char *s = NULL; bool b = false; int64_t n64 = 0;
    assert_true(ehem_json_get_string(cfg, "origin", &s));        assert_string_equal(s, "https://app.example");
    assert_true(ehem_json_get_bool(cfg, "dnsd", &b));            assert_true(b);
    assert_true(ehem_json_get_bool(cfg, "trusted_ts", &b));      assert_false(b);
    assert_true(ehem_json_get_bool(cfg, "trusted_backend", &b)); assert_true(b);
    assert_true(ehem_json_get_bool(cfg, "allow_keysearch", &b)); assert_false(b);
    assert_true(ehem_json_get_bool(cfg, "gen_csr", &b));         assert_false(b);
    assert_true(ehem_json_get_int64(cfg, "ctx", &n64));          assert_true(n64 == 7);
    assert_false(ehem_json_has(cfg, "policy"));
    assert_false(ehem_json_has(cfg, "cc_mode"));
    ehem_json_free(claims);

    /* Second init on the same context (a re-init after a wipe): the minimal
     * reply yields the defaults. */
    ehem_init_info *info = NULL;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_OK);
    assert_non_null(info);
    assert_false(info->reboot_required);
    assert_string_equal(info->instanceid, "uuid-init-2");
    assert_null(info->csr);
    assert_null(info->genuine);
    ehem_init_info_free(info);
    ehem_init_info_free(NULL);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Device preconditions and rejections other than 409 — mapped with an
 * explaining detail, no status probe, on both legs (the commit's texts only
 * where the commit answered).
 * verifies: REQ-AUTH-011 (rev 4: 403 / 406 / 500 / 401 / 400),
 *           REQ-AUTH-003, REQ-API-013 (both init legs' RTC 403 → DEVICE
 *           "device RTC not set"; 400 → ARG) */
static void test_init_device_errors(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_init_params p;
    fill_params(&p);
    ehem_init_info *info = NULL;

    /* Challenge leg. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    expect_detail(ctx, "challenge");
    expect_detail(ctx, "device RTC not set - run a check-in first");
    assert_null(info);
    assert_int_equal((int)fake_transport_request_count(fake), 1);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    expect_detail(ctx, "challenge could not be built - retry");
    assert_null(strstr(ehem_last_error(ctx)->message, "may already be initialised"));
    assert_int_equal((int)fake_transport_request_count(fake), 2);

    /* A 1.2.2-style 406 on the challenge (1.3.1 answers 409): the table's
     * detail — never the 1.x "already initialised - wipe it first". */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 406, NULL), 0);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 406);
    assert_null(strstr(ehem_last_error(ctx)->message, "already initialised"));
    assert_null(strstr(ehem_last_error(ctx)->message, "wipe"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    /* The challenge's dispatcher 400 / 401 (OAS 897-902): the table's rc and
     * detail — no cfg or JWT was sent, so not the commit's texts — and no
     * re-login (the GET carries no bearer). */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    expect_detail(ctx, "/api/auth/init: HTTP 400 (rejected input)");
    assert_null(strstr(ehem_last_error(ctx)->message, "cfg rejected"));
    assert_null(info);
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    expect_detail(ctx, "/api/auth/init: HTTP 401 (authentication)");
    assert_null(strstr(ehem_last_error(ctx)->message, "init JWT"));
    assert_null(info);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    /* Commit leg. */
    push_init(fake, 406, NULL);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 406);
    expect_detail(ctx, "commit");
    expect_detail(ctx, "writing the configuration failed; the device stays "
                       "uninitialised - retry");
    assert_null(strstr(ehem_last_error(ctx)->message, "wipe"));
    assert_int_equal((int)fake_transport_request_count(fake), 7);

    push_init(fake, 500, NULL);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    expect_detail(ctx, "commit");
    expect_detail(ctx, "the device may already be initialised - check "
                       "ehem_system_status before retrying");
    assert_int_equal((int)fake_transport_request_count(fake), 9);

    push_init(fake, 400, NULL);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    expect_detail(ctx, "cfg rejected - a field is missing or failed validation");

    push_init(fake, 403, NULL);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    expect_detail(ctx, "commit");
    expect_detail(ctx, "device RTC not set");

    push_init(fake, 401, NULL);
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    expect_detail(ctx, "init JWT rejected (signature or jti)");
    assert_int_equal((int)fake_transport_request_count(fake), 15);

    /* A malformed challenge / a reply without instanceid is PROTOCOL. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"spk\":\"" EJWT_FX_SPK "\",\"jti\":\"x\"}"), 0);         /* no eid / exp */
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_PROTOCOL);
    push_init(fake, 200, "{\"token\":\"hdr.e30.sig\",\"csr\":\"" CSR_B64 "\"}");
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_PROTOCOL);
    expect_detail(ctx, "lacks instanceid");
    assert_null(info);
    assert_int_equal((int)fake_transport_request_count(fake), 18);

    /* None of the failures left a session behind. */
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal((int)fake_transport_request_count(fake), 18);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Request `i` is the one status probe: GET /api/system/status with no
 * Authorization header, and no other status GET since request `from`. */
static void expect_one_probe(ehem_transport *fake, size_t from, size_t i)
{
    size_t k, n = fake_transport_request_count(fake), probes = 0;
    const fake_captured_request *r = fake_transport_request(fake, i);

    assert_int_equal((int)n, (int)(i + 1));
    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_GET);
    assert_string_equal(r->path, "/api/system/status");
    assert_null(r->body);
    assert_null(fake_transport_request_header(fake, i, "Authorization"));
    for (k = from; k < n; k++) {
        if (strcmp(fake_transport_request(fake, k)->path, "/api/system/status") == 0) {
            probes++;
        }
    }
    assert_int_equal((int)probes, 1);
}

/* A 409 on either leg → EHEM_ERR_STATE (http_status 409, the probe never
 * changes the rc) and ONE unauthenticated status GET naming the cause.
 * verifies: REQ-AUTH-011 (rev 4: the 409 status probe) */
static void test_init_409_status_probe(void **state)
{
    static const struct {
        const char *status_body;   /* NULL → the probe answers 500 */
        const char *detail;
        const char *absent;        /* NULL → nothing more to rule out */
    } V[] = {
        /* Initialised and still formatting (1.3.1 after an init): both. */
        { STATUS_INITED,      "device already initialised; its disks are "
                              "still being formatted - poll ehem_system_status "
                              "until format is done", "busy formatting" },
        { STATUS_INITED_DONE, "HTTP 409 - device already initialised", "format" },
        { STATUS_INITED_IDLE, "HTTP 409 - device already initialised", "format" },
        { STATUS_FORMATTING,  "busy formatting the disks - poll "
                              "ehem_system_status until format is done",
                              "device already" },
        { STATUS_FLS,         "self-test failure state (fls_state 0x04)", NULL },
        { STATUS_PLAIN,       THREE_WAY, NULL },
        { NULL,               THREE_WAY, NULL },
    };
    size_t v;
    int commit;

    (void)state;
    set_now(EJWT_FX_NOW);

    for (commit = 0; commit <= 1; commit++) {
        for (v = 0; v < sizeof V / sizeof V[0]; v++) {
            ehem_transport *fake = fake_transport_new();
            assert_non_null(fake);
            ehem_ctx *ctx = ctx_with(fake);
            ehem_init_params p;
            ehem_init_info *info = (ehem_init_info *)0x1;
            fill_params(&p);

            if (commit) {
                push_init(fake, 409, NULL);
            } else {
                assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
            }
            assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                V[v].status_body != NULL ? 200 : 500, V[v].status_body), 0);
            /* A further GET would hit this, and the count check below. */
            assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, STATUS_INITED), 0);

            assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_STATE);
            assert_null(info);
            assert_int_equal(ehem_last_error(ctx)->http_status, 409);
            assert_null(ehem_last_error(ctx)->device_payload);
            expect_detail(ctx, commit ? "/api/auth/init commit: HTTP 409 - "
                                      : "/api/auth/init challenge: HTTP 409 - ");
            expect_detail(ctx, V[v].detail);
            if (V[v].absent != NULL) {
                assert_null(strstr(ehem_last_error(ctx)->message, V[v].absent));
            }
            if (strcmp(V[v].detail, THREE_WAY) == 0) {
                assert_null(strstr(ehem_last_error(ctx)->message, "device already"));
            }
            expect_one_probe(fake, 0, commit ? 2u : 1u);

            /* No session either. */
            const char *tok = NULL;
            assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok),
                             EHEM_ERR_AUTH_EXPIRED);
            ehem_ctx_destroy(ctx);
            fake_transport_free(fake);
        }
    }

    /* A probe that cannot reach the device at all keeps the 409's outcome. */
    {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        ehem_ctx *ctx = ctx_with(fake);
        ehem_init_params p;
        fill_params(&p);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_ERR_NETWORK, 0, NULL), 0);
        assert_int_equal(ehem_device_init(ctx, &p, NULL), EHEM_ERR_STATE);
        assert_int_equal(ehem_last_error(ctx)->http_status, 409);
        expect_detail(ctx, THREE_WAY);
        expect_one_probe(fake, 0, 1);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* Argument validation: zero traffic, EHEM_ERR_ARG (http_status 0) with a
 * reason.
 * verifies: REQ-AUTH-011 (rev 4: the cfg length / storage_mode enum / policy
 *           bit checks) */
static void test_init_arg_validation(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    char s64[65], s56[57], s128[129];
    memset(s64, 'u', 64);   s64[64] = '\0';
    memset(s56, 'h', 56);   s56[56] = '\0';
    memset(s128, 'o', 128); s128[128] = '\0';

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_init_params p;
    memset(&p, 0, sizeof p);                              /* not stamped */
    ehem_init_info *info = (ehem_init_info *)0x1;

    assert_int_equal(ehem_device_init(NULL, &p, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_device_init(ctx, NULL, &info), EHEM_ERR_ARG);
    assert_null(info);

    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    expect_detail(ctx, "ehem_init_params_init");

    fill_params(&p);
    p.hostname = NULL;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    expect_detail(ctx, "required");

    fill_params(&p);
    p.master_secret = NULL;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);

    /* storage_mode outside the enum (OAS 9626-9633). */
    {
        static const int bad[] = { 0, -1, 1, 82, 84, 96, 162, 164, 255 };
        size_t i;
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            fill_params(&p);
            p.storage_mode = bad[i];
            assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
            assert_int_equal(ehem_last_error(ctx)->http_status, 0);
            expect_detail(ctx, "storage_mode");
            expect_detail(ctx, "80, 81, 83, 160, 161, 163");
        }
    }

    fill_params(&p);
    p.storage_disk0size = -1;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    expect_detail(ctx, "positive");
    fill_params(&p);
    p.storage_disk0size = 0;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);

    /* Strings the device would cut silently (OAS 9576-9605). */
    fill_params(&p);
    p.user = s64;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    expect_detail(ctx, "user is 64 bytes, over the device's 63");

    fill_params(&p);
    p.email = s64;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    expect_detail(ctx, "email is 64 bytes, over the device's 63");

    fill_params(&p);
    p.hostname = s56;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    expect_detail(ctx, "hostname is 56 bytes, over the device's 55");

    fill_params(&p);
    p.origin = s128;
    assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
    expect_detail(ctx, "origin is 128 bytes, over the device's 127");

    /* Unknown policy bits (only the three EHEM_POLICY_* ones exist). */
    {
        static const unsigned bad[] = { 0x8u, 0x9u, 0xFu, 0x10u, 0x80000000u };
        size_t i;
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            fill_params(&p);
            p.policy = bad[i];
            assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_ERR_ARG);
            assert_int_equal(ehem_last_error(ctx)->http_status, 0);
            assert_null(ehem_last_error(ctx)->device_payload);
            expect_detail(ctx, "policy has unknown bits");
        }
    }

    assert_null(info);
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The bounds themselves and each of the six storage modes are accepted and
 * sent as given.
 * verifies: REQ-AUTH-011 (rev 4: 63 / 63 / 55 / 127 bytes and the six
 *           storage_mode values accepted) */
static void test_init_accepted_bounds(void **state)
{
    static const int modes[] = { 80, 81, 83, 160, 161, 163 };
    char u63[64], e63[64], h55[56], o127[128];
    size_t i;

    (void)state;
    set_now(EJWT_FX_NOW);
    memset(u63, 'u', 63);   u63[63] = '\0';
    memset(e63, 'e', 63);   e63[63] = '\0';
    memset(h55, 'h', 55);   h55[55] = '\0';
    memset(o127, 'o', 127); o127[127] = '\0';

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = ctx_with(fake);
    ehem_init_params p;
    const char *s = NULL;
    int64_t n64 = 0;

    fill_params(&p);
    p.user = u63;
    p.email = e63;
    p.hostname = h55;
    p.origin = o127;
    push_init(fake, 200, INIT_REPLY_MIN);
    assert_int_equal(ehem_device_init(ctx, &p, NULL), EHEM_OK);
    {
        ehem_json *claims = posted_claims(fake, 1);
        const ehem_json *cfg = ehem_json_get(claims, "cfg");
        assert_true(ehem_json_get_string(cfg, "user", &s));     assert_string_equal(s, u63);
        assert_true(ehem_json_get_string(cfg, "email", &s));    assert_string_equal(s, e63);
        assert_true(ehem_json_get_string(cfg, "hostname", &s)); assert_string_equal(s, h55);
        assert_true(ehem_json_get_string(cfg, "origin", &s));   assert_string_equal(s, o127);
        ehem_json_free(claims);
    }

    for (i = 0; i < sizeof modes / sizeof modes[0]; i++) {
        size_t before = fake_transport_request_count(fake);
        fill_params(&p);
        p.storage_mode = modes[i];
        p.storage_disk0size = 1;
        push_init(fake, 200, INIT_REPLY_MIN);
        assert_int_equal(ehem_device_init(ctx, &p, NULL), EHEM_OK);
        assert_int_equal((int)fake_transport_request_count(fake), (int)(before + 2));
        ehem_json *claims = posted_claims(fake, before + 1);
        const ehem_json *cfg = ehem_json_get(claims, "cfg");
        assert_true(ehem_json_get_int64(cfg, "storage_mode", &n64));
        assert_true(n64 == modes[i]);
        assert_true(ehem_json_get_int64(cfg, "storage_disk0size", &n64));
        assert_true(n64 == 1);
        ehem_json_free(claims);
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* cfg.policy: the set names as a JSON array in bit order, none for 0;
 * cc_mode never sent.
 * verifies: REQ-AUTH-011 (rev 4: the policy bitmask, D9) */
static void test_init_policy(void **state)
{
    static const struct {
        unsigned    bits;
        size_t      n;
        const char *names[3];
    } V[] = {
        { 0x7u, 3, { "raw_ecdh_enabled", "pubkey_in_search", "pubkey_in_list" } },
        { EHEM_POLICY_PUBKEY_IN_SEARCH, 1, { "pubkey_in_search", NULL, NULL } },
        { EHEM_POLICY_RAW_ECDH_ENABLED, 1, { "raw_ecdh_enabled", NULL, NULL } },
        { EHEM_POLICY_PUBKEY_IN_LIST | EHEM_POLICY_RAW_ECDH_ENABLED, 2,
          { "raw_ecdh_enabled", "pubkey_in_list", NULL } },
        { 0u, 0, { NULL, NULL, NULL } },
    };
    size_t v, i;

    (void)state;
    set_now(EJWT_FX_NOW);
    assert_int_equal(EHEM_POLICY_RAW_ECDH_ENABLED | EHEM_POLICY_PUBKEY_IN_SEARCH |
                     EHEM_POLICY_PUBKEY_IN_LIST, 0x7u);

    for (v = 0; v < sizeof V / sizeof V[0]; v++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        ehem_ctx *ctx = ctx_with(fake);
        ehem_init_params p;
        const char *s = NULL;

        fill_params(&p);
        p.policy = V[v].bits;
        push_init(fake, 200, INIT_REPLY_MIN);
        assert_int_equal(ehem_device_init(ctx, &p, NULL), EHEM_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 2);

        ehem_json *claims = posted_claims(fake, 1);
        const ehem_json *cfg = ehem_json_get(claims, "cfg");
        assert_false(ehem_json_has(cfg, "cc_mode"));
        if (V[v].n == 0) {
            assert_false(ehem_json_has(cfg, "policy"));
        } else {
            const ehem_json *arr = ehem_json_get(cfg, "policy");
            assert_non_null(arr);
            assert_true(ehem_json_is_array(arr));     /* an array also for one */
            assert_int_equal((int)ehem_json_array_size(arr), (int)V[v].n);
            for (i = 0; i < V[v].n; i++) {
                assert_true(ehem_json_as_string(ehem_json_array_get(arr, i), &s));
                assert_string_equal(s, V[v].names[i]);
            }
            assert_int_equal((int)ehem_json_key_count(cfg, "policy"), 1);
        }
        ehem_json_free(claims);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    /* The posted bytes of 0x2: exactly ["pubkey_in_search"]. */
    {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        ehem_ctx *ctx = ctx_with(fake);
        ehem_init_params p;
        char *printed;
        fill_params(&p);
        p.policy = 0x2u;
        push_init(fake, 200, INIT_REPLY_MIN);
        assert_int_equal(ehem_device_init(ctx, &p, NULL), EHEM_OK);
        ehem_json *claims = posted_claims(fake, 1);
        printed = ehem_json_print(ehem_json_get(claims, "cfg"));
        assert_non_null(printed);
        assert_non_null(strstr(printed, "\"policy\":[\"pubkey_in_search\"]"));
        assert_null(strstr(printed, "cc_mode"));
        ehem_json_string_free(printed);
        ehem_json_free(claims);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    /* A caller whose abi_size predates `policy` (a binary built before the
     * member was appended): the library reads only the bytes that abi_size
     * covers, so `policy` counts as 0 whatever lies beyond. A known set is
     * then not sent, and an unknown bit is not refused. */
    {
        static const unsigned beyond[] = { 0x7u, 0x8u };
        size_t b;
        for (b = 0; b < sizeof beyond / sizeof beyond[0]; b++) {
            ehem_transport *fake = fake_transport_new();
            assert_non_null(fake);
            ehem_ctx *ctx = ctx_with(fake);
            ehem_init_params p;
            fill_params(&p);
            p.policy = beyond[b];
            p.abi_size = offsetof(ehem_init_params, policy);
            push_init(fake, 200, INIT_REPLY_MIN);
            assert_int_equal(ehem_device_init(ctx, &p, NULL), EHEM_OK);
            assert_int_equal((int)fake_transport_request_count(fake), 2);
            ehem_json *claims = posted_claims(fake, 1);
            const ehem_json *cfg = ehem_json_get(claims, "cfg");
            assert_false(ehem_json_has(cfg, "policy"));
            assert_false(ehem_json_has(cfg, "cc_mode"));
            ehem_json_free(claims);
            ehem_ctx_destroy(ctx);
            fake_transport_free(fake);
        }
    }
}

/* A 200 without token (the device could not build one; it IS initialised):
 * EHEM_OK with the instanceid, the passphrase session recorded, NO cache
 * entry — the next ensure_token("system:config") runs a login exchange. An
 * empty token is the same.
 * verifies: REQ-AUTH-011 (rev 4: 200 without token) */
static void test_init_reply_without_token(void **state)
{
    static const char *const REPLIES[] = {
        "{\"instanceid\":\"u\"}",
        "{\"instanceid\":\"u\",\"token\":\"\"}",
    };
    size_t r;

    (void)state;
    set_now(EJWT_FX_NOW);

    for (r = 0; r < sizeof REPLIES / sizeof REPLIES[0]; r++) {
        char token[256], tok_reply[320];
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        ehem_ctx *ctx = ctx_with(fake);
        ehem_init_params p;
        ehem_init_info *info = NULL;
        const char *tok = NULL;

        fill_params(&p);
        push_init(fake, 200, REPLIES[r]);
        assert_int_equal(ehem_device_init(ctx, &p, &info), EHEM_OK);
        assert_non_null(info);
        assert_string_equal(info->instanceid, "u");
        assert_false(info->reboot_required);
        assert_null(info->csr);
        assert_null(info->genuine);
        assert_int_equal((int)fake_transport_request_count(fake), 2);
        assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 0);

        /* No cache entry: the next system:config bearer costs a login. */
        make_token(token, sizeof token, "login");
        snprintf(tok_reply, sizeof tok_reply, "{\"token\":\"%s\"}", token);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      LOGIN_CHALLENGE_JSON), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, tok_reply), 0);
        assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
        assert_string_equal(tok, token);
        assert_int_equal((int)fake_transport_request_count(fake), 4);
        assert_int_equal(fake_transport_request(fake, 2)->method, EHEM_HTTP_GET);
        assert_string_equal(fake_transport_request(fake, 2)->path, "/api/auth/token");
        assert_int_equal(fake_transport_request(fake, 3)->method, EHEM_HTTP_POST);
        assert_string_equal(fake_transport_request(fake, 3)->path, "/api/auth/token");
        assert_int_equal((int)ehem_auth_test_acquisitions(ctx), 1);

        ehem_init_info_free(info);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_init_full),
        cmocka_unit_test(test_init_defaults_and_optional),
        cmocka_unit_test(test_init_device_errors),
        cmocka_unit_test(test_init_409_status_probe),
        cmocka_unit_test(test_init_arg_validation),
        cmocka_unit_test(test_init_accepted_bounds),
        cmocka_unit_test(test_init_policy),
        cmocka_unit_test(test_init_reply_without_token),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

/*
 * test_config.c — the system config + reboot bindings (REQ-SYS-004, REQ-SYS-005)
 * driven offline through the fake transport.
 *
 * verifies: REQ-SYS-004 (GET /api/system/config typed + tolerant parse of the
 *           firmware 1.3.1 reply — the OAS `ppa` / `epa` examples, no devid,
 *           required core hostname + user, the policy bits, eid_sign,
 *           dosprot — scope system:config, config GET 409 → STATE;
 *           cert-install POST body {"tls":{"crt":…}} with the chain
 *           canonicalised (CR / LF / space removed, strict base64 else ARG
 *           with no I/O) + updated/reboot_required, the empty-body 400 /
 *           409 / 500 mapping, _free NULL-safe),
 *           REQ-API-013 (the 2.0 device table: install-cert 400 → ARG, 409 →
 *           STATE, shutdown 409 → STATE, each with the device status),
 *           REQ-SYS-005 (reboot: authenticated GET, accepts the empty 200 the
 *           device sends, drops the token cache on success; success is a
 *           2xx of the reboot route's own reply — an empty 204 too, a bearer
 *           cached for system:config serves it; a token-less login 200 or
 *           an empty challenge → the login's PROTOCOL, the reboot never
 *           sent, the cache kept; the 2.0 error rows — 409 / 503 → STATE,
 *           403 → SCOPE_DENIED naming system:config, 404 → NOT_FOUND,
 *           500 / 502 → DEVICE, a 401 → one re-login + fresh resend then
 *           AUTH_FAILED, a transport failure passed through, each with the
 *           cache kept; a busy login 409 → STATE, the reboot never sent),
 *           REQ-SYS-014 (wipeout, EHEM_WIPE_CLASSIC: POST exactly
 *           {"wipeout":true} to config with scope system:config, the empty
 *           200 the device sends before it wipes drops the WHOLE session —
 *           token cache and credential; 400 → ARG, 403 → SCOPE_DENIED, 409 →
 *           STATE and another 2xx → PROTOCOL keep it; 401 → one re-acquire +
 *           resend, then AUTH_FAILED;
 *           a mode other than the two → ARG with zero requests; sent on an
 *           http:// context),
 *           REQ-SYS-022 (EHEM_WIPE_FACTORY: exactly {"wipeout":"factory"},
 *           the same scope, session drop and 400 / 403 / 409 mapping, sent
 *           over http://),
 *           REQ-SYS-007 (selftest: the OAS 1.3.1 example with cc_mode /
 *           fls_raw / selftests, a cc_mode 2 reply with the TRNG test
 *           disabled, the minimal shape — kat_busy false, se_state /
 *           cc_mode / fls_raw / repo_* -1, has_selftests false —, missing
 *           fls_state → PROTOCOL, 409 → STATE after one request (no
 *           retry), 403 → SCOPE_DENIED naming system:config; the bearer
 *           always acquired first — no login → AUTH_EXPIRED with no
 *           request, the login challenge's 409 → STATE with no self-test
 *           sent),
 *           REQ-SYS-011 (attestation, firmware 1.3.1: the OAS ppaDiag example
 *           with csr_b64 / key_b64 set, a {crt, genuine} reply with both
 *           NULL, the OAS epaDiag example (crt + csr, no key), a fresh-chip
 *           {csr, key}; scope system:config; missing genuine → PROTOCOL;
 *           409 → STATE, 500 atecc_1 → DEVICE with the tag in
 *           device_payload, an empty 500 → DEVICE),
 *           REQ-SYS-008 (shutdown: empty-200 success + full cache drop, 409
 *           → STATE with cache intact; the same route-2xx rule as reboot,
 *           scope system:shutdown),
 *           REQ-SYS-013 (tls-recover: attestation → register POST {genuine}
 *           to default/custom URL → config POST with the cloud bundle
 *           spliced verbatim into `tls`; no-crt cloud reply → PROTOCOL)
 *
 * Each binding is authenticated, so every call is preceded by a login exchange
 * (challenge GET + token POST) queued via push_login().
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
#include "ehem/system.h"
#include "proto_auth.h"       /* internal: ensure-token, clock/KDF seams */
#include "ejwt.h"             /* internal: base64url encoder for crafted tokens */
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/cert_fixture.h"
#include "fixtures/ejwt_login_vector.h"

/* The login challenge the fake device serves (fixture inputs). */
#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

/* Cheap KDF for tests that don't check derived bytes. */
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

/* Queue a login exchange: a challenge GET response + a long-lived token POST
 * response, so the next authenticated binding acquires a bearer. */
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

/* Create a context and log in (lazy — no network yet). */
static ehem_ctx *logged_in_ctx(ehem_transport *fake)
{
    ehem_ctx *ctx = ctx_with(fake);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    return ctx;
}

/* -------------------------------------------------------------------------- */
/* config GET (REQ-SYS-004)                                                   */
/* -------------------------------------------------------------------------- */

/* OAS 1.3.1 2078-2104 — config example `ppa` (PPA, initialised; no devid —
 * removed in 1.3.0). */
static const char CONFIG_FULL[] =
    "{\"iat\":1790000000,\"uts\":1792900000,"
    "\"instanceid\":\"378a463a-70a8-4d52-b199-b20cc4b8833c\","
    "\"eid\":\"2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=\","
    "\"eid_sign\":\"FgGbp8ddkg5JjxKlt36pUNHKKQQs6W8nU2mM1kVXc2M=\","
    "\"user\":\"John Doe\",\"email\":\"john@example.com\","
    "\"hostname\":\"my.ence.do\",\"dnsd\":true,\"trusted_ts\":false,"
    "\"trusted_backend\":true,\"allow_keysearch\":false,"
    "\"policy\":[\"raw_ecdh_enabled\"],\"origin\":\"*\",\"ctx\":0,"
    "\"ip\":\"192.168.7.1/24\",\"http_option_hsts\":false,"
    "\"http_option_dosprot_mode\":0,\"genuine_id\":\"0123a5f61c9e2d4bee\","
    "\"storage_mode\":163,\"storage_disk0size\":1000000,"
    "\"storage_capacity\":15622140,"
    "\"spk\":\"6d7ldUTY1tXhp4q131PcUY67rTND1cpUF4uUX1TYKgQ=\","
    "\"nonce\":\"oTb3agYAepgb5YB227tu+g1E50fjhIP6NU6NIbIW4u0=\"}";

/* OAS 1.3.1 2105-2127 — config example `epa` (no PPA-only fields; policy []). */
static const char CONFIG_EPA[] =
    "{\"iat\":1790000000,\"uts\":1792900000,"
    "\"instanceid\":\"9c1f5e2a-0b7d-4c3e-8f21-5a6b7c8d9e0f\","
    "\"eid\":\"2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=\","
    "\"eid_sign\":\"FgGbp8ddkg5JjxKlt36pUNHKKQQs6W8nU2mM1kVXc2M=\","
    "\"user\":\"hsm-operator\",\"email\":\"ops@example.com\","
    "\"hostname\":\"epa117.cloud.ence.do\",\"dnsd\":false,\"trusted_ts\":true,"
    "\"trusted_backend\":true,\"allow_keysearch\":true,\"policy\":[],"
    "\"origin\":\"*\",\"ctx\":0,\"ip\":\"192.168.103.1/24\","
    "\"http_option_hsts\":true,\"http_option_dosprot_mode\":2,"
    "\"spk\":\"6d7ldUTY1tXhp4q131PcUY67rTND1cpUF4uUX1TYKgQ=\","
    "\"nonce\":\"oTb3agYAepgb5YB227tu+g1E50fjhIP6NU6NIbIW4u0=\"}";

/* verifies: REQ-SYS-004 — the OAS `ppa` example, every member. */
static void test_config_get_full(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "cfg");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CONFIG_FULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    assert_non_null(cfg);

    /* Required core. */
    assert_string_equal(cfg->hostname, "my.ence.do");
    assert_string_equal(cfg->user, "John Doe");

    /* Optional strings. */
    assert_string_equal(cfg->email, "john@example.com");
    assert_string_equal(cfg->eid, "2W/AbJwPedopPVrMvEXjxvAgZ2+goyuAly0mQF9ymDs=");
    assert_string_equal(cfg->eid_sign, "FgGbp8ddkg5JjxKlt36pUNHKKQQs6W8nU2mM1kVXc2M=");
    assert_string_equal(cfg->instanceid, "378a463a-70a8-4d52-b199-b20cc4b8833c");
    assert_string_equal(cfg->origin, "*");
    assert_string_equal(cfg->ip, "192.168.7.1/24");
    assert_string_equal(cfg->genuine_id, "0123a5f61c9e2d4bee");

    /* Optional numbers. */
    assert_true(cfg->has_iat);               assert_int_equal(cfg->iat, 1790000000);
    assert_true(cfg->has_uts);               assert_int_equal(cfg->uts, 1792900000);
    assert_true(cfg->has_ctx);               assert_int_equal(cfg->ctx, 0);
    assert_true(cfg->has_storage_mode);      assert_int_equal(cfg->storage_mode, 163);
    assert_true(cfg->has_storage_disk0size); assert_int_equal(cfg->storage_disk0size, 1000000);
    assert_true(cfg->has_storage_capacity);  assert_int_equal(cfg->storage_capacity, 15622140);
    assert_true(cfg->has_http_dosprot_mode); assert_int_equal(cfg->http_dosprot_mode, 0);

    /* Device policy: ["raw_ecdh_enabled"] → the one bit. */
    assert_true(cfg->has_policy);
    assert_int_equal(cfg->policy, EHEM_POLICY_RAW_ECDH_ENABLED);

    /* Optional booleans. */
    assert_true(cfg->has_dnsd);            assert_true(cfg->dnsd);
    assert_true(cfg->has_trusted_ts);      assert_false(cfg->trusted_ts);
    assert_true(cfg->has_trusted_backend); assert_true(cfg->trusted_backend);
    assert_true(cfg->has_allow_keysearch); assert_false(cfg->allow_keysearch);
    assert_true(cfg->has_http_hsts);       assert_false(cfg->http_hsts);

    /* The scoped GET carries a bearer; the challenge GET did not. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/system/config");
    assert_int_equal(fake_transport_request(fake, 2)->method, EHEM_HTTP_GET);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_null(fake_transport_request_header(fake, 0, "Authorization"));

    ehem_system_config_free(cfg);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 — the OAS `epa` example: policy [] → has_policy true
 * and 0; dosprot 2; the PPA-only members absent. */
static void test_config_get_epa(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "epa");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, CONFIG_EPA), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    assert_non_null(cfg);
    assert_string_equal(cfg->hostname, "epa117.cloud.ence.do");
    assert_string_equal(cfg->user, "hsm-operator");
    assert_true(cfg->has_policy);
    assert_int_equal(cfg->policy, 0);
    assert_true(cfg->has_http_dosprot_mode);
    assert_int_equal(cfg->http_dosprot_mode, 2);
    assert_null(cfg->genuine_id);
    assert_false(cfg->has_storage_mode);
    assert_false(cfg->has_storage_disk0size);
    assert_false(cfg->has_storage_capacity);

    ehem_system_config_free(cfg);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 — a reply that still carries `devid` (a 1.2.x-era
 * body) parses; the field is ignored like any unknown one. */
static void test_config_devid_ignored(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "dev");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"devid\":\"3dfd39eb56787905\",\"hostname\":\"H\",\"user\":\"U\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    assert_non_null(cfg);
    assert_string_equal(cfg->hostname, "H");
    assert_string_equal(cfg->user, "U");

    ehem_system_config_free(cfg);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* Minimal response: only the required core (hostname + user); optionals
 * absent — the 1.3.x members too. */
static void test_config_get_minimal(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "min");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"hostname\":\"H\",\"user\":\"U\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
    assert_non_null(cfg);

    assert_string_equal(cfg->hostname, "H");
    assert_string_equal(cfg->user, "U");
    assert_null(cfg->email);
    assert_null(cfg->ip);
    assert_null(cfg->eid_sign);
    assert_null(cfg->instanceid);
    assert_false(cfg->has_iat);
    assert_false(cfg->has_ctx);
    assert_false(cfg->has_dnsd);
    assert_false(cfg->has_http_hsts);
    assert_false(cfg->has_http_dosprot_mode);
    assert_false(cfg->has_policy);
    assert_int_equal(cfg->policy, 0);

    ehem_system_config_free(cfg);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A missing required field (user, then hostname) is EHEM_ERR_PROTOCOL naming
 * it. verifies: REQ-SYS-004 */
static void test_config_missing_required(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "bad");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"hostname\":\"H\",\"instanceid\":\"I\"}"), 0);   /* no "user" */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"user\":\"U\",\"instanceid\":\"I\"}"), 0);       /* no "hostname" */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_ERR_PROTOCOL);
    assert_null(cfg);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "'user'"));

    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_ERR_PROTOCOL);
    assert_null(cfg);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "'hostname'"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 — the policy array → EHEM_POLICY_* bits: all three →
 * 0x7; an unknown name next to a known one → only the known bit; a
 * non-string element ignored; a non-array → has_policy false. */
static void test_config_policy_variants(void **state)
{
    (void)state;
    static const struct {
        const char *body;
        bool        has;
        unsigned    bits;
    } cases[] = {
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":[\"raw_ecdh_enabled\","
          "\"pubkey_in_search\",\"pubkey_in_list\"]}", true, 0x7u },
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":[\"future_policy\","
          "\"pubkey_in_list\"]}", true, EHEM_POLICY_PUBKEY_IN_LIST },
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":[42,"
          "\"pubkey_in_search\"]}", true, EHEM_POLICY_PUBKEY_IN_SEARCH },
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":[]}", true, 0u },
        { "{\"hostname\":\"H\",\"user\":\"U\",\"policy\":\"raw_ecdh_enabled\"}",
          false, 0u },
    };
    size_t i;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "pol");
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                      cases[i].body), 0);
    }

    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        ehem_config_info *cfg = NULL;
        assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_OK);
        assert_non_null(cfg);
        if (cfg->has_policy != cases[i].has || cfg->policy != cases[i].bits) {
            fail_msg("case %u: has_policy %d policy 0x%x, want %d 0x%x",
                     (unsigned)i, (int)cfg->has_policy, cfg->policy,
                     (int)cases[i].has, cases[i].bits);
        }
        ehem_system_config_free(cfg);
    }

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 — the policy bit values (shared with the init
 * parameters, D9). */
static void test_policy_constants(void **state)
{
    (void)state;
    assert_int_equal(EHEM_POLICY_RAW_ECDH_ENABLED, 0x1u);
    assert_int_equal(EHEM_POLICY_PUBKEY_IN_SEARCH, 0x2u);
    assert_int_equal(EHEM_POLICY_PUBKEY_IN_LIST, 0x4u);
}

/* verifies: REQ-SYS-004 — both config calls declare scope system:config: a
 * device 403 (empty body, OAS 1.3.1 2136-2139 / 2484-2490) names it. */
static void test_config_calls_declare_system_config(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "c403");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_config_info *cfg = NULL;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_ERR_SCOPE_DENIED);
    assert_null(cfg);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'system:config'"));
    assert_int_equal(ehem_system_config_install_cert(ctx, "Q1JU", NULL),
                     EHEM_ERR_SCOPE_DENIED);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'system:config'"));
    assert_string_equal(fake_transport_request(fake, 2)->path, "/api/system/config");
    assert_int_equal(fake_transport_request(fake, 3)->method, EHEM_HTTP_POST);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 — config GET while the device is busy (software
 * install / disk format): an empty 409 → EHEM_ERR_STATE (REQ-API-013). */
static void test_config_get_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "c409");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_config_info *cfg = (ehem_config_info *)0x1;
    assert_int_equal(ehem_system_config(ctx, &cfg), EHEM_ERR_STATE);
    assert_null(cfg);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_null(ehem_last_error(ctx)->device_payload);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* cert install (REQ-SYS-004)                                                 */
/* -------------------------------------------------------------------------- */

static void test_install_cert_body_and_flags(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ins");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"updated\":true,\"reboot_required\":true}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_cert_install_info *res = NULL;
    assert_int_equal(
        ehem_system_config_install_cert(ctx, "VEVTVENFUlQ=", &res), EHEM_OK);
    assert_non_null(res);
    assert_true(res->updated);
    assert_true(res->reboot_required);

    /* The POST goes to config with the exact cert-only body and a bearer. */
    const fake_captured_request *post = fake_transport_request(fake, 2);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/system/config");
    assert_non_null(post->body);
    assert_string_equal((const char *)post->body, "{\"tls\":{\"crt\":\"VEVTVENFUlQ=\"}}");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    assert_string_equal(fake_transport_request_header(fake, 2, "Content-Type"),
                        "application/json");

    ehem_cert_install_free(res);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* reboot_required absent → false; out may be NULL. */
static void test_install_cert_no_reboot_and_null_out(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ins2");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"updated\":true}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    /* NULL out is allowed (caller doesn't need the flags). */
    assert_int_equal(
        ehem_system_config_install_cert(ctx, "Q1JU", NULL), EHEM_OK);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 (D26) — a chain wrapped with CR LF line breaks and
 * spaces (the check-in's newcrt form) is sent with every CR, LF and space
 * removed. */
static void test_install_cert_wrapped_chain_canonicalised(void **state)
{
    (void)state;
    static const char leaf[] = EHEM_FX_LEAF_B64;
    char wrapped[sizeof leaf * 2];
    char expect[sizeof leaf + 32];
    size_t i;
    size_t o = 0;
    set_now(EJWT_FX_NOW);

    /* " <64 chars>\r\n <64 chars>\r\n ... " — PEM-style wrapping plus the
     * spaces a provisioning chain may carry. */
    wrapped[o++] = ' ';
    for (i = 0; leaf[i] != '\0'; i++) {
        wrapped[o++] = leaf[i];
        if ((i + 1) % 64 == 0) {
            wrapped[o++] = '\r';
            wrapped[o++] = '\n';
            wrapped[o++] = ' ';
        }
    }
    wrapped[o++] = '\n';
    wrapped[o] = '\0';
    assert_true(o < sizeof wrapped);
    snprintf(expect, sizeof expect, "{\"tls\":{\"crt\":\"%s\"}}", leaf);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "wrap");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"updated\":true,\"reboot_required\":true}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_cert_install_info *res = NULL;
    assert_int_equal(ehem_system_config_install_cert(ctx, wrapped, &res),
                     EHEM_OK);
    assert_non_null(res);
    assert_true(res->updated && res->reboot_required);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        expect);

    ehem_cert_install_free(res);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 (D26) — a chain that is not strict base64 after the
 * CR / LF / space removal (bad padding, a non-alphabet character, empty) is
 * EHEM_ERR_ARG with http_status 0 and zero transport calls (no login
 * either). */
static void test_install_cert_not_strict_refused(void **state)
{
    (void)state;
    static const char *const bad[] = {
        "Zg=",            /* length not a multiple of 4 */
        "Zh==",           /* non-canonical last character */
        "Zg",             /* padding missing */
        "Z-==",           /* base64url alphabet */
        "Zg==\t",         /* a tab is not removed */
        "Zm9v!A==",       /* non-alphabet character */
        "Zg==Zg==",       /* '=' inside */
        "",               /* empty */
        " \r\n \r\n",     /* empty after the removal */
    };
    size_t i;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ehem_cert_install_info *res = (ehem_cert_install_info *)0x1;
        if (ehem_system_config_install_cert(ctx, bad[i], &res) != EHEM_ERR_ARG) {
            fail_msg("case %u not refused", (unsigned)i);
        }
        assert_null(res);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_non_null(strstr(ehem_last_error(ctx)->message, "install-cert:"));
    }
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* An oversized chain (the body would exceed the device's 7300 B) is refused
 * before the login and any I/O (REQ-NET-007's pre-check).
 * verifies: REQ-SYS-004 */
static void test_install_cert_oversized_refused(void **state)
{
    (void)state;
    char *chain = malloc(7300 + 1);
    set_now(EJWT_FX_NOW);
    assert_non_null(chain);
    memset(chain, 'A', 7300);          /* strict base64, 7300 chars */
    chain[7300] = '\0';

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_config_install_cert(ctx, chain, NULL),
                     EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "7300"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    free(chain);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 — a TLS import failure is a 400 with an EMPTY body
 * (OAS 1.3.1 2280-2282): EHEM_ERR_ARG, told apart from the SDK's own
 * validation by http_status 400, no device payload (REQ-API-013). */
static void test_install_cert_400_validator(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "e400");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 400, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_cert_install_info *res = NULL;
    assert_int_equal(
        ehem_system_config_install_cert(ctx, "Q1JU", &res), EHEM_ERR_ARG);
    assert_null(res);
    assert_int_equal(ehem_last_error(ctx)->http_status, 400);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "rejected input"));
    assert_null(ehem_last_error(ctx)->device_payload);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-004 — 409 busy (empty body) and 409 {"updated":false}
 * (a concurrent configuration save) → EHEM_ERR_STATE; 500 (import failure)
 * → EHEM_ERR_DEVICE (REQ-API-013). */
static void test_install_cert_409_and_500(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "e409");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
        "{\"updated\":false}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_cert_install_info *res = (ehem_cert_install_info *)0x1;

    assert_int_equal(
        ehem_system_config_install_cert(ctx, "Q1JU", &res), EHEM_ERR_STATE);
    assert_null(res);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_null(ehem_last_error(ctx)->device_payload);

    assert_int_equal(
        ehem_system_config_install_cert(ctx, "Q1JU", NULL), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(ehem_last_error(ctx)->device_payload);
    assert_string_equal(ehem_last_error(ctx)->device_payload, "{\"updated\":false}");

    res = (ehem_cert_install_info *)0x1;
    assert_int_equal(
        ehem_system_config_install_cert(ctx, "Q1JU", &res), EHEM_ERR_DEVICE);
    assert_null(res);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* reboot (REQ-SYS-005)                                                       */
/* -------------------------------------------------------------------------- */

/* The device answers 200 with an empty body — success — and the binding drops
 * the token cache, so a subsequent authenticated call re-acquires. */
static void test_reboot_empty_200_drops_cache(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "rb1");                                    /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);  /* req 2 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_reboot(ctx), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    const fake_captured_request *rb = fake_transport_request(fake, 2);
    assert_int_equal(rb->method, EHEM_HTTP_GET);
    assert_string_equal(rb->path, "/api/system/reboot");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    /* Cache was dropped: the next scoped token acquisition re-logs-in. */
    push_login(fake, "rb2");                                    /* req 3,4 */
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_non_null(tok);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A reboot rejected for scope maps normally and does NOT drop the cache. */
static void test_reboot_403(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "rb403");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
        "{\"error\":\"forbidden\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_reboot(ctx), EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);

    /* Token still cached (reboot failed) → a scoped call reuses it, no re-login. */
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);  /* no extra login */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* The success rule of reboot and shutdown (STEP-M14-195): `call` succeeds
 * only on a 2xx of its route's OWN reply (`path`).
 *   - an empty 200 and an empty 204 from the route → EHEM_OK, a clean detail,
 *     the GET sent with a bearer cached for exactly `scope` beforehand (no
 *     second login — the declared scope), and the whole token cache dropped
 *     (the next acquisition of `scope` logs in again);
 *   - the token POST answers 200 without a token → the login's
 *     EHEM_ERR_PROTOCOL / 200, the route never sent, and the cache kept (a
 *     keymgmt:list bearer cached before the call still serves);
 *   - the challenge GET answers an empty 200 → the same, one request.
 * The 1.x reading of any PROTOCOL / http_status 200 as success reported the
 * reboot / shutdown done and dropped the cache. */
static void reboot_like_success_is_route_2xx(ehem_rc (*call)(ehem_ctx *),
                                             const char *path,
                                             const char *scope)
{
    static const long ok_status[] = { 200, 204 };
    const char *tok = NULL;
    size_t i;

    set_now(EJWT_FX_NOW);
    for (i = 0; i < sizeof ok_status / sizeof ok_status[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "rs1");                                /* req 0,1 */
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      ok_status[i], NULL), 0);
        ehem_ctx *ctx = logged_in_ctx(fake);
        assert_int_equal(ehem_auth_ensure_token(ctx, scope, &tok), EHEM_OK);
        assert_int_equal(call(ctx), EHEM_OK);                   /* req 2 */
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_int_equal(ehem_last_error(ctx)->message[0], '\0');
        assert_int_equal((int)fake_transport_request_count(fake), 3);
        assert_int_equal(fake_transport_request(fake, 2)->method, EHEM_HTTP_GET);
        assert_string_equal(fake_transport_request(fake, 2)->path, path);
        assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

        push_login(fake, "rs2");                                /* req 3,4 */
        assert_int_equal(ehem_auth_ensure_token(ctx, scope, &tok), EHEM_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 5);
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    /* the token POST answers 200 without a token */
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "rs3");                                    /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  CHALLENGE_JSON), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  "{\"ok\":1}"), 0);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &tok), EHEM_OK);
    assert_int_equal(call(ctx), EHEM_ERR_PROTOCOL);             /* req 2,3 */
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "no 'token'"));
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    for (i = 0; i < 4; i++) {
        assert_string_equal(fake_transport_request(fake, i)->path,
                            "/api/auth/token");
    }
    assert_int_equal(ehem_auth_ensure_token(ctx, "keymgmt:list", &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);  /* kept */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* the challenge GET answers an empty 200 */
    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    ctx = logged_in_ctx(fake);
    assert_int_equal(call(ctx), EHEM_ERR_PROTOCOL);
    assert_int_equal(ehem_last_error(ctx)->http_status, 200);
    assert_null(strstr(ehem_last_error(ctx)->message, path));
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-005 — reboot: success is a 2xx of the reboot route's own
 * reply (scope system:config), the cache dropped only then. */
static void test_reboot_success_is_route_2xx(void **state)
{
    (void)state;
    reboot_like_success_is_route_2xx(ehem_system_reboot, "/api/system/reboot",
                                     "system:config");
}

/* One reboot GET answered with an empty `status` (1.3.x error bodies are
 * empty, OAS 1.3.1 327) → `want` with http_status the status, no payload, a
 * message beginning `msg`; the GET went out once with a bearer, and the token
 * cache is kept: the cached system:config bearer still serves, no re-login. */
static void reboot_refused_cache_kept(long status, ehem_rc want,
                                      const char *msg)
{
    const char *tok = NULL;

    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "rberr");                                  /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status,
                                                  NULL), 0);    /* req 2 */
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_reboot(ctx), want);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_ptr_equal(strstr(ehem_last_error(ctx)->message, msg),
                     ehem_last_error(ctx)->message);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/system/reboot");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);  /* kept */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-005, REQ-API-013 — the reboot route's error rows under
 * the 2.0 device table: 409 (busy: a software install or the post-init disk
 * format, OAS 1.3.1 3869-3871) → STATE; 503 (soft brick) → STATE; 403 →
 * SCOPE_DENIED naming the declared system:config; 404 → NOT_FOUND; 500 / 502
 * → DEVICE — each with the device status, the row's message class and the
 * token cache kept (only a 2xx drops it). */
static void test_reboot_error_rows(void **state)
{
    (void)state;
    reboot_refused_cache_kept(409, EHEM_ERR_STATE,
        "/api/system/reboot: HTTP 409 (device state: not initialised / "
        "already initialised / busy");
    reboot_refused_cache_kept(503, EHEM_ERR_STATE,
        "/api/system/reboot: HTTP 503 (device remotely locked (soft brick)");
    reboot_refused_cache_kept(403, EHEM_ERR_SCOPE_DENIED,
        "/api/system/reboot: HTTP 403 (scope, role or device policy; "
        "declared scope 'system:config')");
    reboot_refused_cache_kept(404, EHEM_ERR_NOT_FOUND,
        "/api/system/reboot: HTTP 404 (not found)");
    reboot_refused_cache_kept(500, EHEM_ERR_DEVICE,
        "/api/system/reboot: HTTP 500");
    reboot_refused_cache_kept(502, EHEM_ERR_DEVICE,
        "/api/system/reboot: HTTP 502");
}

/* verifies: REQ-SYS-005, REQ-API-013 — a 401 on the reboot GET (the bearer
 * died, e.g. with an earlier reboot's session key) follows the shared rule
 * of REQ-AUTH-003: the entry is dropped, ONE re-login, ONE resend on a fresh
 * connection; a second 401 → AUTH_FAILED / 401 "(authentication)"; a 2xx to
 * the resend → OK and the whole cache dropped. */
static void test_reboot_401_reacquire(void **state)
{
    (void)state;
    const char *tok = NULL;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "rb401a");                                 /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);  /* 2 */
    push_login(fake, "rb401b");                                 /* req 3,4 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);  /* 5 */
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_reboot(ctx), EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/system/reboot: HTTP 401 (authentication)"));
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/system/reboot");
    assert_string_equal(fake_transport_request(fake, 5)->path,
                        "/api/system/reboot");
    assert_int_equal(fake_transport_request(fake, 5)->fresh_connection, 1);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    /* 401, then the resend's empty 200 → OK, the cache dropped. */
    fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "rb401c");                                 /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);  /* 2 */
    push_login(fake, "rb401d");                                 /* req 3,4 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);  /* 5 */
    ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_reboot(ctx), EHEM_OK);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_int_equal(fake_transport_request(fake, 5)->fresh_connection, 1);
    push_login(fake, "rb401e");                                 /* req 6,7 */
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 8);  /* re-login */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-005, REQ-API-013 — no reply from the reboot route: a
 * transport failure on the GET passes through (UNREACHABLE / NETWORK,
 * http_status 0, the transport's detail in the message) with the cache
 * kept; a busy device answers the login's challenge 409 first (every
 * /api/ route but status / version, OAS 1.3.1 157-166) → STATE / 409 and
 * the reboot GET is never sent. */
static void test_reboot_transport_and_busy_login(void **state)
{
    (void)state;
    static const ehem_rc transport_rc[] = { EHEM_ERR_UNREACHABLE,
                                            EHEM_ERR_NETWORK };
    const char *tok = NULL;
    size_t i;

    set_now(EJWT_FX_NOW);
    for (i = 0; i < sizeof transport_rc / sizeof transport_rc[0]; i++) {
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "rbnet");                              /* req 0,1 */
        assert_int_equal(fake_transport_push_response(fake, transport_rc[i],
                                                      0, NULL), 0);  /* 2 */
        fake_transport_set_detail(fake, "Connection reset by peer");
        ehem_ctx *ctx = logged_in_ctx(fake);
        assert_int_equal(ehem_system_reboot(ctx), transport_rc[i]);
        assert_int_equal(ehem_last_error(ctx)->http_status, 0);
        assert_string_equal(ehem_last_error(ctx)->message,
                            "/api/system/reboot: Connection reset by peer");
        assert_int_equal((int)fake_transport_request_count(fake), 3);
        assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok),
                         EHEM_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 3);  /* kept */
        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    /* The reboot's reply, were it sent — it must not be. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_reboot(ctx), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/auth/token: HTTP 409"));
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* wipeout (REQ-SYS-014 classic, REQ-SYS-022 factory)                         */
/* -------------------------------------------------------------------------- */

/* One wipe POST answered with an empty 200 → OK, the request is exactly
 * `expect_body` POSTed to config with a bearer, and the whole session is
 * dropped: the next authenticated call fails AUTH_EXPIRED with zero network
 * traffic (REQ-AUTH-002 logout semantics — the stored user key is gone). */
static void wipeout_200_drops_session(ehem_wipe_mode mode,
                                      const char *expect_body)
{
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "wp1");                                    /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);  /* req 2 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_wipeout(ctx, mode), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    /* A clean success state (the empty 200 is no PROTOCOL residue). */
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_string_equal(ehem_last_error(ctx)->message, "");

    /* Exactly the mode's body, POSTed to config with a bearer. */
    const fake_captured_request *post = fake_transport_request(fake, 2);
    assert_int_equal(post->method, EHEM_HTTP_POST);
    assert_string_equal(post->path, "/api/system/config");
    assert_non_null(post->body);
    assert_string_equal((const char *)post->body, expect_body);
    assert_int_equal((int)post->body_len, (int)strlen(expect_body));
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    /* Session gone: no cached token AND no credential to re-login with. */
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok),
                     EHEM_ERR_AUTH_EXPIRED);
    assert_int_equal((int)fake_transport_request_count(fake), 3);  /* no traffic */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-014 — EHEM_WIPE_CLASSIC sends exactly {"wipeout":true}
 * (the 1.x body); the empty 200 the device sends before it wipes drops the
 * session. */
static void test_wipeout_200_drops_session(void **state)
{
    (void)state;
    wipeout_200_drops_session(EHEM_WIPE_CLASSIC, "{\"wipeout\":true}");
}

/* One wipe POST of `mode` answered with `status` → `want`, http_status the
 * status, and the session intact: the cached token is reused, no re-login. */
static void wipeout_refused_session_intact(ehem_wipe_mode mode, long status,
                                           ehem_rc want)
{
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "wpref");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, status, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_wipeout(ctx, mode), want);
    assert_int_equal(ehem_last_error(ctx)->http_status, status);
    assert_null(ehem_last_error(ctx)->device_payload);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);  /* no re-login */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-022 — EHEM_WIPE_FACTORY sends exactly
 * {"wipeout":"factory"} to config with scope system:config and a bearer; the
 * empty 200 drops the session; 400 / 403 / 409 → ARG / SCOPE_DENIED / STATE
 * with the session intact; a 403 names the declared scope system:config. */
static void test_wipeout_factory_body(void **state)
{
    (void)state;
    wipeout_200_drops_session(EHEM_WIPE_FACTORY, "{\"wipeout\":\"factory\"}");
    wipeout_refused_session_intact(EHEM_WIPE_FACTORY, 400, EHEM_ERR_ARG);
    wipeout_refused_session_intact(EHEM_WIPE_FACTORY, 403, EHEM_ERR_SCOPE_DENIED);
    wipeout_refused_session_intact(EHEM_WIPE_FACTORY, 409, EHEM_ERR_STATE);

    /* The scope: a 403 names the declared system:config. */
    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "wpf403");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_wipeout(ctx, EHEM_WIPE_FACTORY),
                     EHEM_ERR_SCOPE_DENIED);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'system:config'"));
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        "{\"wipeout\":\"factory\"}");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-014 — firmware 1.3.1 refuses `false` / another string
 * with 400 (1.2.2: 406): an empty 400 → ARG with http_status 400, the
 * session intact (the 1.x test_wipeout_406_session_intact). */
static void test_wipeout_400_refused(void **state)
{
    (void)state;
    wipeout_refused_session_intact(EHEM_WIPE_CLASSIC, 400, EHEM_ERR_ARG);
}

/* verifies: REQ-SYS-014, REQ-SYS-022 — a mode other than the two values →
 * ARG with zero transport calls (no login either), http_status 0, the mode
 * named; the context's previous error is not left behind. */
static void test_wipeout_bad_mode(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_ctx *ctx = logged_in_ctx(fake);

    /* Zero requests: no login, no POST. */
    assert_int_equal(ehem_system_wipeout(ctx, (ehem_wipe_mode)2), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "unknown mode 2"));
    assert_int_equal(ehem_system_wipeout(ctx, (ehem_wipe_mode)-1), EHEM_ERR_ARG);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "unknown mode -1"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    assert_int_equal(ehem_system_wipeout(NULL, EHEM_WIPE_CLASSIC), EHEM_ERR_ARG);
    assert_int_equal((int)fake_transport_request_count(fake), 0);

    /* A refused wipe leaves its 409 (and payload) on the context; the next
     * bad-mode call replaces it with its own ARG, still with no request. */
    push_login(fake, "wpbad");                                  /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
        "{\"error\":\"busy\"}"), 0);                            /* req 2 */
    assert_int_equal(ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(ehem_last_error(ctx)->device_payload);
    assert_int_equal(ehem_system_wipeout(ctx, (ehem_wipe_mode)7), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(ctx)->http_status, 0);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "unknown mode 7"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 403: scope/role refused (the firmware also rejects a mobile bearer here —
 * role U / M only) → SCOPE_DENIED naming the declared scope, session intact.
 * verifies: REQ-SYS-014 */
static void test_wipeout_403(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "wp403");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403,
        "{\"error\":\"forbidden\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC),
                     EHEM_ERR_SCOPE_DENIED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'system:config'"));

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-014 — busy (software install / disk format): 409 →
 * STATE with the session intact. */
static void test_wipeout_409_state(void **state)
{
    (void)state;
    wipeout_refused_session_intact(EHEM_WIPE_CLASSIC, 409, EHEM_ERR_STATE);
}

/* verifies: REQ-SYS-014 — a 401 follows the shared rule: the cache entry is
 * dropped, one re-acquisition, one resend of the same body; a second 401 →
 * AUTH_FAILED (the session is not wiped on a failure). */
static void test_wipeout_401_reacquire(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "wp401a");                                 /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);  /* 2 */
    push_login(fake, "wp401b");                                 /* req 3,4 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 401, NULL), 0);  /* 5 */

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC),
                     EHEM_ERR_AUTH_FAILED);
    assert_int_equal(ehem_last_error(ctx)->http_status, 401);
    assert_int_equal((int)fake_transport_request_count(fake), 6);
    assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                        "{\"wipeout\":true}");
    assert_string_equal((const char *)fake_transport_request(fake, 5)->body,
                        "{\"wipeout\":true}");
    assert_int_equal(fake_transport_request(fake, 5)->fresh_connection, 1);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-014, REQ-SYS-022 — on an http:// context both wipes are
 * sent (REQ-NET-007 refuses only /api/keymgmt/ and /api/crypto/ there): the
 * login and the config POST go out, the empty 200 → OK. */
static void test_wipeout_over_http(void **state)
{
    (void)state;
    const ehem_wipe_mode modes[2] = { EHEM_WIPE_CLASSIC, EHEM_WIPE_FACTORY };
    const char *bodies[2] = { "{\"wipeout\":true}", "{\"wipeout\":\"factory\"}" };
    size_t i;

    for (i = 0; i < 2; i++) {
        ehem_options opts;
        ehem_ctx *ctx = NULL;

        set_now(EJWT_FX_NOW);
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        ehem_options_init(&opts);
        opts.transport = fake;
        assert_int_equal(ehem_ctx_create("http://192.168.7.1", &opts, &ctx),
                         EHEM_OK);
        assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
        push_login(fake, "wphttp");
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

        assert_int_equal(ehem_system_wipeout(ctx, modes[i]), EHEM_OK);
        assert_int_equal((int)fake_transport_request_count(fake), 3);
        assert_string_equal(fake_transport_request(fake, 1)->path,
                            "/api/auth/token");
        assert_string_equal(fake_transport_request(fake, 2)->path,
                            "/api/system/config");
        assert_string_equal((const char *)fake_transport_request(fake, 2)->body,
                            bodies[i]);

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-SYS-014, REQ-SYS-022 — only the firmware's 200 is an accepted
 * wipe ("on a 200 reply"): an empty 204 for either mode, a 202 or 201 with a
 * body → PROTOCOL "unexpected HTTP <n>" with that status (the body kept as
 * the payload), the session — cached token and credential — intact. */
static void test_wipeout_other_2xx(void **state)
{
    (void)state;
    static const struct {
        long        status;
        const char *body;
    } rows[] = {
        { 202, "{\"wipeout\":true}" },
        { 201, "{}" },
    };
    size_t i;

    wipeout_refused_session_intact(EHEM_WIPE_CLASSIC, 204, EHEM_ERR_PROTOCOL);
    wipeout_refused_session_intact(EHEM_WIPE_FACTORY, 204, EHEM_ERR_PROTOCOL);

    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "wp2xx");                                  /* req 0,1 */
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      rows[i].status,
                                                      rows[i].body), 0);
    }
    ehem_ctx *ctx = logged_in_ctx(fake);
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        char want[64];
        assert_int_equal(ehem_system_wipeout(ctx, EHEM_WIPE_CLASSIC),
                         EHEM_ERR_PROTOCOL);
        assert_int_equal(ehem_last_error(ctx)->http_status, rows[i].status);
        snprintf(want, sizeof want, "unexpected HTTP %ld", rows[i].status);
        assert_non_null(strstr(ehem_last_error(ctx)->message, want));
        assert_non_null(ehem_last_error(ctx)->device_payload);
        assert_string_equal(ehem_last_error(ctx)->device_payload, rows[i].body);
    }
    /* One login for both POSTs, and the session still serves a token. */
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:config", &tok), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 4);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* selftest (REQ-SYS-007)                                                     */
/* -------------------------------------------------------------------------- */

/* OAS 1.3.1 1761-1771 — the selftest example (PPA, CC mode, every test on). */
static const char SELFTEST_OAS[] =
    "{\"last_selftest_ts\":0,\"last_fls_state\":0,"
    "\"last_entropytest_ts\":1792922000,\"last_kat_ts\":1792922000,"
    "\"fls_state\":0,\"selftest_ts\":1792922400,\"cc_mode\":0,\"fls_raw\":0,"
    "\"selftests\":{\"kat\":true,\"trng\":true,\"temp\":true,"
    "\"integrity\":true},"
    "\"repo_stats\":{\"total\":12,\"deleted\":1,\"invalid\":0,"
    "\"fragmented\":0,\"freeslots\":240},\"se_state\":0}";

/* verifies: REQ-SYS-007 — the OAS example parses into every member
 * (cc_mode 0, fls_raw 0, has_selftests with all four st_* true); a reply
 * with the TRNG test disabled by cc_mode 2 (its failure only in fls_raw)
 * and a KAT already running parses accordingly; unknown members ignored. */
static void test_selftest_full_shape(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "st");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SELFTEST_OAS), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"last_selftest_ts\":1705312200,\"last_fls_state\":0,"
        "\"last_entropytest_ts\":1705311000,\"last_kat_ts\":1705300000,"
        "\"kat_busy\":true,\"fls_state\":0,\"selftest_ts\":1705312300,"
        "\"cc_mode\":2,\"fls_raw\":2,"
        "\"selftests\":{\"kat\":true,\"trng\":false,\"temp\":true,"
        "\"integrity\":true,\"future\":true},"
        "\"repo_stats\":{\"total\":128,\"deleted\":5,\"invalid\":0,"
        "\"fragmented\":2,\"freeslots\":867},\"se_state\":0,"
        "\"junk\":\"ignored\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_selftest_info *info = NULL;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_OK);
    assert_non_null(info);
    assert_int_equal((int)info->fls_state, 0);
    assert_int_equal((long)info->selftest_ts, 1792922400L);
    assert_int_equal((long)info->last_selftest_ts, 0L);
    assert_int_equal((int)info->last_fls_state, 0);
    assert_int_equal((long)info->last_entropytest_ts, 1792922000L);
    assert_int_equal((long)info->last_kat_ts, 1792922000L);
    assert_false(info->kat_busy);                  /* absent in the example */
    assert_int_equal((int)info->se_state, 0);
    assert_int_equal((int)info->cc_mode, 0);
    assert_int_equal((int)info->fls_raw, 0);
    assert_true(info->has_selftests);
    assert_true(info->st_kat);
    assert_true(info->st_trng);
    assert_true(info->st_temp);
    assert_true(info->st_integrity);
    assert_int_equal((int)info->repo_total, 12);
    assert_int_equal((int)info->repo_deleted, 1);
    assert_int_equal((int)info->repo_invalid, 0);
    assert_int_equal((int)info->repo_fragmented, 0);
    assert_int_equal((int)info->repo_freeslots, 240);

    const fake_captured_request *r = fake_transport_request(fake, 2);
    assert_int_equal(r->method, EHEM_HTTP_GET);
    assert_string_equal(r->path, "/api/system/selftest");
    assert_null(r->body);
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));
    ehem_selftest_free(info);

    /* cc_mode 2: the TRNG test disabled at runtime; its failure is in
     * fls_raw only (fls_state stays 0); a KAT was already running. */
    info = NULL;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_OK);
    assert_non_null(info);
    assert_int_equal((int)info->fls_state, 0);
    assert_int_equal((long)info->selftest_ts, 1705312300L);
    assert_int_equal((long)info->last_selftest_ts, 1705312200L);
    assert_int_equal((long)info->last_entropytest_ts, 1705311000L);
    assert_int_equal((long)info->last_kat_ts, 1705300000L);
    assert_true(info->kat_busy);
    assert_int_equal((int)info->cc_mode, 2);
    assert_int_equal((int)info->fls_raw, EHEM_FLS_TRNG);
    assert_true(info->has_selftests);
    assert_true(info->st_kat);
    assert_false(info->st_trng);
    assert_true(info->st_temp);
    assert_true(info->st_integrity);
    assert_int_equal((int)info->repo_total, 128);
    assert_int_equal((int)info->repo_deleted, 5);
    assert_int_equal((int)info->repo_invalid, 0);
    assert_int_equal((int)info->repo_fragmented, 2);
    assert_int_equal((int)info->repo_freeslots, 867);
    /* One login served both runs. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_selftest_free(info);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-007 — the minimal body (EPA, no KAT running, no 1.3.x
 * members): kat_busy false, se_state / cc_mode / fls_raw -1, has_selftests
 * false with every st_* false, the repo_* -1; a `selftests` that is not an
 * object counts as absent, one that lacks members reads them false; a reply
 * without fls_state → PROTOCOL. */
static void test_selftest_minimal_and_missing(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "stm");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"fls_state\":3,\"selftest_ts\":42}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"fls_state\":0,\"selftests\":[true,true],\"cc_mode\":\"0\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"fls_state\":0,\"selftests\":{\"kat\":true,\"trng\":1}}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"selftest_ts\":42,\"cc_mode\":0,\"fls_raw\":0}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_selftest_info *info = NULL;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_OK);
    assert_int_equal((int)info->fls_state, 3);   /* a FAIL verdict passes through */
    assert_false(info->kat_busy);
    assert_int_equal((int)info->se_state, -1);
    assert_int_equal((int)info->cc_mode, -1);
    assert_int_equal((int)info->fls_raw, -1);
    assert_false(info->has_selftests);
    assert_false(info->st_kat);
    assert_false(info->st_trng);
    assert_false(info->st_temp);
    assert_false(info->st_integrity);
    assert_int_equal((int)info->repo_total, -1);
    assert_int_equal((int)info->repo_deleted, -1);
    assert_int_equal((int)info->repo_invalid, -1);
    assert_int_equal((int)info->repo_fragmented, -1);
    assert_int_equal((int)info->repo_freeslots, -1);
    ehem_selftest_free(info);

    /* `selftests` an array, cc_mode a string: both read as absent. */
    info = NULL;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_OK);
    assert_false(info->has_selftests);
    assert_false(info->st_kat);
    assert_int_equal((int)info->cc_mode, -1);
    ehem_selftest_free(info);

    /* An object without temp / integrity and a non-boolean trng. */
    info = NULL;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_OK);
    assert_true(info->has_selftests);
    assert_true(info->st_kat);
    assert_false(info->st_trng);
    assert_false(info->st_temp);
    assert_false(info->st_integrity);
    ehem_selftest_free(info);

    info = (ehem_selftest_info *)0x1;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_ERR_PROTOCOL);
    assert_null(info);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "'fls_state'"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-007, REQ-API-013 — a 409 (busy before the token, or
 * another on-demand run in progress after the scope check: one run at a
 * time, OAS 1.3.1 1728-1734) → EHEM_ERR_STATE, http_status 409, after ONE
 * selftest request (the binding does not retry it); a 403 (the token lacks
 * exactly system:config, DEV-501) → EHEM_ERR_SCOPE_DENIED naming the
 * declared scope. */
static void test_selftest_409_and_403(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "st409");                                  /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    /* A retry would get this — it must never be sent. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SELFTEST_OAS), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_selftest_info *info = (ehem_selftest_info *)0x1;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_null(ehem_last_error(ctx)->device_payload);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/system/selftest: HTTP 409 (device state:"));
    assert_int_equal((int)fake_transport_request_count(fake), 3);  /* no retry */
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "st403");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);
    ctx = logged_in_ctx(fake);
    info = (ehem_selftest_info *)0x1;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_ERR_SCOPE_DENIED);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 403);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'system:config'"));
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/system/selftest");
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-007 — the binding always acquires its system:config
 * bearer first, so the firmware's token-less access on a device that is not
 * initialised (OAS 1723) is out of its reach: with no credential retained →
 * EHEM_ERR_AUTH_EXPIRED and no request; after ehem_login() the challenge
 * GET's 409 (not initialised, OAS 644) → EHEM_ERR_STATE and the self-test
 * GET is never sent (its queued reply stays unconsumed). */
static void test_selftest_needs_initialised_device(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SELFTEST_OAS), 0);
    ehem_ctx *ctx = ctx_with(fake);                            /* no login */
    ehem_selftest_info *info = (ehem_selftest_info *)0x1;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_ERR_AUTH_EXPIRED);
    assert_null(info);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "scope 'system:config'"));
    assert_int_equal((int)fake_transport_request_count(fake), 0);
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);

    fake = fake_transport_new();
    assert_non_null(fake);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
                                                  SELFTEST_OAS), 0);
    ctx = logged_in_ctx(fake);
    info = (ehem_selftest_info *)0x1;
    assert_int_equal(ehem_system_selftest(ctx, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "/api/auth/token: HTTP 409"));
    assert_int_equal((int)fake_transport_request_count(fake), 1);
    assert_string_equal(fake_transport_request(fake, 0)->path,
                        "/api/auth/token");
    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* attestation (REQ-SYS-011)                                                  */
/* -------------------------------------------------------------------------- */

/* The GET attestation examples of OAS 1.3.1 2633-2646 (`ppaDiag`: crt + csr
 * + key, `epaDiag`: crt + csr, never key) — standard base64 DER, the csr a
 * PKCS#10 v1 CSR (no PEM armour). */
/* OAS 1.3.1 2636 */
#define PPA_DIAG_CRT \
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
/* OAS 1.3.1 2637 */
#define PPA_DIAG_CSR \
    "MIIBWzCCAQICAQAwQDELMAkGA1UEBhMCVUsxEzARBgNVBAoMCkVuY2VkbyBMdGQxHDAa" \
    "BgNVBAMMEyMwMTIzYTVmNjFjOWUyZDRiZWUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC" \
    "AATxLp+5JCzTE4D0uToToVchdGbS4P7LeIyHWPqW3CXjGGldCliZjhQ5KVQdkOZr9wvA" \
    "eL/waz6ok/p1lT46WrPXoGAwXgYJKoZIhvcNAQkOMVEwTzAuBgNVHREEJzAloCMGCSsG" \
    "AQQBg7cnAaAWBBSlJLyX19xB5zgem3ek66TVgCHZejAdBgNVHQ4EFgQU3Osd456KNpsy" \
    "49XnydzOCL+KWr0wCgYIKoZIzj0EAwIDRwAwRAIgA/2FS5hcWZXQotQPfjQw0qIr6ycW" \
    "fJ3U6Rvkyct8FBQCID8WX6H3MlrXef82mNiMAaOTQlPrnqbx3VZLiGjFguDl"
/* OAS 1.3.1 2638 */
#define PPA_DIAG_KEY \
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEk88ufkdTjl2dzo7OIKri77YgoVAYverM" \
    "haGFc4NcBl9bILBvxZ5E/eoBr8DebvCsqNTzf6d/meZCdU9BWMyeow=="
/* OAS 1.3.1 2639 */
#define PPA_DIAG_GENUINE \
    "FgGbp8ddkg5JjxKlt36pUNHKKQQ=.MTc5NDU3NjI0MA==.ISxOI2KHwAzn8dhpKIgbE4" \
    "WQwtbSG6VyxKd7qlP73skw0ebIgEl+NNOnfZbYyAJNfWIn0UioaJPvYjIhw0gmdQ=="
/* OAS 1.3.1 2643 */
#define EPA_DIAG_CRT \
    "MIIB8DCCAZegAwIBAgIQRZwZzrRO71z8JFwL8VATBTAKBggqhkjOPQQDAjBKMQswCQYD" \
    "VQQGEwJVSzEXMBUGA1UECgwORW5jZWRvIExpbWl0ZWQxIjAgBgNVBAMMGUVuY2VkbyBI" \
    "RU0gQXR0ZXN0YXRpb24gQ0EwHhcNMjYxMTAxMDAwMDAwWhcNMzYxMTAxMDAwMDAwWjBJ" \
    "MRcwFQYDVQQKDA5FbmNlZG8gTGltaXRlZDEeMBwGA1UECwwVRW5jZWRvRVBBIGF0dGVz" \
    "dGF0aW9uMQ4wDAYDVQQDDAVFUEFAMzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDbx" \
    "g0iUeDWLeD9krcsdnKuvIUf8SMdYmEpKTU5HI7AakL84f2l2r9O+yuNW39uwwAU+3xGH" \
    "0JlVdmlMOJzGGXyjYDBeMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFNOe7AQ29uqNV9/Q" \
    "GAv22+mXusQDMB8GA1UdIwQYMBaAFFH83XDGuXu6y4WCgbOdXGZtD/gkMA4GA1UdDwEB" \
    "/wQEAwIHgDAKBggqhkjOPQQDAgNHADBEAiAawtRZ3OVvsOK3pZkVWXI4zhaPvdIKWNov" \
    "Yhrpd+ZU6gIgcCUDkFFwLPjWhlpzspQlGdS1gJengGuiQCxq6+saZa0="
/* OAS 1.3.1 2644 */
#define EPA_DIAG_CSR \
    "MIIBNDCB2wIBADBJMRcwFQYDVQQKDA5FbmNlZG8gTGltaXRlZDEeMBwGA1UECwwVRW5j" \
    "ZWRvRVBBIGF0dGVzdGF0aW9uMQ4wDAYDVQQDDAVFUEFAMzBZMBMGByqGSM49AgEGCCqG" \
    "SM49AwEHA0IABDbxg0iUeDWLeD9krcsdnKuvIUf8SMdYmEpKTU5HI7AakL84f2l2r9O+" \
    "yuNW39uwwAU+3xGH0JlVdmlMOJzGGXygMDAuBgkqhkiG9w0BCQ4xITAfMB0GA1UdDgQW" \
    "BBTTnuwENvbqjVff0BgL9tvpl7rEAzAKBggqhkjOPQQDAgNIADBFAiEA2nsqTNHrWifu" \
    "04JrEet84YZ19QocWriQkDhkABsXy1cCIEt/PNwvpTaWf6Q74mJakhoahxm+rHztyyWT" \
    "+BS/bdz+"
/* OAS 1.3.1 2645 */
#define EPA_DIAG_GENUINE \
    "udUqydh+D6Ev05pl3TaVcT53Uig=.MTc5NDU4NjQ1OQ==.XgMKbax7cifkMWC8ZFypcB" \
    "ghcj/akwbI6E3CCMieAnoUjWdrvw4IO4RHfqfisvxGfBbFyHJniTVRorjfw7cWtg=="

/* verifies: REQ-SYS-011 — the 1.3.1 shapes: the OAS `ppaDiag` example
 * (crt + csr + key) with csr_b64 / key_b64 set, a provisioned {crt,
 * genuine} reply with both NULL, the OAS `epaDiag` example (crt + csr, no
 * key — the EPA build answers since DEV-505), a fresh PPA chip {csr, key,
 * genuine}; every member verbatim; GET with no body to the exact route, a
 * bearer sent, the declared scope system:config (named by a device 403). */
static void test_attestation_both_shapes(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "at");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"" PPA_DIAG_CRT "\",\"csr\":\"" PPA_DIAG_CSR "\","
        "\"key\":\"" PPA_DIAG_KEY "\",\"genuine\":\"" PPA_DIAG_GENUINE "\"}"),
        0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"" PPA_DIAG_CRT "\",\"genuine\":\"" PPA_DIAG_GENUINE "\"}"),
        0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"" EPA_DIAG_CRT "\",\"csr\":\"" EPA_DIAG_CSR "\","
        "\"genuine\":\"" EPA_DIAG_GENUINE "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"csr\":\"" PPA_DIAG_CSR "\",\"key\":\"" PPA_DIAG_KEY "\","
        "\"genuine\":\"" PPA_DIAG_GENUINE "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 403, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_attestation_info *a = NULL;

    /* PPA DIAG: everything. */
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_OK);
    assert_string_equal(a->crt_b64, PPA_DIAG_CRT);
    assert_string_equal(a->csr_b64, PPA_DIAG_CSR);
    assert_string_equal(a->key_b64, PPA_DIAG_KEY);
    assert_string_equal(a->genuine, PPA_DIAG_GENUINE);
    ehem_attestation_free(a);
    {
        const fake_captured_request *r = fake_transport_request(fake, 2);
        assert_int_equal(r->method, EHEM_HTTP_GET);
        assert_string_equal(r->path, "/api/system/config/attestation");
        assert_null(r->body);
        assert_non_null(fake_transport_request_header(fake, 2,
                                                      "Authorization"));
    }

    /* Provisioned (release): crt only. */
    a = NULL;
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_OK);
    assert_string_equal(a->crt_b64, PPA_DIAG_CRT);
    assert_null(a->csr_b64);
    assert_null(a->key_b64);
    assert_string_equal(a->genuine, PPA_DIAG_GENUINE);
    ehem_attestation_free(a);

    /* EPA DIAG: crt + csr, never key. */
    a = NULL;
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_OK);
    assert_string_equal(a->crt_b64, EPA_DIAG_CRT);
    assert_string_equal(a->csr_b64, EPA_DIAG_CSR);
    assert_null(a->key_b64);
    assert_string_equal(a->genuine, EPA_DIAG_GENUINE);
    ehem_attestation_free(a);

    /* A fresh PPA chip: csr + key, no crt. */
    a = NULL;
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_OK);
    assert_null(a->crt_b64);
    assert_string_equal(a->csr_b64, PPA_DIAG_CSR);
    assert_string_equal(a->key_b64, PPA_DIAG_KEY);
    ehem_attestation_free(a);

    /* The declared scope: one login served all five GETs, and a device 403
     * names system:config (D11). */
    a = NULL;
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_ERR_SCOPE_DENIED);
    assert_null(a);
    assert_non_null(strstr(ehem_last_error(ctx)->message,
                           "declared scope 'system:config'"));
    assert_int_equal((int)fake_transport_request_count(fake), 7);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-011 — a reply without genuine → PROTOCOL; the 1.3.1
 * statuses through the device table (REQ-API-013): 409 (busy / FLS / EPA
 * without its attestation key) → STATE, 500 "atecc_1" → DEVICE with the bare
 * tag in device_payload, an empty 500 → DEVICE; *out NULL on each. */
static void test_attestation_errors(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "ate");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"" PPA_DIAG_CRT "\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500,
        "atecc_1"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_attestation_info *a = (ehem_attestation_info *)0x1;
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_ERR_PROTOCOL);
    assert_null(a);
    assert_non_null(strstr(ehem_last_error(ctx)->message, "'genuine'"));

    a = (ehem_attestation_info *)0x1;
    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_ERR_STATE);
    assert_null(a);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);

    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_ERR_DEVICE);
    assert_null(a);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_non_null(ehem_last_error(ctx)->device_payload);
    assert_string_equal(ehem_last_error(ctx)->device_payload, "atecc_1");

    assert_int_equal(ehem_system_attestation(ctx, &a), EHEM_ERR_DEVICE);
    assert_null(a);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_int_equal((int)fake_transport_request_count(fake), 6);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* -------------------------------------------------------------------------- */
/* shutdown (REQ-SYS-008)                                                     */
/* -------------------------------------------------------------------------- */

/* Mirrors the reboot convention: empty 200 == success + full cache drop. */
static void test_shutdown_empty_200_drops_cache(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "sd1");                                    /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_shutdown(ctx), EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);

    const fake_captured_request *sd = fake_transport_request(fake, 2);
    assert_int_equal(sd->method, EHEM_HTTP_GET);
    assert_string_equal(sd->path, "/api/system/shutdown");
    assert_non_null(fake_transport_request_header(fake, 2, "Authorization"));

    /* Cache dropped: the next scoped acquisition re-logs-in. */
    push_login(fake, "sd2");
    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:shutdown", &tok),
                     EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 5);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* 409 (install in progress) → STATE; cache kept.
 * verifies: REQ-API-013 */
static void test_shutdown_409(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "sd9");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409,
        "{\"error\":\"busy\"}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_system_shutdown(ctx), EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);

    const char *tok = NULL;
    assert_int_equal(ehem_auth_ensure_token(ctx, "system:shutdown", &tok),
                     EHEM_OK);
    assert_int_equal((int)fake_transport_request_count(fake), 3);  /* cached */

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-008 — shutdown: success is a 2xx of the shutdown route's
 * own reply (scope system:shutdown), the cache dropped only then. */
static void test_shutdown_success_is_route_2xx(void **state)
{
    (void)state;
    reboot_like_success_is_route_2xx(ehem_system_shutdown,
                                     "/api/system/shutdown", "system:shutdown");
}

/* -------------------------------------------------------------------------- */
/* tls-recover (REQ-SYS-013)                                                  */
/* -------------------------------------------------------------------------- */

/* Full ceremony: attestation GET → register POST (default URL, {genuine}) →
 * config POST whose `tls` is the cloud bundle VERBATIM, with a bearer. */
static void test_tls_recover_full(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "tr");                                       /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,      /* 2 */
        "{\"crt\":\"REVSQ0VSVA==\",\"genuine\":\"tok-xyz\"}"), 0);
    /* Cloud bundle (verbatim splice target) — object with crt + key + emp. */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,      /* 3 */
        "{\"emp\":\"AAA\",\"key\":\"K.C\",\"crt\":\"Q1JU\",\"ip\":\"1.2.3.4\"}"),
        0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,      /* 4 */
        "{\"updated\":true,\"reboot_required\":true}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_cert_install_info *info = NULL;
    assert_int_equal(ehem_tls_recover(ctx, NULL, &info), EHEM_OK);
    assert_non_null(info);
    assert_true(info->updated);
    assert_true(info->reboot_required);
    ehem_cert_install_free(info);

    /* attestation GET, then the cloud register POST to the DEFAULT URL. */
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/system/config/attestation");
    const fake_captured_request *reg = fake_transport_request(fake, 3);
    assert_int_equal(reg->method, EHEM_HTTP_POST);
    assert_string_equal(reg->path, EHEM_DEFAULT_REGISTER_URL);
    assert_string_equal((const char *)reg->body, "{\"genuine\":\"tok-xyz\"}");

    /* config POST: the `tls` value is the cloud response VERBATIM, bearer set. */
    const fake_captured_request *cfg = fake_transport_request(fake, 4);
    assert_string_equal(cfg->path, "/api/system/config");
    assert_string_equal((const char *)cfg->body,
        "{\"tls\":{\"emp\":\"AAA\",\"key\":\"K.C\",\"crt\":\"Q1JU\","
        "\"ip\":\"1.2.3.4\"}}");
    assert_non_null(fake_transport_request_header(fake, 4, "Authorization"));
    /* attestation + register carried no bearer via NULL scope; only the
     * config POST is authenticated. */
    assert_null(fake_transport_request_header(fake, 3, "Authorization"));

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A caller-supplied register URL is used verbatim. */
static void test_tls_recover_custom_url(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "tru");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"x\",\"genuine\":\"g\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"Q1JU\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"updated\":true,\"reboot_required\":false}"), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    assert_int_equal(ehem_tls_recover(ctx,
        "https://cloud.example/domain/register/acme", NULL), EHEM_OK);
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        "https://cloud.example/domain/register/acme");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* A cloud reply that is not an object with `crt` → PROTOCOL, no config POST. */
static void test_tls_recover_no_bundle(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "trn");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"x\",\"genuine\":\"g\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"error\":\"unknown device\"}"), 0);   /* no crt */

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_cert_install_info *info = NULL;
    assert_int_equal(ehem_tls_recover(ctx, NULL, &info), EHEM_ERR_PROTOCOL);
    assert_null(info);
    /* attestation(2) + cloud register(3) only — no config install. */
    assert_int_equal((int)fake_transport_request_count(fake), 4);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-013 (rev 2) — the attestation leg answers 409 while the
 * device is busy or in an FLS state (OAS 2603-2608) → EHEM_ERR_STATE, and the
 * provisioning cloud is never called. */
static void test_tls_recover_attestation_409_state(void **state)
{
    (void)state;
    set_now(EJWT_FX_NOW);

    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    push_login(fake, "tr409");                                   /* req 0,1 */
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 409, NULL), 0);

    ehem_ctx *ctx = logged_in_ctx(fake);
    ehem_cert_install_info *info = NULL;
    assert_int_equal(ehem_tls_recover(ctx, NULL, &info), EHEM_ERR_STATE);
    assert_null(info);
    assert_int_equal(ehem_last_error(ctx)->http_status, 409);
    /* login(0,1) + attestation(2) only — no register call, no import. */
    assert_int_equal((int)fake_transport_request_count(fake), 3);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/system/config/attestation");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* verifies: REQ-SYS-013 (rev 2) — the import answers an EMPTY 400 when the
 * bundle is rejected (OAS 2280-2282) → EHEM_ERR_ARG with http_status 400; an
 * empty 500 → EHEM_ERR_DEVICE. */
static void test_tls_recover_import_empty_400_500(void **state)
{
    (void)state;
    static const struct { long status; ehem_rc rc; } rows[] = {
        { 400, EHEM_ERR_ARG },
        { 500, EHEM_ERR_DEVICE },
    };
    size_t i;

    for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        set_now(EJWT_FX_NOW);
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "trimp");
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"crt\":\"x\",\"genuine\":\"g\"}"), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"emp\":\"AAA\",\"key\":\"K.C\",\"crt\":\"Q1JU\"}"), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
                                                      rows[i].status, NULL), 0);

        ehem_ctx *ctx = logged_in_ctx(fake);
        ehem_cert_install_info *info = NULL;
        assert_int_equal(ehem_tls_recover(ctx, NULL, &info), rows[i].rc);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, rows[i].status);
        assert_int_equal((int)fake_transport_request_count(fake), 5);
        assert_string_equal(fake_transport_request(fake, 4)->path,
                            "/api/system/config");

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-SYS-013 (rev 2) — the register call is a cloud leg and keeps
 * the generic table: a 409 or 503 from the cloud → EHEM_ERR_DEVICE with the
 * cloud's payload kept, and nothing is installed. */
static void test_tls_recover_cloud_409_503_device(void **state)
{
    (void)state;
    static const long statuses[] = { 409, 503 };
    size_t i;

    for (i = 0; i < sizeof statuses / sizeof statuses[0]; i++) {
        set_now(EJWT_FX_NOW);
        ehem_transport *fake = fake_transport_new();
        assert_non_null(fake);
        push_login(fake, "trcl");
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
            "{\"crt\":\"x\",\"genuine\":\"g\"}"), 0);
        assert_int_equal(fake_transport_push_response(fake, EHEM_OK,
            statuses[i], "{\"error\":\"refused\"}"), 0);

        ehem_ctx *ctx = logged_in_ctx(fake);
        ehem_cert_install_info *info = NULL;
        assert_int_equal(ehem_tls_recover(ctx, NULL, &info), EHEM_ERR_DEVICE);
        assert_null(info);
        assert_int_equal(ehem_last_error(ctx)->http_status, statuses[i]);
        /* login(0,1) + attestation(2) + register(3) — no config import. */
        assert_int_equal((int)fake_transport_request_count(fake), 4);
        assert_string_equal(fake_transport_request(fake, 3)->path,
                            EHEM_DEFAULT_REGISTER_URL);

        ehem_ctx_destroy(ctx);
        fake_transport_free(fake);
    }
}

/* verifies: REQ-SYS-013 (rev 2) — on an http:// context (the state a device
 * needing recovery is in) all three requests are sent: no TLS-only pre-check
 * (REQ-NET-007) refuses the attestation or the config import. */
static void test_tls_recover_over_http(void **state)
{
    (void)state;
    ehem_options opts;
    ehem_ctx *ctx = NULL;

    set_now(EJWT_FX_NOW);
    ehem_transport *fake = fake_transport_new();
    assert_non_null(fake);
    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("http://192.168.7.1", &opts, &ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, EJWT_FX_PASSPHRASE), EHEM_OK);
    push_login(fake, "trhttp");
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"crt\":\"x\",\"genuine\":\"g\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"emp\":\"AAA\",\"key\":\"K.C\",\"crt\":\"Q1JU\"}"), 0);
    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 200,
        "{\"updated\":true,\"reboot_required\":true}"), 0);

    ehem_cert_install_info *info = NULL;
    assert_int_equal(ehem_tls_recover(ctx, NULL, &info), EHEM_OK);
    assert_non_null(info);
    assert_true(info->updated);
    assert_true(info->reboot_required);
    ehem_cert_install_free(info);
    assert_int_equal((int)fake_transport_request_count(fake), 5);
    assert_string_equal(fake_transport_request(fake, 2)->path,
                        "/api/system/config/attestation");
    assert_string_equal(fake_transport_request(fake, 3)->path,
                        EHEM_DEFAULT_REGISTER_URL);
    assert_string_equal(fake_transport_request(fake, 4)->path,
                        "/api/system/config");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

static void test_free_null_safe(void **state)
{
    (void)state;
    ehem_system_config_free(NULL);
    ehem_cert_install_free(NULL);
    ehem_selftest_free(NULL);
    ehem_attestation_free(NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_config_get_full),
        cmocka_unit_test(test_config_get_epa),
        cmocka_unit_test(test_config_devid_ignored),
        cmocka_unit_test(test_config_get_minimal),
        cmocka_unit_test(test_config_missing_required),
        cmocka_unit_test(test_config_policy_variants),
        cmocka_unit_test(test_policy_constants),
        cmocka_unit_test(test_config_calls_declare_system_config),
        cmocka_unit_test(test_config_get_409_state),
        cmocka_unit_test(test_install_cert_body_and_flags),
        cmocka_unit_test(test_install_cert_no_reboot_and_null_out),
        cmocka_unit_test(test_install_cert_wrapped_chain_canonicalised),
        cmocka_unit_test(test_install_cert_not_strict_refused),
        cmocka_unit_test(test_install_cert_oversized_refused),
        cmocka_unit_test(test_install_cert_400_validator),
        cmocka_unit_test(test_install_cert_409_and_500),
        cmocka_unit_test(test_reboot_empty_200_drops_cache),
        cmocka_unit_test(test_reboot_403),
        cmocka_unit_test(test_reboot_success_is_route_2xx),
        cmocka_unit_test(test_reboot_error_rows),
        cmocka_unit_test(test_reboot_401_reacquire),
        cmocka_unit_test(test_reboot_transport_and_busy_login),
        /* REQ-SYS-014 / REQ-SYS-022: the two wipe modes. */
        cmocka_unit_test(test_wipeout_200_drops_session),
        cmocka_unit_test(test_wipeout_factory_body),
        cmocka_unit_test(test_wipeout_400_refused),
        cmocka_unit_test(test_wipeout_bad_mode),
        cmocka_unit_test(test_wipeout_403),
        cmocka_unit_test(test_wipeout_409_state),
        cmocka_unit_test(test_wipeout_401_reacquire),
        cmocka_unit_test(test_wipeout_over_http),
        cmocka_unit_test(test_wipeout_other_2xx),
        /* REQ-SYS-007: selftest. */
        cmocka_unit_test(test_selftest_full_shape),
        cmocka_unit_test(test_selftest_minimal_and_missing),
        cmocka_unit_test(test_selftest_409_and_403),
        cmocka_unit_test(test_selftest_needs_initialised_device),
        /* REQ-SYS-011: attestation. */
        cmocka_unit_test(test_attestation_both_shapes),
        cmocka_unit_test(test_attestation_errors),
        /* REQ-SYS-008: shutdown. */
        cmocka_unit_test(test_shutdown_empty_200_drops_cache),
        cmocka_unit_test(test_shutdown_409),
        cmocka_unit_test(test_shutdown_success_is_route_2xx),
        /* REQ-SYS-013: tls-recover binding. */
        cmocka_unit_test(test_tls_recover_full),
        cmocka_unit_test(test_tls_recover_custom_url),
        cmocka_unit_test(test_tls_recover_no_bundle),
        cmocka_unit_test(test_tls_recover_attestation_409_state),
        cmocka_unit_test(test_tls_recover_import_empty_400_500),
        cmocka_unit_test(test_tls_recover_cloud_409_503_device),
        cmocka_unit_test(test_tls_recover_over_http),
        cmocka_unit_test(test_free_null_safe),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

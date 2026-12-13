/*
 * test_arg_refusal.c — a public call refused for a NULL / invalid argument
 * describes ITSELF in ehem_last_error(), never the previous call
 * (REQ-API-004; the error-detail hygiene STEP-M14-100 found and
 * STEP-M14-190 sweeps).
 *
 * verifies: REQ-API-004 (one case per module — auth, crypto, ExtAuth and
 *           the confirm engine, notification broker, keymgmt, logger,
 *           storage, system: before each refusal the context holds a device
 *           500 with a device_payload; the refusal reads EHEM_ERR_ARG,
 *           http_status 0, no device_payload and a message naming the call;
 *           nothing is sent. ehem_key_update / ehem_key_derive are outside
 *           this sweep — STEP-M14-110 and STEP-M14-120 carry their own
 *           cases.)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "ehem/logger.h"
#include "ehem/storage.h"
#include "ehem/system.h"
#include "fake_transport.h"

#define KID "00112233445566778899aabbccddeeff"

static ehem_ctx *ctx_with(ehem_transport *fake)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;

    ehem_options_init(&opts);
    opts.transport = fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &ctx),
                     EHEM_OK);
    return ctx;
}

/* Leave a device error with a payload on the context (system/version 500),
 * which the refusal that follows must replace. */
static void stale_500(ehem_transport *fake, ehem_ctx *ctx)
{
    ehem_version_info *v = NULL;

    assert_int_equal(fake_transport_push_response(fake, EHEM_OK, 500,
                                                  "{\"stale\":1}"), 0);
    assert_int_not_equal(ehem_system_version(ctx, &v), EHEM_OK);
    assert_null(v);
    assert_int_equal(ehem_last_error(ctx)->http_status, 500);
    assert_non_null(ehem_last_error(ctx)->device_payload);
}

/* The refusal just returned is EHEM_ERR_ARG with ITS detail: http_status 0,
 * no device_payload, a message naming `what`. */
static void assert_fresh_refusal(ehem_ctx *ctx, ehem_rc rc, const char *what,
                                 const char *call)
{
    const ehem_error *e = ehem_last_error(ctx);

    if (rc != EHEM_ERR_ARG) {
        fail_msg("%s: rc %d, expected EHEM_ERR_ARG", call, (int)rc);
    }
    if (e->http_status != 0 || e->device_payload != NULL) {
        fail_msg("%s: stale detail kept (http_status %ld, payload %s)", call,
                 e->http_status, e->device_payload != NULL ? "set" : "NULL");
    }
    if (strstr(e->message, what) == NULL) {
        fail_msg("%s: message '%s' does not name '%s'", call, e->message,
                 what);
    }
}

/* One refusal: stale detail first, then the call, then the checks; the
 * request count proves nothing but the stale GET was sent. */
#define REFUSED(call, what)                                                  \
    do {                                                                     \
        size_t before_;                                                      \
        stale_500(fake, ctx);                                                \
        before_ = fake_transport_request_count(fake);                        \
        assert_fresh_refusal(ctx, (call), (what), #call);                    \
        assert_int_equal(fake_transport_request_count(fake), before_);       \
    } while (0)

/* auth.h — the login, the prefetch, the mnemonic pair and the device
 * initialisation. */
static void test_auth_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    uint8_t secret[EHEM_MASTER_SECRET_SIZE];
    ehem_init_info *info = NULL;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);

    REFUSED(ehem_login(ctx, NULL), "login");
    REFUSED(ehem_auth_prefetch(ctx, NULL), "prefetch");
    REFUSED(ehem_mnemonic_generate(ctx, NULL), "mnemonic");
    REFUSED(ehem_master_secret_from_mnemonic(ctx, NULL, secret), "mnemonic");
    REFUSED(ehem_master_secret_from_mnemonic(ctx, "abandon", NULL),
            "mnemonic");
    REFUSED(ehem_device_init(ctx, NULL, &info), "/api/auth/init");
    assert_null(info);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* crypto.h — every binding, each with a NULL it requires. */
static void test_crypto_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    const uint8_t b[16] = { 1 };
    ehem_signature *sig = NULL;
    ehem_ecdh_secret *es = NULL;
    ehem_hkdf_item hi;
    ehem_hkdf_outputs *ho = NULL;
    ehem_mac *mac = NULL;
    ehem_ciphertext *ct = NULL;
    ehem_plaintext *pt = NULL;
    ehem_wrapped *w = NULL;
    ehem_unwrapped *uw = NULL;
    ehem_derive_args dv;
    ehem_mlkem_encaps_result *er = NULL;
    ehem_mlkem_secret *ms = NULL;
    ehem_mldsa_signature *ds = NULL;
    uint8_t buf[8];
    uint8_t okm[32];
    char code[EHEM_OTP_CODE_SIZE];
    ehem_otp_params op;
    ehem_hpke_params hp;
    ehem_hpke_sealed *hs = NULL;
    ehem_hpke_opened *hop = NULL;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);
    memset(&op, 0, sizeof op);   /* TOTP, defaults */
    ehem_hpke_params_init(&hp);  /* no recipient */
    memset(&hi, 0, sizeof hi);   /* one empty HKDF item */

    REFUSED(ehem_sign(ctx, NULL, "Ed25519", b, sizeof b, NULL, 0, 0, &sig),
            "crypto/sign");
    REFUSED(ehem_sign(ctx, KID, "Ed25519", b, sizeof b, NULL, 0, 0, NULL),
            "crypto/sign");
    REFUSED(ehem_verify(ctx, KID, NULL, b, sizeof b, NULL, 0, b, sizeof b),
            "crypto/verify");
    REFUSED(ehem_ecdh(ctx, NULL, NULL, b, sizeof b, NULL, &es), "crypto/ecdh");
    REFUSED(ehem_ecdh(ctx, KID, NULL, b, sizeof b, NULL, NULL), "crypto/ecdh");
    REFUSED(ehem_ecdh(ctx, KID, NULL, b, sizeof b, EHEM_ECDH_HKDF_SHA2_256,
                      &es), "ehem_ecdh_hkdf");
    REFUSED(ehem_ecdh_hkdf(ctx, NULL, NULL, b, sizeof b,
                           EHEM_ECDH_HKDF_SHA2_256, &hi, 1, &ho),
            "crypto/ecdh");
    REFUSED(ehem_ecdh_hkdf(ctx, KID, NULL, b, sizeof b,
                           EHEM_ECDH_HKDF_SHA2_256, &hi, 1, NULL),
            "crypto/ecdh");
    REFUSED(ehem_ecdh_hkdf(ctx, KID, NULL, b, sizeof b, NULL, &hi, 1, &ho),
            "crypto/ecdh");
    REFUSED(ehem_hmac(ctx, KID, NULL, NULL, 4, NULL, NULL, 0, &mac),
            "crypto/hmac/hash");
    REFUSED(ehem_hmac_verify(ctx, KID, NULL, b, sizeof b, NULL, 4, NULL, NULL,
                             0), "crypto/hmac/verify");
    REFUSED(ehem_encrypt(ctx, KID, NULL, b, sizeof b, NULL, 0, NULL, &ct),
            "crypto/cipher/encrypt");
    REFUSED(ehem_decrypt(ctx, KID, EHEM_CIPHER_ALG_AES256_CBC, NULL, 16, b,
                         sizeof b, NULL, 0, NULL, 0, NULL, &pt),
            "crypto/cipher/decrypt");
    REFUSED(ehem_wrap(ctx, NULL, NULL, b, sizeof b, NULL, NULL, 0, &w),
            "crypto/cipher/wrap");
    REFUSED(ehem_unwrap(ctx, KID, NULL, b, sizeof b, NULL, NULL, 0, NULL),
            "crypto/cipher/unwrap");
    /* The 2.0 guards (STEP-M14-070): a derive with neither peer, the unwrap
     * cap, a NULL msg, a NULL unwrap kid — each refusal names the call. */
    memset(&dv, 0, sizeof dv);
    REFUSED(ehem_wrap(ctx, KID, NULL, b, sizeof b, &dv, NULL, 0, &w),
            "crypto/cipher/wrap");
    REFUSED(ehem_unwrap(ctx, KID, NULL, b, EHEM_UNWRAP_MSG_MAX + 1, NULL,
                        NULL, 0, &uw), "crypto/cipher/unwrap");
    REFUSED(ehem_unwrap(ctx, KID, NULL, NULL, sizeof b, NULL, NULL, 0, &uw),
            "crypto/cipher/unwrap");
    REFUSED(ehem_unwrap(ctx, NULL, NULL, b, sizeof b, NULL, NULL, 0, &uw),
            "crypto/cipher/unwrap");
    REFUSED(ehem_mlkem_encaps(ctx, NULL, &er), "crypto/mlkem/encaps");
    REFUSED(ehem_mlkem_decaps(ctx, KID, NULL, 1088, &ms),
            "crypto/mlkem/decaps");
    REFUSED(ehem_xwing_encaps(ctx, KID, NULL, &er), "crypto/xwing/encaps");
    REFUSED(ehem_xwing_decaps(ctx, KID, KID, NULL, EHEM_XWING_CT_LEN, &ms),
            "crypto/xwing/decaps");
    REFUSED(ehem_mldsa_sign(ctx, KID, NULL, NULL, 4, NULL, 0, &ds),
            "crypto/mldsa/sign");
    REFUSED(ehem_mldsa_verify(ctx, KID, NULL, b, sizeof b, NULL, 0, NULL, 4),
            "crypto/mldsa/verify");
    REFUSED(ehem_random(ctx, NULL, sizeof buf), "crypto/random");
    REFUSED(ehem_random(ctx, buf, 0), "crypto/random");
    REFUSED(ehem_kdf(ctx, NULL, EHEM_KDF_ALG_HKDF, NULL, 0, NULL, 0, okm,
                     sizeof okm), "crypto/kdf");
    REFUSED(ehem_kdf(ctx, KID, "hkdf", NULL, 0, NULL, 0, okm, sizeof okm),
            "crypto/kdf");
    REFUSED(ehem_otp_generate(ctx, KID, NULL, code, NULL), "crypto/hmac/otp");
    REFUSED(ehem_otp_verify(ctx, KID, &op, NULL, 0, NULL), "crypto/hmac/otp");
    REFUSED(ehem_otp_verify(ctx, KID, &op, "123456", EHEM_OTP_WINDOW_MAX + 1,
                            NULL), "crypto/hmac/otp");
    REFUSED(ehem_hpke_seal(ctx, NULL, b, sizeof b, &hs), "crypto/hpke/seal");
    REFUSED(ehem_hpke_seal(ctx, &hp, b, sizeof b, &hs), "crypto/hpke/seal");
    REFUSED(ehem_hpke_open(ctx, &hp, b, sizeof b, b, sizeof b, &hop),
            "crypto/hpke/open");
    REFUSED(ehem_hpke_open(ctx, &hp, b, sizeof b, NULL, 17, &hop),
            "crypto/hpke/open");

    assert_null(sig);
    assert_null(es);
    assert_null(ho);
    assert_null(mac);
    assert_null(ct);
    assert_null(pt);
    assert_null(w);
    assert_null(uw);
    assert_null(er);
    assert_null(ms);
    assert_null(ds);
    assert_null(hs);
    assert_null(hop);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* auth.h — the ExtAuth pairing / login legs and the confirm engine. */
static void test_ext_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_ext_init_info *ii = NULL;
    ehem_ext_validate_info *vi = NULL;
    ehem_ext_mac_info *mi = NULL;
    ehem_ext_request_info *ri = NULL;
    ehem_ext_confirm *c = NULL;
    ehem_confirm_status st = EHEM_CONFIRM_PENDING;
    char *token = NULL;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);

    REFUSED(ehem_ext_init(ctx, NULL, &ii), "ext/init");
    REFUSED(ehem_ext_validate(ctx, "cGlk", NULL, &vi), "ext/validate");
    REFUSED(ehem_ext_mac(ctx, NULL, &mi), "ext/mac");
    REFUSED(ehem_ext_request(ctx, NULL, "keymgmt:list", NULL, NULL, &ri),
            "ext/request");
    REFUSED(ehem_ext_token(ctx, NULL, &token), "ext/token");
    REFUSED(ehem_ext_confirm_begin(ctx, NULL, NULL, NULL, NULL, &c),
            "confirm");
    REFUSED(ehem_ext_confirm_poll(ctx, NULL, &st), "confirm");
    REFUSED(ehem_ext_confirm_wait(ctx, NULL, 1000), "confirm");

    assert_null(ii);
    assert_null(vi);
    assert_null(mi);
    assert_null(ri);
    assert_null(c);
    assert_null(token);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* auth.h — the notification-broker client. */
static void test_notify_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_notify_register_info *ri = NULL;
    ehem_notify_pairing_reply *pr = NULL;
    ehem_notify_event_result *er = NULL;
    char *eventid = NULL;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);

    REFUSED(ehem_notify_session(ctx, NULL, NULL, NULL), "notify/session");
    REFUSED(ehem_notify_register_init(ctx, NULL, "ZXBr", "ZWlk", NULL, &ri),
            "notify/register/init");
    REFUSED(ehem_notify_register_check(ctx, NULL, NULL, &pr),
            "notify/register/check");
    REFUSED(ehem_notify_register_finalise(ctx, NULL, "rid", KID, NULL),
            "notify/register/finalise");
    REFUSED(ehem_notify_event_new(ctx, NULL, NULL, "ZXBr", &eventid),
            "notify/event/new");
    REFUSED(ehem_notify_event_check(ctx, NULL, "ev", NULL),
            "notify/event/check");

    assert_null(ri);
    assert_null(pr);
    assert_null(er);
    assert_null(eventid);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* keymgmt.h — every call but ehem_key_update / ehem_key_derive (their own
 * steps). */
static void test_keymgmt_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    char kid[EHEM_KID_HEX_SIZE];
    ehem_key_page *page = NULL;
    ehem_key_details *d = NULL;
    ehem_key_create_params cp;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);
    memset(&cp, 0, sizeof cp);
    cp.type = "ED25519";
    cp.label = "k";
    cp.return_pubkey = 1;

    REFUSED(ehem_key_list(ctx, 0, 10, 0, NULL), "keymgmt/list");
    REFUSED(ehem_key_list_all(ctx, 0, NULL), "keymgmt/list");
    REFUSED(ehem_key_list(ctx, 0, 10, EHEM_KEY_LIST_PUBKEY << 1, &page),
            "keymgmt/list");
    REFUSED(ehem_key_create(ctx, NULL, kid, NULL), "keymgmt/create");
    /* return_pubkey without a record_out (STEP-M14-240, REQ-KEY-012). */
    REFUSED(ehem_key_create(ctx, &cp, kid, NULL), "keymgmt/create");
    REFUSED(ehem_key_delete(ctx, NULL), "keymgmt/delete");
    REFUSED(ehem_key_search(ctx, NULL, 0, 10, NULL), "keymgmt/search");
    REFUSED(ehem_key_search_all(ctx, NULL, NULL), "keymgmt/search");
    REFUSED(ehem_key_get(ctx, NULL, &d), "keymgmt/get");
    REFUSED(ehem_key_get(ctx, KID, NULL), "keymgmt/get");
    REFUSED(ehem_key_import(ctx, NULL, kid), "keymgmt/import");

    assert_null(page);
    assert_null(d);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* logger.h. */
static void test_logger_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_logger_page *page = NULL;
    ehem_logger_key_info info;
    ehem_logger_key_info *chal_out = NULL;
    uint8_t chal[EHEM_LOGGER_NONCE_MAX + 1];
    uint8_t *data = NULL;
    size_t len = 7;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);
    memset(&info, 0, sizeof info);
    memset(chal, 0x42, sizeof chal);

    REFUSED(ehem_logger_key(ctx, NULL), "logger/key");
    REFUSED(ehem_logger_key_challenge(ctx, chal, 32, NULL), "logger/key");
    REFUSED(ehem_logger_key_challenge(ctx, NULL, 32, &chal_out), "logger/key");
    REFUSED(ehem_logger_key_challenge(ctx, chal, 31, &chal_out), "logger/key");
    REFUSED(ehem_logger_key_challenge(ctx, chal, EHEM_LOGGER_NONCE_MAX + 1,
                                      &chal_out), "logger/key");
    assert_null(chal_out);
    REFUSED(ehem_logger_key_verify(ctx, NULL), "logger/key_verify");
    info.nonce_len = 0;
    REFUSED(ehem_logger_key_verify(ctx, &info), "logger/key_verify");
    info.nonce_len = EHEM_LOGGER_NONCE_MAX + 1;
    REFUSED(ehem_logger_key_verify(ctx, &info), "logger/key_verify");
    REFUSED(ehem_logger_list(ctx, 0, 0, NULL), "logger/list");
    REFUSED(ehem_logger_list(ctx, 1000000000, 0, &page), "logger/list");
    REFUSED(ehem_logger_list(ctx, 0, 1000000000, &page), "logger/list");
    assert_null(page);
    REFUSED(ehem_logger_get(ctx, NULL, &data, &len), "logger/get");
    REFUSED(ehem_logger_get(ctx, "00ab", NULL, &len), "logger/get");
    REFUSED(ehem_logger_get(ctx, "00ab12c", &data, &len), "logger/get");
    assert_null(data);
    assert_int_equal(len, 0);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* storage.h — a disk out of range. */
static void test_storage_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);

    REFUSED(ehem_storage_unlock(ctx, 2, 0), "storage/unlock");
    REFUSED(ehem_storage_unlock(ctx, -1, 1), "storage/unlock");
    REFUSED(ehem_storage_lock(ctx, -1), "storage/lock");
    REFUSED(ehem_storage_lock(ctx, 2), "storage/lock");

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

/* system.h — every call with a required argument. */
static void test_system_refusals(void **state)
{
    ehem_transport *fake = fake_transport_new();
    ehem_ctx *ctx;
    ehem_cert_info *ci = NULL;
    ehem_cert_install_info *install = NULL;

    (void)state;
    assert_non_null(fake);
    ctx = ctx_with(fake);

    REFUSED(ehem_system_status(ctx, NULL), "system/status");
    REFUSED(ehem_system_version(ctx, NULL), "system/version");
    REFUSED(ehem_system_checkin(ctx, NULL), "system/checkin");
    REFUSED(ehem_cert_inspect(ctx, NULL, &ci), "cert_inspect");
    REFUSED(ehem_system_config(ctx, NULL), "system/config");
    REFUSED(ehem_system_config_install_cert(ctx, NULL, &install),
            "system/config");
    REFUSED(ehem_system_selftest(ctx, NULL), "system/selftest");
    REFUSED(ehem_system_attestation(ctx, NULL), "system/config/attestation");

    assert_null(ci);
    assert_null(install);

    ehem_ctx_destroy(ctx);
    fake_transport_free(fake);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_auth_refusals),
        cmocka_unit_test(test_crypto_refusals),
        cmocka_unit_test(test_ext_refusals),
        cmocka_unit_test(test_notify_refusals),
        cmocka_unit_test(test_keymgmt_refusals),
        cmocka_unit_test(test_logger_refusals),
        cmocka_unit_test(test_storage_refusals),
        cmocka_unit_test(test_system_refusals),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

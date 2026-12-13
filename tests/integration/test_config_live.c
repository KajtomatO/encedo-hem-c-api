/*
 * test_config_live.c — live authenticated GET /api/system/config against the
 * configured live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-SYS-004 (the config binding end-to-end on firmware 1.3.x:
 *           login + a scoped system:config call returns the typed struct
 *           without devid, with a non-empty hostname, equal to
 *           EHEM_TEST_HOSTNAME when that is set — REQ-TEST-009 — and the
 *           device policy array; instanceid and the policy printed).
 *           REQ-TEST-009 (the host name rule). Unlike test_auth_live this
 *           uses ONLY the public API (ehem_login + ehem_system_config), so it
 *           is declared with ehem_add_integration_test (the static SDK
 *           target, public headers only) like the other public-API tests.
 *           REQ-SYS-007 (live selftest: fls_state==0, repo_stats present,
 *           the 1.3.x cc_mode / fls_raw / selftests printed, a 409 (another
 *           on-demand run on the shared module) retried once after a
 *           pause, the latency printed), REQ-SYS-011 (live
 *           attestation on firmware 1.3.1: crt / csr_b64 / key shape printed,
 *           crt or csr present, a crt parsed by ehem_cert_inspect, genuine
 *           three segments with a 64-byte raw r||s SIG; a 409 is a note,
 *           skipped), REQ-SYS-018 (live: random 32- and 64-byte challenges
 *           → genuine begins with the challenge's unpadded base64url and a
 *           dot, four segments, the last 64 bytes, the signer's SKID and the
 *           shape / crt / key equal to the nonce-less call's — the encoder
 *           and decoder here are local references, independent of the
 *           SDK's). REQ-SYS-008's shutdown live leg is
 *           deliberately ABSENT: recovery needs a physical power-cycle
 *           (attended-manual only, never automated).
 *
 * Skipped (exit 77 → CTest "Skipped") unless EHEM_TEST_URL and
 * EHEM_TEST_PASSPHRASE are set (REQ-TEST-002).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"     /* ehem_random — the live challenges */
#include "ehem/system.h"
#include "integration_env.h"

static void test_config_hostname(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_config_info *cfg = NULL;
    const char *expect = ehem_test_hostname();
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_non_null(ctx);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    rc = ehem_system_config(ctx, &cfg);
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_config failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    assert_non_null(cfg);
    /* Firmware 1.3.x: no devid (removed in 1.3.0); the required core is
     * hostname + user, the device identity is instanceid (REQ-SYS-004). */
    assert_non_null(cfg->user);
    assert_non_null(cfg->hostname);
    /* REQ-TEST-009: no host name pin — the device's own name is compared with
     * EHEM_TEST_HOSTNAME when the run sets it, else only required non-empty
     * (the factory default differs by build: PPA my.ence.do, EPA
     * _unknown_.cloud.ence.do — OAS 1.3.1 42; the virtual HEM has its own). */
    assert_true(cfg->hostname[0] != '\0');
    if (expect != NULL) {
        assert_string_equal(cfg->hostname, expect);
    }
    /* The device policy array is always emitted on 1.3.x (api_system.c:1293);
     * its value is the module's, printed only. */
    assert_true(cfg->has_policy);

    printf("[test_config_live] hostname=%s (%s) user=%s instanceid=%s "
           "policy=0x%x [%s%s%s] eid_sign=%s dosprot_mode=%s%lld — config "
           "GET OK\n", cfg->hostname,
           expect != NULL ? "== EHEM_TEST_HOSTNAME" : "EHEM_TEST_HOSTNAME unset",
           cfg->user, cfg->instanceid != NULL ? cfg->instanceid : "(absent)",
           cfg->policy,
           (cfg->policy & EHEM_POLICY_RAW_ECDH_ENABLED) ? " raw_ecdh_enabled" : "",
           (cfg->policy & EHEM_POLICY_PUBKEY_IN_SEARCH) ? " pubkey_in_search" : "",
           (cfg->policy & EHEM_POLICY_PUBKEY_IN_LIST) ? " pubkey_in_list" : "",
           cfg->eid_sign != NULL ? "present" : "(absent)",
           cfg->has_http_dosprot_mode ? "" : "(absent) ",
           (long long)cfg->http_dosprot_mode);

    ehem_system_config_free(cfg);
    assert_int_equal(ehem_logout(ctx), EHEM_OK);
    ehem_ctx_destroy(ctx);
}

/* The pause before the one retry of a refused self-test: the SDK's own
 * request pacing (REQ-NET-006) on a fresh context — no sleep primitive is
 * portable under -std=c99 (the reboot wait of integration_env.h does the
 * same). The retry context's login and the self-test GET are each paced. */
#define SELFTEST_RETRY_PACE_MS 2000

/* Live selftest (REQ-SYS-007 rev 3): the tests run, the device reports
 * nominal, repo stats are visible, the 1.3.x members are printed; the
 * wall-clock latency is recorded. Firmware 1.3.1 allows one on-demand run at
 * a time (OAS 1.3.1 1733-1734): another run on the shared module answers
 * 409 → EHEM_ERR_STATE, retried once after a pause before it fails. */
static void test_selftest_live(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_selftest_info *info = NULL;
    time_t t0, t1;
    int retried = 0;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    t0 = time(NULL);
    rc = ehem_system_selftest(ctx, &info);
    t1 = time(NULL);
    if (rc == EHEM_ERR_STATE) {
        ehem_options opts;
        printf("[test_config_live] selftest: %s (%s) — another run in "
               "progress on the module? one retry after a pause\n",
               ehem_rc_str(rc), ehem_last_error(ctx)->message);
        (void)ehem_logout(ctx);
        ehem_ctx_destroy(ctx);
        ctx = NULL;
        ehem_test_options(&opts);
        opts.request_pace_ms = SELFTEST_RETRY_PACE_MS;
        assert_int_equal(ehem_ctx_create(ehem_test_url(), &opts, &ctx),
                         EHEM_OK);
        assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);
        retried = 1;
        t0 = time(NULL);
        rc = ehem_system_selftest(ctx, &info);
        t1 = time(NULL);
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_selftest failed%s: %s (%s)",
                 retried ? " (after one retry)" : "",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    printf("[test_config_live] selftest: fls_state=%lld last_fls_state=%lld "
           "kat_busy=%d se_state=%lld cc_mode=%lld fls_raw=%lld "
           "selftests=%s{kat=%d trng=%d temp=%d integrity=%d} "
           "repo{total=%lld deleted=%lld invalid=%lld fragmented=%lld%% "
           "freeslots=%lld} latency~%lds%s\n",
           (long long)info->fls_state, (long long)info->last_fls_state,
           (int)info->kat_busy, (long long)info->se_state,
           (long long)info->cc_mode, (long long)info->fls_raw,
           info->has_selftests ? "" : "(absent)", (int)info->st_kat,
           (int)info->st_trng, (int)info->st_temp, (int)info->st_integrity,
           (long long)info->repo_total, (long long)info->repo_deleted,
           (long long)info->repo_invalid, (long long)info->repo_fragmented,
           (long long)info->repo_freeslots, (long)(t1 - t0),
           retried ? " (retried once, the paced GET included)" : "");
    assert_int_equal((int)info->fls_state, 0);       /* device says healthy */
    assert_true(info->selftest_ts > 0);
    assert_true(info->repo_total >= 0);              /* stats block present */

    ehem_selftest_free(info);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

/* --- local references for the genuine token (independent of the SDK) ---- */

/* RFC 4648 section 5 base64url of `n` bytes, no padding, into `out` (cap at
 * least 4 * n / 3 + 4). */
static void ref_b64url(const uint8_t *in, size_t n, char *out)
{
    static const char A[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i, o = 0;
    for (i = 0; i + 2 < n; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     in[i + 2];
        out[o++] = A[(v >> 18) & 63];
        out[o++] = A[(v >> 12) & 63];
        out[o++] = A[(v >> 6) & 63];
        out[o++] = A[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = A[(v >> 18) & 63];
        out[o++] = A[(v >> 12) & 63];
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = A[(v >> 18) & 63];
        out[o++] = A[(v >> 12) & 63];
        out[o++] = A[(v >> 6) & 63];
    }
    out[o] = '\0';
}

/* The byte count `n` standard base64 characters (padded) decode to, or -1
 * when they are not padded standard base64. */
static long ref_b64_decoded_len(const char *s, size_t n)
{
    size_t i, pad = 0;
    if (n == 0 || n % 4 != 0) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (c == '=') {
            if (i < n - 2) {
                return -1;
            }
            pad++;
        } else if (pad > 0 ||
                   !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9') || c == '+' || c == '/')) {
            return -1;
        }
    }
    return (long)(n / 4 * 3 - pad);
}

/* Split `tok` at its dots: the number of segments; *last / *last_len the
 * final one, *second / *second_len the second (NULL when absent). */
static unsigned genuine_segments(const char *tok, const char **second,
                                 size_t *second_len, const char **last,
                                 size_t *last_len)
{
    const char *p = tok, *start = tok;
    unsigned segs = 0;
    *second = NULL;
    *second_len = 0;
    for (;; p++) {
        if (*p == '.' || *p == '\0') {
            segs++;
            if (segs == 2) {
                *second = start;
                *second_len = (size_t)(p - start);
            }
            *last = start;
            *last_len = (size_t)(p - start);
            if (*p == '\0') {
                return segs;
            }
            start = p + 1;
        }
    }
}

/* Fetch the nonce-less attestation; a 409 skips the calling test with a
 * note (1.3.1: busy, an FLS state, or an EPA without its attestation key —
 * OAS 1.3.1 2660-2666); the route exists on every 1.3.x build. */
static ehem_attestation_info *attestation_or_skip(ehem_ctx *ctx)
{
    ehem_attestation_info *a = NULL;
    ehem_rc rc = ehem_system_attestation(ctx, &a);
    if (rc == EHEM_ERR_STATE) {
        printf("[test_config_live] attestation: 409 -> EHEM_ERR_STATE (%s) - "
               "busy, an FLS state, or an EPA without its attestation key; "
               "recorded for REQ-SYS-011, skipped\n",
               ehem_last_error(ctx)->message);
        return NULL;
    }
    if (rc != EHEM_OK) {
        fail_msg("ehem_system_attestation failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(ctx)->message);
    }
    return a;
}

/* Live attestation (firmware 1.3.1, every build): the shape printed, crt or
 * csr present, a crt read by the REQ-SYS-006 inspector, the nonce-less
 * genuine <SKID>.<TS>.<SIG> with a 64-byte raw r||s SIG. */
static void test_attestation_live(void **state)
{
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_attestation_info *a;
    const char *skid, *sig;
    size_t skid_len, sig_len;
    unsigned segs;
    long sig_bytes;
    ehem_rc rc;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);

    a = attestation_or_skip(ctx);
    if (a == NULL) {
        ehem_logout(ctx);
        ehem_ctx_destroy(ctx);
        skip();
        return;
    }
    printf("[test_config_live] attestation shape: crt=%s csr_b64=%s "
           "key_b64=%s (%s)\n",
           a->crt_b64 != NULL ? "present" : "absent",
           a->csr_b64 != NULL ? "present" : "absent",
           a->key_b64 != NULL ? "present" : "absent",
           a->crt_b64 != NULL ? "provisioned / certificate known"
                              : "no certificate: CSR");
    assert_true(a->crt_b64 != NULL || a->csr_b64 != NULL);
    if (a->crt_b64 != NULL) {
        ehem_cert_info *leaf = NULL;
        rc = ehem_cert_inspect(ctx, a->crt_b64, &leaf);
        if (rc != EHEM_OK) {
            fail_msg("ehem_cert_inspect(attestation crt) failed: %s (%s)",
                     ehem_rc_str(rc), ehem_last_error(ctx)->message);
        }
        printf("[test_config_live] attestation crt leaf: serial=%s "
               "subject=%s valid %s .. %s\n", leaf->serial, leaf->subject_cn,
               leaf->not_before, leaf->not_after);
        ehem_cert_info_free(leaf);
    }

    assert_non_null(a->genuine);
    segs = genuine_segments(a->genuine, &skid, &skid_len, &sig, &sig_len);
    sig_bytes = ref_b64_decoded_len(sig, sig_len);
    printf("[test_config_live] genuine: %u chars, %u segments, SKID %.*s, "
           "SIG %ld bytes\n", (unsigned)strlen(a->genuine), segs,
           (int)strcspn(a->genuine, "."), a->genuine, sig_bytes);
    assert_int_equal(segs, 3);
    assert_int_equal(sig_bytes, 64);   /* raw r || s (DEV-484; was DER) */

    ehem_attestation_free(a);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

/* Live nonce-bound attestation (REQ-SYS-018): random 32- and 64-byte
 * challenges; genuine = <the challenge, base64url>.<SKID>.<TS>.<SIG>, SIG 64
 * bytes; the signer (SKID) and the material equal the nonce-less call's. */
static void test_attestation_nonce_live(void **state)
{
    static const size_t lens[] = { EHEM_ATTEST_NONCE_MIN, EHEM_ATTEST_NONCE_MAX };
    (void)state;
    ehem_ctx *ctx = NULL;
    ehem_attestation_info *plain;
    const char *plain_skid_end;
    size_t i;

    assert_int_equal(ehem_test_ctx(&ctx), EHEM_OK);
    assert_int_equal(ehem_login(ctx, ehem_test_passphrase()), EHEM_OK);
    plain = attestation_or_skip(ctx);
    if (plain == NULL) {
        ehem_logout(ctx);
        ehem_ctx_destroy(ctx);
        skip();
        return;
    }
    plain_skid_end = strchr(plain->genuine, '.');
    assert_non_null(plain_skid_end);

    for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        uint8_t chal[EHEM_ATTEST_NONCE_MAX];
        char enc[EHEM_ATTEST_NONCE_MAX * 2];
        ehem_attestation_info *a = NULL;
        const char *skid, *sig;
        size_t enc_len, skid_len, sig_len;
        unsigned segs;
        ehem_rc rc;

        rc = ehem_random(ctx, chal, lens[i]);
        if (rc != EHEM_OK) {
            fail_msg("ehem_random(%u) failed: %s (%s)", (unsigned)lens[i],
                     ehem_rc_str(rc), ehem_last_error(ctx)->message);
        }
        ref_b64url(chal, lens[i], enc);
        enc_len = strlen(enc);
        assert_int_equal((int)enc_len, lens[i] == 32 ? 43 : 86);

        rc = ehem_system_attestation_nonce(ctx, chal, lens[i], &a);
        if (rc != EHEM_OK) {
            fail_msg("ehem_system_attestation_nonce(%u) failed: %s (%s)",
                     (unsigned)lens[i], ehem_rc_str(rc),
                     ehem_last_error(ctx)->message);
        }
        assert_int_equal(strncmp(a->genuine, enc, enc_len), 0);
        assert_int_equal(a->genuine[enc_len], '.');
        segs = genuine_segments(a->genuine, &skid, &skid_len, &sig, &sig_len);
        assert_int_equal(segs, 4);
        assert_int_equal(ref_b64_decoded_len(sig, sig_len), 64);
        /* The same signer: the SKID segment of both forms. */
        assert_int_equal((int)skid_len, (int)(plain_skid_end - plain->genuine));
        assert_memory_equal(skid, plain->genuine, skid_len);
        /* The same material: shape, certificate and slot 1 key. */
        assert_int_equal(a->crt_b64 != NULL, plain->crt_b64 != NULL);
        assert_int_equal(a->csr_b64 != NULL, plain->csr_b64 != NULL);
        assert_int_equal(a->key_b64 != NULL, plain->key_b64 != NULL);
        if (a->crt_b64 != NULL) {
            assert_string_equal(a->crt_b64, plain->crt_b64);
        }
        if (a->key_b64 != NULL) {
            assert_string_equal(a->key_b64, plain->key_b64);
        }
        printf("[test_config_live] attestation nonce %u B: path segment %u "
               "chars, genuine %u chars, 4 segments, SIG 64 bytes, SKID and "
               "shape (crt=%s csr=%s key=%s) as the nonce-less call\n",
               (unsigned)lens[i], (unsigned)enc_len,
               (unsigned)strlen(a->genuine),
               a->crt_b64 != NULL ? "y" : "n", a->csr_b64 != NULL ? "y" : "n",
               a->key_b64 != NULL ? "y" : "n");
        ehem_attestation_free(a);
    }

    ehem_attestation_free(plain);
    ehem_logout(ctx);
    ehem_ctx_destroy(ctx);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live config test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_config_hostname),
        cmocka_unit_test(test_selftest_live),
        cmocka_unit_test(test_attestation_live),
        cmocka_unit_test(test_attestation_nonce_live),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

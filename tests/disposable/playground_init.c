/*
 * playground_init.c — the CI init helper (REQ-BUILD-012): initialises the
 * FRESH hem-playground module that the live CI job (or its local replay)
 * started on this machine's loopback interface, with the job's passphrase
 * and the leg's device policy. Built with the tests on every leg (CMake
 * target `playground_init`), not a CTest — like tests/release's tls-probe.
 *
 *   playground_init --policy <n>
 *
 * implements: REQ-BUILD-012 (the in-job init: check-in, init with the given
 *             policy, the format wait, the policy read back; an initialised
 *             module refused)
 * supports:   REQ-TEST-010 (it applies the disposable-module guard before
 *             its first request — the same functions as the disposable
 *             tests)
 *
 * Environment (the variables the live tests use):
 *   EHEM_TEST_URL         the module, e.g. https://test.localhost
 *   EHEM_TEST_CACERT      Caddy's local root (or EHEM_TEST_INSECURE=1)
 *   EHEM_TEST_PACE_MS     optional request pace
 *   EHEM_TEST_PASSPHRASE  the passphrase the job generated (never printed)
 *   EHEM_TEST_DISPOSABLE  must be exactly 1 (REQ-TEST-010)
 *   EHEM_TEST_KDF_ITERS   optional: the client-side PBKDF2 count of the init
 *                         and the read-back sign-in (REQ-BUILD-012 rev 3; the
 *                         live job sets 1000, the tests then sign in at the
 *                         same count); unset → REQ-AUTH-001's 600 000
 * `--policy <n>`: EHEM_POLICY_* bits, any base strtoul accepts (0x7, 7,
 * 07); a bit outside the three EHEM_POLICY_* ones is a usage error.
 *
 * Order, before anything is initialised:
 *   1. the guard (disposable_env.h ehem_test_disposable_guard: the opt-in,
 *      the parsed loopback host, the proxy variables) — no request before
 *      it; a refusal exits 2;
 *   1a. EHEM_TEST_KDF_ITERS applied (integration_env.h ehem_test_kdf_apply,
 *      the seam ehem_auth_test_set_kdf_iters): malformed → exit 1, no
 *      request; the -sim read below already refuses a non-virtual target;
 *   2. one unauthenticated version read (ehem_test_disposable_sim_check):
 *      the firmware must end in "-sim" (defence in depth against a physical
 *      device behind a loopback forward) and be 1.3.x
 *      (ehem_test_fw_is_13x) — else exit 2; a failed read exits 1;
 *   3. GET /api/system/status: an initialised module is not a fresh one —
 *      exit 1 "not a fresh module", nothing initialised;
 *   4. the RTC unset (a fresh module has none) → ehem_system_checkin (the
 *      SDK relays it to api.encedo.com) — auth/init answers 403 without it;
 *   5. the shared init routine (disposable_init.h): a master mnemonic
 *      generated and discarded, the policy, the format wait;
 *   6. a passphrase login and ehem_system_config: the policy read back must
 *      equal --policy, else exit 1.
 * Exit: 0 done, 1 failure, 2 usage or a refused target. One atexit handler
 * scrubs the passphrase copy and the master secret on every exit path.
 * Output: findings only — no passphrase, mnemonic or token.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "integration_env.h"
#include "disposable_env.h"
#include "disposable_init.h"

/* tests/disposable/CMakeLists.txt defines it for every target there: the
 * helper must initialise at the count the live tests sign in with. */
#ifndef EHEM_TEST_KDF_SEAM
#error "playground_init needs EHEM_TEST_KDF_SEAM (the KDF count, REQ-BUILD-012)"
#endif

#define TAG "[playground-init]"

#define POLICY_BITS (EHEM_POLICY_RAW_ECDH_ENABLED | \
                     EHEM_POLICY_PUBKEY_IN_SEARCH | \
                     EHEM_POLICY_PUBKEY_IN_LIST)

/* Reachable from the atexit handler, so that every exit() path scrubs them. */
static char *g_pass;                              /* heap copy of the passphrase */
static uint8_t g_secret[EHEM_MASTER_SECRET_SIZE]; /* the derived master secret */
static ehem_ctx *g_ctx;
static int g_global_inited;

static void cleanup(void)
{
    if (g_pass != NULL) {
        ehem_disposable_wipe(g_pass, strlen(g_pass));
        free(g_pass);
        g_pass = NULL;
    }
    ehem_disposable_wipe(g_secret, sizeof g_secret);
    if (g_ctx != NULL) {
        ehem_ctx_destroy(g_ctx);
        g_ctx = NULL;
    }
    if (g_global_inited) {
        ehem_global_cleanup();
        g_global_inited = 0;
    }
}

static void usage(void)
{
    fprintf(stderr, "usage: playground_init --policy <n>   (EHEM_POLICY_* bits, "
                    "e.g. 0x0 or 0x7)\n"
                    "  needs EHEM_TEST_URL, EHEM_TEST_PASSPHRASE and "
                    "EHEM_TEST_DISPOSABLE=1 (see the header comment)\n");
    exit(2);
}

/* The policy argument: digits in any base strtoul's base 0 takes, nothing
 * after them, no sign, only EHEM_POLICY_* bits. */
static unsigned parse_policy(const char *s)
{
    char *end = NULL;
    unsigned long v;

    if (s == NULL || s[0] < '0' || s[0] > '9') {
        usage();
    }
    v = strtoul(s, &end, 0);
    if (end == s || *end != '\0' || (v & ~(unsigned long)POLICY_BITS) != 0) {
        fprintf(stderr, TAG " --policy %s: not a set of EHEM_POLICY_* bits "
                        "(0x1 raw_ecdh_enabled, 0x2 pubkey_in_search, 0x4 "
                        "pubkey_in_list)\n", s);
        exit(2);
    }
    return (unsigned)v;
}

static void report_rc(ehem_ctx *ctx, const char *what, ehem_rc rc)
{
    const ehem_error *e = ehem_last_error(ctx);
    fflush(stdout); /* keep the order of the lines in a merged CI log */
    fprintf(stderr, TAG " %s: %s (HTTP %ld): %s\n", what, ehem_rc_str(rc),
            e != NULL ? e->http_status : 0L, e != NULL ? e->message : "");
}

static void die_rc(ehem_ctx *ctx, const char *what, ehem_rc rc)
{
    report_rc(ctx, what, rc);
    exit(1);
}

static char *copy_string(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

int main(int argc, char **argv)
{
    const char *why;
    const char *pass;
    char host[EHEM_TEST_HOST_MAX];
    char fwv[128];
    unsigned policy;
    int read_failed = 0;
    ehem_status_info *st = NULL;
    ehem_checkin_info *ci = NULL;
    ehem_config_info *cfg = NULL;
    time_t t0;
    ehem_rc rc;

    if (atexit(cleanup) != 0) {
        return 1;
    }
    if (argc != 3 || strcmp(argv[1], "--policy") != 0) {
        usage();
    }
    policy = parse_policy(argv[2]);

    /* 1. The guard: nothing is sent before it. */
    why = ehem_test_disposable_guard();
    if (why != NULL) {
        fprintf(stderr, TAG " REFUSED: %s\n", why);
        return 2;
    }
    if (ehem_test_url_host(ehem_test_url(), host, sizeof host) != 1) {
        fprintf(stderr, TAG " REFUSED: EHEM_TEST_URL does not parse\n");
        return 2;
    }
    if (strlen(host) > 55) {
        fprintf(stderr, TAG " the host name is longer than the 55 bytes "
                        "cfg.hostname takes\n");
        return 2;
    }
    /* 1a. The KDF count (REQ-BUILD-012 rev 3): before the passphrase is
     * used and before the first request; malformed → exit 1. */
    (void)ehem_test_kdf_apply();
    pass = ehem_test_passphrase();
    if (pass == NULL || pass[0] == '\0') {
        fprintf(stderr, TAG " EHEM_TEST_PASSPHRASE is not set\n");
        return 2;
    }
    g_pass = copy_string(pass);
    if (g_pass == NULL) {
        fprintf(stderr, TAG " out of memory\n");
        return 1;
    }

    if (ehem_global_init() != EHEM_OK) {
        fprintf(stderr, TAG " ehem_global_init failed\n");
        return 1;
    }
    g_global_inited = 1;

    /* 2. One unauthenticated version read: -sim and 1.3.x. */
    why = ehem_test_disposable_sim_check(fwv, sizeof fwv, &read_failed);
    if (why != NULL) {
        fprintf(stderr, TAG " %s: %s\n", read_failed ? "FAILED" : "REFUSED", why);
        return read_failed ? 1 : 2;
    }
    if (!ehem_test_fw_is_13x(fwv)) {
        fprintf(stderr, TAG " REFUSED: target firmware \"%s\" is not 1.3.x\n", fwv);
        return 2;
    }
    printf(TAG " target firmware \"%s\" (-sim, 1.3.x)\n", fwv);

    rc = ehem_test_ctx(&g_ctx);
    if (rc != EHEM_OK) {
        fprintf(stderr, TAG " ehem_ctx_create: %s\n", ehem_rc_str(rc));
        return 1;
    }

    /* 3. A fresh module only. */
    rc = ehem_system_status(g_ctx, &st);
    if (rc != EHEM_OK) {
        die_rc(g_ctx, "ehem_system_status", rc);
    }
    if (!(st->has_inited && !st->inited)) {
        fprintf(stderr, TAG " not a fresh module: it is already initialised "
                        "- nothing done\n");
        ehem_system_status_free(st);
        return 1;
    }
    printf(TAG " fresh module (uninitialised); RTC %s\n",
           st->ts != NULL ? "set" : "unset");

    /* 4. The check-in when the clock is unset. */
    if (st->ts == NULL) {
        t0 = time(NULL);
        rc = ehem_system_checkin(g_ctx, &ci);
        if (rc != EHEM_OK) {
            ehem_system_status_free(st);
            die_rc(g_ctx, "ehem_system_checkin (api.encedo.com reachable?)", rc);
        }
        printf(TAG " check-in: EHEM_OK status=%s, ~%ld s\n",
               ci->status != NULL ? ci->status : "(absent)",
               (long)(time(NULL) - t0));
        ehem_checkin_result_free(ci);
    }
    ehem_system_status_free(st);

    /* 5. The shared init routine. */
    rc = ehem_disposable_init(g_ctx, g_pass, EHEM_DISPOSABLE_USER,
                              EHEM_DISPOSABLE_EMAIL, host, policy, g_secret);
    if (rc != EHEM_OK) {
        die_rc(g_ctx, "the initialisation", rc);
    }

    /* 6. The policy read back after a passphrase login (ehem_login is lazy:
     * the exchange runs at ehem_system_config). */
    rc = ehem_login(g_ctx, g_pass);
    if (rc != EHEM_OK) {
        die_rc(g_ctx, "ehem_login after the init", rc);
    }
    rc = ehem_system_config(g_ctx, &cfg);
    if (rc != EHEM_OK) {
        die_rc(g_ctx, "ehem_system_config after the init (the login exchange)", rc);
    }
    if (!cfg->has_policy || cfg->policy != policy) {
        fprintf(stderr, TAG " the policy read back is %s0x%x, not the 0x%x "
                        "--policy asked for\n", cfg->has_policy ? "" : "(absent) ",
                cfg->policy, policy);
        ehem_system_config_free(cfg);
        return 1;
    }
    printf(TAG " config: policy=0x%x read back - done\n", cfg->policy);
    ehem_system_config_free(cfg);
    ehem_logout(g_ctx);
    return 0; /* cleanup() destroys the context and scrubs the secrets */
}

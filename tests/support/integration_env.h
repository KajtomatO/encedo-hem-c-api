/*
 * integration_env.h — shared gating + setup for `integration`-labeled tests.
 *
 * supports: REQ-TEST-002 (skip, don't fail, when no device is configured),
 *           REQ-TEST-005 (opt-in per-test device reboot — a diagnostic),
 *           REQ-TEST-008 (the firmware gate: a target not on 1.3.x is
 *           refused), REQ-TEST-009 (no device identity beyond what the
 *           target reports: the optional EHEM_TEST_HOSTNAME)
 *
 * Header-only and PUBLIC-API-only (live tests must not reach into internals;
 * encedo-hem-tool's live suites include this header from their SDK
 * submodule, so they inherit everything here). One place decides how an
 * integration test finds the device, checks it and skips — no per-test
 * copy-paste. The one exception is the KDF hook below, compiled only under
 * EHEM_TEST_KDF_SEAM: it declares and calls one hidden SDK seam (no src/
 * header is included, so the include path stays include/ + tests/support).
 *
 * Environment:
 *   EHEM_TEST_URL          device base URL; UNSET → the test skips (exit 77).
 *   EHEM_TEST_INSECURE=1   use TLS insecure mode (self-signed lab device).
 *   EHEM_TEST_CACERT=FILE  verify against this CA / pinned certificate.
 *   EHEM_TEST_PASSPHRASE   login passphrase for authenticated tests.
 *   EHEM_TEST_PACE_MS      client-side request pacing (REQ-NET-006).
 *   EHEM_TEST_HOSTNAME     the host name the device is configured with, when
 *                          the run wants it checked (REQ-TEST-009). Unset or
 *                          empty → tests assert only that the reported name
 *                          is non-empty and print it. Never derived from
 *                          EHEM_TEST_URL: a module can sit behind a front end
 *                          with another host, or be reached by IP address.
 *   EHEM_TEST_ANY_FIRMWARE=1  disable the firmware gate below (no probe) —
 *                          with EHEM_TEST_KDF_ITERS set (below) its -sim
 *                          check too.
 *   EHEM_TEST_REBOOT_EACH=1  reboot the device before each test binary
 *                          (REQ-TEST-005; a diagnostic, needs the passphrase,
 *                          never on a shared module; see
 *                          `./dev test it --reboot-each`).
 *
 * Firmware gate (REQ-TEST-008): with EHEM_TEST_URL set, the startup helper
 * ehem_require_test_url() first reads GET /api/system/version (no token, any
 * device state, plain HTTP allowed — OAS 1.3.1 1632-1635) and ends the test
 * with exit 1 — a failure, not a skip — unless `fwv` names a 1.3.x firmware:
 * the LAST "v<major>.<minor>.<patch>" token of `fwv`, optionally followed by
 * a "-suffix", has major 1 and minor 3 ("Encedo nGINE FW v1.3.1", OAS 1666;
 * "… v1.3.1-DIAG-DEBUG"; the virtual HEM's "… v1.3.1-sim" / "… v1.3.2-sim").
 * A failed probe (unreachable target, TLS failure, malformed reply) is exit 1
 * too. The probe runs with the SDK's automatic check-in recovery off, so an
 * expired device certificate is such a TLS failure (with a hint), never a
 * check-in; the version GET is the only request a refused run sends. The
 * gate is deliberately stricter than ehem_system_check_firmware (newer
 * minors are a contract this suite has not been checked against).
 *
 * The KDF count (REQ-BUILD-012 rev 3) — only where the build defines
 * EHEM_TEST_KDF_SEAM: the SDK's own live-test targets (tests/integration,
 * tests/disruptive, tests/disposable — playground_init included) define it
 * and link the static SDK, whose hidden seam ehem_auth_test_set_kdf_iters it
 * calls (declared below with src/proto_auth.h's prototype; the unit test
 * test_kdf_env.c includes both, so the compiler checks that they agree);
 * encedo-hem-tool's suites do not, and for them this header behaves as
 * before (no seam, the variable ignored).
 *   EHEM_TEST_KDF_ITERS    the client-side PBKDF2-HMAC-SHA256 count of every
 *                          init and sign-in of the process, instead of
 *                          REQ-AUTH-001's 600 000: ASCII decimal digits
 *                          only, 1..4294967295; anything else (empty, a
 *                          sign, a blank, "1e3", 0, a larger value) ends the
 *                          test with exit 1 before any request. The module
 *                          stores only the X25519 public key its init
 *                          derived, so a module initialised at a count
 *                          accepts sign-ins at that count only — for a
 *                          virtual HEM the run initialised itself (the live
 *                          CI job sets 1000). With it set, the firmware
 *                          gate also requires a firmware ending in "-sim"
 *                          (exit 1 otherwise, before any sign-in), so a
 *                          physical device does not receive a run of
 *                          wrong-key sign-ins — unless
 *                          EHEM_TEST_ANY_FIRMWARE=1 switches the whole gate
 *                          off (REQ-TEST-008 unchanged; the user's decision
 *                          2026-11-29).
 * It is applied once per process from ehem_require_test_url() (every live
 * test's first call) and from ehem_test_options() (every context the
 * harness builds, so the helper and the disposable tests' first read are
 * covered too); the seam is process-global, so it holds for every context.
 */
#ifndef EHEM_INTEGRATION_ENV_H
#define EHEM_INTEGRATION_ENV_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"

#ifdef EHEM_TEST_KDF_SEAM
#include <stdint.h>

/*
 * The SDK's hidden test seam (src/proto_auth.h, src/proto_auth.c:94; not
 * exported from the shared library, so only a static-SDK target links it):
 * a non-zero count replaces REQ-AUTH-001's 600 000 rounds in both the init
 * and the login derivation, process-wide. Declared here rather than by
 * including proto_auth.h, so that the public-API live targets keep src/ off
 * their include path; tests/unit/test_kdf_env.c includes both declarations.
 */
void ehem_auth_test_set_kdf_iters(uint32_t iters);
#endif

/* CTest is told (SKIP_RETURN_CODE) that this exit status means "skipped". */
#define EHEM_SKIP_EXIT 77

#ifdef EHEM_TEST_KDF_SEAM
/*
 * The KDF count (REQ-BUILD-012 rev 3; see the header comment). The default
 * is REQ-AUTH-001's pinned count, AUTH_PBKDF2_ITERS of src/proto_auth.c:34 —
 * the count the SDK derives with when the seam is never called.
 */
#define EHEM_TEST_KDF_DEFAULT   600000u
#define EHEM_TEST_KDF_UNSET     0      /* the variable is not set */
#define EHEM_TEST_KDF_VALID     1      /* a count in 1..4294967295 */
#define EHEM_TEST_KDF_MALFORMED (-1)   /* set, but not such a count */

/*
 * The strict parser of EHEM_TEST_KDF_ITERS, a pure function of the value `s`
 * (NULL = unset): EHEM_TEST_KDF_UNSET for NULL; EHEM_TEST_KDF_VALID with
 * *count set when `s` is one or more ASCII decimal digits and nothing else
 * (no sign, no blank, no exponent, no base prefix; leading zeros are digits)
 * whose value is 1..4294967295; else EHEM_TEST_KDF_MALFORMED ("", "0",
 * "-1", "+5", "1e3", "10x", " 10", "10 ", "4294967296"), *count untouched.
 */
static inline int ehem_test_kdf_parse(const char *s, uint32_t *count)
{
    uint32_t v = 0;
    const char *p;

    if (s == NULL) {
        return EHEM_TEST_KDF_UNSET;
    }
    if (s[0] == '\0') {
        return EHEM_TEST_KDF_MALFORMED;
    }
    for (p = s; *p != '\0'; p++) {
        uint32_t d;
        if (*p < '0' || *p > '9') {
            return EHEM_TEST_KDF_MALFORMED;
        }
        d = (uint32_t)(*p - '0');
        if (v > (UINT32_MAX - d) / 10u) {
            return EHEM_TEST_KDF_MALFORMED;      /* above 4294967295 */
        }
        v = v * 10u + d;
    }
    if (v == 0) {
        return EHEM_TEST_KDF_MALFORMED;
    }
    *count = v;
    return EHEM_TEST_KDF_VALID;
}

/*
 * The effective count for the value `s` of EHEM_TEST_KDF_ITERS, pure: 1 with
 * *count = the parsed value, or EHEM_TEST_KDF_DEFAULT when `s` is NULL; 0
 * when `s` is malformed (*count untouched).
 */
static inline int ehem_test_kdf_effective(const char *s, uint32_t *count)
{
    uint32_t v = EHEM_TEST_KDF_DEFAULT;

    if (ehem_test_kdf_parse(s, &v) == EHEM_TEST_KDF_MALFORMED) {
        return 0;
    }
    *count = v;
    return 1;
}

/*
 * Read EHEM_TEST_KDF_ITERS once (idempotent; later calls return the first
 * answer) and, when it is set, pass the count to the SDK's process-global
 * seam ehem_auth_test_set_kdf_iters (one stderr line names it); unset → the
 * seam is never called and the SDK keeps its 600 000. Returns 1 when the
 * variable is set, 0 when not, and stores the effective count for
 * ehem_test_kdf_iters(). Malformed → the reason on stderr and exit(1): no
 * request has been sent by then (every caller runs before its first one).
 */
static inline int ehem_test_kdf_state(uint32_t *count_out)
{
    static int set = -1;                       /* -1: not read yet */
    static uint32_t count = EHEM_TEST_KDF_DEFAULT;

    if (set < 0) {
        const char *s = getenv("EHEM_TEST_KDF_ITERS");
        uint32_t v = EHEM_TEST_KDF_DEFAULT;

        if (!ehem_test_kdf_effective(s, &v)) {
            fprintf(stderr, "[kdf-count] EHEM_TEST_KDF_ITERS=\"%s\" is not a "
                            "count of 1..4294967295 (ASCII decimal digits "
                            "only) - nothing sent\n", s);
            exit(1);
        }
        count = v;
        set = (s != NULL);
        if (set) {
            ehem_auth_test_set_kdf_iters(count);
            fprintf(stderr, "[kdf-count] EHEM_TEST_KDF_ITERS=%lu: init and "
                            "sign-ins derive with %lu PBKDF2 rounds, not "
                            "%lu (REQ-BUILD-012; a -sim target only)\n",
                    (unsigned long)count, (unsigned long)count,
                    (unsigned long)EHEM_TEST_KDF_DEFAULT);
        }
    }
    if (count_out != NULL) {
        *count_out = count;
    }
    return set;
}

/* Apply EHEM_TEST_KDF_ITERS (ehem_test_kdf_state); 1 when it is set. */
static inline int ehem_test_kdf_apply(void)
{
    return ehem_test_kdf_state(NULL);
}

/* The count every init and sign-in of this process derives with: the
 * variable's value, else EHEM_TEST_KDF_DEFAULT (applies it first). */
static inline uint32_t ehem_test_kdf_iters(void)
{
    uint32_t count = EHEM_TEST_KDF_DEFAULT;

    (void)ehem_test_kdf_state(&count);
    return count;
}
#endif /* EHEM_TEST_KDF_SEAM */

static inline const char *ehem_test_url(void)        { return getenv("EHEM_TEST_URL"); }
static inline const char *ehem_test_passphrase(void) { return getenv("EHEM_TEST_PASSPHRASE"); }

/*
 * The host name the run expects the device to be configured with
 * (EHEM_TEST_HOSTNAME), or NULL when it is unset or empty — then a test
 * asserts only that the reported name is non-empty and prints it. Never
 * derived from EHEM_TEST_URL (see the header comment).
 *
 * implements: REQ-TEST-009
 */
static inline const char *ehem_test_hostname(void)
{
    const char *h = getenv("EHEM_TEST_HOSTNAME");
    return (h != NULL && h[0] != '\0') ? h : NULL;
}

/* ASCII case-insensitive string equality (host names). */
static inline int ehem_test_streq_nocase(const char *a, const char *b)
{
    for (;; a++, b++) {
        int ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') { ca += 'a' - 'A'; }
        if (cb >= 'A' && cb <= 'Z') { cb += 'a' - 'A'; }
        if (ca != cb) {
            return 0;
        }
        if (ca == '\0') {
            return 1;
        }
    }
}

/*
 * True when a certificate name `cert_name` (a SAN DNS entry, or the CN) is
 * valid for `host` by the rule the device applies to a check-in certificate:
 * an exact match, or a wildcard only as the whole left-most label
 * ("*.example.com" matches exactly one label in front of ".example.com"),
 * ASCII case-insensitive (OAS 1.3.1 1935-1939; firmware Firmware/src/misc.c
 * tls_cert_check → wolfSSL CheckHostName with WOLFSSL_LEFT_MOST_WILDCARD_ONLY
 * at tag 1.3.1). NULL or empty arguments never match.
 */
static inline int ehem_test_cert_name_matches(const char *cert_name,
                                              const char *host)
{
    const char *dot;

    if (cert_name == NULL || host == NULL ||
        cert_name[0] == '\0' || host[0] == '\0') {
        return 0;
    }
    if (cert_name[0] == '*') {
        if (cert_name[1] != '.' || cert_name[2] == '\0') {
            return 0;            /* "*", "*x.example" — not a left-most label */
        }
        dot = strchr(host, '.');
        if (dot == NULL || dot == host) {
            return 0;            /* the wildcard needs one non-empty label */
        }
        return ehem_test_streq_nocase(cert_name + 1, dot);
    }
    return ehem_test_streq_nocase(cert_name, host);
}

/*
 * Apply the optional client-side request pace (REQ-NET-006) from
 * EHEM_TEST_PACE_MS onto `opts`. Pacing throttles the suite's back-to-back
 * load (it was the first line against the fw-1.2.2 unit's stalls —
 * KNOWN-ISSUES; unset = no pace, ./dev's 150 ms default went on 2026-12-13,
 * STEP-M14-311). The SDK itself reads no
 * environment — the test harness does, and passes it as the option, keeping
 * the "config arrives as parameters" rule.
 */
static inline void ehem_test_apply_pace(ehem_options *opts)
{
    const char *pace = getenv("EHEM_TEST_PACE_MS");
    if (pace != NULL && pace[0] != '\0') {
        opts->request_pace_ms = strtol(pace, NULL, 10);
    }
}

/*
 * The options every live-test context starts from: ehem_options_init(), the
 * TLS mode the environment asks for (EHEM_TEST_INSECURE=1, else
 * EHEM_TEST_CACERT, else system trust) and the optional pace
 * (EHEM_TEST_PACE_MS). ehem_test_ctx(), ehem_test_ctx_timeout() and the
 * firmware gate's probe share it. Under EHEM_TEST_KDF_SEAM it first applies
 * EHEM_TEST_KDF_ITERS (once per process; malformed → exit 1), so no context
 * of the harness is created before the count is set.
 */
static inline void ehem_test_options(ehem_options *opts)
{
    const char *cacert   = getenv("EHEM_TEST_CACERT");
    const char *insecure = getenv("EHEM_TEST_INSECURE");

#ifdef EHEM_TEST_KDF_SEAM
    (void)ehem_test_kdf_apply();
#endif
    ehem_options_init(opts);
    if (insecure != NULL && insecure[0] == '1') {
        opts->tls_mode = EHEM_TLS_INSECURE;
    } else if (cacert != NULL) {
        opts->tls_mode = EHEM_TLS_CA_FILE;
        opts->ca_file  = cacert;
    }
    ehem_test_apply_pace(opts);
}

/*
 * Create a context for the configured test device, applying the TLS mode the
 * environment asks for. Returns the ehem_ctx_create() result.
 */
static inline ehem_rc ehem_test_ctx(ehem_ctx **out)
{
    ehem_options opts;

    ehem_test_options(&opts);
    return ehem_ctx_create(ehem_test_url(), &opts, out);
}

/*
 * Like ehem_test_ctx(), but overrides the whole-request timeout (ms). For live
 * operations the 30 s default is too tight for — notably per-family key
 * generation, where ML-DSA/ML-KEM keygen on the device MCU can run long.
 */
static inline ehem_rc ehem_test_ctx_timeout(ehem_ctx **out, long total_ms)
{
    ehem_options opts;

    ehem_test_options(&opts);
    opts.total_timeout_ms = total_ms;
    return ehem_ctx_create(ehem_test_url(), &opts, out);
}

/* Pointer past a run of ASCII digits starting at `p`. */
static inline const char *ehem_test_skip_digits(const char *p)
{
    while (*p >= '0' && *p <= '9') {
        p++;
    }
    return p;
}

/*
 * The firmware gate's rule (REQ-TEST-008), a pure function: true when the
 * LAST "v<major>.<minor>.<patch>" token of `fwv` — a 'v' at the start or
 * after a character that is not a letter or digit, three dot-separated digit
 * runs, then the end, a blank or a "-suffix" — has major exactly "1" and
 * minor exactly "3". Accepts "Encedo nGINE FW v1.3.0", "… v1.3.1",
 * "… v1.3.1-DIAG-DEBUG" (Firmware/src/main.h :41, :68-78 at tag 1.3.1),
 * "… v1.3.1-sim", "… v1.3.2-sim"; refuses "… v1.2.2-DIAG", "… v1.4.0",
 * "… v1.30.0", "… v11.3.1", "", NULL and a string without such a token.
 *
 * implements: REQ-TEST-008
 */
static inline int ehem_test_fw_is_13x(const char *fwv)
{
    const char *p;
    int verdict = 0;    /* the verdict of the last token seen */

    if (fwv == NULL) {
        return 0;
    }
    for (p = fwv; *p != '\0'; p++) {
        const char *maj, *maj_end, *min, *min_end, *pat, *pat_end;
        char before = (p == fwv) ? ' ' : p[-1];

        if (*p != 'v' ||
            (before >= '0' && before <= '9') ||
            (before >= 'a' && before <= 'z') ||
            (before >= 'A' && before <= 'Z')) {
            continue;
        }
        maj = p + 1;
        maj_end = ehem_test_skip_digits(maj);
        if (maj_end == maj || *maj_end != '.') {
            continue;
        }
        min = maj_end + 1;
        min_end = ehem_test_skip_digits(min);
        if (min_end == min || *min_end != '.') {
            continue;
        }
        pat = min_end + 1;
        pat_end = ehem_test_skip_digits(pat);
        if (pat_end == pat ||
            (*pat_end != '\0' && *pat_end != '-' &&
             *pat_end != ' ' && *pat_end != '\t')) {
            continue;
        }
        verdict = (maj_end - maj == 1 && maj[0] == '1' &&
                   min_end - min == 1 && min[0] == '3');
    }
    return verdict;
}

/*
 * Pure: 1 when `fwv` ends in "-sim" and has something before it (the
 * virtual HEM's "Encedo nGINE FW v1.3.1-sim" / "... v1.3.2-sim"), else 0 —
 * "1.3.1", "1.3.1-simx", "-sim", "" and NULL are 0. Case-sensitive. The rule
 * of the disposable-module guard's -sim read (disposable_env.h,
 * REQ-TEST-010) and of the KDF count's firmware condition (REQ-BUILD-012).
 */
static inline int ehem_test_fw_is_sim(const char *fwv)
{
    static const char suffix[] = "-sim";
    size_t n, s = sizeof suffix - 1;

    if (fwv == NULL) {
        return 0;
    }
    n = strlen(fwv);
    return n > s && strcmp(fwv + n - s, suffix) == 0;
}

/*
 * The firmware gate (REQ-TEST-008), run by ehem_require_test_url() once
 * EHEM_TEST_URL is known to be set and BEFORE anything else talks to the
 * device: one ehem_system_version() (no token — the request is
 * unauthenticated and read-only) on a context with ehem_test_ctx()'s options
 * (ehem_test_options(): TLS mode, pace) and the SDK's automatic check-in
 * recovery OFF (no_auto_checkin, REQ-NET-005). Without that, an expired
 * device certificate would make the SDK run a check-in — device GET, cloud
 * POST, then a device POST that installs a certificate and sets the clock —
 * before the gate has read fwv; with it, the expired certificate is a TLS
 * failure like any other: exit 1 with the rc, the detail and a hint, and
 * nothing goes beyond the version request's own (refused) TLS handshake.
 * Passes silently apart from one stderr line naming the fwv; otherwise
 * exit(1) with the reason. EHEM_TEST_ANY_FIRMWARE=1 disables it (a note on
 * stderr, no request).
 *
 * Under EHEM_TEST_KDF_SEAM with EHEM_TEST_KDF_ITERS set (REQ-BUILD-012 rev
 * 4), the same read must also report a firmware ending in "-sim"
 * (ehem_test_fw_is_sim), else exit 1 — before any sign-in, and checked
 * first. EHEM_TEST_ANY_FIRMWARE=1 switches the whole gate off, that check
 * included (REQ-TEST-008 as it stands; the user's decision 2026-11-29). A
 * malformed EHEM_TEST_KDF_ITERS still ends the test before that (exit 1, no
 * request). Without the macro check_sim stays 0 and the gate is the one
 * above.
 *
 * implements: REQ-TEST-008
 */
static inline void ehem_test_require_firmware(void)
{
    const char *any = getenv("EHEM_TEST_ANY_FIRMWARE");
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_version_info *ver = NULL;
    ehem_rc rc;
    int check_sim = 0;   /* REQ-BUILD-012 rev 4 (EHEM_TEST_KDF_SEAM only) */

#ifdef EHEM_TEST_KDF_SEAM
    check_sim = ehem_test_kdf_apply();   /* malformed: exit 1 here, no request */
#endif
    if (any != NULL && strcmp(any, "1") == 0) {
        /* The override switches the whole gate off — the -sim check of a set
         * EHEM_TEST_KDF_ITERS included (REQ-TEST-008; user decision
         * 2026-11-29). */
        fprintf(stderr, "[firmware-gate] disabled by EHEM_TEST_ANY_FIRMWARE\n");
        return;
    }
    ehem_test_options(&opts);
    opts.no_auto_checkin = 1;   /* the gate never starts a check-in */
    rc = ehem_ctx_create(ehem_test_url(), &opts, &ctx);
    if (rc != EHEM_OK) {
        fprintf(stderr, "[firmware-gate] cannot create a context for "
                        "EHEM_TEST_URL \"%s\": %s — the configured target is "
                        "unusable\n", ehem_test_url(), ehem_rc_str(rc));
        exit(1);
    }
    rc = ehem_system_version(ctx, &ver);
    if (rc != EHEM_OK) {
        fprintf(stderr, "[firmware-gate] GET /api/system/version on \"%s\" "
                        "failed: %s (%s) — the configured target is unusable\n",
                ehem_test_url(), ehem_rc_str(rc), ehem_last_error(ctx)->message);
        if (ehem_last_error(ctx)->tls_expired) {
            fprintf(stderr, "[firmware-gate] the target's TLS certificate has "
                            "expired; the gate runs no check-in (it would "
                            "send the device a mutating request before its "
                            "firmware is known) — refresh the certificate "
                            "with a check-in first, or set "
                            "EHEM_TEST_ANY_FIRMWARE=1 for a target known to "
                            "be on 1.3.x\n");
        }
        ehem_ctx_destroy(ctx);
        exit(1);
    }
    if (check_sim && !ehem_test_fw_is_sim(ver->fwv)) {
        fprintf(stderr, "[firmware-gate] EHEM_TEST_KDF_ITERS is set, but the "
                        "target firmware \"%s\" is not a -sim build - a "
                        "reduced client-side KDF count is only for a virtual "
                        "HEM the run initialised itself (REQ-BUILD-012); "
                        "nothing signed in\n",
                ver->fwv != NULL ? ver->fwv : "");
        ehem_system_version_free(ver);
        ehem_ctx_destroy(ctx);
        exit(1);
    }
    if (!ehem_test_fw_is_13x(ver->fwv)) {
        fprintf(stderr, "[firmware-gate] target firmware \"%s\" is not 1.3.x "
                        "— the encedo-hem 2.x live suite refuses it "
                        "(EHEM_TEST_ANY_FIRMWARE=1 overrides)\n",
                ver->fwv != NULL ? ver->fwv : "");
        ehem_system_version_free(ver);
        ehem_ctx_destroy(ctx);
        exit(1);
    }
    fprintf(stderr, "[firmware-gate] target firmware \"%s\" (1.3.x) — OK\n",
            ver->fwv);
    ehem_system_version_free(ver);
    ehem_ctx_destroy(ctx);
}

/*
 * Opt-in per-test device reboot (REQ-TEST-005; supports: REQ-TEST-005): when
 * EHEM_TEST_REBOOT_EACH=1, reboot the device once at test startup and wait
 * until it serves /api/system/status again. Born as the mitigation for the
 * fw-1.2.2 unit's stall-under-sustained-load mode (its watchdog was disabled
 * — KNOWN-ISSUES, history). Firmware 1.3.1 arms the RSWDT watchdog at 16 s
 * and feeds it in the main loop (Firmware/src/main.c:331-338, :1820 at tag
 * 1.3.1), so on 1.3.x this is an opt-in DIAGNOSTIC — a clean device state per
 * test binary when a run has to rule out accumulated state — not a routine
 * mitigation. A reboot invalidates EVERY bearer token on the module (the
 * per-boot session key, OAS 1.3.1 216-221), so never set it against a module
 * another run or user shares. Needs EHEM_TEST_PASSPHRASE (reboot is scoped);
 * without it the test proceeds un-rebooted with a note. A failed reboot or a
 * device that stays silent past the bounded wait fails FAST (exit 1) so the
 * suite doesn't grind against a wedged device. The firmware gate runs first
 * (ehem_require_test_url), so a target not on 1.3.x is never logged into or
 * rebooted.
 *
 * The wait loop deliberately uses no sleep primitive (none is portable in a
 * shared header under -std=c99): every probe context carries
 * request_pace_ms = 1000, so the SDK's own pacing (REQ-NET-006) spaces the
 * probes ≥ 1 s apart, and an unreachable device adds its connect timeout on
 * top; the bound is 180 s or 180 probes, whichever comes first. Two phases:
 * first wait until the OLD instance stops answering (the firmware keeps
 * serving for ~2 s after accepting the reboot — an immediate OK probe would
 * be a false "back"), then wait until status answers again.
 */
static inline void ehem_test_reboot_if_requested(void)
{
    const char *flag = getenv("EHEM_TEST_REBOOT_EACH");
    ehem_ctx *ctx = NULL;
    time_t start, deadline;
    int attempts = 0;
    ehem_rc rc;

    if (flag == NULL || flag[0] != '1') {
        return;
    }
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "[reboot-each] EHEM_TEST_PASSPHRASE not set — "
                        "cannot reboot; proceeding without\n");
        return;
    }

    fprintf(stderr, "[reboot-each] rebooting the device before this test "
                    "(EHEM_TEST_REBOOT_EACH=1)...\n");
    if (ehem_test_ctx(&ctx) != EHEM_OK ||
        ehem_login(ctx, ehem_test_passphrase()) != EHEM_OK) {
        fprintf(stderr, "[reboot-each] context/login setup failed\n");
        ehem_ctx_destroy(ctx);
        exit(1);
    }
    rc = ehem_system_reboot(ctx);
    if (rc != EHEM_OK) {
        fprintf(stderr, "[reboot-each] reboot failed: %s (%s)\n",
                ehem_rc_str(rc), ehem_last_error(ctx)->message);
        ehem_ctx_destroy(ctx);
        exit(1);
    }
    ehem_ctx_destroy(ctx);

    start = time(NULL);
    deadline = start + 180;
    {
        int seen_down = 0;
        for (;;) {
            ehem_options opts;
            ehem_ctx *probe = NULL;
            ehem_status_info *st = NULL;
            const char *cacert   = getenv("EHEM_TEST_CACERT");
            const char *insecure = getenv("EHEM_TEST_INSECURE");

            ehem_options_init(&opts);
            if (insecure != NULL && insecure[0] == '1') {
                opts.tls_mode = EHEM_TLS_INSECURE;
            } else if (cacert != NULL) {
                opts.tls_mode = EHEM_TLS_CA_FILE;
                opts.ca_file  = cacert;
            }
            opts.connect_timeout_ms = 3000;
            opts.total_timeout_ms   = 4000;
            opts.request_pace_ms    = 1000;   /* the portable probe spacing */

            rc = EHEM_ERR_UNREACHABLE;
            if (ehem_ctx_create(ehem_test_url(), &opts, &probe) == EHEM_OK) {
                rc = ehem_system_status(probe, &st);
            }
            if (rc == EHEM_OK) {
                ehem_system_status_free(st);
                st = NULL;
                if (seen_down) {
                    ehem_ctx_destroy(probe);
                    fprintf(stderr, "[reboot-each] device back after ~%ld s\n",
                            (long)(time(NULL) - start));
                    return;
                }
                /* Still the OLD instance (the firmware serves for ~2 s after
                 * accepting the reboot) — keep waiting for it to drop. */
            } else {
                seen_down = 1;
            }
            ehem_ctx_destroy(probe);
            attempts++;
            if (time(NULL) >= deadline || attempts >= 180) {
                fprintf(stderr, "[reboot-each] device did not return within "
                                "the bound (180 s / 180 status probes; %d "
                                "probes in ~%ld s) — aborting\n",
                        attempts, (long)(time(NULL) - start));
                exit(1);
            }
        }
    }
}

/*
 * Call at the top of an integration test's main(), before anything else
 * talks to the device. In order:
 *   1. no device URL configured → print why and exit with the skip code, so
 *      CTest reports the test as skipped rather than failed (REQ-TEST-002;
 *      no request is sent);
 *   2. under EHEM_TEST_KDF_SEAM, EHEM_TEST_KDF_ITERS applied (REQ-BUILD-012
 *      rev 3): malformed → exit 1, no request;
 *   3. the firmware gate (REQ-TEST-008): exit 1 unless the target reports a
 *      1.3.x firmware (or EHEM_TEST_ANY_FIRMWARE=1) — and, with
 *      EHEM_TEST_KDF_ITERS set, a firmware ending in "-sim";
 *   4. with EHEM_TEST_REBOOT_EACH=1, the per-test reboot above
 *      (REQ-TEST-005) — once per binary; callers do not repeat it.
 */
static inline void ehem_require_test_url(void)
{
    if (ehem_test_url() == NULL) {
        fprintf(stderr,
                "EHEM_TEST_URL not set — skipping integration test "
                "(set it to a HEM device URL to run)\n");
        exit(EHEM_SKIP_EXIT);
    }
#ifdef EHEM_TEST_KDF_SEAM
    (void)ehem_test_kdf_apply();
#endif
    ehem_test_require_firmware();
    ehem_test_reboot_if_requested();
}

/*
 * Call at the top of a `disruptive`-labeled test's main(): like
 * ehem_require_test_url(), but ALSO requires EHEM_ALLOW_DISRUPTIVE=1 — an
 * explicit opt-in, because these tests mutate and reboot the device
 * (ARCHITECTURE.md §9). Skips (exit 77, no request) when either gate is
 * missing; otherwise ehem_require_test_url() runs the firmware gate and the
 * optional reboot.
 */
static inline void ehem_require_disruptive(void)
{
    const char *allow = getenv("EHEM_ALLOW_DISRUPTIVE");
    if (allow == NULL || allow[0] != '1') {
        if (ehem_test_url() == NULL) {
            fprintf(stderr,
                    "EHEM_TEST_URL not set — skipping integration test "
                    "(set it to a HEM device URL to run)\n");
            exit(EHEM_SKIP_EXIT);
        }
        fprintf(stderr,
                "EHEM_ALLOW_DISRUPTIVE=1 not set — skipping disruptive test "
                "(it mutates + reboots the device)\n");
        exit(EHEM_SKIP_EXIT);
    }
    ehem_require_test_url();
}

#endif /* EHEM_INTEGRATION_ENV_H */

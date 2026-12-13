/*
 * disposable_env.h — the disposable-module guard (REQ-TEST-010) for the
 * live tests of device initialisation and device wipe (tests/disposable/,
 * CTest label `disposable`) and the CI init helper (playground_init,
 * REQ-BUILD-012).
 *
 * implements: REQ-TEST-010 (the guard: the opt-in, the parsed loopback host,
 *             the proxy condition; the -sim read after it — defence in depth)
 *
 * Such a test wipes and re-initialises the module it talks to, so it may run
 * only against a module the run itself created (REQ-TEST-007 rev 3). Two
 * independent conditions, checked before ANY request:
 *   1. EHEM_TEST_DISPOSABLE is exactly "1" — the person or job saying "this
 *      module is mine to wipe" (unset, "", "0", "yes", "true", "1 " refuse);
 *   2. the host of EHEM_TEST_URL, as libcurl's URL parser returns it
 *      (curl_url_set(CURLUPART_URL, url, 0), then
 *      curl_url_get(CURLUPART_HOST)), is a loopback host — ASCII
 *      case-insensitive "127.0.0.1", "[::1]" (libcurl keeps an IPv6 host's
 *      brackets), "localhost", or a name longer than ".localhost" that ends
 *      with ".localhost". Everything else is refused: a URL curl_url rejects,
 *      a trailing dot ("localhost.", "test.localhost."), the bare
 *      ".localhost", "[::ffff:127.0.0.1]" and every other address, names that
 *      merely contain a loopback name ("x.localhost.evil",
 *      "127.0.0.1.evil"). The SDK hands EHEM_TEST_URL plus the request path
 *      to libcurl (CURLOPT_URL), so this is the host the test talks to — a
 *      text check would miss userinfo ("https://localhost:x@evil/" has the
 *      host "evil"), query and fragment forms ("https://evil?.localhost").
 *      Numeric IPv4 spellings libcurl normalises to 127.0.0.1 ("127.1",
 *      "2130706433") pass: the guard judges the host, not the spelling.
 *      libcurl resolves "localhost" and "*.localhost" to ::1 / 127.0.0.1
 *      itself, without /etc/hosts or DNS, so no hosts entry redirects an
 *      accepted name;
 *   and no proxy variable applies to that host (the user's decision
 *   2026-11-29): libcurl honours http_proxy / https_proxy / HTTPS_PROXY /
 *   ALL_PROXY / all_proxy for a loopback name too and the SDK sets neither
 *   CURLOPT_PROXY nor CURLOPT_NOPROXY, so the guard refuses when any of
 *   http_proxy, HTTP_PROXY, https_proxy, HTTPS_PROXY, ALL_PROXY, all_proxy
 *   is set and non-empty and the no-proxy list libcurl reads does not cover
 *   the host (ehem_test_proxy_refusal below).
 *
 * After the guard — still before anything else — one unauthenticated
 * GET /api/system/version must report a firmware ending in "-sim"
 * (ehem_test_disposable_sim_refusal): the hosted virtual HEM reports -sim
 * too, so the firmware string cannot replace the guard, but it keeps out a
 * physical device forwarded to a loopback port (plain http:// through the
 * forward avoids the TLS name check, and a wipe works over HTTP). A hosted
 * module forwarded that way is -sim as well and is kept out by the opt-in
 * alone. EHEM_TEST_ANY_FIRMWARE does not switch this check off.
 *
 * Placement: test support, PUBLIC API + libcurl only — no SDK-internal and
 * no crypto-backend header (the tests_backend_free gate); the one internal
 * symbol in reach is the seam ehem_auth_test_set_kdf_iters, which
 * integration_env.h declares (no src/ header) under EHEM_TEST_KDF_SEAM only
 * (the KDF count, REQ-BUILD-012 rev 3). Not inside
 * integration_env.h: encedo-hem-tool's live suites include that header from
 * their SDK submodule and would then need libcurl headers for nothing.
 * Binaries that include this header link CURL::libcurl.
 */
#ifndef EHEM_DISPOSABLE_ENV_H
#define EHEM_DISPOSABLE_ENV_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <curl/curl.h>

#include "ehem/ehem.h"
#include "ehem/system.h"
#include "integration_env.h"

/* The size of a host buffer: libcurl's host of a DNS name is at most 253
 * characters; a longer host is refused, never truncated. */
#define EHEM_TEST_HOST_MAX 256

/* The proxy variables, in the order ehem_test_proxy_refusal() takes them. */
#define EHEM_TEST_PROXY_VARS 8

/* The skip / refusal prefix on stderr. */
#define EHEM_DISPOSABLE_TAG "[disposable-guard]"

/*
 * The host of `url` as libcurl's URL parser returns it (curl_url_set with
 * CURLUPART_URL and no flags, then curl_url_get(CURLUPART_HOST)) — no request
 * is made. Returns 1 and copies the host into out[cap]; 0 when the URL is
 * NULL, does not parse or has no host; -1 when the host does not fit in
 * cap - 1 bytes (out is then the empty string).
 */
static inline int ehem_test_url_host(const char *url, char *out, size_t cap)
{
    CURLU *h;
    char *host = NULL;
    int verdict = 0;

    if (out != NULL && cap > 0) {
        out[0] = '\0';
    }
    if (url == NULL || out == NULL || cap == 0) {
        return 0;
    }
    h = curl_url();
    if (h == NULL) {
        return 0;
    }
    if (curl_url_set(h, CURLUPART_URL, url, 0) == CURLUE_OK &&
        curl_url_get(h, CURLUPART_HOST, &host, 0) == CURLUE_OK &&
        host != NULL && host[0] != '\0') {
        size_t n = strlen(host);
        if (n < cap) {
            memcpy(out, host, n + 1);
            verdict = 1;
        } else {
            verdict = -1;
        }
    }
    curl_free(host);
    curl_url_cleanup(h);
    return verdict;
}

/*
 * The loopback host rule of REQ-TEST-010 on a host as libcurl returns it:
 * ASCII case-insensitive "127.0.0.1", "[::1]" or "localhost", or longer than
 * ".localhost" and ending with ".localhost". Pure; NULL → 0.
 */
static inline int ehem_test_host_is_loopback(const char *host)
{
    static const char suffix[] = ".localhost";
    size_t n, s = sizeof suffix - 1;

    if (host == NULL) {
        return 0;
    }
    if (ehem_test_streq_nocase(host, "127.0.0.1") ||
        ehem_test_streq_nocase(host, "[::1]") ||
        ehem_test_streq_nocase(host, "localhost")) {
        return 1;
    }
    n = strlen(host);
    return n > s && ehem_test_streq_nocase(host + n - s, suffix);
}

/*
 * The guard's pure part (REQ-TEST-010): NULL when the run may proceed — the
 * opt-in `opt_in` (EHEM_TEST_DISPOSABLE's value) is exactly "1" and the host
 * of `url` (EHEM_TEST_URL's value) is a loopback host — else a static reason.
 * Makes no request (curl_url only parses).
 */
static inline const char *ehem_test_disposable_refusal(const char *url,
                                                       const char *opt_in)
{
    char host[EHEM_TEST_HOST_MAX];
    int got;

    if (opt_in == NULL || strcmp(opt_in, "1") != 0) {
        return "EHEM_TEST_DISPOSABLE is not exactly 1";
    }
    if (url == NULL) {
        return "EHEM_TEST_URL is not set";
    }
    got = ehem_test_url_host(url, host, sizeof host);
    if (got == 0) {
        return "EHEM_TEST_URL does not parse";
    }
    if (got < 0 || !ehem_test_host_is_loopback(host)) {
        return "the host of EHEM_TEST_URL is not a loopback host";
    }
    return NULL;
}

/* ASCII case-insensitive equality of the `n` bytes at `a` and at `b`. */
static inline int ehem_test_memeq_nocase_n(const char *a, const char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        int ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') { ca += 'a' - 'A'; }
        if (cb >= 'A' && cb <= 'Z') { cb += 'a' - 'A'; }
        if (ca != cb) {
            return 0;
        }
    }
    return 1;
}

/*
 * True when the no-proxy list `no_proxy` covers `host` (a host as libcurl
 * returns it), by a rule that never covers a host libcurl would send
 * through a proxy (lib/noproxy.c, Curl_check_noproxy — the rule changed in
 * libcurl 8.9, see below): the whole value exactly "*" covers every host
 * (a "*" among other entries is no wildcard, for libcurl neither);
 * otherwise the value is split at commas, spaces and tabs trimmed from each
 * entry, and an entry covers the host when — ASCII case-insensitive — it
 * equals the host, or, for a host NAME only, one leading dot ignored, it is
 * a domain suffix of the host ("localhost" and ".localhost" cover
 * "test.localhost"; "host" does not cover "localhost"). An IPv6 host is
 * compared without its brackets ("::1" covers "[::1]"). An address is never
 * suffix-matched ("0.0.1" does not cover 127.0.0.1).
 * An entry that still holds a space or tab after the trim ends the scan,
 * uncovered: libcurl 8.9 and later (the CI runner's, MSYS2's) end the list
 * at a blank that is not followed by a comma, so for them nothing after it
 * counts ("foo bar,localhost" covers nothing — every request goes to the
 * proxy); libcurl before 8.9 (the dev host's 8.5.0) splits at the blank
 * instead. The guard trusts neither reading.
 * Where libcurl would match more (CIDR entries, a trailing dot, an address
 * spelt otherwise, blank-separated entries before 8.9, the word before a
 * blank on 8.9 and later), this rule matches less, so the guard refuses
 * rather than trusts the proxy settings.
 */
static inline int ehem_test_no_proxy_covers(const char *no_proxy, const char *host)
{
    const char *name = host;
    size_t namelen, i;
    int is_address = 0;
    const char *p;

    if (no_proxy == NULL || host == NULL || host[0] == '\0') {
        return 0;
    }
    if (strcmp(no_proxy, "*") == 0) {
        return 1;
    }
    namelen = strlen(host);
    if (host[0] == '[') {
        if (namelen < 3 || host[namelen - 1] != ']') {
            return 0;
        }
        name = host + 1;
        namelen -= 2;
        is_address = 1;
    } else {
        /* Dotted digits only: an IPv4 address (libcurl returns 127.0.0.1
         * for every IPv4 spelling). */
        is_address = 1;
        for (i = 0; i < namelen; i++) {
            if (!((host[i] >= '0' && host[i] <= '9') || host[i] == '.')) {
                is_address = 0;
                break;
            }
        }
    }
    p = no_proxy;
    while (*p != '\0') {
        const char *tok, *end;
        size_t toklen;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        tok = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        end = p;
        while (end > tok && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        if (*p == ',') {
            p++;
        }
        toklen = (size_t)(end - tok);
        if (toklen == 0) {
            continue;
        }
        if (memchr(tok, ' ', toklen) != NULL || memchr(tok, '\t', toklen) != NULL) {
            return 0;   /* libcurl >= 8.9 stops here, older splits: neither trusted */
        }
        if (is_address) {
            if (toklen == namelen && ehem_test_memeq_nocase_n(tok, name, namelen)) {
                return 1;
            }
            continue;
        }
        if (tok[0] == '.') {
            tok++;
            toklen--;
            if (toklen == 0) {
                continue;
            }
        }
        if (toklen == namelen && ehem_test_memeq_nocase_n(tok, name, namelen)) {
            return 1;
        }
        if (toklen < namelen && name[namelen - toklen - 1] == '.' &&
            ehem_test_memeq_nocase_n(tok, name + namelen - toklen, toklen)) {
            return 1;
        }
    }
    return 0;
}

/*
 * The proxy condition of REQ-TEST-010, pure: `vars` are the values of
 * http_proxy, HTTP_PROXY, https_proxy, HTTPS_PROXY, ALL_PROXY, all_proxy,
 * NO_PROXY, no_proxy, in that order (NULL = unset). NULL when none of the
 * six proxy values is set and non-empty, or the no-proxy list libcurl reads
 * — no_proxy when it is set, else NO_PROXY (libcurl's order) — covers
 * `host` (ehem_test_no_proxy_covers); else the static reason. A NULL host
 * with a proxy set is refused.
 */
static inline const char *ehem_test_proxy_refusal(const char *host,
                                                  const char *const vars[EHEM_TEST_PROXY_VARS])
{
    const char *no_proxy;
    int proxied = 0;
    int i;

    for (i = 0; i < 6; i++) {
        if (vars[i] != NULL && vars[i][0] != '\0') {
            proxied = 1;
        }
    }
    if (!proxied) {
        return NULL;
    }
    no_proxy = vars[7] != NULL ? vars[7] : vars[6];
    if (ehem_test_no_proxy_covers(no_proxy, host)) {
        return NULL;
    }
    return "a proxy variable applies to the host of EHEM_TEST_URL";
}

/* The values of the proxy variables in ehem_test_proxy_refusal()'s order. */
static inline void ehem_test_proxy_vars(const char *vars[EHEM_TEST_PROXY_VARS])
{
    static const char *const names[EHEM_TEST_PROXY_VARS] = {
        "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
        "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"
    };
    int i;

    for (i = 0; i < EHEM_TEST_PROXY_VARS; i++) {
        vars[i] = getenv(names[i]);
    }
}

/*
 * The whole guard on the environment (REQ-TEST-010): EHEM_TEST_DISPOSABLE,
 * EHEM_TEST_URL and the proxy variables. NULL when the run may proceed,
 * else the static reason. No request. The tests (ehem_require_disposable)
 * and the helper (playground_init) both call this, so they cannot drift.
 */
static inline const char *ehem_test_disposable_guard(void)
{
    const char *url = getenv("EHEM_TEST_URL");
    const char *vars[EHEM_TEST_PROXY_VARS];
    char host[EHEM_TEST_HOST_MAX];
    const char *why = ehem_test_disposable_refusal(url,
                                                   getenv("EHEM_TEST_DISPOSABLE"));

    if (why != NULL) {
        return why;
    }
    if (ehem_test_url_host(url, host, sizeof host) != 1) {
        return "EHEM_TEST_URL does not parse";   /* not reached: checked above */
    }
    ehem_test_proxy_vars(vars);
    return ehem_test_proxy_refusal(host, vars);
}

/* The -sim rule itself, ehem_test_fw_is_sim, lives in integration_env.h:
 * the KDF count's firmware condition (REQ-BUILD-012 rev 3) uses it too. */

/*
 * The -sim read after the guard (REQ-TEST-010, "Why not the firmware
 * string"; defence in depth): ONE GET /api/system/version without a token
 * on a context with ehem_test_options() (TLS mode, pace) and the SDK's
 * automatic check-in recovery off — the probe shape of the firmware gate
 * (ehem_test_require_firmware), which keeps no fwv to reuse. NULL when the
 * reported fwv ends in "-sim"; else a static reason, with *read_failed set
 * to 1 when the read itself failed (the configured target is unusable; the
 * rc and detail are printed on stderr). When fwv_out is non-NULL the fwv
 * of a successful read is copied there (cut to fwv_cap - 1 bytes) — the
 * helper checks it for 1.3.x too. Not switched off by
 * EHEM_TEST_ANY_FIRMWARE.
 */
static inline const char *ehem_test_disposable_sim_check(char *fwv_out,
                                                         size_t fwv_cap,
                                                         int *read_failed)
{
    ehem_options opts;
    ehem_ctx *ctx = NULL;
    ehem_version_info *ver = NULL;
    const char *why = NULL;
    ehem_rc rc;

    *read_failed = 0;
    if (fwv_out != NULL && fwv_cap > 0) {
        fwv_out[0] = '\0';
    }
    ehem_test_options(&opts);
    opts.no_auto_checkin = 1;   /* never a check-in before the target is known */
    rc = ehem_ctx_create(ehem_test_url(), &opts, &ctx);
    if (rc != EHEM_OK) {
        fprintf(stderr, EHEM_DISPOSABLE_TAG " cannot create a context for "
                        "EHEM_TEST_URL: %s\n", ehem_rc_str(rc));
        *read_failed = 1;
        return "the version read failed";
    }
    rc = ehem_system_version(ctx, &ver);
    if (rc != EHEM_OK) {
        fprintf(stderr, EHEM_DISPOSABLE_TAG " GET /api/system/version failed: "
                        "%s (%s)\n", ehem_rc_str(rc),
                ehem_last_error(ctx)->message);
        *read_failed = 1;
        why = "the version read failed";
    } else {
        if (fwv_out != NULL && fwv_cap > 0) {
            size_t n = strlen(ver->fwv);
            if (n >= fwv_cap) {
                n = fwv_cap - 1;
            }
            memcpy(fwv_out, ver->fwv, n);
            fwv_out[n] = '\0';
        }
        if (!ehem_test_fw_is_sim(ver->fwv)) {
            fprintf(stderr, EHEM_DISPOSABLE_TAG " target firmware \"%s\" is "
                            "not a -sim build\n", ver->fwv);
            why = "the target's firmware is not a -sim build";
        }
        ehem_system_version_free(ver);
    }
    ehem_ctx_destroy(ctx);
    return why;
}

/* The -sim read of the tests (Notes 1 of STEP-M14-290's detail). */
static inline const char *ehem_test_disposable_sim_refusal(int *read_failed)
{
    return ehem_test_disposable_sim_check(NULL, 0, read_failed);
}

/*
 * Call at the top of a `disposable`-labelled test's main(), before anything
 * else talks to the device (REQ-TEST-010's order):
 *   1. the guard (ehem_test_disposable_guard: the opt-in, the parsed
 *      loopback host, the proxy variables) — a refusal prints
 *      "[disposable-guard] skipped: <reason>" on stderr and exits 77, no
 *      request;
 *   2. under EHEM_TEST_KDF_SEAM (the SDK's own targets), EHEM_TEST_KDF_ITERS
 *      applied (integration_env.h, REQ-BUILD-012 rev 3): malformed → exit
 *      1, no request;
 *   3. the -sim read — not -sim: the same skip line and exit 77; a failed
 *      read: exit 1 (the configured target is unusable, as at the firmware
 *      gate);
 *   4. ehem_require_test_url() — the REQ-TEST-002 skip, the REQ-TEST-008
 *      firmware gate (and the optional reboot-each, never set for these).
 * Never prints a passphrase.
 */
static inline void ehem_require_disposable(void)
{
    const char *why = ehem_test_disposable_guard();
    int read_failed = 0;

    if (why != NULL) {
        fprintf(stderr, EHEM_DISPOSABLE_TAG " skipped: %s\n", why);
        exit(EHEM_SKIP_EXIT);
    }
#ifdef EHEM_TEST_KDF_SEAM
    (void)ehem_test_kdf_apply();
#endif
    why = ehem_test_disposable_sim_refusal(&read_failed);
    if (why != NULL) {
        if (read_failed) {
            fprintf(stderr, EHEM_DISPOSABLE_TAG " %s - the configured target "
                            "is unusable\n", why);
            exit(1);
        }
        fprintf(stderr, EHEM_DISPOSABLE_TAG " skipped: %s\n", why);
        exit(EHEM_SKIP_EXIT);
    }
    ehem_require_test_url();
}

#endif /* EHEM_DISPOSABLE_ENV_H */

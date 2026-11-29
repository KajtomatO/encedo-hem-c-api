/*
 * disposable_init.h — the device initialisation of a disposable module,
 * shared by the CI init helper (playground_init.c, REQ-BUILD-012) and the
 * disposable-class wipe tests' re-initialisation (REQ-TEST-007 rev 3), so
 * that the module the helper creates and the one a test leaves behind are
 * personalised the same way.
 *
 * supports: REQ-BUILD-012 (the in-job init), REQ-TEST-007 (the re-init of
 *           the disposable tests); the binding itself is REQ-AUTH-011
 *
 * Public API only (header-only, static inline; C99, no sleep primitive — the
 * format wait is paced by the SDK's request_pace_ms like integration_env.h's
 * reboot wait, so it builds on every leg, MinGW included). Callers run the
 * REQ-TEST-010 guard (disposable_env.h) before they get here.
 *
 * The master mnemonic is generated, turned into the master secret and
 * scrubbed at once: it is never printed or written — nobody needs the
 * master persona of a module that dies with the job. The secret lives in a
 * buffer the caller passes (the helper's is reachable from its atexit
 * scrub) and is wiped on every path out of this routine.
 */
#ifndef EHEM_DISPOSABLE_INIT_H
#define EHEM_DISPOSABLE_INIT_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/system.h"
#include "integration_env.h"

/* The non-identifying personalisation of the hosted development module
 * (and of the STEP-M14-280 prototype): address, storage mode 81 (Disk0
 * read-only, Disk1 CTR) and an 8388608-sector Disk0. */
#define EHEM_DISPOSABLE_IP              "192.168.7.1/24"
#define EHEM_DISPOSABLE_STORAGE_MODE    81
#define EHEM_DISPOSABLE_DISK0_SECTORS   8388608
/* The user label and e-mail of a first init (the helper). */
#define EHEM_DISPOSABLE_USER            "SDK CI playground"
#define EHEM_DISPOSABLE_EMAIL           "test@playground.local"
/* The bound of the post-init format wait, seconds. */
#define EHEM_DISPOSABLE_FORMAT_WAIT_S   120

/* Overwrite `n` bytes at `p` through a volatile pointer (not optimised
 * away). */
static inline void ehem_disposable_wipe(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;

    while (n-- > 0) {
        *v++ = 0;
    }
}

/*
 * Wait until GET /api/system/status reports the post-init disk format done
 * (`format` "done", or absent: a build that does not format), bounded at
 * EHEM_DISPOSABLE_FORMAT_WAIT_S. Each probe is a fresh unauthenticated
 * context with ehem_test_options() and request_pace_ms 500: the SDK sleeps
 * the pace before every request it sends (REQ-NET-006), so the probes are
 * at least 500 ms apart without a sleep primitive. EHEM_OK when done (the
 * seconds waited in *waited_s), else EHEM_ERR_STATE when the bound passed.
 */
static inline ehem_rc ehem_disposable_wait_format(long *waited_s)
{
    time_t t0 = time(NULL);

    *waited_s = 0;
    for (;;) {
        ehem_options opts;
        ehem_ctx *probe = NULL;
        ehem_status_info *st = NULL;
        int done = 0;

        ehem_test_options(&opts);
        opts.request_pace_ms    = 500;    /* the portable probe spacing */
        opts.connect_timeout_ms = 3000;
        opts.total_timeout_ms   = 4000;
        opts.no_auto_checkin    = 1;
        if (ehem_ctx_create(ehem_test_url(), &opts, &probe) == EHEM_OK &&
            ehem_system_status(probe, &st) == EHEM_OK) {
            done = st->format == NULL || strcmp(st->format, "done") == 0;
            ehem_system_status_free(st);
        }
        ehem_ctx_destroy(probe);
        *waited_s = (long)(time(NULL) - t0);
        if (done) {
            return EHEM_OK;
        }
        if (*waited_s > EHEM_DISPOSABLE_FORMAT_WAIT_S) {
            return EHEM_ERR_STATE;
        }
    }
}

/*
 * Initialise the module at EHEM_TEST_URL through `ctx` (an unauthenticated
 * context of ehem_test_ctx()): a fresh 24-word master mnemonic
 * (ehem_mnemonic_generate) → the master secret in `secret` → the mnemonic
 * scrubbed and freed; ehem_init_params with `passphrase`, `user`, `email`,
 * `hostname`, `policy` (EHEM_POLICY_* bits) and the fixed address and
 * storage settings above (origin, dnsd, the trusted / keysearch options,
 * ctx and gen_csr at the Manager's defaults); ehem_device_init; `secret`
 * wiped; then the format wait. Prints findings only (no passphrase,
 * mnemonic or token). Returns EHEM_OK when the device is initialised and
 * its format done; otherwise the failing rc — ehem_device_init's with its
 * ehem_last_error(ctx) detail intact (the disposable tests read it), or
 * EHEM_ERR_STATE when the format did not finish in time.
 */
static inline ehem_rc ehem_disposable_init(ehem_ctx *ctx, const char *passphrase,
                                           const char *user, const char *email,
                                           const char *hostname, unsigned policy,
                                           uint8_t secret[EHEM_MASTER_SECRET_SIZE])
{
    ehem_init_params p;
    ehem_init_info *info = NULL;
    char *words = NULL;
    long waited_s = 0;
    time_t t0;
    ehem_rc rc;

    rc = ehem_mnemonic_generate(ctx, &words);
    if (rc != EHEM_OK) {
        return rc;
    }
    rc = ehem_master_secret_from_mnemonic(ctx, words, secret);
    ehem_mnemonic_free(words);   /* scrubs and frees */
    words = NULL;
    if (rc != EHEM_OK) {
        ehem_disposable_wipe(secret, EHEM_MASTER_SECRET_SIZE);
        return rc;
    }

    ehem_init_params_init(&p);
    p.passphrase        = passphrase;
    p.master_secret     = secret;
    p.user              = user;
    p.email             = email;
    p.hostname          = hostname;
    p.ip                = EHEM_DISPOSABLE_IP;
    p.storage_mode      = EHEM_DISPOSABLE_STORAGE_MODE;
    p.storage_disk0size = EHEM_DISPOSABLE_DISK0_SECTORS;
    p.policy            = policy;
    t0 = time(NULL);
    rc = ehem_device_init(ctx, &p, &info);
    ehem_disposable_wipe(secret, EHEM_MASTER_SECRET_SIZE);
    if (rc != EHEM_OK) {
        return rc;
    }
    printf("[disposable-init] ehem_device_init: EHEM_OK policy=0x%x "
           "reboot_required=%s instanceid=%s, ~%ld s\n", policy,
           info->reboot_required ? "true" : "false",
           info->instanceid != NULL ? "present" : "absent",
           (long)(time(NULL) - t0));
    ehem_init_info_free(info);

    rc = ehem_disposable_wait_format(&waited_s);
    if (rc != EHEM_OK) {
        printf("[disposable-init] the disk format did not finish in %d s\n",
               EHEM_DISPOSABLE_FORMAT_WAIT_S);
        return rc;
    }
    printf("[disposable-init] format done after ~%ld s\n", waited_s);
    fflush(stdout);
    return EHEM_OK;
}

#endif /* EHEM_DISPOSABLE_INIT_H */

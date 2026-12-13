/*
 * proto_system.c — bindings for the `system` API group: status, version, the
 * firmware check, the check-in handshake (+ cert harvest), device config,
 * cert install, reboot, the wipe (classic and factory) and the key-storage
 * reclaim (defrag check / start).
 *
 * implements: REQ-SYS-001, REQ-SYS-002, REQ-SYS-003, REQ-SYS-004, REQ-SYS-005,
 *             REQ-SYS-007, REQ-SYS-008, REQ-SYS-011, REQ-SYS-013, REQ-SYS-014,
 *             REQ-SYS-006, REQ-SYS-015, REQ-SYS-016, REQ-SYS-017, REQ-SYS-022,
 *             REQ-API-005
 *
 * The first real protocol bindings and the template the rest follow: build a
 * request → send through the shared request path (proto_common, which also
 * carries the REQ-NET-005 auto-recovery) → parse the JSON body into a
 * caller-owned struct with tolerant parsing (unknown fields ignored, missing
 * required fields → EHEM_ERR_PROTOCOL). Check-in additionally harvests the
 * cloud-delivered certificate chain + current serial (REQ-SYS-006), and
 * ehem_cert_inspect() reads a chain's leaf identity for the cert-install tool.
 */
#include "ehem/system.h"
#include "ehem/auth.h"       /* ehem_logout — wipeout drops the whole session */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "context.h"
#include "crypto_shim.h"     /* ehem_cert_parse_leaf, ehem_serial_hex */
#include "ejwt.h"            /* base64 / base64url decoders */
#include "json.h"
#include "proto_auth.h"      /* ehem_auth_invalidate — reboot drops the cache */
#include "proto_common.h"
#include "transport.h"

/* -------------------------------------------------------------------------- */
/* helpers                                                                    */
/* -------------------------------------------------------------------------- */

static char *dup_str(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

/* Copy an optional string field into *dst if present. Returns false only on
 * allocation failure; an absent field is success (leaves *dst NULL). */
static bool opt_str(const ehem_json *obj, const char *key, char **dst)
{
    const char *s;
    if (!ehem_json_get_string(obj, key, &s)) {
        return true;   /* absent — fine */
    }
    *dst = dup_str(s);
    return (*dst != NULL);
}

/* -------------------------------------------------------------------------- */
/* status                                                                     */
/* -------------------------------------------------------------------------- */

/*
 * GET /api/system/status reply (firmware 1.3.x SystemStatusReply, OAS 1.3.1
 * 10008-10135) → ehem_status_info. The SDK's required core stays ctx /
 * fls_state / uptime / temp (an integer `temp` reads into the double);
 * `cc_mode` is OAS-required but parsed optional (tolerant parsing,
 * ARCHITECTURE §6), as are the 1.3.x fault strings logger / defrag /
 * keystore (firmware api_system.c:216-229 at tag 1.3.1).
 * implements: REQ-SYS-001
 */
static ehem_rc parse_status(ehem_ctx *ctx, const ehem_json *root,
                            ehem_status_info **out)
{
    ehem_status_info *s = calloc(1, sizeof *s);
    const ehem_json *node;
    const char *missing = NULL;

    if (s == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Required scalars (the firmware always emits them). */
    if (!ehem_json_get_int64(root, "ctx", &s->ctx)) {
        missing = "ctx";
    } else if (!ehem_json_get_int64(root, "fls_state", &s->fls_state)) {
        missing = "fls_state";
    } else if (!ehem_json_get_int64(root, "uptime", &s->uptime)) {
        missing = "uptime";
    } else if (!ehem_json_get_double(root, "temp", &s->temp)) {
        missing = "temp";
    }
    if (missing != NULL) {
        ehem_system_status_free(s);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/status: missing required field '%s'", missing);
    }

    /* Optional strings. */
    if (!opt_str(root, "ts", &s->ts) ||
        !opt_str(root, "hostname", &s->hostname) ||
        !opt_str(root, "format", &s->format) ||
        !opt_str(root, "logger", &s->logger) ||
        !opt_str(root, "defrag", &s->defrag) ||
        !opt_str(root, "keystore", &s->keystore)) {
        goto oom;
    }

    /* Optional numbers / booleans (has_* distinguishes 0/false from absent). */
    if (ehem_json_get_int64(root, "time", &s->time))          { s->has_time = true; }
    if (ehem_json_get_int64(root, "cc_mode", &s->cc_mode))    { s->has_cc_mode = true; }
    if (ehem_json_get_bool(root, "fw_upgrade", &s->fw_upgrade)) { s->has_fw_upgrade = true; }
    if (ehem_json_get_bool(root, "inited", &s->inited))        { s->has_inited = true; }
    if (ehem_json_get_bool(root, "https", &s->https))          { s->has_https = true; }
    if (ehem_json_get_bool(root, "tts", &s->tts))              { s->has_tts = true; }

    /* storage: array of per-disk status strings (non-string elements skipped). */
    node = ehem_json_get(root, "storage");
    if (ehem_json_is_array(node)) {
        size_t n = ehem_json_array_size(node);
        if (n > 0) {
            size_t i;
            s->storage = calloc(n, sizeof *s->storage);
            if (s->storage == NULL) {
                goto oom;
            }
            for (i = 0; i < n; i++) {
                const char *v;
                if (ehem_json_as_string(ehem_json_array_get(node, i), &v)) {
                    s->storage[s->storage_count] = dup_str(v);
                    if (s->storage[s->storage_count] == NULL) {
                        goto oom;
                    }
                    s->storage_count++;
                }
            }
        }
    }

    /* NB: no repo_stats here — the firmware emits it only from the selftest
     * handler (keys `fragmented`/`freeslots`); a status-side parse could
     * never populate and was removed at STEP-M9-015. A repo_stats object in
     * a status body is ignored like any unknown field. */

    *out = s;
    return EHEM_OK;

oom:
    ehem_system_status_free(s);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

ehem_rc ehem_system_status(ehem_ctx *ctx, ehem_status_info **out)
{
    ehem_json *root = NULL;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/status: out is NULL");
    }
    *out = NULL;

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, "/api/system/status",
                                 NULL, NULL, EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        return rc;
    }
    rc = parse_status(ctx, root, out);
    ehem_json_free(root);
    return rc;
}

void ehem_system_status_free(ehem_status_info *status)
{
    size_t i;
    if (status == NULL) {
        return;
    }
    for (i = 0; i < status->storage_count; i++) {
        free(status->storage[i]);
    }
    free(status->storage);
    free(status->ts);
    free(status->hostname);
    free(status->format);
    free(status->logger);
    free(status->defrag);
    free(status->keystore);
    free(status);
}

/* -------------------------------------------------------------------------- */
/* version                                                                    */
/* -------------------------------------------------------------------------- */

/* Read a run of 1..9 decimal digits at *p into *val and advance *p past it.
 * Returns false when there is no digit, or more than 9 (an int stays exact). */
static bool read_version_number(const char **p, int *val)
{
    const char *s = *p;
    int n = 0;
    int v = 0;

    while (*s >= '0' && *s <= '9') {
        if (++n > 9) {
            return false;
        }
        v = v * 10 + (*s - '0');
        s++;
    }
    if (n == 0) {
        return false;
    }
    *p = s;
    *val = v;
    return true;
}

static bool is_ascii_alnum(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z');
}

/*
 * The firmware version inside `fwv` — the footer name "Encedo nGINE FW v"
 * APP_VERSION, where DIAG / DEBUG builds append "-DIAG" / "-DEBUG"
 * (Firmware/src/main.h:41, :69, :74-78 at tag 1.3.1; OAS 1.3.1 1666) and the
 * virtual HEM "-sim": the LAST token "v<major>.<minor>.<patch>" with the 'v'
 * at the start or after a character that is not a letter or digit, then the
 * end, a blank or a "-<suffix>" — the live suite's firmware gate rule
 * (REQ-TEST-008), with each digit run capped at 9 (read_version_number; a
 * token with a longer run does not count, the gate has no cap). -1 / -1 / -1
 * when there is no such token.
 * implements: REQ-SYS-002
 */
static void parse_fw_version(const char *fwv, int *major, int *minor,
                             int *patch)
{
    const char *p;

    *major = *minor = *patch = -1;
    for (p = fwv; *p != '\0'; p++) {
        const char *q = p + 1;
        int v_major, v_minor, v_patch;

        if (*p != 'v' || (p != fwv && is_ascii_alnum(p[-1]))) {
            continue;
        }
        if (!read_version_number(&q, &v_major) || *q++ != '.' ||
            !read_version_number(&q, &v_minor) || *q++ != '.' ||
            !read_version_number(&q, &v_patch)) {
            continue;
        }
        if (*q != '\0' && *q != '-' && *q != ' ' && *q != '\t') {
            continue;
        }
        *major = v_major;
        *minor = v_minor;
        *patch = v_patch;
    }
}

/*
 * GET /api/system/version reply (firmware 1.3.x SystemVersionReply, OAS 1.3.1
 * 10137-10189) → ehem_version_info: required hwv / fwv (fwk / fws, required
 * in the OAS, stay optional), the release CIDs fwc / blc optional (release
 * builds only; blc in the conditional bootloader group, OAS 1644-1647,
 * api_system.c:295-299, :316-320), and fw_major / fw_minor / fw_patch
 * parsed from fwv.
 * implements: REQ-SYS-002
 */
static ehem_rc parse_version(ehem_ctx *ctx, const ehem_json *root,
                             ehem_version_info **out)
{
    ehem_version_info *v = calloc(1, sizeof *v);
    const char *str;
    const char *missing = NULL;

    if (v == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Required strings. */
    if (!ehem_json_get_string(root, "hwv", &str)) {
        missing = "hwv";
    } else if ((v->hwv = dup_str(str)) == NULL) {
        goto oom;
    } else if (!ehem_json_get_string(root, "fwv", &str)) {
        missing = "fwv";
    } else if ((v->fwv = dup_str(str)) == NULL) {
        goto oom;
    }
    if (missing != NULL) {
        ehem_system_version_free(v);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/version: missing required field '%s'", missing);
    }

    parse_fw_version(v->fwv, &v->fw_major, &v->fw_minor, &v->fw_patch);

    /* Optional strings. blv is CONDITIONAL, not required: the firmware
     * emits the blv/blk/bls(/blc) group only when the bootloader footer's
     * publisher matches (api_system.c `if (bldr != NULL)`) — relaxed at
     * STEP-M9-015 (REQ-SYS-002 rev 2). */
    if (!opt_str(root, "blv", &v->blv) ||
        !opt_str(root, "fwk", &v->fwk) ||
        !opt_str(root, "fws", &v->fws) ||
        !opt_str(root, "fwc", &v->fwc) ||
        !opt_str(root, "blk", &v->blk) ||
        !opt_str(root, "bls", &v->bls) ||
        !opt_str(root, "blc", &v->blc) ||
        !opt_str(root, "uis", &v->uis) ||
        !opt_str(root, "sd_csd", &v->sd_csd) ||
        !opt_str(root, "sd_cid", &v->sd_cid)) {
        goto oom;
    }

    *out = v;
    return EHEM_OK;

oom:
    ehem_system_version_free(v);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

ehem_rc ehem_system_version(ehem_ctx *ctx, ehem_version_info **out)
{
    ehem_json *root = NULL;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/version: out is NULL");
    }
    *out = NULL;

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, "/api/system/version",
                                 NULL, NULL, EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        return rc;
    }
    rc = parse_version(ctx, root, out);
    ehem_json_free(root);
    return rc;
}

void ehem_system_version_free(ehem_version_info *version)
{
    if (version == NULL) {
        return;
    }
    free(version->hwv);
    free(version->fwv);
    free(version->blv);
    free(version->fwk);
    free(version->fws);
    free(version->fwc);
    free(version->blk);
    free(version->bls);
    free(version->blc);
    free(version->uis);
    free(version->sd_csd);
    free(version->sd_cid);
    free(version);
}

/* -------------------------------------------------------------------------- */
/* firmware check (REQ-SYS-015)                                               */
/* -------------------------------------------------------------------------- */

/* The oldest firmware encedo-hem 2.x supports (D1, D5). */
#define FW_MIN_MAJOR 1
#define FW_MIN_MINOR 3

/*
 * One GET /api/system/version through ehem_system_version() (no token, the
 * same parse), then the verdict on (fw_major, fw_minor): >= (1, 3) OK, below
 * UNSUPPORTED, no version token PROTOCOL. Never called by the SDK itself —
 * no automatic probe (D5).
 * implements: REQ-SYS-015
 */
ehem_rc ehem_system_check_firmware(ehem_ctx *ctx, ehem_version_info **out)
{
    ehem_version_info *v = NULL;
    ehem_rc rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }

    rc = ehem_system_version(ctx, &v);
    if (rc != EHEM_OK) {
        return rc;           /* transport / device status / parse — as there */
    }
    if (v->fw_major < 0) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                           "system/version: cannot read a firmware version "
                           "from '%s'", v->fwv);
        ehem_system_version_free(v);
        return rc;
    }
    if (v->fw_major < FW_MIN_MAJOR ||
        (v->fw_major == FW_MIN_MAJOR && v->fw_minor < FW_MIN_MINOR)) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_UNSUPPORTED, 200, NULL,
                           "device firmware v%d.%d.%d is not supported by "
                           "encedo-hem 2.x (requires v%d.%d.0 or newer; "
                           "encedo-hem 1.2.1 supports 1.2.x); fwv '%s'",
                           v->fw_major, v->fw_minor, v->fw_patch,
                           FW_MIN_MAJOR, FW_MIN_MINOR, v->fwv);
        ehem_system_version_free(v);
        return rc;
    }

    if (out != NULL) {
        *out = v;
    } else {
        ehem_system_version_free(v);
    }
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* check-in (REQ-SYS-003)                                                     */
/* -------------------------------------------------------------------------- */

/*
 * Extract a string claim from a JWT carried in a JSON envelope (REQ-SYS-006).
 * `envelope` is a raw check-in leg body — {"check":"<jwt>"} (leg 1) or
 * {"checked":"<jwt>"} (leg 2); `env_key` names the JWT field, `claim` the claim
 * inside the JWT's base64url payload segment. The payload is NOT encrypted and
 * the signature is NOT verified here — the SDK only reads the value (the leg-3
 * relay stays verbatim; the cloud leg was already TLS-verified). On finding the
 * claim, dups its value into *out (caller frees). A missing envelope / segment
 * / claim is tolerated: *out is left untouched and EHEM_OK returned. Returns
 * EHEM_ERR_NOMEM only on allocation failure.
 */
static ehem_rc harvest_jwt_claim(const char *envelope, const char *env_key,
                                 const char *claim, char **out)
{
    ehem_json *env = NULL;
    ehem_json *payload = NULL;
    const char *jwt;
    const char *p1;
    const char *p2;
    const char *value;
    uint8_t *raw = NULL;
    size_t seg_len;
    size_t n;
    ehem_rc rc = EHEM_OK;

    env = ehem_json_parse(envelope, strlen(envelope));
    if (env == NULL) {
        return EHEM_OK;                    /* not JSON — nothing to harvest */
    }
    if (!ehem_json_get_string(env, env_key, &jwt)) {
        goto done;
    }
    p1 = strchr(jwt, '.');                 /* header . payload . signature */
    if (p1 == NULL || (p2 = strchr(p1 + 1, '.')) == NULL) {
        goto done;
    }
    seg_len = (size_t)(p2 - (p1 + 1));
    if (seg_len == 0) {
        goto done;
    }
    raw = malloc(seg_len);                 /* decoded is never larger than input */
    if (raw == NULL) {
        rc = EHEM_ERR_NOMEM;
        goto done;
    }
    n = ehem_b64url_decode(p1 + 1, seg_len, raw, seg_len);
    if (n == (size_t)-1) {
        goto done;                         /* undecodable payload — tolerant */
    }
    payload = ehem_json_parse((const char *)raw, n);
    if (payload != NULL && ehem_json_get_string(payload, claim, &value)) {
        char *dup = dup_str(value);
        if (dup == NULL) {
            rc = EHEM_ERR_NOMEM;
            goto done;
        }
        *out = dup;
    }

done:
    free(raw);
    ehem_json_free(payload);
    ehem_json_free(env);
    return rc;
}

/*
 * Harvest the device's currently-loaded certificate serial from the leg-1
 * `csn` claim (base64 of the raw serial bytes) and store it on the result as
 * normalized uppercase hex, matching ehem_cert_inspect()'s representation so
 * the two can be compared directly. Tolerant: any failure leaves current_serial
 * NULL. Returns EHEM_ERR_NOMEM only on allocation failure.
 */
static ehem_rc harvest_current_serial(const char *challenge,
                                      ehem_checkin_info *r)
{
    char *csn_b64 = NULL;
    uint8_t serial[64];
    char hex[EHEM_CERT_SERIAL_HEX_CAP];
    size_t n;
    ehem_rc rc;

    rc = harvest_jwt_claim(challenge, "check", "csn", &csn_b64);
    if (rc != EHEM_OK || csn_b64 == NULL) {
        return rc;
    }
    n = ehem_b64_std_decode(csn_b64, strlen(csn_b64), serial, sizeof serial);
    free(csn_b64);
    if (n == (size_t)-1 || n == 0) {
        return EHEM_OK;                    /* undecodable serial — tolerant */
    }
    ehem_serial_hex(serial, n, hex, sizeof hex);
    r->current_serial = dup_str(hex);
    return (r->current_serial != NULL) ? EHEM_OK : EHEM_ERR_NOMEM;
}

/*
 * Leg-3 response (firmware 1.3.x SystemCheckinReply, OAS 1.3.1 10291-10320)
 * → ehem_checkin_info. Every field optional and passed through (tolerant;
 * `status` OK / L / W / R / B / U / ???, `newcrt` OK / ERROR). `cert_updated`
 * is true exactly for `newcrt` "OK" — the stored certificate replaced or
 * already current, used after a reboot (OAS 1935-1949, 10304-10314; decision
 * D17): 1.3.1 answers "ERROR" for a certificate it refuses, which the 1.x
 * derivation (any non-empty newcrt) reported as updated.
 * implements: REQ-SYS-003
 */
static ehem_rc parse_checkin(ehem_ctx *ctx, const ehem_json *root,
                             ehem_checkin_info **out)
{
    ehem_checkin_info *r = calloc(1, sizeof *r);

    if (r == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!opt_str(root, "status", &r->status) ||
        !opt_str(root, "newcrt", &r->newcrt) ||
        !opt_str(root, "newfws", &r->newfws) ||
        !opt_str(root, "newuis", &r->newuis)) {
        ehem_checkin_result_free(r);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    r->cert_updated = (r->newcrt != NULL && strcmp(r->newcrt, "OK") == 0);

    *out = r;
    return EHEM_OK;
}

/* The names of the three legs in an explicit check-in's failure detail. */
static const char *const checkin_leg_name[3] = {
    "device challenge", "cloud relay", "device apply"
};

/*
 * Name the failed leg in front of the detail the request path recorded for it
 * ("system/checkin leg 1 (device challenge): /api/system/checkin: HTTP 409
 * (...)"), keeping its rc, http_status and device_payload. Only the explicit
 * ehem_system_checkin() does this; the recoveries embed the check-in's own
 * record in theirs. ehem_error.tls_expired means the DEVICE certificate
 * expired (the check-in-recoverable failure, ehem.h): a device leg's verdict
 * is kept, while leg 2's is the CLOUD's certificate (the request path flags
 * an expired certificate on any connection) — stored as 0, the "leg 2 (cloud
 * relay)" prefix naming what failed. On an allocation failure (the payload
 * copy) the original record stands, with that tls_expired rule applied.
 * Returns `rc`.
 * implements: REQ-SYS-003 (the detail names the leg; a cloud-leg certificate
 *             is not the device's)
 */
static ehem_rc name_failed_leg(ehem_ctx *ctx, ehem_rc rc, int leg)
{
    const ehem_error *e = ehem_last_error(ctx);
    char detail[EHEM_ERR_MSG_MAX];
    char *payload = NULL;
    long status = e->http_status;
    int tls_expired = (leg == 2) ? 0 : e->tls_expired;

    if (leg < 1 || leg > 3) {
        return rc;
    }
    if (e->device_payload != NULL) {
        payload = dup_str(e->device_payload);   /* ehem_ctx_fail frees it */
        if (payload == NULL) {
            ctx->last_error.tls_expired = tls_expired;
            return rc;
        }
    }
    snprintf(detail, sizeof detail, "%s", e->message);
    (void)ehem_ctx_fail(ctx, rc, status, payload,
                        "system/checkin leg %d (%s): %s",
                        leg, checkin_leg_name[leg - 1], detail);
    ctx->last_error.tls_expired = tls_expired;
    free(payload);
    return rc;
}

/*
 * The three legs (ehem_checkin_run's body). `failed_leg`, when non-NULL,
 * receives the number of the leg whose request failed (1..3), or 0 when none
 * did (success, or a failure after leg 3 answered: parse / harvest).
 */
static ehem_rc checkin_legs(ehem_ctx *ctx, int relax_device_tls,
                            ehem_checkin_info **out, int *failed_leg)
{
    /* Device legs must work while the device certificate is invalid; the
     * payloads are cloud-signed and validated by the device itself, so
     * relaxing verification here does not extend trust (REQ-SYS-003). */
    ehem_tls_req_override dev_ov =
        relax_device_tls ? EHEM_TLS_REQ_RELAX : EHEM_TLS_REQ_DEFAULT;
    char *challenge = NULL;
    char *verified = NULL;
    ehem_json *root = NULL;
    int leg = 1;
    ehem_rc rc;

    /* Recursion guard: nothing inside the flow may trigger auto-recovery. */
    ctx->in_checkin = true;

    /* Leg 1: fetch the device's check-in challenge. Unauthenticated (the
     * check-in flow is precisely how a device with no valid session/clock gets
     * bootstrapped), so scope is NULL. */
    rc = ehem_proto_request_raw(ctx, EHEM_HTTP_GET, "/api/system/checkin",
                                NULL, NULL, dev_ov, &challenge);
    if (rc != EHEM_OK) {
        goto done;
    }

    /* Leg 2: relay the challenge VERBATIM to the Encedo cloud. Always fully
     * TLS-verified — this response is the trust anchor being delivered. */
    leg = 2;
    rc = ehem_proto_request_raw(ctx, EHEM_HTTP_POST, ctx->checkin_url,
                                challenge, NULL, EHEM_TLS_REQ_VERIFY, &verified);
    if (rc != EHEM_OK) {
        goto done;
    }

    /* Leg 3: hand the cloud-verified data VERBATIM back to the device. */
    leg = 3;
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/system/checkin",
                                 verified, NULL, dev_ov, &root);
    if (rc != EHEM_OK) {
        goto done;
    }
    leg = 0;                               /* every leg answered */

    if (out != NULL) {
        rc = parse_checkin(ctx, root, out);
        if (rc == EHEM_OK) {
            /* REQ-SYS-006: expose the cloud-DELIVERED chain (leg-2 `newcrt`)
             * and the device's CURRENT serial (leg-1 `csn`) for cert-install.
             * Harvesting is best-effort and never fails the check-in itself —
             * only an allocation failure propagates. */
            rc = harvest_jwt_claim(verified, "checked", "newcrt",
                                   &(*out)->newcrt_chain);
            if (rc == EHEM_OK) {
                rc = harvest_current_serial(challenge, *out);
            }
            if (rc != EHEM_OK) {
                ehem_checkin_result_free(*out);
                *out = NULL;
                rc = ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
            }
        }
    }

done:
    ctx->in_checkin = false;
    ehem_json_free(root);
    free(challenge);
    free(verified);
    if (failed_leg != NULL) {
        *failed_leg = (rc != EHEM_OK) ? leg : 0;
    }
    return rc;
}

ehem_rc ehem_checkin_run(ehem_ctx *ctx, int relax_device_tls,
                         ehem_checkin_info **out)
{
    return checkin_legs(ctx, relax_device_tls, out, NULL);
}

ehem_rc ehem_system_checkin(ehem_ctx *ctx, ehem_checkin_info **out)
{
    int failed_leg = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/checkin: out is NULL");
    }
    *out = NULL;

    /* Explicit check-in exists precisely to repair a stale certificate, so the
     * device legs always run relaxed (matches the reference python client). */
    rc = checkin_legs(ctx, /*relax_device_tls=*/1, out, &failed_leg);
    if (rc != EHEM_OK && failed_leg != 0) {
        rc = name_failed_leg(ctx, rc, failed_leg);
    }
    return rc;
}

void ehem_checkin_result_free(ehem_checkin_info *result)
{
    if (result == NULL) {
        return;
    }
    free(result->status);
    free(result->newcrt);
    free(result->newfws);
    free(result->newuis);
    free(result->newcrt_chain);
    free(result->current_serial);
    free(result);
}

/* -------------------------------------------------------------------------- */
/* certificate inspection (REQ-SYS-006; hem-tool's cert-install builds on it)  */
/* -------------------------------------------------------------------------- */

/* Outcome of canonical_chain(). */
typedef enum {
    CHAIN_OK,
    CHAIN_EMPTY,        /* nothing but CR / LF / space (or nothing at all) */
    CHAIN_NOT_STRICT,   /* not strict base64 after the removal */
    CHAIN_NOMEM
} chain_rc;

/*
 * The canonical form of a base64 certificate chain (decision D26): every CR,
 * LF and space removed — the chain a check-in delivers may be line-wrapped
 * (OAS 1.3.1 362-372, 10285-10287) — and what remains strict standard base64
 * (ehem_b64_std_is_canonical: padded, canonical, standard alphabet), which
 * is what the device demands for config `tls.crt` (OAS 10451-10455). On
 * CHAIN_OK *out is a malloc'd NUL-terminated copy (caller frees) of length
 * *out_len; on every other outcome *out is NULL.
 * implements: REQ-SYS-004
 */
static chain_rc canonical_chain(const char *in, char **out, size_t *out_len)
{
    size_t n = strlen(in);
    size_t i;
    size_t o = 0;
    char *s;

    *out = NULL;
    *out_len = 0;
    s = malloc(n + 1);
    if (s == NULL) {
        return CHAIN_NOMEM;
    }
    for (i = 0; i < n; i++) {
        if (in[i] != '\r' && in[i] != '\n' && in[i] != ' ') {
            s[o++] = in[i];
        }
    }
    s[o] = '\0';
    if (o == 0) {
        free(s);
        return CHAIN_EMPTY;
    }
    if (!ehem_b64_std_is_canonical(s, o)) {
        free(s);
        return CHAIN_NOT_STRICT;
    }
    *out = s;
    *out_len = o;
    return CHAIN_OK;
}

/* Reads the chain the way ehem_system_config_install_cert() sends it
 * (canonical_chain), so a chain it accepts also passes the device's base64
 * check. implements: REQ-SYS-004 (D26: a wrapped chain is inspectable) */
ehem_rc ehem_cert_inspect(ehem_ctx *ctx, const char *crt_b64,
                          ehem_cert_info **out)
{
    uint8_t *der = NULL;
    char *b64 = NULL;
    size_t b64_len;
    size_t der_len;
    ehem_cert_fields f;
    ehem_cert_info *info;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (crt_b64 == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "cert_inspect: crt and out are required");
    }

    switch (canonical_chain(crt_b64, &b64, &b64_len)) {
    case CHAIN_OK:
        break;
    case CHAIN_EMPTY:
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             "cert: empty certificate string");
    case CHAIN_NOT_STRICT:
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             "cert: not valid base64 (strict, padded, after "
                             "removing CR / LF / space)");
    default:
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    der = malloc(b64_len);              /* decoded is never larger than input */
    if (der == NULL) {
        free(b64);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    der_len = ehem_b64_std_decode(b64, b64_len, der, b64_len);
    free(b64);
    if (der_len == (size_t)-1) {        /* not reached: the input is strict */
        free(der);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             "cert: not valid base64");
    }
    rc = ehem_cert_parse_leaf(der, der_len, &f);
    free(der);
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             "cert: could not parse X.509 leaf certificate");
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    info->serial     = dup_str(f.serial_hex);
    info->subject_cn = dup_str(f.subject_cn);
    info->not_before = dup_str(f.not_before);
    info->not_after  = dup_str(f.not_after);
    if (info->serial == NULL || info->subject_cn == NULL ||
        info->not_before == NULL || info->not_after == NULL) {
        ehem_cert_info_free(info);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    *out = info;
    return EHEM_OK;
}

void ehem_cert_info_free(ehem_cert_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->serial);
    free(info->subject_cn);
    free(info->not_before);
    free(info->not_after);
    free(info);
}

/* -------------------------------------------------------------------------- */
/* config (REQ-SYS-004)                                                       */
/* -------------------------------------------------------------------------- */

/* Device policy names (OAS 1.3.1 10372-10377) → EHEM_POLICY_* bits. */
static const struct {
    const char *name;
    unsigned    bit;
} POLICY_NAMES[] = {
    { "raw_ecdh_enabled", EHEM_POLICY_RAW_ECDH_ENABLED },
    { "pubkey_in_search", EHEM_POLICY_PUBKEY_IN_SEARCH },
    { "pubkey_in_list",   EHEM_POLICY_PUBKEY_IN_LIST   },
};

/* The `policy` array → c->policy bits: has_policy only for an array ([] → 0),
 * unknown names and non-string elements ignored (firmware api_system.c:1293,
 * policy_to_json). */
static void parse_policy(const ehem_json *root, ehem_config_info *c)
{
    const ehem_json *arr = ehem_json_get(root, "policy");
    size_t n;
    size_t i;
    size_t k;

    if (!ehem_json_is_array(arr)) {
        return;
    }
    c->has_policy = true;
    n = ehem_json_array_size(arr);
    for (i = 0; i < n; i++) {
        const char *name;
        if (!ehem_json_as_string(ehem_json_array_get(arr, i), &name)) {
            continue;
        }
        for (k = 0; k < sizeof POLICY_NAMES / sizeof POLICY_NAMES[0]; k++) {
            if (strcmp(name, POLICY_NAMES[k].name) == 0) {
                c->policy |= POLICY_NAMES[k].bit;
            }
        }
    }
}

/*
 * GET /api/system/config reply (firmware 1.3.x SystemConfigReply, OAS 1.3.1
 * 10322-10420) → ehem_config_info. Required core hostname + user (both always
 * emitted, api_system.c:1286-1288); `devid` is no longer read — 1.3.0
 * removed it (DEV-505, OAS 437, 2061-2063, api_system.c:1270) and one that
 * still arrives is ignored like any unknown field. New in 1.3.x: the policy
 * array, eid_sign, http_option_dosprot_mode.
 * implements: REQ-SYS-004
 */
static ehem_rc parse_config(ehem_ctx *ctx, const ehem_json *root,
                            ehem_config_info **out)
{
    ehem_config_info *c = calloc(1, sizeof *c);
    const char *str;
    const char *missing = NULL;

    if (c == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Required strings. */
    if (!ehem_json_get_string(root, "hostname", &str)) {
        missing = "hostname";
    } else if ((c->hostname = dup_str(str)) == NULL) {
        goto oom;
    } else if (!ehem_json_get_string(root, "user", &str)) {
        missing = "user";
    } else if ((c->user = dup_str(str)) == NULL) {
        goto oom;
    }
    if (missing != NULL) {
        ehem_system_config_free(c);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/config: missing required field '%s'", missing);
    }

    /* Optional strings (email may be present but empty — kept as ""). */
    if (!opt_str(root, "email", &c->email) ||
        !opt_str(root, "eid", &c->eid) ||
        !opt_str(root, "eid_sign", &c->eid_sign) ||
        !opt_str(root, "instanceid", &c->instanceid) ||
        !opt_str(root, "origin", &c->origin) ||
        !opt_str(root, "ip", &c->ip) ||
        !opt_str(root, "genuine_id", &c->genuine_id)) {
        goto oom;
    }

    /* Optional numbers (has_* distinguishes 0 from absent). */
    if (ehem_json_get_int64(root, "iat", &c->iat))               { c->has_iat = true; }
    if (ehem_json_get_int64(root, "uts", &c->uts))               { c->has_uts = true; }
    if (ehem_json_get_int64(root, "ctx", &c->ctx))               { c->has_ctx = true; }
    if (ehem_json_get_int64(root, "storage_mode", &c->storage_mode)) {
        c->has_storage_mode = true;
    }
    if (ehem_json_get_int64(root, "storage_disk0size", &c->storage_disk0size)) {
        c->has_storage_disk0size = true;
    }
    if (ehem_json_get_int64(root, "storage_capacity", &c->storage_capacity)) {
        c->has_storage_capacity = true;
    }
    if (ehem_json_get_int64(root, "http_option_dosprot_mode",
                            &c->http_dosprot_mode)) {
        c->has_http_dosprot_mode = true;
    }

    parse_policy(root, c);

    /* Optional booleans (has_* distinguishes false from absent). */
    if (ehem_json_get_bool(root, "dnsd", &c->dnsd))                       { c->has_dnsd = true; }
    if (ehem_json_get_bool(root, "trusted_ts", &c->trusted_ts))           { c->has_trusted_ts = true; }
    if (ehem_json_get_bool(root, "trusted_backend", &c->trusted_backend)) { c->has_trusted_backend = true; }
    if (ehem_json_get_bool(root, "allow_keysearch", &c->allow_keysearch)) { c->has_allow_keysearch = true; }
    if (ehem_json_get_bool(root, "http_option_hsts", &c->http_hsts))      { c->has_http_hsts = true; }

    *out = c;
    return EHEM_OK;

oom:
    ehem_system_config_free(c);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

ehem_rc ehem_system_config(ehem_ctx *ctx, ehem_config_info **out)
{
    ehem_json *root = NULL;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/config: out is NULL");
    }
    *out = NULL;

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, "/api/system/config",
                                 NULL, "system:config", EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        return rc;
    }
    rc = parse_config(ctx, root, out);
    ehem_json_free(root);
    return rc;
}

void ehem_system_config_free(ehem_config_info *config)
{
    if (config == NULL) {
        return;
    }
    free(config->hostname);
    free(config->user);
    free(config->email);
    free(config->eid);
    free(config->eid_sign);
    free(config->instanceid);
    free(config->origin);
    free(config->ip);
    free(config->genuine_id);
    free(config);
}

/*
 * POST /api/system/config {"tls":{"crt":…}} — the certificate-only TLS import
 * (OAS 1.3.1 2280-2306). The chain is canonicalised first (D26: CR / LF /
 * space removed, then strict base64, else EHEM_ERR_ARG with no I/O); the
 * shared path refuses a body over 7300 B (REQ-NET-007) and maps the device's
 * empty 400 → ARG, 409 → STATE, 500 → DEVICE (REQ-API-013).
 * implements: REQ-SYS-004
 */
ehem_rc ehem_system_config_install_cert(ehem_ctx *ctx, const char *crt_b64,
                                        ehem_cert_install_info **out)
{
    ehem_json *root = NULL;
    ehem_json *body_obj;
    ehem_json *tls;
    char *chain = NULL;
    size_t chain_len;
    char *body;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (crt_b64 == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/config: crt is required");
    }

    switch (canonical_chain(crt_b64, &chain, &chain_len)) {
    case CHAIN_OK:
        break;
    case CHAIN_EMPTY:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "install-cert: the certificate chain is empty");
    case CHAIN_NOT_STRICT:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "install-cert: the certificate chain is not "
                             "strict base64 after removing CR / LF / space "
                             "(standard alphabet, padded, canonical)");
    default:
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Build the cert-only body {"tls":{"crt":"<chain>"}} through the JSON
     * layer (REQ-BUILD-003) — replaces the stored cert, keeps the private key. */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        free(chain);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    tls = ehem_json_add_object(body_obj, "tls");
    if (tls == NULL || !ehem_json_add_string(tls, "crt", chain)) {
        ehem_json_free(body_obj);
        free(chain);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    free(chain);
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/system/config",
                                 body, "system:config", EHEM_TLS_REQ_DEFAULT, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;   /* > 7300 B / 400 / 403 / 409 / 500 — mapped with detail */
    }

    if (out != NULL) {
        ehem_cert_install_info *info = calloc(1, sizeof *info);
        if (info == NULL) {
            ehem_json_free(root);
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
        /* Absent → false (tolerant): reboot_required is only sent when set. */
        ehem_json_get_bool(root, "updated", &info->updated);
        ehem_json_get_bool(root, "reboot_required", &info->reboot_required);
        *out = info;
    }
    ehem_json_free(root);
    return EHEM_OK;
}

void ehem_cert_install_free(ehem_cert_install_info *info)
{
    free(info);
}

/* -------------------------------------------------------------------------- */
/* reboot (REQ-SYS-005)                                                       */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_system_reboot(ehem_ctx *ctx)
{
    char *body = NULL;
    long status = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);

    /* The device replies 200 with an EMPTY body and closes the socket, then
     * reboots after a short delay (OAS 1.3.1 3876-3877, 3892-3893). Success
     * is a 2xx of the reboot route's OWN reply, read through the empty-2xx
     * variant (a body tolerated): a 200 without a token (or an empty
     * challenge) met by the bearer acquisition stays the login's
     * EHEM_ERR_PROTOCOL / 200 and keeps the token cache — the 1.x reading of
     * any PROTOCOL / http_status 200 as success reported a reboot that was
     * never sent and dropped the cache.
     * implements: REQ-SYS-005 (empty-2xx success) */
    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, "/api/system/reboot",
                                    NULL, "system:config", EHEM_TLS_REQ_DEFAULT,
                                    &body, &status);
    if (rc != EHEM_OK) {
        return rc;      /* 401/403/409/transport/auth layer — already recorded */
    }
    free(body);

    /* A reboot invalidates every token the device issued — drop the whole cache
     * so the next authenticated call re-logs-in (REQ-SYS-005, REQ-AUTH-002). */
    ehem_auth_invalidate(ctx, NULL);
    ehem_ctx_clear_error(ctx);      /* leave a clean success state */
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* wipeout (REQ-SYS-014 classic, REQ-SYS-022 factory)                         */
/* -------------------------------------------------------------------------- */

/*
 * POST /api/system/config {"wipeout":true | "factory"} (OAS 1.3.1 2318-2329;
 * firmware api_system.c:1612-1643 at tag 1.3.1). The firmware acts on the
 * `wipeout` member alone once it is a boolean or a string — true / "factory"
 * wipe, false / another string is its 400 — so the literal body is the whole
 * request (`policy` would be a 400 before it, :1605-1610). Exact scope
 * system:config and role U / M: a mobile or authenticator bearer gets 403.
 * No FLS check on POST config (DEV-519, :1381-1382) and not TLS-only (OAS
 * 289-296): REQ-NET-007's pre-check refuses only /api/keymgmt/ and
 * /api/crypto/ on an http:// context, so this request is sent there.
 * implements: REQ-SYS-014, REQ-SYS-022
 */
ehem_rc ehem_system_wipeout(ehem_ctx *ctx, ehem_wipe_mode mode)
{
    const char *request;
    char *body = NULL;
    long status = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);

    if (mode == EHEM_WIPE_CLASSIC) {
        request = "{\"wipeout\":true}";
    } else if (mode == EHEM_WIPE_FACTORY) {
        request = "{\"wipeout\":\"factory\"}";
    } else {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "wipeout: unknown mode %d (use EHEM_WIPE_CLASSIC "
                             "or EHEM_WIPE_FACTORY)", (int)mode);
    }

    /* The 200 arrives BEFORE the wipe, with an empty body and the connection
     * closed: the firmware answers, waits ~2 s, wipes and restarts. The
     * empty-2xx variant accepts it; a refusal (400 → ARG, 403 → SCOPE_DENIED,
     * 409 → STATE, through the device table) returns with the session kept.
     * The firmware's only success is 200 (api_system.c:1625): another 2xx is
     * not read as an accepted wipe — PROTOCOL, the session kept. */
    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_POST, "/api/system/config",
                                    request, "system:config",
                                    EHEM_TLS_REQ_DEFAULT, &body, &status);
    if (rc != EHEM_OK) {
        return rc;
    }
    if (status != 200) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, status, body,
                           "/api/system/config: unexpected HTTP %ld to the "
                           "wipe (200 expected)", status);
        free(body);
        return rc;
    }
    free(body);                     /* tolerate a body, none is expected */

    /* Nothing this context holds is valid against a wiped device — the stored
     * user key is gone with the configuration. Drop the token cache AND the
     * retained credential (REQ-AUTH-002 logout semantics; it also clears the
     * last error): the next authenticated call fails AUTH_EXPIRED until
     * ehem_login(). */
    ehem_logout(ctx);
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* key-storage reclaim (REQ-SYS-016 check, REQ-SYS-017 start)                 */
/* -------------------------------------------------------------------------- */

#define DEFRAG_CHECK_PATH "/api/system/defrag/check"
#define DEFRAG_START_PATH "/api/system/defrag/start"

/* The 503 of both routes (REQ-SYS-016; OAS 1.3.1 357, 4013-4014, 4114-4115):
 * the reclaim buffers (~144 KB of heap) cannot be allocated now, or the
 * dispatcher's remote soft brick. The device table's rc (STATE) is kept. */
#define DEFRAG_RAM_DETAIL "device has not enough free RAM for the reclaim " \
                          "check now (retry later), or it is remotely locked"

/* A required integer member of the report: missing → "missing", another JSON
 * type → "not a number". NULL when it reads. */
static const char *defrag_req_int(const ehem_json *root, const char *key,
                                  int64_t *dst)
{
    if (ehem_json_get_int64(root, key, dst)) {
        return NULL;
    }
    return ehem_json_has(root, key) ? "is not a number" : "is missing";
}

/* An optional integer member: -1 when absent or of another JSON type. */
static int64_t defrag_opt_int(const ehem_json *root, const char *key)
{
    int64_t v;
    return ehem_json_get_int64(root, key, &v) ? v : -1;
}

/*
 * The SystemOpsDefragReport (OAS 1.3.1 11169-11216; firmware
 * __defrag_report_json, api_system.c:3280-3304 at tag 1.3.1) → a new
 * ehem_defrag_report. Tolerant (ARCHITECTURE §6): keys, deleted, invalid and
 * reclaimable are required (missing or another JSON type → PROTOCOL naming
 * the member, http_status = the reply's status); the other numbers -1 when
 * absent, `reserved` NULL when absent and passed through when unknown;
 * unknown members ignored. The OAS lists all eleven as required (11172) —
 * the minimal set follows the system study's design question 2.
 * implements: REQ-SYS-016
 */
static ehem_rc parse_defrag_report(ehem_ctx *ctx, const char *path,
                                   long http_status, const ehem_json *root,
                                   ehem_defrag_report **out)
{
    ehem_defrag_report *r = calloc(1, sizeof *r);
    const char *member = NULL;
    const char *problem = NULL;

    if (r == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if ((problem = defrag_req_int(root, "keys", &r->keys)) != NULL) {
        member = "keys";
    } else if ((problem = defrag_req_int(root, "deleted", &r->deleted)) != NULL) {
        member = "deleted";
    } else if ((problem = defrag_req_int(root, "invalid", &r->invalid)) != NULL) {
        member = "invalid";
    } else if (!ehem_json_get_bool(root, "reclaimable", &r->reclaimable)) {
        member = "reclaimable";
        problem = ehem_json_has(root, "reclaimable") ? "is not a boolean"
                                                     : "is missing";
    }
    if (member != NULL) {
        ehem_defrag_report_free(r);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, http_status, NULL,
                             "%s: reclaim report: required field '%s' %s",
                             path, member, problem);
    }

    r->used             = defrag_opt_int(root, "used");
    r->deleted_size     = defrag_opt_int(root, "deleted_size");
    r->duplicates       = defrag_opt_int(root, "duplicates");
    r->reclaimable_size = defrag_opt_int(root, "reclaimable_size");
    r->broken           = defrag_opt_int(root, "broken");        /* 1.3.1 */
    r->broken_size      = defrag_opt_int(root, "broken_size");   /* 1.3.1 */
    if (!opt_str(root, "reserved", &r->reserved)) {
        ehem_defrag_report_free(r);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    *out = r;
    return EHEM_OK;
}

/*
 * A raw report body → a parsed report: not JSON or not an object → PROTOCOL
 * (http_status = the reply's status, the body kept as the payload, as the
 * shared JSON path does), else parse_defrag_report.
 */
static ehem_rc parse_defrag_body(ehem_ctx *ctx, const char *path,
                                 long http_status, const char *body,
                                 ehem_defrag_report **out)
{
    ehem_json *root = ehem_json_parse(body, strlen(body));
    ehem_rc rc;

    if (root == NULL || !ehem_json_is_object(root)) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, http_status, body,
                             "%s: %s", path,
                             (root == NULL) ? "malformed JSON response"
                                            : "response is not a JSON object");
    }
    rc = parse_defrag_report(ctx, path, http_status, root, out);
    ehem_json_free(root);
    return rc;
}

/*
 * The binding-level detail of a failed reclaim request (REQ-API-013: the rc
 * stays the table's): the route's own 503 names the reclaim buffers
 * (REQ-SYS-016, REQ-SYS-017), and on defrag/start the route's own 409
 * carrying the report is the refused reclaim (REQ-SYS-017: "reclaim refused:
 * <invalid> records fail the record check", the report JSON kept as the
 * payload). `reply_status` is ehem_proto_request_any_2xx's: the status of the
 * route's own reply, 0 when the request was never answered — a 503 or 409 of
 * the bearer acquisition (the login challenge of a soft-bricked or busy
 * device), a failed certificate recovery and every other failure return as
 * recorded.
 */
static ehem_rc defrag_failure(ehem_ctx *ctx, const char *path, ehem_rc rc,
                              long reply_status)
{
    const ehem_error *e = ehem_last_error(ctx);
    char *payload;

    if (rc != EHEM_ERR_STATE || reply_status != e->http_status) {
        return rc;
    }
    if (reply_status == 503) {
        payload = (e->device_payload != NULL) ? dup_str(e->device_payload) : NULL;
        rc = ehem_ctx_fail(ctx, EHEM_ERR_STATE, 503, payload,
                           "%s: HTTP 503 (%s)", path, DEFRAG_RAM_DETAIL);
        free(payload);
        return rc;
    }
    if (reply_status == 409 && e->device_payload != NULL &&
        strcmp(path, DEFRAG_START_PATH) == 0) {
        ehem_json *root;
        int64_t invalid;

        /* ehem_ctx_fail replaces the payload it is handed a copy of — copy it
         * out of the context first (no aliasing). */
        payload = dup_str(e->device_payload);
        if (payload == NULL) {
            return rc;              /* the table's STATE / 409 stands */
        }
        root = ehem_json_parse(payload, strlen(payload));
        if (root != NULL && ehem_json_is_object(root) &&
            ehem_json_get_int64(root, "invalid", &invalid) && invalid > 0) {
            rc = ehem_ctx_fail(ctx, EHEM_ERR_STATE, 409, payload,
                               "%s: HTTP 409 (reclaim refused: %ld records fail "
                               "the record check)", path, (long)invalid);
        }
        ehem_json_free(root);
        free(payload);
    }
    return rc;
}

/* GET /api/system/defrag/check (OAS 1.3.1 3946-4014; firmware
 * api_get_system_defrag_check, api_system.c:3307-3336 at tag 1.3.1). Sent
 * through the empty-2xx variant only for the reply status it reports (the
 * route's own 503 vs an auth-layer one); an empty 2xx is still PROTOCOL here,
 * as on the shared JSON path.
 * implements: REQ-SYS-016 */
ehem_rc ehem_system_defrag_check(ehem_ctx *ctx, ehem_defrag_report **out)
{
    char *body = NULL;
    long status = 0;
    ehem_rc rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "defrag check: out is NULL");
    }

    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, DEFRAG_CHECK_PATH, NULL,
                                    "system:config", EHEM_TLS_REQ_DEFAULT,
                                    &body, &status);
    if (rc != EHEM_OK) {
        return defrag_failure(ctx, DEFRAG_CHECK_PATH, rc, status);
    }
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, status, NULL,
                             "%s: empty response body", DEFRAG_CHECK_PATH);
    }
    rc = parse_defrag_body(ctx, DEFRAG_CHECK_PATH, status, body, out);
    free(body);
    return rc;
}

/* GET /api/system/defrag/start (OAS 1.3.1 4016-4116; firmware
 * api_get_system_defrag_start, api_system.c:3341-3396 at tag 1.3.1): 202 →
 * started + the token cache dropped (the device restarts, OAS 216-221; as
 * ehem_system_reboot), 200 → not started, both with or without the report;
 * failures through defrag_failure.
 * implements: REQ-SYS-017 */
ehem_rc ehem_system_defrag_start(ehem_ctx *ctx, bool *started,
                                 ehem_defrag_report **out)
{
    ehem_defrag_report *report = NULL;
    char *body = NULL;
    long status = 0;
    ehem_rc rc;

    if (started != NULL) {
        *started = false;
    }
    if (out != NULL) {
        *out = NULL;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (started == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "defrag start: started is NULL");
    }

    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, DEFRAG_START_PATH, NULL,
                                    "system:config", EHEM_TLS_REQ_DEFAULT,
                                    &body, &status);
    if (rc != EHEM_OK) {
        return defrag_failure(ctx, DEFRAG_START_PATH, rc, status);
    }

    if (status == 202) {
        /* The reclaim is requested and the device restarts ~2 s later — every
         * bearer it issued dies with the reboot. The report is informational
         * here: one the SDK cannot read does not undo the restart, so it only
         * leaves *out NULL. */
        if (body != NULL && out != NULL &&
            parse_defrag_body(ctx, DEFRAG_START_PATH, status, body,
                              &report) == EHEM_OK) {
            *out = report;
        }
        free(body);
        ehem_auth_invalidate(ctx, NULL);
        ehem_ctx_clear_error(ctx);  /* a clean success state */
        *started = true;
        return EHEM_OK;
    }
    if (status != 200) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, status, body,
                           "%s: unexpected HTTP %ld (200 or 202 expected)",
                           DEFRAG_START_PATH, status);
        free(body);
        return rc;
    }

    /* 200: nothing to reclaim, nothing written; the token cache stays. */
    if (body != NULL && out != NULL) {
        rc = parse_defrag_body(ctx, DEFRAG_START_PATH, status, body, &report);
        if (rc != EHEM_OK) {
            free(body);
            return rc;
        }
        *out = report;
    }
    free(body);
    return EHEM_OK;
}

void ehem_defrag_report_free(ehem_defrag_report *report)
{
    if (report == NULL) {
        return;
    }
    free(report->reserved);
    free(report);
}

/* -------------------------------------------------------------------------- */
/* selftest (REQ-SYS-007)                                                     */
/* -------------------------------------------------------------------------- */

/*
 * GET /api/system/selftest (firmware 1.3.x SystemSelftestReply, OAS 1.3.1
 * 10191-10246) → ehem_selftest_info. Required by the SDK: fls_state only —
 * cc_mode, fls_raw and repo_stats are OAS-required but parsed optional (-1
 * when absent), as are the `selftests` booleans (has_selftests; a member the
 * object lacks reads false). A 409 (busy, or another on-demand run in
 * progress — one at a time, OAS 1728-1734) maps to EHEM_ERR_STATE through
 * the device table and is not retried.
 * implements: REQ-SYS-007
 */
ehem_rc ehem_system_selftest(ehem_ctx *ctx, ehem_selftest_info **out)
{
    ehem_json *root = NULL;
    const ehem_json *stats;
    const ehem_json *tests;
    ehem_selftest_info *info;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/selftest: out is NULL");
    }
    *out = NULL;

    /* Firmware 1.3.1 demands exactly system:config on an initialised device
     * (DEV-501, OAS 1720-1726; 1.2.2 accepted any token) — the scope the SDK
     * has always requested, shared with the REQ-SYS-004 token. */
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, "/api/system/selftest",
                                 NULL, "system:config", EHEM_TLS_REQ_DEFAULT,
                                 &root);
    if (rc != EHEM_OK) {
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    /* fls_state is the verdict — the one required field. */
    if (!ehem_json_get_int64(root, "fls_state", &info->fls_state)) {
        free(info);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/selftest: response missing 'fls_state'");
    }
    ehem_json_get_int64(root, "selftest_ts", &info->selftest_ts);
    ehem_json_get_int64(root, "last_selftest_ts", &info->last_selftest_ts);
    ehem_json_get_int64(root, "last_fls_state", &info->last_fls_state);
    ehem_json_get_int64(root, "last_entropytest_ts", &info->last_entropytest_ts);
    ehem_json_get_int64(root, "last_kat_ts", &info->last_kat_ts);
    ehem_json_get_bool(root, "kat_busy", &info->kat_busy);   /* absent→false */

    info->se_state = -1;                       /* PPA-only field */
    ehem_json_get_int64(root, "se_state", &info->se_state);

    info->repo_total = info->repo_deleted = info->repo_invalid = -1;
    info->repo_fragmented = info->repo_freeslots = -1;
    stats = ehem_json_get(root, "repo_stats");
    if (stats != NULL) {
        ehem_json_get_int64(stats, "total", &info->repo_total);
        ehem_json_get_int64(stats, "deleted", &info->repo_deleted);
        ehem_json_get_int64(stats, "invalid", &info->repo_invalid);
        ehem_json_get_int64(stats, "fragmented", &info->repo_fragmented);
        ehem_json_get_int64(stats, "freeslots", &info->repo_freeslots);
    }

    /* Firmware 1.3.x: the CC-mode mask, the raw failure bits and which tests
     * run at runtime (OAS 10218-10231). */
    info->cc_mode = info->fls_raw = -1;
    ehem_json_get_int64(root, "cc_mode", &info->cc_mode);
    ehem_json_get_int64(root, "fls_raw", &info->fls_raw);
    tests = ehem_json_get(root, "selftests");
    if (tests != NULL && ehem_json_is_object(tests)) {
        info->has_selftests = true;
        ehem_json_get_bool(tests, "kat", &info->st_kat);
        ehem_json_get_bool(tests, "trng", &info->st_trng);
        ehem_json_get_bool(tests, "temp", &info->st_temp);
        ehem_json_get_bool(tests, "integrity", &info->st_integrity);
    }
    ehem_json_free(root);
    *out = info;
    return EHEM_OK;
}

void ehem_selftest_free(ehem_selftest_info *info)
{
    free(info);
}

/* -------------------------------------------------------------------------- */
/* attestation (REQ-SYS-011, REQ-SYS-018, REQ-SYS-019)                        */
/* -------------------------------------------------------------------------- */

#define ATTEST_PATH "/api/system/config/attestation"

/* The verifier `aud` of POST attestation: 1..64 printable ASCII (OAS 1.3.1
 * 10760-10767). */
#define ATTEST_AUD_MAX 64u

/* The largest pop_args value the device decodes (OAS 1.3.1 10790-10819;
 * Firmware/src/api_system.c b64_validate(66 + 4) / ML-KEM ciphertext max). */
#define ATTEST_ECDH_ARG_MAX 70u
#define ATTEST_KEM_ARG_MAX  1568u

/*
 * The shared GET attestation exchange (both forms hit the same handler, OAS
 * 1.3.1 2891-2896): GET `path` with scope system:config (decision D11 — the
 * device checks none), then the SystemAttestationGetReply (OAS 10707-10744)
 * into a fresh struct — `genuine` required, crt / csr / key optional. 409 →
 * STATE, 400 → ARG, 500 → DEVICE with a bare "atecc_N" tag kept in
 * device_payload: the device table (REQ-API-013).
 * implements: REQ-SYS-011 (the reply parse and the 1.3.1 statuses),
 *             REQ-SYS-018 (the same parse for the nonce form)
 */
static ehem_rc attestation_get(ehem_ctx *ctx, const char *path,
                               ehem_attestation_info **out)
{
    ehem_json *root = NULL;
    ehem_attestation_info *info;
    const char *s;
    ehem_rc rc;

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, path, NULL,
                                 "system:config", EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    /* genuine is always present; the material fields select the shape. */
    if (!ehem_json_get_string(root, "genuine", &s)) {
        free(info);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/config/attestation: response missing "
                             "'genuine'");
    }
    /* `csr` is standard base64 DER PKCS#10 (OAS 10719-10728) — csr_b64
     * (D17; the 1.x name csr_pem was wrong on 1.2.2 too). */
    if (!opt_str(root, "genuine", &info->genuine) ||
        !opt_str(root, "crt", &info->crt_b64) ||
        !opt_str(root, "csr", &info->csr_b64) ||
        !opt_str(root, "key", &info->key_b64)) {
        ehem_attestation_free(info);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    ehem_json_free(root);
    *out = info;
    return EHEM_OK;
}

/* implements: REQ-SYS-011 — GET /api/system/config/attestation on every
 * build (PPA, EPA since DEV-505), csr_b64, the 1.3.1 statuses. */
ehem_rc ehem_system_attestation(ehem_ctx *ctx, ehem_attestation_info **out)
{
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/config/attestation: out is NULL");
    }
    *out = NULL;
    return attestation_get(ctx, ATTEST_PATH, out);
}

/*
 * True when `genuine` is bound to the challenge sent as `enc` (enc_len
 * characters): it begins with enc followed by '.', and it is exactly four
 * non-empty dot-separated segments <nonce>.<SKID>.<TS>.<SIG> (OAS 1.3.1
 * 2897-2903).
 */
static bool genuine_is_bound(const char *genuine, const char *enc,
                             size_t enc_len)
{
    const char *p;
    size_t seg_len = 0;
    unsigned segs = 1;

    if (strncmp(genuine, enc, enc_len) != 0 || genuine[enc_len] != '.') {
        return false;
    }
    for (p = genuine; *p != '\0'; p++) {
        if (*p == '.') {
            if (seg_len == 0) {
                return false;          /* an empty segment */
            }
            segs++;
            seg_len = 0;
        } else {
            seg_len++;
        }
    }
    return segs == 4 && seg_len > 0;
}

/*
 * implements: REQ-SYS-018 — GET /api/system/config/attestation/<nonce>: the
 * 32..64-byte challenge as unpadded base64url (OAS 1.3.1 8993-9006), checked
 * locally (D8); the reply parsed as the nonce-less GET; `genuine` must be
 * bound to the sent challenge (D17), else PROTOCOL and *out NULL.
 */
ehem_rc ehem_system_attestation_nonce(ehem_ctx *ctx, const uint8_t *nonce,
                                      size_t nonce_len,
                                      ehem_attestation_info **out)
{
    /* "/api/system/config/attestation/" + at most 86 characters + NUL. */
    char path[sizeof ATTEST_PATH + 1 + 88];
    char enc[88];
    ehem_attestation_info *info = NULL;
    size_t enc_len;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/config/attestation: out is NULL");
    }
    *out = NULL;
    if (nonce == NULL || nonce_len < EHEM_ATTEST_NONCE_MIN ||
        nonce_len > EHEM_ATTEST_NONCE_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/config/attestation: the nonce must be "
                             "%d..%d bytes", EHEM_ATTEST_NONCE_MIN,
                             EHEM_ATTEST_NONCE_MAX);
    }

    enc_len = ehem_b64url_encode(nonce, nonce_len, enc, sizeof enc);
    if (enc_len == (size_t)-1) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             "system/config/attestation: nonce encoding "
                             "failed");
    }
    snprintf(path, sizeof path, ATTEST_PATH "/%s", enc);

    rc = attestation_get(ctx, path, &info);
    if (rc != EHEM_OK) {
        return rc;
    }
    if (!genuine_is_bound(info->genuine, enc, enc_len)) {
        ehem_attestation_free(info);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/config/attestation: genuine token is "
                             "not bound to the sent nonce");
    }
    *out = info;
    return EHEM_OK;
}

void ehem_attestation_free(ehem_attestation_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->crt_b64);
    free(info->csr_b64);
    free(info->key_b64);
    free(info->genuine);
    free(info);
}

void ehem_attest_params_init(ehem_attest_params *params)
{
    if (params == NULL) {
        return;
    }
    memset(params, 0, sizeof *params);
    params->abi_size = sizeof *params;
}

void ehem_attest_token_free(ehem_attest_token *token)
{
    if (token == NULL) {
        return;
    }
    free(token->jwt);
    free(token->header_json);
    free(token->payload_json);
    free(token);
}

/* True when every one of the `n` bytes at `s` is printable ASCII 0x20..0x7E
 * (OAS 1.3.1 SystemAttestationPostBody.aud; firmware isvalid_label). */
static bool attest_aud_ok(const char *s, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c > 0x7Eu) {
            return false;
        }
    }
    return true;
}

/*
 * The local refusals of ehem_system_attest (decision D8; REQ-SYS-019's list),
 * run on the caller's params copy `p` before any token or I/O. EHEM_OK or the
 * recorded EHEM_ERR_ARG.
 */
static ehem_rc attest_check(ehem_ctx *ctx, const ehem_attest_params *p)
{
    size_t aud_len;

    if (p->nonce == NULL || p->nonce_len < EHEM_ATTEST_NONCE_MIN ||
        p->nonce_len > EHEM_ATTEST_NONCE_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: the nonce must be %d..%d bytes",
                             EHEM_ATTEST_NONCE_MIN, EHEM_ATTEST_NONCE_MAX);
    }
    aud_len = (p->aud != NULL) ? strlen(p->aud) : 0;
    if (aud_len == 0 || aud_len > ATTEST_AUD_MAX ||
        !attest_aud_ok(p->aud, aud_len)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: aud must be 1..64 printable "
                             "ASCII characters (0x20..0x7E)");
    }
    if (p->kid != NULL && !ehem_proto_is_kid_hex(p->kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: kid must be exactly 32 hex "
                             "characters");
    }
    switch (p->pop) {
    case EHEM_ATTEST_POP_NONE:
        /* No pop_args are sent and pop_arg / pop_arg_len are not read
         * (REQ-SYS-019 refuses a pop_arg only with SIGNATURE). */
        break;
    case EHEM_ATTEST_POP_SIGNATURE:
        if (p->pop_arg != NULL || p->pop_arg_len != 0) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "system/attest: pop SIGNATURE takes no "
                                 "pop_arg");
        }
        break;
    case EHEM_ATTEST_POP_ECDH:
    case EHEM_ATTEST_POP_KEM:
    case EHEM_ATTEST_POP_HPKE: {
        size_t max = (p->pop == EHEM_ATTEST_POP_ECDH) ? ATTEST_ECDH_ARG_MAX
                                                      : ATTEST_KEM_ARG_MAX;
        if (p->pop_arg == NULL || p->pop_arg_len == 0 ||
            p->pop_arg_len > max) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "system/attest: pop %s needs a pop_arg of "
                                 "1..%u bytes",
                                 p->pop == EHEM_ATTEST_POP_ECDH ? "ECDH"
                                 : p->pop == EHEM_ATTEST_POP_KEM ? "KEM"
                                                                 : "HPKE",
                                 (unsigned)max);
        }
        break;
    }
    default:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: unknown pop method %d",
                             (int)p->pop);
    }
    if (p->kid == NULL &&
        (p->pop != EHEM_ATTEST_POP_NONE || p->include_metadata)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: a pop method and "
                             "include_metadata need a kid");
    }
    /* The device answers 418 to a kid over plain HTTP (OAS 1.3.1 289-296),
     * after it has seen the bearer — refused here before one is acquired
     * (REQ-NET-007 leaves this route to the binding). */
    if (p->kid != NULL && ctx->url != NULL &&
        strncmp(ctx->url, "http://", 7) == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: TLS required: the device serves "
                             "attestation with a kid only over https://");
    }
    return EHEM_OK;
}

/* Add `name`: standard base64 of `len` bytes at `bytes` to `obj`. */
static bool attest_add_b64(ehem_json *obj, const char *name,
                           const uint8_t *bytes, size_t len)
{
    size_t cap = ehem_b64_std_encoded_len(len) + 1;
    char *b64 = malloc(cap);
    bool ok;

    if (b64 == NULL) {
        return false;
    }
    ok = ehem_b64_std_encode(bytes, len, b64, cap) != (size_t)-1 &&
         ehem_json_add_string(obj, name, b64);
    free(b64);
    return ok;
}

/* The request body (OAS 1.3.1 10745-10819), members in the documented order:
 * nonce, aud, kid?, include_metadata?, pop_args?. NULL on allocation failure;
 * free with ehem_json_string_free. */
static char *attest_body(const ehem_attest_params *p)
{
    ehem_json *obj = ehem_json_new_object();
    ehem_json *pop;
    char *body = NULL;
    bool ok;

    if (obj == NULL) {
        return NULL;
    }
    ok = attest_add_b64(obj, "nonce", p->nonce, p->nonce_len) &&
         ehem_json_add_string(obj, "aud", p->aud);
    if (ok && p->kid != NULL) {
        ok = ehem_json_add_string(obj, "kid", p->kid);
    }
    if (ok && p->include_metadata) {
        ok = ehem_json_add_bool(obj, "include_metadata", true);
    }
    if (ok && p->pop != EHEM_ATTEST_POP_NONE) {
        pop = ehem_json_add_object(obj, "pop_args");
        ok = (pop != NULL);
        if (ok && p->pop != EHEM_ATTEST_POP_SIGNATURE) {
            ok = attest_add_b64(pop,
                                p->pop == EHEM_ATTEST_POP_ECDH
                                    ? "verifier_eph_pub"
                                : p->pop == EHEM_ATTEST_POP_KEM ? "ciphertext"
                                                                : "enc",
                                p->pop_arg, p->pop_arg_len);
        }
    }
    if (ok) {
        body = ehem_json_print(obj);
    }
    ehem_json_free(obj);
    return body;
}

/* True when the `n` chars at `s` are a non-empty run of the base64url
 * alphabet (no padding) of a length base64url can have — one JWS compact
 * segment (OAS 1.3.1 10821-10832). A length of 1 mod 4 encodes no whole
 * byte, so no encoder produces it (this also covers the signature segment,
 * which is never decoded). */
static bool is_b64url_segment(const char *s, size_t n)
{
    size_t i;

    if (n == 0 || n % 4 == 1) {
        return false;
    }
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

/* Decode one JWT segment to NUL-terminated text that must parse as exactly
 * one JSON object. NULL when it does not (or on allocation failure, which
 * *nomem reports). */
static char *attest_segment_json(const char *seg, size_t n, bool *nomem)
{
    char *text = malloc(n + 1);
    size_t got;
    ehem_json *probe;

    if (text == NULL) {
        *nomem = true;
        return NULL;
    }
    got = ehem_b64url_decode(seg, n, (uint8_t *)text, n);
    if (got == (size_t)-1 || memchr(text, '\0', got) != NULL) {
        free(text);
        return NULL;
    }
    text[got] = '\0';
    probe = ehem_json_parse_strict(text, got);
    if (probe == NULL || !ehem_json_is_object(probe)) {
        ehem_json_free(probe);
        free(text);
        return NULL;
    }
    ehem_json_free(probe);
    return text;
}

/*
 * The reply {"attestation":"<h>.<p>.<s>"} (OAS 1.3.1 10821-10877) into a
 * token: the JWS verbatim, its header and payload decoded and required to be
 * JSON objects; the signature is not decoded (no verification, D17).
 */
static ehem_rc attest_parse(ehem_ctx *ctx, const ehem_json *root,
                            ehem_attest_token **out)
{
    const char *jws;
    const char *d1;
    const char *d2;
    size_t n;
    bool nomem = false;
    ehem_attest_token *t;

    if (!ehem_json_get_string(root, "attestation", &jws)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/attest: reply 'attestation' missing or "
                             "not a string");
    }
    n = strlen(jws);
    d1 = strchr(jws, '.');
    d2 = (d1 != NULL) ? strchr(d1 + 1, '.') : NULL;
    if (d1 == NULL || d2 == NULL || strchr(d2 + 1, '.') != NULL ||
        !is_b64url_segment(jws, (size_t)(d1 - jws)) ||
        !is_b64url_segment(d1 + 1, (size_t)(d2 - (d1 + 1))) ||
        !is_b64url_segment(d2 + 1, (size_t)(jws + n - (d2 + 1)))) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/attest: 'attestation' is not three "
                             "base64url segments");
    }

    t = calloc(1, sizeof *t);
    if (t == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    t->header_json = attest_segment_json(jws, (size_t)(d1 - jws), &nomem);
    if (t->header_json != NULL) {
        t->payload_json = attest_segment_json(d1 + 1, (size_t)(d2 - (d1 + 1)),
                                              &nomem);
    }
    if (t->header_json == NULL || t->payload_json == NULL) {
        bool header = (t->header_json == NULL);
        ehem_attest_token_free(t);
        if (nomem) {
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL,
                                 "out of memory");
        }
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "system/attest: the JWT %s is not a base64url "
                             "JSON object", header ? "header" : "payload");
    }
    t->jwt = dup_str(jws);
    if (t->jwt == NULL) {
        ehem_attest_token_free(t);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    *out = t;
    return EHEM_OK;
}

/*
 * implements: REQ-SYS-019 — POST /api/system/config/attestation: the D8
 * pre-validation (no token, no I/O), the body per the params, the token rule
 * of D11 (any token without kid, keymgmt:use:<kid> as sent with it), the JWT
 * verbatim with its decoded header / payload (D17, no verification), the
 * statuses of REQ-API-013 with the 403 kid detail. The reply is not secret
 * (no EHEM_PROTO_SECRET): a PoP is computed on the device from the key's
 * private part and only its result is sent.
 */
ehem_rc ehem_system_attest(ehem_ctx *ctx, const ehem_attest_params *params,
                           ehem_attest_token **out)
{
    ehem_attest_params p;
    char scope[sizeof "keymgmt:use:" + EHEM_PROTO_KID_HEX_LEN];
    ehem_json *root = NULL;
    char *body;
    long status = 0;
    ehem_rc rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: out is NULL");
    }
    if (params == NULL || params->abi_size < sizeof params->abi_size) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "system/attest: params must be stamped by "
                             "ehem_attest_params_init()");
    }
    /* Read what the caller's ABI covers; fields it predates stay zero. */
    memset(&p, 0, sizeof p);
    memcpy(&p, params,
           params->abi_size < sizeof p ? params->abi_size : sizeof p);
    rc = attest_check(ctx, &p);
    if (rc != EHEM_OK) {
        return rc;
    }

    body = attest_body(&p);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (p.kid != NULL) {
        snprintf(scope, sizeof scope, "keymgmt:use:%s", p.kid);
    }
    rc = ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, ATTEST_PATH, body,
                                        p.kid != NULL ? scope
                                                      : EHEM_PROTO_SCOPE_ANY,
                                        EHEM_TLS_REQ_DEFAULT, 0, &root,
                                        &status);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* The route's own 403 (only with a kid, OAS 2851-2856; an empty
         * body) is the scope / role / initialisation rule — named; the rc
         * stays the table's. */
        if (rc == EHEM_ERR_SCOPE_DENIED && status == 403 && p.kid != NULL) {
            return ehem_ctx_fail(ctx, EHEM_ERR_SCOPE_DENIED, 403, NULL,
                                 ATTEST_PATH ": HTTP 403 (attestation with "
                                 "kid needs a bearer scoped exactly "
                                 "keymgmt:use:<kid> from a non-master "
                                 "session on an initialised device)");
        }
        return rc;   /* 400 / 418 → ARG, 409 → STATE, 500 → DEVICE */
    }
    rc = attest_parse(ctx, root, out);
    ehem_json_free(root);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* TLS recovery (REQ-SYS-013)                                                 */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_tls_recover(ehem_ctx *ctx, const char *register_url,
                         ehem_cert_install_info **out)
{
    ehem_attestation_info *att = NULL;
    ehem_json *body_obj = NULL;
    ehem_json *probe = NULL;
    ehem_json *root = NULL;
    char *body = NULL;
    char *bundle = NULL;
    char *config_body = NULL;
    const char *crt;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    if (register_url == NULL) {
        register_url = EHEM_DEFAULT_REGISTER_URL;
    }
    ehem_ctx_clear_error(ctx);

    /* 1. The device's attestation carries the `genuine` token the cloud
     * accepts as proof it is issuing for a real Encedo device. */
    rc = ehem_system_attestation(ctx, &att);
    if (rc != EHEM_OK) {
        return rc;
    }

    body_obj = ehem_json_new_object();
    if (body_obj == NULL ||
        !ehem_json_add_string(body_obj, "genuine", att->genuine)) {
        ehem_json_free(body_obj);
        ehem_attestation_free(att);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    ehem_attestation_free(att);
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* 2. Provisioning cloud: unauthenticated, absolute URL, and ALWAYS fully
     * TLS-verified (the response delivers key material — same posture as the
     * check-in relay leg). */
    rc = ehem_proto_request_raw(ctx, EHEM_HTTP_POST, register_url, body,
                                NULL, EHEM_TLS_REQ_VERIFY, &bundle);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;   /* cloud 4xx/5xx with payload, or transport failure */
    }

    /* The bundle must be a JSON object carrying at least `crt`; anything else
     * means the cloud had nothing usable for this device. The bundle is then
     * spliced VERBATIM — its `key` is encrypted to the device's secure
     * element and must reach it byte-for-byte. */
    probe = (bundle != NULL) ? ehem_json_parse(bundle, strlen(bundle)) : NULL;
    if (probe == NULL || !ehem_json_get_string(probe, "crt", &crt)) {
        ehem_json_free(probe);
        free(bundle);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             "tls-recover: the cloud delivered no usable "
                             "bundle (no JSON object with 'crt')");
    }
    ehem_json_free(probe);

    n = strlen(bundle);
    config_body = malloc(n + sizeof "{\"tls\":}" );
    if (config_body == NULL) {
        free(bundle);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    snprintf(config_body, n + sizeof "{\"tls\":}", "{\"tls\":%s}", bundle);
    free(bundle);

    /* 3. Install on the device (REQ-SYS-004 config surface). */
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/system/config",
                                 config_body, "system:config",
                                 EHEM_TLS_REQ_DEFAULT, &root);
    free(config_body);
    if (rc != EHEM_OK) {
        return rc;
    }

    if (out != NULL) {
        ehem_cert_install_info *info = calloc(1, sizeof *info);
        if (info == NULL) {
            ehem_json_free(root);
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
        ehem_json_get_bool(root, "updated", &info->updated);
        ehem_json_get_bool(root, "reboot_required", &info->reboot_required);
        *out = info;
    }
    ehem_json_free(root);
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* shutdown (REQ-SYS-008)                                                     */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_system_shutdown(ehem_ctx *ctx)
{
    char *body = NULL;
    long status = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);

    /* Same empty-200-then-close convention as reboot (OAS 1.3.1 3930-3931) —
     * but recovery from a shutdown needs a PHYSICAL power-cycle (no wake-up
     * endpoint). The device accepts system:shutdown or system:config; request
     * the narrower one. Success is a 2xx of the shutdown route's OWN reply
     * (the empty-2xx variant, a body tolerated); a token-less login 200 stays
     * the login's EHEM_ERR_PROTOCOL / 200 and keeps the token cache, as for
     * reboot.
     * implements: REQ-SYS-008 (empty-2xx success) */
    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_GET, "/api/system/shutdown",
                                    NULL, "system:shutdown",
                                    EHEM_TLS_REQ_DEFAULT, &body, &status);
    if (rc != EHEM_OK) {
        return rc;      /* 401/403/409/transport/auth layer — already recorded */
    }
    free(body);

    /* Every issued token dies with the services — as reboot. */
    ehem_auth_invalidate(ctx, NULL);
    ehem_ctx_clear_error(ctx);
    return EHEM_OK;
}

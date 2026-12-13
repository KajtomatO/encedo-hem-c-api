/*
 * proto_logger.c — bindings for the `logger` API group: the device log key
 * and its proof (key, key_challenge, key_verify), the log-file listing
 * (list), and raw log-file download (get). Listing and download are PPA-only
 * routes; on EPA builds they 404 → EHEM_ERR_NOT_FOUND, which callers treat as
 * "not available on this device".
 *
 * implements: REQ-SYS-009, REQ-SYS-020, REQ-SYS-021, REQ-API-005
 *
 * Follows the proto_system.c template: build the request → shared request
 * path (scope-based bearer, recovery, the device status table) → tolerant
 * parse into caller-owned structs. The download deliberately uses the RAW
 * request path: the body is text/plain log lines, not JSON.
 *
 * No reply of this group carries secret material — a public key, a nonce and
 * its signature, file ids, the audit log — so no request is sent with
 * EHEM_PROTO_SECRET, and the proof message ehem_logger_key_verify builds
 * (label ‖ nonce) holds no secret either (REQ-API-014, REQ-SYS-021).
 */
#include "ehem/logger.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "context.h"
#include "crypto_shim.h"     /* ehem_ed25519_verify — the logger-key proof */
#include "ejwt.h"            /* ehem_b64_std_decode — key/nonce/signature */
#include "json.h"
#include "proto_common.h"
#include "transport.h"

#define LOGGER_SCOPE "logger:get"

/* The proof label's length in the signed message (no terminator). */
#define PROOF_LABEL_LEN (sizeof EHEM_LOGGER_KEY_PROOF_LABEL - 1u)

/* Largest offset / limit path segment the device takes (OAS 1.3.1
 * LoggerOffset / LoggerLimit, 9064-9076): 400 above it. */
#define LOGGER_LIST_ARG_MAX 999999999u

/* A file id: exactly 8 hex digits, either case (OAS LoggerFileId). */
#define LOGGER_FILE_ID_LEN 8u

/* True when `s` is exactly LOGGER_FILE_ID_LEN hex digits. */
static bool is_file_id(const char *s)
{
    size_t i;

    for (i = 0; i < LOGGER_FILE_ID_LEN; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            return false;            /* also the terminator of a short id */
        }
    }
    return s[LOGGER_FILE_ID_LEN] == '\0';
}

/* -------------------------------------------------------------------------- */
/* key                                                                        */
/* -------------------------------------------------------------------------- */

/* Decode obj[key] as std base64 into exactly `want` bytes. */
static bool decode_fixed_b64(const ehem_json *obj, const char *key,
                             uint8_t *dst, size_t want)
{
    const char *s;
    uint8_t buf[128];
    size_t n;

    if (!ehem_json_get_string(obj, key, &s)) {
        return false;
    }
    n = ehem_b64_std_decode(s, strlen(s), buf, sizeof buf);
    if (n != want) {
        return false;
    }
    memcpy(dst, buf, want);
    return true;
}

ehem_rc ehem_logger_key(ehem_ctx *ctx, ehem_logger_key_info **out)
{
    ehem_json *root = NULL;
    ehem_logger_key_info *info;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before the argument check (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/key: out is NULL");
    }
    *out = NULL;

    /* 409 (not initialised / busy) → STATE, 403 → SCOPE_DENIED: the device
     * table (REQ-API-013). */
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, "/api/logger/key",
                                 NULL, LOGGER_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    if (rc != EHEM_OK) {
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    /* Strict sizes: a signing key that is not 32/32/64 bytes is unusable.
     * The plain route's nonce is the device's own 32-byte nonce. */
    if (!decode_fixed_b64(root, "key", info->key, EHEM_LOGGER_KEY_SIZE) ||
        !decode_fixed_b64(root, "nonce", info->nonce, EHEM_LOGGER_NONCE_SIZE) ||
        !decode_fixed_b64(root, "nonce_signed", info->nonce_signed,
                          EHEM_LOGGER_SIG_SIZE)) {
        free(info);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "logger/key: key/nonce/nonce_signed must base64-"
                             "decode to 32/32/64 bytes");
    }
    info->nonce_len = EHEM_LOGGER_NONCE_SIZE;
    ehem_json_free(root);
    *out = info;
    return EHEM_OK;
}

/* The caller challenge of GET /api/logger/key/{nonce}: 32..64 bytes (OAS
 * 1.3.1 LoggerKeyNonce, 9050-9062; api_logger.c:392-401). */
#define LOGGER_CHALLENGE_MIN 32u

/*
 * implements: REQ-SYS-020 — GET /api/logger/key/<challenge>: the 32..64-byte
 * challenge as unpadded base64url (checked locally, D8), key / nonce_signed
 * decoded as for ehem_logger_key, and the echoed `nonce` (standard base64)
 * required to be exactly the challenge (D17); the signature is
 * ehem_logger_key_verify's (REQ-SYS-021).
 */
ehem_rc ehem_logger_key_challenge(ehem_ctx *ctx, const uint8_t *challenge,
                                  size_t len, ehem_logger_key_info **out)
{
    /* "/api/logger/key/" + at most 86 characters + NUL. */
    char path[sizeof "/api/logger/key/" + 88];
    char enc[88];
    uint8_t echo[128];
    ehem_json *root = NULL;
    ehem_logger_key_info *info;
    const char *s;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/key: out is NULL");
    }
    *out = NULL;
    if (challenge == NULL || len < LOGGER_CHALLENGE_MIN ||
        len > EHEM_LOGGER_NONCE_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/key: the challenge must be %u..%d bytes",
                             LOGGER_CHALLENGE_MIN, EHEM_LOGGER_NONCE_MAX);
    }
    if (ehem_b64url_encode(challenge, len, enc, sizeof enc) == (size_t)-1) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, NULL,
                             "logger/key: challenge encoding failed");
    }
    snprintf(path, sizeof path, "/api/logger/key/%s", enc);

    /* 409 → STATE, 403 → SCOPE_DENIED, 400 → ARG, 500 → DEVICE: the device
     * table (REQ-API-013). */
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, path, NULL, LOGGER_SCOPE,
                                 EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        return rc;
    }

    info = calloc(1, sizeof *info);
    if (info == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!decode_fixed_b64(root, "key", info->key, EHEM_LOGGER_KEY_SIZE) ||
        !decode_fixed_b64(root, "nonce_signed", info->nonce_signed,
                          EHEM_LOGGER_SIG_SIZE)) {
        free(info);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "logger/key: key/nonce_signed must base64-decode "
                             "to 32/64 bytes");
    }
    /* The echo (standard base64, OAS 8057) must be the challenge itself: a
     * proof over any other nonce would say nothing about this challenge. */
    n = ehem_json_get_string(root, "nonce", &s)
            ? ehem_b64_std_decode(s, strlen(s), echo, sizeof echo)
            : (size_t)-1;
    if (n != len || memcmp(echo, challenge, len) != 0) {
        free(info);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "logger/key: echoed nonce differs from the "
                             "challenge");
    }
    memcpy(info->nonce, challenge, len);
    info->nonce_len = len;
    ehem_json_free(root);
    *out = info;
    return EHEM_OK;
}

void ehem_logger_key_free(ehem_logger_key_info *info)
{
    free(info);
}

/*
 * The logger-key proof, checked locally: Ed25519 by `key` over
 * EHEM_LOGGER_KEY_PROOF_LABEL ‖ nonce[0 .. nonce_len) (firmware 1.3.1,
 * api_logger.c:333, 441-443; OAS 8000-8003). A verification that ran and
 * said "not valid" is EHEM_ERR_VERIFY_FAILED with http_status 0 (decision
 * D2); a backend that could not run it keeps the shim's own code.
 * implements: REQ-SYS-021
 */
ehem_rc ehem_logger_key_verify(ehem_ctx *ctx, const ehem_logger_key_info *info)
{
    uint8_t msg[PROOF_LABEL_LEN + EHEM_LOGGER_NONCE_MAX];
    int valid = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (info == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/key_verify: info is NULL");
    }
    if (info->nonce_len == 0 || info->nonce_len > EHEM_LOGGER_NONCE_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/key_verify: nonce_len must be 1..%d",
                             EHEM_LOGGER_NONCE_MAX);
    }

    memcpy(msg, EHEM_LOGGER_KEY_PROOF_LABEL, PROOF_LABEL_LEN);
    memcpy(msg + PROOF_LABEL_LEN, info->nonce, info->nonce_len);
    rc = ehem_ed25519_verify(info->key, msg, PROOF_LABEL_LEN + info->nonce_len,
                             info->nonce_signed, EHEM_LOGGER_SIG_SIZE, &valid);
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, rc, 0, NULL,
                             "logger/key_verify: the crypto backend could not "
                             "run the Ed25519 check (%s)", ehem_rc_str(rc));
    }
    if (!valid) {
        return ehem_ctx_fail(ctx, EHEM_ERR_VERIFY_FAILED, 0, NULL,
                             "logger key proof does not verify");
    }
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* list                                                                       */
/* -------------------------------------------------------------------------- */

/* Optional file-id member `key` of `root` into *dst: absent → NULL; present
 * → a string of exactly 8 hex digits (OAS LoggerListReply 12809-12844), else
 * EHEM_ERR_PROTOCOL. Returns EHEM_OK or the failure rc (caller cleans up). */
static ehem_rc opt_file_id(ehem_ctx *ctx, const ehem_json *root,
                           const char *key, char **dst)
{
    const char *s;

    *dst = NULL;
    if (!ehem_json_has(root, key)) {
        return EHEM_OK;
    }
    if (!ehem_json_get_string(root, key, &s) || !is_file_id(s)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "logger/list: '%s' is not an 8-hex-digit file id",
                             key);
    }
    *dst = malloc(LOGGER_FILE_ID_LEN + 1u);
    if (*dst == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    memcpy(*dst, s, LOGGER_FILE_ID_LEN + 1u);
    return EHEM_OK;
}

ehem_rc ehem_logger_list(ehem_ctx *ctx, size_t offset, size_t limit,
                         ehem_logger_page **out)
{
    char path[64];
    ehem_json *root = NULL;
    const ehem_json *ids;
    ehem_logger_page *page;
    size_t n;
    size_t i;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/list: out is NULL");
    }
    *out = NULL;
    /* The device's own bound (its 400) checked first, nothing sent. */
    if (offset > LOGGER_LIST_ARG_MAX || limit > LOGGER_LIST_ARG_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/list: offset and limit must be at most "
                             "999999999");
    }

    /* limit 0: the device default (up to 128 ids) — no limit segment; a
     * limit over 128 is sent as given, the device caps it (OAS 8189-8227). */
    if (limit == 0) {
        snprintf(path, sizeof path, "/api/logger/list/%lu",
                 (unsigned long)offset);
    } else {
        snprintf(path, sizeof path, "/api/logger/list/%lu/%lu",
                 (unsigned long)offset, (unsigned long)limit);
    }
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, path, NULL, LOGGER_SCOPE,
                                 EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        return rc;   /* 400 → ARG; EPA / listing-failure 404 → NOT_FOUND;
                      * 409 → STATE (the device table) */
    }

    page = calloc(1, sizeof *page);
    if (page == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    ehem_json_get_int64(root, "total", &page->total);
    page->offset = -1;
    page->listed = -1;
    ehem_json_get_int64(root, "offset", &page->offset);
    ehem_json_get_int64(root, "listed", &page->listed);
    rc = opt_file_id(ctx, root, "oldest", &page->oldest);
    if (rc == EHEM_OK) {
        rc = opt_file_id(ctx, root, "newest", &page->newest);
    }
    if (rc == EHEM_OK) {
        rc = opt_file_id(ctx, root, "current", &page->current);
    }
    if (rc != EHEM_OK) {
        ehem_logger_page_free(page);
        ehem_json_free(root);
        return rc;
    }

    ids = ehem_json_get(root, "id");
    n = ehem_json_is_array(ids) ? ehem_json_array_size(ids) : 0;
    if (n > 0) {
        page->ids = calloc(n, sizeof *page->ids);
        if (page->ids == NULL) {
            goto oom;
        }
        for (i = 0; i < n; i++) {
            const char *s = NULL;
            if (!ehem_json_as_string(ehem_json_array_get(ids, i), &s)) {
                page->count = i;
                ehem_logger_page_free(page);
                ehem_json_free(root);
                return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                     "logger/list: 'id' element %u is not a "
                                     "string", (unsigned)i);
            }
            page->ids[i] = malloc(strlen(s) + 1);
            if (page->ids[i] == NULL) {
                page->count = i;
                goto oom;
            }
            memcpy(page->ids[i], s, strlen(s) + 1);
        }
        page->count = n;
    }
    ehem_json_free(root);
    *out = page;
    return EHEM_OK;

oom:
    ehem_logger_page_free(page);
    ehem_json_free(root);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

void ehem_logger_page_free(ehem_logger_page *page)
{
    size_t i;
    if (page == NULL) {
        return;
    }
    for (i = 0; i < page->count; i++) {
        free(page->ids[i]);
    }
    free(page->ids);
    free(page->oldest);
    free(page->newest);
    free(page->current);
    free(page);
}

/* -------------------------------------------------------------------------- */
/* get (raw download)                                                         */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_logger_get(ehem_ctx *ctx, const char *id,
                        uint8_t **data, size_t *len)
{
    char path[32];
    char *body = NULL;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (data != NULL) {
        *data = NULL;
    }
    if (len != NULL) {
        *len = 0;
    }
    ehem_ctx_clear_error(ctx);
    if (id == NULL || data == NULL || len == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/get: id, data and len are required");
    }
    /* Exactly 8 hex digits (OAS LoggerFileId; the device's 400 otherwise,
     * OAS 8325) — which also keeps "list", separators and any other path
     * shape off the wire. */
    if (!is_file_id(id)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "logger/get: id must be exactly 8 hex digits");
    }

    snprintf(path, sizeof path, "/api/logger/%s", id);
    /* RAW path: the body is text/plain log lines, not JSON. The transport
     * NUL-terminates the buffer. */
    rc = ehem_proto_request_raw(ctx, EHEM_HTTP_GET, path, NULL, LOGGER_SCOPE,
                                EHEM_TLS_REQ_DEFAULT, &body);
    if (rc != EHEM_OK) {
        /* The route's own 409 is mostly the open file of the current session
         * (DEV-438, was 406 FR_LOCKED; OAS 8329) — named in the detail; the
         * rc stays the table's STATE. A 409 of the login is left as is (it
         * names the login's path, so ehem_proto_device_answered says no).
         * implements: REQ-SYS-009 (the open-file 409) */
        if (rc == EHEM_ERR_STATE &&
            ehem_proto_device_answered(ctx, path, 409)) {
            return ehem_ctx_fail(ctx, EHEM_ERR_STATE, 409, NULL,
                                 "%s: HTTP 409 (log file in use by the current "
                                 "session, or the device is not initialised / "
                                 "busy)", path);
        }
        return rc;   /* 400 → ARG; 404 → NOT_FOUND (the device table) */
    }
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "logger/get: empty body");
    }
    *data = (uint8_t *)body;
    *len = strlen(body);
    return EHEM_OK;
}

void ehem_logger_file_free(uint8_t *data)
{
    free(data);
}

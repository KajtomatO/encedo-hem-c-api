/*
 * proto_crypto.c — bindings for the `crypto` API group: exdsa signing (M4),
 * exdsa verification, ECDH, HMAC, the AES / ChaCha20-Poly1305 cipher (M6;
 * firmware 1.3.1 form M14), ML-KEM, X-Wing and ML-DSA (M6; 1.3.1 form and
 * X-Wing M14), the KDF, HOTP / TOTP and the ECDH HKDF derivations (M14).
 *
 * implements: REQ-OPS-001, REQ-OPS-003, REQ-OPS-004, REQ-OPS-005, REQ-OPS-009,
 *             REQ-OPS-006, REQ-OPS-007, REQ-OPS-008, REQ-OPS-011,
 *             REQ-OPS-012, REQ-OPS-013, REQ-OPS-014,
 *             REQ-API-014 (the secret-bearing bindings below: ecdh, ecdh
 *             hkdf, hmac, encrypt / decrypt, wrap / unwrap, ML-KEM and X-Wing
 *             encaps / decaps, random, kdf, otp generate / verify — their
 *             request bodies built, printed and released through the secret JSON
 *             helpers and / or their replies requested with
 *             EHEM_PROTO_SECRET and freed with ehem_json_free_secret)
 *
 * Follows the proto_keymgmt.c template: pre-validate → build the JSON body →
 * send through the shared request path (proto_common — per-KID bearer,
 * REQ-NET-005 recovery, HTTP→rc mapping) → decode the response into a
 * caller-owned struct. The signature bytes are returned exactly as the
 * device produced them (raw r || s for ECDSA, raw RFC 8032 bytes for EdDSA —
 * REQ-OPS-001).
 */
#include "ehem/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "context.h"
#include "crypto_shim.h"     /* ehem_zeroize for secret-bearing outputs */
#include "ejwt.h"            /* ehem_b64_std_encode/decode */
#include "json.h"
#include "proto_common.h"
#include "transport.h"

/* Base64-encode `raw` into a fresh NUL-terminated string (caller frees — with
 * b64_free_secret when `raw` is secret), or NULL on allocation failure. */
static char *b64_dup(const uint8_t *raw, size_t raw_len)
{
    size_t enc = ehem_b64_std_encoded_len(raw_len);
    char *s = malloc(enc + 1);
    if (s != NULL && ehem_b64_std_encode(raw, raw_len, s, enc + 1) == (size_t)-1) {
        ehem_zeroize(s, enc + 1);
        free(s);
        s = NULL;
    }
    return s;
}

/* Release a b64_dup string that encodes secret bytes (a plaintext, key
 * material, a message to MAC): zeroized first (REQ-API-014). NULL-safe. */
static void b64_free_secret(char *s)
{
    if (s != NULL) {
        ehem_zeroize(s, strlen(s));
        free(s);
    }
}

/*
 * Validate the ext_kid/pubkey peer-selection arguments shared by the ECDH-
 * capable endpoints (ecdh; hmac and cipher in their derived modes). Exactly
 * one peer must be given — except when `allow_none` (hmac/cipher direct
 * mode). Returns EHEM_OK or fails the context with EHEM_ERR_ARG.
 */
static ehem_rc check_peer_args(ehem_ctx *ctx, const char *what,
                               const char *ext_kid,
                               const uint8_t *pubkey, size_t pubkey_len,
                               int allow_none)
{
    int have_ext = (ext_kid != NULL);
    int have_pub = (pubkey != NULL || pubkey_len != 0);

    if (have_ext && have_pub) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: give either ext_kid or pubkey, not both",
                             what);
    }
    if (!have_ext && !have_pub && !allow_none) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: a peer is required (ext_kid or pubkey)",
                             what);
    }
    if (have_ext && !ehem_proto_is_kid_hex(ext_kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: ext_kid must be exactly 32 hex chars", what);
    }
    if (have_pub &&
        (pubkey == NULL || pubkey_len < 1 ||
         pubkey_len > EHEM_ECDH_PUBKEY_MAX)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: pubkey must be 1..%d bytes", what,
                             EHEM_ECDH_PUBKEY_MAX);
    }
    return EHEM_OK;
}

/*
 * The result of the three verify endpoints (exdsa, hmac, pqc/mldsa), read
 * the same way by each binding. Firmware 1.3.1 answers every completed
 * verification with 200 and {"verified": true|false} — "clients must read
 * the field" (OAS 339; firmware verify_reply, api_crypto.c:169-173). Fail
 * closed: only a JSON boolean `true` is EHEM_OK; `false` is
 * EHEM_ERR_VERIFY_FAILED with http_status 200 and "<path>: <detail>"; a
 * missing, null or non-boolean `verified` (ehem_json_get_bool is strict:
 * 1 and "true" are refused), a `verified` that occurs more than once, a
 * body that is not exactly one JSON object (trailing data included — the
 * strict parse, unlike ehem_proto_request_json's) and an empty 200 are
 * EHEM_ERR_PROTOCOL. A non-2xx status arrives already mapped by the device
 * table (REQ-API-013: 400 ARG, 403 SCOPE_DENIED, 404 NOT_FOUND, 409 STATE,
 * …), never remapped here. Takes ownership of `body`.
 *
 * implements: REQ-OPS-003, REQ-OPS-005, REQ-OPS-008 (the `verified` contract)
 */
static ehem_rc verify_result(ehem_ctx *ctx, const char *path,
                             const char *scope, char *body,
                             const char *detail)
{
    char *resp = NULL;
    ehem_json *root;
    bool verified = false;
    ehem_rc rc;

    rc = ehem_proto_request_raw(ctx, EHEM_HTTP_POST, path, body, scope,
                                EHEM_TLS_REQ_DEFAULT, &resp);
    /* The hmac/verify body carries the message (REQ-API-014); the others are
     * wiped too — the same call either way. */
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return rc;   /* empty 200 → PROTOCOL / 200; non-2xx → the table */
    }

    /* Exactly one JSON object: `{"verified":true}garbage` or two documents
     * must not read as the first one. Same detail and http_status 0 as the
     * shared JSON path. */
    root = ehem_json_parse_strict(resp, strlen(resp));
    if (root == NULL || !ehem_json_is_object(root)) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, resp, "%s: %s", path,
                           (root == NULL) ? "malformed JSON response"
                                          : "response is not a JSON object");
        ehem_json_free(root);   /* NULL-safe */
        free(resp);
        return rc;
    }

    /* The getter reads the FIRST of duplicate members — two `verified`
     * members are no answer (fail closed, whatever their order). */
    if (ehem_json_key_count(root, "verified") > 1) {
        ehem_json_free(root);
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, resp,
                           "%s: response has more than one 'verified'", path);
        free(resp);
        return rc;
    }
    if (!ehem_json_get_bool(root, "verified", &verified)) {
        ehem_json_free(root);
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, resp,
                           "%s: response has no boolean 'verified'", path);
        free(resp);
        return rc;
    }
    ehem_json_free(root);
    free(resp);

    if (!verified) {
        return ehem_ctx_fail(ctx, EHEM_ERR_VERIFY_FAILED, 200, NULL,
                             "%s: %s", path, detail);
    }
    return EHEM_OK;
}

/* Add the optional peer fields to a request body (NULLs skip cleanly). */
static bool add_peer_fields(ehem_json *body_obj, const char *ext_kid,
                            const uint8_t *pubkey, size_t pubkey_len)
{
    if (ext_kid != NULL && !ehem_json_add_string(body_obj, "ext_kid", ext_kid)) {
        return false;
    }
    if (pubkey != NULL && pubkey_len > 0) {
        char *b64 = b64_dup(pubkey, pubkey_len);
        bool ok = (b64 != NULL) &&
                  ehem_json_add_string(body_obj, "pubkey", b64);
        free(b64);
        if (!ok) {
            return false;
        }
    }
    return true;
}

/*
 * implements: REQ-OPS-001 — exdsa/sign: {kid, msg, alg[, ctx][, det:true]};
 * the returned bytes are the device's (ECDSA raw r || s of 2 x the curve
 * size, EdDSA raw); `flags` EHEM_SIGN_DETERMINISTIC → det:true, any other
 * bit → EHEM_ERR_ARG; `alg` verbatim (the prehashed "ECDSA" included — its
 * digest length is the device's 400, no client check).
 */
ehem_rc ehem_sign(ehem_ctx *ctx, const char *kid, const char *alg,
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *sig_ctx, size_t sig_ctx_len,
                  unsigned flags, ehem_signature **out)
{
    char scope[64];
    char *field = NULL;
    char *body;
    ehem_json *body_obj;
    ehem_json *root = NULL;
    ehem_signature *result;
    const char *sign_b64;
    size_t b64_len;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    /* Cleared before every other check, so a refusal never shows the
     * previous call's detail (REQ-API-004). */
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || alg == NULL || msg == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/sign: kid, alg, msg and out are "
                             "required");
    }

    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/sign: kid must be exactly 32 hex chars");
    }
    if (alg[0] == '\0') {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/sign: alg must be non-empty");
    }
    if (msg_len < 1 || msg_len > EHEM_SIGN_MSG_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/sign: msg must be 1..%d bytes "
                             "(the device rejects an empty message)",
                             EHEM_SIGN_MSG_MAX);
    }
    if ((sig_ctx == NULL && sig_ctx_len != 0) ||
        sig_ctx_len > EHEM_SIGN_SIG_CTX_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/sign: sig_ctx must be at most %d bytes",
                             EHEM_SIGN_SIG_CTX_MAX);
    }
    if ((flags & ~EHEM_SIGN_DETERMINISTIC) != 0u) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/sign: unknown flags bit (only "
                             "EHEM_SIGN_DETERMINISTIC is defined)");
    }

    /* Body {kid,msg(b64),alg[,ctx(b64)][,det:true]} in the doc's field order;
     * with flags 0 there is no `det`, so the body is the 1.x one. */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_add_string(body_obj, "kid", kid)) {
        goto oom_obj;
    }
    if ((field = b64_dup(msg, msg_len)) == NULL ||
        !ehem_json_add_string(body_obj, "msg", field)) {
        goto oom_obj;
    }
    free(field);
    field = NULL;
    if (!ehem_json_add_string(body_obj, "alg", alg)) {
        goto oom_obj;
    }
    if (sig_ctx != NULL && sig_ctx_len > 0) {
        if ((field = b64_dup(sig_ctx, sig_ctx_len)) == NULL ||
            !ehem_json_add_string(body_obj, "ctx", field)) {
            goto oom_obj;
        }
        free(field);
        field = NULL;
    }
    /* RFC 6979 nonce (OAS 11936-11941); the device ignores it for EdDSA. */
    if ((flags & EHEM_SIGN_DETERMINISTIC) != 0u &&
        !ehem_json_add_bool(body_obj, "det", true)) {
        goto oom_obj;
    }

    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Exact per-key scope — shared with ehem_key_get's cache entry
     * (REQ-OPS-001; firmware strcmp, no prefix acceptance). */
    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/crypto/exdsa/sign",
                                 body, scope, EHEM_TLS_REQ_DEFAULT, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;   /* the device table: 400 ARG, 403 SCOPE_DENIED, 404
                      * NOT_FOUND, 406 DEVICE, 409 STATE (REQ-API-013) */
    }

    if (!ehem_json_get_string(root, "sign", &sign_b64) ||
        sign_b64[0] == '\0') {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/sign: response missing 'sign'");
    }

    result = calloc(1, sizeof *result);
    b64_len = strlen(sign_b64);
    if (result != NULL) {
        result->sig = malloc(b64_len);   /* decoded ≤ encoded */
    }
    if (result == NULL || result->sig == NULL) {
        ehem_signature_free(result);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(sign_b64, b64_len, result->sig, b64_len);
    ehem_json_free(root);
    if (n == (size_t)-1 || n == 0) {
        ehem_signature_free(result);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/sign: 'sign' is not valid base64");
    }
    result->sig_len = n;

    *out = result;
    return EHEM_OK;

oom_obj:
    free(field);
    ehem_json_free(body_obj);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

void ehem_signature_free(ehem_signature *sig)
{
    if (sig == NULL) {
        return;
    }
    free(sig->sig);
    free(sig);
}

/*
 * implements: REQ-OPS-003 — exdsa/verify: EHEM_OK only for
 * {"verified": true}, EHEM_ERR_VERIFY_FAILED for false, EHEM_ERR_PROTOCOL
 * for any other 200 reply (verify_result above). The signature is sent as
 * given: ECDSA raw r || s of exactly 2 x the curve size (the form ehem_sign
 * returns; another length, DER included, is the device's 400 — the SDK does
 * not know the curve of `kid`), EdDSA raw; the prehashed "ECDSA" alg and
 * its digest pass through verbatim like every alg.
 */
ehem_rc ehem_verify(ehem_ctx *ctx, const char *kid, const char *alg,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig_ctx, size_t sig_ctx_len,
                    const uint8_t *sig, size_t sig_len)
{
    char scope[64];
    char *field = NULL;
    char *body;
    ehem_json *body_obj;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || alg == NULL || msg == NULL || sig == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/verify: kid, alg, msg and sig are "
                             "required");
    }

    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/verify: kid must be exactly 32 hex chars");
    }
    if (alg[0] == '\0') {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/verify: alg must be non-empty");
    }
    if (msg_len < 1 || msg_len > EHEM_SIGN_MSG_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/verify: msg must be 1..%d bytes",
                             EHEM_SIGN_MSG_MAX);
    }
    if (sig_len < 1 || sig_len > EHEM_VERIFY_SIG_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/verify: sig must be 1..%d bytes",
                             EHEM_VERIFY_SIG_MAX);
    }
    if ((sig_ctx == NULL && sig_ctx_len != 0) ||
        sig_ctx_len > EHEM_SIGN_SIG_CTX_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/verify: sig_ctx must be at most %d bytes",
                             EHEM_SIGN_SIG_CTX_MAX);
    }

    /* Body {kid,msg(b64),sign(b64),alg[,ctx(b64)]} in the doc's field order. */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_add_string(body_obj, "kid", kid)) {
        goto oom_obj;
    }
    if ((field = b64_dup(msg, msg_len)) == NULL ||
        !ehem_json_add_string(body_obj, "msg", field)) {
        goto oom_obj;
    }
    free(field);
    field = NULL;
    if ((field = b64_dup(sig, sig_len)) == NULL ||
        !ehem_json_add_string(body_obj, "sign", field)) {
        goto oom_obj;
    }
    free(field);
    field = NULL;
    if (!ehem_json_add_string(body_obj, "alg", alg)) {
        goto oom_obj;
    }
    if (sig_ctx != NULL && sig_ctx_len > 0) {
        if ((field = b64_dup(sig_ctx, sig_ctx_len)) == NULL ||
            !ehem_json_add_string(body_obj, "ctx", field)) {
            goto oom_obj;
        }
        free(field);
        field = NULL;
    }

    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* Same exact per-KID scope as ehem_sign (shared cached token). A wrong
     * EdDSA length is the device's verified:false; 400 / 404 / 409 come
     * from the device table (REQ-OPS-003, REQ-API-013). */
    return verify_result(ctx, "/api/crypto/exdsa/verify", scope, body,
                         "signature not valid");

oom_obj:
    free(field);
    ehem_json_free(body_obj);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

/* The raw-secret rule of POST /api/crypto/ecdh without `alg` (OAS 380-384,
 * 6590-6599, 6699-6703; firmware api_crypto.c:2919-2924): Z only with the
 * device policy raw_ecdh_enabled or an ECDH_RAW key, else 403 after the
 * agreement. The detail the SDK adds to that 403 (decision D15). */
#define ECDH_RAW_HINT "raw ECDH needs device policy raw_ecdh_enabled or a " \
                      "key created with mode ECDH_RAW"

/* The prefix of the ECDH HKDF algs, which only ehem_ecdh_hkdf sends. */
#define ECDH_HKDF_ALG_PREFIX     "HKDF-"
#define ECDH_HKDF_ALG_PREFIX_LEN 5

/*
 * implements: REQ-OPS-004 — crypto/ecdh, raw Z or its digest: the
 * pre-validation (an HKDF-* alg refused, no I/O — D15, D8), the body
 * {kid, ext_kid | pubkey[, alg]}, the reply `ecdh` decoded at whatever
 * length the device returns (firmware 1.3.x: the full Z, 32 / 48 / 66 / 56
 * bytes), the device table untouched (REQ-API-013: 400 ARG, 404 NOT_FOUND,
 * 406 DEVICE, 409 STATE) and, on the route's own 403 to a request without
 * `alg`, the raw-secret hint added to the detail with rc and http_status
 * unchanged. The reply is secret (REQ-API-014).
 */
ehem_rc ehem_ecdh(ehem_ctx *ctx, const char *kid,
                  const char *ext_kid,
                  const uint8_t *pubkey, size_t pubkey_len,
                  const char *alg,
                  ehem_ecdh_secret **out)
{
    char scope[64];
    char *body;
    ehem_json *body_obj;
    ehem_json *root = NULL;
    ehem_ecdh_secret *result;
    const char *ecdh_b64;
    size_t b64_len;
    size_t n;
    long status = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/ecdh: kid and out are required");
    }

    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/ecdh: kid must be exactly 32 hex chars");
    }
    rc = check_peer_args(ctx, "crypto/ecdh", ext_kid, pubkey, pubkey_len, 0);
    if (rc != EHEM_OK) {
        return rc;
    }
    if (alg != NULL && alg[0] == '\0') {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/ecdh: alg must be non-empty when given");
    }
    /* This call sends no HKDF inputs, and the device would not read any
     * without an HKDF alg (OAS 6626-6630): the HKDF algs have their own
     * binding (REQ-OPS-013, D15). */
    if (alg != NULL &&
        strncmp(alg, ECDH_HKDF_ALG_PREFIX, ECDH_HKDF_ALG_PREFIX_LEN) == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/ecdh: an HKDF-* alg derives through "
                             "ehem_ecdh_hkdf (this call sends no HKDF "
                             "inputs)");
    }

    /* Body {kid[,ext_kid|pubkey][,alg]} in the doc's field order. */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_add_string(body_obj, "kid", kid) ||
        !add_peer_fields(body_obj, ext_kid, pubkey, pubkey_len) ||
        (alg != NULL && !ehem_json_add_string(body_obj, "alg", alg))) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* The reply is the shared secret (REQ-API-014); the body {kid, peer} is
     * public. */
    rc = ehem_proto_request_json_status(ctx, EHEM_HTTP_POST,
                                        "/api/crypto/ecdh", body, scope,
                                        EHEM_TLS_REQ_DEFAULT,
                                        EHEM_PROTO_SECRET, &root, &status);
    ehem_json_string_free(body);
    if (rc == EHEM_ERR_SCOPE_DENIED && status == 403 && alg == NULL) {
        /* The route's own 403 to a raw request: a scope / role failure or
         * the raw-secret rule — the device does not say which, so the hint
         * is added to the table's detail; rc and http_status stay. Copied
         * out first: ehem_ctx_fail writes the buffer it lives in. */
        char prev[EHEM_ERR_MSG_MAX];
        snprintf(prev, sizeof prev, "%s", ehem_last_error(ctx)->message);
        return ehem_ctx_fail(ctx, EHEM_ERR_SCOPE_DENIED, 403, NULL, "%s; %s",
                             prev, ECDH_RAW_HINT);
    }
    if (rc != EHEM_OK) {
        return rc;   /* the device table; no device_payload (secret reply) */
    }

    if (!ehem_json_get_string(root, "ecdh", &ecdh_b64) || ecdh_b64[0] == '\0') {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/ecdh: response missing 'ecdh'");
    }

    result = calloc(1, sizeof *result);
    b64_len = strlen(ecdh_b64);
    if (result != NULL) {
        result->secret = malloc(b64_len);   /* decoded ≤ encoded */
    }
    if (result == NULL || result->secret == NULL) {
        ehem_ecdh_secret_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(ecdh_b64, b64_len, result->secret, b64_len);
    ehem_json_free_secret(root);
    if (n == (size_t)-1 || n == 0) {
        ehem_zeroize(result->secret, b64_len);   /* partial decode residue */
        ehem_ecdh_secret_free(result);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/ecdh: 'ecdh' is not valid base64");
    }
    result->secret_len = n;

    *out = result;
    return EHEM_OK;
}

void ehem_ecdh_secret_free(ehem_ecdh_secret *s)
{
    if (s == NULL) {
        return;
    }
    if (s->secret != NULL) {
        /* The response carried key material — scrub before releasing
         * (ARCHITECTURE §4; the reply body and tree holding the base64 copy
         * were wiped by the secret request path, REQ-API-014). */
        ehem_zeroize(s->secret, s->secret_len);
        free(s->secret);
    }
    free(s);
}

/*
 * Shared pre-validation + body construction for the two hmac endpoints.
 * `mac` NULL → hash body {kid,msg[,alg][,peer]}; non-NULL → verify body
 * {kid,msg,mac[,alg][,peer]}. On failure the context error is recorded and
 * NULL is returned.
 */
static char *hmac_build(ehem_ctx *ctx, const char *what,
                        const char *kid, const char *alg,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *mac, size_t mac_len,
                        const char *ext_kid,
                        const uint8_t *pubkey, size_t pubkey_len,
                        ehem_rc *rc_out)
{
    char *field = NULL;
    char *body;
    ehem_json *body_obj;
    int derived = (ext_kid != NULL || pubkey != NULL || pubkey_len != 0);

    *rc_out = EHEM_ERR_ARG;

    if (!ehem_proto_is_kid_hex(kid)) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: kid must be exactly 32 hex chars", what);
        return NULL;
    }
    if (msg_len < 1 || msg_len > EHEM_SIGN_MSG_MAX) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: msg must be 1..%d bytes", what, EHEM_SIGN_MSG_MAX);
        return NULL;
    }
    if (mac != NULL && (mac_len < 1 || mac_len > EHEM_HMAC_MAC_MAX)) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: mac must be 1..%d bytes", what, EHEM_HMAC_MAC_MAX);
        return NULL;
    }
    if (check_peer_args(ctx, what, ext_kid, pubkey, pubkey_len, 1) != EHEM_OK) {
        return NULL;
    }
    if (alg == NULL && derived) {
        /* The ECDH-derived flow needs `alg` (it selects the hash): without
         * it hmac/hash answers 406 and hmac/verify {"verified": false}
         * (OAS 5348-5351, 5491-5494) — a missing argument must not read as
         * a MAC mismatch, so catch it client-side (REQ-OPS-005). */
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: alg is required in the ECDH-derived flow", what);
        return NULL;
    }
    if (alg != NULL && alg[0] == '\0') {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: alg must be non-empty when given", what);
        return NULL;
    }

    *rc_out = EHEM_ERR_NOMEM;
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    if (!ehem_json_add_string(body_obj, "kid", kid)) {
        goto oom;
    }
    /* The message (and the MAC) is the caller's data: every copy goes
     * through the secret helpers (REQ-API-014). */
    if ((field = b64_dup(msg, msg_len)) == NULL ||
        !ehem_json_add_string(body_obj, "msg", field)) {
        goto oom;
    }
    b64_free_secret(field);
    field = NULL;
    if (mac != NULL) {
        if ((field = b64_dup(mac, mac_len)) == NULL ||
            !ehem_json_add_string(body_obj, "mac", field)) {
            goto oom;
        }
        b64_free_secret(field);
        field = NULL;
    }
    if (alg != NULL && !ehem_json_add_string(body_obj, "alg", alg)) {
        goto oom;
    }
    if (!add_peer_fields(body_obj, ext_kid, pubkey, pubkey_len)) {
        goto oom;
    }

    body = ehem_json_print_secret(body_obj, NULL);
    ehem_json_free_secret(body_obj);
    if (body == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    *rc_out = EHEM_OK;
    return body;

oom:
    b64_free_secret(field);
    ehem_json_free_secret(body_obj);
    ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    return NULL;
}

ehem_rc ehem_hmac(ehem_ctx *ctx, const char *kid, const char *alg,
                  const uint8_t *msg, size_t msg_len,
                  const char *ext_kid,
                  const uint8_t *pubkey, size_t pubkey_len,
                  ehem_mac **out)
{
    char scope[64];
    char *body;
    ehem_json *root = NULL;
    ehem_mac *result;
    const char *mac_b64;
    size_t b64_len;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || msg == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/hmac/hash: kid, msg and out are "
                             "required");
    }

    body = hmac_build(ctx, "crypto/hmac/hash", kid, alg, msg, msg_len,
                      NULL, 0, ext_kid, pubkey, pubkey_len, &rc);
    if (body == NULL) {
        return rc;
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST,
                                       "/api/crypto/hmac/hash", body, scope,
                                       EHEM_TLS_REQ_DEFAULT, EHEM_PROTO_SECRET,
                                       &root);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    if (!ehem_json_get_string(root, "mac", &mac_b64) || mac_b64[0] == '\0') {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/hmac/hash: response missing 'mac'");
    }

    result = calloc(1, sizeof *result);
    b64_len = strlen(mac_b64);
    if (result != NULL) {
        result->mac = malloc(b64_len);   /* decoded ≤ encoded */
        if (result->mac != NULL) {
            result->mac_len = b64_len;   /* the whole block, for the wipe */
        }
    }
    if (result == NULL || result->mac == NULL) {
        ehem_mac_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(mac_b64, b64_len, result->mac, b64_len);
    ehem_json_free_secret(root);
    if (n == (size_t)-1 || n == 0) {
        ehem_mac_free(result);           /* wipes the partial decode */
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/hmac/hash: 'mac' is not valid base64");
    }
    result->mac_len = n;

    *out = result;
    return EHEM_OK;
}

void ehem_mac_free(ehem_mac *m)
{
    if (m == NULL) {
        return;
    }
    if (m->mac != NULL) {
        ehem_zeroize(m->mac, m->mac_len);   /* a MAC under a device key */
        free(m->mac);
    }
    free(m);
}

/*
 * implements: REQ-OPS-005 — hmac/verify: EHEM_OK only for
 * {"verified": true}, EHEM_ERR_VERIFY_FAILED for false (in modes 1 / 2 also
 * every key or ECDH failure; in mode 0 an asymmetric key), EHEM_ERR_PROTOCOL
 * for any other 200 reply; the mode-0 404 (kid not found, AES or SHA1 key)
 * → EHEM_ERR_NOT_FOUND through the device table.
 */
ehem_rc ehem_hmac_verify(ehem_ctx *ctx, const char *kid, const char *alg,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *mac, size_t mac_len,
                         const char *ext_kid,
                         const uint8_t *pubkey, size_t pubkey_len)
{
    char scope[64];
    char *body;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || msg == NULL || mac == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/hmac/verify: kid, msg and mac are "
                             "required");
    }

    body = hmac_build(ctx, "crypto/hmac/verify", kid, alg, msg, msg_len,
                      mac, mac_len, ext_kid, pubkey, pubkey_len, &rc);
    if (body == NULL) {
        return rc;
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    return verify_result(ctx, "/api/crypto/hmac/verify", scope, body,
                         "MAC does not match");
}

/* -------------------------------------------------------------------------- */
/* ECDH-derived key inputs (ehem_derive_args) — REQ-OPS-006 (D13)             */
/* -------------------------------------------------------------------------- */

/* The device's reserved HKDF-context prefix (OAS 385-387, 11667-11670;
 * firmware hkdf_ctx_reserved, misc.c:2026-2041): a decoded hkdf_ctx whose
 * first 7 bytes are these is its 400 — in every key mode. */
#define HKDF_RESERVED_PREFIX     "encedo-"
#define HKDF_RESERVED_PREFIX_LEN 7

/*
 * Validate an optional `derive`: NULL is the stored key (mode 0) and has
 * nothing to check. Non-NULL needs exactly one peer (the ext_kid / pubkey
 * rules of check_peer_args, neither allowed — neither would be mode 0 with
 * HKDF inputs the device validates and ignores, OAS 6004), hkdf_ctx /
 * hkdf_salt of at most 128 bytes with no NULL pointer behind a length, and
 * an hkdf_ctx outside the reserved prefix. Returns EHEM_OK or fails the
 * context with EHEM_ERR_ARG. Shared by the cipher calls and (STEP-M14-070)
 * wrap / unwrap.
 */
static ehem_rc check_derive_args(ehem_ctx *ctx, const char *what,
                                 const ehem_derive_args *derive)
{
    if (derive == NULL) {
        return EHEM_OK;
    }
    if (check_peer_args(ctx, what, derive->ext_kid, derive->pubkey,
                        derive->pubkey_len, 0) != EHEM_OK) {
        return EHEM_ERR_ARG;
    }
    if ((derive->hkdf_ctx == NULL && derive->hkdf_ctx_len != 0) ||
        derive->hkdf_ctx_len > EHEM_HKDF_CTX_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: hkdf_ctx must be 1..%d bytes (NULL / 0 "
                             "omits it)", what, EHEM_HKDF_CTX_MAX);
    }
    if (derive->hkdf_ctx_len >= HKDF_RESERVED_PREFIX_LEN &&
        memcmp(derive->hkdf_ctx, HKDF_RESERVED_PREFIX,
               HKDF_RESERVED_PREFIX_LEN) == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: hkdf_ctx must not start with the reserved "
                             "prefix \"encedo-\"", what);
    }
    if ((derive->hkdf_salt == NULL && derive->hkdf_salt_len != 0) ||
        derive->hkdf_salt_len > EHEM_HKDF_SALT_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: hkdf_salt must be 1..%d bytes (NULL / 0 "
                             "omits it)", what, EHEM_HKDF_SALT_MAX);
    }
    return EHEM_OK;
}

/* Add the optional base64 member `name` (skipped when data is NULL or
 * len 0); false on allocation failure. */
static bool add_b64_field(ehem_json *body_obj, const char *name,
                          const uint8_t *data, size_t len)
{
    char *field;
    bool ok;

    if (data == NULL || len == 0) {
        return true;
    }
    field = b64_dup(data, len);
    ok = (field != NULL) && ehem_json_add_string(body_obj, name, field);
    b64_free_secret(field);   /* the cipher msg is a plaintext (REQ-API-014) */
    return ok;
}

/* Add a validated `derive`'s members — the peer (`ext_kid` or `pubkey`),
 * `hkdf_ctx`, `hkdf_salt`, each only when given; never the 1.x `ctx`, which
 * firmware 1.3.x ignores as an unknown field (OAS 6040-6041; firmware
 * "C13: was ctx", api_crypto.c:1885, :2310). NULL adds nothing. */
static bool add_derive_fields(ehem_json *body_obj,
                              const ehem_derive_args *derive)
{
    if (derive == NULL) {
        return true;
    }
    return add_peer_fields(body_obj, derive->ext_kid, derive->pubkey,
                           derive->pubkey_len) &&
           add_b64_field(body_obj, "hkdf_ctx", derive->hkdf_ctx,
                         derive->hkdf_ctx_len) &&
           add_b64_field(body_obj, "hkdf_salt", derive->hkdf_salt,
                         derive->hkdf_salt_len);
}

/* -------------------------------------------------------------------------- */
/* ECDH with HKDF derivations — hkdf_args (REQ-OPS-013)                        */
/* -------------------------------------------------------------------------- */

/* The default output length of an ECDH HKDF alg — 32 / 48 / 64 (OAS
 * 12268-12274; firmware api_crypto.c:2688-2700) — or 0 when `alg` is not
 * one of the three literals. */
static size_t ecdh_hkdf_default_len(const char *alg)
{
    if (strcmp(alg, EHEM_ECDH_HKDF_SHA2_256) == 0) {
        return 32;
    }
    if (strcmp(alg, EHEM_ECDH_HKDF_SHA2_384) == 0) {
        return 48;
    }
    if (strcmp(alg, EHEM_ECDH_HKDF_SHA2_512) == 0) {
        return 64;
    }
    return 0;
}

/* One item's deterministic device 400s (OAS 12250-12274, 385-387; firmware
 * api_crypto.c:2797-2840), checked locally: EHEM_OK or the context failed
 * with EHEM_ERR_ARG naming the item. */
static ehem_rc check_hkdf_item(ehem_ctx *ctx, const char *what,
                               const ehem_hkdf_item *it, size_t i)
{
    if ((it->salt == NULL && it->salt_len != 0) ||
        it->salt_len > EHEM_HKDF_SALT_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: items[%u]: salt must be 1..%d bytes (NULL / "
                             "0 omits it)", what, (unsigned)i,
                             EHEM_HKDF_SALT_MAX);
    }
    if ((it->info == NULL && it->info_len != 0) ||
        it->info_len > EHEM_HKDF_CTX_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: items[%u]: info must be 1..%d bytes (NULL / "
                             "0 omits it)", what, (unsigned)i,
                             EHEM_HKDF_CTX_MAX);
    }
    if (it->info_len >= HKDF_RESERVED_PREFIX_LEN &&
        memcmp(it->info, HKDF_RESERVED_PREFIX, HKDF_RESERVED_PREFIX_LEN) == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: items[%u]: info must not start with the "
                             "reserved prefix \"encedo-\"", what, (unsigned)i);
    }
    if (it->len != 0 &&
        (it->len < EHEM_HKDF_LEN_MIN || it->len > EHEM_HKDF_LEN_MAX)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: items[%u]: len must be 0 (the alg default) "
                             "or %d..%d bytes", what, (unsigned)i,
                             EHEM_HKDF_LEN_MIN, EHEM_HKDF_LEN_MAX);
    }
    return EHEM_OK;
}

/* Body {kid, ext_kid | pubkey, alg, hkdf_args: [{hkdf_salt?, hkdf_ctx?,
 * hkdf_len?}, ...]} — one object per item, a zero length omitting its member
 * (an item with nothing given is {}); never a top-level hkdf_salt / hkdf_ctx
 * / hkdf_len (the device refuses them beside hkdf_args, OAS 12342-12346).
 * Built, printed and released through the secret helpers (REQ-API-014). On
 * failure the context error is recorded and NULL is returned. */
static char *ecdh_hkdf_body(ehem_ctx *ctx, const char *kid,
                            const char *ext_kid,
                            const uint8_t *pubkey, size_t pubkey_len,
                            const char *alg, const ehem_hkdf_item *items,
                            size_t n_items)
{
    ehem_json *body_obj = ehem_json_new_object();
    ehem_json *arr = NULL;
    char *body;
    size_t i;
    bool ok;

    ok = body_obj != NULL &&
         ehem_json_add_string(body_obj, "kid", kid) &&
         add_peer_fields(body_obj, ext_kid, pubkey, pubkey_len) &&
         ehem_json_add_string(body_obj, "alg", alg) &&
         (arr = ehem_json_add_array(body_obj, "hkdf_args")) != NULL;
    for (i = 0; ok && i < n_items; i++) {
        const ehem_hkdf_item *it = &items[i];
        ehem_json *o = ehem_json_array_add_object(arr);
        ok = o != NULL &&
             add_b64_field(o, "hkdf_salt", it->salt, it->salt_len) &&
             add_b64_field(o, "hkdf_ctx", it->info, it->info_len) &&
             (it->len == 0 ||
              ehem_json_add_int64(o, "hkdf_len", (int64_t)it->len));
    }
    if (!ok) {
        ehem_json_free_secret(body_obj);   /* NULL-safe */
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    body = ehem_json_print_secret(body_obj, NULL);
    ehem_json_free_secret(body_obj);
    if (body == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    return body;
}

/*
 * implements: REQ-OPS-013 — crypto/ecdh with an HKDF-SHA2-* alg and
 * hkdf_args of 1..8 items: the pre-validation (the three alg literals, the
 * peer rules of check_peer_args, the item count, per item the salt / info
 * caps, the reserved info prefix and len 0 or 16..128 — D8, D15), the body
 * of ecdh_hkdf_body, the reply `hkdf` accepted only as an array of exactly
 * n_items strict-base64 strings each decoding to its item's length (len, or
 * the alg default), never with an `ecdh` member (Z); every output decoded
 * before a failure is zeroized and freed, *out stays NULL. Statuses through
 * the device table (REQ-API-013), no remap and no raw-secret hint (the HKDF
 * path is not gated). Request and reply secret (REQ-API-014).
 */
ehem_rc ehem_ecdh_hkdf(ehem_ctx *ctx, const char *kid, const char *ext_kid,
                       const uint8_t *pubkey, size_t pubkey_len,
                       const char *alg, const ehem_hkdf_item *items,
                       size_t n_items, ehem_hkdf_outputs **out)
{
    static const char what[] = "crypto/ecdh";
    char scope[64];
    char *body;
    ehem_json *root = NULL;
    const ehem_json *hkdf;
    ehem_hkdf_outputs *result;
    size_t def_len, i;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || items == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, items and out are required", what);
    }
    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid must be exactly 32 hex chars", what);
    }
    rc = check_peer_args(ctx, what, ext_kid, pubkey, pubkey_len, 0);
    if (rc != EHEM_OK) {
        return rc;
    }
    def_len = (alg != NULL) ? ecdh_hkdf_default_len(alg) : 0;
    if (def_len == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: alg must be \"%s\", \"%s\" or \"%s\"", what,
                             EHEM_ECDH_HKDF_SHA2_256, EHEM_ECDH_HKDF_SHA2_384,
                             EHEM_ECDH_HKDF_SHA2_512);
    }
    if (n_items < 1 || n_items > EHEM_ECDH_HKDF_ITEMS_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: n_items must be 1..%d", what,
                             EHEM_ECDH_HKDF_ITEMS_MAX);
    }
    for (i = 0; i < n_items; i++) {
        rc = check_hkdf_item(ctx, what, &items[i], i);
        if (rc != EHEM_OK) {
            return rc;
        }
    }

    body = ecdh_hkdf_body(ctx, kid, ext_kid, pubkey, pubkey_len, alg, items,
                          n_items);
    if (body == NULL) {
        return EHEM_ERR_NOMEM;
    }

    /* Exact per-KID scope on the primary kid, shared with the key's other
     * uses (OAS 6601-6608). */
    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST, "/api/crypto/ecdh",
                                       body, scope, EHEM_TLS_REQ_DEFAULT,
                                       EHEM_PROTO_SECRET, &root);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return rc;   /* the device table; no device_payload (secret reply) */
    }

    /* This path never returns Z (OAS 6597-6599, 12348-12362): a reply that
     * carries `ecdh` is no answer to it. */
    if (ehem_json_has(root, "ecdh")) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response carries 'ecdh' instead of 'hkdf'",
                             what);
    }
    hkdf = ehem_json_get(root, "hkdf");
    if (!ehem_json_is_array(hkdf) || ehem_json_array_size(hkdf) != n_items) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response 'hkdf' is not an array of %u "
                             "outputs", what, (unsigned)n_items);
    }

    result = calloc(1, sizeof *result);
    if (result == NULL) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    for (i = 0; i < n_items; i++) {
        size_t want = (items[i].len != 0) ? items[i].len : def_len;
        const char *s = NULL;
        size_t s_len, got;

        if (!ehem_json_as_string(ehem_json_array_get(hkdf, i), &s)) {
            rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                               "%s: response 'hkdf'[%u] is not a string", what,
                               (unsigned)i);
            break;
        }
        result->okm[i] = malloc(want);
        if (result->okm[i] == NULL) {
            rc = ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
            break;
        }
        /* Set before the decode, so the free wipes all `want` bytes of a
         * partial one; a longer value fails the capped decode. */
        result->okm_len[i] = want;
        result->count = i + 1;
        s_len = strlen(s);
        got = ehem_b64_std_is_canonical(s, s_len)
                  ? ehem_b64_std_decode(s, s_len, result->okm[i], want)
                  : (size_t)-1;
        if (got != want) {
            rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                               "%s: response 'hkdf'[%u] is not base64 of "
                               "exactly %u bytes", what, (unsigned)i,
                               (unsigned)want);
            break;
        }
    }
    ehem_json_free_secret(root);
    if (rc != EHEM_OK) {
        ehem_hkdf_outputs_free(result);   /* every output decoded so far */
        return rc;
    }
    *out = result;
    return EHEM_OK;
}

void ehem_hkdf_outputs_free(ehem_hkdf_outputs *o)
{
    size_t i;

    if (o == NULL) {
        return;
    }
    /* Every slot, not only `count`: derived key material, scrubbed before
     * release (REQ-OPS-013, ARCHITECTURE §4). */
    for (i = 0; i < EHEM_ECDH_HKDF_ITEMS_MAX; i++) {
        if (o->okm[i] != NULL) {
            ehem_zeroize(o->okm[i], o->okm_len[i]);
            free(o->okm[i]);
        }
    }
    ehem_zeroize(o, sizeof *o);
    free(o);
}

/* -------------------------------------------------------------------------- */
/* cipher encrypt / decrypt (REQ-OPS-006)                                     */
/* -------------------------------------------------------------------------- */

typedef enum cipher_mode {
    CIPHER_CBC,
    CIPHER_GCM,
    CIPHER_CHACHA
} cipher_mode;

typedef struct cipher_alg {
    const char *name;
    cipher_mode mode;
} cipher_alg;

/* The allowlist (D13): the seven literals of firmware 1.3.1, case-sensitive
 * (OAS 11694-11709). AES*-ECB is compiled out of 1.3.x (CRYPTO_AES_ECB 0)
 * and, like any other string, never reaches the device. */
static const cipher_alg k_cipher_algs[] = {
    { EHEM_CIPHER_ALG_AES128_CBC,        CIPHER_CBC },
    { EHEM_CIPHER_ALG_AES192_CBC,        CIPHER_CBC },
    { EHEM_CIPHER_ALG_AES256_CBC,        CIPHER_CBC },
    { EHEM_CIPHER_ALG_AES128_GCM,        CIPHER_GCM },
    { EHEM_CIPHER_ALG_AES192_GCM,        CIPHER_GCM },
    { EHEM_CIPHER_ALG_AES256_GCM,        CIPHER_GCM },
    { EHEM_CIPHER_ALG_CHACHA20_POLY1305, CIPHER_CHACHA },
};

/* A GCM IV of a full block: ciphertexts made before firmware 1.3.x or by
 * other implementations; decrypt only (OAS 12108-12115). */
#define CIPHER_GCM_LEGACY_IV_LEN 16

static const cipher_alg *cipher_alg_find(const char *alg)
{
    size_t i;

    for (i = 0; i < sizeof k_cipher_algs / sizeof k_cipher_algs[0]; i++) {
        if (strcmp(alg, k_cipher_algs[i].name) == 0) {
            return &k_cipher_algs[i];
        }
    }
    return NULL;
}

/* The IV / nonce length the device generates (encrypt reply, OAS
 * 5996-5998, 12073-12078). */
static size_t cipher_reply_iv_len(cipher_mode mode)
{
    switch (mode) {
    case CIPHER_CBC:
        return EHEM_CIPHER_CBC_IV_LEN;
    case CIPHER_GCM:
        return EHEM_CIPHER_GCM_IV_LEN;
    default:
        return EHEM_CIPHER_CHACHA_NONCE_LEN;
    }
}

/* Whether decrypt takes an `iv` of `iv_len` bytes for `mode`: CBC 16, GCM
 * 12 or 16, ChaCha20-Poly1305 12 (OAS 12108-12115). */
static bool cipher_decrypt_iv_ok(cipher_mode mode, size_t iv_len)
{
    switch (mode) {
    case CIPHER_CBC:
        return iv_len == EHEM_CIPHER_CBC_IV_LEN;
    case CIPHER_GCM:
        return iv_len == EHEM_CIPHER_GCM_IV_LEN ||
               iv_len == CIPHER_GCM_LEGACY_IV_LEN;
    default:
        return iv_len == EHEM_CIPHER_CHACHA_NONCE_LEN;
    }
}

/*
 * The checks encrypt and decrypt share (EHEM_ERR_ARG, no I/O): kid, the
 * alg allowlist, msg 1..msg_max, aad 0..256 with no NULL pointer behind a
 * length and none with a CBC alg (validated and then ignored by the device,
 * OAS 12050-12051), and `derive`. On success *alg_out is the alg's entry.
 */
static ehem_rc cipher_check(ehem_ctx *ctx, const char *what,
                            const char *kid, const char *alg,
                            const cipher_alg **alg_out,
                            size_t msg_len, size_t msg_max,
                            const uint8_t *aad, size_t aad_len,
                            const ehem_derive_args *derive)
{
    const cipher_alg *a;

    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid must be exactly 32 hex chars", what);
    }
    a = cipher_alg_find(alg);
    if (a == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: alg must be one of AES128-CBC, AES192-CBC, "
                             "AES256-CBC, AES128-GCM, AES192-GCM, AES256-GCM, "
                             "CHACHA20-POLY1305 (case-sensitive; ECB is not "
                             "available on firmware 1.3.x)", what);
    }
    if (msg_len < 1 || msg_len > msg_max) {
        /* %d, not %zu: MinGW's ms_printf attribute check rejects 'z'
         * (KNOWN gotcha; both caps fit an int comfortably). */
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: msg must be 1..%d bytes", what,
                             (int)msg_max);
    }
    if ((aad == NULL && aad_len != 0) || aad_len > EHEM_CIPHER_AAD_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: aad must be 1..%d bytes (NULL / 0 omits "
                             "it)", what, EHEM_CIPHER_AAD_MAX);
    }
    if (aad_len > 0 && a->mode == CIPHER_CBC) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: aad applies to GCM and CHACHA20-POLY1305 "
                             "only (the device ignores it with %s)", what,
                             a->name);
    }
    if (check_derive_args(ctx, what, derive) != EHEM_OK) {
        return EHEM_ERR_ARG;
    }
    *alg_out = a;
    return EHEM_OK;
}

/*
 * The cipher request body: {kid, msg(b64), alg} + iv(b64) / tag(b64) (the
 * decrypt fields; NULL omits) + aad(b64) when given + the derive members.
 * Inputs are already validated. On failure records the error and returns
 * NULL (rc in *rc_out).
 */
static char *cipher_body(ehem_ctx *ctx, const char *kid, const char *alg,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *iv, size_t iv_len,
                         const uint8_t *tag, size_t tag_len,
                         const uint8_t *aad, size_t aad_len,
                         const ehem_derive_args *derive, ehem_rc *rc_out)
{
    char *body;
    ehem_json *body_obj;

    *rc_out = EHEM_ERR_NOMEM;
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    if (!ehem_json_add_string(body_obj, "kid", kid) ||
        !add_b64_field(body_obj, "msg", msg, msg_len) ||
        !ehem_json_add_string(body_obj, "alg", alg) ||
        !add_b64_field(body_obj, "iv", iv, iv_len) ||
        !add_b64_field(body_obj, "tag", tag, tag_len) ||
        !add_b64_field(body_obj, "aad", aad, aad_len) ||
        !add_derive_fields(body_obj, derive)) {
        ehem_json_free_secret(body_obj);
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }

    /* The encrypt msg is the plaintext: the tree and the printed body go
     * through the secret helpers (REQ-API-014) — decrypt's too, one path. */
    body = ehem_json_print_secret(body_obj, NULL);
    ehem_json_free_secret(body_obj);
    if (body == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    *rc_out = EHEM_OK;
    return body;
}

/* Decode the base64 reply member `name` into `out`: true only when it is
 * present, valid base64 and exactly `want_len` (≤ 32) bytes. */
static bool decode_reply_exact(ehem_json *root, const char *name,
                               uint8_t *out, size_t want_len)
{
    const char *b64;
    uint8_t buf[32];
    size_t n;

    if (!ehem_json_get_string(root, name, &b64) || b64[0] == '\0') {
        return false;
    }
    n = ehem_b64_std_decode(b64, strlen(b64), buf, sizeof buf);
    if (n != want_len) {
        ehem_zeroize(buf, sizeof buf);
        return false;   /* (size_t)-1 (bad / too long) never equals */
    }
    memcpy(out, buf, want_len);
    ehem_zeroize(buf, sizeof buf);   /* device-generated IV / tag bytes */
    return true;
}

/*
 * implements: REQ-OPS-006 — encrypt: the allowlist, the aad / derive
 * pre-validation, the body {kid, msg, alg[, aad][, peer][, hkdf_ctx]
 * [, hkdf_salt]} (never `iv` or `ctx`), and the reply decoded per alg: iv
 * exactly 16 (CBC) / 12 (GCM, ChaCha20-Poly1305), a 16-byte tag required
 * for the AEAD algs — otherwise EHEM_ERR_PROTOCOL.
 */
ehem_rc ehem_encrypt(ehem_ctx *ctx, const char *kid, const char *alg,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *aad, size_t aad_len,
                     const ehem_derive_args *derive,
                     ehem_ciphertext **out)
{
    static const char what[] = "crypto/cipher/encrypt";
    char scope[64];
    char *body;
    ehem_json *root = NULL;
    ehem_ciphertext *result;
    const cipher_alg *a = NULL;
    const char *ct_b64;
    size_t b64_len;
    size_t iv_len;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || alg == NULL || msg == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, alg, msg and out are required", what);
    }

    if (cipher_check(ctx, what, kid, alg, &a, msg_len, EHEM_CIPHER_MSG_MAX,
                     aad, aad_len, derive) != EHEM_OK) {
        return EHEM_ERR_ARG;
    }
    body = cipher_body(ctx, kid, alg, msg, msg_len,
                       NULL, 0, NULL, 0,          /* encrypt never sends iv */
                       aad, aad_len, derive, &rc);
    if (body == NULL) {
        return rc;
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* Secret both ways (REQ-API-014): the body carries the plaintext, and
     * the reply stays on the secret path (its IV was 1.x ehem_random's
     * output; 2.0 reads GET /api/crypto/random instead). */
    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST,
                                       "/api/crypto/cipher/encrypt", body,
                                       scope, EHEM_TLS_REQ_DEFAULT,
                                       EHEM_PROTO_SECRET, &root);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    if (!ehem_json_get_string(root, "ciphertext", &ct_b64) ||
        ct_b64[0] == '\0') {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing 'ciphertext'", what);
    }

    result = calloc(1, sizeof *result);
    b64_len = strlen(ct_b64);
    if (result != NULL) {
        result->ciphertext = malloc(b64_len);   /* decoded ≤ encoded */
    }
    if (result == NULL || result->ciphertext == NULL) {
        ehem_ciphertext_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(ct_b64, b64_len, result->ciphertext, b64_len);
    if (n == (size_t)-1 || n == 0) {
        ehem_ciphertext_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: 'ciphertext' is not valid base64", what);
    }
    result->ciphertext_len = n;

    /* The reply iv is required and its length is fixed by the alg (OAS
     * 12062-12078) — the 1.x fixed 16-byte decode turned every 12-byte GCM
     * IV into PROTOCOL. */
    iv_len = cipher_reply_iv_len(a->mode);
    if (!decode_reply_exact(root, "iv", result->iv, iv_len)) {
        ehem_ciphertext_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response 'iv' missing or not %d bytes "
                             "for %s", what, (int)iv_len, a->name);
    }
    result->iv_len = iv_len;

    /* AEAD: the 16-byte tag is required. CBC has none (tag_len 0; a CBC
     * reply's tag member, which the device never sends, is not read). */
    if (a->mode != CIPHER_CBC) {
        if (!decode_reply_exact(root, "tag", result->tag,
                                EHEM_CIPHER_TAG_LEN)) {
            ehem_ciphertext_free(result);
            ehem_json_free_secret(root);
            return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                 "%s: response 'tag' missing or not %d "
                                 "bytes for %s", what, EHEM_CIPHER_TAG_LEN,
                                 a->name);
        }
        result->tag_len = EHEM_CIPHER_TAG_LEN;
    }
    ehem_json_free_secret(root);

    *out = result;
    return EHEM_OK;
}

void ehem_ciphertext_free(ehem_ciphertext *c)
{
    if (c == NULL) {
        return;
    }
    free(c->ciphertext);
    free(c);
}

/*
 * implements: REQ-OPS-006 — decrypt: encrypt's checks with msg 1..2064
 * (CBC a multiple of 16), the iv required with the per-alg length (CBC 16,
 * GCM 12 or 16, ChaCha20-Poly1305 12), the 16-byte tag required for the
 * AEAD algs and a tag (tag_len > 0) refused with CBC (L8; tag_len 0 omits
 * it, whatever the pointer); body {kid, msg, alg, iv[, tag]
 * [, aad][, peer][, hkdf_ctx][, hkdf_salt]}; {plaintext} decoded (a zero-
 * length plaintext is legal).
 */
ehem_rc ehem_decrypt(ehem_ctx *ctx, const char *kid, const char *alg,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *iv, size_t iv_len,
                     const uint8_t *tag, size_t tag_len,
                     const uint8_t *aad, size_t aad_len,
                     const ehem_derive_args *derive,
                     ehem_plaintext **out)
{
    static const char what[] = "crypto/cipher/decrypt";
    char scope[64];
    char *body;
    ehem_json *root = NULL;
    ehem_plaintext *result;
    const cipher_alg *a = NULL;
    const char *pt_b64;
    size_t b64_len;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || alg == NULL || msg == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, alg, msg and out are required", what);
    }

    if (cipher_check(ctx, what, kid, alg, &a, msg_len, EHEM_CIPHER_CT_MAX,
                     aad, aad_len, derive) != EHEM_OK) {
        return EHEM_ERR_ARG;
    }
    /* Deterministic device 400s (OAS 6239-6242), checked locally (L8). */
    if (a->mode == CIPHER_CBC && msg_len % 16 != 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: a %s msg must be a multiple of 16 bytes",
                             what, a->name);
    }
    if (iv == NULL || !cipher_decrypt_iv_ok(a->mode, iv_len)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: iv is required: %s", what,
                             (a->mode == CIPHER_CBC)
                                 ? "16 bytes for AES*-CBC"
                                 : (a->mode == CIPHER_GCM)
                                       ? "12 bytes (or 16, a legacy IV) for "
                                         "AES*-GCM"
                                       : "12 bytes for CHACHA20-POLY1305");
    }
    if (a->mode == CIPHER_CBC) {
        /* A tag would be validated and then ignored by the device (OAS
         * 12121-12123). tag_len 0 sends none whatever the pointer, as for
         * aad / hkdf_ctx / hkdf_salt: a CBC ehem_ciphertext's tag array
         * (tag_len 0) passes unchanged. */
        if (tag_len != 0) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: %s takes no tag", what, a->name);
        }
    } else if (tag == NULL || tag_len != EHEM_CIPHER_TAG_LEN) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: tag is required: %d bytes for %s", what,
                             EHEM_CIPHER_TAG_LEN, a->name);
    }

    body = cipher_body(ctx, kid, alg, msg, msg_len, iv, iv_len,
                       tag, tag_len, aad, aad_len, derive, &rc);
    if (body == NULL) {
        return rc;
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* The reply is the plaintext (REQ-API-014). */
    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST,
                                       "/api/crypto/cipher/decrypt", body,
                                       scope, EHEM_TLS_REQ_DEFAULT,
                                       EHEM_PROTO_SECRET, &root);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    if (!ehem_json_get_string(root, "plaintext", &pt_b64)) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing 'plaintext'", what);
    }

    /* A zero-length plaintext is legal (a CBC block of padding only), so
     * an empty string decodes to len 0 rather than erroring. */
    result = calloc(1, sizeof *result);
    b64_len = strlen(pt_b64);
    if (result != NULL) {
        result->plaintext = malloc(b64_len > 0 ? b64_len : 1);
    }
    if (result == NULL || result->plaintext == NULL) {
        ehem_plaintext_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (b64_len > 0) {
        n = ehem_b64_std_decode(pt_b64, b64_len, result->plaintext, b64_len);
        if (n == (size_t)-1) {
            ehem_zeroize(result->plaintext, b64_len);
            ehem_plaintext_free(result);
            ehem_json_free_secret(root);
            return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                 "%s: 'plaintext' is not valid base64", what);
        }
        result->plaintext_len = n;
    }
    ehem_json_free_secret(root);

    *out = result;
    return EHEM_OK;
}

void ehem_plaintext_free(ehem_plaintext *p)
{
    if (p == NULL) {
        return;
    }
    if (p->plaintext != NULL) {
        ehem_zeroize(p->plaintext, p->plaintext_len);
        free(p->plaintext);
    }
    free(p);
}

/* -------------------------------------------------------------------------- */
/* AES key wrap / unwrap (REQ-OPS-009)                                        */
/* -------------------------------------------------------------------------- */

/* Shared pre-validation + body builder for wrap/unwrap:
 * {kid,msg(b64)[,alg][,ext_kid|pubkey(b64)][,ctx(b64)][,iv(b64)]}. Peer is
 * OPTIONAL (absent = direct KEK). On failure records the error and returns
 * NULL. */
static char *build_wrap_body(ehem_ctx *ctx, const char *what,
                             const char *kid, const char *alg,
                             const uint8_t *msg, size_t msg_len,
                             const char *ext_kid,
                             const uint8_t *pubkey, size_t pubkey_len,
                             const uint8_t *hkdf_ctx, size_t hkdf_ctx_len,
                             const uint8_t *iv, size_t iv_len,
                             ehem_rc *rc_out)
{
    ehem_json *body_obj;
    char *field = NULL;
    char *body;

    *rc_out = EHEM_ERR_ARG;
    if (!ehem_proto_is_kid_hex(kid)) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: kid must be exactly 32 hex chars", what);
        return NULL;
    }
    if (msg == NULL || msg_len < 1 || msg_len > EHEM_WRAP_MSG_MAX) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: msg must be 1..%d bytes", what, EHEM_WRAP_MSG_MAX);
        return NULL;
    }
    /* Exact width literals; NULL = let the device default (AES256). The
     * multiple-of-8/≥16 RFC 3394 alignment stays device-enforced (406). */
    if (alg != NULL && strcmp(alg, "AES128") != 0 &&
        strcmp(alg, "AES192") != 0 && strcmp(alg, "AES256") != 0) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: alg must be AES128, AES192 or AES256", what);
        return NULL;
    }
    if (check_peer_args(ctx, what, ext_kid, pubkey, pubkey_len, 1) != EHEM_OK) {
        return NULL;
    }
    /* The shared 2.0 limit (REQ-OPS-006 removed the 1.x 64-byte
     * EHEM_CIPHER_HKDF_CTX_MAX; the device takes 1..128 B, OAS 11662-11670).
     * The 2.0 wrap binding (ehem_derive_args, hkdf_ctx + hkdf_salt) is
     * STEP-M14-070's. */
    if ((hkdf_ctx == NULL && hkdf_ctx_len != 0) ||
        hkdf_ctx_len > EHEM_HKDF_CTX_MAX) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: hkdf_ctx must be at most %d bytes", what,
                      EHEM_HKDF_CTX_MAX);
        return NULL;
    }
    if ((iv != NULL || iv_len != 0) &&
        (iv == NULL || iv_len != EHEM_WRAP_IV_LEN)) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: iv must be exactly %d bytes when given", what,
                      EHEM_WRAP_IV_LEN);
        return NULL;
    }

    *rc_out = EHEM_ERR_NOMEM;
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    if (!ehem_json_add_string(body_obj, "kid", kid)) {
        goto oom;
    }
    /* The wrap msg is key material: every copy goes through the secret
     * helpers (REQ-API-014) — unwrap's too, one path. */
    if ((field = b64_dup(msg, msg_len)) == NULL ||
        !ehem_json_add_string(body_obj, "msg", field)) {
        goto oom;
    }
    b64_free_secret(field);
    field = NULL;
    if (alg != NULL && !ehem_json_add_string(body_obj, "alg", alg)) {
        goto oom;
    }
    if (!add_peer_fields(body_obj, ext_kid, pubkey, pubkey_len)) {
        goto oom;
    }
    if (hkdf_ctx != NULL && hkdf_ctx_len > 0) {
        if ((field = b64_dup(hkdf_ctx, hkdf_ctx_len)) == NULL ||
            !ehem_json_add_string(body_obj, "ctx", field)) {
            goto oom;
        }
        free(field);
        field = NULL;
    }
    if (iv != NULL) {
        if ((field = b64_dup(iv, iv_len)) == NULL ||
            !ehem_json_add_string(body_obj, "iv", field)) {
            goto oom;
        }
        free(field);
        field = NULL;
    }

    body = ehem_json_print_secret(body_obj, NULL);
    ehem_json_free_secret(body_obj);
    if (body == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    *rc_out = EHEM_OK;
    return body;

oom:
    b64_free_secret(field);
    ehem_json_free_secret(body_obj);
    ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    return NULL;
}

/* POST + decode the single base64 response field into a heap buffer. The
 * body (built by build_wrap_body) is released here through the secret
 * helper; `flags` EHEM_PROTO_SECRET for unwrap, whose reply is the key
 * material (REQ-API-014). */
static ehem_rc wrap_request(ehem_ctx *ctx, const char *path, const char *scope,
                            char *body, const char *resp_field,
                            unsigned flags,
                            uint8_t **data_out, size_t *len_out)
{
    ehem_json *root = NULL;
    const char *b64;
    size_t b64_len, n;
    uint8_t *buf;
    ehem_rc rc;

    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST, path, body, scope,
                                       EHEM_TLS_REQ_DEFAULT, flags, &root);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return rc;   /* 400 / 406 (width, alignment, integrity) */
    }
    if (!ehem_json_get_string(root, resp_field, &b64) || b64[0] == '\0') {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing '%s'", path, resp_field);
    }
    b64_len = strlen(b64);
    buf = malloc(b64_len);              /* decoded ≤ encoded */
    if (buf == NULL) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(b64, b64_len, buf, b64_len);
    ehem_json_free_secret(root);
    if (n == (size_t)-1 || n == 0) {
        ehem_zeroize(buf, b64_len);     /* partial decode residue */
        free(buf);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: '%s' is not valid base64", path, resp_field);
    }
    *data_out = buf;
    *len_out = n;
    return EHEM_OK;
}

ehem_rc ehem_wrap(ehem_ctx *ctx, const char *kid, const char *alg,
                  const uint8_t *msg, size_t msg_len,
                  const char *ext_kid,
                  const uint8_t *pubkey, size_t pubkey_len,
                  const uint8_t *hkdf_ctx, size_t hkdf_ctx_len,
                  const uint8_t *iv, size_t iv_len,
                  ehem_wrapped **out)
{
    char scope[48];
    char *body;
    ehem_wrapped *w;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/cipher/wrap: kid and out are required");
    }

    body = build_wrap_body(ctx, "crypto/cipher/wrap", kid, alg, msg, msg_len,
                           ext_kid, pubkey, pubkey_len, hkdf_ctx, hkdf_ctx_len,
                           iv, iv_len, &rc);
    if (body == NULL) {
        return rc;
    }
    w = calloc(1, sizeof *w);
    if (w == NULL) {
        ehem_json_string_free_secret(body);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);
    rc = wrap_request(ctx, "/api/crypto/cipher/wrap", scope, body,
                      "wrapped", 0u, &w->data, &w->data_len);
    if (rc != EHEM_OK) {
        free(w);
        return rc;
    }
    *out = w;
    return EHEM_OK;
}

void ehem_wrapped_free(ehem_wrapped *w)
{
    if (w == NULL) {
        return;
    }
    free(w->data);
    free(w);
}

ehem_rc ehem_unwrap(ehem_ctx *ctx, const char *kid, const char *alg,
                    const uint8_t *msg, size_t msg_len,
                    const char *ext_kid,
                    const uint8_t *pubkey, size_t pubkey_len,
                    const uint8_t *hkdf_ctx, size_t hkdf_ctx_len,
                    const uint8_t *iv, size_t iv_len,
                    ehem_unwrapped **out)
{
    char scope[48];
    char *body;
    ehem_unwrapped *u;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/cipher/unwrap: kid and out are required");
    }

    body = build_wrap_body(ctx, "crypto/cipher/unwrap", kid, alg, msg, msg_len,
                           ext_kid, pubkey, pubkey_len, hkdf_ctx, hkdf_ctx_len,
                           iv, iv_len, &rc);
    if (body == NULL) {
        return rc;
    }
    u = calloc(1, sizeof *u);
    if (u == NULL) {
        ehem_json_string_free_secret(body);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);
    rc = wrap_request(ctx, "/api/crypto/cipher/unwrap", scope, body,
                      "unwrapped", EHEM_PROTO_SECRET, &u->data, &u->data_len);
    if (rc != EHEM_OK) {
        free(u);
        return rc;
    }
    *out = u;
    return EHEM_OK;
}

void ehem_unwrapped_free(ehem_unwrapped *u)
{
    if (u == NULL) {
        return;
    }
    if (u->data != NULL) {
        ehem_zeroize(u->data, u->data_len);
        free(u->data);
    }
    free(u);
}

/* implements: REQ-OPS-007 (ML-KEM), REQ-OPS-014 (X-Wing), REQ-OPS-008
 * (ML-DSA) — the PQC bindings below; the file header tag block lists the
 * whole group */

/* Copy the response `alg` name into a result (truncated to the buffer,
 * never interpreted). Firmware 1.3.x writes it in every PQC reply ("MLKEM768",
 * "MLDSA65", "X-Wing", ...); a reply without it leaves the field empty
 * instead of failing — the tolerant parse costs nothing (REQ-OPS-007). */
static void copy_alg(ehem_json *root, char out[EHEM_PQC_ALG_SIZE])
{
    const char *alg;

    out[0] = '\0';
    if (ehem_json_get_string(root, "alg", &alg)) {
        snprintf(out, EHEM_PQC_ALG_SIZE, "%s", alg);
    }
}

/* Decode a required fixed-length base64 field (the 32-byte ss). */
static bool decode_ss(ehem_json *root, uint8_t ss[EHEM_MLKEM_SS_LEN])
{
    const char *b64;
    uint8_t buf[EHEM_MLKEM_SS_LEN + 4];
    size_t n;

    if (!ehem_json_get_string(root, "ss", &b64) || b64[0] == '\0') {
        return false;
    }
    n = ehem_b64_std_decode(b64, strlen(b64), buf, sizeof buf);
    if (n != EHEM_MLKEM_SS_LEN) {
        ehem_zeroize(buf, sizeof buf);
        return false;
    }
    memcpy(ss, buf, EHEM_MLKEM_SS_LEN);
    ehem_zeroize(buf, sizeof buf);
    return true;
}

ehem_rc ehem_mlkem_encaps(ehem_ctx *ctx, const char *kid,
                          ehem_mlkem_encaps_result **out)
{
    char scope[64];
    char *body;
    ehem_json *body_obj;
    ehem_json *root = NULL;
    ehem_mlkem_encaps_result *result;
    const char *ct_b64;
    size_t b64_len;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/mlkem/encaps: kid and out are required");
    }

    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/mlkem/encaps: kid must be exactly 32 "
                             "hex chars");
    }

    body_obj = ehem_json_new_object();
    if (body_obj == NULL ||
        !ehem_json_add_string(body_obj, "kid", kid)) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* The reply carries the shared secret ss (REQ-API-014). */
    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST,
                                       "/api/crypto/pqc/mlkem/encaps", body,
                                       scope, EHEM_TLS_REQ_DEFAULT,
                                       EHEM_PROTO_SECRET, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    if (!ehem_json_get_string(root, "ct", &ct_b64) || ct_b64[0] == '\0') {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/mlkem/encaps: response missing 'ct'");
    }

    result = calloc(1, sizeof *result);
    b64_len = strlen(ct_b64);
    if (result != NULL) {
        result->ct = malloc(b64_len);   /* decoded ≤ encoded */
    }
    if (result == NULL || result->ct == NULL) {
        ehem_mlkem_encaps_result_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(ct_b64, b64_len, result->ct, b64_len);
    if (n == (size_t)-1 || n == 0 || !decode_ss(root, result->ss)) {
        ehem_mlkem_encaps_result_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/mlkem/encaps: malformed 'ct'/'ss'");
    }
    result->ct_len = n;
    copy_alg(root, result->alg);
    ehem_json_free_secret(root);

    *out = result;
    return EHEM_OK;
}

void ehem_mlkem_encaps_result_free(ehem_mlkem_encaps_result *r)
{
    if (r == NULL) {
        return;
    }
    ehem_zeroize(r->ss, sizeof r->ss);
    free(r->ct);
    free(r);
}

ehem_rc ehem_mlkem_decaps(ehem_ctx *ctx, const char *kid,
                          const uint8_t *ct, size_t ct_len,
                          ehem_mlkem_secret **out)
{
    char scope[64];
    char *field;
    char *body;
    ehem_json *body_obj;
    ehem_json *root = NULL;
    ehem_mlkem_secret *result;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || ct == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/mlkem/decaps: kid, ct and out are "
                             "required");
    }

    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/mlkem/decaps: kid must be exactly 32 "
                             "hex chars");
    }
    /* The device needs exactly the key's ciphertext size (OAS 12480-12484);
     * a length that fits none of the three sets is a deterministic 400, so
     * it is refused here (decision D8). Which of the three THIS key takes
     * stays the device's check — the SDK does not know the key's set. */
    if (ct_len != 768 && ct_len != 1088 && ct_len != EHEM_MLKEM_CT_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/mlkem/decaps: ct must be 768, 1088 or "
                             "%d bytes (the ciphertext size of an ML-KEM-512 "
                             "/ -768 / -1024 key)", EHEM_MLKEM_CT_MAX);
    }

    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    field = b64_dup(ct, ct_len);
    if (!ehem_json_add_string(body_obj, "kid", kid) ||
        field == NULL ||
        !ehem_json_add_string(body_obj, "ct", field)) {
        free(field);
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    free(field);
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* The reply is the shared secret ss (REQ-API-014); the ct sent is
     * public. */
    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST,
                                       "/api/crypto/pqc/mlkem/decaps", body,
                                       scope, EHEM_TLS_REQ_DEFAULT,
                                       EHEM_PROTO_SECRET, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    result = calloc(1, sizeof *result);
    if (result == NULL) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!decode_ss(root, result->ss)) {
        ehem_mlkem_secret_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/mlkem/decaps: response missing/bad 'ss'");
    }
    copy_alg(root, result->alg);
    ehem_json_free_secret(root);

    *out = result;
    return EHEM_OK;
}

void ehem_mlkem_secret_free(ehem_mlkem_secret *s)
{
    if (s == NULL) {
        return;
    }
    ehem_zeroize(s->ss, sizeof s->ss);
    free(s);
}

/* -------------------------------------------------------------------------- */
/* X-Wing (ML-KEM-768 + X25519) — implements: REQ-OPS-014                     */
/* -------------------------------------------------------------------------- */

/* "keymgmt:use:" + 32 hex, twice, one space between, NUL. */
#define XWING_SCOPE_SIZE (2 * (12 + EHEM_PROTO_KID_HEX_LEN) + 2)

/* True iff the two 32-hex KIDs name the same key: equal ignoring the ASCII
 * case (both were checked to be hex). */
static bool kid_equal_nocase(const char *a, const char *b)
{
    size_t i;
    for (i = 0; i < EHEM_PROTO_KID_HEX_LEN; i++) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'F') {
            x = (char)(x - 'A' + 'a');
        }
        if (y >= 'A' && y <= 'F') {
            y = (char)(y - 'A' + 'a');
        }
        if (x != y) {
            return false;
        }
    }
    return true;
}

/*
 * The shared X-Wing pre-checks and request parts: both KIDs exactly 32 hex
 * and not the same key (equal ignoring case — no pair, and the device
 * refuses a duplicate scope, OAS 266), then the body object {kid, ext_kid}
 * with the KIDs as given and the two-value scope set "keymgmt:use:<kid>
 * keymgmt:use:<ext_kid>" (kid first) built from the same strings — the
 * device compares each scope case-sensitively with the KID in the body (OAS
 * 286; xwing_kids, api_crypto.c:3962-3986), and REQ-AUTH-014's set path
 * gets ONE bearer for both. On EHEM_OK *body_out is the body object (the
 * caller adds `ct` for decaps); otherwise the context is failed (ARG /
 * NOMEM) and *body_out NULL.
 */
static ehem_rc xwing_begin(ehem_ctx *ctx, const char *what,
                           const char *kid, const char *ext_kid,
                           char scope[XWING_SCOPE_SIZE],
                           ehem_json **body_out)
{
    ehem_json *body_obj;

    *body_out = NULL;
    if (!ehem_proto_is_kid_hex(kid) || !ehem_proto_is_kid_hex(ext_kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid and ext_kid must be exactly 32 hex "
                             "chars", what);
    }
    if (kid_equal_nocase(kid, ext_kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid and ext_kid name the same key (an "
                             "X-Wing pair is an MLKEM768 key and a "
                             "CURVE25519 key)", what);
    }
    body_obj = ehem_json_new_object();
    if (body_obj == NULL ||
        !ehem_json_add_string(body_obj, "kid", kid) ||
        !ehem_json_add_string(body_obj, "ext_kid", ext_kid)) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    snprintf(scope, XWING_SCOPE_SIZE, "keymgmt:use:%s keymgmt:use:%s", kid,
             ext_kid);
    *body_out = body_obj;
    return EHEM_OK;
}

/* Print the body object (consumed), send it with the pair's scope set and
 * hand back the parsed reply — requested with EHEM_PROTO_SECRET: both
 * replies carry the X-Wing shared secret ss (REQ-API-014; the caller frees
 * *root_out with ehem_json_free_secret). The bodies {kid, ext_kid[, ct]}
 * are public. Returns the request's rc. */
static ehem_rc xwing_send(ehem_ctx *ctx, const char *path,
                          ehem_json *body_obj, const char *scope,
                          ehem_json **root_out)
{
    char *body = ehem_json_print(body_obj);
    ehem_rc rc;

    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST, path, body, scope,
                                       EHEM_TLS_REQ_DEFAULT, EHEM_PROTO_SECRET,
                                       root_out);
    ehem_json_string_free(body);
    return rc;
}

/*
 * implements: REQ-OPS-014 — pqc/xwing/encaps: body {kid, ext_kid}, one
 * bearer for the two-value scope set; reply `ss` exactly 32 B and `ct`
 * exactly EHEM_XWING_CT_LEN B (else PROTOCOL, nothing in *out); `alg`
 * copied as for ML-KEM; the device statuses through the table. The ss is a
 * secret response: the reply body and tree are wiped (xwing_send,
 * REQ-API-014).
 */
ehem_rc ehem_xwing_encaps(ehem_ctx *ctx, const char *kid, const char *ext_kid,
                          ehem_mlkem_encaps_result **out)
{
    static const char what[] = "crypto/xwing/encaps";
    char scope[XWING_SCOPE_SIZE];
    ehem_json *body_obj;
    ehem_json *root = NULL;
    ehem_mlkem_encaps_result *result;
    const char *ct_b64;
    size_t b64_len;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || ext_kid == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, ext_kid and out are required", what);
    }

    rc = xwing_begin(ctx, what, kid, ext_kid, scope, &body_obj);
    if (rc != EHEM_OK) {
        return rc;
    }
    rc = xwing_send(ctx, "/api/crypto/pqc/xwing/encaps", body_obj, scope,
                    &root);
    if (rc != EHEM_OK) {
        return rc;
    }

    if (!ehem_json_get_string(root, "ct", &ct_b64) || ct_b64[0] == '\0') {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing 'ct'", what);
    }
    result = calloc(1, sizeof *result);
    b64_len = strlen(ct_b64);
    if (result != NULL) {
        result->ct = malloc(b64_len);   /* decoded <= encoded */
    }
    if (result == NULL || result->ct == NULL) {
        ehem_mlkem_encaps_result_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(ct_b64, b64_len, result->ct, b64_len);
    if (n != EHEM_XWING_CT_LEN) {
        ehem_mlkem_encaps_result_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: 'ct' is not %d bytes of base64", what,
                             EHEM_XWING_CT_LEN);
    }
    if (!decode_ss(root, result->ss)) {
        ehem_mlkem_encaps_result_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing/bad 'ss' (32 bytes of "
                             "base64)", what);
    }
    result->ct_len = n;
    copy_alg(root, result->alg);
    ehem_json_free_secret(root);

    *out = result;
    return EHEM_OK;
}

/*
 * implements: REQ-OPS-014 — pqc/xwing/decaps: ct exactly EHEM_XWING_CT_LEN
 * B (else ARG, no I/O), body {kid, ext_kid, ct}, the same scope set; reply
 * `ss` exactly 32 B (else PROTOCOL). A secret response (REQ-API-014: the
 * reply body and tree wiped through xwing_send / ehem_json_free_secret).
 */
ehem_rc ehem_xwing_decaps(ehem_ctx *ctx, const char *kid, const char *ext_kid,
                          const uint8_t *ct, size_t ct_len,
                          ehem_mlkem_secret **out)
{
    static const char what[] = "crypto/xwing/decaps";
    char scope[XWING_SCOPE_SIZE];
    char *field;
    ehem_json *body_obj;
    ehem_json *root = NULL;
    ehem_mlkem_secret *result;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || ext_kid == NULL || ct == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, ext_kid, ct and out are required",
                             what);
    }
    if (ct_len != EHEM_XWING_CT_LEN) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: ct must be exactly %d bytes (ct_M || ct_X)",
                             what, EHEM_XWING_CT_LEN);
    }

    rc = xwing_begin(ctx, what, kid, ext_kid, scope, &body_obj);
    if (rc != EHEM_OK) {
        return rc;
    }
    field = b64_dup(ct, ct_len);
    if (field == NULL || !ehem_json_add_string(body_obj, "ct", field)) {
        free(field);
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    free(field);
    rc = xwing_send(ctx, "/api/crypto/pqc/xwing/decaps", body_obj, scope,
                    &root);
    if (rc != EHEM_OK) {
        return rc;
    }

    result = calloc(1, sizeof *result);
    if (result == NULL) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!decode_ss(root, result->ss)) {
        ehem_mlkem_secret_free(result);
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing/bad 'ss' (32 bytes of "
                             "base64)", what);
    }
    copy_alg(root, result->alg);
    ehem_json_free_secret(root);

    *out = result;
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* ML-DSA — implements: REQ-OPS-008                                           */
/* -------------------------------------------------------------------------- */

/* The `msg` length a known ML-DSA mode literal demands (OAS 7600-7612;
 * firmware mldsa_mode_parse, api_crypto.c:83-125): the digest for
 * HashML-DSA, mu for ML-DSA-mu; 0 = any length in 1..EHEM_SIGN_MSG_MAX
 * (pure — NULL or "ML-DSA" — and a mode the SDK does not know, which the
 * device judges). */
static size_t mldsa_mode_msg_len(const char *mode)
{
    if (mode == NULL) {
        return 0;
    }
    if (strcmp(mode, EHEM_MLDSA_MODE_HASH_SHA256) == 0) {
        return 32;
    }
    if (strcmp(mode, EHEM_MLDSA_MODE_HASH_SHA384) == 0) {
        return 48;
    }
    if (strcmp(mode, EHEM_MLDSA_MODE_HASH_SHA512) == 0) {
        return 64;
    }
    if (strcmp(mode, EHEM_MLDSA_MODE_MU) == 0) {
        return 64;
    }
    return 0;
}

/*
 * Shared body builder for the two mldsa endpoints:
 * {kid, msg[, sign][, ctx][, mode]} — `mode` last and only when non-NULL, so
 * a NULL mode keeps the 1.x bytes. Pre-validation (EHEM_ERR_ARG, no I/O):
 * the kid, an empty mode, msg 1..2048 and — for the known literals — the
 * mode's exact msg length and mu's missing ctx, the signature length (verify)
 * and the context. An unknown mode string is sent verbatim (the device's
 * 400 is the authority, as with ehem_sign's alg).
 */
static char *mldsa_build(ehem_ctx *ctx, const char *what,
                         const char *kid, const char *mode,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len,
                         const uint8_t *sig_ctx, size_t sig_ctx_len,
                         ehem_rc *rc_out)
{
    char *field = NULL;
    char *body;
    ehem_json *body_obj;
    size_t mode_len;

    *rc_out = EHEM_ERR_ARG;

    if (!ehem_proto_is_kid_hex(kid)) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: kid must be exactly 32 hex chars", what);
        return NULL;
    }
    if (mode != NULL && mode[0] == '\0') {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: mode must be NULL (pure ML-DSA) or a mode name",
                      what);
        return NULL;
    }
    if (msg_len < 1 || msg_len > EHEM_SIGN_MSG_MAX) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: msg must be 1..%d bytes", what, EHEM_SIGN_MSG_MAX);
        return NULL;
    }
    mode_len = mldsa_mode_msg_len(mode);
    if (mode_len != 0 && msg_len != mode_len) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: mode %s takes a msg of exactly %d bytes (%s)",
                      what, mode, (int)mode_len,
                      strcmp(mode, EHEM_MLDSA_MODE_MU) == 0
                          ? "mu" : "the digest");
        return NULL;
    }
    if (sig != NULL && (sig_len < 1 || sig_len > EHEM_MLDSA_SIG_MAX)) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: sig must be 1..%d bytes", what,
                      EHEM_MLDSA_SIG_MAX);
        return NULL;
    }
    if ((sig_ctx == NULL && sig_ctx_len != 0) ||
        sig_ctx_len > EHEM_SIGN_SIG_CTX_MAX) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: sig_ctx must be at most %d bytes", what,
                      EHEM_SIGN_SIG_CTX_MAX);
        return NULL;
    }
    if (sig_ctx_len > 0 && mode != NULL &&
        strcmp(mode, EHEM_MLDSA_MODE_MU) == 0) {
        ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                      "%s: mode " EHEM_MLDSA_MODE_MU " takes no sig_ctx (the "
                      "context is inside mu)", what);
        return NULL;
    }

    *rc_out = EHEM_ERR_NOMEM;
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    if (!ehem_json_add_string(body_obj, "kid", kid)) {
        goto oom;
    }
    if ((field = b64_dup(msg, msg_len)) == NULL ||
        !ehem_json_add_string(body_obj, "msg", field)) {
        goto oom;
    }
    free(field);
    field = NULL;
    if (sig != NULL) {
        if ((field = b64_dup(sig, sig_len)) == NULL ||
            !ehem_json_add_string(body_obj, "sign", field)) {
            goto oom;
        }
        free(field);
        field = NULL;
    }
    if (sig_ctx != NULL && sig_ctx_len > 0) {
        if ((field = b64_dup(sig_ctx, sig_ctx_len)) == NULL ||
            !ehem_json_add_string(body_obj, "ctx", field)) {
            goto oom;
        }
        free(field);
        field = NULL;
    }
    if (mode != NULL && !ehem_json_add_string(body_obj, "mode", mode)) {
        goto oom;
    }

    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    *rc_out = EHEM_OK;
    return body;

oom:
    free(field);
    ehem_json_free(body_obj);
    ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    return NULL;
}

/*
 * implements: REQ-OPS-008 — pqc/mldsa/sign: `mode` after kid (NULL = pure,
 * the 1.x body), the per-mode guards of mldsa_build; the 1.3.1 sign table
 * (400 / 404 incl. the seed-load lock / 406 / 409 incl. the signing lock /
 * 500) through the device table, no remap.
 */
ehem_rc ehem_mldsa_sign(ehem_ctx *ctx, const char *kid, const char *mode,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig_ctx, size_t sig_ctx_len,
                        ehem_mldsa_signature **out)
{
    char scope[64];
    char *body;
    ehem_json *root = NULL;
    ehem_mldsa_signature *result;
    const char *sign_b64;
    size_t b64_len;
    size_t n;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    if (out != NULL) {
        *out = NULL;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || msg == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/mldsa/sign: kid, msg and out are "
                             "required");
    }

    body = mldsa_build(ctx, "crypto/mldsa/sign", kid, mode, msg, msg_len,
                       NULL, 0, sig_ctx, sig_ctx_len, &rc);
    if (body == NULL) {
        return rc;
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST,
                                 "/api/crypto/pqc/mldsa/sign",
                                 body, scope, EHEM_TLS_REQ_DEFAULT, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;
    }

    if (!ehem_json_get_string(root, "sign", &sign_b64) ||
        sign_b64[0] == '\0') {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/mldsa/sign: response missing 'sign'");
    }

    result = calloc(1, sizeof *result);
    b64_len = strlen(sign_b64);
    if (result != NULL) {
        result->sig = malloc(b64_len);   /* decoded ≤ encoded */
    }
    if (result == NULL || result->sig == NULL) {
        ehem_mldsa_signature_free(result);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    n = ehem_b64_std_decode(sign_b64, b64_len, result->sig, b64_len);
    if (n == (size_t)-1 || n == 0) {
        ehem_mldsa_signature_free(result);
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "crypto/mldsa/sign: 'sign' is not valid base64");
    }
    result->sig_len = n;
    copy_alg(root, result->alg);
    ehem_json_free(root);

    *out = result;
    return EHEM_OK;
}

void ehem_mldsa_signature_free(ehem_mldsa_signature *sig)
{
    if (sig == NULL) {
        return;
    }
    free(sig->sig);
    free(sig);
}

/*
 * implements: REQ-OPS-008 — pqc/mldsa/verify: `mode` after kid as for sign;
 * EHEM_OK only for {"verified": true}, EHEM_ERR_VERIFY_FAILED for false
 * (also a signature of another size than the key's, or a check the device
 * could not run), EHEM_ERR_PROTOCOL for any other 200 reply; 400 / 404 / 409
 * (incl. the ML-DSA lock) / 500 through the device table — the fw-1.2.2
 * raw-status branch is gone (1.3.1 sends real statuses, OAS 7773-7795). A
 * body over the device's 7300 B (only a verify can get there: an ML-DSA-87
 * signature with a long message) is refused here with the shared
 * REQ-NET-007 detail plus the way out — the same rule ehem_proto_request_*
 * applies to every device request, checked first so the hint reaches the
 * caller.
 */
ehem_rc ehem_mldsa_verify(ehem_ctx *ctx, const char *kid, const char *mode,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig_ctx, size_t sig_ctx_len,
                          const uint8_t *sig, size_t sig_len)
{
    static const char path[] = "/api/crypto/pqc/mldsa/verify";
    char scope[64];
    char *body;
    size_t body_len;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || msg == NULL || sig == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/mldsa/verify: kid, msg and sig are "
                             "required");
    }

    body = mldsa_build(ctx, "crypto/mldsa/verify", kid, mode, msg, msg_len,
                       sig, sig_len, sig_ctx, sig_ctx_len, &rc);
    if (body == NULL) {
        return rc;
    }
    body_len = strlen(body);
    if (body_len > EHEM_DEVICE_JSON_BODY_MAX) {
        ehem_json_string_free(body);
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: request body %lu B exceeds the device "
                             "limit of %lu B (use HashML-DSA or ML-DSA-mu "
                             "for long messages)", path,
                             (unsigned long)body_len,
                             (unsigned long)EHEM_DEVICE_JSON_BODY_MAX);
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    return verify_result(ctx, path, scope, body,
                         "signature not valid (or not the key's signature "
                         "size, or the device could not run the check)");
}

/* A failed ehem_random: the WHOLE of `buf` is zeroized before the call
 * returns — earlier chunks included — so a caller never holds a short or
 * partial random value (REQ-OPS-010). Returns `rc`. */
static ehem_rc random_fail(uint8_t *buf, size_t len, ehem_rc rc)
{
    ehem_zeroize(buf, len);
    return rc;
}

/*
 * implements: REQ-OPS-010 — ehem_random over GET /api/crypto/random/<n>:
 *             device DRBG output in ceil(len / 8192) requests, each n =
 *             min(remaining, EHEM_RANDOM_MAX_PER_REQUEST) in decimal, no
 *             body, the any-token posture (EHEM_PROTO_SCOPE_ANY); each
 *             `rnd` strict base64 of exactly n bytes, else
 *             EHEM_ERR_PROTOCOL; buf zeroized whole on every failure.
 *             REQ-API-014 (the reply carries random bytes:
 *             EHEM_PROTO_SECRET, the tree freed with ehem_json_free_secret,
 *             decoded straight into buf with no scratch copy)
 */
ehem_rc ehem_random(ehem_ctx *ctx, uint8_t *buf, size_t len)
{
    size_t filled = 0;

    if (ctx == NULL) {
        if (buf != NULL) {
            ehem_zeroize(buf, len);
        }
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (buf == NULL || len == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "crypto/random: buf is required and len must "
                             "be at least 1");
    }

    while (filled < len) {
        size_t n = len - filled;
        char path[32];
        ehem_json *root = NULL;
        const char *rnd;
        size_t rnd_len, got;
        ehem_rc rc;

        if (n > EHEM_RANDOM_MAX_PER_REQUEST) {
            n = EHEM_RANDOM_MAX_PER_REQUEST;
        }
        /* Always the /<n> form, so every reply has a length to match. */
        snprintf(path, sizeof path, "/api/crypto/random/%lu",
                 (unsigned long)n);

        rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_GET, path, NULL,
                                           EHEM_PROTO_SCOPE_ANY,
                                           EHEM_TLS_REQ_DEFAULT,
                                           EHEM_PROTO_SECRET, &root);
        if (rc != EHEM_OK) {
            return random_fail(buf, len, rc);
        }
        if (!ehem_json_get_string(root, "rnd", &rnd)) {
            ehem_json_free_secret(root);
            return random_fail(buf, len,
                               ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                             "%s: response 'rnd' missing or "
                                             "not a string", path));
        }
        /* Strict (padded, canonical — the firmware's encoder) and exactly n
         * bytes: the decoder stops at n, so a longer value fails too. */
        rnd_len = strlen(rnd);
        got = ehem_b64_std_is_canonical(rnd, rnd_len)
                  ? ehem_b64_std_decode(rnd, rnd_len, buf + filled, n)
                  : (size_t)-1;
        ehem_json_free_secret(root);
        if (got != n) {
            return random_fail(buf, len,
                               ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                             "%s: response 'rnd' is not "
                                             "base64 of exactly %lu bytes",
                                             path, (unsigned long)n));
        }
        filled += n;
    }
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* crypto/kdf (REQ-OPS-011) and hmac/otp (REQ-OPS-012) — firmware 1.3.1       */
/* -------------------------------------------------------------------------- */

/*
 * implements: REQ-OPS-011 — crypto/kdf: the pre-validation of D8 (the two alg
 * literals, okm_len 16..128, salt / info 1..128 B with no NULL behind a
 * length, no salt with SP800-108, the reserved info prefix "encedo-"), the
 * body {kid, alg, len[, salt][, info]}, the reply `okm` decoded straight into
 * the caller's buffer and accepted only at exactly okm_len bytes; okm is all
 * zero on every failure (D25). The reply is secret (REQ-API-014).
 *
 * kdf_run does the work and never clears okm itself; ehem_kdf wipes it on
 * every failure, once, on the way out. So okm is first written after salt and
 * info went into the request body — a buffer shared with either (derive in
 * place, the last output fed back as the next info) is read before it is
 * overwritten.
 */
static ehem_rc kdf_run(ehem_ctx *ctx, const char *kid, const char *alg,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len)
{
    static const char what[] = "crypto/kdf";
    char scope[64];
    char *body;
    ehem_json *body_obj;
    ehem_json *root = NULL;
    const char *okm_b64;
    size_t n;
    int sp800;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || alg == NULL || okm == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, alg and okm are required", what);
    }
    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid must be exactly 32 hex chars", what);
    }
    /* Exact literals: the salt rule depends on the alg (OAS 12378-12398). */
    if (strcmp(alg, EHEM_KDF_ALG_HKDF) == 0) {
        sp800 = 0;
    } else if (strcmp(alg, EHEM_KDF_ALG_SP800_108) == 0) {
        sp800 = 1;
    } else {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: alg must be \"%s\" or \"%s\"", what,
                             EHEM_KDF_ALG_HKDF, EHEM_KDF_ALG_SP800_108);
    }
    if (okm_len < EHEM_KDF_LEN_MIN || okm_len > EHEM_KDF_LEN_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: okm_len must be %d..%d bytes", what,
                             EHEM_KDF_LEN_MIN, EHEM_KDF_LEN_MAX);
    }
    if ((salt == NULL && salt_len != 0) || salt_len > EHEM_HKDF_SALT_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: salt must be 1..%d bytes (NULL / 0 omits "
                             "it)", what, EHEM_HKDF_SALT_MAX);
    }
    if (sp800 && salt_len != 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: %s takes no salt", what,
                             EHEM_KDF_ALG_SP800_108);
    }
    if ((info == NULL && info_len != 0) || info_len > EHEM_HKDF_CTX_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: info must be 1..%d bytes (NULL / 0 omits "
                             "it)", what, EHEM_HKDF_CTX_MAX);
    }
    /* The device's reserved HKDF prefix (OAS 385-387, 12399-12407). */
    if (info_len >= HKDF_RESERVED_PREFIX_LEN &&
        memcmp(info, HKDF_RESERVED_PREFIX, HKDF_RESERVED_PREFIX_LEN) == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: info must not start with the reserved "
                             "prefix \"encedo-\"", what);
    }

    /* Body {kid, alg, len[, salt][, info]} — a zero length omits the
     * member (OAS 12364-12407). */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL ||
        !ehem_json_add_string(body_obj, "kid", kid) ||
        !ehem_json_add_string(body_obj, "alg", alg) ||
        !ehem_json_add_int64(body_obj, "len", (int64_t)okm_len) ||
        !add_b64_field(body_obj, "salt", salt, salt_len) ||
        !add_b64_field(body_obj, "info", info, info_len)) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* The reply is the derived secret (REQ-API-014); the body is public. */
    rc = ehem_proto_request_json_flags(ctx, EHEM_HTTP_POST, "/api/crypto/kdf",
                                       body, scope, EHEM_TLS_REQ_DEFAULT,
                                       EHEM_PROTO_SECRET, &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;   /* the device table; no device_payload (secret reply) */
    }

    if (!ehem_json_get_string(root, "okm", &okm_b64)) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing 'okm'", what);
    }
    /* Straight into the caller's buffer, capped at okm_len: a longer value
     * fails the decode ((size_t)-1), a shorter one decodes short — both are
     * no answer, and whatever was written is wiped (by ehem_kdf). */
    n = ehem_b64_std_decode(okm_b64, strlen(okm_b64), okm, okm_len);
    ehem_json_free_secret(root);
    if (n != okm_len) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response 'okm' is not base64 of exactly %u "
                             "bytes", what, (unsigned)okm_len);
    }
    return EHEM_OK;
}

ehem_rc ehem_kdf(ehem_ctx *ctx, const char *kid, const char *alg,
                 const uint8_t *salt, size_t salt_len,
                 const uint8_t *info, size_t info_len,
                 uint8_t *okm, size_t okm_len)
{
    ehem_rc rc = kdf_run(ctx, kid, alg, salt, salt_len, info, info_len, okm,
                         okm_len);
    /* Every failure — an argument error and a NULL ctx too — leaves all
     * okm_len bytes zero (REQ-OPS-011): nothing of a partial decode and no
     * stale caller data survive. */
    if (rc != EHEM_OK && okm != NULL && okm_len > 0) {
        ehem_zeroize(okm, okm_len);
    }
    return rc;
}

/* The largest `time` / `counter` the device takes, and the exact range of a
 * JSON number: 2^53 - 1 (OAS 11841-11858; firmware api_crypto.c:3434, 3446). */
#define OTP_INT_MAX EHEM_JSON_UINT53_MAX

/* The TOTP period range (OAS 11834-11840; firmware api_crypto.c:3422). */
#define OTP_PERIOD_MIN 15u
#define OTP_PERIOD_MAX 300u

/* The effective digit count: 0 is the device default 6. */
static unsigned otp_digits(const ehem_otp_params *p)
{
    return (p->digits == 0) ? 6u : p->digits;
}

/* True iff `s` is exactly `digits` decimal digits. */
static bool otp_code_ok(const char *s, unsigned digits)
{
    unsigned i;
    for (i = 0; i < digits; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;   /* a non-digit, or the NUL of a short code */
        }
    }
    return s[digits] == '\0';
}

/*
 * The shared pre-validation of generate and verify (D8: the device's
 * deterministic 400s, OAS 5615-5617, 11808-11866). Fails the context with
 * EHEM_ERR_ARG or returns EHEM_OK.
 */
static ehem_rc otp_check(ehem_ctx *ctx, const char *what, const char *kid,
                         const ehem_otp_params *p)
{
    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid must be exactly 32 hex chars", what);
    }
    if (p->mode != EHEM_OTP_TOTP && p->mode != EHEM_OTP_HOTP) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: mode must be EHEM_OTP_TOTP or "
                             "EHEM_OTP_HOTP", what);
    }
    if (p->digits != 0 && p->digits != 6 && p->digits != 8) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: digits must be 0 (the device default 6), "
                             "6 or 8", what);
    }
    if (p->mode == EHEM_OTP_TOTP) {
        if (p->period != 0 &&
            (p->period < OTP_PERIOD_MIN || p->period > OTP_PERIOD_MAX)) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: period must be 0 (the device default "
                                 "30) or %u..%u seconds", what,
                                 OTP_PERIOD_MIN, OTP_PERIOD_MAX);
        }
        if (p->counter != 0) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: a TOTP takes no counter", what);
        }
    } else {
        if (p->period != 0) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: a HOTP takes no period", what);
        }
        if (p->use_time) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: a HOTP takes no time (use_time)", what);
        }
    }
    /* `time` goes out only with use_time (TOTP); without it the member is
     * not read and the device clock counts (REQ-OPS-012). The range rule
     * holds for both members in either mode. */
    if (p->time > OTP_INT_MAX || p->counter > OTP_INT_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: time and counter must be at most "
                             "2^53 - 1", what);
    }
    return EHEM_OK;
}

/*
 * Body {kid, mode[, digits][, period][, time][, counter]} — plus
 * {code, window} when `code` is non-NULL (verify) — in the device's field
 * check order (OAS 5615-5617). Numbers are JSON integers: `time` and
 * `counter` (up to 2^53 - 1) through ehem_json_add_uint53, which prints every
 * digit — ehem_json_add_int64 would send 2^53 - 1 as 9.00719925474099e+15 —,
 * the small ones through ehem_json_add_int64. Built, printed and released
 * through the secret
 * helpers: the verify body carries the code (REQ-API-014). On failure the
 * context error is recorded and NULL is returned.
 */
static char *otp_body(ehem_ctx *ctx, const char *kid, const ehem_otp_params *p,
                      const char *code, unsigned window)
{
    ehem_json *body_obj = ehem_json_new_object();
    char *body;
    bool ok;

    ok = body_obj != NULL &&
         ehem_json_add_string(body_obj, "kid", kid) &&
         ehem_json_add_string(body_obj, "mode",
                              (p->mode == EHEM_OTP_TOTP) ? "TOTP" : "HOTP") &&
         (p->digits == 0 ||
          ehem_json_add_int64(body_obj, "digits", (int64_t)p->digits)) &&
         (p->period == 0 ||
          ehem_json_add_int64(body_obj, "period", (int64_t)p->period)) &&
         (!p->use_time ||
          ehem_json_add_uint53(body_obj, "time", p->time)) &&
         (p->mode != EHEM_OTP_HOTP ||
          ehem_json_add_uint53(body_obj, "counter", p->counter)) &&
         (code == NULL ||
          (ehem_json_add_string(body_obj, "code", code) &&
           ehem_json_add_int64(body_obj, "window", (int64_t)window)));
    if (!ok) {
        ehem_json_free_secret(body_obj);
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    body = ehem_json_print_secret(body_obj, NULL);
    ehem_json_free_secret(body_obj);
    if (body == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    return body;
}

/* The reply's `step`: a JSON number that is an integer in 0..2^53 - 1. */
static bool otp_get_step(const ehem_json *root, uint64_t *out)
{
    double d;

    if (!ehem_json_get_double(root, "step", &d) || !(d >= 0.0) ||
        d > (double)OTP_INT_MAX) {
        return false;   /* missing, not a number, negative / NaN, too big */
    }
    if ((double)(uint64_t)d != d) {
        return false;   /* a fraction */
    }
    *out = (uint64_t)d;
    return true;
}

/*
 * The steps the request itself names, for checking the reply's `step`
 * (fail closed: a step the device should not have answered is no answer):
 * HOTP counter .. counter + window; TOTP with `time` T - window (not below
 * 0) .. T + window, T = time / period (0 = 30) as the device computes it
 * (OAS 11841-11866). Generate passes window 0 — the one step. A TOTP on the
 * device clock names no step: false, nothing to check. The firmware source
 * at tag 1.3.1 prints `step` through a cJSON built with
 * PRINT_ONLY_INTEGERS_NO_FLOAT_OR_DOUBLE, i.e. as a C int — a step above
 * 2^31 - 1 comes back wrong there (docs/FW-1.3.1-DIFFERENCES.md); this check
 * turns such a reply into EHEM_ERR_PROTOCOL instead of a wrong step.
 */
static bool otp_step_range(const ehem_otp_params *p, unsigned window,
                           uint64_t *lo, uint64_t *hi)
{
    uint64_t t;

    if (p->mode == EHEM_OTP_HOTP) {
        t = p->counter;
        *lo = t;
    } else if (p->use_time) {
        t = p->time / ((p->period == 0) ? 30u : p->period);
        *lo = (t > window) ? t - window : 0u;
    } else {
        return false;
    }
    *hi = t + window;   /* at most 2^53 - 1 + 10: no wrap */
    return true;
}

/*
 * A 409 of the route's OWN reply to a TOTP on the device clock: one of its
 * causes is the unset clock (checked after the field validation, OAS
 * 5701-5709), which the caller can fix — say so (REQ-OPS-012). Keyed on the
 * route's status, so a 409 of the login challenge keeps its own detail.
 * Every other outcome passes through unchanged. The device payload, if the
 * failure recorded one, is kept.
 */
static ehem_rc otp_state_detail(ehem_ctx *ctx, ehem_rc rc, long status,
                                const ehem_otp_params *p)
{
    const char *prev;
    char *payload = NULL;

    if (rc != EHEM_ERR_STATE || status != 409 || p->mode != EHEM_OTP_TOTP ||
        p->use_time) {
        return rc;
    }
    /* ehem_ctx_fail frees the old payload before it copies the new one. */
    prev = ehem_last_error(ctx)->device_payload;
    if (prev != NULL) {
        size_t n = strlen(prev);
        payload = malloc(n + 1);
        if (payload != NULL) {
            memcpy(payload, prev, n + 1);
        }
    }
    rc = ehem_ctx_fail(ctx, EHEM_ERR_STATE, 409, payload,
                       "/api/crypto/hmac/otp: HTTP 409 (device state: "
                       "self-test failure / not initialised / busy / "
                       "repository not ready, or the device clock is not "
                       "set: run ehem_system_checkin or pass a time)");
    free(payload);
    return rc;
}

/*
 * implements: REQ-OPS-012 — hmac/otp compute: the pre-validation, the body
 * {kid, mode[, digits][, period][, time][, counter]}, the reply {code, step}
 * with `code` exactly the effective digit count and an integer `step` ≥ 0
 * that is the step the request names (the HOTP counter, the TOTP T of
 * `time`), else EHEM_ERR_PROTOCOL; code[] all zero on every failure (D24).
 * The reply is secret (REQ-API-014).
 */
ehem_rc ehem_otp_generate(ehem_ctx *ctx, const char *kid,
                          const ehem_otp_params *p,
                          char code[EHEM_OTP_CODE_SIZE], uint64_t *step)
{
    static const char what[] = "crypto/hmac/otp";
    char scope[64];
    char *body;
    ehem_json *root = NULL;
    const char *reply_code;
    uint64_t reply_step = 0, lo = 0, hi = 0;
    unsigned digits;
    long status = 0;
    ehem_rc rc;

    if (code != NULL) {
        ehem_zeroize(code, EHEM_OTP_CODE_SIZE);   /* zero on every failure */
    }
    if (step != NULL) {
        *step = 0;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || p == NULL || code == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, params and code are required", what);
    }
    rc = otp_check(ctx, what, kid, p);
    if (rc != EHEM_OK) {
        return rc;
    }
    digits = otp_digits(p);

    body = otp_body(ctx, kid, p, NULL, 0);
    if (body == NULL) {
        return EHEM_ERR_NOMEM;
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* The reply is the one-time password (REQ-API-014). */
    rc = ehem_proto_request_json_status(ctx, EHEM_HTTP_POST,
                                        "/api/crypto/hmac/otp", body, scope,
                                        EHEM_TLS_REQ_DEFAULT,
                                        EHEM_PROTO_SECRET, &root, &status);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return otp_state_detail(ctx, rc, status, p);
    }

    if (!ehem_json_get_string(root, "code", &reply_code) ||
        !otp_code_ok(reply_code, digits)) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response 'code' missing or not %u decimal "
                             "digits", what, digits);
    }
    if (!otp_get_step(root, &reply_step)) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response has no integer 'step' >= 0", what);
    }
    if (otp_step_range(p, 0u, &lo, &hi) && reply_step != lo) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response 'step' is not the step the request "
                             "names (the HOTP counter / the TOTP T of 'time')",
                             what);
    }
    memcpy(code, reply_code, (size_t)digits + 1);   /* digits + the NUL */
    ehem_json_free_secret(root);
    if (step != NULL) {
        *step = reply_step;
    }
    return EHEM_OK;
}

/*
 * implements: REQ-OPS-012 — hmac/otp verify: the code checked locally
 * (exactly the effective digit count), `window` always sent; the result read
 * like the verify endpoints (one JSON object, one boolean `verified`):
 * true → EHEM_OK with the required `step` (inside the requested window when
 * the request names the step), false → EHEM_ERR_VERIFY_FAILED
 * (http_status 200), anything else → EHEM_ERR_PROTOCOL (fail closed). The
 * reply is not secret (plain path, payload kept); the body with the code is
 * built and released through the secret helpers.
 */
ehem_rc ehem_otp_verify(ehem_ctx *ctx, const char *kid,
                        const ehem_otp_params *p,
                        const char *code, unsigned window,
                        uint64_t *step_out)
{
    static const char what[] = "crypto/hmac/otp";
    static const char path[] = "/api/crypto/hmac/otp";
    char scope[64];
    char *body;
    char *resp = NULL;
    ehem_json *root;
    bool verified = false;
    uint64_t reply_step = 0, lo = 0, hi = 0;
    unsigned digits;
    long status = 0;
    ehem_rc rc;

    if (step_out != NULL) {
        *step_out = 0;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || p == NULL || code == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid, params and code are required", what);
    }
    rc = otp_check(ctx, what, kid, p);
    if (rc != EHEM_OK) {
        return rc;
    }
    if (window > EHEM_OTP_WINDOW_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: window must be 0..%d", what,
                             EHEM_OTP_WINDOW_MAX);
    }
    digits = otp_digits(p);
    if (!otp_code_ok(code, digits)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: code must be exactly %u decimal digits",
                             what, digits);
    }

    body = otp_body(ctx, kid, p, code, window);
    if (body == NULL) {
        return EHEM_ERR_NOMEM;
    }

    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    /* The variant that reports the route's own status (for the clock
     * detail); an empty 2xx comes back as success with no body. */
    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_POST, path, body, scope,
                                    EHEM_TLS_REQ_DEFAULT, &resp, &status);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        return otp_state_detail(ctx, rc, status, p);
    }
    if (resp == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, status, NULL,
                             "%s: empty response body", path);
    }

    /* Exactly one JSON object, as verify_result reads the other verifies. */
    root = ehem_json_parse_strict(resp, strlen(resp));
    if (root == NULL || !ehem_json_is_object(root)) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 0, resp, "%s: %s", path,
                           (root == NULL) ? "malformed JSON response"
                                          : "response is not a JSON object");
        ehem_json_free(root);   /* NULL-safe */
        free(resp);
        return rc;
    }
    if (ehem_json_key_count(root, "verified") > 1) {
        ehem_json_free(root);
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, resp,
                           "%s: response has more than one 'verified'", path);
        free(resp);
        return rc;
    }
    if (!ehem_json_get_bool(root, "verified", &verified)) {
        ehem_json_free(root);
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, resp,
                           "%s: response has no boolean 'verified'", path);
        free(resp);
        return rc;
    }
    if (verified &&
        (ehem_json_key_count(root, "step") != 1 ||
         !otp_get_step(root, &reply_step))) {
        ehem_json_free(root);
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, resp,
                           "%s: a match without exactly one integer 'step' "
                           ">= 0", path);
        free(resp);
        return rc;
    }
    if (verified && otp_step_range(p, window, &lo, &hi) &&
        (reply_step < lo || reply_step > hi)) {
        ehem_json_free(root);
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, resp,
                           "%s: a match at a 'step' outside the requested "
                           "window", path);
        free(resp);
        return rc;
    }
    ehem_json_free(root);
    free(resp);

    if (!verified) {
        return ehem_ctx_fail(ctx, EHEM_ERR_VERIFY_FAILED, 200, NULL,
                             "%s: OTP code does not match within the window",
                             path);
    }
    if (step_out != NULL) {
        *step_out = reply_step;
    }
    return EHEM_OK;
}

/*
 * proto_hpke.c — the HPKE (RFC 9180) bindings of firmware 1.3.1: seal to a
 * stored or an external recipient, open with an HPKE-mode key (M14).
 *
 * implements: REQ-OPS-015 (POST /api/crypto/hpke/seal), REQ-OPS-016 (POST
 *             /api/crypto/hpke/open), REQ-API-014 (seal: the plaintext-
 *             bearing request built, printed and released through the secret
 *             JSON helpers; open: the plaintext reply requested with
 *             EHEM_PROTO_SECRET, its tree freed with ehem_json_free_secret
 *             and the decoded plaintext wiped on every failure)
 *
 * The proto_crypto.c template: pre-validate (no I/O, no token) → build the
 * JSON body → send through the shared request path (proto_common: the
 * per-KID bearer, a scope set for X-Wing, the any-token posture for an
 * external recipient, the device status table) → decode the reply into a
 * caller-owned struct. Kept out of proto_crypto.c so that file does not grow
 * further.
 */
#include "ehem/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "context.h"
#include "crypto_shim.h"     /* ehem_zeroize */
#include "ejwt.h"            /* ehem_b64_std_* */
#include "json.h"
#include "proto_common.h"
#include "transport.h"

#define HPKE_SEAL_PATH "/api/crypto/hpke/seal"
#define HPKE_OPEN_PATH "/api/crypto/hpke/open"

/* "keymgmt:use:" + 32 hex, twice, one space between, NUL. */
#define HPKE_SCOPE_SIZE (2 * (12 + EHEM_PROTO_KID_HEX_LEN) + 2)

/* The 403 / 406 details (REQ-OPS-015 / REQ-OPS-016, decision D23): the device
 * sends no body (OAS 327) and its status alone cannot tell the causes
 * apart. */
#define SEAL_403_DETAIL "scope keymgmt:use of the recipient key missing, or " \
                        "the recipient key pair lacks the HPKE mode (create " \
                        "it with mode \"HPKE\")"
#define OPEN_403_DETAIL "scope keymgmt:use of the key missing, or the key " \
                        "lacks the HPKE mode (open needs a key created with " \
                        "mode \"HPKE\")"
#define OPEN_406_DETAIL "HPKE open failed: authentication (ct, info, aad, " \
                        "kdf / aead or key differ from the sealing side) or " \
                        "an invalid enc"

/* The `suite` reply member: "kkkk-dddd-aaaa". */
#define HPKE_SUITE_LEN 14

/* -------------------------------------------------------------------------- */
/* Parameters                                                                 */
/* -------------------------------------------------------------------------- */

void ehem_hpke_params_init(ehem_hpke_params *p)
{
    if (p == NULL) {
        return;
    }
    memset(p, 0, sizeof *p);
    p->abi_size = sizeof *p;
}

/* True iff the caller's abi_size covers member `f` in full (the ehem_options
 * discipline, context.c) — a member it does not cover reads as zero / NULL. */
#define HPKE_COVERS(p, f) \
    ((p)->abi_size >= offsetof(ehem_hpke_params, f) + sizeof((p)->f))

/* Copy what the caller's ABI covers into `p` (zeroed first). The caller has
 * checked abi_size >= sizeof(size_t). */
static void read_params(const ehem_hpke_params *in, ehem_hpke_params *p)
{
    memset(p, 0, sizeof *p);
    p->abi_size = in->abi_size;
    if (HPKE_COVERS(in, kid))        { p->kid = in->kid; }
    if (HPKE_COVERS(in, ext_kid))    { p->ext_kid = in->ext_kid; }
    if (HPKE_COVERS(in, pubkey))     { p->pubkey = in->pubkey; }
    if (HPKE_COVERS(in, pubkey_len)) { p->pubkey_len = in->pubkey_len; }
    if (HPKE_COVERS(in, kem))        { p->kem = in->kem; }
    if (HPKE_COVERS(in, kdf))        { p->kdf = in->kdf; }
    if (HPKE_COVERS(in, aead))       { p->aead = in->aead; }
    if (HPKE_COVERS(in, info))       { p->info = in->info; }
    if (HPKE_COVERS(in, info_len))   { p->info_len = in->info_len; }
    if (HPKE_COVERS(in, aad))        { p->aad = in->aad; }
    if (HPKE_COVERS(in, aad_len))    { p->aad_len = in->aad_len; }
}

/* True iff the two 32-hex KIDs name the same key: equal ignoring the ASCII
 * case (both were checked to be hex) — decision L10, as X-Wing. */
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

/* The checks seal and open share on the parameters (kid / ext_kid when set,
 * kdf / aead, info / aad); `what` prefixes the detail. EHEM_OK or the
 * context failed with EHEM_ERR_ARG. */
static ehem_rc check_common(ehem_ctx *ctx, const char *what,
                            const ehem_hpke_params *p)
{
    if (p->kid != NULL && !ehem_proto_is_kid_hex(p->kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid must be exactly 32 hex chars", what);
    }
    if (p->ext_kid != NULL) {
        if (!ehem_proto_is_kid_hex(p->ext_kid)) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: ext_kid must be exactly 32 hex chars",
                                 what);
        }
        if (kid_equal_nocase(p->kid, p->ext_kid)) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: kid and ext_kid name the same key (an "
                                 "X-Wing pair is an MLKEM768 key and a "
                                 "CURVE25519 key)", what);
        }
    }
    if ((p->kdf != NULL && p->kdf[0] == '\0') ||
        (p->aead != NULL && p->aead[0] == '\0')) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kdf and aead must be non-empty when given "
                             "(NULL = the KEM's default)", what);
    }
    if ((p->info == NULL && p->info_len != 0) ||
        p->info_len > EHEM_HPKE_INFO_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: info must be 1..%d bytes (NULL / 0 omits "
                             "it)", what, EHEM_HPKE_INFO_MAX);
    }
    if ((p->aad == NULL && p->aad_len != 0) ||
        p->aad_len > EHEM_HPKE_AAD_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: aad must be 1..%d bytes (NULL / 0 omits "
                             "it)", what, EHEM_HPKE_AAD_MAX);
    }
    return EHEM_OK;
}

/* The Npk of a known KEM name (OAS 7347-7368, 12589-12598) in *npk, and
 * for the NIST KEMs the compressed length in *alt (else 0); false for a name
 * the SDK does not know (sent verbatim, the device's 400 decides). */
static bool kem_npk(const char *kem, size_t *npk, size_t *alt)
{
    static const struct {
        const char *name;
        size_t      npk, alt;
    } KEMS[] = {
        { EHEM_HPKE_KEM_P256,      65,   33 },
        { EHEM_HPKE_KEM_P384,      97,   49 },
        { EHEM_HPKE_KEM_P521,      133,  67 },
        { EHEM_HPKE_KEM_X25519,    32,   0 },
        { EHEM_HPKE_KEM_X448,      56,   0 },
        { EHEM_HPKE_KEM_MLKEM512,  800,  0 },
        { EHEM_HPKE_KEM_MLKEM768,  1184, 0 },
        { EHEM_HPKE_KEM_MLKEM1024, 1568, 0 },
        { EHEM_HPKE_KEM_XWING,     1216, 0 },
    };
    size_t i;
    for (i = 0; i < sizeof KEMS / sizeof KEMS[0]; i++) {
        if (strcmp(kem, KEMS[i].name) == 0) {
            *npk = KEMS[i].npk;
            *alt = KEMS[i].alt;
            return true;
        }
    }
    return false;
}

/* The scope of a kid recipient: "keymgmt:use:<kid>", or the two-value set
 * with ext_kid (kid first, the KIDs as given — the device compares each scope
 * case-sensitively with the KID in the body, OAS 286). */
static void kid_scope(const ehem_hpke_params *p, char scope[HPKE_SCOPE_SIZE])
{
    if (p->ext_kid != NULL) {
        snprintf(scope, HPKE_SCOPE_SIZE, "keymgmt:use:%s keymgmt:use:%s",
                 p->kid, p->ext_kid);
    } else {
        snprintf(scope, HPKE_SCOPE_SIZE, "keymgmt:use:%s", p->kid);
    }
}

/* -------------------------------------------------------------------------- */
/* Body and reply helpers                                                     */
/* -------------------------------------------------------------------------- */

/* Add the base64 member `name` (skipped when data is NULL or len 0); the
 * scratch encoding is wiped (it may be the plaintext, REQ-API-014). False on
 * allocation failure. */
static bool add_b64(ehem_json *obj, const char *name, const uint8_t *data,
                    size_t len)
{
    size_t enc;
    char *s;
    bool ok;

    if (data == NULL || len == 0) {
        return true;
    }
    enc = ehem_b64_std_encoded_len(len);
    s = malloc(enc + 1);
    if (s == NULL) {
        return false;
    }
    ok = ehem_b64_std_encode(data, len, s, enc + 1) != (size_t)-1 &&
         ehem_json_add_string(obj, name, s);
    ehem_zeroize(s, enc + 1);
    free(s);
    return ok;
}

/* Add the string member `name` when `val` is set. */
static bool add_opt(ehem_json *obj, const char *name, const char *val)
{
    return val == NULL || ehem_json_add_string(obj, name, val);
}

/* One hex digit's value, or -1. */
static int hex_val(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Four hex digits at `s` into *out. */
static bool hex4(const char *s, uint16_t *out)
{
    unsigned v = 0;
    int i;
    for (i = 0; i < 4; i++) {
        int d = hex_val(s[i]);
        if (d < 0) {
            return false;
        }
        v = (v << 4) | (unsigned)d;
    }
    *out = (uint16_t)v;
    return true;
}

/* Copy the reply's name member `key` into `dst` (EHEM_HPKE_NAME_SIZE): false
 * when it is missing, not a string, empty or too long. */
static bool copy_name(const ehem_json *root, const char *key,
                      char dst[EHEM_HPKE_NAME_SIZE])
{
    const char *s;
    size_t n;
    if (!ehem_json_get_string(root, key, &s)) {
        return false;
    }
    n = strlen(s);
    if (n == 0 || n >= EHEM_HPKE_NAME_SIZE) {
        return false;
    }
    memcpy(dst, s, n + 1);
    return true;
}

/*
 * The suite members shared by both replies (OAS 12624-12638): `mode` "base",
 * `suite` "kkkk-dddd-aaaa" (four hex digits each, the IANA ids) and the
 * `kem` / `kdf` / `aead` names. False with *why the missing / malformed
 * member; `s` may be partly written then (the caller discards it).
 */
static bool parse_suite(const ehem_json *root, ehem_hpke_suite *s,
                        const char **why)
{
    const char *mode, *suite;

    if (!ehem_json_get_string(root, "mode", &mode)) {
        *why = "response missing 'mode'";
        return false;
    }
    if (strcmp(mode, "base") != 0) {
        *why = "response 'mode' is not \"base\"";
        return false;
    }
    if (!ehem_json_get_string(root, "suite", &suite)) {
        *why = "response missing 'suite'";
        return false;
    }
    if (strlen(suite) != HPKE_SUITE_LEN || suite[4] != '-' ||
        suite[9] != '-' || !hex4(suite, &s->kem_id) ||
        !hex4(suite + 5, &s->kdf_id) || !hex4(suite + 10, &s->aead_id)) {
        *why = "response 'suite' is not kkkk-dddd-aaaa (hex ids)";
        return false;
    }
    if (!copy_name(root, "kem", s->kem) || !copy_name(root, "kdf", s->kdf) ||
        !copy_name(root, "aead", s->aead)) {
        *why = "response 'kem' / 'kdf' / 'aead' missing, empty or longer "
               "than EHEM_HPKE_NAME_SIZE - 1";
        return false;
    }
    return true;
}

/*
 * Decode the strict-base64 reply member `key` into a fresh buffer: exactly
 * `want` bytes when want > 0, else 1..`max` bytes. NULL on a missing,
 * non-canonical or wrong-length value or an allocation failure (*nomem
 * set); a buffer decoded but refused is wiped before release (it may hold
 * the plaintext of an open).
 */
static uint8_t *decode_member(const ehem_json *root, const char *key,
                              size_t want, size_t max, size_t *len_out,
                              bool *nomem)
{
    const char *b64;
    size_t b64_len, cap, n;
    uint8_t *buf;

    *nomem = false;
    if (!ehem_json_get_string(root, key, &b64)) {
        return NULL;
    }
    b64_len = strlen(b64);
    if (!ehem_b64_std_is_canonical(b64, b64_len)) {
        return NULL;
    }
    cap = (want > 0) ? want : max;
    buf = malloc(cap);
    if (buf == NULL) {
        *nomem = true;
        return NULL;
    }
    /* The decoder stops at `cap`: a longer value fails ((size_t)-1). */
    n = ehem_b64_std_decode(b64, b64_len, buf, cap);
    if (n == (size_t)-1 || n == 0 || (want > 0 && n != want)) {
        ehem_zeroize(buf, cap);
        free(buf);
        return NULL;
    }
    *len_out = n;
    return buf;
}

/* Re-describe the route's own 403 / 406 (`status`, the reply that decided
 * `rc`; 0 when the device never answered the request itself) with the
 * binding's detail, rc and http_status unchanged (REQ-API-013 — the device
 * sends no body, OAS 327). */
static ehem_rc describe(ehem_ctx *ctx, ehem_rc rc, long status,
                        const char *path, long which, const char *detail)
{
    if (status == which && rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, rc, status, NULL, "%s: HTTP %ld (%s)", path,
                             status, detail);
    }
    return rc;
}

/* -------------------------------------------------------------------------- */
/* Seal                                                                       */
/* -------------------------------------------------------------------------- */

/* The seal pre-validation (REQ-OPS-015 "Pre-validation"; the arguments the
 * entry point did not check). */
static ehem_rc seal_check(ehem_ctx *ctx, const char *what,
                          const ehem_hpke_params *p, size_t msg_len)
{
    bool have_kid = (p->kid != NULL);
    bool have_pub = (p->pubkey != NULL || p->pubkey_len != 0);
    size_t npk = 0, alt = 0;

    if (p->ext_kid != NULL && !have_kid) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: ext_kid needs kid (X-Wing: kid MLKEM768 + "
                             "ext_kid CURVE25519)", what);
    }
    if (have_kid && have_pub) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: give exactly one recipient: kid (+ ext_kid) "
                             "or pubkey + kem, not both", what);
    }
    if (!have_kid && !have_pub) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: a recipient is required: kid (+ ext_kid) or "
                             "pubkey + kem", what);
    }
    if (have_kid && p->kem != NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kem belongs to a pubkey recipient (a kid's "
                             "KEM comes from its key type)", what);
    }
    if (have_pub) {
        if (p->kem == NULL || p->kem[0] == '\0') {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: pubkey needs kem (an EHEM_HPKE_KEM_* "
                                 "name)", what);
        }
        if (p->pubkey == NULL || p->pubkey_len < 1 ||
            p->pubkey_len > EHEM_HPKE_PUBKEY_MAX) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: pubkey must be 1..%d bytes", what,
                                 EHEM_HPKE_PUBKEY_MAX);
        }
        /* The device's deterministic Npk check (api_crypto.c:4487-4490),
         * for the names the SDK knows (decision D8 / L9). */
        if (kem_npk(p->kem, &npk, &alt) && p->pubkey_len != npk &&
            p->pubkey_len != alt) {
            if (alt != 0) {
                return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                     "%s: a %s pubkey is %u bytes "
                                     "(uncompressed) or %u (compressed)",
                                     what, p->kem, (unsigned)npk,
                                     (unsigned)alt);
            }
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "%s: a %s pubkey is %u bytes", what, p->kem,
                                 (unsigned)npk);
        }
    }
    if (msg_len < 1 || msg_len > EHEM_HPKE_MSG_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: msg must be 1..%d bytes", what,
                             EHEM_HPKE_MSG_MAX);
    }
    return check_common(ctx, what, p);
}

/* The seal body {kid[,ext_kid] | pubkey,kem}[,kdf][,aead][,info][,aad],msg
 * (OAS 12559-12622; zero lengths omit the member), printed and released
 * through the secret helpers — it carries the plaintext (REQ-API-014).
 * NULL on allocation failure (the context failed). */
static char *seal_body(ehem_ctx *ctx, const ehem_hpke_params *p,
                       const uint8_t *msg, size_t msg_len)
{
    ehem_json *obj = ehem_json_new_object();
    char *body;

    if (obj == NULL ||
        !add_opt(obj, "kid", p->kid) || !add_opt(obj, "ext_kid", p->ext_kid) ||
        !add_b64(obj, "pubkey", p->pubkey, p->pubkey_len) ||
        !add_opt(obj, "kem", p->kem) || !add_opt(obj, "kdf", p->kdf) ||
        !add_opt(obj, "aead", p->aead) ||
        !add_b64(obj, "info", p->info, p->info_len) ||
        !add_b64(obj, "aad", p->aad, p->aad_len) ||
        !add_b64(obj, "msg", msg, msg_len)) {
        ehem_json_free_secret(obj);
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    body = ehem_json_print_secret(obj, NULL);
    ehem_json_free_secret(obj);
    if (body == NULL) {
        ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    return body;
}

void ehem_hpke_sealed_free(ehem_hpke_sealed *s)
{
    if (s == NULL) {
        return;
    }
    free(s->enc);
    free(s->ct);
    free(s);
}

/*
 * implements: REQ-OPS-015 — hpke/seal: the pre-validation with no I/O and no
 * token, the body in the REQ's order, the scope per recipient kind
 * (keymgmt:use:<kid>, the two-value set with ext_kid, the any-token posture
 * EHEM_PROTO_SCOPE_ANY for a pubkey), the 403 two-cause detail, the reply
 * checks (mode "base", the suite ids and names, enc 1..1568 B, ct exactly
 * msg_len + 16 B — else PROTOCOL with nothing in *out). REQ-API-014: the
 * request carries the plaintext; the reply (enc, ct) is public.
 */
ehem_rc ehem_hpke_seal(ehem_ctx *ctx, const ehem_hpke_params *params,
                       const uint8_t *msg, size_t msg_len,
                       ehem_hpke_sealed **out)
{
    static const char what[] = "crypto/hpke/seal";
    char scope[HPKE_SCOPE_SIZE];
    ehem_hpke_params p;
    ehem_json *root = NULL;
    ehem_hpke_sealed *result;
    const char *why = NULL;
    char *body;
    long status = 0;
    bool nomem = false;
    ehem_rc rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (params == NULL || msg == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: params, msg and out are required", what);
    }
    if (params->abi_size < sizeof params->abi_size) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: params must be stamped by "
                             "ehem_hpke_params_init()", what);
    }
    read_params(params, &p);
    rc = seal_check(ctx, what, &p, msg_len);
    if (rc != EHEM_OK) {
        return rc;
    }

    body = seal_body(ctx, &p, msg, msg_len);
    if (body == NULL) {
        return EHEM_ERR_NOMEM;
    }
    if (p.kid != NULL) {
        kid_scope(&p, scope);
    } else {
        /* An external recipient: no scope, a valid token (OAS 252-257;
         * decision D11). */
        snprintf(scope, sizeof scope, "%s", EHEM_PROTO_SCOPE_ANY);
    }
    rc = ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, HPKE_SEAL_PATH,
                                        body, scope, EHEM_TLS_REQ_DEFAULT, 0u,
                                        &root, &status);
    ehem_json_string_free_secret(body);
    if (rc != EHEM_OK) {
        /* A stored recipient's 403: a missing scope or a key pair without
         * the HPKE flag. A pubkey recipient's 403 (role M) keeps the
         * table's detail. */
        return (p.kid != NULL)
                   ? describe(ctx, rc, status, HPKE_SEAL_PATH, 403,
                              SEAL_403_DETAIL)
                   : rc;
    }

    result = calloc(1, sizeof *result);
    if (result == NULL) {
        ehem_json_free(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!parse_suite(root, &result->suite, &why)) {
        ehem_json_free(root);
        ehem_hpke_sealed_free(result);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL, "%s: %s",
                             what, why);
    }
    result->enc = decode_member(root, "enc", 0, EHEM_HPKE_ENC_MAX,
                                &result->enc_len, &nomem);
    if (result->enc == NULL) {
        ehem_json_free(root);
        ehem_hpke_sealed_free(result);
        return nomem ? ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL,
                                     "out of memory")
                     : ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                     "%s: response 'enc' missing or not "
                                     "strict base64 of 1..%d bytes", what,
                                     EHEM_HPKE_ENC_MAX);
    }
    result->ct = decode_member(root, "ct", msg_len + EHEM_HPKE_TAG_LEN, 0,
                               &result->ct_len, &nomem);
    ehem_json_free(root);
    if (result->ct == NULL) {
        ehem_hpke_sealed_free(result);
        return nomem ? ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL,
                                     "out of memory")
                     : ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                     "%s: response 'ct' missing or not "
                                     "strict base64 of exactly %u bytes "
                                     "(msg + %d)", what,
                                     (unsigned)(msg_len + EHEM_HPKE_TAG_LEN),
                                     EHEM_HPKE_TAG_LEN);
    }

    *out = result;
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* Open                                                                       */
/* -------------------------------------------------------------------------- */

void ehem_hpke_opened_free(ehem_hpke_opened *o)
{
    if (o == NULL) {
        return;
    }
    if (o->plaintext != NULL) {
        ehem_zeroize(o->plaintext, o->plaintext_len);
        free(o->plaintext);
    }
    free(o);
}

/*
 * implements: REQ-OPS-016 — hpke/open: the pre-validation with no I/O and no
 * token (kid required, pubkey / kem refused, the enc / ct bounds), the body
 * {kid[,ext_kid][,kdf][,aead][,info][,aad],enc,ct}, the scope or the
 * two-value set, the 403 / 406 details, the reply checks (the suite as for
 * seal, plaintext exactly ct_len - 16 B — else PROTOCOL, the decoded bytes
 * wiped). REQ-API-014: the reply is the plaintext (EHEM_PROTO_SECRET, the
 * tree freed with ehem_json_free_secret).
 */
ehem_rc ehem_hpke_open(ehem_ctx *ctx, const ehem_hpke_params *params,
                       const uint8_t *enc, size_t enc_len,
                       const uint8_t *ct, size_t ct_len,
                       ehem_hpke_opened **out)
{
    static const char what[] = "crypto/hpke/open";
    char scope[HPKE_SCOPE_SIZE];
    ehem_hpke_params p;
    ehem_json *obj;
    ehem_json *root = NULL;
    ehem_hpke_opened *result;
    const char *why = NULL;
    char *body;
    long status = 0;
    bool nomem = false;
    ehem_rc rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (params == NULL || enc == NULL || ct == NULL || out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: params, enc, ct and out are required",
                             what);
    }
    if (params->abi_size < sizeof params->abi_size) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: params must be stamped by "
                             "ehem_hpke_params_init()", what);
    }
    read_params(params, &p);
    if (p.kid == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid (the recipient key in the HEM) is "
                             "required", what);
    }
    /* The device would ignore them (OAS 7505); a seal parameter set reused
     * by mistake fails loudly instead (decision D23). */
    if (p.pubkey != NULL || p.pubkey_len != 0 || p.kem != NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: pubkey and kem belong to seal (open uses "
                             "the key kid)", what);
    }
    if (enc_len < 1 || enc_len > EHEM_HPKE_ENC_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: enc must be 1..%d bytes", what,
                             EHEM_HPKE_ENC_MAX);
    }
    if (ct_len < EHEM_HPKE_TAG_LEN + 1 || ct_len > EHEM_HPKE_CT_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: ct must be %d..%d bytes (ciphertext || "
                             "16-byte tag)", what, EHEM_HPKE_TAG_LEN + 1,
                             EHEM_HPKE_CT_MAX);
    }
    rc = check_common(ctx, what, &p);
    if (rc != EHEM_OK) {
        return rc;
    }

    /* Body {kid[,ext_kid][,kdf][,aead][,info][,aad],enc,ct} (OAS
     * 12655-12690) — public. */
    obj = ehem_json_new_object();
    if (obj == NULL ||
        !add_opt(obj, "kid", p.kid) || !add_opt(obj, "ext_kid", p.ext_kid) ||
        !add_opt(obj, "kdf", p.kdf) || !add_opt(obj, "aead", p.aead) ||
        !add_b64(obj, "info", p.info, p.info_len) ||
        !add_b64(obj, "aad", p.aad, p.aad_len) ||
        !add_b64(obj, "enc", enc, enc_len) ||
        !add_b64(obj, "ct", ct, ct_len)) {
        ehem_json_free(obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    body = ehem_json_print(obj);
    ehem_json_free(obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    kid_scope(&p, scope);

    /* The reply is the plaintext (REQ-API-014). */
    rc = ehem_proto_request_json_status(ctx, EHEM_HTTP_POST, HPKE_OPEN_PATH,
                                        body, scope, EHEM_TLS_REQ_DEFAULT,
                                        EHEM_PROTO_SECRET, &root, &status);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        rc = describe(ctx, rc, status, HPKE_OPEN_PATH, 403, OPEN_403_DETAIL);
        return describe(ctx, rc, status, HPKE_OPEN_PATH, 406,
                        OPEN_406_DETAIL);
    }

    result = calloc(1, sizeof *result);
    if (result == NULL) {
        ehem_json_free_secret(root);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!parse_suite(root, &result->suite, &why)) {
        ehem_json_free_secret(root);
        ehem_hpke_opened_free(result);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL, "%s: %s",
                             what, why);
    }
    result->plaintext = decode_member(root, "plaintext",
                                      ct_len - EHEM_HPKE_TAG_LEN, 0,
                                      &result->plaintext_len, &nomem);
    ehem_json_free_secret(root);
    if (result->plaintext == NULL) {
        ehem_hpke_opened_free(result);
        return nomem ? ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL,
                                     "out of memory")
                     : ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                     "%s: response 'plaintext' missing or "
                                     "not strict base64 of exactly %u bytes "
                                     "(ct - %d)", what,
                                     (unsigned)(ct_len - EHEM_HPKE_TAG_LEN),
                                     EHEM_HPKE_TAG_LEN);
    }

    *out = result;
    return EHEM_OK;
}

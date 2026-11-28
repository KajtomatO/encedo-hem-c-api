/*
 * proto_keymgmt.c — bindings for the `keymgmt` API group: the paginated
 * inventory (list + full-repo walk), descr search, create, delete, and
 * single-key get. Search returns the identical `{offset, deleted, invalid,
 * total, listed, list}` envelope as list (firmware 1.3.x) and shares
 * parse_key_page().
 *
 * implements: REQ-KEY-001, REQ-KEY-002, REQ-KEY-003, REQ-KEY-004, REQ-KEY-005,
 *             REQ-KEY-007, REQ-KEY-008, REQ-KEY-009, REQ-KEY-010, REQ-KEY-011,
 *             REQ-KEY-012, REQ-API-005
 *
 * Follows the proto_system.c template: build the request → send it through the
 * shared request path (proto_common — scope-based bearer, REQ-NET-005 recovery,
 * HTTP→rc mapping) → parse the JSON body into a caller-owned struct with
 * tolerant parsing (unknown fields ignored; a missing required entry field →
 * EHEM_ERR_PROTOCOL).
 */
#include "ehem/keymgmt.h"
#include "ehem/crypto.h"     /* EHEM_ECDH_PUBKEY_MAX, EHEM_HKDF_SALT_MAX —
                              * the shared peer / salt caps of derive */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "context.h"
#include "ejwt.h"            /* ehem_b64_std_decode/encode — descr blobs */
#include "json.h"
#include "proto_common.h"
#include "transport.h"

#define KEYMGMT_LIST_SCOPE   "keymgmt:list"
#define KEYMGMT_GEN_SCOPE    "keymgmt:gen"
#define KEYMGMT_DEL_SCOPE    "keymgmt:del"
#define KEYMGMT_SEARCH_SCOPE "keymgmt:search"
#define KEYMGMT_UPD_SCOPE    "keymgmt:upd"
#define KEYMGMT_IMP_SCOPE    "keymgmt:imp"

/* A key id is exactly 32 hex chars (16 bytes); EHEM_KID_HEX_SIZE == 33 with NUL. */
#define KID_HEX_LEN 32

/* The device caps a page at 15 server-side; walk in sub-cap pages (python OQ-17
 * uses 10 — "stay safely below"). */
#define KEYMGMT_WALK_PAGE 10

/* The device's page cap (api_keymgmt.c:691-694 "limit records returned to
 * 15" at tag 1.3.1): the limit the /pubkey list form sends for a caller's
 * limit of 0 — that form needs the limit segment, and a 0 in the path is an
 * empty page. */
#define KEYMGMT_PAGE_CAP 15

/* The list path's offset / limit segments are decimal numbers of at most
 * 999999999 (OAS 1.3.1 4261, 4310 — a larger one is the device's 400). */
#define KEYMGMT_LIST_NUM_MAX 999999999u

/* The search body's offset / limit are JSON numbers 0..65535 (OAS 1.3.1
 * 11437-11452). */
#define KEYMGMT_SEARCH_NUM_MAX 65535u

/* The descr prefix of a paired authenticator's record (REQ-AUTH-006): create,
 * import, derive and update refuse a descr that starts with it (OAS 1.3.1
 * 481-483, 11290-11295). */
#define KEYMGMT_RESERVED_DESCR     "EXTAID"
#define KEYMGMT_RESERVED_DESCR_LEN 6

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

/*
 * Read an optional std-base64 string field and store its decoded bytes in *out
 * (length in *out_len). Absent, empty, or undecodable → left NULL/0 (tolerant —
 * an opaque blob the SDK does not interpret must not sink a whole parse).
 * Returns false only on allocation failure.
 */
static bool decode_opt_b64(const ehem_json *obj, const char *key,
                           uint8_t **out, size_t *out_len)
{
    const char *s;
    size_t b64_len;
    size_t n;
    uint8_t *raw;

    if (!ehem_json_get_string(obj, key, &s) || s[0] == '\0') {
        return true;                  /* absent / empty */
    }
    b64_len = strlen(s);
    raw = malloc(b64_len);            /* decoded is never larger than input */
    if (raw == NULL) {
        return false;
    }
    n = ehem_b64_std_decode(s, b64_len, raw, b64_len);
    if (n == (size_t)-1) {
        free(raw);                    /* undecodable — tolerated as absent */
        return true;
    }
    *out = raw;
    *out_len = n;
    return true;
}

/* Release the contents of an entry (not the entry pointer itself). */
static void entry_dispose(ehem_key_entry *e)
{
    free(e->kid);
    free(e->type);
    free(e->label);
    free(e->descr);
    free(e->pubkey);
}

/* -------------------------------------------------------------------------- */
/* entry / page parsing                                                       */
/* -------------------------------------------------------------------------- */

/*
 * Parse one `list[]` element into *e (already zeroed). `kid` and `type` are
 * required — a missing one yields EHEM_ERR_PROTOCOL (via *missing). `descr` and
 * `pubkey`, when present and non-empty, are base64-decoded into
 * e->descr/descr_len and e->pubkey/pubkey_len; an undecodable value is
 * tolerated as absent (a single odd blob must not sink a whole listing). The
 * `pubkey` is the list /pubkey form's and the search `return_pubkey`'s (shared
 * by list and search; a public key is not secret — no wiped wire buffer).
 *
 * implements: REQ-KEY-010, REQ-KEY-011 (the tolerant entry pubkey decode)
 */
static ehem_rc parse_entry(const ehem_json *obj, ehem_key_entry *e,
                           const char **missing)
{
    const char *str;

    if (!ehem_json_get_string(obj, "kid", &str)) {
        *missing = "kid";
        return EHEM_ERR_PROTOCOL;
    }
    if ((e->kid = dup_str(str)) == NULL) {
        goto oom;
    }
    if (!ehem_json_get_string(obj, "type", &str)) {
        *missing = "type";
        return EHEM_ERR_PROTOCOL;
    }
    if ((e->type = dup_str(str)) == NULL) {
        goto oom;
    }

    if (!opt_str(obj, "label", &e->label)) {
        goto oom;
    }

    if (!decode_opt_b64(obj, "descr", &e->descr, &e->descr_len) ||
        !decode_opt_b64(obj, "pubkey", &e->pubkey, &e->pubkey_len)) {
        goto oom;
    }

    /* Optional timestamps (default 0 — the device always sends them in practice). */
    ehem_json_get_int64(obj, "created", &e->created);
    ehem_json_get_int64(obj, "updated", &e->updated);

    return EHEM_OK;

oom:
    return EHEM_ERR_NOMEM;
}

/*
 * Parse a `{offset, deleted, invalid, total, listed, list:[…]}` envelope into a
 * caller-owned page. Shared by list and search (`what` names the call in a
 * detail). page->listed and page->entries reflect the actual parsed `list`
 * array; offset / total / deleted / invalid echo the device (tolerant: absent
 * → 0); page->slots is the wire `listed` — the page slots, unreadable records
 * included (OAS 1.3.1 4149-4152, 11347-11362) — or the entry count when the
 * wire value is absent, below the entry count (a malformed reply: advancing
 * by it would list entries twice) or above the path bound.
 *
 * implements: REQ-KEY-001 (the 1.3.1 envelope: slots / deleted / invalid)
 */
static ehem_rc parse_key_page(ehem_ctx *ctx, const ehem_json *root,
                              const char *what, ehem_key_page **out)
{
    ehem_key_page *page = calloc(1, sizeof *page);
    const ehem_json *list;
    int64_t wire_listed = -1;
    size_t n;
    size_t i;

    if (page == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Page-level scalars are tolerant: offset echoes back, total drives the
     * walk. Absent → 0 (a malformed device degrades to a one-page result). */
    ehem_json_get_int64(root, "offset", &page->offset);
    ehem_json_get_int64(root, "total", &page->total);
    ehem_json_get_int64(root, "deleted", &page->deleted);
    ehem_json_get_int64(root, "invalid", &page->invalid);
    if (!ehem_json_get_int64(root, "listed", &wire_listed)) {
        wire_listed = -1;
    }

    list = ehem_json_get(root, "list");
    n = ehem_json_is_array(list) ? ehem_json_array_size(list) : 0;
    page->slots = n;
    if (wire_listed > (int64_t)n &&
        wire_listed <= (int64_t)KEYMGMT_LIST_NUM_MAX) {
        page->slots = (size_t)wire_listed;
    }
    if (n == 0) {
        *out = page;                  /* empty page: listed 0, entries NULL */
        return EHEM_OK;
    }

    page->entries = calloc(n, sizeof *page->entries);
    if (page->entries == NULL) {
        free(page);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    for (i = 0; i < n; i++) {
        const char *missing = NULL;
        ehem_rc rc = parse_entry(ehem_json_array_get(list, i),
                                 &page->entries[i], &missing);
        if (rc != EHEM_OK) {
            page->listed = i + 1;     /* entry i is partially built; free it too */
            ehem_key_page_free(page);
            if (rc == EHEM_ERR_PROTOCOL) {
                /* %u (not %zu): ehem_ctx_fail carries the plain printf format
                 * attribute, which is the ms_printf archetype on MinGW and
                 * rejects the C99 'z' modifier. The entry index is small. */
                return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                                     "%s: entry %u missing required "
                                     "field '%s'", what, (unsigned)i, missing);
            }
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
    }
    page->listed = n;

    *out = page;
    return EHEM_OK;
}

void ehem_key_page_free(ehem_key_page *page)
{
    size_t i;
    if (page == NULL) {
        return;
    }
    for (i = 0; i < page->listed; i++) {
        entry_dispose(&page->entries[i]);
    }
    free(page->entries);
    free(page);
}

/* -------------------------------------------------------------------------- */
/* list (single page)                                                         */
/* -------------------------------------------------------------------------- */

/* The list pre-validation shared by ehem_key_list / ehem_key_list_all: the one
 * defined `flags` bit is EHEM_KEY_LIST_PUBKEY (REQ-KEY-010); any other bit is
 * refused before I/O. */
static ehem_rc list_flags_ok(ehem_ctx *ctx, const char *what, unsigned flags)
{
    if ((flags & ~EHEM_KEY_LIST_PUBKEY) != 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: unknown flags bit (only "
                             "EHEM_KEY_LIST_PUBKEY is defined)", what);
    }
    return EHEM_OK;
}

/* implements: REQ-KEY-001 (one page: the three flags-0 path forms, limit 0
 * never in a path, offset / limit above 999999999 and an undefined flags bit
 * refused before I/O; the 2.0 device table decides every status),
 * REQ-KEY-010 (EHEM_KEY_LIST_PUBKEY: /list/{offset}/{limit or 15}/pubkey) */
ehem_rc ehem_key_list(ehem_ctx *ctx, size_t offset, size_t limit,
                      unsigned flags, ehem_key_page **out)
{
    char path[64];
    ehem_json *root = NULL;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before every other check (REQ-API-004: a refusal is this
     * call's detail, http_status 0). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/list: out is NULL");
    }
    *out = NULL;
    rc = list_flags_ok(ctx, "keymgmt/list", flags);
    if (rc != EHEM_OK) {
        return rc;
    }
    if (offset > KEYMGMT_LIST_NUM_MAX || limit > KEYMGMT_LIST_NUM_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/list: offset and limit must be at most "
                             "999999999 (the device's path bound)");
    }

    /* GET /api/keymgmt/list[/{offset}[/{limit}]] — only append the segments the
     * caller actually constrains (limit 0 → device default; offset 0 & no limit
     * → the bare path). A limit of 0 never goes into the path: the device
     * would answer it with an empty page. The public-key form is always
     * /list/{offset}/{limit}/pubkey (the third segment needs the other two,
     * firmware api_keymgmt.c:628-684 at tag 1.3.1), so a limit of 0 sends the
     * device's cap of 15 (:691-694); the literal is lower case
     * (case-sensitive, OAS 1.3.1 4343-4347). The device honours it only with
     * its pubkey_in_list policy and otherwise answers the plain list — not
     * probed here (REQ-KEY-010). */
    if ((flags & EHEM_KEY_LIST_PUBKEY) != 0) {
        snprintf(path, sizeof path, "/api/keymgmt/list/%zu/%zu/pubkey", offset,
                 limit > 0 ? limit : (size_t)KEYMGMT_PAGE_CAP);
    } else if (limit > 0) {
        snprintf(path, sizeof path, "/api/keymgmt/list/%zu/%zu", offset, limit);
    } else if (offset > 0) {
        snprintf(path, sizeof path, "/api/keymgmt/list/%zu", offset);
    } else {
        snprintf(path, sizeof path, "/api/keymgmt/list");
    }

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, path, NULL,
                                 KEYMGMT_LIST_SCOPE, EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        return rc;   /* device table: 400 → ARG, 409 → STATE, 500 → DEVICE */
    }
    rc = parse_key_page(ctx, root, "keymgmt/list", out);
    ehem_json_free(root);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* list_all (full-repository walk)                                            */
/* -------------------------------------------------------------------------- */

/* Append `src`'s entries onto `dst`, transferring ownership of each entry's
 * heap fields (src's array is emptied so freeing src frees nothing twice).
 * Returns false on allocation failure (dst/src both still valid to free). */
static bool page_append(ehem_key_page *dst, ehem_key_page *src)
{
    size_t need;
    ehem_key_entry *grown;

    if (src->listed == 0) {
        return true;
    }
    need = dst->listed + src->listed;
    grown = realloc(dst->entries, need * sizeof *grown);
    if (grown == NULL) {
        return false;
    }
    dst->entries = grown;
    memcpy(dst->entries + dst->listed, src->entries,
           src->listed * sizeof *src->entries);
    dst->listed = need;

    /* The entries now belong to dst; detach them from src. */
    free(src->entries);
    src->entries = NULL;
    src->listed = 0;
    return true;
}

/* implements: REQ-KEY-001 (the full walk advances by the wire `listed` — the
 * page slots — and ends on a page with no slots or offset >= total; merged:
 * total / deleted latest, slots / invalid summed, listed = entries gathered),
 * REQ-KEY-010 (with EHEM_KEY_LIST_PUBKEY every page is /list/<o>/10/pubkey and
 * a PQC-cut page — wire `listed` 3 < 10 — continues at offset + 3) */
ehem_rc ehem_key_list_all(ehem_ctx *ctx, unsigned flags, ehem_key_page **out)
{
    ehem_key_page *acc;
    size_t offset = 0;
    ehem_rc rc = EHEM_OK;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/list: out is NULL");
    }
    *out = NULL;
    rc = list_flags_ok(ctx, "keymgmt/list", flags);
    if (rc != EHEM_OK) {
        return rc;
    }

    acc = calloc(1, sizeof *acc);       /* merged result: offset 0, entries[] */
    if (acc == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    for (;;) {
        ehem_key_page *page = NULL;
        size_t slots;

        rc = ehem_key_list(ctx, offset, KEYMGMT_WALK_PAGE, flags, &page);
        if (rc != EHEM_OK) {
            ehem_key_page_free(acc);
            return rc;                  /* ehem_key_list already recorded detail */
        }

        acc->total   = page->total;     /* keep the latest reported counters */
        acc->deleted = page->deleted;
        acc->invalid += page->invalid;  /* per page in a listing: summed */
        acc->slots  += page->slots;
        slots = page->slots;
        if (!page_append(acc, page)) {
            ehem_key_page_free(page);
            ehem_key_page_free(acc);
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
        ehem_key_page_free(page);

        /*
         * The next page starts at offset + the wire `listed` (OAS 1.3.1
         * 4149-4152): an unreadable record takes a slot but no entry, so
         * advancing by the entries would list the page's last entries again,
         * and a page whose slots are all unreadable would end the walk early.
         * Terminate on offset >= total or a page with no slots — NOT on
         * "fewer than the requested page size", which unreadable records,
         * the server-side 15-cap (python OQ-17) and the PQC public-key cut
         * (3 ML-KEM / ML-DSA keys per /pubkey page, OAS 1.3.1 4349-4351;
         * firmware repo.h:53, repo.c:3654-3657) all produce.
         */
        offset += slots;
        if (slots == 0 || (int64_t)offset >= acc->total) {
            break;
        }
    }

    *out = acc;
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* create + delete                                                            */
/* -------------------------------------------------------------------------- */

/* Kid validation lives in proto_common (ehem_proto_is_kid_hex) — shared with
 * the crypto bindings, which authenticate per kid too. */

/*
 * Label policy (REQ-KEY-005): 1..EHEM_KEY_LABEL_MAX (64) bytes of printable
 * ASCII 0x20..0x7E — firmware 1.3.x's KeymgmtLabel (OAS 1.3.1 11397-11404;
 * repo.h:80, DEV-424; 1.2.2 allowed 32). The range is checked explicitly, not
 * with isprint(), so the locale cannot widen it. Records the detail and
 * returns EHEM_ERR_ARG (no I/O) when the label is outside it.
 *
 * implements: REQ-KEY-005 (the label limit create / import / derive / update
 * share)
 */
static ehem_rc check_label(ehem_ctx *ctx, const char *what, const char *label)
{
    size_t n = strlen(label);
    size_t i;
    bool ok = (n >= 1 && n <= EHEM_KEY_LABEL_MAX);

    for (i = 0; ok && i < n; i++) {
        unsigned char c = (unsigned char)label[i];
        ok = (c >= 0x20 && c <= 0x7E);
    }
    if (!ok) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: label must be 1..64 bytes of printable "
                             "ASCII (0x20..0x7E)", what);
    }
    return EHEM_OK;
}

/*
 * The descr policy create / import / derive / update share (REQ-KEY-005): at
 * most EHEM_KEY_DESCR_MAX (128) raw bytes — firmware 1.3.x validates the
 * descr as strict base64 of at most 128 decoded bytes and reads it back in
 * full (OAS 1.3.1 11406-11415; repo.h:81) — and not starting with the 6
 * bytes "EXTAID", the descr of a paired authenticator's record, which the
 * device refuses with 400 and an audit ERROR entry (OAS 481-483; firmware
 * api_keymgmt.c:39-45, DEV-519). Both are deterministic device rejections,
 * so the SDK makes them locally (decision D8). A NULL descr (or length 0) is
 * "no descr" and passes. Records the detail and returns EHEM_ERR_ARG (no
 * I/O) otherwise.
 *
 * implements: REQ-KEY-005 (the descr limit and the reserved EXTAID prefix)
 */
static ehem_rc check_descr(ehem_ctx *ctx, const char *what,
                           const uint8_t *descr, size_t descr_len)
{
    if (descr == NULL || descr_len == 0) {
        return EHEM_OK;
    }
    if (descr_len > EHEM_KEY_DESCR_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: descr must be at most 128 bytes", what);
    }
    if (descr_len >= KEYMGMT_RESERVED_DESCR_LEN &&
        memcmp(descr, KEYMGMT_RESERVED_DESCR, KEYMGMT_RESERVED_DESCR_LEN) == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: a descr starting with \"EXTAID\" is reserved "
                             "for paired authenticators", what);
    }
    return EHEM_OK;
}

/* Add obj[key] = std-base64(bytes). False on OOM (caller cleans the obj). */
static bool add_b64_field(ehem_json *obj, const char *key,
                          const uint8_t *bytes, size_t len)
{
    size_t enc = ehem_b64_std_encoded_len(len);
    char *b64 = malloc(enc + 1);
    size_t w;
    bool ok;
    if (b64 == NULL) {
        return false;
    }
    w  = ehem_b64_std_encode(bytes, len, b64, enc + 1);
    ok = (w != (size_t)-1) && ehem_json_add_string(obj, key, b64);
    free(b64);
    return ok;
}

/* Defined with ehem_key_get() below; create and derive parse their reply
 * record with it too (REQ-KEY-012: one record type, one parser). */
static ehem_rc parse_key_details(ehem_ctx *ctx, const ehem_json *root,
                                 ehem_key_details **out);

/*
 * A nonzero `return_pubkey` needs a record to carry the public key: without
 * `record_out` it would be fetched and dropped, so it is refused before any
 * I/O (EHEM_ERR_ARG, http_status 0).
 *
 * implements: REQ-KEY-012 (return_pubkey without record_out)
 */
static ehem_rc check_return_pubkey(ehem_ctx *ctx, const char *what,
                                   int return_pubkey,
                                   ehem_key_details **record_out)
{
    if (return_pubkey != 0 && record_out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: return_pubkey needs a record_out (the "
                             "public key comes back in the record)", what);
    }
    return EHEM_OK;
}

/*
 * The 200 reply of create / derive (firmware 1.3.x, OAS 1.3.1 4822-4838,
 * 5225-5239, KeymgmtCreateReply 11388-11395; api_keymgmt.c:1484-1503,
 * 2390-2411 at tag 1.3.1): `kid` always, then the record read back from flash
 * (`created`, `type`, `label`, `descr`, `updated`, `pubkey` on request) — or
 * the kid only when that read-back failed. The key is stored once the device
 * answered 200, so `kid_out` is written FIRST; the record is built after it,
 * and only for a caller who passed `record_out` and a reply with a `type`
 * (parse_key_details, tolerant: an undecodable pubkey / descr reads as
 * absent). A kid-only reply is EHEM_OK with *record_out NULL; an out-of-memory
 * record is EHEM_ERR_NOMEM with `kid_out` set and *record_out NULL; a reply
 * without a valid kid is EHEM_ERR_PROTOCOL (as in 1.x). The caller set
 * *record_out to NULL before the request.
 *
 * implements: REQ-KEY-012 (the record reply; kid_out before the record)
 */
static ehem_rc new_key_reply(ehem_ctx *ctx, const ehem_json *root,
                             const char *what, char *kid_out,
                             ehem_key_details **record_out)
{
    const char *kid;
    const char *type;

    if (!ehem_json_get_string(root, "kid", &kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: response missing 'kid'", what);
    }
    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "%s: 'kid' is not 32 hex chars", what);
    }
    memcpy(kid_out, kid, KID_HEX_LEN);
    kid_out[KID_HEX_LEN] = '\0';

    if (record_out == NULL || !ehem_json_get_string(root, "type", &type)) {
        return EHEM_OK;               /* no record asked for, or kid only */
    }
    return parse_key_details(ctx, root, record_out);
}

ehem_rc ehem_key_create(ehem_ctx *ctx, const ehem_key_create_params *params,
                        char *kid_out, ehem_key_details **record_out)
{
    ehem_json *body_obj;
    ehem_json *root = NULL;
    char *body;
    ehem_rc rc;

    if (record_out != NULL) {
        *record_out = NULL;           /* NULL on every failure (REQ-KEY-012) */
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before every other check, so a refusal never shows the previous
     * call's status (the header's http_status 0). */
    ehem_ctx_clear_error(ctx);
    if (params == NULL || kid_out == NULL ||
        params->type == NULL || params->label == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/create: params, type, label and kid_out "
                             "are required");
    }
    rc = check_return_pubkey(ctx, "keymgmt/create", params->return_pubkey,
                             record_out);
    if (rc != EHEM_OK) {
        return rc;
    }
    rc = check_label(ctx, "keymgmt/create", params->label);
    if (rc == EHEM_OK) {
        rc = check_descr(ctx, "keymgmt/create", params->descr,
                         params->descr_len);
    }
    if (rc != EHEM_OK) {
        return rc;
    }

    /* Body {type,label[,mode][,descr(b64)][,return_pubkey]} in that exact
     * order (the JSON layer preserves insertion order — REQ-BUILD-003). `type`
     * and `mode` pass through verbatim: no allowlist (the six 1.3.1 mode
     * literals and the 24 types are the header's documentation; an unknown
     * value is the device's 400 → EHEM_ERR_ARG). `return_pubkey` is a JSON
     * true, last, only when asked (the device reads a non-boolean as false,
     * OAS 1.3.1 11504-11507) — with return_pubkey 0 the body is the 1.x one.
     * implements: REQ-KEY-012 (the return_pubkey member) */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_add_string(body_obj, "type", params->type) ||
        !ehem_json_add_string(body_obj, "label", params->label)) {
        goto oom_obj;
    }
    if (params->mode != NULL &&
        !ehem_json_add_string(body_obj, "mode", params->mode)) {
        goto oom_obj;
    }
    if (params->descr != NULL && params->descr_len > 0 &&
        !add_b64_field(body_obj, "descr", params->descr, params->descr_len)) {
        goto oom_obj;
    }
    if (params->return_pubkey != 0 &&
        !ehem_json_add_bool(body_obj, "return_pubkey", true)) {
        goto oom_obj;
    }

    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/keymgmt/create",
                                 body, KEYMGMT_GEN_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* The device table (REQ-API-013): 400 → ARG, 406 (keygen / storage
         * failure) → DEVICE, 409 (busy, not initialised, the user storage
         * full — OAS 1.3.1 4784-4785) → STATE, 500 → DEVICE. */
        return rc;
    }

    /* kid_out first, then the record when asked for (REQ-KEY-012). */
    rc = new_key_reply(ctx, root, "keymgmt/create", kid_out, record_out);
    ehem_json_free(root);
    return rc;

oom_obj:
    ehem_json_free(body_obj);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

ehem_rc ehem_key_delete(ehem_ctx *ctx, const char *kid)
{
    char path[64];
    char *resp = NULL;
    long status = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    ehem_ctx_clear_error(ctx);
    if (kid == NULL || !ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/delete: kid must be exactly 32 hex chars");
    }

    snprintf(path, sizeof path, "/api/keymgmt/delete/%s", kid);
    /* Success is a 2xx of the delete route's OWN reply (the device's empty
     * 200, OAS 1.3.1 4692-4693; a body tolerated, as in 1.x), read through
     * the empty-2xx variant as ehem_key_update does: a 200 without a token
     * (or an empty challenge) met by the bearer acquisition stays the login's
     * EHEM_ERR_PROTOCOL / 200 — the 1.x reading of any PROTOCOL /
     * http_status 200 as success reported a delete that was never sent.
     * `status` (the route's 2xx) is not needed beyond that.
     * implements: REQ-KEY-004 (empty-2xx success) */
    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_DELETE, path, NULL,
                                    KEYMGMT_DEL_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                    &resp, &status);
    if (rc != EHEM_OK) {
        /* Every other outcome is the device table's, already recorded
         * (REQ-API-013): 404 (no record with this kid) → EHEM_ERR_NOT_FOUND,
         * 406 (a storage failure — also a missing kid on a storage full to
         * its last chunk) → EHEM_ERR_DEVICE, 409 → EHEM_ERR_STATE, 401 / 403
         * per REQ-AUTH-003, transport and auth-layer failures as such.
         * implements: REQ-KEY-004 (the 1.3.1 delete statuses) */
        return rc;
    }
    free(resp);
    ehem_ctx_clear_error(ctx);
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* update (REQ-KEY-007)                                                       */
/* -------------------------------------------------------------------------- */

/*
 * The pre-validation of ehem_key_update (REQ-KEY-007 rev 3, decisions D8 /
 * D16): every request the device would refuse with 400 for its shape — and
 * the one it cannot express, "change nothing" — is refused locally with
 * EHEM_ERR_ARG and its own detail, before any I/O:
 *   - kid not 32 hex (OAS 1.3.1 11519-11522);
 *   - descr_op outside the enum;
 *   - KEEP / REMOVE with a descr (the call would silently drop it);
 *   - SET without a descr (a 0-length SET would read as REMOVE on the wire)
 *     or outside the shared descr policy (check_descr: > 128 B, "EXTAID");
 *   - label NULL with KEEP — neither field, the device's 400 (OAS 4894,
 *     api_keymgmt.c:1612-1617);
 *   - a given label outside the shared label policy (check_label).
 * The detail was cleared by the caller, so a refusal never shows the previous
 * call's status.
 *
 * implements: REQ-KEY-007 (the ARG rules)
 */
static ehem_rc update_args_ok(ehem_ctx *ctx, const char *kid,
                              const char *label, ehem_key_descr_op descr_op,
                              const uint8_t *descr, size_t descr_len)
{
    if (kid == NULL || !ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/update: kid must be exactly 32 hex chars");
    }
    switch (descr_op) {
    case EHEM_KEY_DESCR_KEEP:
    case EHEM_KEY_DESCR_REMOVE:
        if (descr != NULL || descr_len != 0) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "keymgmt/update: descr must be NULL / 0 with "
                                 "EHEM_KEY_DESCR_KEEP or _REMOVE (use "
                                 "EHEM_KEY_DESCR_SET to replace it)");
        }
        break;
    case EHEM_KEY_DESCR_SET:
        if (descr == NULL || descr_len == 0) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "keymgmt/update: EHEM_KEY_DESCR_SET needs a "
                                 "descr of 1..128 bytes (EHEM_KEY_DESCR_REMOVE "
                                 "removes it)");
        }
        if (check_descr(ctx, "keymgmt/update", descr, descr_len) != EHEM_OK) {
            return EHEM_ERR_ARG;
        }
        break;
    default:
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/update: descr_op must be "
                             "EHEM_KEY_DESCR_KEEP, _SET or _REMOVE");
    }
    if (label == NULL) {
        if (descr_op == EHEM_KEY_DESCR_KEEP) {
            return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                                 "keymgmt/update: nothing to change (label "
                                 "NULL with EHEM_KEY_DESCR_KEEP)");
        }
        return EHEM_OK;
    }
    return check_label(ctx, "keymgmt/update", label);
}

ehem_rc ehem_key_update(ehem_ctx *ctx, const char *kid, const char *label,
                        ehem_key_descr_op descr_op,
                        const uint8_t *descr, size_t descr_len)
{
    ehem_json *body_obj;
    char *body;
    char *resp = NULL;
    long status = 0;
    bool ok;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before every other check (the header's http_status 0). */
    ehem_ctx_clear_error(ctx);
    rc = update_args_ok(ctx, kid, label, descr_op, descr, descr_len);
    if (rc != EHEM_OK) {
        return rc;
    }

    /* Body {kid[,label][,descr]} in that order, each field on its own
     * (firmware 1.3.x, DEV-519 — OAS 1.3.1 4891-4896; api_keymgmt.c:1600-1678):
     * an absent label / descr is kept by the device; SET sends the std base64
     * of the bytes, REMOVE the empty string (through ehem_json_add_string —
     * add_b64_field is not used for a zero length), KEEP no member.
     * implements: REQ-KEY-007 */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    ok = ehem_json_add_string(body_obj, "kid", kid);
    if (ok && label != NULL) {
        ok = ehem_json_add_string(body_obj, "label", label);
    }
    if (ok && descr_op == EHEM_KEY_DESCR_SET) {
        ok = add_b64_field(body_obj, "descr", descr, descr_len);
    } else if (ok && descr_op == EHEM_KEY_DESCR_REMOVE) {
        ok = ehem_json_add_string(body_obj, "descr", "");
    }
    if (!ok) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    /* Success is an empty 2xx (REQ-KEY-007; the device answers an empty 200,
     * OAS 1.3.1 4959-4960), read through the empty-2xx variant: EHEM_OK means
     * the update route's OWN reply was a 2xx — an empty or token-less 200 met
     * by the bearer acquisition stays the login's EHEM_ERR_PROTOCOL (the 1.x
     * reading of any PROTOCOL / http_status 200 as success could report an
     * update that was never sent). A body is tolerated, as in 1.x.
     * `status` (the route's 2xx) is not needed beyond that.
     * implements: REQ-KEY-007 (empty-2xx success) */
    rc = ehem_proto_request_any_2xx(ctx, EHEM_HTTP_POST, "/api/keymgmt/update",
                                    body, KEYMGMT_UPD_SCOPE,
                                    EHEM_TLS_REQ_DEFAULT, &resp, &status);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* The device table decides (REQ-API-013), no remap: 400 → ARG, 404
         * (no record with this kid) → NOT_FOUND, 406 (storage failure) →
         * DEVICE, 409 (FLS / busy / not initialised / repository not ready
         * or full, a GENERIC_DER system record, a descr on an EXTAID pairing
         * record — OAS 4906-4915, 4989-4995) → STATE; 401 / 403 per
         * REQ-AUTH-003. implements: REQ-KEY-007 (the 1.3.1 statuses) */
        return rc;
    }
    free(resp);
    ehem_ctx_clear_error(ctx);
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* import (REQ-KEY-008)                                                       */
/* -------------------------------------------------------------------------- */

ehem_rc ehem_key_import(ehem_ctx *ctx, const ehem_key_import_params *params,
                        char *kid_out)
{
    ehem_json *body_obj;
    ehem_json *root = NULL;
    char *body;
    const char *kid;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before every other check (the header's http_status 0). */
    ehem_ctx_clear_error(ctx);
    if (params == NULL || kid_out == NULL || params->type == NULL ||
        params->label == NULL ||
        params->pubkey == NULL || params->pubkey_len == 0) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/import: params, type, label, a non-empty "
                             "pubkey and kid_out are required");
    }
    if (params->type[0] == '\0') {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/import: type must be non-empty");
    }
    rc = check_label(ctx, "keymgmt/import", params->label);
    if (rc == EHEM_OK) {
        rc = check_descr(ctx, "keymgmt/import", params->descr,
                         params->descr_len);
    }
    if (rc != EHEM_OK) {
        return rc;
    }
    /* The pubkey ceiling: firmware 1.3.x validates it as strict base64 of at
     * most 2592 decoded bytes — ML-DSA-87's public key (OAS 1.3.1 5091-5092;
     * api_keymgmt.c:1785-1791). The per-type exact lengths and the point
     * checks stay the device's (its 400 → EHEM_ERR_ARG).
     * implements: REQ-KEY-008 (the client-side pubkey cap) */
    if (params->pubkey_len > EHEM_KEY_PUBKEY_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/import: pubkey must be at most 2592 "
                             "bytes");
    }

    /* Body {type,label,pubkey(b64)[,mode][,descr(b64)]}. */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_add_string(body_obj, "type", params->type) ||
        !ehem_json_add_string(body_obj, "label", params->label) ||
        !add_b64_field(body_obj, "pubkey", params->pubkey, params->pubkey_len) ||
        (params->mode != NULL &&
         !ehem_json_add_string(body_obj, "mode", params->mode)) ||
        (params->descr != NULL && params->descr_len > 0 &&
         !add_b64_field(body_obj, "descr", params->descr, params->descr_len))) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/keymgmt/import",
                                 body, KEYMGMT_IMP_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* The device table (REQ-API-013), no remap: 400 (body, type, length,
         * a key the library or the public-key check rejects, the refused
         * HPKE / ECDH_RAW modes) → ARG; 409 (the key is already stored — the
         * same KID, OAS 1.3.1 5114-5118; fw 1.2.2 answered 406, history — or the storage
         * full / not ready, busy) → STATE; 406 (flash write / repository
         * read) → DEVICE; 500 → DEVICE.
         * implements: REQ-KEY-008 (the 1.3.1 import statuses) */
        return rc;
    }

    if (!ehem_json_get_string(root, "kid", &kid)) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                           "keymgmt/import: response missing 'kid'");
    } else if (!ehem_proto_is_kid_hex(kid)) {
        rc = ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                           "keymgmt/import: 'kid' is not 32 hex chars");
    } else {
        memcpy(kid_out, kid, KID_HEX_LEN);
        kid_out[KID_HEX_LEN] = '\0';
        rc = EHEM_OK;
    }
    ehem_json_free(root);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* derive (REQ-KEY-009)                                                       */
/* -------------------------------------------------------------------------- */

/* Longest derive `type` the firmware takes is 16 printable chars
 * (isvalid_label(str, 16): 1..16 bytes of 0x20..0x7E, Firmware/src/misc.c
 * :1056 at tag 1.3.1; OAS 1.3.1 11592-11596, 5243-5244) — a deterministic
 * device 400, checked locally; the name itself stays device-validated (no
 * SDK allowlist, as create: an ML-KEM / ML-DSA / unknown target is the
 * device's 400 after the IKM). */
#define KEYMGMT_TYPE_MAX 16

/*
 * Pre-validate an ehem_key_derive_params (decision D8) in the device's check
 * order (OAS 1.3.1 5178-5183: kid → label → type → peer → descr →
 * hkdf_salt; `mode` is a pass-through). Every rule is a deterministic device
 * 400, so it is refused here with EHEM_ERR_ARG, http_status 0, no I/O:
 *   - kid not 32 hex chars;
 *   - the label policy (check_label);
 *   - type empty, above 16 chars or not printable ASCII 0x20..0x7E;
 *   - the peer: AT MOST ONE of ext_kid / pubkey (both → the device's 400,
 *     api_keymgmt.c:2031-2034 at tag 1.3.1; NEITHER is valid since 1.3.0 —
 *     the HMAC SHA2 parent, DEV-481, OAS 5150-5153), a given ext_kid of 32
 *     hex chars, a pubkey of 1..EHEM_ECDH_PUBKEY_MAX bytes with no NULL
 *     pointer behind a length (the device takes 70 decoded bytes, the
 *     largest real peer is a 67-byte compressed P-521 point);
 *   - the descr policy (check_descr, the reserved EXTAID included);
 *   - hkdf_salt: 1..EHEM_HKDF_SALT_MAX (128) bytes when given, no NULL
 *     pointer behind a length (OAS 11629-11636, 5249-5250: an empty salt is a
 *     400).
 *
 * implements: REQ-KEY-009 (the pre-validation; the optional peer)
 */
static ehem_rc derive_params_ok(ehem_ctx *ctx,
                                const ehem_key_derive_params *p)
{
    static const char what[] = "keymgmt/derive";
    bool have_ext = (p->ext_kid != NULL);
    bool have_pub = (p->pubkey != NULL || p->pubkey_len != 0);
    size_t n;
    size_t i;
    bool ok;
    ehem_rc rc;

    if (!ehem_proto_is_kid_hex(p->kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: kid must be exactly 32 hex chars", what);
    }
    rc = check_label(ctx, what, p->label);
    if (rc != EHEM_OK) {
        return rc;
    }
    n = strlen(p->type);
    ok = (n >= 1 && n <= KEYMGMT_TYPE_MAX);
    for (i = 0; ok && i < n; i++) {
        unsigned char c = (unsigned char)p->type[i];
        ok = (c >= 0x20 && c <= 0x7E);
    }
    if (!ok) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: type must be 1..16 printable ASCII chars",
                             what);
    }
    if (have_ext && have_pub) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: give at most one peer (ext_kid or pubkey), "
                             "not both", what);
    }
    if (have_ext && !ehem_proto_is_kid_hex(p->ext_kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: ext_kid must be exactly 32 hex chars", what);
    }
    if (have_pub &&
        (p->pubkey == NULL || p->pubkey_len == 0 ||
         p->pubkey_len > EHEM_ECDH_PUBKEY_MAX)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: pubkey must be 1..%d bytes", what,
                             EHEM_ECDH_PUBKEY_MAX);
    }
    rc = check_descr(ctx, what, p->descr, p->descr_len);
    if (rc != EHEM_OK) {
        return rc;
    }
    if ((p->hkdf_salt == NULL && p->hkdf_salt_len != 0) ||
        (p->hkdf_salt != NULL &&
         (p->hkdf_salt_len == 0 || p->hkdf_salt_len > EHEM_HKDF_SALT_MAX))) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: hkdf_salt must be 1..%d bytes (NULL / 0 "
                             "omits it)", what, EHEM_HKDF_SALT_MAX);
    }
    return EHEM_OK;
}

/*
 * POST /api/keymgmt/derive: the device stores HKDF-SHA512(salt = hkdf_salt
 * or none, IKM, info "encedo-derive:v1:<type lowercase>") — IKM the full
 * ECDH Z of kid and the peer, or the HMAC SHA2 parent's secret with no peer
 * (OAS 1.3.1 5142-5162; Firmware/src/api_keymgmt.c:47-75, 2025-2056 at tag
 * 1.3.1). The SDK builds the body and maps the outcome; the KDF is the
 * device's. The reply's record goes to `record_out` as create's
 * (new_key_reply).
 *
 * implements: REQ-KEY-009, REQ-KEY-012 (record_out, return_pubkey)
 */
ehem_rc ehem_key_derive(ehem_ctx *ctx, const ehem_key_derive_params *params,
                        char *kid_out, ehem_key_details **record_out)
{
    ehem_json *body_obj;
    ehem_json *root = NULL;
    char *body;
    bool have_ext;
    bool have_pub;
    ehem_rc rc;

    if (record_out != NULL) {
        *record_out = NULL;           /* NULL on every failure (REQ-KEY-012) */
    }
    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before every other check, so a refusal never shows the previous
     * call's status (the header's http_status 0). */
    ehem_ctx_clear_error(ctx);
    if (params == NULL || kid_out == NULL || params->kid == NULL ||
        params->label == NULL || params->type == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/derive: params, kid, label, type and "
                             "kid_out are required");
    }
    rc = check_return_pubkey(ctx, "keymgmt/derive", params->return_pubkey,
                             record_out);
    if (rc != EHEM_OK) {
        return rc;
    }
    rc = derive_params_ok(ctx, params);
    if (rc != EHEM_OK) {
        return rc;
    }
    have_ext = (params->ext_kid != NULL);
    have_pub = (params->pubkey != NULL);

    /* Body {kid,label,type[,ext_kid|pubkey(b64)][,mode][,descr(b64)]
     * [,hkdf_salt(b64)][,return_pubkey]} in that order (the JSON layer
     * preserves insertion order — REQ-BUILD-003). No peer member at all
     * selects the HMAC parent (the device tests the members' presence,
     * api_keymgmt.c:2046-2049 at tag 1.3.1). `type` and `mode` pass through
     * verbatim. `return_pubkey` is a JSON true, last, only when asked (a
     * non-boolean reads as false, OAS 1.3.1 11637-11640). */
    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_add_string(body_obj, "kid", params->kid) ||
        !ehem_json_add_string(body_obj, "label", params->label) ||
        !ehem_json_add_string(body_obj, "type", params->type) ||
        (have_ext &&
         !ehem_json_add_string(body_obj, "ext_kid", params->ext_kid)) ||
        (have_pub &&
         !add_b64_field(body_obj, "pubkey", params->pubkey,
                        params->pubkey_len)) ||
        (params->mode != NULL &&
         !ehem_json_add_string(body_obj, "mode", params->mode)) ||
        (params->descr != NULL && params->descr_len > 0 &&
         !add_b64_field(body_obj, "descr", params->descr,
                        params->descr_len)) ||
        (params->hkdf_salt != NULL &&
         !add_b64_field(body_obj, "hkdf_salt", params->hkdf_salt,
                        params->hkdf_salt_len)) ||
        (params->return_pubkey != 0 &&
         !ehem_json_add_bool(body_obj, "return_pubkey", true))) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/keymgmt/derive",
                                 body, KEYMGMT_GEN_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        /* The device table (REQ-API-013), no remap: 400 (a malformed field,
         * an unknown printable mode; after the IKM an ML-KEM / ML-DSA /
         * unknown target or a misplaced HPKE mode) → ARG; 406 (the IKM
         * failed — unusable parent or peer —, or an HKDF / storage / memory
         * failure) → DEVICE; 409 (the derived key is already stored — the
         * same KID, OAS 1.3.1 5170-5171, 5273-5277; fw 1.2.2 answered 406, history — or the
         * user storage full, FLS, busy, not initialised) → STATE; 500 (the
         * reply could not be built; the key is stored) → DEVICE.
         * implements: REQ-KEY-009 (the 1.3.1 derive statuses) */
        return rc;
    }

    /* kid_out first, then the record when asked for (REQ-KEY-012). */
    rc = new_key_reply(ctx, root, "keymgmt/derive", kid_out, record_out);
    ehem_json_free(root);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* search                                                                     */
/* -------------------------------------------------------------------------- */

/* Build the wire `descr` for a search: base64(pattern) with the mode's anchor
 * ('^' prefix / '$' suffix / none). *out is heap, caller frees. */
static ehem_rc build_search_descr(ehem_key_search_mode mode,
                                  const uint8_t *pattern, size_t pattern_len,
                                  char **out)
{
    size_t enc = ehem_b64_std_encoded_len(pattern_len);
    char *descr = malloc(enc + 2);   /* +1 anchor, +1 NUL */
    size_t w;

    if (descr == NULL) {
        return EHEM_ERR_NOMEM;
    }
    if (mode == EHEM_KEY_SEARCH_PREFIX) {
        descr[0] = '^';
        w = ehem_b64_std_encode(pattern, pattern_len, descr + 1, enc + 1);
    } else {
        w = ehem_b64_std_encode(pattern, pattern_len, descr, enc + 1);
    }
    if (w == (size_t)-1) {
        free(descr);
        return EHEM_ERR_NOMEM;        /* only fails on bad args/capacity */
    }
    if (mode == EHEM_KEY_SEARCH_SUFFIX) {
        descr[w] = '$';
        descr[w + 1] = '\0';
    }
    *out = descr;
    return EHEM_OK;
}

/* One search POST → a page. No status is remapped (REQ-KEY-002 rev 2): on
 * firmware 1.3.x a search that matches nothing is a 200 with an empty `list`
 * (OAS 1.3.1 4431), and a 404 only means the exact route did not match (OAS
 * 4529-4530) — the 1.x 404 → empty-page remap would hide that error.
 *
 * Body {descr, offset, limit[, type][, mode][, return_pubkey]} in that order,
 * each filter only when set in `params` (REQ-KEY-011): `type` and `mode`
 * verbatim — no allowlist, the device's 400 for an unknown or GENERIC_DER
 * type and an unknown or empty mode maps to ARG (firmware api_keymgmt.c:
 * 369-426 at tag 1.3.1), and a later firmware's names need no SDK change —
 * and `"return_pubkey": true` for a nonzero `with_pubkey` (honoured only
 * with the device's pubkey_in_search policy, api_keymgmt.c:428-432). With no
 * filter the body is REQ-KEY-002's exactly.
 *
 * implements: REQ-KEY-002 (no 404 remap; the device table decides: 400 → ARG,
 * 404 → NOT_FOUND, 409 → STATE, 500 → DEVICE), REQ-KEY-011 (the filters) */
static ehem_rc search_one_page(ehem_ctx *ctx,
                               const ehem_key_search_params *params,
                               const char *descr, size_t offset, size_t limit,
                               ehem_key_page **out)
{
    ehem_json *body_obj;
    ehem_json *root = NULL;
    char *body;
    ehem_rc rc;

    body_obj = ehem_json_new_object();
    if (body_obj == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_add_string(body_obj, "descr", descr) ||
        !ehem_json_add_int64(body_obj, "offset", (int64_t)offset) ||
        !ehem_json_add_int64(body_obj, "limit", (int64_t)limit) ||
        (params->type != NULL &&
         !ehem_json_add_string(body_obj, "type", params->type)) ||
        (params->mode != NULL &&
         !ehem_json_add_string(body_obj, "mode", params->mode)) ||
        (params->with_pubkey != 0 &&
         !ehem_json_add_bool(body_obj, "return_pubkey", true))) {
        ehem_json_free(body_obj);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    body = ehem_json_print(body_obj);
    ehem_json_free(body_obj);
    if (body == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_POST, "/api/keymgmt/search",
                                 body, KEYMGMT_SEARCH_SCOPE, EHEM_TLS_REQ_DEFAULT,
                                 &root);
    ehem_json_string_free(body);
    if (rc != EHEM_OK) {
        return rc;   /* device table (REQ-API-013); 401/403 per AUTH-003 */
    }

    rc = parse_key_page(ctx, root, "keymgmt/search", out);
    ehem_json_free(root);
    return rc;
}

/*
 * The search pre-validation (no I/O) shared by ehem_key_search /
 * ehem_key_search_all, after the NULL ctx / out checks: params present, a
 * pattern of 1..EHEM_KEY_SEARCH_PATTERN_MAX bytes, a `match` inside the enum.
 * Each is a deterministic device 400 (OAS 1.3.1 4424, 4515-4517; decision D8).
 * Records the detail and returns EHEM_ERR_ARG on a violation.
 *
 * implements: REQ-KEY-002 (the pattern bounds and the params struct)
 */
static ehem_rc search_params_ok(ehem_ctx *ctx, const char *what,
                                const ehem_key_search_params *params)
{
    if (params == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: params is NULL", what);
    }
    if (params->pattern == NULL || params->pattern_len == 0 ||
        params->pattern_len > EHEM_KEY_SEARCH_PATTERN_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: the pattern must be 1..128 bytes", what);
    }
    if (params->match != EHEM_KEY_SEARCH_SUBSTRING &&
        params->match != EHEM_KEY_SEARCH_PREFIX &&
        params->match != EHEM_KEY_SEARCH_SUFFIX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "%s: unknown match mode", what);
    }
    return EHEM_OK;
}

ehem_rc ehem_key_search(ehem_ctx *ctx, const ehem_key_search_params *params,
                        size_t offset, size_t limit, ehem_key_page **out)
{
    char *descr;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before every other check (the header's http_status 0). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/search: out is NULL");
    }
    *out = NULL;
    rc = search_params_ok(ctx, "keymgmt/search", params);
    if (rc != EHEM_OK) {
        return rc;
    }
    /* offset / limit are JSON numbers 0..65535 on the device (OAS 1.3.1
     * 11437-11452); a larger one is its 400. */
    if (offset > KEYMGMT_SEARCH_NUM_MAX || limit > KEYMGMT_SEARCH_NUM_MAX) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/search: offset and limit must be at most "
                             "65535");
    }

    rc = build_search_descr(params->match, params->pattern,
                            params->pattern_len, &descr);
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, rc, 0, NULL, "out of memory");
    }
    rc = search_one_page(ctx, params, descr, offset, limit, out);
    free(descr);
    return rc;
}

/* implements: REQ-KEY-002 (the walk advances by the entries and ends on a page
 * without entries or offset >= total, never on "fewer than requested";
 * merged: total / deleted / invalid latest, listed = slots = entries),
 * REQ-KEY-011 (the filters ride on every page; a PQC-cut page — 3 ML-KEM /
 * ML-DSA matches with public keys — continues at offset + 3) */
ehem_rc ehem_key_search_all(ehem_ctx *ctx, const ehem_key_search_params *params,
                            ehem_key_page **out)
{
    char *descr;
    ehem_key_page *acc;
    size_t offset = 0;
    ehem_rc rc;

    if (ctx == NULL) {
        return EHEM_ERR_ARG;
    }
    /* Cleared before every other check (the header's http_status 0). */
    ehem_ctx_clear_error(ctx);
    if (out == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/search: out is NULL");
    }
    *out = NULL;
    rc = search_params_ok(ctx, "keymgmt/search", params);
    if (rc != EHEM_OK) {
        return rc;
    }

    rc = build_search_descr(params->match, params->pattern,
                            params->pattern_len, &descr);
    if (rc != EHEM_OK) {
        return ehem_ctx_fail(ctx, rc, 0, NULL, "out of memory");
    }

    acc = calloc(1, sizeof *acc);
    if (acc == NULL) {
        free(descr);
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }

    for (;;) {
        ehem_key_page *page = NULL;
        size_t listed;

        rc = search_one_page(ctx, params, descr, offset, KEYMGMT_WALK_PAGE,
                             &page);
        if (rc != EHEM_OK) {
            free(descr);
            ehem_key_page_free(acc);
            return rc;
        }
        /* Search counts `invalid` from the start of the storage on every page
         * (OAS 1.3.1 4451-4453), so the latest value is the whole answer — a
         * sum would count the same records again. */
        acc->total   = page->total;
        acc->deleted = page->deleted;
        acc->invalid = page->invalid;
        listed = page->listed;
        if (!page_append(acc, page)) {
            ehem_key_page_free(page);
            free(descr);
            ehem_key_page_free(acc);
            return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
        }
        ehem_key_page_free(page);

        /* Search pages hold no unreadable slots: the next page starts after
         * this page's entries. Only a page with no entries (or offset >=
         * total — `total` counts every record, so the matches never exceed
         * it) ends the walk; a short page does not (the PQC public-key cut of
         * REQ-KEY-011 ends a page early). */
        offset += listed;
        if (listed == 0 || (int64_t)offset >= acc->total) {
            break;
        }
    }

    acc->slots = acc->listed;
    free(descr);
    *out = acc;
    return EHEM_OK;
}

/* -------------------------------------------------------------------------- */
/* get (single key by kid)                                                    */
/* -------------------------------------------------------------------------- */

/*
 * Parse a get response — firmware 1.3.x's list-style record `{created, type,
 * label, descr, updated, pubkey | der}` without a kid (OAS 1.3.1 4551-4612,
 * KeyObject 11218-11225) — into caller-owned details. `type` is required;
 * everything else is optional (absent → NULL / 0; an undecodable base64 field
 * reads as absent, decode_opt_b64). At most one of pubkey / der is present.
 * The create / derive reply record (new_key_reply, only when it has a `type`;
 * its `kid` member is ignored here) is parsed by the same function.
 *
 * implements: REQ-KEY-003 (the get record: label and created stored),
 * REQ-KEY-012 (the same parser for the create / derive record)
 */
static ehem_rc parse_key_details(ehem_ctx *ctx, const ehem_json *root,
                                 ehem_key_details **out)
{
    ehem_key_details *d = calloc(1, sizeof *d);
    const char *type;

    if (d == NULL) {
        return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (!ehem_json_get_string(root, "type", &type)) {
        ehem_key_details_free(d);
        return ehem_ctx_fail(ctx, EHEM_ERR_PROTOCOL, 200, NULL,
                             "keymgmt/get: missing required field 'type'");
    }
    d->type = dup_str(type);
    if (d->type == NULL) {
        goto oom;
    }
    if (!opt_str(root, "label", &d->label)) {
        goto oom;
    }
    ehem_json_get_int64(root, "created", &d->created);
    ehem_json_get_int64(root, "updated", &d->updated);
    if (!decode_opt_b64(root, "pubkey", &d->pubkey, &d->pubkey_len) ||
        !decode_opt_b64(root, "der", &d->der, &d->der_len) ||
        !decode_opt_b64(root, "descr", &d->descr, &d->descr_len)) {
        goto oom;
    }

    *out = d;
    return EHEM_OK;

oom:
    ehem_key_details_free(d);
    return ehem_ctx_fail(ctx, EHEM_ERR_NOMEM, 0, NULL, "out of memory");
}

ehem_rc ehem_key_get(ehem_ctx *ctx, const char *kid, ehem_key_details **out)
{
    char path[64];
    char scope[64];
    ehem_json *root = NULL;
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
                             "keymgmt/get: kid and out are required");
    }
    if (!ehem_proto_is_kid_hex(kid)) {
        return ehem_ctx_fail(ctx, EHEM_ERR_ARG, 0, NULL,
                             "keymgmt/get: kid must be exactly 32 hex chars");
    }

    /* Exact per-key scope keymgmt:use:<kid>, the text the path carries —
     * firmware 1.3.x compares it case-sensitively (OAS 1.3.1 4563-4566); the
     * token is shared with the crypto operations on this key (REQ-KEY-003). */
    snprintf(path, sizeof path, "/api/keymgmt/get/%s", kid);
    snprintf(scope, sizeof scope, "keymgmt:use:%s", kid);

    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, path, NULL, scope,
                                 EHEM_TLS_REQ_DEFAULT, &root);
    if (rc != EHEM_OK) {
        /* device table (REQ-API-013): 404 → NOT_FOUND, 406 (storage) →
         * DEVICE, 409 → STATE, 500 → DEVICE */
        return rc;
    }
    rc = parse_key_details(ctx, root, out);
    ehem_json_free(root);
    return rc;
}

void ehem_key_details_free(ehem_key_details *details)
{
    if (details == NULL) {
        return;
    }
    free(details->type);
    free(details->label);
    free(details->pubkey);
    free(details->der);
    free(details->descr);
    free(details);
}

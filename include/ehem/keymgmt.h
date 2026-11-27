/*
 * keymgmt.h — Encedo HEM C SDK, key-management protocol bindings.
 *
 * implements: REQ-KEY-001, REQ-KEY-002, REQ-KEY-003, REQ-KEY-005, REQ-KEY-006,
 *             REQ-KEY-008, REQ-API-005
 *
 * The key repository is the M3 foundation (ARCHITECTURE.md §6, §11): every key
 * the device holds — including its own TLS material and paired-authenticator
 * public keys — is enumerable here; filtering/protection is the caller's job
 * (hem-tool's REQ-TOOL-005, encedo-hem-tool). This header covers the paginated inventory:
 *
 *   - ehem_key_list()      one page over GET /api/keymgmt/list[/{offset}[/{limit}]]
 *   - ehem_key_list_all()  the whole repository, walked into one merged page
 *
 * Both parse firmware 1.3.x's `{offset, deleted, invalid, total, listed,
 * list:[…]}` envelope into a caller-owned ehem_key_page (tolerant parsing,
 * ARCHITECTURE.md §6). Search (REQ-KEY-002) returns the identical envelope and
 * reuses these structs.
 */
#ifndef EHEM_KEYMGMT_H
#define EHEM_KEYMGMT_H

#include <stddef.h>
#include <stdint.h>

#include "ehem/ehem.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * One key's metadata, as carried by a list/search entry. `kid` and `type` are
 * always present (a missing one is EHEM_ERR_PROTOCOL); the rest are optional —
 * an absent string is NULL, an absent/empty `descr` is NULL with descr_len 0.
 * All memory is owned by the enclosing ehem_key_page and released by
 * ehem_key_page_free(); no field is freed individually.
 */
typedef struct ehem_key_entry {
    char    *kid;        /* 32-char hex key id (wire format preserved) */
    char    *type;       /* the device's type string verbatim — the flag-set
                          * form "ATT,PKEY,ExDSA,ED25519", or the bare name for
                          * a key without flags ("AES256"); classify it with
                          * ehem_key_type_parse() */
    char    *label;      /* human label as stored (NULL when absent) */

    /* Opaque per-key blob (base64-decoded from the wire `descr`), at most
     * EHEM_KEY_DESCR_MAX bytes. The device omits the field when empty, so
     * descr is NULL / descr_len 0 in that case. */
    uint8_t *descr;
    size_t   descr_len;

    int64_t  created;    /* creation time, unix seconds (0 if the device omits it) */
    int64_t  updated;    /* last-update time, unix seconds (0 if omitted) */
} ehem_key_entry;

/*
 * One page of a listing (ehem_key_list) or a search (ehem_key_search), or the
 * whole repository merged into a single page (ehem_key_list_all,
 * ehem_key_search_all). Caller-owned; release with ehem_key_page_free().
 *
 * Firmware 1.3.x's page counts SLOTS: a record whose flash CRC fails takes its
 * page slot in a listing (counted in the wire `listed` and in `invalid`, absent
 * from `list`), so `listed` below keeps its 1.x meaning — the entries in
 * `entries` — and the wire `listed` is `slots` (OAS 1.3.1 4149-4152,
 * 11332-11362). Absent counters read as 0, an absent wire `listed` as the
 * entry count (tolerant parsing); a wire `listed` below the entry count (or
 * above the path bound 999999999) reads as the entry count.
 *
 * Merged pages: ehem_key_list_all — offset 0, `total` / `deleted` from the
 * latest page, `listed` the entries gathered, `slots` and `invalid` summed
 * over the pages; ehem_key_search_all — offset 0, `total` / `deleted` /
 * `invalid` from the latest page (search repeats `invalid` on every page),
 * `listed` and `slots` the entries gathered.
 */
typedef struct ehem_key_page {
    int64_t         offset;   /* effective offset the device applied (echo) */
    int64_t         total;    /* valid (not deleted) records in the WHOLE
                               * storage, unreadable ones included — for a
                               * search too: it is NOT the number of matches */
    size_t          listed;   /* number of entries below */
    size_t          slots;    /* the wire `listed`: page slots used — list:
                               * entries + unreadable records of this page;
                               * search: the entries (unreadable records take
                               * no slot there) */
    int64_t         deleted;  /* deleted records (holes) in the whole storage */
    int64_t         invalid;  /* records met that cannot be read (flash CRC
                               * error): list — those on this page; search —
                               * every one from the start of the storage up to
                               * the page's end, before `offset` included */
    ehem_key_entry *entries;  /* `listed` entries; NULL exactly when listed == 0 */
} ehem_key_page;

/*
 * Fetch ONE page of the key inventory: GET /api/keymgmt/list[/{offset}[/{limit}]]
 * (scope "keymgmt:list"). `offset` skips that many records (0 = from the start);
 * `limit` requests at most that many page slots (0 = the device default of 15;
 * the SDK never puts a limit of 0 in the path — the device would answer an
 * empty page). The device caps the effective limit at 15 regardless of what is
 * asked, so a caller wanting the whole repository should use
 * ehem_key_list_all(). The next page starts at `offset + out->slots`.
 *
 * `flags` selects options of the call; NO bit is defined yet (a public-key bit
 * arrives with REQ-KEY-010), so pass 0 — any set bit is EHEM_ERR_ARG with no
 * I/O. Path forms with flags 0: offset 0 and limit 0 → /api/keymgmt/list;
 * limit 0 → /list/{offset}; otherwise /list/{offset}/{limit}.
 *
 * On success writes *out (caller frees with ehem_key_page_free) and returns
 * EHEM_OK; otherwise returns an ehem_rc, leaves *out NULL, and records detail on
 * the context. EHEM_ERR_ARG (no I/O) on a NULL ctx/out, a set `flags` bit, or
 * an `offset` or `limit` above 999999999 (the device's path bound). A missing
 * `kid`/`type` in any entry is EHEM_ERR_PROTOCOL. Device statuses (the 2.0
 * table, docs/API-GUIDE.md "Error model"): 409 (self-test failure state, not
 * initialised, busy) → EHEM_ERR_STATE; 500 (repository not ready, out of
 * memory, a corrupted record length met by the walk, a storage full to its
 * last chunk while the page did not fill) → EHEM_ERR_DEVICE; 400 (path — not
 * reachable through this call) → EHEM_ERR_ARG; 401/403 map per REQ-AUTH-003.
 * `http_status` in ehem_last_error() carries the device status.
 */
EHEM_API ehem_rc ehem_key_list(ehem_ctx *ctx, size_t offset, size_t limit,
                               unsigned flags, ehem_key_page **out);

/*
 * Walk the ENTIRE key repository and return every key merged into one page
 * (merged-page fields: see ehem_key_page). The walk reads pages of 10 slots and
 * starts each next page at `offset + slots` — the device's page slots, so a
 * page with unreadable records neither repeats entries nor ends the walk early
 * — and it ends on a page with no slots or once `offset >= total`; never on
 * "fewer than requested" (unreadable records and the device's 15-cap both end
 * a page early).
 *
 * `flags` as ehem_key_list() (pass 0). Same ownership and error contract as
 * ehem_key_list(). On any page failure the partial result is released and
 * *out is left NULL.
 */
EHEM_API ehem_rc ehem_key_list_all(ehem_ctx *ctx, unsigned flags,
                                   ehem_key_page **out);

/* Release a key page from ehem_key_list()/ehem_key_list_all(). NULL is a no-op. */
EHEM_API void ehem_key_page_free(ehem_key_page *page);

/* ==========================================================================
 * Key creation + deletion (authenticated).
 * implements: REQ-KEY-005 (create, scope "keymgmt:gen"),
 *             REQ-KEY-004 (delete, scope "keymgmt:del")
 * ========================================================================== */

/* Buffer size — including the NUL — an ehem_key_create() caller must provide for
 * the returned key id (16 bytes rendered as 32 hex chars). */
#define EHEM_KID_HEX_SIZE 33

/*
 * Record limits of firmware 1.3.x (OAS 1.3.1 11397-11415, 11424, 11555), all
 * checked client-side before any I/O (EHEM_ERR_ARG, http_status 0):
 *   - EHEM_KEY_LABEL_MAX — a label is 1..64 bytes of printable ASCII
 *     (0x20..0x7E): create, import, derive, update;
 *   - EHEM_KEY_DESCR_MAX — a descr is at most 128 raw bytes (the device reads
 *     it back in full): create, import, derive, update. A descr whose first 6
 *     bytes are "EXTAID" is reserved — it marks a paired authenticator's
 *     record (REQ-AUTH-006) and the device refuses it with 400 in those four
 *     calls — so the SDK refuses it too (a 5-byte "EXTAI", or "EXTAID" later
 *     than byte 0, is an ordinary descr);
 *   - EHEM_KEY_SEARCH_PATTERN_MAX — a search pattern is 1..128 raw bytes;
 *   - EHEM_KEY_PUBKEY_MAX — an imported public key is at most 2592 bytes
 *     (an ML-DSA-87 public key; each type needs its exact length, the
 *     device's check).
 */
#define EHEM_KEY_LABEL_MAX          64
#define EHEM_KEY_DESCR_MAX          128
#define EHEM_KEY_SEARCH_PATTERN_MAX 128
#define EHEM_KEY_PUBKEY_MAX         2592

/*
 * Parameters for ehem_key_create(). `type` and `label` are required; `mode` and
 * `descr` are optional (NULL / 0 to omit). The SDK keeps no type or mode
 * allowlist and no default: both pass through as given and the device is the
 * authority (an unknown type or mode is its 400 → EHEM_ERR_ARG).
 */
typedef struct ehem_key_create_params {
    /* Type name, case-sensitive — the 24 that firmware 1.3.1 creates (OAS
     * 11417-11420): "SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1",
     * "CURVE25519", "CURVE448", "ED25519", "ED448", "MLKEM512", "MLKEM768",
     * "MLKEM1024", "MLDSA44", "MLDSA65", "MLDSA87", the HMAC keys "SHA2-256",
     * "SHA2-384", "SHA2-512", "SHA3-256", "SHA3-384", "SHA3-512", "SHA1" (a
     * 20-byte HOTP / TOTP seed, usable only by the OTP operation) and
     * "AES128", "AES192", "AES256" ("AES256" also serves ChaCha20-Poly1305).
     * AES has no dash; HMAC uses the raw hash name; "GENERIC_DER" is never
     * creatable (400). */
    const char    *type;

    /* Human label, pre-validated client-side: 1..EHEM_KEY_LABEL_MAX (64)
     * bytes of printable ASCII 0x20..0x7E. NULL, empty, longer, or another
     * byte is EHEM_ERR_ARG with no I/O. */
    const char    *label;

    /* Optional usage mode, passed verbatim (case-sensitive); NULL omits it.
     * Firmware 1.3.1 knows six literals (OAS 4742-4765, 11227-11241):
     * "ECDH", "ExDSA", "ECDH,ExDSA", "ECDH_RAW", "ECDH_RAW,ExDSA", "HPKE".
     * Their effect by type:
     *   - SECP*: exactly the mode's flags, and NONE without a mode — a NIST
     *     key created without a mode can neither sign nor agree (firmware
     *     1.2.2 defaulted to ECDH); "ECDH_RAW" is ECDH plus the raw flag (the
     *     raw ECDH secret is returned without the device's raw_ecdh_enabled
     *     policy); "HPKE" alone for P-256 / P-384 / P-521 (an HPKE-only key);
     *   - CURVE25519 / CURVE448: ECDH always (plus ECDH_RAW with an
     *     "ECDH_RAW…" mode), or HPKE alone with mode "HPKE";
     *   - ED25519: ExDSA always, plus ECDH (used as X25519) / ECDH_RAW from
     *     the mode;
     *   - ML-KEM: PQC, plus HPKE with mode "HPKE";
     *   - ED448, ML-DSA and the symmetric types ignore the mode.
     * "HPKE" on any other type is a device 400 → EHEM_ERR_ARG. The device
     * silently IGNORES an empty, non-printable or longer-than-16-character
     * mode (the key is then created without those flags, OAS 11494-11496). */
    const char    *mode;

    /* Optional opaque blob stored with the key; the SDK base64-encodes these raw
     * bytes for the wire. NULL / descr_len 0 omits the field. At most
     * EHEM_KEY_DESCR_MAX (128) bytes and not starting with the 6 bytes
     * "EXTAID" (reserved — see the limits above); otherwise EHEM_ERR_ARG with
     * no I/O. */
    const uint8_t *descr;
    size_t         descr_len;
} ehem_key_create_params;

/*
 * Generate a key on the device: POST /api/keymgmt/create (scope "keymgmt:gen").
 * On success writes the new key id (32 hex chars + NUL) into `kid_out` — a
 * caller-provided buffer of at least EHEM_KID_HEX_SIZE bytes — and returns
 * EHEM_OK. The KID is the first 16 bytes of SHA-1 of the public key
 * (asymmetric) or of the secret (symmetric).
 *
 * EHEM_ERR_ARG (no network I/O, http_status 0) on a NULL argument, a missing
 * type/label, or a label / descr outside the limits above. Device statuses
 * (the 2.0 table, docs/API-GUIDE.md "Error model"): 400 (an unknown type or
 * mode, a mode the type does not take, a malformed field, the reserved descr)
 * → EHEM_ERR_ARG with http_status 400; 406 (RNG / key-generation error, out of
 * memory, a flash write or repository read failure) → EHEM_ERR_DEVICE; 409
 * (self-test failure state, busy, not initialised, repository not ready, or
 * the user part of the storage full — the last 8128 B are reserved for system
 * records) → EHEM_ERR_STATE; 500 (out of memory; the key may already be
 * stored) → EHEM_ERR_DEVICE; 401/403 map per REQ-AUTH-003. The returned kid
 * is suitable for ehem_key_delete() and the per-key crypto scopes.
 */
EHEM_API ehem_rc ehem_key_create(ehem_ctx *ctx,
                                 const ehem_key_create_params *params,
                                 char *kid_out);

/*
 * Delete a key: DELETE /api/keymgmt/delete/{kid} (scope "keymgmt:del"). `kid`
 * is validated client-side (exactly 32 hex chars, else EHEM_ERR_ARG with no
 * network I/O). Deletion is immediate and irreversible: firmware 1.3.x
 * deletes a record of ANY type with that KID — user keys, imported public
 * keys, the TLS key and certificate, the attestation key, a paired
 * authenticator's EXTAID record (which unpairs it) — and every copy of it.
 * The key material is overwritten from byte 16 on; the space is reused only
 * after a defrag. Returns EHEM_OK on the device's empty 200.
 *
 * Errors (the device status table, docs/API-GUIDE.md "Error model"):
 * HTTP 404 (no record with this KID) → EHEM_ERR_NOT_FOUND; 406 (a storage
 * failure: out of memory, a failed flash wipe, a CRC failure — on a storage
 * full to its last chunk also a KID that does not exist) → EHEM_ERR_DEVICE;
 * 409 (self-test failure state, not initialised, busy, repository not
 * ready) → EHEM_ERR_STATE; 401/403 map per REQ-AUTH-003. `http_status` in
 * ehem_last_error() carries the device status. The SDK applies no
 * protected-key policy — that safeguard lives in hem-tool (encedo-hem-tool,
 * its REQ-TOOL-005/006).
 * implements: REQ-KEY-004
 */
EHEM_API ehem_rc ehem_key_delete(ehem_ctx *ctx, const char *kid);

/* ==========================================================================
 * Key search by descr pattern (authenticated, scope "keymgmt:search").
 * implements: REQ-KEY-002
 * ========================================================================== */

/*
 * How a search pattern matches against a key's stored `descr` blob. The device
 * selects the mode from the raw query's shape (a leading '^', a trailing '$', or
 * neither); this enum is the SDK's typed spelling — the caller passes raw bytes
 * and the SDK forms the base64 + anchor itself.
 */
typedef enum ehem_key_search_mode {
    EHEM_KEY_SEARCH_SUBSTRING = 0,  /* descr contains the pattern (no anchor) */
    EHEM_KEY_SEARCH_PREFIX,         /* descr starts with the pattern ('^')    */
    EHEM_KEY_SEARCH_SUFFIX          /* descr ends with the pattern ('$')      */
} ehem_key_search_mode;

/*
 * What ehem_key_search() / ehem_key_search_all() look for. Caller-allocated;
 * zero it before setting the fields (a later 2.0 field — the type, mode and
 * public-key options of REQ-KEY-011 — is appended and reads 0 / NULL as "not
 * set"):
 *   - pattern / pattern_len — the RAW bytes to look for, 1..
 *     EHEM_KEY_SEARCH_PATTERN_MAX (128); the SDK base64-encodes them and adds
 *     the anchor of `match` (callers never handle base64);
 *   - match — EHEM_KEY_SEARCH_PREFIX (a leading '^'), _SUFFIX (a trailing
 *     '$') or _SUBSTRING (no anchor). A descr shorter than the pattern, and a
 *     record without a descr, never match.
 */
typedef struct ehem_key_search_params {
    const uint8_t       *pattern;
    size_t               pattern_len;
    ehem_key_search_mode match;
} ehem_key_search_params;

/*
 * Search the repository by `descr` pattern: POST /api/keymgmt/search (scope
 * "keymgmt:search"), body {descr, offset, limit}. `offset` skips that many
 * MATCHING records, `limit` asks for at most that many entries (both 0..65535,
 * sent as given; the device caps the effective limit at 15, and a limit of 0
 * is its empty page). The result is the same caller-owned ehem_key_page as
 * ehem_key_list() (free with ehem_key_page_free): `total` counts every valid
 * record in the storage — NOT the matches (OAS 1.3.1 4450-4453) —, `slots`
 * equals `listed`, and `invalid` counts the unreadable records met from the
 * start of the storage (every page repeats it). The next page starts at
 * `offset + out->listed`.
 *
 * Returns EHEM_OK with a populated page or, when nothing matched, an EMPTY one
 * (firmware 1.3.x answers no match with a 200 and an empty list). EHEM_ERR_ARG
 * (no I/O, http_status 0) on a NULL ctx / params / out, a NULL pattern, a
 * pattern_len of 0 or above EHEM_KEY_SEARCH_PATTERN_MAX, a `match` outside the
 * enum, or an `offset` / `limit` above 65535 — each a request the device
 * would refuse with 400. Device statuses (the 2.0 table, no remap): 400 (the
 * body) → EHEM_ERR_ARG with http_status 400; 404 (the route did not match —
 * no longer "nothing matched", the 1.x remap to an empty page is gone) →
 * EHEM_ERR_NOT_FOUND; 409 (self-test failure state, not initialised, busy) →
 * EHEM_ERR_STATE; 500 (repository not ready, out of memory, a corrupted record
 * length met by the walk — firmware 1.2.2's 410) → EHEM_ERR_DEVICE; 401/403
 * map per REQ-AUTH-003. The SDK always authenticates (the device's anonymous
 * prefix search is not bound in 2.0.0).
 */
EHEM_API ehem_rc ehem_key_search(ehem_ctx *ctx,
                                 const ehem_key_search_params *params,
                                 size_t offset, size_t limit,
                                 ehem_key_page **out);

/*
 * Walk EVERY match for `params` and return them merged into one page
 * (merged-page fields: see ehem_key_page). The walk reads pages of 10 and
 * advances by each page's entries; it ends on a page with no entries (or once
 * the offset reaches `total`), never on "fewer than requested". Same
 * pre-validation (no offset / limit here), ownership and error contract as
 * ehem_key_search(); a no-match search yields an empty page (EHEM_OK).
 */
EHEM_API ehem_rc ehem_key_search_all(ehem_ctx *ctx,
                                     const ehem_key_search_params *params,
                                     ehem_key_page **out);

/* ==========================================================================
 * Single-key read (authenticated, per-key scope "keymgmt:use:<kid>").
 * implements: REQ-KEY-003
 * ========================================================================== */

/*
 * One key's record, as read by ehem_key_get(): firmware 1.3.x returns the same
 * list-style record a list entry carries (OAS 1.3.1 4546-4612, KeyObject
 * 11218-11312) — `created`, `type`, `label`, `descr` when stored, `updated`,
 * then the material — without a kid (it is the path argument). `type` is
 * always set (a reply without it is EHEM_ERR_PROTOCOL); every other field is
 * NULL / 0 when the device omits it, and an undecodable base64 field reads as
 * absent. At most ONE material field is populated, decoded from base64:
 *   - pubkey : asymmetric keys, generated or imported — the public key in the
 *              algorithm-native encoding (SECP* compressed SEC1 point 33 / 49
 *              / 67 / 33 B, X25519 32, X448 56, Ed25519 32, Ed448 57, ML-KEM
 *              800 / 1184 / 1568, ML-DSA 1312 / 1952 / 2592); and for a
 *              private-key DER record ("PKEY,GENERIC_DER" /
 *              "ATT,PKEY,GENERIC_DER" — the TLS key, the attestation key) the
 *              compressed SEC1 point of its EC key (no material when that DER
 *              is not an EC key). Firmware 1.3.x exports no private key at all;
 *   - der    : a certificate record ("CERT,GENERIC_DER") — the certificate DER;
 *   - neither: symmetric keys (AES, HMAC, the SHA1 OTP seed).
 * `type` is the flag-set string ("ATT,PKEY,ExDSA,ED25519"; the bare name for a
 * key without flags) — classify it with ehem_key_type_parse(). All memory is
 * owned by the struct and released by ehem_key_details_free().
 */
typedef struct ehem_key_details {
    char    *type;        /* the device's type string verbatim */
    char    *label;       /* the stored label, or NULL */
    int64_t  created;     /* creation time, unix seconds (0 if omitted) */
    int64_t  updated;     /* last-update time, unix seconds (0 if omitted) */

    uint8_t *pubkey;      /* public key bytes, or NULL */
    size_t   pubkey_len;
    uint8_t *der;         /* certificate DER bytes, or NULL */
    size_t   der_len;

    uint8_t *descr;       /* opaque blob (base64-decoded), or NULL */
    size_t   descr_len;
} ehem_key_details;

/*
 * Fetch one key's record: GET /api/keymgmt/get/{kid}. `kid` is validated
 * client-side (exactly 32 hex chars, else EHEM_ERR_ARG with no network I/O).
 * The call authenticates with the exact per-key scope "keymgmt:use:<kid>",
 * built from the caller's kid string (the device compares it case-sensitively
 * with the path); firmware 1.3.x also accepts keymgmt:get and keymgmt:gen, but
 * the per-key token is the one the crypto operations on the key share, so the
 * scope-keyed token cache keeps one token per key.
 *
 * On success writes *out (caller frees with ehem_key_details_free) and returns
 * EHEM_OK; a malformed body is EHEM_ERR_PROTOCOL. Device statuses (the 2.0
 * table, docs/API-GUIDE.md "Error model"): 404 (no record with this kid) →
 * EHEM_ERR_NOT_FOUND; 406 (the record fails its CRC or its material does not
 * import, the repository is not ready — and, on a corrupted or a full-to-the-
 * last-chunk storage, also a kid that does not exist) → EHEM_ERR_DEVICE; 409
 * (self-test failure state, not initialised, busy) → EHEM_ERR_STATE; 500 (out
 * of memory) → EHEM_ERR_DEVICE; 401/403 map per REQ-AUTH-003. `http_status` in
 * ehem_last_error() carries the device status.
 */
EHEM_API ehem_rc ehem_key_get(ehem_ctx *ctx, const char *kid,
                              ehem_key_details **out);

/* Release a key-details struct from ehem_key_get(). NULL is a no-op. */
EHEM_API void ehem_key_details_free(ehem_key_details *details);

/* ==========================================================================
 * Key metadata update (authenticated, scope "keymgmt:upd").
 * implements: REQ-KEY-007
 * ========================================================================== */

/*
 * Rewrite a key's LABEL and (optionally) DESCR: POST /api/keymgmt/update
 * (scope "keymgmt:upd"). Does not rotate key material.
 *
 * `label` is REQUIRED — the firmware's parse rejects a body without it (400),
 * even for a descr-only intent (fw v1.2.2 api_post_keymgmt_update; the
 * label-or-descr fallback in the handler is dead code). It follows the same
 * 1..EHEM_KEY_LABEL_MAX printable-bytes policy as create. `descr`/`descr_len`
 * set the stored DESCR (raw bytes, SDK base64-encodes, at most
 * EHEM_KEY_DESCR_MAX and not starting with the reserved "EXTAID", like
 * create).
 *
 * WARNING — whole-record semantics (live-proven 2026-07-18, device > doc):
 * the firmware REWRITES the key's metadata record, so passing NULL / 0 for
 * descr CLEARS any stored DESCR rather than leaving it unchanged (the API
 * doc's "omitted fields left untouched" note is wrong). A caller that wants
 * to keep the existing DESCR must read it first and resend it.
 *
 * Returns EHEM_OK on the device's empty 200. EHEM_ERR_ARG (no network I/O) on
 * a NULL ctx/kid/label, a kid that is not 32 hex chars, or a label / descr
 * outside the policy. A kid the device does not hold is HTTP 406 →
 * EHEM_ERR_NOT_FOUND; 400 → EHEM_ERR_DEVICE with payload; 401/403 map per
 * REQ-AUTH-003. NOTE for hem-tool-style consumers: renaming a key can add or
 * remove its protected-set classification (hem-tool's REQ-TOOL-005) — the SDK applies no
 * such policy itself.
 */
EHEM_API ehem_rc ehem_key_update(ehem_ctx *ctx, const char *kid,
                                 const char *label,
                                 const uint8_t *descr, size_t descr_len);

/* ==========================================================================
 * Public-key import (authenticated, scope "keymgmt:imp").
 * implements: REQ-KEY-008
 * ========================================================================== */

/*
 * Parameters for ehem_key_import(). `type`, `label`, and `pubkey` are
 * required; `mode` and `descr` are optional (NULL / 0 to omit). As with
 * create, the SDK keeps no type or mode allowlist: both pass through
 * verbatim and the device is the authority (its 400 → EHEM_ERR_ARG).
 */
typedef struct ehem_key_import_params {
    /* Type name of the imported PUBLIC key — one of the 14 asymmetric names
     * (OAS 1.3.1 11540-11574): "SECP256R1", "SECP384R1", "SECP521R1",
     * "SECP256K1", "CURVE25519", "CURVE448", "ED25519", "ED448", "MLKEM512",
     * "MLKEM768", "MLKEM1024", "MLDSA44", "MLDSA65", "MLDSA87". A symmetric
     * type (AES / HMAC / SHA1) or anything else is a device 400: there is no
     * private or symmetric key import. NULL or "" is EHEM_ERR_ARG. */
    const char    *type;

    /* Human label, the same 1..EHEM_KEY_LABEL_MAX printable-bytes policy as
     * create. */
    const char    *label;

    /* The RAW public key bytes (SDK base64-encodes for the wire), 1..
     * EHEM_KEY_PUBKEY_MAX (2592) bytes — a longer key is EHEM_ERR_ARG with no
     * I/O. The device needs the EXACT length and encoding of the type (a wrong
     * one is its 400): SECP* the compressed SEC1 point ehem_key_get() exports
     * (33 / 49 / 67 / 33 B) with a full public-key check; CURVE25519 32 B that
     * pass the X25519 public-key check (u = 0, u = 1, u >= p - 1 or bit 255
     * set → 400); CURVE448 56 B; ED25519 32 B; ED448 57 B; ML-KEM 800 / 1184 /
     * 1568 B and ML-DSA 1312 / 1952 / 2592 B, decoded by the device (arbitrary
     * bytes of the right length → 400). The KID is the first 16 bytes of
     * SHA-1 of these bytes. */
    const uint8_t *pubkey;
    size_t         pubkey_len;

    /* Optional usage mode, passed verbatim; NULL omits it. The device takes
     * "ECDH", "ExDSA" and "ECDH,ExDSA" for SECP* (the key gets exactly those
     * flags) and for ED25519 ("ECDH" is added to its fixed ExDSA), ignores it
     * for the other types, and refuses "HPKE", "ECDH_RAW" and
     * "ECDH_RAW,ExDSA" with 400 for every type (raw ECDH needs the private
     * key; HPKE seal takes an imported key without a flag). An imported key
     * never carries ATT or PKEY. */
    const char    *mode;

    /* Optional opaque blob, as create (raw bytes, at most EHEM_KEY_DESCR_MAX,
     * not starting with the reserved "EXTAID"; SDK base64-encodes). */
    const uint8_t *descr;
    size_t         descr_len;
} ehem_key_import_params;

/*
 * Import an external PUBLIC key into the device repository:
 * POST /api/keymgmt/import (scope "keymgmt:imp"). The stored key can then be
 * referenced by kid as the peer of crypto operations (ehem_ecdh ext_kid,
 * ehem_verify, cipher wrap). There is no private-key import.
 *
 * On success writes the new key id (32 hex chars + NUL) into `kid_out` — a
 * caller-provided buffer of at least EHEM_KID_HEX_SIZE bytes — and returns
 * EHEM_OK. EHEM_ERR_ARG (no network I/O, http_status 0) on NULL/missing
 * required fields, an empty type, an empty or longer-than-EHEM_KEY_PUBKEY_MAX
 * pubkey, or a label / descr outside the policy. Device statuses (the 2.0
 * table, docs/API-GUIDE.md "Error model"): 400 (the body, an unsupported type,
 * a wrong key length, a key the device's library or public-key check rejects,
 * a refused mode) → EHEM_ERR_ARG with http_status 400; 409 (the key is already
 * stored — the same KID, i.e. the same public key bytes —, or the storage is
 * full or not ready, busy, not initialised, self-test failure state) →
 * EHEM_ERR_STATE; 406 (a flash write failed, or the repository could not be
 * read for the same-KID check) → EHEM_ERR_DEVICE; 500 (out of memory) →
 * EHEM_ERR_DEVICE; 401/403 map per REQ-AUTH-003.
 */
EHEM_API ehem_rc ehem_key_import(ehem_ctx *ctx,
                                 const ehem_key_import_params *params,
                                 char *kid_out);

/* ==========================================================================
 * Key derivation (authenticated, scope "keymgmt:gen").
 * implements: REQ-KEY-009
 * ========================================================================== */

/*
 * Derive a NEW stored key from an ECDH agreement:
 * POST /api/keymgmt/derive. The device computes
 *
 *   secret = ECDH(kid's private key, peer public)
 *   seed   = HKDF-SHA256(secret, salt=∅, info="encedo-<type lowercase>")
 *
 * and stores a fresh key of `type` generated from that seed, returning its
 * kid. The derivation is DETERMINISTIC (same inputs → identical stored
 * material; the repo even dedup-rejects an exact repeat with 406), so two
 * HEM devices agreeing on inputs converge — but NOTE (live-proven
 * 2026-07-18, REQ-KEY-009): the stored key is NOT the raw HKDF output; the
 * repo applies an additional undisclosed transformation to the seed, so an
 * EXTERNAL party implementing the documented pipeline does NOT arrive at
 * the same key. Treat derive as device-side key agreement only. The derived
 * private key never leaves the device.
 *
 * `kid` must reference an ECDH-capable asymmetric key held privately by the
 * device. The peer is EXACTLY ONE of `ext_kid` (a repo key, e.g. imported via
 * ehem_key_import) or `pubkey`/`pubkey_len` (raw algorithm-native public
 * bytes, ≤ 67). `type` is the DERIVED key's family — the 17 non-PQC create
 * literals (NIST curves, CURVE/ED 25519/448, the SHA2-/SHA3- HMAC names,
 * AES128/192/256); ML-KEM/ML-DSA are not derivable. `mode` (NIST-P only)
 * and `descr` are optional, as create.
 *
 * Scope: the SDK requests "keymgmt:gen" — accepted by the firmware alongside
 * the never-observed-necessary exact "keymgmt:derive", and shared with the
 * create/import token (hem-api-tester-proven; python OQ-23).
 *
 * DETERMINISM CAVEAT (REQ-KEY-009): the firmware feeds HKDF an input length
 * equal to the TARGET key length, not the ECDH secret's length — deriving a
 * key LONGER than the source secret (e.g. SECP521R1 or SHA2-512 from an
 * X25519 agreement) reads past the secret into stale memory and must be
 * treated as potentially non-deterministic. Safe combos keep the derived
 * key's native length ≤ the ECDH secret length (32 for X25519/P-256 sources).
 *
 * On success writes the new kid (32 hex + NUL) into `kid_out`
 * (≥ EHEM_KID_HEX_SIZE bytes). EHEM_ERR_ARG (no I/O) on missing required
 * args, malformed kids, a label outside 1..EHEM_KEY_LABEL_MAX printable
 * bytes, a type longer than 16 chars, both or neither peer, pubkey_len > 67,
 * or a descr above EHEM_KEY_DESCR_MAX or starting with the reserved
 * "EXTAID" (the create policy). 406 (source not
 * ECDH-capable, wrong-curve peer, HKDF/repo failure) → EHEM_ERR_DEVICE with
 * payload; 400 → EHEM_ERR_DEVICE; 401/403 map per REQ-AUTH-003.
 */
EHEM_API ehem_rc ehem_key_derive(ehem_ctx *ctx, const char *kid,
                                 const char *label, const char *type,
                                 const char *ext_kid,
                                 const uint8_t *pubkey, size_t pubkey_len,
                                 const char *mode,
                                 const uint8_t *descr, size_t descr_len,
                                 char *kid_out);

/* ==========================================================================
 * Key-type classification (pure, client-side — no I/O, no allocation).
 * implements: REQ-KEY-006
 *
 * The device reports a key's `type` as a comma-separated flag set: flag tokens
 * in the order ATT, PKEY, ECDH, ECDH_RAW, ExDSA, CERT, PQC, HPKE, then the type
 * name, at most 47 chars (OAS 1.3.1 11264-11280) — e.g.
 * "ATT,PKEY,ECDH,ECDH_RAW,ExDSA,SECP256R1", "ATT,PKEY,HPKE,CURVE25519",
 * "ATT,PKEY,PQC,HPKE,MLKEM768", "ATT,SHA1", "ECDH,CURVE25519" (an imported key
 * or a pairing record), "ATT,PKEY,GENERIC_DER", "CERT,GENERIC_DER". Firmware
 * 1.3.x sends this form from list, search, get and the create / derive
 * replies. A key without any flag — a derived symmetric key, an imported SECP*
 * key without a mode — arrives as the bare name ("AES256", "SECP256R1"); the
 * 1.2.2 get literals "CERT" / "DER_PKEY" still parse. ehem_key_type_parse()
 * decomposes either shape into typed metadata so a consumer can build its
 * local length tables (PKCS#11 length queries) and attribute mappings without
 * re-deriving the device's string vocabulary. Parsing is tolerant:
 * unrecognized tokens are skipped (firmware may add flags), and a string with
 * no recognizable algorithm token — including 1.3.x's empty name for an
 * unknown subtype, e.g. "PKEY," — classifies as EHEM_KEY_FAMILY_UNKNOWN with
 * whatever flags were recognized, never an error.
 * ========================================================================== */

/* Algorithm family, named after the device's own type vocabulary: the 24 types
 * firmware 1.3.1 creates plus the two DER record kinds. The values are stable
 * (2.0 appends EHEM_KEY_FAMILY_HMAC_SHA1 after the last 1.x value; no value
 * is renumbered). */
typedef enum ehem_key_family {
    EHEM_KEY_FAMILY_UNKNOWN = 0,
    /* NIST ECC (signing requires the ExDSA mode flag on the key) */
    EHEM_KEY_FAMILY_SECP256R1,
    EHEM_KEY_FAMILY_SECP384R1,
    EHEM_KEY_FAMILY_SECP521R1,
    EHEM_KEY_FAMILY_SECP256K1,
    /* Edwards / Montgomery */
    EHEM_KEY_FAMILY_ED25519,
    EHEM_KEY_FAMILY_ED448,
    EHEM_KEY_FAMILY_CURVE25519,     /* X25519, ECDH only */
    EHEM_KEY_FAMILY_CURVE448,       /* X448, ECDH only */
    /* Symmetric (no public material on the wire) */
    EHEM_KEY_FAMILY_AES128,
    EHEM_KEY_FAMILY_AES192,
    EHEM_KEY_FAMILY_AES256,
    EHEM_KEY_FAMILY_HMAC_SHA2_256,  /* device token "SHA2-256" */
    EHEM_KEY_FAMILY_HMAC_SHA2_384,
    EHEM_KEY_FAMILY_HMAC_SHA2_512,
    EHEM_KEY_FAMILY_HMAC_SHA3_256,
    EHEM_KEY_FAMILY_HMAC_SHA3_384,
    EHEM_KEY_FAMILY_HMAC_SHA3_512,
    /* Post-quantum */
    EHEM_KEY_FAMILY_MLKEM512,
    EHEM_KEY_FAMILY_MLKEM768,
    EHEM_KEY_FAMILY_MLKEM1024,
    EHEM_KEY_FAMILY_MLDSA44,
    EHEM_KEY_FAMILY_MLDSA65,
    EHEM_KEY_FAMILY_MLDSA87,
    /* Generic DER records: a certificate ("CERT,GENERIC_DER", its DER in
     * ehem_key_details.der) and a private-key DER ("PKEY,GENERIC_DER" /
     * "ATT,PKEY,GENERIC_DER" — the TLS or attestation key; get returns only
     * the compressed EC point of it, in ehem_key_details.pubkey) */
    EHEM_KEY_FAMILY_CERT,           /* stored certificate */
    EHEM_KEY_FAMILY_DER_PKEY,       /* DER-wrapped private key */
    /* 2.0 (firmware 1.3.x), appended so no 1.x value moves */
    EHEM_KEY_FAMILY_HMAC_SHA1       /* device token "SHA1": the 20-byte HOTP /
                                     * TOTP seed of the OTP operation (not an
                                     * hmac/hash key — that endpoint refuses
                                     * it) */
} ehem_key_family;

/* Mode tokens — the usage flags of the key, each set exactly when its token is
 * in the string:
 *   - EXDSA    "ExDSA": ECDSA / EdDSA signing allowed (a NIST key signs only
 *              when created with a mode containing ExDSA; ML-DSA keys carry no
 *              ExDSA — use sig_len (nonzero) to test signability);
 *   - ECDH     "ECDH": key agreement allowed;
 *   - ECDH_RAW "ECDH_RAW" (firmware 1.3.1): the raw ECDH secret may be
 *              returned without the device's raw_ecdh_enabled policy; always
 *              together with ECDH;
 *   - HPKE     "HPKE" (firmware 1.3.x): an HPKE-only key pair — no ECDH /
 *              ExDSA, refused by every raw key-agreement and decapsulation
 *              path, usable by HPKE open only. */
#define EHEM_KEY_MODE_EXDSA    (1u << 0)
#define EHEM_KEY_MODE_ECDH     (1u << 1)
#define EHEM_KEY_MODE_ECDH_RAW (1u << 2)
#define EHEM_KEY_MODE_HPKE     (1u << 3)

/* Role tokens of the flag-set form, each set exactly when its token is in the
 * string. */
#define EHEM_KEY_ROLE_ATT         (1u << 0)  /* "ATT": generated inside the
                                              * device (never on an imported or
                                              * derived key) */
#define EHEM_KEY_ROLE_PKEY        (1u << 1)  /* private-key material present */
#define EHEM_KEY_ROLE_CERT        (1u << 2)  /* certificate */
#define EHEM_KEY_ROLE_GENERIC_DER (1u << 3)  /* generic DER container */
#define EHEM_KEY_ROLE_PQC         (1u << 4)  /* "PQC": a post-quantum key
                                              * (ML-KEM, ML-DSA) */

/*
 * Typed view of one device type string. Sizes are wire-format facts:
 *   - pubkey_len : exact length of ehem_key_details.pubkey for this family
 *                  (0 when the family exports none — symmetric, SHA1
 *                  included — or when the material varies: CERT, whose DER
 *                  is in ehem_key_details.der, and DER_PKEY, whose
 *                  compressed EC point follows the curve of the DER key);
 *   - sig_len    : EXACT byte length of a signature produced with this
 *                  family's native sign operation — ehem_sign() for ECDSA
 *                  (raw r ‖ s, each half zero-padded to the curve size:
 *                  SECP256R1 64, SECP384R1 96, SECP521R1 132, SECP256K1 64)
 *                  and EdDSA (ED25519 64, ED448 114), ehem_mldsa_sign() for
 *                  ML-DSA (MLDSA44 2420, MLDSA65 3309, MLDSA87 4627); 0 when
 *                  the family cannot sign.
 * The raw ECDSA form is PKCS#11 CKM_ECDSA's output as it is. (2.0: the 1.x
 * members `sig_der` and `sig_max_len` — DER ECDSA of variable length — are
 * gone; sig_len replaces sig_max_len, see docs/API-GUIDE.md "Migrating from
 * 1.x".)
 */
typedef struct ehem_key_type_info {
    ehem_key_family family;
    unsigned        modes;        /* EHEM_KEY_MODE_* bits, tokens as sent */
    unsigned        roles;        /* EHEM_KEY_ROLE_* bits, tokens as sent */
    size_t          pubkey_len;
    size_t          sig_len;
} ehem_key_type_info;

/*
 * Classify a device `type` string (either shape) into *out. Pure function:
 * no network, no allocation, safe to call per list entry. Returns EHEM_ERR_ARG
 * only on a NULL argument; every parseable input — including an empty string
 * or one with no recognized token — is EHEM_OK with family
 * EHEM_KEY_FAMILY_UNKNOWN and whatever flags were recognized.
 */
EHEM_API ehem_rc ehem_key_type_parse(const char *type, ehem_key_type_info *out);

/*
 * Stable, static display name for a family — the device's own vocabulary
 * ("SECP256R1", "ED25519", "SHA1", "CERT", …), "unknown" for
 * EHEM_KEY_FAMILY_UNKNOWN or an out-of-range value. Never NULL; do not free.
 */
EHEM_API const char *ehem_key_family_str(ehem_key_family family);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* EHEM_KEYMGMT_H */

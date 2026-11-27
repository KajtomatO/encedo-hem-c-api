/*
 * keymgmt.h — Encedo HEM C SDK, key-management protocol bindings.
 *
 * implements: REQ-KEY-001, REQ-KEY-002, REQ-KEY-003, REQ-KEY-005, REQ-KEY-006,
 *             REQ-KEY-008, REQ-KEY-009, REQ-KEY-010, REQ-KEY-011, REQ-KEY-012,
 *             REQ-API-005
 *
 * The key repository is the M3 foundation (ARCHITECTURE.md §6, §11): every key
 * the device holds — including its own TLS material and paired-authenticator
 * public keys — is enumerable here; filtering/protection is the caller's job
 * (hem-tool's REQ-TOOL-005, encedo-hem-tool). This header covers the paginated inventory:
 *
 *   - ehem_key_list()      one page over GET /api/keymgmt/list[/{offset}[/{limit}
 *                          [/pubkey]]]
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
 * an absent string is NULL, an absent/empty `descr` is NULL with descr_len 0,
 * an absent `pubkey` is NULL with pubkey_len 0. An undecodable base64 `descr`
 * or `pubkey` reads as absent (one odd entry does not sink a listing).
 * All memory is owned by the enclosing ehem_key_page and released by
 * ehem_key_page_free(); no field is freed individually. The struct is an
 * array element (ehem_key_page.entries), so its size is fixed for the whole
 * 2.x line.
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

    /* The public key (base64-decoded from the wire `pubkey`), in the format
     * of ehem_key_details.pubkey — present only when the call asked for it
     * (ehem_key_list() with EHEM_KEY_LIST_PUBKEY, ehem_key_search() with
     * `with_pubkey`) AND the device's policy allows it (pubkey_in_list /
     * pubkey_in_search, set once at ehem_device_init(); readable through
     * ehem_system_config()), and only for an asymmetric record with a stored
     * public part (generated key pairs and imported public keys of SECP*,
     * X25519 / X448, Ed25519 / Ed448, ML-KEM, ML-DSA). NULL / 0 otherwise:
     * symmetric keys never carry one, nor do GENERIC_DER records (read those
     * with ehem_key_get()). */
    uint8_t *pubkey;
    size_t   pubkey_len;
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
 *
 * The PQC page cut: when the device returns public keys (EHEM_KEY_LIST_PUBKEY
 * or `with_pubkey`, with its policy on), a page ends after 3 ML-KEM / ML-DSA
 * public keys — they are large (up to 2592 B) — so `slots` (list) or
 * `listed` (search) is then smaller than the limit asked for while more
 * records follow (OAS 1.3.1 4349-4351). Never read "fewer than requested" as
 * the end; the two walks below do not.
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
 * `flags` bit of ehem_key_list() / ehem_key_list_all(): ask for every listed
 * record's public key — GET /api/keymgmt/list/{offset}/{limit}/pubkey
 * (firmware 1.3.0+, OAS 1.3.1 4331-4409) — decoded into
 * ehem_key_entry.pubkey / pubkey_len. The device honours it only with its
 * policy pubkey_in_list (set once at ehem_device_init(); read it with
 * ehem_system_config(), EHEM_POLICY_PUBKEY_IN_LIST): without the policy it
 * accepts the request and answers the plain list, and the call returns
 * EHEM_OK with every entry's pubkey NULL / 0 — the SDK does not probe the
 * policy. Symmetric keys and GENERIC_DER records never carry a public key
 * here. With public keys a page ends after 3 ML-KEM / ML-DSA keys (the PQC
 * page cut, see ehem_key_page).
 */
#define EHEM_KEY_LIST_PUBKEY (1u << 0)

/*
 * Fetch ONE page of the key inventory: GET /api/keymgmt/list[/{offset}[/{limit}]]
 * (scope "keymgmt:list"). `offset` skips that many records (0 = from the start);
 * `limit` requests at most that many page slots (0 = the device default of 15;
 * the SDK never puts a limit of 0 in the path — the device would answer an
 * empty page). The device caps the effective limit at 15 regardless of what is
 * asked, so a caller wanting the whole repository should use
 * ehem_key_list_all(). The next page starts at `offset + out->slots` — also
 * after a PQC-cut page (EHEM_KEY_LIST_PUBKEY: `slots` below the limit while
 * records follow).
 *
 * `flags`: 0, or EHEM_KEY_LIST_PUBKEY (the public keys, above); any other bit
 * is EHEM_ERR_ARG with no I/O. Path forms with flags 0: offset 0 and limit 0 →
 * /api/keymgmt/list; limit 0 → /list/{offset}; otherwise
 * /list/{offset}/{limit}. With EHEM_KEY_LIST_PUBKEY always
 * /list/{offset}/{limit}/pubkey — the segment needs the limit, so a limit of 0
 * sends 15 (the device's page cap).
 *
 * On success writes *out (caller frees with ehem_key_page_free) and returns
 * EHEM_OK; otherwise returns an ehem_rc, leaves *out NULL, and records detail on
 * the context. EHEM_ERR_ARG (no I/O) on a NULL ctx/out, an undefined `flags`
 * bit, or an `offset` or `limit` above 999999999 (the device's path bound). A
 * missing `kid`/`type` in any entry is EHEM_ERR_PROTOCOL. Device statuses (the
 * 2.0 table, docs/API-GUIDE.md "Error model"): 409 (self-test failure state,
 * not initialised, busy) → EHEM_ERR_STATE; 500 (repository not ready, out of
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
 * "fewer than requested" (unreadable records, the device's 15-cap and the PQC
 * page cut of EHEM_KEY_LIST_PUBKEY all end a page early).
 *
 * `flags` as ehem_key_list(): 0, or EHEM_KEY_LIST_PUBKEY — every page is then
 * /list/{offset}/10/pubkey and each entry carries its public key when the
 * device's policy allows it. Same ownership and error contract as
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

/* One key's record — what ehem_key_get() reads, and what ehem_key_create() /
 * ehem_key_derive() hand back through `record_out`. Defined with
 * ehem_key_get() below. */
typedef struct ehem_key_details ehem_key_details;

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
 * Parameters for ehem_key_create(). Caller-allocated; zero it before setting
 * the fields (every optional field then reads 0 / NULL as "not set"). `type`
 * and `label` are required; `mode`, `descr` and `return_pubkey` are optional
 * (NULL / 0 to omit). The SDK keeps no type or mode allowlist and no default:
 * both pass through as given and the device is the authority (an unknown type
 * or mode is its 400 → EHEM_ERR_ARG).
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

    /* Nonzero: ask for the new key's public key in the returned record
     * (`"return_pubkey": true` is sent — the device takes any non-boolean
     * as false, OAS 1.3.1 11504-11507); the record then carries `pubkey` for
     * an asymmetric type (a symmetric key has none). Needs a non-NULL
     * `record_out` — without one it is EHEM_ERR_ARG with no I/O (the public
     * key would be fetched and dropped). 0 sends no member. */
    int            return_pubkey;
} ehem_key_create_params;

/*
 * Generate a key on the device: POST /api/keymgmt/create (scope "keymgmt:gen"),
 * body {type, label[, mode][, descr][, return_pubkey]} in that order.
 * On success writes the new key id (32 hex chars + NUL) into `kid_out` — a
 * caller-provided buffer of at least EHEM_KID_HEX_SIZE bytes — and returns
 * EHEM_OK. The KID is the first 16 bytes of SHA-1 of the public key
 * (asymmetric) or of the secret (symmetric).
 *
 * `record_out` (may be NULL): firmware 1.3.x answers with the new key's
 * record read back from flash next to the kid — `created`, `type` (the
 * flag-set string, e.g. "ATT,PKEY,ExDSA,ED25519"), `label`, `descr` when
 * stored, `updated`, and `pubkey` with `return_pubkey` (OAS 1.3.1 4822-4838,
 * 11388-11395); never `der`. With a non-NULL `record_out` that record is
 * returned in *record_out, parsed exactly as ehem_key_get() parses a get
 * reply (tolerant: an undecodable base64 `pubkey` or `descr` reads as
 * absent), caller-owned, freed with ehem_key_details_free(). When the reply
 * carries the kid only (the device's read-back failed; the key IS stored)
 * *record_out is NULL and the call still returns EHEM_OK — fall back to
 * ehem_key_get(). With a NULL `record_out` (and `return_pubkey` 0) the
 * request and the result are those of a kid-only call.
 *
 * The key exists once the device answered 200: `kid_out` is written before the
 * record is built, so an EHEM_ERR_NOMEM while building it leaves `kid_out`
 * holding the new KID (delete or use the key) and *record_out NULL. On every
 * failure *record_out is NULL; a 200 without a valid kid is
 * EHEM_ERR_PROTOCOL.
 *
 * EHEM_ERR_ARG (no network I/O, http_status 0) on a NULL argument, a missing
 * type/label, a label / descr outside the limits above, or a nonzero
 * `return_pubkey` with a NULL `record_out`. Device statuses
 * (the 2.0 table, docs/API-GUIDE.md "Error model"): 400 (an unknown type or
 * mode, a mode the type does not take, a malformed field, the reserved descr)
 * → EHEM_ERR_ARG with http_status 400; 406 (RNG / key-generation error, out of
 * memory, a flash write or repository read failure) → EHEM_ERR_DEVICE; 409
 * (self-test failure state, busy, not initialised, repository not ready, or
 * the user part of the storage full — the last 8128 B are reserved for system
 * records) → EHEM_ERR_STATE; 500 (out of memory; the key may already be
 * stored) → EHEM_ERR_DEVICE; 401/403 map per REQ-AUTH-003. The returned kid
 * is suitable for ehem_key_delete() and the per-key crypto scopes.
 * implements: REQ-KEY-005, REQ-KEY-012
 */
EHEM_API ehem_rc ehem_key_create(ehem_ctx *ctx,
                                 const ehem_key_create_params *params,
                                 char *kid_out,
                                 ehem_key_details **record_out);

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
 * implements: REQ-KEY-002, REQ-KEY-011 (the type / mode filters, public keys)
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
 * zero it before setting the fields (every filter then reads NULL / 0 as "not
 * set" and is not sent):
 *   - pattern / pattern_len — the RAW bytes to look for, 1..
 *     EHEM_KEY_SEARCH_PATTERN_MAX (128); the SDK base64-encodes them and adds
 *     the anchor of `match` (callers never handle base64);
 *   - match — EHEM_KEY_SEARCH_PREFIX (a leading '^'), _SUFFIX (a trailing
 *     '$') or _SUBSTRING (no anchor). A descr shorter than the pattern, and a
 *     record without a descr, never match;
 *   - type — NULL = any; otherwise only records of exactly this subtype, one
 *     of the 24 names of ehem_key_create_params.type ("SECP256R1", "SHA1",
 *     "MLKEM768", …; the ECC and HMAC subtypes are told apart). Passed
 *     verbatim — no SDK allowlist, so a later firmware's type needs no SDK
 *     change: an unknown name, or "GENERIC_DER" (not a valid filter), is the
 *     device's 400 → EHEM_ERR_ARG with http_status 400;
 *   - mode — NULL = any; otherwise only records that carry EVERY usage flag
 *     of the value, one of "ECDH", "ExDSA", "ECDH,ExDSA", "HPKE",
 *     "ECDH_RAW", "ECDH_RAW,ExDSA" (case-sensitive, passed verbatim): so
 *     "ECDH" also matches "ECDH,ExDSA" and ECDH_RAW keys, "ECDH_RAW" /
 *     "ECDH_RAW,ExDSA" match only keys with the raw flag, and "HPKE" only
 *     keys created with mode "HPKE" (OAS 1.3.1 4427-4431, 11453-11460). Any
 *     other value, an empty one included, is the device's 400 →
 *     EHEM_ERR_ARG with http_status 400;
 *   - with_pubkey — nonzero sends `"return_pubkey": true`: each asymmetric
 *     match then carries its public key in ehem_key_entry.pubkey — only when
 *     the device policy pubkey_in_search is on (set once at
 *     ehem_device_init(); EHEM_POLICY_PUBKEY_IN_SEARCH of
 *     ehem_system_config()); otherwise the device silently ignores it and the
 *     matches come without public keys. Never for GENERIC_DER records. With
 *     public keys a page ends after 3 ML-KEM / ML-DSA matches (the PQC page
 *     cut, see ehem_key_page).
 * `type` and `mode` combine (both must hold); a filter that fits nothing is an
 * EHEM_OK empty page.
 */
typedef struct ehem_key_search_params {
    const uint8_t       *pattern;
    size_t               pattern_len;
    ehem_key_search_mode match;
    const char          *type;         /* NULL = any */
    const char          *mode;         /* NULL = any */
    int                  with_pubkey;  /* 0 = no public keys requested */
} ehem_key_search_params;

/*
 * Search the repository by `descr` pattern: POST /api/keymgmt/search (scope
 * "keymgmt:search"), body {descr, offset, limit[, type][, mode]
 * [, return_pubkey]} — each filter only when set in `params`, so with no
 * filter the body is exactly {descr, offset, limit}. `offset` skips that many
 * MATCHING records, `limit` asks for at most that many entries (both 0..65535,
 * sent as given; the device caps the effective limit at 15, and a limit of 0
 * is its empty page). The result is the same caller-owned ehem_key_page as
 * ehem_key_list() (free with ehem_key_page_free): `total` counts every valid
 * record in the storage — NOT the matches (OAS 1.3.1 4450-4453) —, `slots`
 * equals `listed`, and `invalid` counts the unreadable records met from the
 * start of the storage (every page repeats it). The next page starts at
 * `offset + out->listed` — also after a PQC-cut page (`with_pubkey`).
 *
 * Returns EHEM_OK with a populated page or, when nothing matched, an EMPTY one
 * (firmware 1.3.x answers no match with a 200 and an empty list). EHEM_ERR_ARG
 * (no I/O, http_status 0) on a NULL ctx / params / out, a NULL pattern, a
 * pattern_len of 0 or above EHEM_KEY_SEARCH_PATTERN_MAX, a `match` outside the
 * enum, or an `offset` / `limit` above 65535 — each a request the device
 * would refuse with 400. Device statuses (the 2.0 table, no remap): 400 (the
 * body, an unknown `type` / `mode` filter included) → EHEM_ERR_ARG with
 * http_status 400; 404 (the route did not match —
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
 * (merged-page fields: see ehem_key_page). The walk reads pages of 10 with the
 * same filters and advances by each page's entries; it ends on a page with no
 * entries (or once the offset reaches `total`), never on "fewer than
 * requested" — so the PQC page cut of `with_pubkey` loses nothing. Same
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
 * then the material — without a kid (it is the path argument). The record
 * ehem_key_create() / ehem_key_derive() return in `record_out` is the same
 * shape (OAS 1.3.1 11388-11395: no `der`, `pubkey` only on request). `type` is
 * always set (a get reply without it is EHEM_ERR_PROTOCOL); every other field is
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
 * owned by the struct and released by ehem_key_details_free(). (The typedef
 * name is declared above, before ehem_key_create().)
 */
struct ehem_key_details {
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
};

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

/* Release a key-details struct from ehem_key_get(), or a record from
 * ehem_key_create() / ehem_key_derive(). NULL is a no-op. */
EHEM_API void ehem_key_details_free(ehem_key_details *details);

/* ==========================================================================
 * Key metadata update (authenticated, scope "keymgmt:upd").
 * implements: REQ-KEY-007
 * ========================================================================== */

/*
 * What ehem_key_update() does with the stored DESCR — firmware 1.3.x updates
 * each field on its own (OAS 1.3.1 478-483, 4889-4896):
 *   - EHEM_KEY_DESCR_KEEP (0) — leave it as stored: no `descr` member is sent
 *     (`descr` NULL, `descr_len` 0);
 *   - EHEM_KEY_DESCR_SET — replace it with `descr` / `descr_len` (1..
 *     EHEM_KEY_DESCR_MAX raw bytes, not starting with the reserved "EXTAID";
 *     the SDK base64-encodes them);
 *   - EHEM_KEY_DESCR_REMOVE — remove it: `"descr":""` is sent (`descr` NULL,
 *     `descr_len` 0).
 */
typedef enum ehem_key_descr_op {
    EHEM_KEY_DESCR_KEEP = 0,
    EHEM_KEY_DESCR_SET,
    EHEM_KEY_DESCR_REMOVE
} ehem_key_descr_op;

/*
 * Change a key's LABEL and / or DESCR: POST /api/keymgmt/update (scope
 * "keymgmt:upd"), body {kid[, label][, descr]} in that order. Each field
 * changes on its own: a non-NULL `label` replaces the stored one (a label
 * cannot be removed) and a NULL `label` keeps it; `descr_op` keeps, replaces
 * or removes the DESCR (ehem_key_descr_op above). Does not rotate key
 * material: the KID, the type, the material and `created` stay, `updated`
 * becomes the device time.
 *
 * The device rewrites the record — it appends the updated copy, then wipes
 * the old one (a failed wipe keeps the old attributes) — so the old copy uses
 * storage space until a reclaim (ehem_system_defrag_start()) and the key can
 * change its position in ehem_key_list()'s order: firmware 1.3.1 lists it at
 * the END after an update. Do not rely on the list order.
 *
 * EHEM_ERR_ARG with no network I/O and http_status 0: a NULL ctx; a NULL kid
 * or one that is not 32 hex chars; a non-NULL `label` that is not 1..
 * EHEM_KEY_LABEL_MAX printable bytes (as create); a NULL `label` with
 * EHEM_KEY_DESCR_KEEP (nothing to change — the device would answer 400); a
 * `descr_op` outside the enum; EHEM_KEY_DESCR_SET with a NULL `descr`, a
 * `descr_len` of 0 or above EHEM_KEY_DESCR_MAX, or bytes starting with
 * "EXTAID"; EHEM_KEY_DESCR_KEEP or _REMOVE with a non-NULL `descr` or a
 * nonzero `descr_len`.
 *
 * Returns EHEM_OK on an empty 2xx of the update request itself (the device
 * answers an empty 200; a body is tolerated) — never on a 2xx the login met
 * while acquiring the bearer. Device statuses (the 2.0 table,
 * docs/API-GUIDE.md "Error model"; the record is read first, so a refusal
 * writes nothing): 400 → EHEM_ERR_ARG with http_status 400; 404 (no record
 * with this KID) → EHEM_ERR_NOT_FOUND; 406 (out of memory, a failed flash
 * write or wipe, an unreadable record, a failed cleanup of a leftover copy
 * after the new attributes were written) → EHEM_ERR_DEVICE; 409 →
 * EHEM_ERR_STATE: self-test failure state, busy, not initialised, repository
 * not ready, no room for the rewritten record, and two read-only cases the
 * SDK does not pre-check (that would cost a get):
 *   - a "GENERIC_DER" system record (the TLS key and certificate, the
 *     attestation key and certificate) — its label and descr are read-only;
 *   - a paired authenticator's record (descr "EXTAID" + pid) — it takes a new
 *     label, but any descr change, EHEM_KEY_DESCR_REMOVE included, is 409
 *     (unpair with ehem_key_delete()).
 * 401/403 map per REQ-AUTH-003. NOTE for hem-tool-style consumers: renaming
 * a key can add or remove its protected-set classification (hem-tool's
 * REQ-TOOL-005) — the SDK applies no such policy itself.
 */
EHEM_API ehem_rc ehem_key_update(ehem_ctx *ctx, const char *kid,
                                 const char *label /* NULL = keep */,
                                 ehem_key_descr_op descr_op,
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
 * Parameters for ehem_key_derive(). Caller-allocated; zero it before setting
 * the fields (every optional field then reads 0 / NULL as "not set"). `kid`,
 * `label` and `type` are required; every other field is optional (NULL / 0
 * omits it). The limits below are checked client-side before any I/O
 * (EHEM_ERR_ARG, http_status 0).
 */
typedef struct ehem_key_derive_params {
    /* The parent key, 32 hex chars. With a peer: a stored PRIVATE key with
     * the ECDH flag — SECP*, CURVE25519, CURVE448, or ED25519 with ECDH (used
     * as X25519); an HPKE-only or an imported key has no usable private part
     * (the device's 406). Without a peer: an HMAC "SHA2-256" / "SHA2-384" /
     * "SHA2-512" key, whose secret is the input (SHA3, SHA1 and any other
     * key → 406). No "keymgmt:use:<kid>" scope is needed for it. */
    const char    *kid;

    /* Label of the derived key: 1..EHEM_KEY_LABEL_MAX (64) bytes of printable
     * ASCII, as create. */
    const char    *label;

    /* Target type, case-sensitive — one of the 18 derivable names (OAS 1.3.1
     * 11592): "SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1",
     * "CURVE25519", "CURVE448", "ED25519", "ED448", "SHA2-256", "SHA2-384",
     * "SHA2-512", "SHA3-256", "SHA3-384", "SHA3-512", "SHA1" (the 20-byte OTP
     * seed), "AES128", "AES192", "AES256". The SDK checks 1..16 printable
     * ASCII only (no allowlist): an ML-KEM / ML-DSA / unknown name is the
     * device's 400, answered after the input keying material was obtained
     * (so an unusable parent answers 406 first). */
    const char    *type;

    /* The peer — AT MOST ONE of `ext_kid` and `pubkey`; neither selects the
     * HMAC parent:
     *   - ext_kid: a stored key, 32 hex chars, of the parent's curve with
     *     ECDH (X25519 and Ed25519+ECDH mix), e.g. one imported with
     *     ehem_key_import();
     *   - pubkey / pubkey_len: the raw peer public key, 1..
     *     EHEM_ECDH_PUBKEY_MAX (67, <ehem/crypto.h>) bytes, exact for the
     *     parent — SECP* the compressed point (1 + n bytes), an X25519 or
     *     Ed25519 parent 32 bytes (X25519, little-endian), X448 56 bytes (a
     *     wrong length or a point off the curve is the device's 406). A NULL
     *     pubkey with a nonzero length is EHEM_ERR_ARG. */
    const char    *ext_kid;
    const uint8_t *pubkey;
    size_t         pubkey_len;

    /* Optional mode of the derived key, passed verbatim (case-sensitive; the
     * six literals of ehem_key_create_params.mode); NULL omits it. It sets
     * the flags of a SECP*, CURVE25519 / CURVE448 or ED25519 target (see
     * ehem_key_derive); ED448 and the symmetric targets ignore it. Any other
     * printable value of 1..16 characters is a device 400 before the input
     * keying material; "HPKE" with a target that does not take it (SECP256K1,
     * ED25519, ED448, symmetric) is a device 400 after it. The device
     * silently IGNORES an empty, non-printable or longer-than-16-character
     * mode: the key is derived without those flags, and a SECP* target then
     * has NONE — it can neither sign nor agree (OAS 1.3.1 11616-11621). */
    const char    *mode;

    /* Optional opaque blob stored with the key, as create (raw bytes, at
     * most EHEM_KEY_DESCR_MAX, not starting with the reserved "EXTAID"; the
     * SDK base64-encodes it). NULL / 0 omits it. */
    const uint8_t *descr;
    size_t         descr_len;

    /* Optional HKDF salt, 1..EHEM_HKDF_SALT_MAX (128, <ehem/crypto.h>) raw
     * bytes (the SDK base64-encodes it); NULL / 0 = no salt (HKDF's HashLen
     * zeros). A NULL salt with a nonzero length, or a given salt of length 0,
     * is EHEM_ERR_ARG — the device refuses an empty `hkdf_salt` (400). The
     * salt diversifies the derived key: one parent and peer give a key per
     * salt. */
    const uint8_t *hkdf_salt;
    size_t         hkdf_salt_len;

    /* Nonzero: ask for the derived key's public key in the returned record
     * (`"return_pubkey": true` is sent last — the device takes any
     * non-boolean as false, OAS 1.3.1 11637-11640); the record then carries
     * `pubkey` for an asymmetric target (SECP*, X25519 / X448, Ed25519 /
     * Ed448; a symmetric target has none). Needs a non-NULL `record_out` —
     * without one it is EHEM_ERR_ARG with no I/O. 0 sends no member. */
    int            return_pubkey;
} ehem_key_derive_params;

/*
 * Derive a NEW key inside the device and store it: POST /api/keymgmt/derive
 * (scope "keymgmt:gen"). The device computes (OAS 1.3.1 5142-5162)
 *
 *   IKM = Z = ECDH(the private key `kid`, the peer)      — a peer given: the
 *             full shared secret (the SP 800-56A x-coordinate, or the
 *             RFC 7748 X25519 / X448 output), exactly as long as Z
 *   IKM = the secret of the HMAC SHA2 key `kid`          — no peer
 *   OKM = HKDF-SHA512(salt = hkdf_salt (none when absent), IKM,
 *                     info = "encedo-derive:v1:" ‖ <type, lowercase>)
 *
 * (info e.g. "encedo-derive:v1:sha2-256", "encedo-derive:v1:secp256r1",
 * "encedo-derive:v1:sha1", "encedo-derive:v1:aes256") and stores OKM as the
 * key of `type`: a SECP* target reduces L + 8 bytes of output to a scalar in
 * [1, n - 1] (FIPS 186-5 A.2.1); every other target is the output as is —
 * X25519 32 bytes, X448 56, Ed25519 32, Ed448 57, HMAC the digest size, SHA1
 * 20 (the OTP seed), AES 16 / 24 / 32. The pipeline is the documented one,
 * so it is REPRODUCIBLE off the device: whoever holds the other half of the
 * agreement (or the HMAC parent's secret), the target and the salt computes
 * the same key — two parties that exchange public keys converge on one key
 * without transporting it. The KID follows the stored material as for
 * create (the first 16 bytes of SHA-1 of the public key, or of the secret
 * for a symmetric target), so the same inputs give the same KID. Keys
 * derived by firmware 1.2.x (HKDF-SHA256, info "encedo-<type>") are NOT
 * reproduced by 1.3.x. The derived key never carries ATT, and its private
 * part never leaves the device.
 *
 * The derived key's flags: SECP* — exactly the mode's (none without a mode;
 * "HPKE" alone for P-256 / P-384 / P-521); CURVE25519 / CURVE448 — ECDH,
 * plus ECDH_RAW with an "ECDH_RAW…" mode, or HPKE alone with "HPKE";
 * ED25519 — ExDSA, plus ECDH / ECDH_RAW from the mode; ED448 — ExDSA; a
 * symmetric target carries no flag (OAS 1.3.1 5164-5169).
 *
 * On success writes the new key id (32 hex chars + NUL) into `kid_out` — a
 * caller-provided buffer of at least EHEM_KID_HEX_SIZE bytes — and returns
 * EHEM_OK. Body {kid, label, type[, ext_kid | pubkey][, mode][, descr]
 * [, hkdf_salt][, return_pubkey]} in that order.
 *
 * `record_out` (may be NULL): the device answers with the derived key's
 * record next to the kid (OAS 1.3.1 5225-5239, 11388-11395) — as for
 * ehem_key_create(): with a non-NULL `record_out` it is returned in
 * *record_out (an ehem_key_details, freed with ehem_key_details_free();
 * tolerant parsing as ehem_key_get()), and *record_out is NULL with EHEM_OK
 * when the reply carries the kid only (the key IS stored). A derived key's
 * `type` never carries ATT, and a derived symmetric key's is the bare name
 * ("SHA2-256", "AES256"); `pubkey` only with `return_pubkey`. `kid_out` is
 * written before the record is built (an EHEM_ERR_NOMEM while building it
 * leaves `kid_out` set and *record_out NULL); on every failure *record_out
 * is NULL; a 200 without a valid kid is EHEM_ERR_PROTOCOL.
 *
 * EHEM_ERR_ARG (no network I/O, http_status 0) on a NULL params or
 * kid_out; a NULL kid / label / type; a kid, or a given ext_kid, that is not
 * 32 hex chars; both peers; a NULL pubkey with a nonzero length, or a given
 * pubkey of length 0 or above EHEM_ECDH_PUBKEY_MAX; a type that is empty,
 * longer than 16 chars or not printable ASCII; a label / descr outside the
 * create policy (the reserved "EXTAID" included); a NULL hkdf_salt with a
 * nonzero length, or a given one of length 0 or above EHEM_HKDF_SALT_MAX; a
 * nonzero `return_pubkey` with a NULL `record_out`.
 * Neither peer is a valid request (the HMAC parent).
 *
 * Device statuses (the 2.0 table, docs/API-GUIDE.md "Error model"): 400 (a
 * malformed field, the reserved descr, an unknown printable mode; after the
 * input keying material, an ML-KEM / ML-DSA / unknown target or "HPKE" with
 * a target that does not take it) → EHEM_ERR_ARG with http_status 400; 406
 * (the input keying material failed — `kid` not found or not a private key
 * with ECDH, an HPKE-only or an imported key included; ext_kid not found,
 * of another curve or without ECDH; a peer of the wrong length or not a
 * valid point; a peerless `kid` that is not an HMAC SHA2 key —; or an HKDF,
 * storage or memory failure) → EHEM_ERR_DEVICE; 409 (the derived key is
 * already stored — the same KID: deriving the same key twice —, the user
 * part of the storage full, self-test failure state (FLS), busy, not
 * initialised) → EHEM_ERR_STATE; 500 (out of memory for the reply; the key
 * is stored) → EHEM_ERR_DEVICE; 401/403 map per REQ-AUTH-003. `http_status`
 * in ehem_last_error() carries the device status.
 *
 * Scope: the SDK requests the exact "keymgmt:gen", shared with
 * ehem_key_create() (one cached token); the device also accepts
 * "keymgmt:derive" (OAS 1.3.1 5174-5176).
 * implements: REQ-KEY-009, REQ-KEY-012
 */
EHEM_API ehem_rc ehem_key_derive(ehem_ctx *ctx,
                                 const ehem_key_derive_params *params,
                                 char *kid_out,
                                 ehem_key_details **record_out);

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

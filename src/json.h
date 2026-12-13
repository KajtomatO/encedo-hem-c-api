/*
 * json.h — internal tolerant-JSON helper layer over vendored cJSON.
 *
 * implements: REQ-BUILD-003 (single place all JSON parsing/serialization goes
 *             through; cJSON stays contained to the JSON codec component —
 *             ARCHITECTURE.md §3, §6 "tolerant parsing"), REQ-API-014 (the
 *             secret-bearing JSON helpers), REQ-OPS-012 (the exact integer
 *             builder ehem_json_add_uint53 for the OTP time / counter),
 *             REQ-OPS-013 (the array-of-objects builder for the ECDH
 *             hkdf_args)
 *
 * INTERNAL header — not shipped in include/ehem/, never part of the public ABI.
 * The `ehem_json` node is an opaque handle: callers (protocol bindings) include
 * only this header and never see a cJSON type, so cJSON cannot leak into public
 * headers or the export table (REQ-API-006). The concrete type lives in json.c.
 *
 * Tolerant-parsing contract (ARCHITECTURE.md §6): the typed getters treat
 * "absent", "present but wrong type", and "present but null" identically —
 * they return false and leave the caller's output untouched. A protocol
 * binding thus decides per field whether a false is a missing *required* field
 * (→ EHEM_ERR_PROTOCOL) or a legitimately absent optional one; unknown fields
 * are ignored simply by not asking for them.
 */
#ifndef EHEM_JSON_H
#define EHEM_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Opaque JSON value node (backed by vendored cJSON). */
typedef struct cJSON ehem_json;

/*
 * Parse `len` bytes of UTF-8 JSON (need not be NUL-terminated — transport
 * bodies are length-delimited). Returns the root node on success, or NULL on
 * malformed input. Caller owns the result and frees the ROOT with
 * ehem_json_free(); child nodes must not be freed individually.
 */
ehem_json *ehem_json_parse(const char *data, size_t len);

/*
 * Strict variant of ehem_json_parse, for a reply whose meaning rests on one
 * field (the verify results, REQ-OPS-003): the `len` bytes must hold exactly
 * ONE JSON value, and only JSON whitespace (space, tab, LF, CR) may follow
 * it. ehem_json_parse ignores trailing bytes; this returns NULL for them, as
 * for malformed input. Ownership as ehem_json_parse.
 */
ehem_json *ehem_json_parse_strict(const char *data, size_t len);

/* Free a document returned by ehem_json_parse. NULL-safe. */
void ehem_json_free(ehem_json *root);

/*
 * Serialize `node` to a freshly allocated, NUL-terminated, unformatted string.
 * Returns NULL on allocation failure. Free with ehem_json_string_free().
 */
char *ehem_json_print(const ehem_json *node);

/* Free a string returned by ehem_json_print. NULL-safe. */
void ehem_json_string_free(char *s);

/* --- secret-bearing JSON (REQ-API-014) ------------------------------------ */
/*
 * The one scrub path for request bodies, response trees and their strings
 * that carry secret material (plaintext, key material, shared secrets,
 * bearer tokens, single-use request JWTs). A binding on the REQ-API-014 list
 * builds its body object and frees it with ehem_json_free_secret, prints it
 * with ehem_json_print_secret and releases the string with
 * ehem_json_string_free_secret; its reply tree (from
 * ehem_proto_request_json_flags with EHEM_PROTO_SECRET, which parses with
 * ehem_json_parse_secret) is released with ehem_json_free_secret on every
 * path.
 */

/* Zeroize every string value of `root` and of everything nested in it
 * (objects and arrays at any depth; keys and numbers are left as they are),
 * each up to its NUL: whole for a built tree and for one from
 * ehem_json_parse_secret, which refuses the \u0000 escape that would put a
 * NUL inside a parsed value. The tree stays valid — free it afterwards.
 * NULL-safe. */
void ehem_json_wipe(ehem_json *root);

/* ehem_json_wipe(root), then ehem_json_free(root). NULL-safe. */
void ehem_json_free_secret(ehem_json *root);

/*
 * Serialize like ehem_json_print (byte-identical output) into ONE buffer
 * allocated up front and sized from an exact walk of the tree — no realloc,
 * so no outgrown copy of the body is ever freed. *len (may be NULL) is the
 * string length. Returns NULL on allocation failure (or a tree no print can
 * represent). Free with ehem_json_string_free_secret().
 */
char *ehem_json_print_secret(const ehem_json *node, size_t *len);

/* Zeroize strlen(s) bytes, then free as ehem_json_string_free. For strings
 * from ehem_json_print_secret (and ehem_json_print). NULL-safe. */
void ehem_json_string_free_secret(char *s);

/*
 * True iff `len` bytes start with one well-formed JSON value (RFC 8259,
 * after an optional UTF-8 BOM and JSON whitespace; trailing bytes ignored as
 * by ehem_json_parse), checked without allocating anything. Stricter than
 * cJSON wherever they differ (no raw control byte in a string, only the
 * RFC escapes and paired surrogates, RFC numbers of at most 63 characters,
 * at most 64 nested containers), so a body that passes parses to the end —
 * and stricter than RFC 8259 in one point: the escape \u0000 is refused
 * (cJSON would decode it to a NUL inside the string, past which
 * ehem_json_wipe cannot reach).
 */
bool ehem_json_is_well_formed(const char *data, size_t len);

/*
 * ehem_json_parse for a secret-bearing body: the body is checked with
 * ehem_json_is_well_formed first and NULL is returned without calling the
 * parser when it fails — cJSON frees a half-built tree unwiped when it meets
 * an error after copying a string (a reply cut short after its secret
 * member). Ownership as ehem_json_parse; free with ehem_json_free_secret.
 * The residue left is an allocation failure inside the parser itself.
 */
ehem_json *ehem_json_parse_secret(const char *data, size_t len);

/* --- structural predicates ------------------------------------------------ */

/* True iff `node` is a JSON object. NULL → false. */
bool ehem_json_is_object(const ehem_json *node);

/* True iff `node` is a JSON array. NULL → false. */
bool ehem_json_is_array(const ehem_json *node);

/* Number of elements in array `arr` (0 if `arr` is NULL or not an array). */
size_t ehem_json_array_size(const ehem_json *arr);

/* The i-th element of array `arr`, or NULL if out of range / not an array. */
const ehem_json *ehem_json_array_get(const ehem_json *arr, size_t i);

/* Read `node` as a string value (for elements already fetched, e.g. array
 * items). Returns true and sets *out only if `node` is a string. */
bool ehem_json_as_string(const ehem_json *node, const char **out);

/* True iff `obj` is an object that contains `key` (any value type, incl null). */
bool ehem_json_has(const ehem_json *obj, const char *key);

/*
 * Number of members of object `obj` named `key` (case-sensitive; 0 if `obj`
 * is NULL or not an object). The parser keeps duplicate keys and the getters
 * read the FIRST one, so a reply whose meaning rests on one field checks
 * that the field occurs once.
 */
size_t ehem_json_key_count(const ehem_json *obj, const char *key);

/*
 * Fetch a child value by (case-sensitive) key. Returns NULL if `obj` is NULL,
 * not an object, or has no such key. The returned node is owned by the
 * document and stays valid until ehem_json_free(root).
 */
const ehem_json *ehem_json_get(const ehem_json *obj, const char *key);

/* --- typed field getters -------------------------------------------------- */
/*
 * Each returns true and writes *out only when `key` is present in object `obj`
 * AND holds the requested JSON type; otherwise returns false and leaves *out
 * untouched. A returned string points into the document (valid until the root
 * is freed) — copy it if it must outlive the parse.
 */
bool ehem_json_get_string(const ehem_json *obj, const char *key, const char **out);
bool ehem_json_get_int64 (const ehem_json *obj, const char *key, int64_t *out);
bool ehem_json_get_double(const ehem_json *obj, const char *key, double *out);
bool ehem_json_get_bool  (const ehem_json *obj, const char *key, bool *out);

/* --- object builders ------------------------------------------------------ */
/*
 * Build a JSON object to serialize with ehem_json_print (compact, unformatted).
 * Keys are emitted in INSERTION ORDER, which callers needing byte-exact output
 * (e.g. the eJWT payload) rely on. The add_* helpers return false on a NULL
 * argument or allocation failure. Free the object with ehem_json_free().
 *
 * add_int64 stores the value as a double (cJSON's number representation) and
 * prints it exactly, as plain digits, for |val| < 10^15 — which covers the
 * unix timestamps, sizes and counts it is used for. From 10^15 on cJSON may
 * print an exponent form ("1e+15"), and from about 4.5 × 10^15 it drops the
 * last digit (2^53 - 1 prints as 9.00719925474099e+15 — cJSON keeps 15
 * significant digits when they read back within its relative tolerance):
 * a value the device must read exactly up to 2^53 - 1 goes out through
 * add_uint53.
 */
ehem_json *ehem_json_new_object(void);
bool ehem_json_add_string(ehem_json *obj, const char *key, const char *val);
bool ehem_json_add_int64 (ehem_json *obj, const char *key, int64_t val);
bool ehem_json_add_bool  (ehem_json *obj, const char *key, bool val);

/* The largest integer every JSON number reader (an IEEE double) holds
 * exactly: 2^53 - 1. */
#define EHEM_JSON_UINT53_MAX UINT64_C(9007199254740991)

/*
 * Add the integer `val` (0..EHEM_JSON_UINT53_MAX) under `key`, printed
 * EXACTLY as its decimal digits — a JSON integer in plain form at any
 * magnitude (the OTP `time` / `counter`, OAS 1.3.1 11841-11858; REQ-OPS-012).
 * The member is a raw node: the getters do not read it back from a built
 * tree, and the secret print and wipe handle it. A value above
 * EHEM_JSON_UINT53_MAX returns false (no double holds it exactly), as do a
 * NULL argument and an allocation failure.
 */
bool ehem_json_add_uint53(ehem_json *obj, const char *key, uint64_t val);

/*
 * Add a new empty child object under `key` and return it, for building nested
 * bodies (e.g. {"tls":{"crt":…}}). The child is owned by `obj` — populate it
 * with the add_* helpers and free only the root with ehem_json_free(). Returns
 * NULL on a NULL argument or allocation failure.
 */
ehem_json *ehem_json_add_object(ehem_json *obj, const char *key);

/*
 * Add a JSON array of the `n` strings `vals` (in that order) under `key` —
 * always an array, also for one string or none ([]). This is the wire form
 * of the device policy set at personalisation (cfg.policy of POST
 * /api/auth/init, OAS 1.3.1 9658-9664: a lone JSON string there is a 400).
 * Returns false on a NULL `obj` / `key`, a NULL `vals` with n > 0, a NULL
 * element, or an allocation failure — `obj` is unchanged then.
 */
bool ehem_json_add_string_array(ehem_json *obj, const char *key,
                                const char *const *vals, size_t n);

/*
 * Add a new empty JSON array under `key` and return it, to be filled with
 * ehem_json_array_add_object (an array of objects — the `hkdf_args` of POST
 * /api/crypto/ecdh, OAS 1.3.1 12336-12346; REQ-OPS-013). The array is owned
 * by `obj` — free only the root. Returns NULL on a NULL argument or an
 * allocation failure (`obj` unchanged then).
 */
ehem_json *ehem_json_add_array(ehem_json *obj, const char *key);

/*
 * Append a new empty object to the array `arr` (from ehem_json_add_array)
 * and return it, for the add_* helpers; elements print in append order.
 * Owned by the array's root. Returns NULL on a NULL or non-array `arr` or an
 * allocation failure (`arr` unchanged then).
 */
ehem_json *ehem_json_array_add_object(ehem_json *arr);

/*
 * Add `list` — one or more words separated by single ASCII spaces — under
 * `key`: one word as a JSON string (byte-identical to ehem_json_add_string),
 * several as a JSON array of strings in the list's order (beside
 * ehem_json_add_string_array and the array-of-objects pair above). This is
 * the wire
 * form of a requested scope set (REQ-AUTH-014: the eJWT `scope` claim of
 * POST /api/auth/token and the `scope` member of POST
 * /api/auth/ext/request). An empty word (a leading, trailing or double
 * space) returns false; so do a NULL argument and an allocation failure —
 * `obj` is unchanged then. The caller validates the words themselves (the
 * scope grammar, REQ-AUTH-013).
 */
bool ehem_json_add_word_list(ehem_json *obj, const char *key,
                             const char *list);

#endif /* EHEM_JSON_H */

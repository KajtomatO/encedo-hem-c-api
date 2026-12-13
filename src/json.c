/*
 * json.c — tolerant-JSON helper layer over vendored cJSON.
 *
 * implements: REQ-BUILD-003, REQ-API-014 (the secret-bearing JSON path:
 *             ehem_json_wipe / _free_secret / _print_secret /
 *             _string_free_secret / _parse_secret below)
 *
 * This is the ONLY translation unit that includes cJSON. Everything above it
 * (protocol bindings) speaks the ehem_json / getter vocabulary declared in
 * json.h, so cJSON's type and symbol footprint never escapes this file.
 */
#include "json.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_shim.h"   /* ehem_zeroize */
#include "vendor/cjson/cJSON.h"

/* ehem_json is a typedef of `struct cJSON`, so the pointer types are identical
 * and no casting is needed between the two vocabularies. */

ehem_json *ehem_json_parse(const char *data, size_t len)
{
    if (data == NULL) {
        return NULL;
    }
    /* Length-delimited parse: transport bodies are not guaranteed NUL-terminated.
     * require_null_terminated = 0 so trailing bytes past the value are tolerated
     * as long as the value itself is well-formed. */
    return cJSON_ParseWithLengthOpts(data, len, NULL, 0);
}

ehem_json *ehem_json_parse_strict(const char *data, size_t len)
{
    const char *end = NULL;
    const char *stop;
    ehem_json *root;

    if (data == NULL) {
        return NULL;
    }
    /* cJSON's own require_null_terminated wants the NUL INSIDE `len`, so read
     * the parse end instead: it points just past the value. */
    root = cJSON_ParseWithLengthOpts(data, len, &end, 0);
    if (root == NULL || end == NULL) {
        cJSON_Delete(root);
        return NULL;
    }
    for (stop = data + len; end < stop; end++) {
        if (*end != ' ' && *end != '\t' && *end != '\n' && *end != '\r') {
            cJSON_Delete(root);      /* trailing data: not one JSON document */
            return NULL;
        }
    }
    return root;
}

void ehem_json_free(ehem_json *root)
{
    cJSON_Delete(root); /* NULL-safe in cJSON */
}

char *ehem_json_print(const ehem_json *node)
{
    return cJSON_PrintUnformatted(node);
}

void ehem_json_string_free(char *s)
{
    cJSON_free(s); /* pair with cJSON's allocator; NULL-safe */
}

/* -------------------------------------------------------------------------- */
/* Secret-bearing JSON (REQ-API-014)                                          */
/* -------------------------------------------------------------------------- */

/* Zeroize the string values of `node` and of everything below it (not its
 * siblings). Recursion depth is the tree's nesting: at most JSON_VALID_DEPTH
 * for a tree from ehem_json_parse_secret, CJSON_NESTING_LIMIT for any parsed
 * tree, a few levels for a built one. */
static void wipe_node(cJSON *node)
{
    cJSON *c;

    if (node->valuestring != NULL) {
        ehem_zeroize(node->valuestring, strlen(node->valuestring));
    }
    for (c = node->child; c != NULL; c = c->next) {
        wipe_node(c);
    }
}

void ehem_json_wipe(ehem_json *root)
{
    if (root != NULL) {
        wipe_node(root);
    }
}

void ehem_json_free_secret(ehem_json *root)
{
    ehem_json_wipe(root);
    cJSON_Delete(root);   /* NULL-safe */
}

/* The printed length of a string value or key in cJSON's unformatted output:
 * the quotes, one extra byte per short escape, five per \u00XX
 * (print_string_ptr, cJSON 1.7.18). Saturates instead of wrapping. */
static size_t print_len_string(const char *s)
{
    size_t n = 2;

    if (s == NULL) {
        return n;
    }
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;
        size_t add;
        switch (c) {
        case '\"': case '\\': case '\b': case '\f': case '\n': case '\r': case '\t':
            add = 2;
            break;
        default:
            add = (c < 32) ? 6 : 1;
            break;
        }
        if (n > ((size_t)-1) / 4) {
            return n;   /* absurd size: the INT_MAX check below refuses it */
        }
        n += add;
    }
    return n;
}

static size_t sat_add(size_t a, size_t b)
{
    return (a > ((size_t)-1) - b) ? (size_t)-1 : a + b;
}

/* An upper bound of the unformatted print length of `item` (no NUL): exact
 * for strings, keys, literals and containers, 25 for a number (cJSON prints
 * a number into a 26-byte buffer, print_number). */
static size_t print_len(const cJSON *item)
{
    const cJSON *c;
    size_t n;

    switch (item->type & 0xFF) {
    case cJSON_NULL:
    case cJSON_True:
        return 4;
    case cJSON_False:
        return 5;
    case cJSON_Number:
        return 25;
    case cJSON_String:
        return print_len_string(item->valuestring);
    case cJSON_Raw:
        return (item->valuestring != NULL) ? strlen(item->valuestring) : 0;
    case cJSON_Array:
    case cJSON_Object:
        n = 2;                                  /* [] or {} */
        for (c = item->child; c != NULL; c = c->next) {
            if (c != item->child) {
                n = sat_add(n, 1);              /* , */
            }
            if ((item->type & 0xFF) == cJSON_Object) {
                n = sat_add(n, sat_add(print_len_string(c->string), 1));
            }
            n = sat_add(n, print_len(c));
        }
        return n;
    default:
        return 0;   /* cJSON_Invalid: the print below fails */
    }
}

/*
 * Print into ONE buffer allocated up front, sized from the bound above (+8:
 * cJSON's ensure() wants room for the terminator and one byte past it), so
 * no realloc or intermediate copy is ever freed holding part of the body
 * (cJSON_PrintUnformatted grows by realloc and copies at the end). A print
 * that still does not fit — it cannot with the exact bound — retries with a
 * doubled, freshly zeroized buffer and wipes the failed one.
 */
char *ehem_json_print_secret(const ehem_json *node, size_t *len)
{
    size_t cap;
    int tries;

    if (len != NULL) {
        *len = 0;
    }
    if (node == NULL) {
        return NULL;
    }
    cap = sat_add(print_len(node), 8);
    for (tries = 0; tries < 3; tries++) {
        char *buf;
        if (cap > (size_t)INT_MAX) {
            return NULL;
        }
        buf = (char *)cJSON_malloc(cap);
        if (buf == NULL) {
            return NULL;
        }
        memset(buf, 0, cap);
        /* cJSON_PrintPreallocated takes a non-const item but only reads it
         * (print_value is const all the way down). */
        if (cJSON_PrintPreallocated((cJSON *)node, buf, (int)cap, 0)) {
            if (len != NULL) {
                *len = strlen(buf);
            }
            return buf;
        }
        ehem_zeroize(buf, cap);
        cJSON_free(buf);
        if (cap > (size_t)INT_MAX / 2) {
            return NULL;
        }
        cap *= 2;
    }
    return NULL;
}

void ehem_json_string_free_secret(char *s)
{
    if (s != NULL) {
        /* The bytes past the NUL of an ehem_json_print_secret buffer were
         * zero-filled before the print; an ehem_json_print string ends at its
         * NUL. */
        ehem_zeroize(s, strlen(s));
        cJSON_free(s);
    }
}

/*
 * A non-allocating, strict check (RFC 8259) that `len` bytes begin with one
 * well-formed JSON value, after an optional UTF-8 BOM and JSON whitespace;
 * bytes after the value are ignored, as ehem_json_parse ignores them. It is
 * STRICTER than cJSON everywhere they differ — only JSON whitespace, no raw
 * control byte in a string, only valid escapes, paired surrogates (cJSON
 * refuses a lone one too), RFC number syntax of at most 63 characters (what
 * cJSON's parse_number reads), at most JSON_VALID_DEPTH nested containers —
 * so a body that passes is one cJSON parses to the end. The point: cJSON
 * frees a half-built tree unwiped when it meets an error after a string was
 * copied (a reply cut short after its secret member), so a secret-bearing
 * body is checked before cJSON allocates anything. One refusal goes beyond
 * RFC 8259: the escape \u0000, which cJSON decodes to a NUL inside the
 * string, leaving bytes past it that ehem_json_wipe (strlen-bounded) cannot
 * reach — so every string of a tree built from a body that passes is wiped
 * whole.
 */
#define JSON_VALID_DEPTH 64

typedef struct json_scan {
    const unsigned char *p;
    const unsigned char *end;
    int depth;
} json_scan;

static void scan_ws(json_scan *v)
{
    while (v->p < v->end &&
           (*v->p == ' ' || *v->p == '\t' || *v->p == '\n' || *v->p == '\r')) {
        v->p++;
    }
}

static bool scan_hex4(json_scan *v, unsigned *out)
{
    unsigned u = 0;
    int i;

    if (v->end - v->p < 4) {
        return false;
    }
    for (i = 0; i < 4; i++) {
        unsigned char c = v->p[i];
        u <<= 4;
        if (c >= '0' && c <= '9') {
            u |= (unsigned)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            u |= (unsigned)(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            u |= (unsigned)(c - 'A' + 10);
        } else {
            return false;
        }
    }
    v->p += 4;
    *out = u;
    return true;
}

static bool scan_string(json_scan *v)
{
    v->p++;                                     /* the opening quote */
    while (v->p < v->end) {
        unsigned char c = *v->p++;
        if (c == '"') {
            return true;
        }
        if (c < 0x20) {
            return false;
        }
        if (c == '\\') {
            unsigned u, lo;
            if (v->p >= v->end) {
                return false;
            }
            c = *v->p++;
            switch (c) {
            case '"': case '\\': case '/': case 'b': case 'f': case 'n':
            case 'r': case 't':
                break;
            case 'u':
                /* \u0000 is refused although RFC 8259 allows it: cJSON
                 * decodes it to a NUL inside the string, so a wipe bounded
                 * by strlen (ehem_json_wipe) would miss every byte after it.
                 * No secret-bearing reply carries it. */
                if (!scan_hex4(v, &u) || u == 0u ||
                    (u >= 0xDC00 && u <= 0xDFFF)) {
                    return false;
                }
                if (u >= 0xD800 && u <= 0xDBFF) {
                    if (v->end - v->p < 6 || v->p[0] != '\\' || v->p[1] != 'u') {
                        return false;
                    }
                    v->p += 2;
                    if (!scan_hex4(v, &lo) || lo < 0xDC00 || lo > 0xDFFF) {
                        return false;
                    }
                }
                break;
            default:
                return false;
            }
        }
    }
    return false;                               /* no closing quote */
}

static bool scan_digits(json_scan *v)
{
    const unsigned char *s = v->p;
    while (v->p < v->end && *v->p >= '0' && *v->p <= '9') {
        v->p++;
    }
    return v->p > s;
}

static bool scan_number(json_scan *v)
{
    const unsigned char *s = v->p;

    if (v->p < v->end && *v->p == '-') {
        v->p++;
    }
    if (v->p < v->end && *v->p == '0') {
        v->p++;
    } else if (!scan_digits(v)) {
        return false;
    }
    if (v->p < v->end && *v->p == '.') {
        v->p++;
        if (!scan_digits(v)) {
            return false;
        }
    }
    if (v->p < v->end && (*v->p == 'e' || *v->p == 'E')) {
        v->p++;
        if (v->p < v->end && (*v->p == '+' || *v->p == '-')) {
            v->p++;
        }
        if (!scan_digits(v)) {
            return false;
        }
    }
    return (v->p - s) <= 63;
}

static bool scan_literal(json_scan *v, const char *lit)
{
    size_t n = strlen(lit);
    if ((size_t)(v->end - v->p) < n || memcmp(v->p, lit, n) != 0) {
        return false;
    }
    v->p += n;
    return true;
}

static bool scan_value(json_scan *v);

/* An array or an object; *v->p is its opening bracket. */
static bool scan_container(json_scan *v, bool object)
{
    unsigned char close = object ? '}' : ']';

    if (++v->depth > JSON_VALID_DEPTH) {
        return false;
    }
    v->p++;
    scan_ws(v);
    if (v->p < v->end && *v->p == close) {
        v->p++;
        v->depth--;
        return true;
    }
    for (;;) {
        if (object) {
            if (v->p >= v->end || *v->p != '"' || !scan_string(v)) {
                return false;
            }
            scan_ws(v);
            if (v->p >= v->end || *v->p != ':') {
                return false;
            }
            v->p++;
        }
        if (!scan_value(v)) {
            return false;
        }
        scan_ws(v);
        if (v->p >= v->end) {
            return false;
        }
        if (*v->p == ',') {
            v->p++;
            scan_ws(v);
            continue;
        }
        if (*v->p != close) {
            return false;
        }
        v->p++;
        v->depth--;
        return true;
    }
}

static bool scan_value(json_scan *v)
{
    scan_ws(v);
    if (v->p >= v->end) {
        return false;
    }
    switch (*v->p) {
    case '{': return scan_container(v, true);
    case '[': return scan_container(v, false);
    case '"': return scan_string(v);
    case 't': return scan_literal(v, "true");
    case 'f': return scan_literal(v, "false");
    case 'n': return scan_literal(v, "null");
    default:  return scan_number(v);
    }
}

bool ehem_json_is_well_formed(const char *data, size_t len)
{
    json_scan v;

    if (data == NULL || len == 0) {
        return false;
    }
    v.p = (const unsigned char *)data;
    v.end = v.p + len;
    v.depth = 0;
    if (len >= 3 && v.p[0] == 0xEF && v.p[1] == 0xBB && v.p[2] == 0xBF) {
        v.p += 3;                               /* cJSON skips a UTF-8 BOM */
    }
    return scan_value(&v);
}

ehem_json *ehem_json_parse_secret(const char *data, size_t len)
{
    if (!ehem_json_is_well_formed(data, len)) {
        return NULL;    /* nothing allocated, so nothing to wipe */
    }
    return cJSON_ParseWithLengthOpts(data, len, NULL, 0);
}

bool ehem_json_is_object(const ehem_json *node)
{
    return cJSON_IsObject(node);
}

bool ehem_json_is_array(const ehem_json *node)
{
    return cJSON_IsArray(node);
}

size_t ehem_json_array_size(const ehem_json *arr)
{
    int n;
    if (!cJSON_IsArray(arr)) {
        return 0;
    }
    n = cJSON_GetArraySize(arr);
    return (n > 0) ? (size_t)n : 0;
}

const ehem_json *ehem_json_array_get(const ehem_json *arr, size_t i)
{
    if (!cJSON_IsArray(arr) || i > (size_t)INT_MAX) {
        return NULL;
    }
    return cJSON_GetArrayItem(arr, (int)i);
}

bool ehem_json_as_string(const ehem_json *node, const char **out)
{
    if (!cJSON_IsString(node) || node->valuestring == NULL) {
        return false;
    }
    if (out != NULL) {
        *out = node->valuestring;
    }
    return true;
}

bool ehem_json_has(const ehem_json *obj, const char *key)
{
    if (!cJSON_IsObject(obj) || key == NULL) {
        return false;
    }
    return cJSON_GetObjectItemCaseSensitive(obj, key) != NULL;
}

size_t ehem_json_key_count(const ehem_json *obj, const char *key)
{
    const cJSON *item;
    size_t n = 0;

    if (!cJSON_IsObject(obj) || key == NULL) {
        return 0;
    }
    for (item = obj->child; item != NULL; item = item->next) {
        if (item->string != NULL && strcmp(item->string, key) == 0) {
            n++;
        }
    }
    return n;
}

const ehem_json *ehem_json_get(const ehem_json *obj, const char *key)
{
    if (!cJSON_IsObject(obj) || key == NULL) {
        return NULL;
    }
    return cJSON_GetObjectItemCaseSensitive(obj, key);
}

bool ehem_json_get_string(const ehem_json *obj, const char *key, const char **out)
{
    const cJSON *item = ehem_json_get(obj, key);
    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        return false;
    }
    if (out != NULL) {
        *out = item->valuestring;
    }
    return true;
}

bool ehem_json_get_int64(const ehem_json *obj, const char *key, int64_t *out)
{
    const cJSON *item = ehem_json_get(obj, key);
    if (!cJSON_IsNumber(item)) {
        return false;
    }
    if (out != NULL) {
        /* cJSON stores every number as a double; valueint is clamped to int
         * range, so read the double to preserve values like uptime/timestamps. */
        *out = (int64_t)item->valuedouble;
    }
    return true;
}

bool ehem_json_get_double(const ehem_json *obj, const char *key, double *out)
{
    const cJSON *item = ehem_json_get(obj, key);
    if (!cJSON_IsNumber(item)) {
        return false;
    }
    if (out != NULL) {
        *out = item->valuedouble;
    }
    return true;
}

bool ehem_json_get_bool(const ehem_json *obj, const char *key, bool *out)
{
    const cJSON *item = ehem_json_get(obj, key);
    if (!cJSON_IsBool(item)) {
        return false;
    }
    if (out != NULL) {
        *out = cJSON_IsTrue(item);
    }
    return true;
}

ehem_json *ehem_json_new_object(void)
{
    return cJSON_CreateObject();
}

bool ehem_json_add_string(ehem_json *obj, const char *key, const char *val)
{
    if (obj == NULL || key == NULL || val == NULL) {
        return false;
    }
    return cJSON_AddStringToObject(obj, key, val) != NULL;
}

bool ehem_json_add_int64(ehem_json *obj, const char *key, int64_t val)
{
    if (obj == NULL || key == NULL) {
        return false;
    }
    return cJSON_AddNumberToObject(obj, key, (double)val) != NULL;
}

/* The digits as a raw cJSON node: cJSON prints a number node with 15
 * significant digits whenever they read back within its relative tolerance
 * (print_number, compare_double), which from about 4.5e15 on drops the last
 * digit — a raw node prints its text verbatim (and print_len sizes it). */
bool ehem_json_add_uint53(ehem_json *obj, const char *key, uint64_t val)
{
    char buf[24];
    char *p = buf + sizeof buf - 1;

    if (obj == NULL || key == NULL || val > EHEM_JSON_UINT53_MAX) {
        return false;
    }
    *p = '\0';
    do {   /* by hand: no printf length modifier for uint64_t (MinGW) */
        *--p = (char)('0' + (int)(val % 10u));
        val /= 10u;
    } while (val != 0);
    return cJSON_AddRawToObject(obj, key, p) != NULL;
}

bool ehem_json_add_bool(ehem_json *obj, const char *key, bool val)
{
    if (obj == NULL || key == NULL) {
        return false;
    }
    return cJSON_AddBoolToObject(obj, key, val ? 1 : 0) != NULL;
}

ehem_json *ehem_json_add_object(ehem_json *obj, const char *key)
{
    if (obj == NULL || key == NULL) {
        return NULL;
    }
    return cJSON_AddObjectToObject(obj, key);
}

/* implements: REQ-AUTH-011 (the cfg.policy array of the init JWT) */
bool ehem_json_add_string_array(ehem_json *obj, const char *key,
                                const char *const *vals, size_t n)
{
    cJSON *arr;
    size_t i;

    if (obj == NULL || key == NULL || (vals == NULL && n > 0)) {
        return false;
    }
    arr = cJSON_CreateArray();
    if (arr == NULL) {
        return false;
    }
    for (i = 0; i < n; i++) {
        cJSON *item = (vals[i] != NULL) ? cJSON_CreateString(vals[i]) : NULL;
        if (item == NULL || !cJSON_AddItemToArray(arr, item)) {
            cJSON_Delete(item);      /* NULL-safe */
            cJSON_Delete(arr);
            return false;
        }
    }
    if (!cJSON_AddItemToObject(obj, key, arr)) {
        cJSON_Delete(arr);           /* `obj` stays as it was */
        return false;
    }
    return true;
}

/* implements: REQ-OPS-013 (the hkdf_args array of {hkdf_salt, hkdf_ctx,
 *             hkdf_len} objects of POST /api/crypto/ecdh) */
ehem_json *ehem_json_add_array(ehem_json *obj, const char *key)
{
    if (obj == NULL || key == NULL) {
        return NULL;
    }
    return cJSON_AddArrayToObject(obj, key);
}

ehem_json *ehem_json_array_add_object(ehem_json *arr)
{
    cJSON *item;

    if (arr == NULL || !cJSON_IsArray(arr)) {
        return NULL;
    }
    item = cJSON_CreateObject();
    if (item == NULL) {
        return NULL;
    }
    if (!cJSON_AddItemToArray(arr, item)) {
        cJSON_Delete(item);          /* `arr` stays as it was */
        return NULL;
    }
    return item;
}

/* implements: REQ-AUTH-014 (the wire form of a scope set: one value → a JSON
 *             string, the 1.x bytes; more → a JSON array in the caller's
 *             order) */
bool ehem_json_add_word_list(ehem_json *obj, const char *key,
                             const char *list)
{
    const char *p, *sp;
    cJSON *arr;

    if (obj == NULL || key == NULL || list == NULL) {
        return false;
    }
    if (strchr(list, ' ') == NULL) {
        return ehem_json_add_string(obj, key, list);
    }
    arr = cJSON_CreateArray();
    if (arr == NULL) {
        return false;
    }
    for (p = list;; p = sp + 1) {
        size_t len;
        char *word;
        cJSON *item;

        sp = strchr(p, ' ');
        len = (sp != NULL) ? (size_t)(sp - p) : strlen(p);
        if (len == 0) {
            cJSON_Delete(arr);       /* leading, trailing or double space */
            return false;
        }
        word = malloc(len + 1);
        if (word == NULL) {
            cJSON_Delete(arr);
            return false;
        }
        memcpy(word, p, len);
        word[len] = '\0';
        item = cJSON_CreateString(word);
        free(word);
        if (item == NULL || !cJSON_AddItemToArray(arr, item)) {
            cJSON_Delete(item);      /* NULL-safe */
            cJSON_Delete(arr);
            return false;
        }
        if (sp == NULL) {
            break;
        }
    }
    if (!cJSON_AddItemToObject(obj, key, arr)) {
        cJSON_Delete(arr);           /* `obj` stays as it was */
        return false;
    }
    return true;
}

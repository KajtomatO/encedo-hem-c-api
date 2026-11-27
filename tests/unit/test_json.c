/*
 * test_json.c — internal JSON helper layer (src/json.h).
 *
 * verifies: REQ-BUILD-003 (a document round-trips through the helper layer;
 *           tolerant getters honor the present/absent/wrong-type contract;
 *           the strict parse refuses trailing data, key_count sees
 *           duplicate members — the two helpers the verify result of
 *           REQ-OPS-003 / REQ-OPS-005 / REQ-OPS-008 rests on; the word-list
 *           builder behind the scope-set wire form of REQ-AUTH-014),
 *           REQ-OPS-013 (the array-of-objects builder behind the ECDH
 *           hkdf_args: nested objects in append order, {} for an empty
 *           item, the plain and the secret print byte-equal, the wipe
 *           reaching into the array, NULL / non-array arguments refused),
 *           REQ-API-014 (the secret JSON helpers: ehem_json_wipe leaves
 *           every string value of a nested tree zero; ehem_json_print_secret
 *           is byte-equal to ehem_json_print; ehem_json_is_well_formed /
 *           ehem_json_parse_secret accept RFC 8259 JSON — which cJSON then
 *           parses — and refuse truncated, malformed and over-deep bodies
 *           before the parser allocates),
 *           REQ-OPS-012 (ehem_json_add_uint53 prints 0 .. 2^53 - 1 as exact
 *           plain digits through both prints — where ehem_json_add_int64
 *           would send 2^53 - 1 as 9.00719925474099e+15 — and the device's
 *           reader gets the same value back; above 2^53 - 1 and NULL
 *           arguments are refused)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "json.h"

/* A document exercising every getter type plus a nested object, mirroring the
 * shape of a system/status response (numbers, strings, bools, sub-object). */
static const char DOC[] =
    "{"
    "  \"ctx\": \"hem-01\","
    "  \"uptime\": 123456789,"
    "  \"temp\": 41.5,"
    "  \"inited\": true,"
    "  \"https\": false,"
    "  \"storage\": { \"free\": 8388608, \"total\": 16777216 },"
    "  \"nullish\": null,"
    "  \"ignored_unknown\": [1, 2, 3]"
    "}";

/* Parse → read every field via the typed getters → serialize → re-parse and
 * confirm the values survived the round trip. */
static void test_roundtrip(void **state)
{
    (void)state;

    ehem_json *root = ehem_json_parse(DOC, strlen(DOC));
    assert_non_null(root);
    assert_true(ehem_json_is_object(root));

    const char *ctx = NULL;
    int64_t uptime = 0;
    double temp = 0.0;
    bool inited = false, https = true;

    assert_true(ehem_json_get_string(root, "ctx", &ctx));
    assert_string_equal(ctx, "hem-01");
    assert_true(ehem_json_get_int64(root, "uptime", &uptime));
    assert_int_equal(uptime, 123456789);
    assert_true(ehem_json_get_double(root, "temp", &temp));
    assert_true(temp > 41.4 && temp < 41.6);
    assert_true(ehem_json_get_bool(root, "inited", &inited));
    assert_true(inited);
    assert_true(ehem_json_get_bool(root, "https", &https));
    assert_false(https);

    /* Nested object navigation. */
    const ehem_json *storage = ehem_json_get(root, "storage");
    assert_non_null(storage);
    assert_true(ehem_json_is_object(storage));
    int64_t freeb = 0;
    assert_true(ehem_json_get_int64(storage, "free", &freeb));
    assert_int_equal(freeb, 8388608);

    /* Serialize and re-parse: the values must be preserved. */
    char *text = ehem_json_print(root);
    assert_non_null(text);
    ehem_json *root2 = ehem_json_parse(text, strlen(text));
    assert_non_null(root2);
    int64_t uptime2 = 0;
    assert_true(ehem_json_get_int64(root2, "uptime", &uptime2));
    assert_int_equal(uptime2, uptime);
    const char *ctx2 = NULL;
    assert_true(ehem_json_get_string(root2, "ctx", &ctx2));
    assert_string_equal(ctx2, "hem-01");

    ehem_json_string_free(text);
    ehem_json_free(root2);
    ehem_json_free(root);
}

/* The getters treat absent, wrong-type, and JSON-null uniformly: false, with
 * the caller's output left untouched (ARCHITECTURE.md §6 tolerant parsing). */
static void test_absent_and_wrongtype(void **state)
{
    (void)state;

    ehem_json *root = ehem_json_parse(DOC, strlen(DOC));
    assert_non_null(root);

    /* has() distinguishes present (even null) from absent. */
    assert_true(ehem_json_has(root, "ctx"));
    assert_true(ehem_json_has(root, "nullish"));
    assert_false(ehem_json_has(root, "does_not_exist"));

    /* Absent key → false, sentinel untouched. */
    const char *s = "SENTINEL";
    assert_false(ehem_json_get_string(root, "does_not_exist", &s));
    assert_string_equal(s, "SENTINEL");

    /* Present but wrong type: uptime is a number, not a string/bool. */
    int64_t n = 999;
    assert_false(ehem_json_get_int64(root, "ctx", &n));   /* string, not number */
    assert_int_equal(n, 999);
    bool b = true;
    assert_false(ehem_json_get_bool(root, "uptime", &b)); /* number, not bool */
    assert_true(b);

    /* Present-but-null is treated as "no usable value". */
    const char *ns = "KEEP";
    assert_false(ehem_json_get_string(root, "nullish", &ns));
    assert_string_equal(ns, "KEEP");

    /* NULL-safety: getters on NULL object simply fail. */
    assert_false(ehem_json_get_string(NULL, "ctx", &s));
    assert_null(ehem_json_get(NULL, "ctx"));
    assert_false(ehem_json_is_object(NULL));

    ehem_json_free(root);
}

/* Malformed input yields NULL rather than a bogus tree. */
static void test_parse_failure(void **state)
{
    (void)state;
    assert_null(ehem_json_parse("{ not valid json", 16));
    assert_null(ehem_json_parse(NULL, 0));
    /* NULL-safe frees. */
    ehem_json_free(NULL);
    ehem_json_string_free(NULL);
}

/* The strict parse takes exactly one JSON value (trailing JSON whitespace
 * allowed); the tolerant one ignores what follows the value. */
static void test_parse_strict(void **state)
{
    (void)state;
    static const char *const refused[] = {
        "{\"verified\":true}garbage",
        "{\"verified\":true}{\"verified\":false}",
        "{\"verified\":true} x",
        "{\"verified\":true},",
        "{ not valid json",
        "",
        "   ",
    };
    static const char *const accepted[] = {
        "{\"verified\":true}",
        "  {\"verified\":true}",
        "{\"verified\":true} \t\r\n",
        "true",
    };
    ehem_json *root;
    size_t i;

    for (i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        assert_null(ehem_json_parse_strict(refused[i], strlen(refused[i])));
    }
    for (i = 0; i < sizeof accepted / sizeof accepted[0]; i++) {
        root = ehem_json_parse_strict(accepted[i], strlen(accepted[i]));
        assert_non_null(root);
        ehem_json_free(root);
    }
    assert_null(ehem_json_parse_strict(NULL, 0));

    /* `len` bounds the document: bytes past it are not read. */
    root = ehem_json_parse_strict("{\"a\":1}garbage", 7);
    assert_non_null(root);
    ehem_json_free(root);

    /* The tolerant parse keeps its contract (trailing bytes ignored). */
    root = ehem_json_parse("{\"verified\":true}garbage", 24);
    assert_non_null(root);
    ehem_json_free(root);
}

/* key_count counts duplicate members (the getters read the first one). */
static void test_key_count(void **state)
{
    (void)state;
    static const char DUP[] =
        "{\"verified\":true,\"x\":1,\"verified\":false,\"Verified\":1}";
    ehem_json *root = ehem_json_parse(DUP, strlen(DUP));
    bool b = false;

    assert_non_null(root);
    assert_int_equal((int)ehem_json_key_count(root, "verified"), 2);
    assert_int_equal((int)ehem_json_key_count(root, "x"), 1);
    assert_int_equal((int)ehem_json_key_count(root, "Verified"), 1);
    assert_int_equal((int)ehem_json_key_count(root, "absent"), 0);
    assert_int_equal((int)ehem_json_key_count(root, NULL), 0);
    assert_int_equal((int)ehem_json_key_count(NULL, "verified"), 0);
    /* The getter sees only the first of the two. */
    assert_true(ehem_json_get_bool(root, "verified", &b));
    assert_true(b);
    ehem_json_free(root);

    root = ehem_json_parse("[1,2]", 5);
    assert_non_null(root);
    assert_int_equal((int)ehem_json_key_count(root, "verified"), 0);
    ehem_json_free(root);
}

/* Serialize `obj` and compare with `expect`, then free the object. */
static void assert_printed(ehem_json *obj, const char *expect)
{
    char *s = ehem_json_print(obj);
    assert_non_null(s);
    assert_string_equal(s, expect);
    ehem_json_string_free(s);
    ehem_json_free(obj);
}

/* The word-list builder behind the scope-set wire form (REQ-AUTH-014): a
 * string for one word (the bytes of ehem_json_add_string), an array in the
 * list's order for several; an empty word and NULL arguments are refused
 * with the object unchanged. */
static void test_word_list_builder(void **state)
{
    static const char *const empty_word[] = {
        " a", "a ", "a  b", " ",
    };
    ehem_json *obj;
    (void)state;

    obj = ehem_json_new_object();
    assert_non_null(obj);
    assert_true(ehem_json_add_word_list(obj, "scope",
                                        "keymgmt:list keymgmt:gen"));
    assert_printed(obj, "{\"scope\":[\"keymgmt:list\",\"keymgmt:gen\"]}");

    obj = ehem_json_new_object();
    assert_non_null(obj);
    assert_true(ehem_json_add_word_list(obj, "scope", "keymgmt:list"));
    assert_printed(obj, "{\"scope\":\"keymgmt:list\"}");

    obj = ehem_json_new_object();
    assert_non_null(obj);
    assert_true(ehem_json_add_string(obj, "a", "x"));
    assert_true(ehem_json_add_word_list(obj, "scope",
                                        "keymgmt:list keymgmt:gen system:config"));
    assert_true(ehem_json_add_string(obj, "z", "y"));
    assert_printed(obj, "{\"a\":\"x\",\"scope\":[\"keymgmt:list\","
                        "\"keymgmt:gen\",\"system:config\"],\"z\":\"y\"}");

    obj = ehem_json_new_object();
    assert_non_null(obj);
    for (size_t i = 0; i < sizeof empty_word / sizeof empty_word[0]; i++) {
        assert_false(ehem_json_add_word_list(obj, "scope", empty_word[i]));
    }
    assert_false(ehem_json_add_word_list(obj, "scope", NULL));
    assert_false(ehem_json_add_word_list(obj, NULL, "a"));
    assert_false(ehem_json_add_word_list(NULL, "scope", "a"));
    assert_printed(obj, "{}");   /* unchanged by every refusal */
}

/* The array-of-objects builder behind the ECDH hkdf_args (REQ-OPS-013):
 * nested objects in append order, an empty object as {}, members in
 * insertion order; both prints byte-equal; the wipe reaches the strings
 * inside the array's objects; NULL / non-array arguments are refused with
 * the tree unchanged. */
static void test_array_of_objects_builder(void **state)
{
    static const char EXPECT[] =
        "{\"kid\":\"k\",\"hkdf_args\":[{\"hkdf_salt\":\"AQID\","
        "\"hkdf_len\":32},{},{\"hkdf_ctx\":\"CgsM\",\"in\":{\"x\":true}}],"
        "\"z\":1}";
    ehem_json *obj, *arr, *o, *inner;
    char *plain, *secret;
    const ehem_json *got, *el;
    const char *s = NULL;
    size_t len = 0;
    (void)state;

    obj = ehem_json_new_object();
    assert_non_null(obj);
    assert_true(ehem_json_add_string(obj, "kid", "k"));
    arr = ehem_json_add_array(obj, "hkdf_args");
    assert_non_null(arr);
    assert_true(ehem_json_is_array(arr));
    o = ehem_json_array_add_object(arr);
    assert_non_null(o);
    assert_true(ehem_json_add_string(o, "hkdf_salt", "AQID"));
    assert_true(ehem_json_add_int64(o, "hkdf_len", 32));
    assert_non_null(ehem_json_array_add_object(arr));      /* {} */
    o = ehem_json_array_add_object(arr);
    assert_non_null(o);
    assert_true(ehem_json_add_string(o, "hkdf_ctx", "CgsM"));
    inner = ehem_json_add_object(o, "in");
    assert_non_null(inner);
    assert_true(ehem_json_add_bool(inner, "x", true));
    assert_true(ehem_json_add_int64(obj, "z", 1));

    /* The refusals leave the tree as it is. */
    assert_null(ehem_json_add_array(NULL, "a"));
    assert_null(ehem_json_add_array(obj, NULL));
    assert_null(ehem_json_array_add_object(NULL));
    assert_null(ehem_json_array_add_object(obj));      /* not an array */
    assert_null(ehem_json_array_add_object(inner));    /* not an array */
    assert_int_equal((int)ehem_json_array_size(arr), 3);

    plain = ehem_json_print(obj);
    secret = ehem_json_print_secret(obj, &len);
    assert_non_null(plain);
    assert_non_null(secret);
    assert_string_equal(plain, EXPECT);
    assert_string_equal(secret, EXPECT);
    assert_int_equal((int)len, (int)strlen(EXPECT));

    /* Read back through the getters. */
    got = ehem_json_get(obj, "hkdf_args");
    assert_int_equal((int)ehem_json_array_size(got), 3);
    el = ehem_json_array_get(got, 2);
    assert_true(ehem_json_is_object(el));
    assert_true(ehem_json_get_string(el, "hkdf_ctx", &s));
    assert_string_equal(s, "CgsM");

    /* The wipe reaches the strings inside the array's objects. */
    ehem_json_wipe(obj);
    assert_true(ehem_json_get_string(el, "hkdf_ctx", &s));
    assert_int_equal(s[0], 0);
    assert_true(ehem_json_get_string(ehem_json_array_get(got, 0),
                                     "hkdf_salt", &s));
    assert_int_equal(s[0], 0);

    ehem_json_string_free(plain);
    ehem_json_string_free_secret(secret);
    ehem_json_free_secret(obj);

    /* An empty array prints as []. */
    obj = ehem_json_new_object();
    assert_non_null(obj);
    assert_non_null(ehem_json_add_array(obj, "a"));
    assert_printed(obj, "{\"a\":[]}");
}

/* -------------------------------------------------------------------------- */
/* Secret-bearing JSON (REQ-API-014)                                          */
/* -------------------------------------------------------------------------- */

static void assert_all_zero(const char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        assert_int_equal(p[i], 0);
    }
}

/* ehem_json_wipe zeroizes every string value — top level, nested objects,
 * arrays, an object inside an array, a long string and an empty one — and
 * leaves the tree usable (types, numbers and keys intact) for the free.
 * verifies: REQ-API-014 */
static void test_json_wipe_nested(void **state)
{
    static char doc[6000];
    char longs[4097];
    const char *v[6];
    size_t len[6];
    const ehem_json *o, *arr;
    ehem_json *root;
    int64_t n = 0;
    bool t = false;
    size_t i;

    (void)state;
    memset(longs, 'L', sizeof longs - 1);
    longs[sizeof longs - 1] = '\0';
    snprintf(doc, sizeof doc,
             "{\"a\":\"secret-one\",\"n\":5,\"t\":true,"
             "\"o\":{\"long\":\"%s\",\"empty\":\"\","
             "\"arr\":[\"x1\",\"x2\",{\"deep\":\"deep-secret\"}]}}", longs);
    root = ehem_json_parse(doc, strlen(doc));
    assert_non_null(root);

    o = ehem_json_get(root, "o");
    arr = ehem_json_get(o, "arr");
    assert_true(ehem_json_get_string(root, "a", &v[0]));
    assert_true(ehem_json_get_string(o, "long", &v[1]));
    assert_true(ehem_json_get_string(o, "empty", &v[2]));
    assert_true(ehem_json_as_string(ehem_json_array_get(arr, 0), &v[3]));
    assert_true(ehem_json_as_string(ehem_json_array_get(arr, 1), &v[4]));
    assert_true(ehem_json_get_string(ehem_json_array_get(arr, 2), "deep",
                                     &v[5]));
    for (i = 0; i < 6; i++) {
        len[i] = strlen(v[i]);
    }
    assert_int_equal(len[1], 4096);
    assert_int_equal(len[2], 0);

    ehem_json_wipe(root);
    for (i = 0; i < 6; i++) {
        assert_all_zero(v[i], len[i]);
    }
    /* The rest of the tree is intact. */
    assert_true(ehem_json_get_int64(root, "n", &n));
    assert_int_equal(n, 5);
    assert_true(ehem_json_get_bool(root, "t", &t));
    assert_true(t);
    assert_int_equal(ehem_json_array_size(arr), 3);

    ehem_json_free(root);
    ehem_json_wipe(NULL);          /* NULL-safe */
    ehem_json_free_secret(NULL);
    ehem_json_string_free_secret(NULL);
}

/* ehem_json_print_secret prints byte-for-byte what ehem_json_print prints —
 * escapes, control bytes, UTF-8, every number form cJSON has, literals,
 * empty and nested containers, a built tree and a long one — with *len the
 * string length.
 * verifies: REQ-API-014 */
static void test_json_print_secret_matches(void **state)
{
    static const char *const DOCS[] = {
        "{}", "[]", "null", "true", "false", "0", "-1", "\"\"",
        "{\"s\":\"q\\\" bs\\\\ \\b\\f\\n\\r\\t sl\\/ c\\u0001\\u001f\"}",
        "{\"u\":\"\xc5\xbc\xc3\xb3\xc5\x82w \\u00e9 \\ud83d\\ude00\"}",
        /* One element: parenthesised so clang's -Wstring-concatenation
         * sees the split literal is meant. */
        ("[0,-0,1.5,-2.25,1e300,-1e-300,123456789012,2147483647,-2147483648,"
         "4294967296,0.1,3.141592653589793,1.7976931348623157e308]"),
        "{\"a\":[[],{},[{}],{\"b\":[null,true,false,\"x\"]}],\"c\":{}}",
        "{\"dup\":1,\"dup\":2}",
    };
    size_t i;

    (void)state;
    for (i = 0; i < sizeof DOCS / sizeof DOCS[0]; i++) {
        ehem_json *root = ehem_json_parse(DOCS[i], strlen(DOCS[i]));
        char *a, *b;
        size_t len = 0;
        assert_non_null(root);
        a = ehem_json_print(root);
        b = ehem_json_print_secret(root, &len);
        assert_non_null(a);
        assert_non_null(b);
        assert_string_equal(a, b);
        assert_int_equal(len, strlen(a));
        ehem_json_string_free(a);
        ehem_json_string_free_secret(b);
        ehem_json_free_secret(root);
    }

    /* A built tree (insertion order, a word list) and a long one. */
    {
        ehem_json *obj = ehem_json_new_object();
        static char big[9000];
        char *a, *b;
        size_t k;
        assert_non_null(obj);
        assert_true(ehem_json_add_string(obj, "kid", "00112233"));
        assert_true(ehem_json_add_int64(obj, "exp", 1700003600));
        assert_true(ehem_json_add_bool(obj, "det", true));
        assert_true(ehem_json_add_word_list(obj, "scope", "a:b c:d e:f"));
        for (k = 0; k + 1 < sizeof big; k++) {
            big[k] = (char)(' ' + (k % 90));   /* quotes and backslashes too */
        }
        big[sizeof big - 1] = '\0';
        assert_true(ehem_json_add_string(obj, "big", big));
        a = ehem_json_print(obj);
        b = ehem_json_print_secret(obj, NULL);
        assert_non_null(a);
        assert_non_null(b);
        assert_string_equal(a, b);
        ehem_json_string_free(a);
        ehem_json_string_free_secret(b);
        ehem_json_free_secret(obj);
    }
    assert_null(ehem_json_print_secret(NULL, NULL));
}

/* The pre-parse check: RFC 8259 JSON passes and cJSON parses every body that
 * passes; a body cut short (inside or after a string), a trailing comma, a
 * missing colon, a raw control byte, a bad escape, a lone or half surrogate,
 * a bad \u, a \u0000 escape in a value or a key (RFC-valid, but cJSON
 * decodes it to a NUL inside the string, and ehem_json_wipe's strlen would
 * miss every byte after it — \u0001 still passes), a non-RFC number
 * (inside a container: at the top level the
 * bytes after a valid number prefix are trailing bytes), a number over 63
 * characters, 65 nested containers, an empty or blank body are refused — and
 * ehem_json_parse_secret returns NULL for them without calling the parser.
 * Trailing bytes after the value are tolerated, as by ehem_json_parse.
 * verifies: REQ-API-014 */
static void test_json_well_formed_check(void **state)
{
    static const char *const GOOD[] = {
        "{\"ss\":\"AAAA\"}", " \t\r\n{ \"a\" : [ 1 , 2 ] }\n", "[]", "{}",
        "\"x\"", "0", "-0", "1.5e-3", "-12.25E+7", "true", "false", "null",
        "{\"e\":\"\\\" \\\\ \\/ \\b \\f \\n \\r \\t \\u00e9 \\uD83D\\uDE00\"}",
        "\xEF\xBB\xBF{\"bom\":1}", "{\"a\":1} trailing bytes", "[{\"a\":[{}]}]",
        "{\"u\":\"\xc5\xbc\"}", "{\"a\":\"\\u0001x\"}",
    };
    static const char *const BAD[] = {
        "", " ", "{", "{\"ss\":\"AAAA", "{\"ss\":\"AAAA\"", "{\"ss\":\"AAAA\",",
        "{\"a\":1,}", "[1,]", "{\"a\" 1}", "{a:1}", "{\"a\":\"x\ty\"}",
        "{\"a\":\"\\x\"}", "{\"a\":\"\\uDC00\"}", "{\"a\":\"\\uD800x\"}",
        "{\"a\":\"\\uD800\\u0041\"}", "{\"a\":\"\\u12g4\"}", "{\"a\":\"\\u12\"}",
        "{\"a\":\"\\u0000x\"}", "{\"a\":\"x\\u0000\"}", "{\"\\u0000\":1}",
        "[01]", "[1.]", "[.5]", "[-]", "-", "[1e]", "[1e+]", "[+1]", "[0x10]",
        "tru", "nul", "fals",
        "{\"a\":1 \"b\":2}", "[1 2]", "\"unterminated", "{\"a\":}",
    };
    char deep[200], longnum[80];
    size_t i;

    (void)state;
    for (i = 0; i < sizeof GOOD / sizeof GOOD[0]; i++) {
        ehem_json *a, *b;
        assert_true(ehem_json_is_well_formed(GOOD[i], strlen(GOOD[i])));
        a = ehem_json_parse(GOOD[i], strlen(GOOD[i]));
        b = ehem_json_parse_secret(GOOD[i], strlen(GOOD[i]));
        assert_non_null(a);                  /* cJSON parses what passes */
        assert_non_null(b);
        ehem_json_free(a);
        ehem_json_free_secret(b);
    }
    for (i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        if (ehem_json_is_well_formed(BAD[i], strlen(BAD[i]))) {
            fail_msg("accepted: '%s'", BAD[i]);
        }
        assert_null(ehem_json_parse_secret(BAD[i], strlen(BAD[i])));
    }
    assert_false(ehem_json_is_well_formed(NULL, 4));

    /* A NUL after the value is a trailing byte (tolerated); before it, it
     * is not whitespace (refused). */
    assert_true(ehem_json_is_well_formed("{}\0", 3));
    assert_false(ehem_json_is_well_formed("\0{}", 3));

    /* 64 nested arrays pass, 65 do not. */
    memset(deep, '[', 64);
    memset(deep + 64, ']', 64);
    assert_true(ehem_json_is_well_formed(deep, 128));
    memset(deep, '[', 65);
    memset(deep + 65, ']', 65);
    assert_false(ehem_json_is_well_formed(deep, 130));

    /* A number of 63 characters passes, 64 do not (cJSON reads 63). */
    memset(longnum, '1', 63);
    assert_true(ehem_json_is_well_formed(longnum, 63));
    memset(longnum, '1', 64);
    assert_false(ehem_json_is_well_formed(longnum, 64));
}

/* ehem_json_add_uint53: every digit at any magnitude up to 2^53 - 1, through
 * the plain and the secret print alike, read back exactly by a parser.
 * verifies: REQ-OPS-012 (the OTP time / counter on the wire) */
static void test_add_uint53_exact(void **state)
{
    static const struct {
        uint64_t    v;
        const char *text;
    } CASES[] = {
        { 0u, "0" },
        { 42u, "42" },
        { UINT64_C(2147483648), "2147483648" },
        { UINT64_C(1000000000000000), "1000000000000000" },
        { UINT64_C(4503599627370497), "4503599627370497" },
        { UINT64_C(9007199254740990), "9007199254740990" },
        { EHEM_JSON_UINT53_MAX, "9007199254740991" },
    };
    char want[64];
    size_t i;

    (void)state;
    for (i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        ehem_json *obj = ehem_json_new_object();
        ehem_json *back;
        char *plain, *secret;
        double d = 0;

        assert_non_null(obj);
        assert_true(ehem_json_add_string(obj, "mode", "HOTP"));
        assert_true(ehem_json_add_uint53(obj, "counter", CASES[i].v));
        plain = ehem_json_print(obj);
        secret = ehem_json_print_secret(obj, NULL);
        assert_non_null(plain);
        assert_non_null(secret);
        snprintf(want, sizeof want, "{\"mode\":\"HOTP\",\"counter\":%s}",
                 CASES[i].text);
        assert_string_equal(plain, want);
        assert_string_equal(secret, want);
        back = ehem_json_parse(plain, strlen(plain));
        assert_non_null(back);
        assert_true(ehem_json_get_double(back, "counter", &d));
        assert_true(d == (double)CASES[i].v);
        ehem_json_free(back);
        ehem_json_string_free(plain);
        ehem_json_string_free_secret(secret);
        ehem_json_free_secret(obj);
    }
    {
        ehem_json *obj = ehem_json_new_object();
        assert_non_null(obj);
        assert_false(ehem_json_add_uint53(obj, "x",
                                          EHEM_JSON_UINT53_MAX + 1u));
        assert_false(ehem_json_add_uint53(obj, "x", UINT64_MAX));
        assert_false(ehem_json_add_uint53(NULL, "x", 1u));
        assert_false(ehem_json_add_uint53(obj, NULL, 1u));
        assert_int_equal((int)ehem_json_key_count(obj, "x"), 0);
        ehem_json_free(obj);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_roundtrip),
        cmocka_unit_test(test_absent_and_wrongtype),
        cmocka_unit_test(test_parse_failure),
        cmocka_unit_test(test_parse_strict),
        cmocka_unit_test(test_key_count),
        cmocka_unit_test(test_word_list_builder),
        cmocka_unit_test(test_array_of_objects_builder),
        cmocka_unit_test(test_json_wipe_nested),
        cmocka_unit_test(test_json_print_secret_matches),
        cmocka_unit_test(test_json_well_formed_check),
        cmocka_unit_test(test_add_uint53_exact),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

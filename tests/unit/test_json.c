/*
 * test_json.c — internal JSON helper layer (src/json.h).
 *
 * verifies: REQ-BUILD-003 (a document round-trips through the helper layer;
 *           tolerant getters honor the present/absent/wrong-type contract;
 *           the strict parse refuses trailing data, key_count sees
 *           duplicate members — the two helpers the verify result of
 *           REQ-OPS-003 / REQ-OPS-005 / REQ-OPS-008 rests on; the word-list
 *           builder behind the scope-set wire form of REQ-AUTH-014)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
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

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_roundtrip),
        cmocka_unit_test(test_absent_and_wrongtype),
        cmocka_unit_test(test_parse_failure),
        cmocka_unit_test(test_parse_strict),
        cmocka_unit_test(test_key_count),
        cmocka_unit_test(test_word_list_builder),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

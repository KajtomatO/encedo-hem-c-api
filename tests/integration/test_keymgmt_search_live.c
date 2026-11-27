/*
 * test_keymgmt_search_live.c — live descr search against the configured
 * live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-KEY-002 (firmware 1.3.x: a prefix search for a created
 *           EHEMTEST key's descr returns exactly that key; a 128-byte descr is
 *           found by a 128-byte prefix pattern and by a 128-byte suffix pattern
 *           — the pattern bound EHEM_KEY_SEARCH_PATTERN_MAX; a pattern that
 *           matches nothing returns EHEM_OK with an empty page — the device's
 *           200 with an empty list, no 404 remap any more; `total` is the
 *           storage's record count, not the matches). Uses the EHEMTEST helper
 *           (REQ-TEST-003) for the disposable targets and teardown cleanup.
 *
 * Public API only; skipped (exit 77) unless EHEM_TEST_URL + EHEM_TEST_PASSPHRASE.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/keymgmt.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct search_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} search_state;

static int setup(void **state)
{
    search_state *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return -1;
    }
    if (ehem_test_ctx(&s->ctx) != EHEM_OK ||
        ehem_login(s->ctx, ehem_test_passphrase()) != EHEM_OK) {
        free(s);
        return -1;
    }
    ehem_test_sweep(s->ctx);
    *state = s;
    return 0;
}

static int teardown(void **state)
{
    search_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static int page_has_kid(const ehem_key_page *page, const char *kid)
{
    size_t i;
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Run ehem_key_search_all for `pattern` / `match` (fails the test on error). */
static ehem_key_page *search(search_state *s, const uint8_t *pattern,
                             size_t pattern_len, ehem_key_search_mode match)
{
    ehem_key_search_params sp;
    ehem_key_page *page = NULL;
    ehem_rc rc;

    memset(&sp, 0, sizeof sp);
    sp.pattern = pattern;
    sp.pattern_len = pattern_len;
    sp.match = match;
    rc = ehem_key_search_all(s->ctx, &sp, &page);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_search_all failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    assert_non_null(page);
    return page;
}

static void test_search_prefix_and_no_match(void **state)
{
    search_state *s = *state;
    char label[32];
    char label2[32];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    char kid128[EHEM_KID_HEX_SIZE] = {0};
    char nomatch[48];
    uint8_t descr128[EHEM_KEY_SEARCH_PATTERN_MAX];
    ehem_key_create_params p;
    ehem_key_page *page = NULL;
    ehem_rc rc;
    size_t n, i;

    /* A unique EHEMTEST label doubles as the key's descr, so a prefix search
     * for those bytes matches exactly this key. */
    ehem_test_label(label, sizeof label);

    memset(&p, 0, sizeof p);
    p.type = "ED25519";
    p.label = label;
    p.descr = (const uint8_t *)label;
    p.descr_len = strlen(label);

    rc = ehem_key_create(s->ctx, &p, kid);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_create failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
    printf("[test_keymgmt_search_live] created kid=%s descr=%s\n", kid, label);

    /* A second key whose descr is exactly 128 bytes: "S128:" + its own
     * unique label + filler (so it shares no prefix with the first). */
    ehem_test_label(label2, sizeof label2);
    n = (size_t)snprintf((char *)descr128, sizeof descr128, "S128:%s:", label2);
    for (i = n; i < sizeof descr128; i++) {
        descr128[i] = (uint8_t)(0x80 + (i % 64));
    }
    memset(&p, 0, sizeof p);
    p.type = "AES256";
    p.label = label2;
    p.descr = descr128;
    p.descr_len = sizeof descr128;
    rc = ehem_key_create(s->ctx, &p, kid128);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_create (128-byte descr) failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid128);

    /* Prefix search for the descr → exactly the created key. */
    page = search(s, (const uint8_t *)label, strlen(label),
                  EHEM_KEY_SEARCH_PREFIX);
    printf("[test_keymgmt_search_live] prefix search matched %d key(s); "
           "total=%d (the storage) invalid=%d\n", (int)page->listed,
           (int)page->total, (int)page->invalid);
    assert_int_equal((int)page->listed, 1);
    assert_true(page_has_kid(page, kid));
    assert_int_equal((int)page->slots, (int)page->listed);
    assert_true(page->total >= 2);       /* every record, not the matches */
    ehem_key_page_free(page);

    /* The 128-byte descr, found by the whole 128 bytes as a prefix and as a
     * suffix pattern (the device's 1..128 bound, OAS 1.3.1 4424). */
    page = search(s, descr128, sizeof descr128, EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal((int)page->listed, 1);
    assert_true(page_has_kid(page, kid128));
    assert_int_equal((int)page->entries[0].descr_len, (int)sizeof descr128);
    assert_memory_equal(page->entries[0].descr, descr128, sizeof descr128);
    ehem_key_page_free(page);
    page = search(s, descr128, sizeof descr128, EHEM_KEY_SEARCH_SUFFIX);
    assert_int_equal((int)page->listed, 1);
    assert_true(page_has_kid(page, kid128));
    ehem_key_page_free(page);
    printf("[test_keymgmt_search_live] 128-byte prefix and suffix patterns "
           "found the 128-byte descr\n");

    /* A pattern no descr starts with → EHEM_OK and an empty page (1.3.x
     * answers 200 with an empty list). */
    snprintf(nomatch, sizeof nomatch, "NO_SUCH_DESCR_%s", label);
    page = search(s, (const uint8_t *)nomatch, strlen(nomatch),
                  EHEM_KEY_SEARCH_PREFIX);
    assert_int_equal((int)page->listed, 0);
    assert_null(page->entries);
    printf("[test_keymgmt_search_live] no-match search returned empty (OK, "
           "total=%d)\n", (int)page->total);
    ehem_key_page_free(page);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live keymgmt search test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_search_prefix_and_no_match, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

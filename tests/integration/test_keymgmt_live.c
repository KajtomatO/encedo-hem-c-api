/*
 * test_keymgmt_live.c — live key-inventory walk against the configured live
 * HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-KEY-001 (ehem_key_list_all end-to-end on firmware 1.3.x: with
 *           at least 11 records present — the test creates EHEMTEST AES keys
 *           when the module holds fewer, so the walk spans more than one page
 *           of 10 — the merged page lists every created kid exactly once, its
 *           `listed` equals the number of distinct kids, every entry carries
 *           kid and type, and `invalid` is 0 (printed and asserted); the
 *           merged `slots` cover every record the device counts (`total`).
 *           No assumption about the module's other records — REQ-TEST-009),
 *           REQ-TEST-003 (EHEMTEST labels, a leftover sweep in setup, the
 *           created keys deleted in the teardown, pass or fail).
 *
 * Public API only (ehem_login + the keymgmt bindings + the header-only
 * EHEMTEST helper), so it links the shared lib like the other integration
 * tests. Skipped (exit 77 → CTest "Skipped") unless EHEM_TEST_URL and
 * EHEM_TEST_PASSPHRASE are set (REQ-TEST-002).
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

/* More than one walk page of 10 (src/proto_keymgmt.c KEYMGMT_WALK_PAGE). */
#define MIN_RECORDS 11

typedef struct list_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} list_state;

static int setup(void **state)
{
    list_state *s = calloc(1, sizeof *s);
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
    list_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);   /* pass or fail */
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

static size_t count_kid(const ehem_key_page *page, const char *kid)
{
    size_t i, n = 0;
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            n++;
        }
    }
    return n;
}

static void test_list_all_population(void **state)
{
    list_state *s = *state;
    ehem_key_page *page = NULL;
    ehem_rc rc;
    size_t i, need, distinct;

    /* How many records does the module hold? Top up to MIN_RECORDS with
     * EHEMTEST AES keys (at least one, so "every created kid exactly once"
     * always has something to check). */
    rc = ehem_key_list_all(s->ctx, 0, &page);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_list_all failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    need = (page->total < MIN_RECORDS) ? (size_t)(MIN_RECORDS - page->total)
                                       : 1;
    printf("[test_keymgmt_live] before: total=%d listed=%d; creating %d "
           "EHEMTEST AES256 key(s)\n", (int)page->total, (int)page->listed,
           (int)need);
    ehem_key_page_free(page);
    page = NULL;

    for (i = 0; i < need; i++) {
        ehem_key_create_params p;
        char label[32];
        char kid[EHEM_KID_HEX_SIZE] = {0};
        memset(&p, 0, sizeof p);
        ehem_test_label(label, sizeof label);
        p.type = "AES256";
        p.label = label;
        rc = ehem_key_create(s->ctx, &p, kid, NULL);
        if (rc != EHEM_OK) {
            fail_msg("ehem_key_create failed: %s (%s)",
                     ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
        }
        ehem_test_track(&s->reg, kid);
    }

    rc = ehem_key_list_all(s->ctx, 0, &page);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_list_all failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    assert_non_null(page);

    printf("[test_keymgmt_live] total=%d listed=%d slots=%d deleted=%d "
           "invalid=%d\n", (int)page->total, (int)page->listed,
           (int)page->slots, (int)page->deleted, (int)page->invalid);

    /* At least two walk pages' worth of records. */
    assert_true(page->total >= MIN_RECORDS);
    assert_non_null(page->entries);

    /* Every created kid exactly once (the 1.x walk could list a page's last
     * entries twice after an unreadable record). */
    for (i = 0; i < s->reg.count; i++) {
        assert_int_equal((int)count_kid(page, s->reg.kids[i]), 1);
    }

    /* `listed` = the number of DISTINCT kids; every entry has kid and type. */
    distinct = 0;
    for (i = 0; i < page->listed; i++) {
        const ehem_key_entry *e = &page->entries[i];
        assert_non_null(e->kid);
        assert_int_equal((int)strlen(e->kid), 32);
        assert_non_null(e->type);
        if (count_kid(page, e->kid) == 1) {
            distinct++;
        }
        printf("  [%d] kid=%s type=%s label=%s descr_len=%d\n", (int)i,
               e->kid, e->type, e->label ? e->label : "(none)",
               (int)e->descr_len);
    }
    assert_int_equal((int)distinct, (int)page->listed);

    /* A healthy store: no unreadable record, and the walk covered every
     * record the device counts (slots = entries + unreadable = total). */
    assert_int_equal((int)page->invalid, 0);
    assert_int_equal((int)page->slots, (int)(page->listed + (size_t)page->invalid));
    assert_int_equal((int64_t)page->slots, page->total);
    assert_true(page->deleted >= 0);

    ehem_key_page_free(page);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live keymgmt test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_list_all_population, setup,
                                        teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

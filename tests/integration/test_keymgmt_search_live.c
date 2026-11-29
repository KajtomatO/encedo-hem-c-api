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
 *           storage's record count, not the matches), REQ-KEY-011 (the
 *           filters on EHEMTEST keys with one run-unique descr prefix —
 *           SECP256R1 mode ECDH,ExDSA, SECP256R1 mode ExDSA, ED25519,
 *           CURVE25519 mode ECDH_RAW, CURVE25519 mode HPKE: type SECP256R1 →
 *           both P-256 keys; mode ECDH → the P-256 ECDH,ExDSA key and the
 *           ECDH_RAW key; mode ECDH_RAW → only the RAW key; mode HPKE → only
 *           the HPKE key; type SECP256R1 + mode ExDSA → both P-256 keys; type
 *           ED448 → an empty page; type GENERIC_DER and an unknown mode →
 *           EHEM_ERR_ARG, http_status 400; with_pubkey against the module's
 *           pubkey_in_search policy, read with ehem_system_config and
 *           printed: on → each asymmetric match's pubkey equals its
 *           ehem_key_get pubkey and a page of four ML-DSA-44 matches is cut
 *           after three, the walk still finding all four; off → the same
 *           matches without a pubkey). Uses the EHEMTEST helper (REQ-TEST-003)
 *           for the disposable targets and teardown cleanup.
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
#include "ehem/system.h"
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
    char prefix[48];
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

    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_create failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
    printf("[test_keymgmt_search_live] created kid=%s descr=%s\n", kid, label);

    /* A second key whose descr is exactly 128 bytes: "S128:" + its own
     * unique label + filler (so it shares no prefix with the first). */
    ehem_test_label(label2, sizeof label2);
    /* The filler over all 128 bytes, then the prefix over its start (a
     * filler loop starting after the prefix fails -Wstringop-overflow in a
     * Release (-O3) build). */
    for (i = 0; i < sizeof descr128; i++) {
        descr128[i] = (uint8_t)(0x80 + (i % 64));
    }
    {
        int w = snprintf(prefix, sizeof prefix, "S128:%s:", label2);
        assert_true(w > 0 && (size_t)w < sizeof prefix);
        n = (size_t)w;
    }
    memcpy(descr128, prefix, n);
    memset(&p, 0, sizeof p);
    p.type = "AES256";
    p.label = label2;
    p.descr = descr128;
    p.descr_len = sizeof descr128;
    rc = ehem_key_create(s->ctx, &p, kid128, NULL);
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

/* -------------------------------------------------------------------------- */
/* REQ-KEY-011: the type / mode filters and with_pubkey                       */
/* -------------------------------------------------------------------------- */

/* The filter keys: index → type, mode. */
static const struct {
    const char *type;
    const char *mode;
} FKEYS[] = {
    { "SECP256R1",  "ECDH,ExDSA" },   /* 0 */
    { "SECP256R1",  "ExDSA" },        /* 1 */
    { "ED25519",    NULL },           /* 2 */
    { "CURVE25519", "ECDH_RAW" },     /* 3 */
    { "CURVE25519", "HPKE" },         /* 4 */
};
#define N_FKEYS (sizeof FKEYS / sizeof FKEYS[0])
#define N_PQC   4

/* The module's policy: 1 when pubkey_in_search is on (printed either way). */
static int read_search_policy(search_state *s)
{
    ehem_config_info *cfg = NULL;
    ehem_rc rc = ehem_system_config(s->ctx, &cfg);
    int on;

    if (rc != EHEM_OK) {
        fail_msg("ehem_system_config failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_true(cfg->has_policy);
    on = (cfg->policy & EHEM_POLICY_PUBKEY_IN_SEARCH) != 0u;
    printf("[test_keymgmt_search_live] module policy 0x%x (has_policy %d): "
           "pubkey_in_search %s — the policy-%s branch runs\n", cfg->policy,
           (int)cfg->has_policy, on ? "ON" : "OFF", on ? "on" : "off");
    ehem_system_config_free(cfg);
    return on;
}

/* Create `type` / `mode` with descr = `prefix` + `idx`, tracked. */
static void create_with_descr(search_state *s, const char *type,
                              const char *mode, const char *prefix,
                              unsigned idx, char kid[EHEM_KID_HEX_SIZE])
{
    ehem_key_create_params p;
    char label[32];
    char descr[64];
    ehem_rc rc;

    ehem_test_label(label, sizeof label);
    snprintf(descr, sizeof descr, "%s%u", prefix, idx);
    memset(&p, 0, sizeof p);
    p.type = type;
    p.label = label;
    p.mode = mode;
    p.descr = (const uint8_t *)descr;
    p.descr_len = strlen(descr);
    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("create %s mode %s: %s (%s)", type, mode ? mode : "(none)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
}

/* search_all over `prefix` with the filters; the caller frees the page. */
static ehem_key_page *filtered(search_state *s, const char *prefix,
                               const char *type, const char *mode,
                               int with_pubkey)
{
    ehem_key_search_params sp;
    ehem_key_page *page = NULL;
    ehem_rc rc;

    memset(&sp, 0, sizeof sp);
    sp.pattern = (const uint8_t *)prefix;
    sp.pattern_len = strlen(prefix);
    sp.match = EHEM_KEY_SEARCH_PREFIX;
    sp.type = type;
    sp.mode = mode;
    sp.with_pubkey = with_pubkey;
    rc = ehem_key_search_all(s->ctx, &sp, &page);
    if (rc != EHEM_OK) {
        fail_msg("search type %s mode %s: %s (%s)", type ? type : "-",
                 mode ? mode : "-", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_non_null(page);
    return page;
}

/* The page holds exactly the FKEYS indices in `want` (a bit mask) and
 * nothing else. */
static void assert_matches(const ehem_key_page *page,
                           char kids[][EHEM_KID_HEX_SIZE], unsigned want,
                           const char *what)
{
    unsigned i, got = 0, n_want = 0;
    for (i = 0; i < N_FKEYS; i++) {
        if (page_has_kid(page, kids[i])) {
            got |= 1u << i;
        }
        if ((want & (1u << i)) != 0u) {
            n_want++;
        }
    }
    printf("[test_keymgmt_search_live] %-28s -> %u match(es), keys mask 0x%02x "
           "(want 0x%02x)\n", what, (unsigned)page->listed, got, want);
    assert_int_equal(got, want);
    assert_int_equal((int)page->listed, (int)n_want);
}

static void test_search_filters(void **state)
{
    search_state *s = *state;
    char prefix[48];
    char pqc_prefix[48];
    char kids[N_FKEYS][EHEM_KID_HEX_SIZE];
    char pqc_kids[N_PQC][EHEM_KID_HEX_SIZE];
    ehem_key_search_params sp;
    ehem_key_page *page = NULL;
    unsigned i;
    int policy_on;
    ehem_rc rc;

    policy_on = read_search_policy(s);

    /* One run-unique descr prefix for the five filter keys ("FLTRTEST-" +
     * the unique tail of an EHEMTEST label + "/"). */
    ehem_test_label(prefix, sizeof prefix);
    memcpy(prefix, "FLTRTEST", 8);
    strcat(prefix, "/");
    for (i = 0; i < N_FKEYS; i++) {
        create_with_descr(s, FKEYS[i].type, FKEYS[i].mode, prefix, i, kids[i]);
    }

    page = filtered(s, prefix, NULL, NULL, 0);
    assert_matches(page, kids, 0x1Fu, "no filter");
    ehem_key_page_free(page);
    page = filtered(s, prefix, "SECP256R1", NULL, 0);
    assert_matches(page, kids, 0x03u, "type SECP256R1");
    ehem_key_page_free(page);
    page = filtered(s, prefix, NULL, "ECDH", 0);
    assert_matches(page, kids, 0x09u, "mode ECDH");
    ehem_key_page_free(page);
    page = filtered(s, prefix, NULL, "ECDH_RAW", 0);
    assert_matches(page, kids, 0x08u, "mode ECDH_RAW");
    ehem_key_page_free(page);
    page = filtered(s, prefix, NULL, "HPKE", 0);
    assert_matches(page, kids, 0x10u, "mode HPKE");
    ehem_key_page_free(page);
    page = filtered(s, prefix, "SECP256R1", "ExDSA", 0);
    assert_matches(page, kids, 0x03u, "type SECP256R1 + mode ExDSA");
    ehem_key_page_free(page);
    page = filtered(s, prefix, "ED448", NULL, 0);
    assert_matches(page, kids, 0x00u, "type ED448");
    assert_null(page->entries);
    ehem_key_page_free(page);

    /* Device 400s: GENERIC_DER is not a type filter; an unknown mode. */
    memset(&sp, 0, sizeof sp);
    sp.pattern = (const uint8_t *)prefix;
    sp.pattern_len = strlen(prefix);
    sp.match = EHEM_KEY_SEARCH_PREFIX;
    sp.type = "GENERIC_DER";
    page = NULL;
    rc = ehem_key_search(s->ctx, &sp, 0, 10, &page);
    printf("[test_keymgmt_search_live] type GENERIC_DER: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_null(page);
    sp.type = NULL;
    sp.mode = "SIGN";
    rc = ehem_key_search(s->ctx, &sp, 0, 10, &page);
    printf("[test_keymgmt_search_live] mode SIGN: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    assert_null(page);

    /* with_pubkey: the same five matches; public keys per the policy. */
    page = filtered(s, prefix, NULL, NULL, 1);
    assert_matches(page, kids, 0x1Fu, "no filter, with_pubkey");
    for (i = 0; i < page->listed; i++) {
        const ehem_key_entry *e = &page->entries[i];
        ehem_key_details *d = NULL;
        assert_int_equal(ehem_key_get(s->ctx, e->kid, &d), EHEM_OK);
        assert_non_null(d->pubkey);          /* all five are asymmetric */
        if (policy_on) {
            if (e->pubkey == NULL) {
                fail_msg("%s (%s): no pubkey with pubkey_in_search on",
                         e->kid, e->type);
            }
            assert_int_equal((int)e->pubkey_len, (int)d->pubkey_len);
            assert_memory_equal(e->pubkey, d->pubkey, d->pubkey_len);
        } else {
            assert_null(e->pubkey);
            assert_int_equal((int)e->pubkey_len, 0);
        }
        printf("[test_keymgmt_search_live] with_pubkey %-32s pubkey %s\n",
               e->type, e->pubkey != NULL ? "== ehem_key_get pubkey" : "none");
        ehem_key_details_free(d);
    }
    ehem_key_page_free(page);

    /* The PQC page cut in search: four ML-DSA-44 matches under a second
     * prefix; with the policy one page of 15 holds three, and the walk
     * (advancing by the entries) still finds all four. */
    ehem_test_label(pqc_prefix, sizeof pqc_prefix);
    memcpy(pqc_prefix, "PQCSRTST", 8);
    strcat(pqc_prefix, "/");
    for (i = 0; i < N_PQC; i++) {
        create_with_descr(s, "MLDSA44", NULL, pqc_prefix, i, pqc_kids[i]);
    }
    memset(&sp, 0, sizeof sp);
    sp.pattern = (const uint8_t *)pqc_prefix;
    sp.pattern_len = strlen(pqc_prefix);
    sp.match = EHEM_KEY_SEARCH_PREFIX;
    sp.with_pubkey = 1;
    page = NULL;
    assert_int_equal(ehem_key_search(s->ctx, &sp, 0, 15, &page), EHEM_OK);
    printf("[test_keymgmt_search_live] 4 ML-DSA-44 matches, one page of 15 "
           "with_pubkey: listed %u%s\n", (unsigned)page->listed,
           page->listed == 3 ? " — the PQC page cut" : "");
    assert_int_equal((int)page->listed, policy_on ? 3 : N_PQC);
    ehem_key_page_free(page);
    page = NULL;
    assert_int_equal(ehem_key_search_all(s->ctx, &sp, &page), EHEM_OK);
    assert_int_equal((int)page->listed, N_PQC);
    for (i = 0; i < N_PQC; i++) {
        assert_true(page_has_kid(page, pqc_kids[i]));
    }
    for (i = 0; i < page->listed; i++) {
        if (policy_on) {
            assert_int_equal((int)page->entries[i].pubkey_len, 1312);
        } else {
            assert_null(page->entries[i].pubkey);
        }
    }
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
        cmocka_unit_test_setup_teardown(test_search_filters, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

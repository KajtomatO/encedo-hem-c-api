/*
 * test_keymgmt_list_pubkey_live.c — live key list with public keys
 * (EHEM_KEY_LIST_PUBKEY, GET /api/keymgmt/list/{offset}/{limit}/pubkey)
 * against the configured live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-KEY-010 (firmware 1.3.x: the module's policy is read with
 *           ehem_system_config — has_policy, EHEM_POLICY_PUBKEY_IN_LIST —
 *           and printed, and the test asserts the branch the module is in:
 *           - policy ON: every created EHEMTEST asymmetric key (ED25519,
 *             SECP256R1, four MLKEM768) lists a pubkey byte-identical to its
 *             ehem_key_get pubkey, the AES256 key and every GENERIC_DER /
 *             symmetric record list none, the full walk with the flag
 *             returns every key across the PQC page cut, and a single
 *             /list/{offset}/15/pubkey page — the offset found in that walk,
 *             where three PQC public keys lie within 14 records with one
 *             more after them (any number of records may precede this
 *             test's keys) — holds exactly the walk's entries up to the
 *             third and ends there (the cut met live: slots < 15 and
 *             offset + slots < total);
 *           - policy OFF: EHEM_OK, the same kids as without the flag, no
 *             pubkey on any entry, a single page not cut;
 *           both branches: the flag's walk lists exactly the kids of the
 *           plain walk). REQ-TEST-003 (EHEMTEST labels, teardown cleanup,
 *           a leftover sweep in setup).
 *
 * Public API only; skipped (exit 77) unless EHEM_TEST_URL +
 * EHEM_TEST_PASSPHRASE (REQ-TEST-002).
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

/* The keys this test creates (the four ML-KEM keys meet the PQC page cut:
 * a /pubkey page ends after 3 of them). */
#define N_MLKEM 4
#define N_KEYS  (3 + N_MLKEM)

typedef struct lp_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
    char             kids[N_KEYS][EHEM_KID_HEX_SIZE];
    const char      *types[N_KEYS];
} lp_state;

static int setup(void **state)
{
    lp_state *s = calloc(1, sizeof *s);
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
    lp_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* The module's policy: 1 when pubkey_in_list is on (printed either way). */
static int read_list_policy(lp_state *s)
{
    ehem_config_info *cfg = NULL;
    ehem_rc rc = ehem_system_config(s->ctx, &cfg);
    int on;

    if (rc != EHEM_OK) {
        fail_msg("ehem_system_config failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    assert_non_null(cfg);
    assert_true(cfg->has_policy);       /* always emitted on 1.3.x */
    on = (cfg->policy & EHEM_POLICY_PUBKEY_IN_LIST) != 0u;
    printf("[test_keymgmt_list_pubkey_live] module policy 0x%x (has_policy "
           "%d): pubkey_in_list %s — the policy-%s branch runs\n",
           cfg->policy, (int)cfg->has_policy, on ? "ON" : "OFF",
           on ? "on" : "off");
    ehem_system_config_free(cfg);
    return on;
}

static void create_key(lp_state *s, size_t i, const char *type,
                       const char *mode)
{
    ehem_key_create_params p;
    char label[32];
    ehem_rc rc;

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    p.mode = mode;
    rc = ehem_key_create(s->ctx, &p, s->kids[i], NULL);
    if (rc != EHEM_OK) {
        fail_msg("create %s failed: %s (%s)", type, ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, s->kids[i]);
    s->types[i] = type;
}

static ehem_key_page *walk(lp_state *s, unsigned flags)
{
    ehem_key_page *page = NULL;
    ehem_rc rc = ehem_key_list_all(s->ctx, flags, &page);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_list_all(flags 0x%x) failed: %s (%s)", flags,
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    assert_non_null(page);
    return page;
}

static const ehem_key_entry *find(const ehem_key_page *page, const char *kid)
{
    size_t i;
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            return &page->entries[i];
        }
    }
    return NULL;
}

/* A record whose type classifies as PQC (ML-KEM / ML-DSA). */
static int is_pqc(const ehem_key_entry *e)
{
    ehem_key_type_info ti;
    assert_int_equal(ehem_key_type_parse(e->type, &ti), EHEM_OK);
    return (ti.roles & EHEM_KEY_ROLE_PQC) != 0u;
}

/* A record that never lists a public key: symmetric, or a GENERIC_DER
 * record (read those with ehem_key_get). */
static int never_has_pubkey(const ehem_key_entry *e)
{
    ehem_key_type_info ti;
    assert_int_equal(ehem_key_type_parse(e->type, &ti), EHEM_OK);
    return (ti.roles & EHEM_KEY_ROLE_GENERIC_DER) != 0u ||
           ti.family == EHEM_KEY_FAMILY_CERT ||
           ti.family == EHEM_KEY_FAMILY_DER_PKEY ||
           (ti.family >= EHEM_KEY_FAMILY_AES128 &&
            ti.family <= EHEM_KEY_FAMILY_HMAC_SHA3_512) ||
           ti.family == EHEM_KEY_FAMILY_HMAC_SHA1;
}

/*
 * Policy on: one /pubkey page of 15 must end right after its third ML-KEM /
 * ML-DSA public key (the PQC page cut). Where this test's keys sit depends
 * on the module (any number of records may precede them), so the page's
 * offset comes from the /pubkey walk `with` instead of being assumed: the
 * first three consecutive PQC public keys that lie within 14 records with a
 * record after the third. The page starts as early as possible while it
 * still holds exactly those three (after the PQC key before the first one,
 * and at most 14 records before the third), so its expected content — the
 * walk's entries from the offset to the third PQC key, fewer than 15 — is
 * known exactly. Entry i of the walk is slot i only while no record is
 * unreadable (`slots` == `listed`); otherwise the check is not applicable.
 */
static void check_pqc_cut(lp_state *s, const ehem_key_page *with)
{
    ehem_key_page *one = NULL;
    size_t win[3] = {0, 0, 0};
    size_t n = 0;
    size_t floor_at = 0;   /* first index after the PQC key before win[0] */
    size_t start = 0;
    size_t expect = 0;
    size_t pqc_on_page = 0;
    size_t i;
    int found = 0;
    ehem_rc rc;

    if (with->slots != with->listed) {
        printf("[test_keymgmt_list_pubkey_live] %u unreadable record(s) in "
               "the walk — the single-page cut check needs entry = slot, not "
               "checked\n", (unsigned)(with->slots - with->listed));
        return;
    }
    for (i = 0; i < with->listed && !found; i++) {
        const ehem_key_entry *e = &with->entries[i];
        if (e->pubkey == NULL || !is_pqc(e)) {
            continue;
        }
        if (n == 3) {
            floor_at = win[0] + 1;
            win[0] = win[1];
            win[1] = win[2];
            n = 2;
        }
        win[n++] = i;
        if (n == 3 && win[2] - win[0] < 14 && win[2] + 1 < with->listed) {
            start = win[2] >= 13 ? win[2] - 13 : 0;
            if (start < floor_at) {
                start = floor_at;
            }
            expect = win[2] - start + 1;
            found = 1;
        }
    }
    if (!found) {
        /* The four ML-KEM keys were created back to back; only a module
         * that scatters new records over its storage gets here. */
        printf("[test_keymgmt_list_pubkey_live] no three PQC public keys "
               "within 14 records with one after them in the walk — the "
               "single-page cut check is not applicable here\n");
        return;
    }

    rc = ehem_key_list(s->ctx, start, 15, EHEM_KEY_LIST_PUBKEY, &one);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_list(%u, 15, PUBKEY) failed: %s (%s)",
                 (unsigned)start, ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    for (i = 0; i < one->listed; i++) {
        if (is_pqc(&one->entries[i]) && one->entries[i].pubkey != NULL) {
            pqc_on_page++;
        }
    }
    printf("[test_keymgmt_list_pubkey_live] /list/%u/15/pubkey (the offset "
           "taken from the walk; the PQC keys at walk entries %u, %u, %u): "
           "%u entries, slots %u, total %d, %u PQC public key(s) on the "
           "page — expected %u entries ending on the third%s\n",
           (unsigned)start, (unsigned)win[0], (unsigned)win[1],
           (unsigned)win[2], (unsigned)one->listed, (unsigned)one->slots,
           (int)one->total, (unsigned)pqc_on_page, (unsigned)expect,
           (pqc_on_page == 3 && one->slots == expect) ? " — the PQC page cut"
                                                      : "");
    assert_int_equal((int)one->listed, (int)expect);
    assert_int_equal((int)one->slots, (int)expect);
    for (i = 0; i < one->listed; i++) {
        assert_string_equal(one->entries[i].kid, with->entries[start + i].kid);
    }
    assert_int_equal((int)pqc_on_page, 3);
    assert_true(is_pqc(&one->entries[one->listed - 1]));
    assert_non_null(one->entries[one->listed - 1].pubkey);
    assert_true(one->slots < 15);
    assert_true((int64_t)(start + one->slots) < one->total);
    ehem_key_page_free(one);
}

static void test_list_pubkey(void **state)
{
    lp_state *s = *state;
    ehem_key_page *plain;
    ehem_key_page *with;
    ehem_key_page *one = NULL;
    size_t i;
    size_t with_pub = 0;
    size_t pqc_on_page = 0;
    int policy_on;
    ehem_rc rc;

    policy_on = read_list_policy(s);

    create_key(s, 0, "ED25519", NULL);
    create_key(s, 1, "SECP256R1", "ECDH,ExDSA");
    create_key(s, 2, "AES256", NULL);
    for (i = 0; i < N_MLKEM; i++) {
        create_key(s, 3 + i, "MLKEM768", NULL);
    }

    /* The flag's walk lists exactly the plain walk's kids (both branches). */
    plain = walk(s, 0);
    with = walk(s, EHEM_KEY_LIST_PUBKEY);
    printf("[test_keymgmt_list_pubkey_live] plain walk %u entries (slots %u, "
           "total %d); /pubkey walk %u entries (slots %u, total %d)\n",
           (unsigned)plain->listed, (unsigned)plain->slots, (int)plain->total,
           (unsigned)with->listed, (unsigned)with->slots, (int)with->total);
    assert_int_equal((int)with->listed, (int)plain->listed);
    for (i = 0; i < plain->listed; i++) {
        assert_non_null(find(with, plain->entries[i].kid));
        assert_null(plain->entries[i].pubkey);     /* never without the flag */
    }
    for (i = 0; i < N_KEYS; i++) {
        assert_non_null(find(with, s->kids[i]));
    }

    /* Every entry of the /pubkey walk, against the branch. */
    for (i = 0; i < with->listed; i++) {
        const ehem_key_entry *e = &with->entries[i];
        if (e->pubkey != NULL) {
            with_pub++;
        }
        if (e->label == NULL ||
            strncmp(e->label, EHEM_TEST_LABEL_PREFIX,
                    strlen(EHEM_TEST_LABEL_PREFIX)) != 0) {
            /* A record this test did not make (the module's system
             * records): its type and whether it listed a public key. */
            printf("[test_keymgmt_list_pubkey_live] other record \"%s\": "
                   "pubkey %s\n", e->type,
                   e->pubkey != NULL ? "listed" : "none");
        }
        if (!policy_on || never_has_pubkey(e)) {
            if (e->pubkey != NULL) {
                fail_msg("entry %s (%s) carries a pubkey (policy %s)", e->kid,
                         e->type, policy_on ? "on" : "off");
            }
            assert_int_equal((int)e->pubkey_len, 0);
        }
    }

    /* Each created key: the listed pubkey equals the get pubkey (policy on),
     * none for AES; with the policy off, none at all. */
    for (i = 0; i < N_KEYS; i++) {
        const ehem_key_entry *e = find(with, s->kids[i]);
        ehem_key_details *d = NULL;

        assert_int_equal(ehem_key_get(s->ctx, s->kids[i], &d), EHEM_OK);
        if (policy_on && d->pubkey != NULL) {
            if (e->pubkey == NULL) {
                fail_msg("%s %s: no listed pubkey with pubkey_in_list on",
                         s->types[i], s->kids[i]);
            }
            assert_int_equal((int)e->pubkey_len, (int)d->pubkey_len);
            assert_memory_equal(e->pubkey, d->pubkey, d->pubkey_len);
            printf("[test_keymgmt_list_pubkey_live] %-9s listed pubkey %4u B "
                   "== ehem_key_get pubkey\n", s->types[i],
                   (unsigned)e->pubkey_len);
        } else {
            assert_null(e->pubkey);
            assert_int_equal((int)e->pubkey_len, 0);
        }
        if (strcmp(s->types[i], "AES256") == 0) {
            assert_null(d->pubkey);
        } else {
            assert_non_null(d->pubkey);    /* every asymmetric key has one */
        }
        ehem_key_details_free(d);
    }
    if (policy_on) {
        /* ED25519, SECP256R1 and the four ML-KEM keys at least. */
        assert_true(with_pub >= N_KEYS - 1);
    } else {
        assert_int_equal((int)with_pub, 0);
    }

    if (policy_on) {
        check_pqc_cut(s, with);
    } else {
        /* Without the policy a page of 15 from the start is the plain one:
         * no public key, not cut. */
        rc = ehem_key_list(s->ctx, 0, 15, EHEM_KEY_LIST_PUBKEY, &one);
        if (rc != EHEM_OK) {
            fail_msg("ehem_key_list(0, 15, PUBKEY) failed: %s (%s)",
                     ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
        }
        for (i = 0; i < one->listed; i++) {
            if (is_pqc(&one->entries[i]) && one->entries[i].pubkey != NULL) {
                pqc_on_page++;
            }
        }
        printf("[test_keymgmt_list_pubkey_live] /list/0/15/pubkey: %u "
               "entries, slots %u, total %d, %u PQC public key(s) on the "
               "page\n", (unsigned)one->listed, (unsigned)one->slots,
               (int)one->total, (unsigned)pqc_on_page);
        assert_int_equal((int)pqc_on_page, 0);
        if (one->total <= 15) {
            assert_int_equal((int64_t)one->slots, one->total);   /* not cut */
        }
        ehem_key_page_free(one);
    }
    ehem_key_page_free(plain);
    ehem_key_page_free(with);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live keymgmt "
                        "list pubkey test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_list_pubkey, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

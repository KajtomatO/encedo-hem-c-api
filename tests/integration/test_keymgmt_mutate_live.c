/*
 * test_keymgmt_mutate_live.c — live create → list → delete round-trips against
 * the configured live HEM (EHEM_TEST_URL), the firmware 1.3.x record limits
 * and the type strings of the 1.3.1 create modes.
 *
 * verifies: REQ-KEY-005 (create an EHEMTEST ED25519 key with a descr → the
 *           returned kid appears in the listing with that label + descr; a
 *           64-character EHEMTEST label and a 128-byte descr round-trip
 *           unchanged through list and get; a create through the internal
 *           request path with a descr starting "EXTAID" → 400 and no new kid
 *           in the list walk, and the public binding refuses it before any
 *           I/O; the list types of SECP256R1 without a mode
 *           (ATT,PKEY,SECP256R1), with ECDH_RAW (ATT,PKEY,ECDH,ECDH_RAW,
 *           SECP256R1), CURVE25519 with HPKE (ATT,PKEY,HPKE,CURVE25519) and
 *           SHA1 (ATT,SHA1); ED25519 with mode HPKE → EHEM_ERR_ARG /
 *           http_status 400, no key created),
 *           REQ-KEY-012 (firmware 1.3.x answers create with the stored
 *           record: an ED25519 create with record_out and return_pubkey →
 *           type / label / descr / created / updated equal to ehem_key_get's
 *           and the 32-byte pubkey equal to the get pubkey; an AES256 create
 *           with return_pubkey → a record without pubkey; without
 *           return_pubkey → pubkey NULL; record_out NULL still works),
 *           REQ-KEY-004 (delete it → it is gone from the listing; deleting the
 *           same kid again → EHEM_ERR_NOT_FOUND with http_status 404 — fw
 *           1.3.x), REQ-API-013 (a get of the deleted kid → EHEM_ERR_NOT_FOUND,
 *           http_status 404 — the 2.0 device table), REQ-TEST-003 (EHEMTEST-prefixed
 *           labels via the shared helper, teardown cleanup that runs pass-or-fail,
 *           a leftover sweep in setup).
 *
 * Internal-linking exception (like test_keymgmt_get_live): the EXTAID probe
 * sends a create body the public binding refuses through the internal
 * ehem_proto_request_json. Skipped (exit 77) unless EHEM_TEST_URL and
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
#include "ejwt.h"             /* internal: ehem_b64_std_encode for the probe body */
#include "json.h"             /* internal: ehem_json_free */
#include "proto_common.h"     /* internal: ehem_proto_request_json */
#include "integration_env.h"
#include "ehem_test_keys.h"

/* Per-test state shared with the teardown so cleanup runs even when the body
 * fails (cmocka invokes teardown after a failed test). */
typedef struct mut_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} mut_state;

static int setup(void **state)
{
    mut_state *s = calloc(1, sizeof *s);
    int swept;
    if (s == NULL) {
        return -1;
    }
    if (ehem_test_ctx(&s->ctx) != EHEM_OK ||
        ehem_login(s->ctx, ehem_test_passphrase()) != EHEM_OK) {
        free(s);
        return -1;
    }
    /* Clear any EHEMTEST leftovers from an interrupted earlier run. */
    swept = ehem_test_sweep(s->ctx);
    if (swept > 0) {
        printf("[test_keymgmt_mutate_live] swept %d leftover EHEMTEST key(s)\n", swept);
    }
    *state = s;
    return 0;
}

static int teardown(void **state)
{
    mut_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);   /* pass or fail */
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* A full list walk (the caller frees it). */
static ehem_key_page *walk(mut_state *s)
{
    ehem_key_page *page = NULL;
    ehem_rc rc = ehem_key_list_all(s->ctx, 0, &page);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_list_all failed: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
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

/* Every kid of `after` was already in `before`: no record was created. Any
 * new kid is tracked for cleanup before the assertion fails. */
static void assert_no_new_kid(mut_state *s, const ehem_key_page *before,
                              const ehem_key_page *after)
{
    size_t i, fresh = 0;
    for (i = 0; i < after->listed; i++) {
        if (find(before, after->entries[i].kid) == NULL) {
            ehem_test_track(&s->reg, after->entries[i].kid);
            fresh++;
        }
    }
    assert_int_equal((int)fresh, 0);
}

static void test_create_list_delete(void **state)
{
    mut_state *s = *state;
    char label[32];
    const uint8_t descr[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };
    ehem_key_create_params p;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_page *page = NULL;
    const ehem_key_entry *found;
    ehem_rc rc;
    size_t i;

    ehem_test_label(label, sizeof label);

    memset(&p, 0, sizeof p);
    p.type = "ED25519";
    p.label = label;
    p.descr = descr;
    p.descr_len = sizeof descr;

    /* Create. */
    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_create failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);            /* register for cleanup NOW */
    assert_int_equal((int)strlen(kid), 32);
    printf("[test_keymgmt_mutate_live] created label=%s kid=%s\n", label, kid);

    /* It appears in the full listing with the label + descr we sent. */
    page = walk(s);
    found = find(page, kid);
    assert_non_null(found);
    assert_non_null(found->label);
    assert_string_equal(found->label, label);
    assert_int_equal((int)found->descr_len, (int)sizeof descr);
    assert_memory_equal(found->descr, descr, sizeof descr);
    ehem_key_page_free(page);
    page = NULL;

    /* Delete → gone from the listing. */
    rc = ehem_key_delete(s->ctx, kid);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_delete failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    page = walk(s);
    for (i = 0; i < page->listed; i++) {
        assert_int_not_equal(strcmp(page->entries[i].kid, kid), 0);
    }
    ehem_key_page_free(page);

    /* Second delete of the same kid → NOT_FOUND: on firmware 1.3.x "no such
     * KID" is HTTP 404 (OAS 4707-4710), mapped by the device table.
     * verifies: REQ-KEY-004 */
    rc = ehem_key_delete(s->ctx, kid);
    printf("[test_keymgmt_mutate_live] second delete: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);

    /* A get of the deleted kid → NOT_FOUND / 404 (OAS 4627).
     * verifies: REQ-API-013 */
    {
        ehem_key_details *d = NULL;
        rc = ehem_key_get(s->ctx, kid, &d);
        printf("[test_keymgmt_mutate_live] get of the deleted kid: rc=%s "
               "http=%ld\n", ehem_rc_str(rc),
               ehem_last_error(s->ctx)->http_status);
        assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
        assert_null(d);
        assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
    }
}

/*
 * The firmware 1.3.x limits (OAS 1.3.1 11397-11415): a 64-character label and
 * a 128-byte descr round-trip unchanged through list and get.
 * verifies: REQ-KEY-005
 */
static void test_label_descr_limits_roundtrip(void **state)
{
    mut_state *s = *state;
    char label[EHEM_KEY_LABEL_MAX + 1];
    uint8_t descr[EHEM_KEY_DESCR_MAX];
    ehem_key_create_params p;
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_page *page;
    const ehem_key_entry *e;
    ehem_key_details *d = NULL;
    size_t n, i;
    ehem_rc rc;

    /* A unique EHEMTEST label padded to exactly 64 printable characters. */
    ehem_test_label(label, sizeof label);
    n = strlen(label);
    for (i = n; i < EHEM_KEY_LABEL_MAX; i++) {
        label[i] = (char)('a' + (i % 26));
    }
    label[EHEM_KEY_LABEL_MAX] = '\0';
    /* 128 bytes of every value but the reserved prefix (byte 0 is 0x00). */
    for (i = 0; i < sizeof descr; i++) {
        descr[i] = (uint8_t)(i * 2);
    }

    memset(&p, 0, sizeof p);
    p.type = "AES256";
    p.label = label;
    p.descr = descr;
    p.descr_len = sizeof descr;
    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("create with a 64-char label / 128-byte descr: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);

    page = walk(s);
    e = find(page, kid);
    assert_non_null(e);
    assert_string_equal(e->label, label);
    assert_int_equal((int)e->descr_len, (int)sizeof descr);
    assert_memory_equal(e->descr, descr, sizeof descr);
    ehem_key_page_free(page);

    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_non_null(d->label);
    assert_string_equal(d->label, label);
    assert_int_equal((int)d->descr_len, (int)sizeof descr);
    assert_memory_equal(d->descr, descr, sizeof descr);
    printf("[test_keymgmt_mutate_live] 64-char label + 128-byte descr round "
           "trip OK (list and get; type %s)\n", d->type);
    ehem_key_details_free(d);
}

/*
 * The reserved descr prefix "EXTAID" (OAS 1.3.1 481-483, 4767-4768): the
 * public binding refuses it before any I/O (http_status 0); the device itself
 * answers a create that carries it with 400 — sent through the internal
 * request path — and stores nothing (the list walk finds no new kid).
 * verifies: REQ-KEY-005
 */
static void test_extaid_descr_refused(void **state)
{
    mut_state *s = *state;
    uint8_t descr[6 + 32];
    char b64[64];
    char body[256];
    char label[32];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_create_params p;
    ehem_key_page *before, *after;
    ehem_json *root = NULL;
    ehem_rc rc;

    memcpy(descr, "EXTAID", 6);
    memset(descr + 6, 0xA7, 32);
    ehem_test_label(label, sizeof label);

    before = walk(s);

    /* SDK pre-validation. */
    memset(&p, 0, sizeof p);
    p.type = "AES256";
    p.label = label;
    p.descr = descr;
    p.descr_len = sizeof descr;
    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);

    /* The device's own answer, through the internal request path. */
    assert_int_not_equal(ehem_b64_std_encode(descr, sizeof descr, b64,
                                             sizeof b64), (size_t)-1);
    snprintf(body, sizeof body,
             "{\"type\":\"AES256\",\"label\":\"%s\",\"descr\":\"%s\"}", label,
             b64);
    rc = ehem_proto_request_json(s->ctx, EHEM_HTTP_POST, "/api/keymgmt/create",
                                 body, "keymgmt:gen", EHEM_TLS_REQ_DEFAULT,
                                 &root);
    printf("[test_keymgmt_mutate_live] device create with an EXTAID descr: "
           "rc=%s http=%ld\n", ehem_rc_str(rc),
           ehem_last_error(s->ctx)->http_status);
    if (rc == EHEM_OK && root != NULL) {
        const char *k = NULL;
        if (ehem_json_get_string(root, "kid", &k)) {
            ehem_test_track(&s->reg, k);          /* unexpected — clean it up */
        }
    }
    ehem_json_free(root);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);

    after = walk(s);
    assert_no_new_kid(s, before, after);
    ehem_key_page_free(before);
    ehem_key_page_free(after);
}

/* Create `type` / `mode`, read its list type into `type_out`, delete it. */
static void create_type_string(mut_state *s, const char *type, const char *mode,
                               char *type_out, size_t cap)
{
    ehem_key_create_params p;
    char label[32];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_page *page;
    const ehem_key_entry *e;
    ehem_rc rc;

    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = type;
    p.label = label;
    p.mode = mode;
    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("create %s mode %s: %s (%s)", type, mode ? mode : "(none)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
    page = walk(s);
    e = find(page, kid);
    assert_non_null(e);
    snprintf(type_out, cap, "%s", e->type);
    ehem_key_page_free(page);
    printf("[test_keymgmt_mutate_live] create %-10s mode %-8s -> list type "
           "\"%s\"\n", type, mode ? mode : "(none)", type_out);
    assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
    ehem_test_untrack(&s->reg, kid);
}

/*
 * The type strings of the 1.3.1 create modes (OAS 1.3.1 4742-4765,
 * 11227-11241, 11264-11280), each classified: a NIST key without a mode has
 * no usage flag; ECDH_RAW comes with ECDH; an HPKE-only X25519 key; the SHA1
 * OTP seed. ED25519 does not take HPKE → the device's 400 → EHEM_ERR_ARG, and
 * no key is created.
 * verifies: REQ-KEY-005, REQ-KEY-006
 */
static void test_create_mode_type_strings(void **state)
{
    mut_state *s = *state;
    char t[64];
    ehem_key_type_info info;
    ehem_key_create_params p;
    char label[32];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_page *before, *after;
    ehem_rc rc;

    create_type_string(s, "SECP256R1", NULL, t, sizeof t);
    assert_string_equal(t, "ATT,PKEY,SECP256R1");
    assert_int_equal(ehem_key_type_parse(t, &info), EHEM_OK);
    assert_int_equal(info.modes, 0);

    create_type_string(s, "SECP256R1", "ECDH_RAW", t, sizeof t);
    assert_string_equal(t, "ATT,PKEY,ECDH,ECDH_RAW,SECP256R1");
    assert_int_equal(ehem_key_type_parse(t, &info), EHEM_OK);
    assert_int_equal(info.modes, EHEM_KEY_MODE_ECDH | EHEM_KEY_MODE_ECDH_RAW);

    create_type_string(s, "CURVE25519", "HPKE", t, sizeof t);
    assert_string_equal(t, "ATT,PKEY,HPKE,CURVE25519");
    assert_int_equal(ehem_key_type_parse(t, &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_CURVE25519);
    assert_int_equal(info.modes, EHEM_KEY_MODE_HPKE);

    create_type_string(s, "SHA1", NULL, t, sizeof t);
    assert_string_equal(t, "ATT,SHA1");
    assert_int_equal(ehem_key_type_parse(t, &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_HMAC_SHA1);
    assert_int_equal(info.roles, EHEM_KEY_ROLE_ATT);

    /* ED25519 + HPKE: refused by the device, nothing stored. */
    before = walk(s);
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "ED25519";
    p.label = label;
    p.mode = "HPKE";
    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    printf("[test_keymgmt_mutate_live] create ED25519 mode HPKE: rc=%s "
           "http=%ld\n", ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    if (rc == EHEM_OK) {
        ehem_test_track(&s->reg, kid);            /* unexpected — clean it up */
    }
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    after = walk(s);
    assert_no_new_kid(s, before, after);
    ehem_key_page_free(before);
    ehem_key_page_free(after);
}

/* The record create hands back (firmware 1.3.x, OAS 1.3.1 4822-4838,
 * 11388-11395) against ehem_key_get of the same kid.
 * verifies: REQ-KEY-012 */
static void assert_record_eq_get(mut_state *s, const char *kid,
                                 const ehem_key_details *rec,
                                 int expect_pubkey)
{
    ehem_key_details *d = NULL;

    assert_non_null(rec);
    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_string_equal(rec->type, d->type);
    assert_non_null(rec->label);
    assert_string_equal(rec->label, d->label);
    assert_int_equal((int)rec->descr_len, (int)d->descr_len);
    if (d->descr_len > 0) {
        assert_memory_equal(rec->descr, d->descr, d->descr_len);
    }
    assert_true(rec->created != 0);
    assert_int_equal(rec->created, d->created);
    assert_int_equal(rec->updated, d->updated);
    assert_null(rec->der);
    if (expect_pubkey) {
        assert_non_null(rec->pubkey);
        assert_non_null(d->pubkey);
        assert_int_equal((int)rec->pubkey_len, (int)d->pubkey_len);
        assert_memory_equal(rec->pubkey, d->pubkey, d->pubkey_len);
    } else {
        assert_null(rec->pubkey);
        assert_int_equal((int)rec->pubkey_len, 0);
    }
    printf("[test_keymgmt_mutate_live] create record: type \"%s\" label %s "
           "descr %u B created %lld updated %lld pubkey %u B — equals the get "
           "record\n", rec->type, rec->label, (unsigned)rec->descr_len,
           (long long)rec->created, (long long)rec->updated,
           (unsigned)rec->pubkey_len);
    ehem_key_details_free(d);
}

static void test_create_record_out(void **state)
{
    mut_state *s = *state;
    static const uint8_t descr[] = { 0x52, 0x45, 0x43, 0x00, 0xFF, 0x10 };
    ehem_key_create_params p;
    char label[32];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    ehem_key_details *rec = NULL;
    ehem_rc rc;

    /* ED25519 with record_out + return_pubkey: the whole record, the
     * 32-byte public key included. */
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "ED25519";
    p.label = label;
    p.descr = descr;
    p.descr_len = sizeof descr;
    p.return_pubkey = 1;
    rc = ehem_key_create(s->ctx, &p, kid, &rec);
    if (rc != EHEM_OK) {
        fail_msg("create ED25519 with record_out: %s (%s)", ehem_rc_str(rc),
                 ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);
    if (rec == NULL) {
        fail_msg("%s", "create ED25519: no record (kid-only reply) — the "
                 "device's read-back failed?");
    }
    assert_int_equal((int)rec->pubkey_len, 32);
    assert_record_eq_get(s, kid, rec, 1);
    ehem_key_details_free(rec);
    rec = NULL;

    /* AES256 with return_pubkey: a record, no public key (symmetric). */
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "AES256";
    p.label = label;
    p.return_pubkey = 1;
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, &rec), EHEM_OK);
    ehem_test_track(&s->reg, kid);
    assert_record_eq_get(s, kid, rec, 0);
    ehem_key_details_free(rec);
    rec = NULL;

    /* SECP256R1 with record_out but without return_pubkey: no pubkey. */
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "SECP256R1";
    p.label = label;
    p.mode = "ExDSA";
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, &rec), EHEM_OK);
    ehem_test_track(&s->reg, kid);
    assert_record_eq_get(s, kid, rec, 0);
    ehem_key_details_free(rec);
    rec = NULL;

    /* record_out NULL: the kid only, as in 1.x. */
    memset(&p, 0, sizeof p);
    ehem_test_label(label, sizeof label);
    p.type = "ED25519";
    p.label = label;
    memset(kid, 0, sizeof kid);
    assert_int_equal(ehem_key_create(s->ctx, &p, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);
    assert_int_equal((int)strlen(kid), 32);
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live keymgmt mutate test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_create_list_delete, setup, teardown),
        cmocka_unit_test_setup_teardown(test_label_descr_limits_roundtrip,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_extaid_descr_refused, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_create_mode_type_strings, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_create_record_out, setup,
                                        teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

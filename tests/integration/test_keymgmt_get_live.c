/*
 * test_keymgmt_get_live.c — live single-key read (firmware 1.3.x's list-style
 * record), the get scope probe, and read-only gets of the module's DER records.
 *
 * verifies: REQ-KEY-003 (ehem_key_get of a created EHEMTEST ED25519 key with a
 *           4-byte descr returns the flag-set type ATT,PKEY,ExDSA,ED25519
 *           (classified as ED25519), the created label, the descr bytes,
 *           created / updated equal to the list entry's, a 32-byte pubkey and
 *           no der; an unknown well-formed KID → EHEM_ERR_NOT_FOUND / 404;
 *           the keymgmt:get and keymgmt:gen bearers are each accepted (200)
 *           by the get endpoint, OAS 1.3.1 4563; a read-only get of the
 *           module's private-key DER record returns only a compressed SEC1
 *           point and of its certificate record only a DER SEQUENCE — both
 *           found by their type in a list walk, nothing pinned or modified,
 *           recorded as not applicable when the module holds none,
 *           REQ-TEST-009 / REQ-TEST-003)
 *
 * The probe needs to request scopes the public binding never uses, so this test
 * links the STATIC lib + internal headers (via ehem_test_support) — the same
 * exception test_auth_live takes. Skipped (exit 77) unless EHEM_TEST_URL +
 * EHEM_TEST_PASSPHRASE.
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
#include "proto_common.h"     /* internal: ehem_proto_request_json for the probe */
#include "json.h"             /* internal: ehem_json_free */
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct get_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} get_state;

static int setup(void **state)
{
    get_state *s = calloc(1, sizeof *s);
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
    get_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* Probe one scope against GET /api/keymgmt/get/{kid} via the internal request
 * path: firmware 1.3.x accepts the exact keymgmt:get / keymgmt:gen as well as
 * keymgmt:use:<kid> (OAS 1.3.1 4563-4566), so each must answer 200 with the
 * key's record. Read-only, so harmless. */
static void probe_scope(ehem_ctx *ctx, const char *kid, const char *scope,
                        const char *want_type)
{
    char path[64];
    ehem_json *root = NULL;
    const char *type = NULL;
    ehem_rc rc;

    snprintf(path, sizeof path, "/api/keymgmt/get/%s", kid);
    rc = ehem_proto_request_json(ctx, EHEM_HTTP_GET, path, NULL, scope,
                                 EHEM_TLS_REQ_DEFAULT, &root);
    /* The internal path leaves an earlier call's detail in place on success,
     * so the status printed for an EHEM_OK is the 200 it implies. */
    printf("[test_keymgmt_get_live] SCOPE PROBE %-16s -> %s (HTTP %ld)\n",
           scope, ehem_rc_str(rc),
           rc == EHEM_OK ? 200L : ehem_last_error(ctx)->http_status);
    if (rc != EHEM_OK) {
        fail_msg("get with scope %s: %s (%s)", scope, ehem_rc_str(rc),
                 ehem_last_error(ctx)->message);
    }
    assert_non_null(root);
    assert_true(ehem_json_get_string(root, "type", &type));
    assert_string_equal(type, want_type);
    ehem_json_free(root);
}

/* Find `kid` in a full list walk and copy its entry's timestamps / label. */
static void list_entry_of(ehem_ctx *ctx, const char *kid, int64_t *created,
                          int64_t *updated, char *label, size_t label_cap)
{
    ehem_key_page *page = NULL;
    size_t i;
    int found = 0;

    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            *created = page->entries[i].created;
            *updated = page->entries[i].updated;
            snprintf(label, label_cap, "%s",
                     page->entries[i].label ? page->entries[i].label : "");
            found = 1;
            break;
        }
    }
    ehem_key_page_free(page);
    assert_true(found);
}

static void test_get_and_scope_probe(void **state)
{
    get_state *s = *state;
    char label[32];
    char list_label[EHEM_KEY_LABEL_MAX + 1];
    char kid[EHEM_KID_HEX_SIZE] = {0};
    const uint8_t descr[] = { 0x11, 0x22, 0x33, 0x44 };
    ehem_key_create_params p;
    ehem_key_details *d = NULL;
    ehem_key_type_info info;
    int64_t list_created = 0, list_updated = 0;
    ehem_rc rc;

    ehem_test_label(label, sizeof label);
    memset(&p, 0, sizeof p);
    p.type = "ED25519";
    p.label = label;
    p.descr = descr;
    p.descr_len = sizeof descr;

    rc = ehem_key_create(s->ctx, &p, kid, NULL);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_create failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    ehem_test_track(&s->reg, kid);

    /* The shipping path: exact per-key scope keymgmt:use:<kid>. */
    rc = ehem_key_get(s->ctx, kid, &d);
    if (rc != EHEM_OK) {
        fail_msg("ehem_key_get failed: %s (%s)",
                 ehem_rc_str(rc), ehem_last_error(s->ctx)->message);
    }
    assert_non_null(d);
    printf("[test_keymgmt_get_live] get: type=%s label=%s created=%lld "
           "updated=%lld pubkey_len=%d descr_len=%d der=%s\n",
           d->type, d->label ? d->label : "(none)", (long long)d->created,
           (long long)d->updated, (int)d->pubkey_len, (int)d->descr_len,
           d->der != NULL ? "present" : "absent");

    /* Firmware 1.3.x: the list-style record (OAS 1.3.1 4551-4612) — the
     * flag-set type (an ED25519 key always carries ExDSA, created keys ATT +
     * PKEY), the label, the descr (1.2.2 omitted both), created / updated. */
    assert_string_equal(d->type, "ATT,PKEY,ExDSA,ED25519");
    assert_int_equal(ehem_key_type_parse(d->type, &info), EHEM_OK);
    assert_int_equal(info.family, EHEM_KEY_FAMILY_ED25519);
    assert_int_equal(info.modes, EHEM_KEY_MODE_EXDSA);
    assert_int_equal(info.roles, EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY);
    assert_non_null(d->label);
    assert_string_equal(d->label, label);
    assert_int_equal((int)d->descr_len, (int)sizeof descr);
    assert_memory_equal(d->descr, descr, sizeof descr);
    assert_int_equal((int)d->pubkey_len, 32);     /* ED25519 raw public key */
    assert_int_equal((int)d->pubkey_len, (int)info.pubkey_len);
    assert_non_null(d->pubkey);
    assert_null(d->der);
    assert_true(d->created > 0);
    assert_true(d->updated > 0);

    /* The same record as the list entry. */
    list_entry_of(s->ctx, kid, &list_created, &list_updated, list_label,
                  sizeof list_label);
    assert_int_equal(d->created, list_created);
    assert_int_equal(d->updated, list_updated);
    assert_string_equal(d->label, list_label);
    ehem_key_details_free(d);
    d = NULL;

    /* An unknown well-formed KID → 404 → EHEM_ERR_NOT_FOUND (OAS 1.3.1
     * 4627-4630; 1.2.2 answered 406). */
    rc = ehem_key_get(s->ctx, "00112233445566778899aabbccddeeff", &d);
    printf("[test_keymgmt_get_live] get of an unknown kid: %s (HTTP %ld)\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_null(d);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);

    /* The other two accepted scopes (OAS 1.3.1 4563), asserted. */
    probe_scope(s->ctx, kid, "keymgmt:get", "ATT,PKEY,ExDSA,ED25519");
    probe_scope(s->ctx, kid, "keymgmt:gen", "ATT,PKEY,ExDSA,ED25519");
}

/*
 * The module's DER records, read-only (REQ-KEY-003 rev 2; REQ-TEST-009: found
 * by their type in a list walk — no kid or label pinned —, REQ-TEST-003:
 * nothing modified). A private-key DER record (PKEY + GENERIC_DER: the TLS or
 * attestation key) returns only the compressed SEC1 point of its EC key
 * (OAS 1.3.1 437, 4555-4557); a certificate record (CERT,GENERIC_DER) returns
 * only its DER. A module without such records is recorded, not failed.
 */
static void test_get_der_records_read_only(void **state)
{
    get_state *s = *state;
    ehem_key_page *page = NULL;
    char kid_pkey[EHEM_KID_HEX_SIZE] = {0};
    char kid_cert[EHEM_KID_HEX_SIZE] = {0};
    char type_pkey[64] = {0};
    ehem_key_details *d = NULL;
    size_t i;

    assert_int_equal(ehem_key_list_all(s->ctx, 0, &page), EHEM_OK);
    for (i = 0; i < page->listed; i++) {
        ehem_key_type_info info;
        const ehem_key_entry *e = &page->entries[i];
        assert_int_equal(ehem_key_type_parse(e->type, &info), EHEM_OK);
        if (kid_pkey[0] == '\0' && info.family == EHEM_KEY_FAMILY_DER_PKEY &&
            (info.roles & EHEM_KEY_ROLE_PKEY) != 0) {
            snprintf(kid_pkey, sizeof kid_pkey, "%s", e->kid);
            snprintf(type_pkey, sizeof type_pkey, "%s", e->type);
        } else if (kid_cert[0] == '\0' && info.family == EHEM_KEY_FAMILY_CERT) {
            snprintf(kid_cert, sizeof kid_cert, "%s", e->kid);
        }
    }
    ehem_key_page_free(page);

    if (kid_pkey[0] == '\0') {
        printf("[test_keymgmt_get_live] no PKEY,GENERIC_DER record on the "
               "module - not applicable (recorded)\n");
    } else {
        assert_int_equal(ehem_key_get(s->ctx, kid_pkey, &d), EHEM_OK);
        printf("[test_keymgmt_get_live] private-key DER record: list type=%s "
               "get type=%s pubkey_len=%d first=0x%02x der=%s\n",
               type_pkey, d->type, (int)d->pubkey_len,
               d->pubkey != NULL ? d->pubkey[0] : 0,
               d->der != NULL ? "present" : "absent");
        assert_string_equal(d->type, type_pkey);
        assert_non_null(d->pubkey);
        assert_true(d->pubkey_len == 33 || d->pubkey_len == 49 ||
                    d->pubkey_len == 67);
        assert_true(d->pubkey[0] == 0x02 || d->pubkey[0] == 0x03);
        assert_null(d->der);                      /* no private-key export */
        assert_int_equal((int)d->der_len, 0);
        ehem_key_details_free(d);
        d = NULL;
    }

    if (kid_cert[0] == '\0') {
        printf("[test_keymgmt_get_live] no CERT,GENERIC_DER record on the "
               "module - not applicable (recorded)\n");
    } else {
        assert_int_equal(ehem_key_get(s->ctx, kid_cert, &d), EHEM_OK);
        printf("[test_keymgmt_get_live] certificate record: get type=%s "
               "der_len=%d first=0x%02x pubkey=%s\n", d->type,
               (int)d->der_len, d->der != NULL ? d->der[0] : 0,
               d->pubkey != NULL ? "present" : "absent");
        assert_string_equal(d->type, "CERT,GENERIC_DER");
        assert_non_null(d->der);
        assert_true(d->der_len > 2);
        assert_int_equal(d->der[0], 0x30);        /* an ASN.1 SEQUENCE */
        assert_null(d->pubkey);
        assert_int_equal((int)d->pubkey_len, 0);
        ehem_key_details_free(d);
    }
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping live keymgmt get test\n");
        return EHEM_SKIP_EXIT;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_get_and_scope_probe, setup, teardown),
        cmocka_unit_test_setup_teardown(test_get_der_records_read_only, setup,
                                        teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

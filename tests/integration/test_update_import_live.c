/*
 * test_update_import_live.c — live keymgmt update + import against the
 * configured live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-KEY-007 (live, firmware 1.3.x — each field on its own: a
 *           key created with a descr → a label-only update keeps the descr
 *           in get and list; a descr-only SET keeps the label and replaces
 *           the descr — a search by the new prefix finds the key; REMOVE
 *           clears it; `updated` moves on, `created` stays; an unknown kid →
 *           EHEM_ERR_NOT_FOUND / 404; a descr-only update through the public
 *           API → OK; neither field → the local EHEM_ERR_ARG, the device's
 *           own answer to a raw {kid} body being 400),
 *           REQ-KEY-008 (live, firmware 1.3.x: import a shim-generated X25519
 *           public key → byte-identical get readback → ehem_ecdh via ext_kid
 *           against a device key created with mode ECDH_RAW matches the
 *           shim-computed secret byte-exact; re-importing the identical key
 *           → EHEM_ERR_STATE / 409; X25519 u = 0 and u = 1 → EHEM_ERR_ARG /
 *           400; a SECP256R1 import with mode ECDH_RAW → 400; an ED25519
 *           import with mode ECDH lists as ECDH,ExDSA,ED25519; ML-KEM-768
 *           and ML-DSA-44 public keys made on the device, read, deleted and
 *           re-imported → OK, byte-identical readback, type with PQC and
 *           without ATT / PKEY; an arbitrary 800-byte MLKEM512 blob → 400
 *           (recorded); SECP256R1 compressed point and the RFC 8032 ED25519
 *           key accepted),
 *           REQ-API-013 (the duplicate import → EHEM_ERR_STATE, http_status
 *           409))
 *
 * Links the STATIC lib + internal headers (ehem_test_support) for the
 * crypto-shim X25519, the internal portable sleep (the roundtrip's clock
 * wait) and — in the label-required probe — the internal request path (the
 * public API refuses an update body with neither field by design).
 * EHEMTEST key hygiene per REQ-TEST-003.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "ehem/crypto.h"
#include "ehem/keymgmt.h"
#include "crypto_shim.h"      /* internal: local X25519 for the cross-check */
#include "proto_common.h"     /* internal: raw request for the 400 probe */
#include "transport.h"
#include "integration_env.h"
#include "ehem_test_keys.h"

typedef struct ui_state {
    ehem_ctx        *ctx;
    ehem_test_keyreg reg;
} ui_state;

static int setup(void **state)
{
    ui_state *s = calloc(1, sizeof *s);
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
    ui_state *s = *state;
    if (s != NULL) {
        ehem_test_cleanup(s->ctx, &s->reg);
        ehem_logout(s->ctx);
        ehem_ctx_destroy(s->ctx);
        free(s);
    }
    return 0;
}

/* Find `kid` in a full list walk; copies its label into label_out (cap 64,
 * NUL-terminated; label_out[0] stays '\0' when the kid is absent) and the raw
 * descr into descr/descr_len when non-NULL. */
static void find_key_meta(ehem_ctx *ctx, const char *kid, char *label_out,
                          uint8_t *descr, size_t *descr_len)
{
    ehem_key_page *page = NULL;
    size_t i;

    label_out[0] = '\0';
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            snprintf(label_out, 64, "%s",
                     page->entries[i].label ? page->entries[i].label : "");
            if (descr != NULL && descr_len != NULL) {
                *descr_len = page->entries[i].descr_len;
                if (page->entries[i].descr_len > 0) {
                    memcpy(descr, page->entries[i].descr,
                           page->entries[i].descr_len);
                }
            }
            break;
        }
    }
    ehem_key_page_free(page);
}

/* -------------------------------------------------------------------------- */
/* REQ-KEY-007: update field by field (firmware 1.3.x, DEV-519)               */
/* -------------------------------------------------------------------------- */

/* Read `kid` with ehem_key_get (caller frees). */
static ehem_key_details *get_rec(ehem_ctx *ctx, const char *kid)
{
    ehem_key_details *d = NULL;
    assert_int_equal(ehem_key_get(ctx, kid, &d), EHEM_OK);
    assert_non_null(d);
    return d;
}

/* Wait until the wall clock is at least 2 s past `since`, so a device
 * timestamp taken after it is strictly later than one taken before (the
 * device keeps whole seconds). Sleeps in 100 ms steps through the SDK's
 * internal portable sleep (ehem_proto_sleep_ms, proto_common.h — this file
 * links the static library already), no device traffic. */
static void wait_clock_past(time_t since)
{
    while (difftime(time(NULL), since) < 2.0) {
        ehem_proto_sleep_ms(100);
    }
}

/* One full list walk: the positions of `kid` and `other` in the list order
 * (-1 when absent) and the envelope's deleted-record count. */
static void list_scan(ehem_ctx *ctx, const char *kid, const char *other,
                      long *at, long *at_other, int64_t *deleted)
{
    ehem_key_page *page = NULL;
    size_t i;

    *at = -1;
    *at_other = -1;
    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            *at = (long)i;
        } else if (strcmp(page->entries[i].kid, other) == 0) {
            *at_other = (long)i;
        }
    }
    *deleted = page->deleted;
    ehem_key_page_free(page);
}

/* Whether a prefix search for `prefix` lists `kid`. */
static int search_finds(ehem_ctx *ctx, const uint8_t *prefix, size_t len,
                        const char *kid)
{
    ehem_key_search_params sp;
    ehem_key_page *hits = NULL;
    size_t i;
    int found = 0;

    memset(&sp, 0, sizeof sp);
    sp.pattern = prefix;
    sp.pattern_len = len;
    sp.match = EHEM_KEY_SEARCH_PREFIX;
    assert_int_equal(ehem_key_search_all(ctx, &sp, &hits), EHEM_OK);
    for (i = 0; i < hits->listed; i++) {
        if (strcmp(hits->entries[i].kid, kid) == 0) {
            found = 1;
        }
    }
    ehem_key_page_free(hits);
    return found;
}

/* Each field on its own (OAS 1.3.1 478-483, 4889-4896): a key created with a
 * 12-byte descr → a label-only update keeps the descr (get and list); a
 * SET-only update keeps the label and replaces the descr (a search by the
 * new prefix finds the key, the old prefix no longer does); REMOVE clears it
 * (get returns none, list too); `updated` moves on, `created` stays. The
 * update rewrites the record — the old copy is wiped, so the list's deleted
 * count grows (OAS 4898-4900). Its list position is only printed: firmware
 * 1.3.1 appends the new copy (it lists after a key created later), the
 * virtual HEM keeps the position (docs/FW-1.3.1-DIFFERENCES.md; the physical
 * validation settles it — REQ-TEST-009, no pin on a target's quirk).
 * verifies: REQ-KEY-007 */
static void test_update_roundtrip(void **state)
{
    ui_state *s = *state;
    ehem_key_create_params cp;
    ehem_key_details *d;
    char kid[EHEM_KID_HEX_SIZE], kid_later[EHEM_KID_HEX_SIZE];
    char label1[32], label2[40], label_later[32];
    static const uint8_t descr1[] = "M14-UPD-KEEP";   /* 12 bytes */
    static const uint8_t descr2[] = "M14-UPD-SET2";
    uint8_t got_descr[EHEM_KEY_DESCR_MAX];
    size_t got_descr_len = 0;
    char got[64];
    int64_t created0, updated0, updated1, deleted0, deleted1;
    long at0, at_later0, at1, at_later1;

    memset(&cp, 0, sizeof cp);
    ehem_test_label(label1, sizeof label1);
    cp.type = "ED25519";
    cp.label = label1;
    cp.descr = descr1;
    cp.descr_len = sizeof descr1 - 1;
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    d = get_rec(s->ctx, kid);
    assert_string_equal(d->label, label1);
    assert_int_equal((int)d->descr_len, 12);
    created0 = d->created;
    updated0 = d->updated;
    printf("[test_update_roundtrip] created %lld, updated %lld after create\n",
           (long long)created0, (long long)updated0);
    assert_true(created0 > 0);
    ehem_key_details_free(d);

    /* A second key, stored after ours. */
    memset(&cp, 0, sizeof cp);
    ehem_test_label(label_later, sizeof label_later);
    cp.type = "AES128";
    cp.label = label_later;
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid_later, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid_later);
    list_scan(s->ctx, kid, kid_later, &at0, &at_later0, &deleted0);
    assert_true(at0 >= 0);
    assert_true(at_later0 > at0);
    wait_clock_past(time(NULL));

    /* 1. label only (EHEM_KEY_DESCR_KEEP): the new label, the descr kept —
     * in get and in list (rename stays EHEMTEST-prefixed, REQ-TEST-003). */
    snprintf(label2, sizeof label2, "%s-upd", label1);
    assert_int_equal(ehem_key_update(s->ctx, kid, label2, EHEM_KEY_DESCR_KEEP,
                                     NULL, 0), EHEM_OK);
    d = get_rec(s->ctx, kid);
    assert_string_equal(d->label, label2);
    assert_non_null(d->descr);
    assert_int_equal((int)d->descr_len, 12);
    assert_memory_equal(d->descr, descr1, 12);
    assert_int_equal(d->created, created0);
    updated1 = d->updated;
    printf("[test_update_roundtrip] label-only: label renamed, descr kept "
           "(%d B), created %lld, updated %lld\n", (int)d->descr_len,
           (long long)d->created, (long long)updated1);
    assert_true(updated1 > updated0);
    ehem_key_details_free(d);
    find_key_meta(s->ctx, kid, got, got_descr, &got_descr_len);
    assert_string_equal(got, label2);
    assert_int_equal((int)got_descr_len, 12);
    assert_memory_equal(got_descr, descr1, 12);
    /* the record was rewritten: the old copy wiped (deleted grows); the
     * position is printed, not pinned (see above) */
    list_scan(s->ctx, kid, kid_later, &at1, &at_later1, &deleted1);
    printf("[test_update_roundtrip] list position before / after the update: "
           "ours %ld / %ld, the later key %ld / %ld (%s); deleted %lld -> "
           "%lld\n", at0, at1, at_later0, at_later1,
           at1 > at_later1 ? "moved to the end" : "kept its position",
           (long long)deleted0, (long long)deleted1);
    assert_true(at1 >= 0);
    assert_true(at_later1 >= 0);
    assert_true(deleted1 >= deleted0 + 1);

    /* 2. descr only (label NULL, EHEM_KEY_DESCR_SET): the label kept, the
     * descr replaced; a search by the new prefix finds the key, by the old
     * one it does not (REQ-KEY-002 interop). */
    assert_int_equal(ehem_key_update(s->ctx, kid, NULL, EHEM_KEY_DESCR_SET,
                                     descr2, sizeof descr2 - 1), EHEM_OK);
    d = get_rec(s->ctx, kid);
    assert_string_equal(d->label, label2);
    assert_non_null(d->descr);
    assert_int_equal((int)d->descr_len, (int)(sizeof descr2 - 1));
    assert_memory_equal(d->descr, descr2, sizeof descr2 - 1);
    assert_int_equal(d->created, created0);
    assert_true(d->updated >= updated1);
    ehem_key_details_free(d);
    assert_true(search_finds(s->ctx, descr2, 11, kid));      /* "M14-UPD-SET" */
    assert_false(search_finds(s->ctx, descr1, 12, kid));

    /* 3. REMOVE (label NULL): "descr":"" — get and list carry no descr, the
     * label stays. */
    assert_int_equal(ehem_key_update(s->ctx, kid, NULL, EHEM_KEY_DESCR_REMOVE,
                                     NULL, 0), EHEM_OK);
    d = get_rec(s->ctx, kid);
    assert_string_equal(d->label, label2);
    assert_null(d->descr);
    assert_int_equal((int)d->descr_len, 0);
    assert_int_equal(d->created, created0);
    ehem_key_details_free(d);
    got_descr_len = 99;
    find_key_meta(s->ctx, kid, got, got_descr, &got_descr_len);
    assert_string_equal(got, label2);
    assert_int_equal((int)got_descr_len, 0);
    printf("[test_update_roundtrip] descr-only SET kept the label; REMOVE "
           "cleared the descr\n");
}

/* A well-formed kid the device does not hold → 404 (OAS 1.3.1 4977-4980;
 * firmware 1.2.2 answered 406) → EHEM_ERR_NOT_FOUND, for a rename and for a
 * descr removal alike.
 * verifies: REQ-KEY-007, REQ-API-013 */
static void test_update_unknown_kid_probe(void **state)
{
    ui_state *s = *state;
    ehem_rc rc = ehem_key_update(s->ctx, "00112233445566778899aabbccddeeff",
                                 "EHEMTEST-nope", EHEM_KEY_DESCR_KEEP, NULL, 0);
    printf("[probe] update unknown kid: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
    rc = ehem_key_update(s->ctx, "00112233445566778899aabbccddeeff", NULL,
                         EHEM_KEY_DESCR_REMOVE, NULL, 0);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 404);
}

/* A descr-only update (no label member — a firmware 1.2.2 400) is accepted
 * by 1.3.x through the public API: OK, the label kept, the descr set. A
 * request with neither field is refused locally (label NULL + KEEP →
 * EHEM_ERR_ARG, http_status 0) — the device's own answer to such a body,
 * sent raw through the internal request path, is 400 (OAS 1.3.1 4894), which
 * is why the SDK refuses it first (decision D8).
 * verifies: REQ-KEY-007 */
static void test_update_label_required_probe(void **state)
{
    ui_state *s = *state;
    ehem_key_create_params cp;
    ehem_key_details *d;
    char kid[EHEM_KID_HEX_SIZE];
    char label[32], body[128];
    static const uint8_t descr[] = {0x01, 0x02, 0x03};
    char *resp = NULL;
    ehem_rc rc;

    memset(&cp, 0, sizeof cp);
    ehem_test_label(label, sizeof label);
    cp.type = "ED25519";
    cp.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    rc = ehem_key_update(s->ctx, kid, NULL, EHEM_KEY_DESCR_SET, descr,
                         sizeof descr);
    printf("[probe] descr-only update: rc=%s http=%ld\n", ehem_rc_str(rc),
           ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_OK);
    d = get_rec(s->ctx, kid);
    assert_string_equal(d->label, label);
    assert_int_equal((int)d->descr_len, (int)sizeof descr);
    assert_memory_equal(d->descr, descr, sizeof descr);
    ehem_key_details_free(d);

    /* Neither field: local refusal, nothing sent. */
    assert_int_equal(ehem_key_update(s->ctx, kid, NULL, EHEM_KEY_DESCR_KEEP,
                                     NULL, 0), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 0);

    /* ... and the device's answer to the raw {kid} body. */
    snprintf(body, sizeof body, "{\"kid\":\"%s\"}", kid);
    rc = ehem_proto_request_raw(s->ctx, EHEM_HTTP_POST, "/api/keymgmt/update",
                                body, "keymgmt:upd", EHEM_TLS_REQ_DEFAULT,
                                &resp);
    printf("[probe] raw update with neither field: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    free(resp);
    assert_int_equal(rc, EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);

    /* nothing was written by the refusals */
    d = get_rec(s->ctx, kid);
    assert_string_equal(d->label, label);
    assert_int_equal((int)d->descr_len, (int)sizeof descr);
    ehem_key_details_free(d);
}

/* -------------------------------------------------------------------------- */
/* REQ-KEY-008: import + ECDH ext_kid cross-check + dedup                     */
/* -------------------------------------------------------------------------- */

/* Per-run unique X25519 seed. FINDING (2026-07-18, full-sweep run): the
 * repo's import dedup can reject material that was imported AND DELETED in
 * an earlier run once the device has rebooted in between (406 on previously
 * used constants) — fixed import fixtures are not rerun-safe across reboots.
 * The seed is random (the crypto shim's DRBG), mixed with the wall clock: a
 * time-only seed made two runs within one second import the same key (409),
 * so the deliberate same-run duplicate probe stays the only dedup. */
static void import_seed(uint8_t seed[EHEM_X25519_KEYSIZE])
{
    uint64_t t = (uint64_t)time(NULL);
    size_t i;
    assert_int_equal(ehem_random_bytes(seed, EHEM_X25519_KEYSIZE), EHEM_OK);
    for (i = 0; i < 8; i++) {
        seed[i] ^= (uint8_t)(t >> (i * 8));
    }
}

/* The list `type` of `kid` (a full walk; fails when the kid is absent). */
static void list_type_of(ehem_ctx *ctx, const char *kid, char *out, size_t cap)
{
    ehem_key_page *page = NULL;
    size_t i;
    int found = 0;

    assert_int_equal(ehem_key_list_all(ctx, 0, &page), EHEM_OK);
    for (i = 0; i < page->listed; i++) {
        if (strcmp(page->entries[i].kid, kid) == 0) {
            snprintf(out, cap, "%s", page->entries[i].type);
            found = 1;
            break;
        }
    }
    ehem_key_page_free(page);
    assert_true(found);
}

static void test_import_x25519_ecdh_crosscheck(void **state)
{
    ui_state *s = *state;
    uint8_t seed[EHEM_X25519_KEYSIZE];
    uint8_t local_priv[EHEM_X25519_KEYSIZE];
    uint8_t local_pub[EHEM_X25519_KEYSIZE];
    uint8_t local_secret[EHEM_X25519_KEYSIZE];
    char kid_imp[EHEM_KID_HEX_SIZE], kid_imp2[EHEM_KID_HEX_SIZE];
    char kid_dev[EHEM_KID_HEX_SIZE];
    char label[32];
    ehem_key_import_params ip;
    ehem_key_create_params cp;
    ehem_key_details *d = NULL;
    ehem_ecdh_secret *dev = NULL;
    ehem_rc rc;

    import_seed(seed);
    assert_int_equal(ehem_x25519_keypair_from_seed(seed, local_priv,
                                                   local_pub), EHEM_OK);

    /* Import our public half. */
    memset(&ip, 0, sizeof ip);
    ehem_test_label(label, sizeof label);
    ip.type = "CURVE25519";
    ip.label = label;
    ip.pubkey = local_pub;
    ip.pubkey_len = sizeof local_pub;
    assert_int_equal(ehem_key_import(s->ctx, &ip, kid_imp), EHEM_OK);
    ehem_test_track(&s->reg, kid_imp);

    /* The imported key reads back with OUR public bytes. */
    assert_int_equal(ehem_key_get(s->ctx, kid_imp, &d), EHEM_OK);
    assert_non_null(d->pubkey);
    assert_int_equal((int)d->pubkey_len, EHEM_X25519_KEYSIZE);
    assert_memory_equal(d->pubkey, local_pub, EHEM_X25519_KEYSIZE);
    ehem_key_details_free(d);
    d = NULL;

    /* Device X25519 key ECDHes against the imported peer BY KID; the secret
     * must equal the shim-computed one byte-for-byte. The device key carries
     * mode ECDH_RAW, so the raw ECDH secret is returned without the device's
     * raw_ecdh_enabled policy (OAS 1.3.1 380-384, 472-475; baseline N5). */
    memset(&cp, 0, sizeof cp);
    ehem_test_label(label, sizeof label);
    cp.type = "CURVE25519";
    cp.label = label;
    cp.mode = "ECDH_RAW";
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid_dev, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid_dev);

    assert_int_equal(ehem_key_get(s->ctx, kid_dev, &d), EHEM_OK);
    assert_int_equal(ehem_x25519_shared(local_priv, d->pubkey, local_secret),
                     EHEM_OK);
    ehem_key_details_free(d);

    assert_int_equal(ehem_ecdh(s->ctx, kid_dev, kid_imp, NULL, 0, NULL, &dev),
                     EHEM_OK);
    assert_int_equal((int)dev->secret_len, EHEM_X25519_KEYSIZE);
    assert_memory_equal(dev->secret, local_secret, EHEM_X25519_KEYSIZE);
    ehem_ecdh_secret_free(dev);

    /* Re-importing the identical pubkey (the same KID) → 409 → EHEM_ERR_STATE
     * (OAS 1.3.1 5114-5118; firmware 1.2.2 answered 406).
     * verifies: REQ-KEY-008, REQ-API-013 */
    ehem_test_label(label, sizeof label);
    ip.label = label;
    rc = ehem_key_import(s->ctx, &ip, kid_imp2);
    printf("[probe] duplicate import: rc=%s http=%ld payload=%s\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status,
           ehem_last_error(s->ctx)->device_payload
               ? ehem_last_error(s->ctx)->device_payload : "(none)");
    if (rc == EHEM_OK) {
        ehem_test_track(&s->reg, kid_imp2);   /* unexpected — clean it up */
    }
    assert_int_equal(rc, EHEM_ERR_STATE);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 409);

    ehem_zeroize(local_priv, sizeof local_priv);
    ehem_zeroize(local_secret, sizeof local_secret);
}

/* -------------------------------------------------------------------------- */
/* PROBE (REQ-KEY-008 open criterion): which type families import            */
/* -------------------------------------------------------------------------- */

/* SEC1 compressed P-256 generator point (02 ‖ Gx) — a valid public key. */
static const uint8_t P256_G_COMPRESSED[33] = {
    0x02,
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
    0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
    0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
};

/* RFC 8032 §7.1 TEST 1 Ed25519 public key. */
static const uint8_t ED25519_RFC_PUB[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

/* Import `pub` as `type` / `mode`, print the outcome, track an accepted kid
 * (copied to kid_out when non-NULL, "" otherwise) and return the rc. */
static ehem_rc probe_import(ui_state *s, const char *type, const char *mode,
                            const uint8_t *pub, size_t pub_len, char *kid_out)
{
    ehem_key_import_params ip;
    char kid[EHEM_KID_HEX_SIZE];
    char label[32];
    ehem_rc rc;

    memset(&ip, 0, sizeof ip);
    ehem_test_label(label, sizeof label);
    ip.type = type;
    ip.label = label;
    ip.pubkey = pub;
    ip.pubkey_len = pub_len;
    ip.mode = mode;
    rc = ehem_key_import(s->ctx, &ip, kid);
    if (rc == EHEM_OK) {
        ehem_test_track(&s->reg, kid);
        printf("[probe] import %-10s mode %-14s (%4u bytes): ACCEPTED kid=%s\n",
               type, mode ? mode : "(none)", (unsigned)pub_len, kid);
    } else if (rc == EHEM_ERR_STATE &&
               ehem_last_error(s->ctx)->http_status == 409) {
        /* The same KID is already stored (firmware 1.3.x's dedup, 409; 406 on
         * 1.2.2): the material got past type/shape validation, so the type
         * IS supported. */
        printf("[probe] import %-10s mode %-14s (%4u bytes): 409 dedup — type "
               "supported, material already stored\n",
               type, mode ? mode : "(none)", (unsigned)pub_len);
    } else {
        printf("[probe] import %-10s mode %-14s (%4u bytes): rc=%s http=%ld\n",
               type, mode ? mode : "(none)", (unsigned)pub_len,
               ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    }
    if (kid_out != NULL) {
        snprintf(kid_out, EHEM_KID_HEX_SIZE, "%s", rc == EHEM_OK ? kid : "");
    }
    return rc;
}

/* A device-generated public key of `type`: create, read the pubkey, delete
 * the generated pair (so the import of its public half gets its own record —
 * both KIDs are SHA-1 prefixes of the public key), return the bytes. */
static uint8_t *device_pubkey(ui_state *s, const char *type, size_t *len)
{
    ehem_key_create_params cp;
    ehem_key_details *d = NULL;
    char kid[EHEM_KID_HEX_SIZE];
    char label[32];
    uint8_t *pub;

    memset(&cp, 0, sizeof cp);
    ehem_test_label(label, sizeof label);
    cp.type = type;
    cp.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid, NULL), EHEM_OK);
    ehem_test_track(&s->reg, kid);
    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_non_null(d->pubkey);
    pub = malloc(d->pubkey_len);
    assert_non_null(pub);
    memcpy(pub, d->pubkey, d->pubkey_len);
    *len = d->pubkey_len;
    ehem_key_details_free(d);
    assert_int_equal(ehem_key_delete(s->ctx, kid), EHEM_OK);
    ehem_test_untrack(&s->reg, kid);
    return pub;
}

/* Import a device-made `type` public key again: OK, byte-identical get
 * readback, and the type of an imported key — PQC, never ATT / PKEY. */
static void pqc_reimport(ui_state *s, const char *type, ehem_key_family family,
                         size_t want_len)
{
    size_t len = 0;
    uint8_t *pub = device_pubkey(s, type, &len);
    char kid[EHEM_KID_HEX_SIZE];
    ehem_key_details *d = NULL;
    ehem_key_type_info info;

    assert_int_equal((int)len, (int)want_len);
    assert_int_equal(probe_import(s, type, NULL, pub, len, kid), EHEM_OK);
    assert_int_equal(ehem_key_get(s->ctx, kid, &d), EHEM_OK);
    assert_int_equal((int)d->pubkey_len, (int)len);
    assert_memory_equal(d->pubkey, pub, len);
    assert_int_equal(ehem_key_type_parse(d->type, &info), EHEM_OK);
    printf("[probe] re-imported %s: get type \"%s\", %u-byte readback "
           "identical\n", type, d->type, (unsigned)len);
    assert_int_equal(info.family, family);
    assert_true((info.roles & EHEM_KEY_ROLE_PQC) != 0);
    assert_int_equal(info.roles & (EHEM_KEY_ROLE_ATT | EHEM_KEY_ROLE_PKEY), 0);
    ehem_key_details_free(d);
    free(pub);
}

static void test_import_type_support_probe(void **state)
{
    ui_state *s = *state;
    static uint8_t mlkem_pub[800];
    uint8_t x25519_u[EHEM_X25519_KEYSIZE];
    uint8_t *ed_pub;
    size_t ed_len = 0;
    char kid[EHEM_KID_HEX_SIZE];
    char type[64];
    size_t i;

    /* Deterministic non-trivial bytes for the ML-KEM shape probe: 1.3.x
     * decodes an imported ML-KEM key, so arbitrary bytes of the right length
     * are its 400 (1.2.2 stored them). */
    for (i = 0; i < sizeof mlkem_pub; i++) {
        mlkem_pub[i] = (uint8_t)(i * 7 + 3);
    }

    /* The X25519 public-key check (OAS 1.3.1 565-569, 5025-5028): u = 0 and
     * u = 1 (little-endian) are refused with 400 → EHEM_ERR_ARG. */
    memset(x25519_u, 0, sizeof x25519_u);
    assert_int_equal(probe_import(s, "CURVE25519", NULL, x25519_u,
                                  sizeof x25519_u, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    x25519_u[0] = 0x01;
    assert_int_equal(probe_import(s, "CURVE25519", NULL, x25519_u,
                                  sizeof x25519_u, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);

    /* ECDH_RAW needs the private key: refused for an import (OAS 1.3.1 474,
     * 5036-5038). Probed before the valid import of the same point. */
    assert_int_equal(probe_import(s, "SECP256R1", "ECDH_RAW",
                                  P256_G_COMPRESSED, sizeof P256_G_COMPRESSED,
                                  NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);

    /* Accepted: a compressed P-256 point with ECDH,ExDSA, the RFC 8032 key. */
    assert_int_equal(probe_import(s, "SECP256R1", "ECDH,ExDSA",
                                  P256_G_COMPRESSED, sizeof P256_G_COMPRESSED,
                                  kid), EHEM_OK);
    list_type_of(s->ctx, kid, type, sizeof type);
    printf("[probe] imported SECP256R1 ECDH,ExDSA lists as \"%s\"\n", type);
    assert_string_equal(type, "ECDH,ExDSA,SECP256R1");
    assert_int_equal(probe_import(s, "ED25519", NULL, ED25519_RFC_PUB,
                                  sizeof ED25519_RFC_PUB, kid), EHEM_OK);
    list_type_of(s->ctx, kid, type, sizeof type);
    printf("[probe] imported ED25519 (no mode) lists as \"%s\"\n", type);
    assert_string_equal(type, "ExDSA,ED25519");

    /* ED25519 takes ECDH on import (added to its fixed ExDSA; OAS 1.3.1
     * 5033-5035) — fresh material: a device-made key, deleted first. */
    ed_pub = device_pubkey(s, "ED25519", &ed_len);
    assert_int_equal((int)ed_len, 32);
    assert_int_equal(probe_import(s, "ED25519", "ECDH", ed_pub, ed_len, kid),
                     EHEM_OK);
    list_type_of(s->ctx, kid, type, sizeof type);
    printf("[probe] imported ED25519 mode ECDH lists as \"%s\"\n", type);
    assert_string_equal(type, "ECDH,ExDSA,ED25519");
    free(ed_pub);

    /* Real post-quantum public keys import (and read back unchanged); an
     * arbitrary 800-byte "ML-KEM-512 key" does not (recorded). */
    pqc_reimport(s, "MLKEM768", EHEM_KEY_FAMILY_MLKEM768, 1184);
    pqc_reimport(s, "MLDSA44", EHEM_KEY_FAMILY_MLDSA44, 1312);
    assert_int_equal(probe_import(s, "MLKEM512", NULL, mlkem_pub,
                                  sizeof mlkem_pub, NULL), EHEM_ERR_ARG);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
    /* Cleanup runs via the registry. */
}

int main(void)
{
    ehem_require_test_url();
    if (ehem_test_passphrase() == NULL) {
        fprintf(stderr, "EHEM_TEST_PASSPHRASE not set — skipping\n");
        return EHEM_SKIP_EXIT;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_update_roundtrip, setup, teardown),
        cmocka_unit_test_setup_teardown(test_update_unknown_kid_probe, setup, teardown),
        cmocka_unit_test_setup_teardown(test_update_label_required_probe, setup, teardown),
        cmocka_unit_test_setup_teardown(test_import_x25519_ecdh_crosscheck, setup, teardown),
        cmocka_unit_test_setup_teardown(test_import_type_support_probe, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

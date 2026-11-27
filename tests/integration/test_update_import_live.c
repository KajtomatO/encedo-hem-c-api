/*
 * test_update_import_live.c — live keymgmt update + import against the
 * configured live HEM (EHEM_TEST_URL).
 *
 * verifies: REQ-KEY-007 (live: create → update label+descr → get/list/search
 *           reflect it; a label-only update CLEARS the stored descr —
 *           whole-record rewrite, device > doc, pinned; PROBE: unknown-kid
 *           status [406 confirmed]; PROBE: descr-only body → 400, the
 *           label-required firmware rule the SDK mirrors),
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
 * crypto-shim X25519 and — in the label-required probe — the internal request
 * path (the public API cannot emit a label-less update body by design).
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
/* REQ-KEY-007: update round-trip                                             */
/* -------------------------------------------------------------------------- */

static void test_update_roundtrip(void **state)
{
    ui_state *s = *state;
    ehem_key_create_params cp;
    char kid[EHEM_KID_HEX_SIZE];
    char label1[32], label2[40];
    static const uint8_t descr1[] = "M7-UPD-PROBE";
    uint8_t got_descr[64];
    size_t got_descr_len = 0;
    char got[64];
    ehem_key_page *hits = NULL;

    memset(&cp, 0, sizeof cp);
    ehem_test_label(label1, sizeof label1);
    cp.type = "ED25519";
    cp.label = label1;
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    /* Rename (still EHEMTEST-prefixed per REQ-TEST-003) + set descr. */
    snprintf(label2, sizeof label2, "%s-upd", label1);
    assert_true(strlen(label2) <= 32);
    assert_int_equal(ehem_key_update(s->ctx, kid, label2,
                                     descr1, sizeof descr1 - 1), EHEM_OK);

    /* list reflects the new label AND the new descr. */
    find_key_meta(s->ctx, kid, got, got_descr, &got_descr_len);
    assert_string_equal(got, label2);
    assert_int_equal((int)got_descr_len, (int)(sizeof descr1 - 1));
    assert_memory_equal(got_descr, descr1, sizeof descr1 - 1);

    /* search by the new descr prefix finds the key (REQ-KEY-002 interop). */
    {
        ehem_key_search_params sp;
        memset(&sp, 0, sizeof sp);
        sp.pattern = descr1;
        sp.pattern_len = 6;
        sp.match = EHEM_KEY_SEARCH_PREFIX;
        assert_int_equal(ehem_key_search_all(s->ctx, &sp, &hits), EHEM_OK);
    }
    assert_true(hits->listed >= 1);
    ehem_key_page_free(hits);

    /* FINDING (2026-07-18, device > doc): a label-only update CLEARS the
     * stored descr — the firmware rewrites the whole metadata record, so an
     * omitted descr means EMPTY, not "keep" (the doc's "left untouched" note
     * is wrong; recorded in REQ-KEY-007 rev2). Pin the real semantics. */
    assert_int_equal(ehem_key_update(s->ctx, kid, label1, NULL, 0), EHEM_OK);
    got_descr_len = 99;
    find_key_meta(s->ctx, kid, got, got_descr, &got_descr_len);
    assert_string_equal(got, label1);
    assert_int_equal((int)got_descr_len, 0);   /* descr wiped by the rewrite */
}

/* PROBE (REQ-KEY-007 open criterion): a well-formed kid the device does not
 * hold — doc says 406 → SDK NOT_FOUND. */
static void test_update_unknown_kid_probe(void **state)
{
    ui_state *s = *state;
    ehem_rc rc = ehem_key_update(s->ctx, "00112233445566778899aabbccddeeff",
                                 "EHEMTEST-nope", NULL, 0);
    printf("[probe] update unknown kid: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    assert_int_equal(rc, EHEM_ERR_NOT_FOUND);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 406);
}

/* PROBE (REQ-KEY-007 open criterion): a descr-only update body (no label) is
 * a firmware parse 400 — driven through the internal request path because the
 * public API refuses to build such a body. */
static void test_update_label_required_probe(void **state)
{
    ui_state *s = *state;
    ehem_key_create_params cp;
    char kid[EHEM_KID_HEX_SIZE];
    char label[32], body[128];
    char *resp = NULL;
    ehem_rc rc;

    memset(&cp, 0, sizeof cp);
    ehem_test_label(label, sizeof label);
    cp.type = "ED25519";
    cp.label = label;
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid), EHEM_OK);
    ehem_test_track(&s->reg, kid);

    snprintf(body, sizeof body, "{\"kid\":\"%s\",\"descr\":\"AQID\"}", kid);
    rc = ehem_proto_request_raw(s->ctx, EHEM_HTTP_POST, "/api/keymgmt/update",
                                body, "keymgmt:upd", EHEM_TLS_REQ_DEFAULT,
                                &resp);
    printf("[probe] update without label: rc=%s http=%ld\n",
           ehem_rc_str(rc), ehem_last_error(s->ctx)->http_status);
    free(resp);
    assert_int_equal(rc, EHEM_ERR_DEVICE);
    assert_int_equal(ehem_last_error(s->ctx)->http_status, 400);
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
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid_dev), EHEM_OK);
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
    assert_int_equal(ehem_key_create(s->ctx, &cp, kid), EHEM_OK);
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
